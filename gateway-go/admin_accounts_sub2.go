package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const sub2ManagementSchema = `
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS email TEXT NOT NULL DEFAULT '';
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS plan_type TEXT NOT NULL DEFAULT '';
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS account_type TEXT NOT NULL DEFAULT 'oauth';
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS notes TEXT NOT NULL DEFAULT '';
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS schedulable BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS priority INT NOT NULL DEFAULT 50;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS concurrency INT NOT NULL DEFAULT 16;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS rate_multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS proxy_id BIGINT REFERENCES outbound_proxies(id) ON DELETE SET NULL;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS last_error TEXT NOT NULL DEFAULT '';
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS selected_models JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS discovered_models JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS codex_5h_used_percent DOUBLE PRECISION;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS codex_5h_reset_at TIMESTAMPTZ;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS codex_7d_used_percent DOUBLE PRECISION;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS codex_7d_reset_at TIMESTAMPTZ;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS codex_usage_updated_at TIMESTAMPTZ;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS codex_credits_balance TEXT NOT NULL DEFAULT '';
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS codex_credits_unlimited BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS codex_subscription_expires_at TIMESTAMPTZ;

ALTER TABLE groups ADD COLUMN IF NOT EXISTS description TEXT NOT NULL DEFAULT '';
ALTER TABLE groups ADD COLUMN IF NOT EXISTS rate_multiplier DOUBLE PRECISION NOT NULL DEFAULT 1.0;
ALTER TABLE groups ADD COLUMN IF NOT EXISTS is_exclusive BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE groups ADD COLUMN IF NOT EXISTS sort_order INT NOT NULL DEFAULT 100;
ALTER TABLE groups ADD COLUMN IF NOT EXISTS routing_mode TEXT NOT NULL DEFAULT 'ORDER';
ALTER TABLE groups ADD COLUMN IF NOT EXISTS preferred_account_id BIGINT;
ALTER TABLE groups ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
`

func normalizeSub2Platform(raw string) (provider string, platform string, ok bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "openai", "codex", "codex_subscription":
		return codexProtocol, "openai", true
	case "workbuddy":
		return workBuddyProtocol, "workbuddy", true
	default:
		return "", "", false
	}
}

func providerToSub2Platform(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case codexProtocol:
		return "openai"
	case workBuddyProtocol:
		return "workbuddy"
	default:
		return strings.ToLower(strings.TrimSpace(provider))
	}
}

type sub2AccountGroupBrief struct {
	ID             int64   `json:"id"`
	Name           string  `json:"name"`
	Platform       string  `json:"platform"`
	Provider       string  `json:"provider"`
	RateMultiplier float64 `json:"rate_multiplier"`
}

type sub2AccountTodayStats struct {
	Requests  int64 `json:"requests"`
	Tokens    int64 `json:"tokens"`
	CostMicro int64 `json:"cost_micro"`
}

type sub2AccountItem struct {
	ID                 int64                   `json:"id"`
	Name               string                  `json:"name"`
	Email              string                  `json:"email"`
	Identity           string                  `json:"identity"`
	Platform           string                  `json:"platform"`
	Provider           string                  `json:"provider"`
	Type               string                  `json:"type"`
	PlanType           string                  `json:"plan_type"`
	Status             string                  `json:"status"`
	Enabled            bool                    `json:"enabled"`
	Schedulable        bool                    `json:"schedulable"`
	Concurrency        int                     `json:"concurrency"`
	CurrentConcurrency int                     `json:"current_concurrency"`
	Priority           int                     `json:"priority"`
	RateMultiplier     float64                 `json:"rate_multiplier"`
	ProxyID            *int64                  `json:"proxy_id"`
	ProxyName          string                  `json:"proxy_name"`
	GroupIDs           []int64                 `json:"group_ids"`
	Groups             []sub2AccountGroupBrief `json:"groups"`
	Notes              string                  `json:"notes"`
	ErrorMessage       string                  `json:"error_message"`
	RateLimitResetAt   *string                 `json:"rate_limit_reset_at"`
	ExpiresAt                 string                   `json:"expires_at"`
	ExpiresAtUnix             int64                    `json:"expires_at_unix"`
	SubscriptionExpiresAt     *string                  `json:"subscription_expires_at,omitempty"`
	SubscriptionExpiresAtUnix *int64                   `json:"subscription_expires_at_unix,omitempty"`
	LastUsedAt                *string                  `json:"last_used_at"`
	CreatedAt          string                   `json:"created_at"`
	Refreshable        bool                     `json:"refreshable"`
	TodayStats         sub2AccountTodayStats    `json:"today_stats"`
	SelectedModels     []string                 `json:"selected_models"`
	DiscoveredModels   []accountDiscoveredModel `json:"discovered_models"`
	UsageWindow        *sub2AccountUsageWindow  `json:"usage_window,omitempty"`
	ScheduledTestCount int                      `json:"scheduled_test_count"`
}

func deriveSub2AccountStatus(enabled bool, lastError string, cooldownUntil *time.Time, expiresAt time.Time, refreshable bool, now time.Time) string {
	if !enabled {
		return "inactive"
	}
	if strings.TrimSpace(lastError) != "" {
		return "error"
	}
	if cooldownUntil != nil && cooldownUntil.After(now) {
		return "rate_limited"
	}
	if !expiresAt.After(now) && !refreshable {
		return "expired"
	}
	return "active"
}

func (s *Server) loadSub2Accounts(ctx context.Context, whereSQL string, args []any, orderSQL string, limit, offset int) ([]sub2AccountItem, int64, error) {
	var total int64
	countQuery := `SELECT count(*) FROM subscription_accounts a ` + whereSQL
	if err := s.store.pool.QueryRow(ctx, countQuery, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limitPos := len(args) + 1
	offsetPos := len(args) + 2
	listArgs := append(append([]any{}, args...), limit, offset)
	query := fmt.Sprintf(`
SELECT
  a.id,
  COALESCE(NULLIF(a.name, ''), NULLIF(a.email, ''), a.identity) AS display_name,
  a.email,
  a.identity,
  a.provider,
  a.account_type,
  a.plan_type,
  a.enabled,
  a.schedulable,
  a.concurrency,
  a.priority,
  a.rate_multiplier,
  a.proxy_id,
  COALESCE(p.name, '') AS proxy_name,
  a.notes,
  a.last_error,
  a.cooldown_until,
  a.expires_at,
  a.last_used_at,
  a.created_at,
  a.refreshable,
  a.credential_nonce,
  a.credential_ciphertext,
  a.credential_format,
  a.selected_models,
  a.discovered_models,
  a.codex_5h_used_percent,
  a.codex_5h_reset_at,
  a.codex_7d_used_percent,
  a.codex_7d_reset_at,
  a.codex_usage_updated_at,
  a.codex_credits_balance,
  a.codex_credits_unlimited,
  a.codex_subscription_expires_at,
  (SELECT count(*) FROM account_scheduled_tests st WHERE st.account_id = a.id) AS scheduled_test_count
FROM subscription_accounts a
LEFT JOIN outbound_proxies p ON p.id = a.proxy_id
%s
ORDER BY %s
LIMIT $%d OFFSET $%d`, whereSQL, orderSQL, limitPos, offsetPos)

	rows, err := s.store.pool.Query(ctx, query, listArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	now := time.Now()
	items := make([]sub2AccountItem, 0)
	ids := make([]int64, 0)
	for rows.Next() {
		var (
			item          sub2AccountItem
			cooldownUntil *time.Time
			expiresAt     time.Time
			lastUsedAt    *time.Time
			createdAt     time.Time
			nonce, cipher       []byte
			credFormat          int
			selectedModelsRaw   []byte
			discoveredModelsRaw []byte
			c5Pct, c7Pct        *float64
			c5Reset, c7Reset    *time.Time
			cUsageUpdated       *time.Time
			cCreditsBal         string
			cCreditsUnlim       bool
			cSubExpiresAt       *time.Time
		)
		if err := rows.Scan(
			&item.ID,
			&item.Name,
			&item.Email,
			&item.Identity,
			&item.Provider,
			&item.Type,
			&item.PlanType,
			&item.Enabled,
			&item.Schedulable,
			&item.Concurrency,
			&item.Priority,
			&item.RateMultiplier,
			&item.ProxyID,
			&item.ProxyName,
			&item.Notes,
			&item.ErrorMessage,
			&cooldownUntil,
			&expiresAt,
			&lastUsedAt,
			&createdAt,
			&item.Refreshable,
			&nonce,
			&cipher,
			&credFormat,
			&selectedModelsRaw,
			&discoveredModelsRaw,
			&c5Pct,
			&c5Reset,
			&c7Pct,
			&c7Reset,
			&cUsageUpdated,
			&cCreditsBal,
			&cCreditsUnlim,
			&cSubExpiresAt,
			&item.ScheduledTestCount,
		); err != nil {
			return nil, 0, err
		}
		item.SelectedModels = make([]string, 0)
		if len(selectedModelsRaw) > 0 {
			_ = json.Unmarshal(selectedModelsRaw, &item.SelectedModels)
			item.SelectedModels = normalizeModelIDList(item.SelectedModels)
		}
		item.DiscoveredModels = make([]accountDiscoveredModel, 0)
		if len(discoveredModelsRaw) > 0 {
			_ = json.Unmarshal(discoveredModelsRaw, &item.DiscoveredModels)
		}
		if c5Pct != nil || c7Pct != nil || cUsageUpdated != nil || cCreditsBal != "" || cCreditsUnlim {
			win := &sub2AccountUsageWindow{
				FiveHourUsedPercent: c5Pct,
				SevenDayUsedPercent: c7Pct,
				CreditsBalance:      cCreditsBal,
				CreditsUnlimited:    cCreditsUnlim,
			}
			if c5Reset != nil {
				sVal := c5Reset.UTC().Format(time.RFC3339)
				win.FiveHourResetAt = &sVal
			}
			if c7Reset != nil {
				sVal := c7Reset.UTC().Format(time.RFC3339)
				win.SevenDayResetAt = &sVal
			}
			if cUsageUpdated != nil {
				sVal := cUsageUpdated.UTC().Format(time.RFC3339)
				win.UpdatedAt = &sVal
			}
			item.UsageWindow = win
		}
		// Backfill email / plan_type / subscription expiry lazily from encrypted credential if not yet stored in columns.
		if (item.Email == "" || item.PlanType == "" || (item.Provider == codexProtocol && cSubExpiresAt == nil)) && len(cipher) > 0 {
			if cred, decErr := s.store.openSubscriptionCredential(item.Provider, item.Identity, credFormat, nonce, cipher); decErr == nil {
				if item.Provider == codexProtocol {
					claims := parseCodexJWTClaims(cred.AccessToken)
					idClaims := parseCodexJWTClaims(cred.IDToken)
					if item.Email == "" {
						item.Email = firstNonEmpty(cred.Email, idClaims.Email, claims.Email)
					}
					if item.PlanType == "" {
						item.PlanType = firstNonEmpty(idClaims.PlanType, claims.PlanType)
					}
					if item.Name == item.Identity && item.Email != "" {
						item.Name = item.Email
					}
					if cSubExpiresAt == nil {
						subExp := claims.SubscriptionExpiresAt
						if subExp <= 0 {
							subExp = idClaims.SubscriptionExpiresAt
						}
						if subExp > 0 {
							t := time.Unix(subExp, 0).UTC()
							cSubExpiresAt = &t
						}
					}
				} else if item.Provider == workBuddyProtocol && item.PlanType == "" {
					item.PlanType = firstNonEmpty(cred.Realm, strings.Split(item.Identity, ":")[0])
				}
			}
		}
		if cSubExpiresAt != nil {
			sVal := cSubExpiresAt.UTC().Format(time.RFC3339)
			uVal := cSubExpiresAt.UTC().Unix()
			item.SubscriptionExpiresAt = &sVal
			item.SubscriptionExpiresAtUnix = &uVal
			if item.UsageWindow != nil {
				item.UsageWindow.SubscriptionExpiresAt = &sVal
				item.UsageWindow.SubscriptionExpiresAtUnix = &uVal
			}
		}
		item.Platform = providerToSub2Platform(item.Provider)
		if item.Type == "" {
			item.Type = "oauth"
		}
		item.Status = deriveSub2AccountStatus(item.Enabled, item.ErrorMessage, cooldownUntil, expiresAt, item.Refreshable, now)
		if cooldownUntil != nil && cooldownUntil.After(now) {
			sVal := cooldownUntil.UTC().Format(time.RFC3339)
			item.RateLimitResetAt = &sVal
		}
		item.ExpiresAt = expiresAt.UTC().Format(time.RFC3339)
		item.ExpiresAtUnix = expiresAt.Unix()
		if lastUsedAt != nil {
			sVal := lastUsedAt.UTC().Format(time.RFC3339)
			item.LastUsedAt = &sVal
		}
		item.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		item.CurrentConcurrency = s.subscriptionLeases.currentInFlight(item.ID)
		item.GroupIDs = make([]int64, 0)
		item.Groups = make([]sub2AccountGroupBrief, 0)
		items = append(items, item)
		ids = append(ids, item.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	if len(ids) == 0 {
		return items, total, nil
	}

	idxByID := make(map[int64]int, len(ids))
	for i, id := range ids {
		idxByID[id] = i
	}

	// Load group memberships in one batch query.
	gRows, err := s.store.pool.Query(ctx, `
SELECT m.account_id, g.id, g.name, COALESCE(g.subscription_provider, ''), g.rate_multiplier
FROM subscription_group_members m
JOIN groups g ON g.id = m.group_id
WHERE m.account_id = ANY($1)
ORDER BY g.sort_order ASC, g.id ASC`, ids)
	if err != nil {
		return nil, 0, err
	}
	defer gRows.Close()
	for gRows.Next() {
		var accID, groupID int64
		var gName, gProv string
		var gRate float64
		if err := gRows.Scan(&accID, &groupID, &gName, &gProv, &gRate); err != nil {
			return nil, 0, err
		}
		if idx, ok := idxByID[accID]; ok {
			items[idx].GroupIDs = append(items[idx].GroupIDs, groupID)
			items[idx].Groups = append(items[idx].Groups, sub2AccountGroupBrief{
				ID:             groupID,
				Name:           gName,
				Platform:       providerToSub2Platform(gProv),
				Provider:       gProv,
				RateMultiplier: gRate,
			})
		}
	}
	if err := gRows.Err(); err != nil {
		return nil, 0, err
	}

	// Load today's request/token/cost stats per account in one batch query.
	sRows, err := s.store.pool.Query(ctx, `
SELECT subscription_account_id,
       count(*) AS reqs,
       COALESCE(SUM(input_tokens + output_tokens), 0) AS tokens,
       COALESCE(SUM(cost_micro), 0) AS cost_micro
FROM request_logs
WHERE subscription_account_id = ANY($1)
  AND created_at >= date_trunc('day', now())
GROUP BY subscription_account_id`, ids)
	if err == nil {
		defer sRows.Close()
		for sRows.Next() {
			var accID, reqs, tokens, costMicro int64
			if sRows.Scan(&accID, &reqs, &tokens, &costMicro) == nil {
				if idx, ok := idxByID[accID]; ok {
					items[idx].TodayStats = sub2AccountTodayStats{
						Requests:  reqs,
						Tokens:    tokens,
						CostMicro: costMicro,
					}
				}
			}
		}
	}

	// Load 5h and 7d window billing stats (requests, tokens, cost_micro) aligned to each account's quota windows.
	wRows, err := s.store.pool.Query(ctx, `
SELECT a.id,
       COALESCE(SUM(CASE WHEN l.created_at >= COALESCE(
           CASE WHEN a.codex_5h_reset_at > now() THEN a.codex_5h_reset_at - interval '5 hours' ELSE NULL END,
           now() - interval '5 hours'
       ) THEN 1 ELSE 0 END), 0) AS reqs_5h,
       COALESCE(SUM(CASE WHEN l.created_at >= COALESCE(
           CASE WHEN a.codex_5h_reset_at > now() THEN a.codex_5h_reset_at - interval '5 hours' ELSE NULL END,
           now() - interval '5 hours'
       ) THEN l.input_tokens + l.output_tokens ELSE 0 END), 0) AS tokens_5h,
       COALESCE(SUM(CASE WHEN l.created_at >= COALESCE(
           CASE WHEN a.codex_5h_reset_at > now() THEN a.codex_5h_reset_at - interval '5 hours' ELSE NULL END,
           now() - interval '5 hours'
       ) THEN l.cost_micro ELSE 0 END), 0) AS cost_5h,
       COALESCE(SUM(CASE WHEN l.created_at >= COALESCE(
           CASE WHEN a.codex_7d_reset_at > now() THEN a.codex_7d_reset_at - interval '7 days' ELSE NULL END,
           now() - interval '7 days'
       ) THEN 1 ELSE 0 END), 0) AS reqs_7d,
       COALESCE(SUM(CASE WHEN l.created_at >= COALESCE(
           CASE WHEN a.codex_7d_reset_at > now() THEN a.codex_7d_reset_at - interval '7 days' ELSE NULL END,
           now() - interval '7 days'
       ) THEN l.input_tokens + l.output_tokens ELSE 0 END), 0) AS tokens_7d,
       COALESCE(SUM(CASE WHEN l.created_at >= COALESCE(
           CASE WHEN a.codex_7d_reset_at > now() THEN a.codex_7d_reset_at - interval '7 days' ELSE NULL END,
           now() - interval '7 days'
       ) THEN l.cost_micro ELSE 0 END), 0) AS cost_7d
FROM subscription_accounts a
JOIN request_logs l ON l.subscription_account_id = a.id
WHERE a.id = ANY($1)
  AND l.created_at >= now() - interval '8 days'
GROUP BY a.id`, ids)
	if err == nil {
		defer wRows.Close()
		for wRows.Next() {
			var accID, r5, t5, c5, r7, t7, c7 int64
			if wRows.Scan(&accID, &r5, &t5, &c5, &r7, &t7, &c7) == nil {
				if idx, ok := idxByID[accID]; ok {
					if items[idx].UsageWindow == nil && (r5 > 0 || r7 > 0) {
						items[idx].UsageWindow = &sub2AccountUsageWindow{
							SubscriptionExpiresAt:     items[idx].SubscriptionExpiresAt,
							SubscriptionExpiresAtUnix: items[idx].SubscriptionExpiresAtUnix,
						}
					}
					if items[idx].UsageWindow != nil {
						if r5 > 0 || t5 > 0 || c5 > 0 {
							items[idx].UsageWindow.FiveHourStats = &sub2AccountTodayStats{
								Requests:  r5,
								Tokens:    t5,
								CostMicro: c5,
							}
						}
						if r7 > 0 || t7 > 0 || c7 > 0 {
							items[idx].UsageWindow.SevenDayStats = &sub2AccountTodayStats{
								Requests:  r7,
								Tokens:    t7,
								CostMicro: c7,
							}
						}
					}
				}
			}
		}
	}

	return items, total, nil
}

func (s *Server) handleListSub2Accounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	page := parsePositiveInt(q.Get("page"), 1, 1, 10000)
	pageSize := parsePositiveInt(q.Get("page_size"), 20, 1, 200)

	clauses := make([]string, 0)
	args := make([]any, 0)
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	if search := strings.TrimSpace(q.Get("search")); search != "" {
		like := "%" + search + "%"
		p := addArg(like)
		clauses = append(clauses, fmt.Sprintf(`(a.name ILIKE %s OR a.email ILIKE %s OR a.identity ILIKE %s OR a.notes ILIKE %s OR CAST(a.id AS TEXT) = %s)`, p, p, p, p, addArg(search)))
	}
	if plat := strings.TrimSpace(q.Get("platform")); plat != "" {
		if prov, _, ok := normalizeSub2Platform(plat); ok {
			clauses = append(clauses, "a.provider = "+addArg(prov))
		} else {
			clauses = append(clauses, "a.provider = "+addArg(strings.ToLower(plat)))
		}
	}
	if accType := strings.ToLower(strings.TrimSpace(q.Get("type"))); accType != "" {
		clauses = append(clauses, "a.account_type = "+addArg(accType))
	}
	switch strings.ToLower(strings.TrimSpace(q.Get("status"))) {
	case "active":
		clauses = append(clauses, `a.enabled AND a.last_error = '' AND (a.cooldown_until IS NULL OR a.cooldown_until <= now()) AND (a.expires_at > now() OR a.refreshable)`)
	case "inactive", "disabled":
		clauses = append(clauses, `NOT a.enabled`)
	case "error":
		clauses = append(clauses, `a.enabled AND a.last_error <> ''`)
	case "rate_limited", "cooldown":
		clauses = append(clauses, `a.enabled AND a.cooldown_until > now()`)
	case "expired":
		clauses = append(clauses, `a.enabled AND a.expires_at <= now() AND NOT a.refreshable`)
	case "unschedulable", "paused":
		clauses = append(clauses, `a.enabled AND NOT a.schedulable`)
	}
	if grp := strings.TrimSpace(q.Get("group")); grp != "" {
		if grp == "ungrouped" {
			clauses = append(clauses, `NOT EXISTS (SELECT 1 FROM subscription_group_members m WHERE m.account_id = a.id)`)
		} else if gid, err := strconv.ParseInt(grp, 10, 64); err == nil && gid > 0 {
			clauses = append(clauses, fmt.Sprintf(`EXISTS (SELECT 1 FROM subscription_group_members m WHERE m.account_id = a.id AND m.group_id = %s)`, addArg(gid)))
		}
	}
	if prx := strings.TrimSpace(q.Get("proxy_id")); prx != "" {
		if prx == "none" {
			clauses = append(clauses, `a.proxy_id IS NULL`)
		} else if pid, err := strconv.ParseInt(prx, 10, 64); err == nil && pid > 0 {
			clauses = append(clauses, "a.proxy_id = "+addArg(pid))
		}
	}

	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = "WHERE " + strings.Join(clauses, " AND ")
	}

	orderDir := "ASC"
	if strings.EqualFold(strings.TrimSpace(q.Get("sort_order")), "desc") {
		orderDir = "DESC"
	}
	var orderSQL string
	switch strings.ToLower(strings.TrimSpace(q.Get("sort_by"))) {
	case "id":
		orderSQL = "a.id " + orderDir
	case "priority":
		orderSQL = "a.priority " + orderDir + ", a.id DESC"
	case "schedulable":
		orderSQL = "a.schedulable " + orderDir + ", a.id DESC"
	case "rate_multiplier":
		orderSQL = "a.rate_multiplier " + orderDir + ", a.id DESC"
	case "last_used_at":
		orderSQL = "a.last_used_at " + orderDir + " NULLS LAST, a.id DESC"
	case "created_at":
		orderSQL = "a.created_at " + orderDir + ", a.id DESC"
	case "expires_at":
		orderSQL = "a.expires_at " + orderDir + ", a.id DESC"
	case "status":
		orderSQL = "a.enabled " + orderDir + ", a.cooldown_until " + orderDir + " NULLS LAST, a.id DESC"
	case "name":
		orderSQL = "COALESCE(NULLIF(a.name, ''), NULLIF(a.email, ''), a.identity) " + orderDir + ", a.id DESC"
	default:
		orderSQL = "a.priority ASC, a.id DESC"
	}

	items, total, err := s.loadSub2Accounts(r.Context(), whereSQL, args, orderSQL, pageSize, (page-1)*pageSize)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号列表失败")
		return
	}
	pages := int((total + int64(pageSize) - 1) / int64(pageSize))
	if pages == 0 {
		pages = 1
	}
	writeJSON(w, 200, map[string]any{
		"items":     items,
		"data":      items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"pages":     pages,
	})
}

func (s *Server) handleGetSub2Account(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	items, _, err := s.loadSub2Accounts(r.Context(), "WHERE a.id = $1", []any{id}, "a.id DESC", 1, 0)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号详情失败")
		return
	}
	if len(items) == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	writeJSON(w, 200, items[0])
}

type sub2AccountUpdateReq struct {
	Name              *string  `json:"name"`
	Notes             *string  `json:"notes"`
	Status            *string  `json:"status"`
	Enabled           *bool    `json:"enabled"`
	Schedulable       *bool    `json:"schedulable"`
	Priority          *int     `json:"priority"`
	Concurrency       *int     `json:"concurrency"`
	RateMultiplier    *float64 `json:"rate_multiplier"`
	ProxyID           *int64   `json:"proxy_id"`
	GroupIDs          []int64  `json:"group_ids"`
	SelectedModels    []string `json:"selected_models"`
	HasGroupIDs       bool     `json:"-"`
	HasSelectedModels bool     `json:"-"`
}

func (s *Server) handleUpdateSub2Account(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxAdminBodyBytes+1))
	if err != nil || int64(len(raw)) > maxAdminBodyBytes {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求体无效")
		return
	}
	var rawMap map[string]json.RawMessage
	if json.Unmarshal(raw, &rawMap) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "JSON 格式无效")
		return
	}
	var req sub2AccountUpdateReq
	if json.Unmarshal(raw, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "账号更新字段格式无效")
		return
	}
	_, req.HasGroupIDs = rawMap["group_ids"]
	_, req.HasSelectedModels = rawMap["selected_models"]
	_, hasProxyID := rawMap["proxy_id"]

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "开启事务失败")
		return
	}
	defer tx.Rollback(r.Context())

	var provider string
	err = tx.QueryRow(r.Context(), `SELECT provider FROM subscription_accounts WHERE id=$1 FOR UPDATE`, id).Scan(&provider)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号失败")
		return
	}

	sets := make([]string, 0)
	args := []any{id}
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}

	if req.Name != nil {
		n := strings.TrimSpace(*req.Name)
		if len(n) > 128 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "账号名称不能超过 128 字符")
			return
		}
		sets = append(sets, "name = "+addArg(n))
	}
	if req.Notes != nil {
		notes := strings.TrimSpace(*req.Notes)
		if len(notes) > 1000 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "备注不能超过 1000 字符")
			return
		}
		sets = append(sets, "notes = "+addArg(notes))
	}
	if req.Enabled != nil {
		sets = append(sets, "enabled = "+addArg(*req.Enabled))
	} else if req.Status != nil {
		st := strings.ToLower(strings.TrimSpace(*req.Status))
		switch st {
		case "active":
			sets = append(sets, "enabled = TRUE, last_error = ''")
		case "inactive", "disabled":
			sets = append(sets, "enabled = FALSE")
		default:
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "status 仅支持 active 或 inactive")
			return
		}
	}
	if req.Schedulable != nil {
		sets = append(sets, "schedulable = "+addArg(*req.Schedulable))
	}
	if req.Priority != nil {
		if *req.Priority < 0 || *req.Priority > 10000 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "优先级须在 0 到 10000 之间")
			return
		}
		sets = append(sets, "priority = "+addArg(*req.Priority))
	}
	if req.Concurrency != nil {
		if *req.Concurrency < 1 || *req.Concurrency > 1000 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "并发上限须在 1 到 1000 之间")
			return
		}
		sets = append(sets, "concurrency = "+addArg(*req.Concurrency))
	}
	if req.RateMultiplier != nil {
		if math.IsNaN(*req.RateMultiplier) || math.IsInf(*req.RateMultiplier, 0) || *req.RateMultiplier < 0 || *req.RateMultiplier > 100 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "计费倍率须在 0 到 100 之间")
			return
		}
		sets = append(sets, "rate_multiplier = "+addArg(*req.RateMultiplier))
	}
	if hasProxyID {
		if req.ProxyID == nil || *req.ProxyID <= 0 {
			sets = append(sets, "proxy_id = NULL")
		} else {
			var exists bool
			if err := tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM outbound_proxies WHERE id=$1)`, *req.ProxyID).Scan(&exists); err != nil || !exists {
				writeAPIError(w, 400, "invalid_request_error", "bad_request", "所选出站代理不存在")
				return
			}
			sets = append(sets, "proxy_id = "+addArg(*req.ProxyID))
		}
	}

	if req.HasSelectedModels {
		cleaned := normalizeModelIDList(req.SelectedModels)
		encoded, _ := json.Marshal(cleaned)
		sets = append(sets, "selected_models = "+addArg(string(encoded))+"::jsonb")
	}

	if len(sets) > 0 {
		sets = append(sets, "updated_at = now()")
		if _, err := tx.Exec(r.Context(), `UPDATE subscription_accounts SET `+strings.Join(sets, ", ")+` WHERE id = $1`, args...); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "更新账号配置失败")
			return
		}
	}

	// Track old group memberships so removing an account from a group also resyncs that group's models.
	affectedGroups := make(map[int64]struct{})
	if req.HasGroupIDs || req.HasSelectedModels || req.Enabled != nil || req.Status != nil {
		if gRows, gErr := tx.Query(r.Context(), `SELECT group_id FROM subscription_group_members WHERE account_id=$1`, id); gErr == nil {
			for gRows.Next() {
				var gid int64
				if gRows.Scan(&gid) == nil {
					affectedGroups[gid] = struct{}{}
				}
			}
			gRows.Close()
		}
	}

	if req.HasGroupIDs {
		if err := syncAccountGroupMembers(r.Context(), tx, id, provider, req.GroupIDs, false); err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
			return
		}
		for _, gid := range req.GroupIDs {
			if gid > 0 {
				affectedGroups[gid] = struct{}{}
			}
		}
	}

	for gid := range affectedGroups {
		if err := s.store.syncGroupChannelsFromAccounts(r.Context(), tx, gid); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "同步分组模型路由失败")
			return
		}
	}

	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存账号配置失败")
		return
	}

	items, _, err := s.loadSub2Accounts(r.Context(), "WHERE a.id = $1", []any{id}, "a.id DESC", 1, 0)
	if err != nil || len(items) == 0 {
		writeJSON(w, 200, map[string]any{"id": id})
		return
	}
	writeJSON(w, 200, items[0])
}

func syncAccountGroupMembers(ctx context.Context, tx pgx.Tx, accountID int64, provider string, groupIDs []int64, appendOnly bool) error {
	if !appendOnly {
		if _, err := tx.Exec(ctx, `DELETE FROM subscription_group_members WHERE account_id = $1`, accountID); err != nil {
			return errors.New("更新账号分组失败")
		}
	}
	seen := make(map[int64]bool, len(groupIDs))
	for _, gid := range groupIDs {
		if gid <= 0 || seen[gid] {
			continue
		}
		seen[gid] = true
		var gProv string
		err := tx.QueryRow(ctx, `SELECT COALESCE(subscription_provider, '') FROM groups WHERE id=$1`, gid).Scan(&gProv)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("分组 #%d 不存在", gid)
		}
		if err != nil {
			return errors.New("校验分组失败")
		}
		if gProv != provider {
			return fmt.Errorf("分组 #%d 与当前账号平台不一致", gid)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO subscription_group_members (group_id, account_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, gid, accountID); err != nil {
			return errors.New("绑定账号分组失败")
		}
	}
	return nil
}

func deleteSub2AccountTx(ctx context.Context, tx pgx.Tx, accountID int64) (bool, error) {
	if _, err := tx.Exec(ctx, `UPDATE request_logs SET subscription_account_id = NULL WHERE subscription_account_id = $1`, accountID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE groups SET preferred_account_id = NULL WHERE preferred_account_id = $1`, accountID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM subscription_model_cooldowns WHERE account_id = $1`, accountID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM legacy_subscription_route_accounts WHERE account_id = $1`, accountID); err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM subscription_group_members WHERE account_id = $1`, accountID); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM subscription_accounts WHERE id = $1`, accountID)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Server) handleDeleteSub2Account(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "删除账号失败")
		return
	}
	defer tx.Rollback(r.Context())
	var affectedGroupIDs []int64
	if gRows, gErr := tx.Query(r.Context(), `SELECT group_id FROM subscription_group_members WHERE account_id=$1`, id); gErr == nil {
		for gRows.Next() {
			var gid int64
			if gRows.Scan(&gid) == nil {
				affectedGroupIDs = append(affectedGroupIDs, gid)
			}
		}
		gRows.Close()
	}
	deleted, err := deleteSub2AccountTx(r.Context(), tx, id)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "删除账号失败")
		return
	}
	if !deleted {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	for _, gid := range affectedGroupIDs {
		if err := s.store.syncGroupChannelsFromAccounts(r.Context(), tx, gid); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "同步分组模型路由失败")
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交删除失败")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id, "message": "账号已删除"})
}

func (s *Server) handleSetSub2AccountSchedulable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	var req struct {
		Schedulable *bool `json:"schedulable"`
	}
	if decodeJSON(r, 4096, &req) != nil || req.Schedulable == nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "缺少 schedulable 参数")
		return
	}
	tag, err := s.store.pool.Exec(r.Context(), `UPDATE subscription_accounts SET schedulable=$2, updated_at=now() WHERE id=$1`, id, *req.Schedulable)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "更新调度状态失败")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	items, _, err := s.loadSub2Accounts(r.Context(), "WHERE a.id = $1", []any{id}, "a.id DESC", 1, 0)
	if err == nil && len(items) > 0 {
		writeJSON(w, 200, items[0])
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "schedulable": *req.Schedulable})
}

func (s *Server) forceRefreshSubscription(ctx context.Context, accountID int64) (subscriptionCredential, error) {
	var provider, identity string
	var nonce, encrypted []byte
	var format int
	err := s.store.pool.QueryRow(ctx, `SELECT provider, identity, credential_nonce, credential_ciphertext, credential_format FROM subscription_accounts WHERE id=$1`, accountID).
		Scan(&provider, &identity, &nonce, &encrypted, &format)
	if errors.Is(err, pgx.ErrNoRows) {
		return subscriptionCredential{}, ErrNotFound
	}
	if err != nil {
		return subscriptionCredential{}, err
	}
	credential, err := s.store.openSubscriptionCredential(provider, identity, format, nonce, encrypted)
	if err != nil {
		return subscriptionCredential{}, err
	}
	if strings.TrimSpace(credential.RefreshToken) == "" {
		return subscriptionCredential{}, errors.New("该账号缺少 refresh_token，无法刷新令牌，请重新授权")
	}
	updated, err := s.exchangeSubscriptionRefresh(ctx, provider, credential)
	if err != nil {
		_, _ = s.store.pool.Exec(ctx, `UPDATE subscription_accounts SET last_error=$2, updated_at=now() WHERE id=$1`, accountID, "刷新令牌失败："+err.Error())
		return subscriptionCredential{}, err
	}
	newNonce, newCipher, err := s.store.sealSubscriptionCredential(provider, updated)
	if err != nil {
		return subscriptionCredential{}, err
	}
	email := strings.TrimSpace(updated.Email)
	planType := ""
	if provider == codexProtocol {
		claims := parseCodexJWTClaims(updated.AccessToken)
		idClaims := parseCodexJWTClaims(updated.IDToken)
		email = firstNonEmpty(email, idClaims.Email, claims.Email)
		planType = firstNonEmpty(idClaims.PlanType, claims.PlanType)
	}
	_, err = s.store.pool.Exec(ctx, `
UPDATE subscription_accounts
SET credential_nonce=$2,
    credential_ciphertext=$3,
    expires_at=$4,
    refreshable=$5,
    credential_format=1,
    email=CASE WHEN $6<>'' THEN $6 ELSE email END,
    plan_type=CASE WHEN $7<>'' THEN $7 ELSE plan_type END,
    last_error='',
    cooldown_until=NULL,
    updated_at=now()
WHERE id=$1`, accountID, newNonce, newCipher, time.Unix(updated.ExpiresAt, 0), updated.RefreshToken != "", email, planType)
	if err != nil {
		return subscriptionCredential{}, err
	}
	return updated, nil
}

func (s *Server) handleRefreshSub2Account(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	_, err = s.forceRefreshSubscription(ctx, id)
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 502, "upstream_error", "refresh_failed", "刷新令牌失败："+err.Error())
		return
	}
	items, _, err := s.loadSub2Accounts(r.Context(), "WHERE a.id = $1", []any{id}, "a.id DESC", 1, 0)
	if err == nil && len(items) > 0 {
		writeJSON(w, 200, items[0])
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "refreshed": true})
}

func (s *Server) handleRecoverSub2AccountState(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "恢复状态失败")
		return
	}
	defer tx.Rollback(r.Context())
	tag, err := tx.Exec(r.Context(), `UPDATE subscription_accounts SET enabled=TRUE, schedulable=TRUE, last_error='', cooldown_until=NULL, updated_at=now() WHERE id=$1`, id)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "恢复状态失败")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if _, err := tx.Exec(r.Context(), `DELETE FROM subscription_model_cooldowns WHERE account_id=$1`, id); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "清除模型冷却失败")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交状态恢复失败")
		return
	}
	items, _, err := s.loadSub2Accounts(r.Context(), "WHERE a.id = $1", []any{id}, "a.id DESC", 1, 0)
	if err == nil && len(items) > 0 {
		writeJSON(w, 200, items[0])
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "recovered": true})
}

func (s *Server) handleTestSub2Account(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	var req struct {
		ModelID string `json:"model_id"`
	}
	_ = decodeJSON(r, 4096, &req)
	var exists bool
	if err := s.store.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM subscription_accounts WHERE id=$1)`, id).Scan(&exists); err != nil || !exists {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()
	ok, elapsed, msg := s.runSub2AccountConnectionTest(ctx, id, strings.TrimSpace(req.ModelID))
	if ok {
		_, _ = s.store.pool.Exec(r.Context(), `UPDATE subscription_accounts SET last_error='', updated_at=now() WHERE id=$1`, id)
	}
	writeJSON(w, 200, map[string]any{
		"success":    ok,
		"latency_ms": elapsed,
		"message":    msg,
	})
}

func (s *Server) handleSub2AccountStats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	days := parsePositiveInt(r.URL.Query().Get("days"), 30, 1, 90)
	rows, err := s.store.pool.Query(r.Context(), `
SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
       virtual_model,
       count(*) AS requests,
       COALESCE(SUM(input_tokens), 0) AS input_tokens,
       COALESCE(SUM(output_tokens), 0) AS output_tokens,
       COALESCE(SUM(cost_micro), 0) AS cost_micro,
       COALESCE(SUM(COALESCE(elapsed_ms, 0)), 0) AS duration_ms,
       COUNT(elapsed_ms) AS timed_requests
FROM request_logs
WHERE subscription_account_id = $1
  AND created_at >= now() - ($2 * interval '1 day')
GROUP BY 1, 2
ORDER BY 1 DESC, 3 DESC`, id, days)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号统计失败")
		return
	}
	defer rows.Close()

	type statRow struct {
		Day           string `json:"day"`
		Model         string `json:"model"`
		Requests      int64  `json:"requests"`
		InputTokens   int64  `json:"inputTokens"`
		OutputTokens  int64  `json:"outputTokens"`
		CostMicro     int64  `json:"costMicro"`
		DurationMs    int64  `json:"durationMs"`
		TimedRequests int64  `json:"timedRequests"`
	}
	type dailyTrendPoint struct {
		Date      string `json:"date"`
		Requests  int64  `json:"requests"`
		Tokens    int64  `json:"tokens"`
		CostMicro int64  `json:"cost_micro"`
	}
	type modelBreakdown struct {
		Model         string `json:"model"`
		Requests      int64  `json:"requests"`
		InputTokens   int64  `json:"input_tokens"`
		OutputTokens  int64  `json:"output_tokens"`
		TotalTokens   int64  `json:"total_tokens"`
		CostMicro     int64  `json:"cost_micro"`
		AvgDurationMs int64  `json:"avg_duration_ms"`
	}

	list := make([]statRow, 0)
	dayMap := make(map[string]*dailyTrendPoint)
	modelMap := make(map[string]*struct {
		item          modelBreakdown
		durationSum   int64
		timedRequests int64
	})
	var totalReqs, totalIn, totalOut, totalCost int64
	for rows.Next() {
		var row statRow
		if err := rows.Scan(&row.Day, &row.Model, &row.Requests, &row.InputTokens, &row.OutputTokens, &row.CostMicro, &row.DurationMs, &row.TimedRequests); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "解析账号统计失败")
			return
		}
		totalReqs += row.Requests
		totalIn += row.InputTokens
		totalOut += row.OutputTokens
		totalCost += row.CostMicro
		list = append(list, row)

		dp, ok := dayMap[row.Day]
		if !ok {
			dp = &dailyTrendPoint{Date: row.Day}
			dayMap[row.Day] = dp
		}
		dp.Requests += row.Requests
		dp.Tokens += row.InputTokens + row.OutputTokens
		dp.CostMicro += row.CostMicro

		mp, ok := modelMap[row.Model]
		if !ok {
			mp = &struct {
				item          modelBreakdown
				durationSum   int64
				timedRequests int64
			}{item: modelBreakdown{Model: row.Model}}
			modelMap[row.Model] = mp
		}
		mp.item.Requests += row.Requests
		mp.item.InputTokens += row.InputTokens
		mp.item.OutputTokens += row.OutputTokens
		mp.item.TotalTokens += row.InputTokens + row.OutputTokens
		mp.item.CostMicro += row.CostMicro
		mp.durationSum += row.DurationMs
		mp.timedRequests += row.TimedRequests
	}

	nowUTC := time.Now().UTC()
	todayStr := nowUTC.Format("2006-01-02")
	dailyTrend := make([]dailyTrendPoint, 0, days)
	var actualDaysUsed int64
	var todayReqs, todayTokens, todayCost int64
	var peakCostDay, peakReqsDay dailyTrendPoint
	for i := days - 1; i >= 0; i-- {
		d := nowUTC.AddDate(0, 0, -i).Format("2006-01-02")
		pt := dailyTrendPoint{Date: d}
		if existing, ok := dayMap[d]; ok {
			pt = *existing
			if pt.Requests > 0 {
				actualDaysUsed++
			}
			if pt.CostMicro > peakCostDay.CostMicro {
				peakCostDay = pt
			}
			if pt.Requests > peakReqsDay.Requests {
				peakReqsDay = pt
			}
			if d == todayStr {
				todayReqs = pt.Requests
				todayTokens = pt.Tokens
				todayCost = pt.CostMicro
			}
		}
		dailyTrend = append(dailyTrend, pt)
	}
	var avgDailyCost, avgDailyReqs int64
	if actualDaysUsed > 0 {
		avgDailyCost = totalCost / actualDaysUsed
		avgDailyReqs = totalReqs / actualDaysUsed
	}

	modelsList := make([]modelBreakdown, 0, len(modelMap))
	for _, mp := range modelMap {
		if mp.timedRequests > 0 {
			mp.item.AvgDurationMs = mp.durationSum / mp.timedRequests
		}
		modelsList = append(modelsList, mp.item)
	}
	// Sort models by cost desc then requests desc
	for i := 0; i < len(modelsList); i++ {
		for j := i + 1; j < len(modelsList); j++ {
			if modelsList[j].CostMicro > modelsList[i].CostMicro || (modelsList[j].CostMicro == modelsList[i].CostMicro && modelsList[j].Requests > modelsList[i].Requests) {
				modelsList[i], modelsList[j] = modelsList[j], modelsList[i]
			}
		}
	}

	writeJSON(w, 200, map[string]any{
		"today": todayStr,
		"summary": map[string]any{
			"requests":             totalReqs,
			"input_tokens":         totalIn,
			"output_tokens":        totalOut,
			"total_tokens":         totalIn + totalOut,
			"cost_micro":           totalCost,
			"actual_days_used":     actualDaysUsed,
			"avg_daily_cost_micro": avgDailyCost,
			"avg_daily_requests":   avgDailyReqs,
			"today_requests":       todayReqs,
			"today_tokens":         todayTokens,
			"today_cost_micro":     todayCost,
			"peak_cost_day":        peakCostDay,
			"peak_requests_day":    peakReqsDay,
		},
		"daily_trend": dailyTrend,
		"models":      modelsList,
		"rows":        list,
	})
}

func (s *Server) handleBulkUpdateSub2Accounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		AccountIDs     []int64  `json:"account_ids"`
		Schedulable    *bool    `json:"schedulable"`
		Status         *string  `json:"status"`
		Enabled        *bool    `json:"enabled"`
		Priority       *int     `json:"priority"`
		Concurrency    *int     `json:"concurrency"`
		RateMultiplier *float64 `json:"rate_multiplier"`
		ProxyID        *int64   `json:"proxy_id"`
		ClearProxy     bool     `json:"clear_proxy"`
		GroupIDs       []int64  `json:"group_ids"`
		UpdateGroups   bool     `json:"update_groups"`
		GroupMode      string   `json:"group_mode"` // "replace" | "add"
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil || len(req.AccountIDs) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请至少选择一个账号")
		return
	}
	if len(req.AccountIDs) > 500 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "单次批量更新最多 500 个账号")
		return
	}
	if req.Priority != nil && (*req.Priority < 0 || *req.Priority > 10000) {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "优先级须在 0 到 10000 之间")
		return
	}
	if req.Concurrency != nil && (*req.Concurrency < 1 || *req.Concurrency > 1000) {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "并发上限须在 1 到 1000 之间")
		return
	}
	if req.RateMultiplier != nil && (math.IsNaN(*req.RateMultiplier) || math.IsInf(*req.RateMultiplier, 0) || *req.RateMultiplier < 0 || *req.RateMultiplier > 100) {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "计费倍率须在 0 到 100 之间")
		return
	}
	if req.ProxyID != nil && *req.ProxyID > 0 {
		var exists bool
		if err := s.store.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM outbound_proxies WHERE id=$1)`, *req.ProxyID).Scan(&exists); err != nil || !exists {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "所选出站代理不存在")
			return
		}
	}

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "批量更新失败")
		return
	}
	defer tx.Rollback(r.Context())

	var succeeded, failed int
	details := make([]map[string]any, 0, len(req.AccountIDs))
	for _, id := range req.AccountIDs {
		var provider string
		if err := tx.QueryRow(r.Context(), `SELECT provider FROM subscription_accounts WHERE id=$1`, id).Scan(&provider); err != nil {
			failed++
			details = append(details, map[string]any{"account_id": id, "success": false, "error": "账号不存在"})
			continue
		}
		sets := make([]string, 0)
		args := []any{id}
		addArg := func(v any) string {
			args = append(args, v)
			return fmt.Sprintf("$%d", len(args))
		}
		if req.Schedulable != nil {
			sets = append(sets, "schedulable = "+addArg(*req.Schedulable))
		}
		if req.Enabled != nil {
			sets = append(sets, "enabled = "+addArg(*req.Enabled))
		} else if req.Status != nil {
			st := strings.ToLower(strings.TrimSpace(*req.Status))
			if st == "active" {
				sets = append(sets, "enabled = TRUE, last_error = ''")
			} else if st == "inactive" || st == "disabled" {
				sets = append(sets, "enabled = FALSE")
			}
		}
		if req.Priority != nil {
			sets = append(sets, "priority = "+addArg(*req.Priority))
		}
		if req.Concurrency != nil {
			sets = append(sets, "concurrency = "+addArg(*req.Concurrency))
		}
		if req.RateMultiplier != nil {
			sets = append(sets, "rate_multiplier = "+addArg(*req.RateMultiplier))
		}
		if req.ClearProxy {
			sets = append(sets, "proxy_id = NULL")
		} else if req.ProxyID != nil && *req.ProxyID > 0 {
			sets = append(sets, "proxy_id = "+addArg(*req.ProxyID))
		}
		if len(sets) > 0 {
			sets = append(sets, "updated_at = now()")
			if _, err := tx.Exec(r.Context(), `UPDATE subscription_accounts SET `+strings.Join(sets, ", ")+` WHERE id=$1`, args...); err != nil {
				failed++
				details = append(details, map[string]any{"account_id": id, "success": false, "error": err.Error()})
				continue
			}
		}
		if req.UpdateGroups {
			// Only bind matching-platform groups so mixed-platform bulk updates skip incompatible groups cleanly.
			compatible := make([]int64, 0, len(req.GroupIDs))
			for _, gid := range req.GroupIDs {
				var gProv string
				if tx.QueryRow(r.Context(), `SELECT COALESCE(subscription_provider, '') FROM groups WHERE id=$1`, gid).Scan(&gProv) == nil && gProv == provider {
					compatible = append(compatible, gid)
				}
			}
			if err := syncAccountGroupMembers(r.Context(), tx, id, provider, compatible, strings.EqualFold(req.GroupMode, "add")); err != nil {
				failed++
				details = append(details, map[string]any{"account_id": id, "success": false, "error": err.Error()})
				continue
			}
		}
		succeeded++
		details = append(details, map[string]any{"account_id": id, "success": true})
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交批量更新失败")
		return
	}
	writeJSON(w, 200, map[string]any{"success": succeeded, "failed": failed, "results": details})
}

func (s *Server) handleBulkActionSub2Accounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		AccountIDs []int64 `json:"account_ids"`
		Action     string  `json:"action"` // delete | reset_status | refresh_token | enable_schedulable | disable_schedulable | enable | disable
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil || len(req.AccountIDs) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请至少选择一个账号")
		return
	}
	if len(req.AccountIDs) > 500 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "单次批量操作最多 500 个账号")
		return
	}

	var succeeded, failed int
	details := make([]map[string]any, 0, len(req.AccountIDs))
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "delete":
		tx, err := s.store.pool.Begin(r.Context())
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "批量删除失败")
			return
		}
		defer tx.Rollback(r.Context())
		for _, id := range req.AccountIDs {
			ok, err := deleteSub2AccountTx(r.Context(), tx, id)
			if err != nil || !ok {
				failed++
				details = append(details, map[string]any{"account_id": id, "success": false, "error": "删除失败或账号不存在"})
			} else {
				succeeded++
				details = append(details, map[string]any{"account_id": id, "success": true})
			}
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "提交批量删除失败")
			return
		}
	case "reset_status":
		tx, err := s.store.pool.Begin(r.Context())
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "批量重置状态失败")
			return
		}
		defer tx.Rollback(r.Context())
		for _, id := range req.AccountIDs {
			tag, err := tx.Exec(r.Context(), `UPDATE subscription_accounts SET enabled=TRUE, schedulable=TRUE, last_error='', cooldown_until=NULL, updated_at=now() WHERE id=$1`, id)
			if err != nil || tag.RowsAffected() == 0 {
				failed++
				details = append(details, map[string]any{"account_id": id, "success": false, "error": "账号不存在"})
				continue
			}
			_, _ = tx.Exec(r.Context(), `DELETE FROM subscription_model_cooldowns WHERE account_id=$1`, id)
			succeeded++
			details = append(details, map[string]any{"account_id": id, "success": true})
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "提交状态重置失败")
			return
		}
	case "enable_schedulable", "disable_schedulable":
		sched := strings.ToLower(strings.TrimSpace(req.Action)) == "enable_schedulable"
		tag, err := s.store.pool.Exec(r.Context(), `UPDATE subscription_accounts SET schedulable=$2, updated_at=now() WHERE id = ANY($1)`, req.AccountIDs, sched)
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "更新调度状态失败")
			return
		}
		succeeded = int(tag.RowsAffected())
		failed = len(req.AccountIDs) - succeeded
	case "enable", "disable":
		en := strings.ToLower(strings.TrimSpace(req.Action)) == "enable"
		tag, err := s.store.pool.Exec(r.Context(), `UPDATE subscription_accounts SET enabled=$2, updated_at=now() WHERE id = ANY($1)`, req.AccountIDs, en)
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "更新启用状态失败")
			return
		}
		succeeded = int(tag.RowsAffected())
		failed = len(req.AccountIDs) - succeeded
	case "refresh_token":
		for _, id := range req.AccountIDs {
			ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
			_, err := s.forceRefreshSubscription(ctx, id)
			cancel()
			if err != nil {
				failed++
				details = append(details, map[string]any{"account_id": id, "success": false, "error": err.Error()})
			} else {
				succeeded++
				details = append(details, map[string]any{"account_id": id, "success": true})
			}
		}
	case "refresh_usage":
		for _, id := range req.AccountIDs {
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			_, err := s.refreshCodexAccountUsage(ctx, id)
			cancel()
			if err != nil {
				failed++
				details = append(details, map[string]any{"account_id": id, "success": false, "error": err.Error()})
			} else {
				succeeded++
				details = append(details, map[string]any{"account_id": id, "success": true})
			}
		}
	default:
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "不支持的批量操作类型")
		return
	}
	writeJSON(w, 200, map[string]any{"success": succeeded, "failed": failed, "results": details})
}

func (s *Server) handleImportSub2AccountsData(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		RawJSON        string  `json:"raw_json"`
		Platform       string  `json:"platform"` // optional: openai / workbuddy
		GroupIDs       []int64 `json:"group_ids"`
		Replace        bool    `json:"replace"`
		ProxyID        *int64  `json:"proxy_id"`
		Concurrency    int     `json:"concurrency"`
		Priority       int     `json:"priority"`
		RateMultiplier float64 `json:"rate_multiplier"`
	}
	if decodeJSON(r, maxProxyBodyBytes, &req) != nil || strings.TrimSpace(req.RawJSON) == "" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请提供有效的 JSON 数据")
		return
	}

	provider := codexProtocol
	if p, _, ok := normalizeSub2Platform(req.Platform); ok {
		provider = p
	}

	var creds []subscriptionCredential
	var format string
	if provider == workBuddyProtocol {
		parsed, err := parseWorkBuddyImportJSON([]byte(req.RawJSON))
		if err != nil {
			writeAPIError(w, 400, "invalid_request_error", "invalid_import", err.Error())
			return
		}
		creds = parsed
		format = "workbuddy"
	} else {
		parsed, fmtName, err := ParseCodexImportJSON([]byte(req.RawJSON))
		if err != nil {
			// Try WorkBuddy JSON automatically if user didn't pick platform explicitly
			if strings.TrimSpace(req.Platform) == "" {
				if wb, wbErr := parseWorkBuddyImportJSON([]byte(req.RawJSON)); wbErr == nil {
					provider = workBuddyProtocol
					creds = wb
					format = "workbuddy"
				} else {
					writeAPIError(w, 400, "invalid_request_error", "invalid_import", err.Error())
					return
				}
			} else {
				writeAPIError(w, 400, "invalid_request_error", "invalid_import", err.Error())
				return
			}
		} else {
			creds = parsed
			format = fmtName
		}
	}

	// Ensure at least one default group if none provided for Codex, or allow ungrouped if user wants!
	groupIDs := req.GroupIDs
	if len(groupIDs) == 0 && provider == codexProtocol {
		if defID, err := s.store.ensureDefaultCodexPool(r.Context(), currentUser(r).ID); err == nil && defID > 0 {
			groupIDs = []int64{defID}
		}
	}

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "导入事务启动失败")
		return
	}
	defer tx.Rollback(r.Context())

	ids := make([]int64, 0, len(creds))
	for _, cred := range creds {
		if err := s.store.attachSubscriptionAccount(r.Context(), tx, 0, provider, cred, req.Replace); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "写入账号凭据失败")
			return
		}
		var accID int64
		if err := tx.QueryRow(r.Context(), `SELECT id FROM subscription_accounts WHERE provider=$1 AND identity=$2`, provider, cred.identity(provider)).Scan(&accID); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "读取导入账号失败")
			return
		}
		if req.Concurrency >= 1 && req.Concurrency <= 1000 {
			_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET concurrency=$2 WHERE id=$1`, accID, req.Concurrency)
		}
		if req.Priority >= 0 && req.Priority <= 10000 && req.Priority != 0 {
			_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET priority=$2 WHERE id=$1`, accID, req.Priority)
		}
		if req.RateMultiplier > 0 && req.RateMultiplier <= 100 {
			_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET rate_multiplier=$2 WHERE id=$1`, accID, req.RateMultiplier)
		}
		if req.ProxyID != nil && *req.ProxyID > 0 {
			_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET proxy_id=$2 WHERE id=$1`, accID, *req.ProxyID)
		}
		if len(groupIDs) > 0 {
			if err := syncAccountGroupMembers(r.Context(), tx, accID, provider, groupIDs, true); err != nil {
				writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
				return
			}
		}
		ids = append(ids, accID)
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交导入失败")
		return
	}
	writeJSON(w, 200, map[string]any{
		"imported": len(ids),
		"ids":      ids,
		"format":   format,
		"provider": provider,
		"platform": providerToSub2Platform(provider),
	})
}

func parseWorkBuddyImportJSON(raw []byte) ([]subscriptionCredential, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(raw), "\uFEFF"))
	if trimmed == "" {
		return nil, errors.New("空的 WorkBuddy JSON")
	}
	var root any
	if err := json.Unmarshal([]byte(trimmed), &root); err != nil {
		return nil, fmt.Errorf("JSON 格式无效: %w", err)
	}
	var entries []map[string]any
	switch v := root.(type) {
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				entries = append(entries, m)
			}
		}
	case map[string]any:
		entries = append(entries, v)
	default:
		return nil, errors.New("不支持的 WorkBuddy JSON 结构")
	}
	out := make([]subscriptionCredential, 0, len(entries))
	now := time.Now()
	for i, item := range entries {
		access := firstNonEmpty(mapString(item, "access_token"), mapString(item, "accessToken"))
		refresh := firstNonEmpty(mapString(item, "refresh_token"), mapString(item, "refreshToken"))
		uid := firstNonEmpty(mapString(item, "uid"), mapString(item, "userId"), mapString(item, "user_id"))
		realm := strings.ToLower(firstNonEmpty(mapString(item, "realm"), "cn"))
		if realm != "cn" && realm != "global" {
			realm = "cn"
		}
		exp := mapUnixTime(item["expires_at"])
		if exp <= 0 {
			exp = mapUnixTime(item["expiresAt"])
		}
		if exp <= 0 {
			exp = now.Add(24 * time.Hour).Unix()
		}
		cred := subscriptionCredential{
			AccessToken:  access,
			RefreshToken: refresh,
			UID:          uid,
			Realm:        realm,
			EnterpriseID: firstNonEmpty(mapString(item, "enterpriseId"), mapString(item, "enterprise_id")),
			Domain:       mapString(item, "domain"),
			DeviceToken:  firstNonEmpty(mapString(item, "device_token"), mapString(item, "deviceToken")),
			ExpiresAt:    exp,
		}
		if !cred.valid(workBuddyProtocol, now) && (cred.RefreshToken == "" || !credentialCanRefresh(cred, workBuddyProtocol, now)) {
			return nil, fmt.Errorf("第 %d 个 WorkBuddy 账号缺少有效 access_token / uid", i+1)
		}
		out = append(out, cred)
	}
	if len(out) == 0 {
		return nil, errors.New("未找到可导入的 WorkBuddy 账号")
	}
	return out, nil
}

// Standalone OAuth start/confirm for AccountsView (create new account or re-authorize existing account).
func (s *Server) handleStartSub2AccountOAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Platform  string `json:"platform"`   // openai | workbuddy
		Realm     string `json:"realm"`      // cn | global (WorkBuddy)
		AccountID int64  `json:"account_id"` // optional: for re-auth
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效")
		return
	}
	provider := codexProtocol
	if req.AccountID > 0 {
		var dbProv, dbIdentity string
		err := s.store.pool.QueryRow(r.Context(), `SELECT provider, identity FROM subscription_accounts WHERE id=$1`, req.AccountID).Scan(&dbProv, &dbIdentity)
		if errors.Is(err, pgx.ErrNoRows) {
			writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
			return
		}
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "读取账号失败")
			return
		}
		provider = dbProv
		if provider == workBuddyProtocol && req.Realm == "" {
			if parts := strings.SplitN(dbIdentity, ":", 2); len(parts) == 2 && (parts[0] == "cn" || parts[0] == "global") {
				req.Realm = parts[0]
			}
		}
	} else {
		p, _, ok := normalizeSub2Platform(req.Platform)
		if !ok {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "不支持的平台，请选择 openai 或 workbuddy")
			return
		}
		provider = p
	}

	state, err := randomHex(32)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "生成授权状态失败")
		return
	}
	// Encode target accountID as negative groupID when re-authorizing, or 0 for new account.
	pending := pendingSubscriptionAuthorization{
		groupID:  -req.AccountID,
		ownerID:  currentUser(r).ID,
		provider: provider,
		expires:  time.Now().Add(10 * time.Minute),
	}
	var loginURL string
	if provider == codexProtocol {
		pending.verifier, err = randomHex(32)
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "生成 PKCE 校验码失败")
			return
		}
		digest := sha256.Sum256([]byte(pending.verifier))
		params := url.Values{
			"client_id":                  {codexOAuthClient},
			"response_type":              {"code"},
			"scope":                      {"openid profile email offline_access"},
			"redirect_uri":               {codexCallbackURL},
			"state":                      {state},
			"code_challenge_method":      {"S256"},
			"code_challenge":             {base64.RawURLEncoding.EncodeToString(digest[:])},
			"id_token_add_organizations": {"true"},
			"codex_cli_simplified_flow":  {"true"},
		}
		loginURL = codexAuthorizeURL + "?" + params.Encode()
	} else {
		if req.Realm != "cn" && req.Realm != "global" {
			req.Realm = "cn"
		}
		pending.realm = req.Realm
		var data struct {
			URL   string `json:"authUrl"`
			State string `json:"state"`
		}
		if err := s.workOAuth(r.Context(), pending.realm, http.MethodPost, "/v2/plugin/auth/state?platform=CLI", "", &data); err != nil {
			writeAPIError(w, 502, "upstream_error", "authorization_unavailable", "WorkBuddy 授权服务暂不可用")
			return
		}
		loginURL, pending.upstreamState = data.URL, data.State
	}
	if !s.subscriptionAuth.add(state, pending) {
		writeAPIError(w, 503, "server_error", "authorization_busy", "待处理授权过多，请稍后重试")
		return
	}
	writeJSON(w, 200, map[string]any{"url": loginURL, "state": state, "provider": provider, "platform": providerToSub2Platform(provider)})
}

func (s *Server) handleConfirmSub2AccountOAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		State          string  `json:"state"`
		Callback       string  `json:"callback"`
		AccountID      int64   `json:"account_id"`
		Name           string  `json:"name"`
		Notes          string  `json:"notes"`
		ProxyID        *int64  `json:"proxy_id"`
		Concurrency    int     `json:"concurrency"`
		Priority       int     `json:"priority"`
		RateMultiplier float64 `json:"rate_multiplier"`
		GroupIDs       []int64 `json:"group_ids"`
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil || len(req.State) != 64 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "授权参数无效")
		return
	}
	pending, ok := s.subscriptionAuth.acquire(req.State, -req.AccountID, currentUser(r).ID)
	if !ok {
		writeAPIError(w, 400, "invalid_request_error", "invalid_state", "授权会话已过期或无效，请重新生成链接")
		return
	}
	retry := false
	defer func() { s.subscriptionAuth.finish(req.State, retry) }()

	var cred subscriptionCredential
	var err error
	if pending.provider == codexProtocol {
		code, cErr := parseSub2CodexCallbackOrCode(req.Callback, req.State)
		if cErr != nil {
			retry = true
			writeAPIError(w, 400, "invalid_request_error", "invalid_callback", "回调地址或授权码无效，请粘贴完整的 http://localhost:1455/auth/callback?code=... 链接或 code 值")
			return
		}
		cred, err = s.finishCodexOAuth(r.Context(), code, pending.verifier)
		if err != nil {
			writeAPIError(w, 502, "upstream_error", "authorization_failed", "Codex OAuth 换取令牌失败")
			return
		}
	} else {
		cred, err = s.finishWorkOAuth(r.Context(), pending)
		if errors.Is(err, errOAuthIncomplete) {
			retry = true
			writeAPIError(w, 409, "invalid_request_error", "authorization_incomplete", "请先在浏览器完成 WorkBuddy 登录，再点击确认")
			return
		}
		if err != nil {
			retry = true
			writeAPIError(w, 502, "upstream_error", "authorization_failed", "WorkBuddy 授权失败")
			return
		}
	}
	if !cred.valid(pending.provider, time.Now()) {
		writeAPIError(w, 502, "upstream_error", "authorization_failed", "上游返回凭据无效")
		return
	}

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存账号失败")
		return
	}
	defer tx.Rollback(r.Context())

	if err := s.store.attachSubscriptionAccount(r.Context(), tx, 0, pending.provider, cred, true); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存账号凭据失败")
		return
	}
	var accID int64
	if err := tx.QueryRow(r.Context(), `SELECT id FROM subscription_accounts WHERE provider=$1 AND identity=$2`, pending.provider, cred.identity(pending.provider)).Scan(&accID); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "查询账号失败")
		return
	}
	if name := strings.TrimSpace(req.Name); name != "" {
		_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET name=$2 WHERE id=$1`, accID, name)
	}
	if notes := strings.TrimSpace(req.Notes); notes != "" {
		_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET notes=$2 WHERE id=$1`, accID, notes)
	}
	if req.Concurrency >= 1 && req.Concurrency <= 1000 {
		_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET concurrency=$2 WHERE id=$1`, accID, req.Concurrency)
	}
	if req.Priority > 0 && req.Priority <= 10000 {
		_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET priority=$2 WHERE id=$1`, accID, req.Priority)
	}
	if req.RateMultiplier > 0 && req.RateMultiplier <= 100 {
		_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET rate_multiplier=$2 WHERE id=$1`, accID, req.RateMultiplier)
	}
	if req.ProxyID != nil && *req.ProxyID > 0 {
		_, _ = tx.Exec(r.Context(), `UPDATE subscription_accounts SET proxy_id=$2 WHERE id=$1`, accID, *req.ProxyID)
	}
	if len(req.GroupIDs) > 0 {
		if err := syncAccountGroupMembers(r.Context(), tx, accID, pending.provider, req.GroupIDs, true); err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交账号授权失败")
		return
	}
	items, _, err := s.loadSub2Accounts(r.Context(), "WHERE a.id = $1", []any{accID}, "a.id DESC", 1, 0)
	if err == nil && len(items) > 0 {
		writeJSON(w, 200, items[0])
		return
	}
	writeJSON(w, 200, map[string]any{"id": accID, "authorized": true})
}

// parseSub2CodexCallbackOrCode accepts either a full http://localhost:1455/auth/callback?code=...&state=...
// URL (or 127.0.0.1) or a raw authorization code pasted by the user, matching Sub2API's 3-step OAuth dialog.
func parseSub2CodexCallbackOrCode(rawInput, expectedState string) (string, error) {
	trimmed := strings.TrimSpace(rawInput)
	if trimmed == "" || len(trimmed) > 8192 {
		return "", ErrUnauthorized
	}
	if strings.Contains(trimmed, "://") || strings.Contains(trimmed, "code=") {
		u, err := url.Parse(trimmed)
		if err != nil {
			return "", ErrUnauthorized
		}
		q := u.Query()
		if q.Has("error") {
			return "", ErrUnauthorized
		}
		if st := q.Get("state"); st != "" && st != expectedState {
			return "", ErrUnauthorized
		}
		code := strings.TrimSpace(q.Get("code"))
		if code == "" {
			return "", ErrUnauthorized
		}
		return code, nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n?#") {
		return "", ErrUnauthorized
	}
	return trimmed, nil
}

func parsePositiveInt(raw string, fallback, minVal, maxVal int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return fallback
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}
