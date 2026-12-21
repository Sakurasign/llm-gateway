package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

type sub2GroupModelMapping struct {
	Model         string `json:"model"`
	UpstreamModel string `json:"upstreamModel"`
}

type sub2GroupItem struct {
	ID                      int64                   `json:"id"`
	Name                    string                  `json:"name"`
	Description             string                  `json:"description"`
	Platform                string                  `json:"platform"`
	Provider                string                  `json:"provider"`
	Status                  string                  `json:"status"`
	Enabled                 bool                    `json:"enabled"`
	RateMultiplier          float64                 `json:"rate_multiplier"`
	IsExclusive             bool                    `json:"is_exclusive"`
	SortOrder               int                     `json:"sort_order"`
	RoutingMode             string                  `json:"routing_mode"`
	AccountCount            int64                   `json:"account_count"`
	ActiveAccountCount      int64                   `json:"active_account_count"`
	RateLimitedAccountCount int64                   `json:"rate_limited_account_count"`
	ConcurrencyUsed         int                     `json:"concurrency_used"`
	ConcurrencyMax          int                     `json:"concurrency_max"`
	KeyCount                int64                   `json:"key_count"`
	TodayCostMicro          int64                   `json:"today_cost_micro"`
	YesterdayCostMicro      int64                   `json:"yesterday_cost_micro"`
	TotalCostMicro          int64                   `json:"total_cost_micro"`
	AccountIDs              []int64                 `json:"account_ids"`
	ModelsFromAccounts      bool                    `json:"models_from_accounts"`
	Models                  []sub2GroupModelMapping `json:"models"`
}

func (s *Store) defaultModelsForProvider(provider string) []sub2GroupModelMapping {
	if provider == workBuddyProtocol {
		return []sub2GroupModelMapping{
			{Model: "workbuddy-auto", UpstreamModel: "cn:auto"},
			{Model: "deepseek-v4.1-flash", UpstreamModel: "cn:deepseek-v4.1-flash"},
			{Model: "glm-5.3", UpstreamModel: "cn:glm-5.3"},
			{Model: "kimi-k3.1", UpstreamModel: "cn:kimi-k3-1"},
			{Model: "minimax-m3.1-flash", UpstreamModel: "cn:minimax-m3.1-flash"},
			{Model: "hy4flash", UpstreamModel: "cn:hy4flash-free"},
		}
	}
	candidates := []sub2GroupModelMapping{
		{Model: "gpt-5.4", UpstreamModel: "gpt-5.4"},
		{Model: "gpt-5.4-mini", UpstreamModel: "gpt-5.4-mini"},
		{Model: "gpt-5.4-nano", UpstreamModel: "gpt-5.4-nano"},
		{Model: "gpt-5.4-pro", UpstreamModel: "gpt-5.4-pro"},
		{Model: "gpt-5.4-codex", UpstreamModel: "gpt-5.4-codex"},
		{Model: "gpt-5.3", UpstreamModel: "gpt-5.3"},
		{Model: "gpt-5.3-codex", UpstreamModel: "gpt-5.3-codex"},
		{Model: "gpt-5.3-codex-spark", UpstreamModel: "gpt-5.3-codex-spark"},
		{Model: "gpt-5.2", UpstreamModel: "gpt-5.2"},
		{Model: "gpt-5.2-codex", UpstreamModel: "gpt-5.2-codex"},
		{Model: "gpt-5.2-pro", UpstreamModel: "gpt-5.2-pro"},
		{Model: "gpt-5.1", UpstreamModel: "gpt-5.1"},
		{Model: "gpt-5.1-codex-max", UpstreamModel: "gpt-5.1-codex-max"},
		{Model: "gpt-5.1-codex", UpstreamModel: "gpt-5.1-codex"},
		{Model: "gpt-5.1-codex-mini", UpstreamModel: "gpt-5.1-codex-mini"},
		{Model: "gpt-5", UpstreamModel: "gpt-5"},
		{Model: "gpt-5-mini", UpstreamModel: "gpt-5-mini"},
		{Model: "gpt-5-nano", UpstreamModel: "gpt-5-nano"},
		{Model: "gpt-5-pro", UpstreamModel: "gpt-5-pro"},
		{Model: "gpt-5-codex", UpstreamModel: "gpt-5-codex"},
		{Model: "gpt-5-codex-mini", UpstreamModel: "gpt-5-codex-mini"},
		{Model: "codex-mini-latest", UpstreamModel: "codex-mini-latest"},
		{Model: "gpt-4.1", UpstreamModel: "gpt-4.1"},
		{Model: "gpt-4.1-mini", UpstreamModel: "gpt-4.1-mini"},
		{Model: "gpt-4.1-nano", UpstreamModel: "gpt-4.1-nano"},
		{Model: "gpt-4o", UpstreamModel: "gpt-4o"},
		{Model: "gpt-4o-mini", UpstreamModel: "gpt-4o-mini"},
		{Model: "chatgpt-4o-latest", UpstreamModel: "chatgpt-4o-latest"},
		{Model: "o3", UpstreamModel: "o3"},
		{Model: "o3-mini", UpstreamModel: "o3-mini"},
		{Model: "o4-mini", UpstreamModel: "o4-mini"},
	}
	out := make([]sub2GroupModelMapping, 0, len(candidates))
	for _, m := range candidates {
		if _, err := s.GetPricing(m.UpstreamModel); err == nil {
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		if _, err := s.GetPricing("gpt-4o-mini"); err == nil {
			out = append(out, sub2GroupModelMapping{Model: "gpt-4o-mini", UpstreamModel: "gpt-4o-mini"})
		}
	}
	return out
}

func (s *Server) loadSub2Groups(ctx context.Context, whereSQL string, args []any, orderSQL string, limit, offset int) ([]sub2GroupItem, int64, error) {
	baseWhere := "WHERE g.subscription_provider IS NOT NULL"
	if whereSQL != "" {
		baseWhere += " AND " + whereSQL
	}

	var total int64
	if err := s.store.pool.QueryRow(ctx, `SELECT count(*) FROM groups g `+baseWhere, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	limitClause := ""
	queryArgs := append([]any{}, args...)
	if limit > 0 {
		queryArgs = append(queryArgs, limit, offset)
		limitClause = fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(queryArgs)-1, len(queryArgs))
	}

	query := fmt.Sprintf(`
SELECT
  g.id,
  g.name,
  g.description,
  g.subscription_provider,
  g.subscription_enabled,
  g.rate_multiplier,
  g.is_exclusive,
  g.sort_order,
  g.routing_mode,
  (SELECT count(*) FROM subscription_group_members m WHERE m.group_id = g.id) AS account_count,
  (SELECT count(*) FROM subscription_group_members m JOIN subscription_accounts a ON a.id = m.account_id
    WHERE m.group_id = g.id AND a.enabled AND a.schedulable AND a.last_error = ''
      AND (a.cooldown_until IS NULL OR a.cooldown_until <= now())
      AND (a.expires_at > now() OR a.refreshable)) AS active_account_count,
  (SELECT count(*) FROM subscription_group_members m JOIN subscription_accounts a ON a.id = m.account_id
    WHERE m.group_id = g.id AND a.enabled AND a.cooldown_until > now()) AS rate_limited_account_count,
  COALESCE((SELECT SUM(a.concurrency) FROM subscription_group_members m JOIN subscription_accounts a ON a.id = m.account_id
    WHERE m.group_id = g.id AND a.enabled AND a.schedulable), 0) AS concurrency_max,
  (SELECT count(*) FROM api_keys k WHERE k.group_id = g.id AND NOT k.revoked) AS key_count,
  COALESCE((SELECT array_agg(m.account_id ORDER BY m.account_id) FROM subscription_group_members m WHERE m.group_id = g.id), '{}'::bigint[]) AS account_ids,
  EXISTS(SELECT 1 FROM subscription_group_members m JOIN subscription_accounts a ON a.id = m.account_id
    WHERE m.group_id = g.id AND a.enabled AND jsonb_array_length(a.selected_models) > 0) AS models_from_accounts,
  COALESCE((SELECT jsonb_agg(jsonb_build_object('model', c.virtual_model, 'upstreamModel', c.upstream_model) ORDER BY c.id)
    FROM channels c WHERE c.pool_group_id = g.id AND c.enabled), '[]'::jsonb) AS models
FROM groups g
%s
ORDER BY %s%s`, baseWhere, orderSQL, limitClause)

	rows, err := s.store.pool.Query(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	items := make([]sub2GroupItem, 0)
	ids := make([]int64, 0)
	for rows.Next() {
		var item sub2GroupItem
		var modelsRaw []byte
		if err := rows.Scan(
			&item.ID,
			&item.Name,
			&item.Description,
			&item.Provider,
			&item.Enabled,
			&item.RateMultiplier,
			&item.IsExclusive,
			&item.SortOrder,
			&item.RoutingMode,
			&item.AccountCount,
			&item.ActiveAccountCount,
			&item.RateLimitedAccountCount,
			&item.ConcurrencyMax,
			&item.KeyCount,
			&item.AccountIDs,
			&item.ModelsFromAccounts,
			&modelsRaw,
		); err != nil {
			return nil, 0, err
		}
		item.Platform = providerToSub2Platform(item.Provider)
		if item.Enabled {
			item.Status = "active"
		} else {
			item.Status = "inactive"
		}
		if item.RoutingMode == "" {
			item.RoutingMode = "ORDER"
		}
		if item.AccountIDs == nil {
			item.AccountIDs = make([]int64, 0)
		}
		for _, aid := range item.AccountIDs {
			item.ConcurrencyUsed += s.subscriptionLeases.currentInFlight(aid)
		}
		_ = json.Unmarshal(modelsRaw, &item.Models)
		if item.Models == nil {
			item.Models = make([]sub2GroupModelMapping, 0)
		}
		items = append(items, item)
		ids = append(ids, item.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	if len(ids) > 0 {
		idxByID := make(map[int64]int, len(ids))
		for i, id := range ids {
			idxByID[id] = i
		}
		uRows, err := s.store.pool.Query(ctx, `
SELECT c.pool_group_id,
       COALESCE(SUM(CASE WHEN l.created_at >= date_trunc('day', now()) THEN l.cost_micro ELSE 0 END), 0) AS today_cost,
       COALESCE(SUM(CASE WHEN l.created_at >= date_trunc('day', now()) - interval '1 day' AND l.created_at < date_trunc('day', now()) THEN l.cost_micro ELSE 0 END), 0) AS yesterday_cost,
       COALESCE(SUM(l.cost_micro), 0) AS total_cost
FROM request_logs l
JOIN channels c ON c.id = l.channel_id
WHERE c.pool_group_id = ANY($1)
GROUP BY c.pool_group_id`, ids)
		if err == nil {
			defer uRows.Close()
			for uRows.Next() {
				var gid, todayCost, yesterdayCost, totalCost int64
				if uRows.Scan(&gid, &todayCost, &yesterdayCost, &totalCost) == nil {
					if idx, ok := idxByID[gid]; ok {
						items[idx].TodayCostMicro = todayCost
						items[idx].YesterdayCostMicro = yesterdayCost
						items[idx].TotalCostMicro = totalCost
					}
				}
			}
		}
	}

	return items, total, nil
}

func (s *Server) handleListSub2Groups(w http.ResponseWriter, r *http.Request) {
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
		clauses = append(clauses, fmt.Sprintf(`(g.name ILIKE %s OR g.description ILIKE %s)`, p, p))
	}
	if plat := strings.TrimSpace(q.Get("platform")); plat != "" {
		if prov, _, ok := normalizeSub2Platform(plat); ok {
			clauses = append(clauses, "g.subscription_provider = "+addArg(prov))
		} else {
			clauses = append(clauses, "g.subscription_provider = "+addArg(strings.ToLower(plat)))
		}
	}
	switch strings.ToLower(strings.TrimSpace(q.Get("status"))) {
	case "active", "enabled":
		clauses = append(clauses, "g.subscription_enabled = TRUE")
	case "inactive", "disabled":
		clauses = append(clauses, "g.subscription_enabled = FALSE")
	}
	switch strings.ToLower(strings.TrimSpace(q.Get("is_exclusive"))) {
	case "true":
		clauses = append(clauses, "g.is_exclusive = TRUE")
	case "false":
		clauses = append(clauses, "g.is_exclusive = FALSE")
	}

	whereSQL := strings.Join(clauses, " AND ")

	orderDir := "ASC"
	if strings.EqualFold(strings.TrimSpace(q.Get("sort_order")), "desc") {
		orderDir = "DESC"
	}
	var orderSQL string
	switch strings.ToLower(strings.TrimSpace(q.Get("sort_by"))) {
	case "id":
		orderSQL = "g.id " + orderDir
	case "name":
		orderSQL = "g.name " + orderDir + ", g.id ASC"
	case "platform":
		orderSQL = "g.subscription_provider " + orderDir + ", g.sort_order ASC, g.id ASC"
	case "rate_multiplier":
		orderSQL = "g.rate_multiplier " + orderDir + ", g.id ASC"
	case "is_exclusive":
		orderSQL = "g.is_exclusive " + orderDir + ", g.id ASC"
	case "status":
		orderSQL = "g.subscription_enabled " + orderDir + ", g.id ASC"
	case "account_count":
		orderSQL = "account_count " + orderDir + ", g.id ASC"
	default:
		orderSQL = "g.sort_order " + orderDir + ", g.id ASC"
	}

	items, total, err := s.loadSub2Groups(r.Context(), whereSQL, args, orderSQL, pageSize, (page-1)*pageSize)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取分组列表失败")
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

func (s *Server) handleListAllSub2Groups(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	clauses := make([]string, 0)
	args := make([]any, 0)
	if q.Get("include_inactive") != "true" {
		clauses = append(clauses, "g.subscription_enabled = TRUE")
	}
	if plat := strings.TrimSpace(q.Get("platform")); plat != "" {
		if prov, _, ok := normalizeSub2Platform(plat); ok {
			args = append(args, prov)
			clauses = append(clauses, fmt.Sprintf("g.subscription_provider = $%d", len(args)))
		}
	}
	items, _, err := s.loadSub2Groups(r.Context(), strings.Join(clauses, " AND "), args, "g.sort_order ASC, g.id ASC", 0, 0)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取分组失败")
		return
	}
	writeJSON(w, 200, map[string]any{"data": items})
}

func (s *Server) handleCreateSub2Group(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Name                    string                  `json:"name"`
		Description             string                  `json:"description"`
		Platform                string                  `json:"platform"`
		Provider                string                  `json:"provider"`
		RateMultiplier          *float64                `json:"rate_multiplier"`
		IsExclusive             bool                    `json:"is_exclusive"`
		SortOrder               *int                    `json:"sort_order"`
		RoutingMode             string                  `json:"routing_mode"`
		Status                  string                  `json:"status"`
		Enabled                 *bool                   `json:"enabled"`
		AccountIDs              []int64                 `json:"account_ids"`
		CopyAccountsFromGroups  []int64                 `json:"copy_accounts_from_group_ids"`
		Models                  []sub2GroupModelMapping `json:"models"`
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求 JSON 格式无效")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 128 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "分组名称不能为空且不超过 128 字符")
		return
	}
	provider, _, ok := normalizeSub2Platform(firstNonEmpty(req.Platform, req.Provider))
	if !ok {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请选择有效平台（OpenAI 或 WorkBuddy）")
		return
	}
	rate := 1.0
	if req.RateMultiplier != nil {
		if math.IsNaN(*req.RateMultiplier) || math.IsInf(*req.RateMultiplier, 0) || *req.RateMultiplier <= 0 || *req.RateMultiplier > 100 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "倍率须大于 0 且不超过 100")
			return
		}
		rate = *req.RateMultiplier
	}
	sortOrder := 100
	if req.SortOrder != nil {
		if *req.SortOrder < 0 || *req.SortOrder > 10000 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "排序须在 0 到 10000 之间")
			return
		}
		sortOrder = *req.SortOrder
	}
	routingMode := strings.ToUpper(strings.TrimSpace(req.RoutingMode))
	if routingMode != "ORDER" && routingMode != "SMART" && routingMode != "ROTATE" {
		routingMode = "ORDER"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	} else if strings.EqualFold(strings.TrimSpace(req.Status), "inactive") {
		enabled = false
	}

	models := req.Models
	if len(models) == 0 {
		models = s.store.defaultModelsForProvider(provider)
	}
	if err := s.validateGroupModels(provider, models); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
		return
	}

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "创建分组失败")
		return
	}
	defer tx.Rollback(r.Context())

	var id int64
	err = tx.QueryRow(r.Context(), `
INSERT INTO groups (user_id, name, description, subscription_provider, subscription_enabled, rate_multiplier, is_exclusive, sort_order, routing_mode)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING id`,
		currentUser(r).ID, name, strings.TrimSpace(req.Description), provider, enabled, rate, req.IsExclusive, sortOrder, routingMode).Scan(&id)
	if isUniqueViolation(err) {
		writeAPIError(w, 409, "invalid_request_error", "conflict", "分组名称已存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "创建分组失败")
		return
	}

	for _, m := range models {
		if _, err := tx.Exec(r.Context(), `
INSERT INTO channels (name, protocol, base_url, api_key_nonce, api_key_ciphertext, virtual_model, upstream_model, pool_group_id)
VALUES ($1, $2, '', '\x'::bytea, '\x'::bytea, $3, $4, $5)`,
			name, provider, strings.TrimSpace(m.Model), strings.TrimSpace(m.UpstreamModel), id); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "保存分组模型映射失败")
			return
		}
	}

	if len(req.CopyAccountsFromGroups) > 0 {
		if _, err := tx.Exec(r.Context(), `
INSERT INTO subscription_group_members (group_id, account_id)
SELECT $1, m.account_id
FROM subscription_group_members m
JOIN subscription_accounts a ON a.id = m.account_id
WHERE m.group_id = ANY($2) AND a.provider = $3
ON CONFLICT DO NOTHING`, id, req.CopyAccountsFromGroups, provider); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "复制源分组账号失败")
			return
		}
	}
	if len(req.AccountIDs) > 0 {
		if err := syncGroupAccountMembers(r.Context(), tx, id, provider, req.AccountIDs, true); err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
			return
		}
	}
	if len(req.Models) == 0 && (len(req.AccountIDs) > 0 || len(req.CopyAccountsFromGroups) > 0) {
		if err := s.store.syncGroupChannelsFromAccounts(r.Context(), tx, id); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "同步分组模型路由失败")
			return
		}
	}
	if _, err := tx.Exec(r.Context(), `UPDATE config_revision SET version=version+1 WHERE singleton`); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "更新配置版本失败")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交分组失败")
		return
	}

	items, _, err := s.loadSub2Groups(r.Context(), "g.id = $1", []any{id}, "g.id ASC", 1, 0)
	if err == nil && len(items) > 0 {
		writeJSON(w, 201, items[0])
		return
	}
	writeJSON(w, 201, map[string]int64{"id": id})
}

func (s *Server) handleUpdateSub2Group(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的分组 ID")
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
	var req struct {
		Name           *string                 `json:"name"`
		Description    *string                 `json:"description"`
		RateMultiplier *float64                `json:"rate_multiplier"`
		IsExclusive    *bool                   `json:"is_exclusive"`
		SortOrder      *int                    `json:"sort_order"`
		RoutingMode    *string                 `json:"routing_mode"`
		Status         *string                 `json:"status"`
		Enabled        *bool                   `json:"enabled"`
		AccountIDs     []int64                 `json:"account_ids"`
		Models         []sub2GroupModelMapping `json:"models"`
	}
	if json.Unmarshal(raw, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "分组更新字段格式无效")
		return
	}
	_, hasAccountIDs := rawMap["account_ids"]
	_, hasModels := rawMap["models"]

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "更新分组失败")
		return
	}
	defer tx.Rollback(r.Context())

	var curName, provider string
	err = tx.QueryRow(r.Context(), `SELECT name, subscription_provider FROM groups WHERE id=$1 AND subscription_provider IS NOT NULL FOR UPDATE`, id).Scan(&curName, &provider)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "分组不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取分组失败")
		return
	}

	sets := make([]string, 0)
	args := []any{id}
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	nextName := curName
	if req.Name != nil {
		n := strings.TrimSpace(*req.Name)
		if n == "" || len(n) > 128 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "分组名称不能为空且不超过 128 字符")
			return
		}
		nextName = n
		sets = append(sets, "name = "+addArg(n))
	}
	if req.Description != nil {
		sets = append(sets, "description = "+addArg(strings.TrimSpace(*req.Description)))
	}
	if req.RateMultiplier != nil {
		if math.IsNaN(*req.RateMultiplier) || math.IsInf(*req.RateMultiplier, 0) || *req.RateMultiplier <= 0 || *req.RateMultiplier > 100 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "倍率须大于 0 且不超过 100")
			return
		}
		sets = append(sets, "rate_multiplier = "+addArg(*req.RateMultiplier))
	}
	if req.IsExclusive != nil {
		sets = append(sets, "is_exclusive = "+addArg(*req.IsExclusive))
	}
	if req.SortOrder != nil {
		if *req.SortOrder < 0 || *req.SortOrder > 10000 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "排序须在 0 到 10000 之间")
			return
		}
		sets = append(sets, "sort_order = "+addArg(*req.SortOrder))
	}
	if req.RoutingMode != nil {
		rm := strings.ToUpper(strings.TrimSpace(*req.RoutingMode))
		if rm != "ORDER" && rm != "SMART" && rm != "ROTATE" {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "调度策略仅支持 ORDER / SMART / ROTATE")
			return
		}
		sets = append(sets, "routing_mode = "+addArg(rm))
	}
	if req.Enabled != nil {
		sets = append(sets, "subscription_enabled = "+addArg(*req.Enabled))
	} else if req.Status != nil {
		st := strings.ToLower(strings.TrimSpace(*req.Status))
		if st == "active" {
			sets = append(sets, "subscription_enabled = TRUE")
		} else if st == "inactive" {
			sets = append(sets, "subscription_enabled = FALSE")
		} else {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "状态仅支持 active 或 inactive")
			return
		}
	}

	if len(sets) > 0 {
		sets = append(sets, "updated_at = now()")
		if _, err := tx.Exec(r.Context(), `UPDATE groups SET `+strings.Join(sets, ", ")+` WHERE id=$1`, args...); err != nil {
			if isUniqueViolation(err) {
				writeAPIError(w, 409, "invalid_request_error", "conflict", "分组名称已存在")
				return
			}
			writeAPIError(w, 500, "server_error", "internal_error", "更新分组失败")
			return
		}
	}

	if hasAccountIDs {
		if err := syncGroupAccountMembers(r.Context(), tx, id, provider, req.AccountIDs, false); err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
			return
		}
	}

	if hasModels {
		if err := s.validateGroupModels(provider, req.Models); err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
			return
		}
		// Archive old pool routes (keeps request_logs FK intact) and insert updated routes.
		if _, err := tx.Exec(r.Context(), `UPDATE channels SET enabled=FALSE, pool_group_id=NULL, archived_at=now() WHERE pool_group_id=$1`, id); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "更新分组模型映射失败")
			return
		}
		for _, m := range req.Models {
			if _, err := tx.Exec(r.Context(), `
INSERT INTO channels (name, protocol, base_url, api_key_nonce, api_key_ciphertext, virtual_model, upstream_model, pool_group_id)
VALUES ($1, $2, '', '\x'::bytea, '\x'::bytea, $3, $4, $5)`,
				nextName, provider, strings.TrimSpace(m.Model), strings.TrimSpace(m.UpstreamModel), id); err != nil {
				writeAPIError(w, 500, "server_error", "internal_error", "写入分组模型映射失败")
				return
			}
		}
	} else {
		if nextName != curName {
			_, _ = tx.Exec(r.Context(), `UPDATE channels SET name=$2 WHERE pool_group_id=$1`, id, nextName)
		}
		if hasAccountIDs {
			if err := s.store.syncGroupChannelsFromAccounts(r.Context(), tx, id); err != nil {
				writeAPIError(w, 500, "server_error", "internal_error", "同步分组模型路由失败")
				return
			}
		}
	}

	if _, err := tx.Exec(r.Context(), `UPDATE config_revision SET version=version+1 WHERE singleton`); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "更新配置版本失败")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交分组更新失败")
		return
	}

	items, _, err := s.loadSub2Groups(r.Context(), "g.id = $1", []any{id}, "g.id ASC", 1, 0)
	if err == nil && len(items) > 0 {
		writeJSON(w, 200, items[0])
		return
	}
	writeJSON(w, 200, map[string]int64{"id": id})
}

func (s *Server) handleDuplicateSub2Group(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的分组 ID")
		return
	}
	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "复制分组失败")
		return
	}
	defer tx.Rollback(r.Context())

	var name, desc, provider, routingMode string
	var enabled, isExclusive bool
	var rate float64
	var sortOrder int
	err = tx.QueryRow(r.Context(), `
SELECT name, description, subscription_provider, subscription_enabled, rate_multiplier, is_exclusive, sort_order, routing_mode
FROM groups WHERE id=$1 AND subscription_provider IS NOT NULL`, id).Scan(&name, &desc, &provider, &enabled, &rate, &isExclusive, &sortOrder, &routingMode)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "分组不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取源分组失败")
		return
	}

	baseName := name
	if len(baseName) > 110 {
		baseName = baseName[:110]
	}
	copyName := baseName + " 副本"
	for suffix := 2; ; suffix++ {
		var exists bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM groups WHERE name=$1)`, copyName).Scan(&exists); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "校验分组名称失败")
			return
		}
		if !exists {
			break
		}
		copyName = fmt.Sprintf("%s 副本 %d", baseName, suffix)
	}

	var newID int64
	if err := tx.QueryRow(r.Context(), `
INSERT INTO groups (user_id, name, description, subscription_provider, subscription_enabled, rate_multiplier, is_exclusive, sort_order, routing_mode)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING id`,
		currentUser(r).ID, copyName, desc, provider, enabled, rate, isExclusive, sortOrder+1, routingMode).Scan(&newID); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "创建分组副本失败")
		return
	}
	if _, err := tx.Exec(r.Context(), `
INSERT INTO channels (name, protocol, base_url, api_key_nonce, api_key_ciphertext, virtual_model, upstream_model, pool_group_id)
SELECT $1, protocol, base_url, api_key_nonce, api_key_ciphertext, virtual_model, upstream_model, $2
FROM channels WHERE pool_group_id = $3 AND enabled`, copyName, newID, id); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "复制分组模型映射失败")
		return
	}
	if _, err := tx.Exec(r.Context(), `
INSERT INTO subscription_group_members (group_id, account_id)
SELECT $1, account_id FROM subscription_group_members WHERE group_id = $2
ON CONFLICT DO NOTHING`, newID, id); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "复制分组账号成员失败")
		return
	}
	_, _ = tx.Exec(r.Context(), `UPDATE config_revision SET version=version+1 WHERE singleton`)
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交复制分组失败")
		return
	}
	items, _, err := s.loadSub2Groups(r.Context(), "g.id = $1", []any{newID}, "g.id ASC", 1, 0)
	if err == nil && len(items) > 0 {
		writeJSON(w, 201, items[0])
		return
	}
	writeJSON(w, 201, map[string]int64{"id": newID})
}

func (s *Server) handleUpdateSub2GroupsSortOrder(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Updates []struct {
			ID        int64 `json:"id"`
			SortOrder int   `json:"sort_order"`
		} `json:"updates"`
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil || len(req.Updates) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "排序更新列表不能为空")
		return
	}
	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存排序失败")
		return
	}
	defer tx.Rollback(r.Context())
	for _, u := range req.Updates {
		if u.ID <= 0 || u.SortOrder < 0 || u.SortOrder > 10000 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "排序值无效")
			return
		}
		if _, err := tx.Exec(r.Context(), `UPDATE groups SET sort_order=$2, updated_at=now() WHERE id=$1 AND subscription_provider IS NOT NULL`, u.ID, u.SortOrder); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "更新分组排序失败")
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交排序失败")
		return
	}
	writeJSON(w, 200, map[string]string{"message": "排序已更新"})
}

func (s *Server) handleDeleteSub2Group(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的分组 ID")
		return
	}
	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "删除分组失败")
		return
	}
	defer tx.Rollback(r.Context())

	var activeKeys int64
	if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM api_keys WHERE group_id=$1 AND NOT revoked`, id).Scan(&activeKeys); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "校验分组密钥失败")
		return
	}
	if activeKeys > 0 {
		writeAPIError(w, 409, "invalid_request_error", "group_in_use", fmt.Sprintf("该分组下仍有 %d 个未吊销的 API 密钥，请先吊销相关密钥后再删除", activeKeys))
		return
	}
	if _, err := tx.Exec(r.Context(), `DELETE FROM subscription_group_members WHERE group_id=$1`, id); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "清理分组成员失败")
		return
	}
	// Preserve channel rows referenced by request_logs by archiving and detaching them.
	if _, err := tx.Exec(r.Context(), `UPDATE channels SET enabled=FALSE, pool_group_id=NULL, archived_at=now() WHERE pool_group_id=$1`, id); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "归档分组路由失败")
		return
	}
	tag, err := tx.Exec(r.Context(), `DELETE FROM groups WHERE id=$1 AND subscription_provider IS NOT NULL`, id)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "删除分组失败")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "分组不存在")
		return
	}
	_, _ = tx.Exec(r.Context(), `UPDATE config_revision SET version=version+1 WHERE singleton`)
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交删除失败")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id, "message": "分组已删除"})
}

func (s *Server) validateGroupModels(provider string, models []sub2GroupModelMapping) error {
	if len(models) == 0 {
		return errors.New("请至少配置一条模型映射")
	}
	seen := make(map[string]bool, len(models))
	for _, m := range models {
		alias := strings.TrimSpace(m.Model)
		upstream := strings.TrimSpace(m.UpstreamModel)
		if alias == "" || upstream == "" {
			return errors.New("每条模型映射都必须填写对外模型名与上游模型 ID")
		}
		if seen[alias] {
			return fmt.Errorf("模型映射重复：%s", alias)
		}
		if !isFreeUnpricedProtocol(provider) {
			if _, err := s.store.GetPricing(upstream); err != nil {
				return fmt.Errorf("上游模型「%s」暂无官方定价", upstream)
			}
		}
		seen[alias] = true
	}
	return nil
}

func syncGroupAccountMembers(ctx context.Context, tx pgx.Tx, groupID int64, provider string, accountIDs []int64, appendOnly bool) error {
	if !appendOnly {
		if _, err := tx.Exec(ctx, `DELETE FROM subscription_group_members WHERE group_id = $1`, groupID); err != nil {
			return errors.New("更新分组成员失败")
		}
	}
	seen := make(map[int64]bool, len(accountIDs))
	for _, aid := range accountIDs {
		if aid <= 0 || seen[aid] {
			continue
		}
		seen[aid] = true
		var aProv string
		err := tx.QueryRow(ctx, `SELECT provider FROM subscription_accounts WHERE id=$1`, aid).Scan(&aProv)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("账号 #%d 不存在", aid)
		}
		if err != nil {
			return errors.New("校验账号失败")
		}
		if aProv != provider {
			return fmt.Errorf("账号 #%d 与当前分组平台不一致", aid)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO subscription_group_members (group_id, account_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, groupID, aid); err != nil {
			return errors.New("添加分组成员失败")
		}
	}
	return nil
}
