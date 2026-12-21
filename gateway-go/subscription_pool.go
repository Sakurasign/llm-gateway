package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const codexProtocol = "codex_subscription"
const workBuddyProtocol = "workbuddy"

const subscriptionSchema = `
ALTER TABLE groups ADD COLUMN IF NOT EXISTS subscription_provider TEXT;
ALTER TABLE groups ADD COLUMN IF NOT EXISTS subscription_enabled BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE channels ADD COLUMN IF NOT EXISTS pool_group_id BIGINT REFERENCES groups(id);
CREATE INDEX IF NOT EXISTS channels_pool_group ON channels(pool_group_id,virtual_model) WHERE enabled;
CREATE TABLE IF NOT EXISTS subscription_accounts (
 id BIGSERIAL PRIMARY KEY,
 provider TEXT NOT NULL,
 identity TEXT NOT NULL,
 credential_nonce BYTEA NOT NULL,
 credential_ciphertext BYTEA NOT NULL,
 expires_at TIMESTAMPTZ NOT NULL,
 UNIQUE (provider, identity)
);
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS credential_format INT NOT NULL DEFAULT 0;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS refreshable BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE subscription_accounts ADD COLUMN IF NOT EXISTS cooldown_until TIMESTAMPTZ;
CREATE TABLE IF NOT EXISTS subscription_model_cooldowns (
 account_id BIGINT REFERENCES subscription_accounts(id),
 upstream_model TEXT NOT NULL,
 cooldown_until TIMESTAMPTZ NOT NULL,
 PRIMARY KEY(account_id, upstream_model)
);
ALTER TABLE request_logs ADD COLUMN IF NOT EXISTS subscription_account_id BIGINT REFERENCES subscription_accounts(id);
CREATE TABLE IF NOT EXISTS subscription_group_members (
 group_id BIGINT NOT NULL REFERENCES groups(id),
 account_id BIGINT NOT NULL REFERENCES subscription_accounts(id),
 PRIMARY KEY(group_id, account_id)
);
`

// A pool belongs to a single protocol and exposes only its configured model mappings.
type subscriptionPoolInput struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Models   []struct {
		Alias    string `json:"model"`
		Upstream string `json:"upstreamModel"`
	} `json:"models"`
	Accounts []subscriptionCredential `json:"accounts"`
}

type subscriptionCredential struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token,omitempty"`
	Email        string `json:"email,omitempty"`
	ClientID     string `json:"client_id"`
	AccountID    string `json:"chatgpt_account_id"`
	UserID       string `json:"chatgpt_user_id,omitempty"`
	UID          string `json:"uid"`
	Realm        string `json:"realm"`
	EnterpriseID string `json:"enterpriseId"`
	Domain       string `json:"domain"`
	DeviceToken  string `json:"device_token"`
	ExpiresAt    int64  `json:"expires_at"`
}

func isSubscriptionProtocol(protocol string) bool {
	return protocol == codexProtocol || protocol == workBuddyProtocol
}

func (c subscriptionCredential) identity(provider string) string {
	if provider == codexProtocol {
		return c.AccountID
	}
	return c.Realm + ":" + c.UID
}

func (c subscriptionCredential) valid(provider string, now time.Time) bool {
	if c.AccessToken == "" || len(c.AccessToken) > 16384 || c.ExpiresAt <= now.Unix() {
		return false
	}
	for _, value := range []string{c.AccessToken, c.RefreshToken, c.ClientID, c.AccountID, c.UID, c.EnterpriseID, c.Domain, c.DeviceToken} {
		if strings.ContainsAny(value, "\r\n\x00") {
			return false
		}
	}
	if provider == codexProtocol {
		return c.AccountID != ""
	}
	return c.UID != "" && (c.Realm == "cn" || c.Realm == "global")
}

func (s *Server) handleCreateSubscriptionPool(w http.ResponseWriter, r *http.Request) {
	var req subscriptionPoolInput
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid subscription pool")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
	if req.Name == "" || len(req.Name) > 128 || !isSubscriptionProtocol(req.Provider) || len(req.Models) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Name, provider and models are required")
		return
	}
	models := make(map[string]bool, len(req.Models))
	for _, m := range req.Models {
		if m.Alias == "" || m.Upstream == "" || models[m.Alias] {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "Each model requires a unique alias and upstream identifier")
			return
		}
		if !isFreeUnpricedProtocol(req.Provider) {
			if _, err := s.store.GetPricing(m.Upstream); err != nil {
				writeAPIError(w, 400, "invalid_request_error", "model_not_priced", "Upstream model is not priced")
				return
			}
		}
		models[m.Alias] = true
	}
	now := time.Now()
	identities := make(map[string]bool, len(req.Accounts))
	for _, account := range req.Accounts {
		id := account.identity(req.Provider)
		if !account.valid(req.Provider, now) && (account.RefreshToken == "" || !credentialCanRefresh(account, req.Provider, now)) || identities[id] {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid, expired or duplicate subscription account")
			return
		}
		identities[id] = true
	}
	id, err := s.store.createSubscriptionPool(r.Context(), currentUser(r).ID, req)
	if err != nil {
		if isUniqueViolation(err) {
			writeAPIError(w, 409, "invalid_request_error", "conflict", "Subscription pool already exists")
			return
		}
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to create subscription pool")
		return
	}
	writeJSON(w, 201, map[string]int64{"id": id})
}

func (s *Store) createSubscriptionPool(ctx context.Context, owner int64, req subscriptionPoolInput) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO groups(user_id,name,subscription_provider) VALUES($1,$2,$3) RETURNING id`, owner, req.Name, req.Provider).Scan(&id); err != nil {
		return 0, err
	}
	for _, account := range req.Accounts {
		if err := s.attachSubscriptionAccount(ctx, tx, id, req.Provider, account, false); err != nil {
			return 0, err
		}
	}
	for _, m := range req.Models {
		if _, err := tx.Exec(ctx, `INSERT INTO channels(name,protocol,base_url,api_key_nonce,api_key_ciphertext,virtual_model,upstream_model,pool_group_id)
 VALUES($1,$2,'','\x'::bytea,'\x'::bytea,$3,$4,$5)`, req.Name, req.Provider, m.Alias, m.Upstream, id); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE config_revision SET version=version+1 WHERE singleton`); err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

func (s *Store) attachSubscriptionAccount(ctx context.Context, tx pgx.Tx, groupID int64, provider string, account subscriptionCredential, replaceCredential bool) error {
	nonce, encrypted, err := s.sealSubscriptionCredential(provider, account)
	if err != nil {
		return err
	}
	identity := account.identity(provider)
	email := strings.TrimSpace(account.Email)
	planType := ""
	if provider == codexProtocol {
		claims := parseCodexJWTClaims(account.AccessToken)
		idClaims := parseCodexJWTClaims(account.IDToken)
		email = firstNonEmpty(email, idClaims.Email, claims.Email)
		planType = firstNonEmpty(idClaims.PlanType, claims.PlanType)
	} else if provider == workBuddyProtocol {
		planType = firstNonEmpty(account.Realm, "cn")
	}
	name := firstNonEmpty(email, identity)
	var accountID int64
	if err := tx.QueryRow(ctx, `INSERT INTO subscription_accounts(provider,identity,credential_nonce,credential_ciphertext,expires_at,refreshable,credential_format,name,email,plan_type)
 VALUES($1,$2,$3,$4,$5,$6,1,$8,$9,$10) ON CONFLICT (provider,identity) DO UPDATE SET
 credential_nonce=CASE WHEN $7 THEN excluded.credential_nonce ELSE subscription_accounts.credential_nonce END,
 credential_ciphertext=CASE WHEN $7 THEN excluded.credential_ciphertext ELSE subscription_accounts.credential_ciphertext END,
 expires_at=CASE WHEN $7 THEN excluded.expires_at ELSE subscription_accounts.expires_at END,
 refreshable=CASE WHEN $7 THEN excluded.refreshable ELSE subscription_accounts.refreshable END,
 credential_format=CASE WHEN $7 THEN 1 ELSE subscription_accounts.credential_format END,
 name=CASE WHEN subscription_accounts.name='' THEN excluded.name ELSE subscription_accounts.name END,
 email=CASE WHEN excluded.email<>'' THEN excluded.email ELSE subscription_accounts.email END,
 plan_type=CASE WHEN excluded.plan_type<>'' THEN excluded.plan_type ELSE subscription_accounts.plan_type END,
 last_error=CASE WHEN $7 THEN '' ELSE subscription_accounts.last_error END,
 updated_at=now()
 RETURNING id`, provider, identity, nonce, encrypted, time.Unix(account.ExpiresAt, 0), account.RefreshToken != "", replaceCredential, name, email, planType).Scan(&accountID); err != nil {
		return err
	}
	if groupID > 0 {
		_, err = tx.Exec(ctx, `INSERT INTO subscription_group_members VALUES($1,$2) ON CONFLICT DO NOTHING`, groupID, accountID)
	}
	return err
}

func (s *Store) subscriptionCandidates(ctx context.Context, groupID int64, provider, model string, routeID int64) ([]Channel, error) {
	realm := subscriptionRealmForModel(provider, model)
	rows, err := s.pool.Query(ctx, `SELECT a.id,a.credential_nonce,a.credential_ciphertext,a.identity,a.credential_format,a.concurrency,a.priority,COALESCE(EXTRACT(EPOCH FROM a.last_used_at)::bigint, 0) FROM subscription_accounts a
 JOIN subscription_group_members m ON m.account_id=a.id
 JOIN groups g ON g.id=m.group_id
 WHERE m.group_id=$1 AND a.enabled AND a.schedulable AND (a.expires_at>now() OR a.refreshable) AND ($2='' OR split_part(a.identity,':',1)=$2)
 AND (a.cooldown_until IS NULL OR a.cooldown_until<=now())
 AND NOT EXISTS(SELECT 1 FROM subscription_model_cooldowns c WHERE c.account_id=a.id AND c.upstream_model=$3 AND c.cooldown_until>now())
 AND (jsonb_array_length(a.selected_models) = 0 OR a.selected_models ? $3 OR a.selected_models ? regexp_replace($3, '^(cn|global):', ''))
 AND ($4::bigint>0 OR EXISTS(SELECT 1 FROM legacy_subscription_route_accounts ra WHERE ra.channel_id=$4 AND ra.account_id=a.id))
 AND a.provider=$5
 ORDER BY CASE WHEN g.preferred_account_id=a.id THEN 0 ELSE 1 END, a.priority ASC, COALESCE(EXTRACT(EPOCH FROM a.last_used_at)::bigint, 0) ASC, a.id DESC`, groupID, realm, model, routeID, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	data := make([]Channel, 0)
	for rows.Next() {
		var row Channel
		var concurrency, priority int
		var lastUsedUnix int64
		row.Enabled = true
		if err := rows.Scan(&row.ID, &row.nonce, &row.ciphertext, &row.subscriptionIdentity, &row.subscriptionFormat, &concurrency, &priority, &lastUsedUnix); err != nil {
			return nil, err
		}
		if concurrency > 0 {
			row.maxInFlight = concurrency
		}
		row.priority = priority
		row.lastUsedUnix = lastUsedUnix
		data = append(data, row)
	}
	return data, rows.Err()
}

func subscriptionRealmForModel(protocol, model string) string {
	if protocol != workBuddyProtocol {
		return ""
	}
	if strings.HasPrefix(model, "global:") {
		return "global"
	}
	return "cn"
}

func (s *Server) subscriptionConnection(ctx context.Context, groupID int64, ch Channel, preferredID int64) (subscriptionCredential, int64, func(), error) {
	var credential subscriptionCredential
	candidates, err := s.store.subscriptionCandidates(ctx, groupID, ch.Protocol, ch.UpstreamModel, ch.ID)
	if err != nil {
		return credential, 0, nil, err
	}
	for len(candidates) > 0 {
		account, release, ok := s.subscriptionLeases.acquirePreferred(candidates, preferredID)
		if !ok {
			break
		}
		decoded, err := s.store.openSubscriptionCredential(ch.Protocol, account.subscriptionIdentity, account.subscriptionFormat, account.nonce, account.ciphertext)
		if err == nil {
			credential = decoded
			if credential.valid(ch.Protocol, time.Now()) {
				_, _ = s.store.pool.Exec(ctx, `UPDATE subscription_accounts SET last_used_at=now(), last_error='' WHERE id=$1`, account.ID)
				return credential, account.ID, release, nil
			}
			if credential.RefreshToken != "" {
				updated, err := s.refreshSubscription(ctx, account.ID, ch.Protocol)
				if err == nil {
					_, _ = s.store.pool.Exec(ctx, `UPDATE subscription_accounts SET last_used_at=now(), last_error='' WHERE id=$1`, account.ID)
					return updated, account.ID, release, nil
				}
			}
		}
		release()
		for i, candidate := range candidates {
			if candidate.ID == account.ID {
				candidates = append(candidates[:i], candidates[i+1:]...)
				break
			}
		}
	}
	return credential, 0, nil, ErrNotFound
}

func (c subscriptionCredential) apply(protocol string, incoming http.Header) (string, http.Header) {
	headers := BuildUpstreamHeaders(incoming, protocol, "", c.AccessToken)
	if protocol == codexProtocol {
		headers.Set("ChatGPT-Account-Id", c.AccountID)
		headers.Set("originator", "codex_cli_rs")
		return "https://chatgpt.com/backend-api/codex/responses", headers
	}
	origin, base := "https://www.codebuddy.cn", "https://copilot.tencent.com"
	if c.Realm == "global" {
		origin, base = "https://www.workbuddy.ai", "https://www.workbuddy.ai"
	}
	for key, value := range map[string]string{"Origin": origin, "Referer": origin + "/", "X-Requested-With": "XMLHttpRequest", "X-CodeBuddy-Request": "1",
		"X-User-Id": c.UID, "X-Domain": c.Domain, "X-Enterprise-Id": c.EnterpriseID, "X-Device-Token": c.DeviceToken} {
		if value != "" {
			headers.Set(key, value)
		}
	}
	return base + "/v2/chat/completions", headers
}

func rewriteSubscriptionRequest(protocol string, fields map[string]json.RawMessage, upstreamModel string) ([]byte, error) {
	fields["stream"] = json.RawMessage("true")
	if protocol == workBuddyProtocol {
		return RewriteModel(fields, strings.TrimPrefix(strings.TrimPrefix(upstreamModel, "cn:"), "global:"))
	}
	for _, field := range []string{"max_output_tokens", "max_completion_tokens", "temperature", "top_p", "frequency_penalty", "presence_penalty",
		"chat_template_kwargs", "user", "metadata", "prompt_cache_retention", "safety_identifier", "stream_options", "truncation", "stop_sequences", "background"} {
		delete(fields, field)
	}
	fields["store"] = json.RawMessage("false")
	var instructions string
	if json.Unmarshal(fields["instructions"], &instructions) != nil || strings.TrimSpace(instructions) == "" {
		fields["instructions"] = json.RawMessage(`"You are a helpful assistant."`)
	}
	var input string
	if json.Unmarshal(fields["input"], &input) == nil {
		messages := make([]any, 0, 1)
		if strings.TrimSpace(input) != "" {
			messages = append(messages, map[string]any{"type": "message", "role": "user", "content": []any{map[string]string{"type": "input_text", "text": input}}})
		}
		encoded, err := json.Marshal(messages)
		if err != nil {
			return nil, fmt.Errorf("encode Codex input: %w", err)
		}
		fields["input"] = encoded
	}
	return RewriteModel(fields, upstreamModel)
}

// Apply the same account scope when advertising a subscription route. Cooldowns
// are transient and do not change which models a key is authorized to use.
const subscriptionRouteHasAccount = `EXISTS (
 SELECT 1 FROM subscription_group_members m JOIN subscription_accounts a ON a.id=m.account_id
 WHERE m.group_id=c.pool_group_id AND a.provider=c.protocol AND a.enabled AND a.schedulable AND (a.expires_at>now() OR a.refreshable)
 AND (c.protocol<>'workbuddy' OR split_part(a.identity,':',1)=CASE WHEN left(c.upstream_model,7)='global:' THEN 'global' ELSE 'cn' END)
 AND (jsonb_array_length(a.selected_models) = 0 OR a.selected_models ? c.virtual_model OR a.selected_models ? c.upstream_model OR a.selected_models ? regexp_replace(c.upstream_model, '^(cn|global):', ''))
 AND (c.id>0 OR EXISTS(SELECT 1 FROM legacy_subscription_route_accounts ra WHERE ra.channel_id=c.id AND ra.account_id=a.id)))`

func (s *Store) subscriptionGroups(ctx context.Context) ([]Group, error) {
	rows, err := s.pool.Query(ctx, `SELECT g.id,g.name,c.protocol,c.upstream_model FROM groups g JOIN channels c ON c.pool_group_id=g.id AND c.enabled
 WHERE g.subscription_provider IS NOT NULL AND g.subscription_enabled
 AND `+subscriptionRouteHasAccount+` ORDER BY g.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := make([]Group, 0)
	seen := make(map[int64]bool)
	for rows.Next() {
		var g Group
		var protocol, upstream string
		if err := rows.Scan(&g.ID, &g.Name, &protocol, &upstream); err != nil {
			return nil, err
		}
		if seen[g.ID] {
			continue
		}
		if isFreeUnpricedProtocol(protocol) {
			groups = append(groups, g)
			seen[g.ID] = true
			continue
		}
		if _, err := s.GetPricingForChannel(protocol, upstream); err == nil {
			groups = append(groups, g)
			seen[g.ID] = true
		}
	}
	return groups, rows.Err()
}

func (s *Store) keyGroupForUser(ctx context.Context, owner, keyID int64) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT group_id FROM api_keys WHERE id=$1 AND user_id=$2 AND NOT revoked`, keyID, owner).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}

func hasNonNull(value json.RawMessage) bool {
	return len(value) > 0 && strings.TrimSpace(string(value)) != "null"
}

func (s *Server) handleListSubscriptionPools(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.pool.Query(r.Context(), `SELECT g.id,g.name,g.subscription_provider AS provider,g.subscription_enabled AS enabled,
  (SELECT count(*) FROM subscription_group_members m WHERE m.group_id=g.id) AS account_count,
  (SELECT count(*) FROM subscription_group_members m JOIN subscription_accounts a ON a.id=m.account_id WHERE m.group_id=g.id AND a.enabled AND (a.expires_at>now() OR a.refreshable)) AS active_count,
  COALESCE((SELECT jsonb_agg(jsonb_build_object('model',c.virtual_model,'upstreamModel',c.upstream_model) ORDER BY c.id)
  FROM channels c WHERE c.pool_group_id=g.id),'[]'::jsonb) AS models
 FROM groups g WHERE g.subscription_provider IS NOT NULL ORDER BY g.id DESC`)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to load subscription pools")
		return
	}
	data, err := pgx.CollectRows(rows, pgx.RowToMap)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to load subscription pools")
		return
	}
	writeJSON(w, 200, map[string]any{"data": data})
}

func (s *Server) handleSetSubscriptionPoolEnabled(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err != nil || id <= 0 || decodeJSON(r, maxAdminBodyBytes, &req) != nil || req.Enabled == nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid subscription pool state")
		return
	}
	tag, err := s.store.pool.Exec(r.Context(), `UPDATE groups SET subscription_enabled=$2 WHERE id=$1 AND subscription_provider IS NOT NULL`, id, *req.Enabled)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to update subscription pool")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "Subscription pool not found")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "enabled": *req.Enabled})
}

func credentialCanRefresh(account subscriptionCredential, protocol string, now time.Time) bool {
	account.AccessToken = "validation-placeholder"
	account.ExpiresAt = now.Unix() + 1
	return len(account.RefreshToken) <= 16384 && account.valid(protocol, now)
}

func (s *Store) recordSubscriptionCooldown(ctx context.Context, id int64, ch Channel, resp *http.Response) error {
	if resp.StatusCode != 429 && resp.StatusCode != 402 {
		return nil
	}
	interval := 20 * time.Second
	if raw := resp.Header.Get("Retry-After"); raw != "" {
		if seconds, err := strconv.ParseInt(raw, 10, 32); err == nil && seconds > 0 {
			interval = time.Duration(seconds) * time.Second
		} else if retryAt, err := http.ParseTime(raw); err == nil && time.Until(retryAt) > 0 {
			interval = time.Until(retryAt)
		}
	}
	until := time.Now().Add(min(time.Hour, interval))
	if ch.Protocol == codexProtocol {
		_, err := s.pool.Exec(ctx, `UPDATE subscription_accounts SET cooldown_until=GREATEST(cooldown_until,$2) WHERE id=$1`, id, until)
		return err
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO subscription_model_cooldowns VALUES($1,$2,$3) ON CONFLICT(account_id,upstream_model)
 DO UPDATE SET cooldown_until=GREATEST(subscription_model_cooldowns.cooldown_until,excluded.cooldown_until)`, id, ch.UpstreamModel, until)
	return err
}
