package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

var codexUpstreamModelsURL = "https://chatgpt.com/backend-api/codex/models"
var codexNpmLatestURL = "https://registry.npmjs.org/@openai/codex/latest"

const (
	codexModelsClientVersionDefault = "0.180.0"
	codexModelsOriginator           = "codex_cli_rs"
)

var (
	codexVersionMu        sync.RWMutex
	codexVersionCached    string
	codexVersionCheckedAt time.Time
	codexVersionRe        = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}(-[0-9A-Za-z.]+)?$`)
)

func resolveCodexModelsClientVersion(ctx context.Context) string {
	codexVersionMu.RLock()
	if codexVersionCached != "" && time.Since(codexVersionCheckedAt) < 6*time.Hour {
		v := codexVersionCached
		codexVersionMu.RUnlock()
		return v
	}
	fallback := codexVersionCached
	codexVersionMu.RUnlock()
	if fallback == "" {
		fallback = codexModelsClientVersionDefault
	}

	if strings.TrimSpace(codexNpmLatestURL) == "" {
		return fallback
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, codexNpmLatestURL, nil)
	if err != nil {
		return fallback
	}
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 2500 * time.Millisecond}).Do(req)
	if err != nil {
		codexVersionMu.Lock()
		codexVersionCheckedAt = time.Now().Add(-5 * time.Hour) // retry in ~1h if offline
		codexVersionMu.Unlock()
		return fallback
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	var payload struct {
		Version string `json:"version"`
	}
	if resp.StatusCode == 200 && json.Unmarshal(body, &payload) == nil {
		v := strings.TrimSpace(payload.Version)
		if v != "" && len(v) <= 64 && codexVersionRe.MatchString(v) {
			codexVersionMu.Lock()
			codexVersionCached = v
			codexVersionCheckedAt = time.Now()
			codexVersionMu.Unlock()
			return v
		}
	}
	codexVersionMu.Lock()
	codexVersionCheckedAt = time.Now().Add(-5 * time.Hour)
	codexVersionMu.Unlock()
	return fallback
}

func codexModelsUserAgentForVersion(ver string) string {
	if strings.TrimSpace(ver) == "" {
		ver = codexModelsClientVersionDefault
	}
	return fmt.Sprintf("%s/%s (Windows 10.0; x86_64) WindowsTerminal", codexModelsOriginator, ver)
}

type accountDiscoveredModel struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name,omitempty"`
	Description string `json:"description,omitempty"`
	Visibility  string `json:"visibility,omitempty"`
	Source      string `json:"source,omitempty"`
}

func normalizeModelIDList(raw []string) []string {
	if len(raw) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		id := strings.TrimSpace(item)
		if id == "" || len(id) > 128 {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

func (s *Store) catalogModelsForProvider(provider, realm string) []accountDiscoveredModel {
	if provider == workBuddyProtocol {
		prefix := "cn:"
		if strings.EqualFold(strings.TrimSpace(realm), "global") {
			prefix = "global:"
		}
		defaults := []struct {
			id, name, desc string
		}{
			{"workbuddy-auto", "WorkBuddy Auto", "自动路由最佳可用模型 (" + prefix + "auto)"},
			{"deepseek-v4.1-flash", "DeepSeek V4.1 Flash", "高速推理与代码模型"},
			{"glm-5.3", "GLM 5.3", "通用对话与编程模型"},
			{"kimi-k3.1", "Kimi K3.1", "长上下文推理模型"},
			{"minimax-m3.1-flash", "MiniMax M3.1 Flash", "轻量快速响应模型"},
			{"hy4flash", "HY4 Flash (Free)", "WorkBuddy 免费高速模型"},
		}
		out := make([]accountDiscoveredModel, 0, len(defaults))
		for _, d := range defaults {
			out = append(out, accountDiscoveredModel{
				ID:          d.id,
				DisplayName: d.name,
				Description: d.desc,
				Visibility:  "list",
				Source:      "catalog",
			})
		}
		return out
	}

	defaults := s.defaultModelsForProvider(codexProtocol)
	out := make([]accountDiscoveredModel, 0, len(defaults))
	for _, m := range defaults {
		out = append(out, accountDiscoveredModel{
			ID:          m.Model,
			DisplayName: m.Model,
			Visibility:  "list",
			Source:      "catalog",
		})
	}
	return out
}

func isHiddenOrInternalCodexModel(id, visibility string) bool {
	lowID := strings.ToLower(strings.TrimSpace(id))
	lowVis := strings.ToLower(strings.TrimSpace(visibility))
	if lowID == "" || strings.Contains(lowID, "*") {
		return true
	}
	if lowVis == "hide" || lowVis == "hidden" || lowVis == "none" {
		return true
	}
	if strings.HasPrefix(lowID, "codex-auto-") || strings.HasPrefix(lowID, "gpt-image-") || strings.HasPrefix(lowID, "dall-e") || strings.HasPrefix(lowID, "sora") {
		return true
	}
	return false
}

func parseCodexModelsResponseBody(body []byte) []accountDiscoveredModel {
	// Format 1: ChatGPT Codex manifest {"models": [{"slug": "...", "display_name": "...", "description": "...", "visibility": "..."}]}
	var manifest struct {
		Models []struct {
			Slug        string `json:"slug"`
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
			Title       string `json:"title"`
			Description string `json:"description"`
			Visibility  string `json:"visibility"`
		} `json:"models"`
		Data []struct {
			ID          string `json:"id"`
			DisplayName string `json:"display_name"`
			Description string `json:"description"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil {
		return nil
	}

	seen := make(map[string]struct{})
	out := make([]accountDiscoveredModel, 0, len(manifest.Models)+len(manifest.Data))
	add := func(id, displayName, desc, vis string) {
		id = strings.TrimSpace(id)
		if isHiddenOrInternalCodexModel(id, vis) {
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		displayName = strings.TrimSpace(displayName)
		if displayName == "" {
			displayName = id
		}
		out = append(out, accountDiscoveredModel{
			ID:          id,
			DisplayName: displayName,
			Description: strings.TrimSpace(desc),
			Visibility:  strings.TrimSpace(vis),
			Source:      "upstream",
		})
	}

	for _, m := range manifest.Models {
		slug := firstNonEmpty(m.Slug, m.ID)
		add(slug, firstNonEmpty(m.DisplayName, m.Title, slug), m.Description, m.Visibility)
	}
	for _, d := range manifest.Data {
		add(d.ID, firstNonEmpty(d.DisplayName, d.ID), d.Description, "list")
	}
	return out
}

func (s *Server) httpClientForAccountProxy(ctx context.Context, proxyID *int64, timeout time.Duration) (*http.Client, func(), error) {
	noop := func() {}
	if proxyID == nil || *proxyID <= 0 {
		if s.client != nil && s.client.Transport != nil {
			return &http.Client{Transport: s.client.Transport, Timeout: timeout}, noop, nil
		}
		return &http.Client{Timeout: timeout}, noop, nil
	}
	rec, err := s.resolveEffectiveOutboundProxy(ctx, *proxyID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			if s.client != nil && s.client.Transport != nil {
				return &http.Client{Transport: s.client.Transport, Timeout: timeout}, noop, nil
			}
			return &http.Client{Timeout: timeout}, noop, nil
		}
		return nil, noop, err
	}
	if rec == nil {
		if s.client != nil && s.client.Transport != nil {
			return &http.Client{Transport: s.client.Transport, Timeout: timeout}, noop, nil
		}
		return &http.Client{Timeout: timeout}, noop, nil
	}
	return s.buildManagedProxyHTTPClient(ctx, rec, timeout)
}

func (s *Server) resolveValidAccountCredential(ctx context.Context, accountID int64) (provider, identity string, cred subscriptionCredential, proxyID *int64, err error) {
	var nonce, cipher []byte
	var format int
	err = s.store.pool.QueryRow(ctx, `
SELECT provider, identity, credential_nonce, credential_ciphertext, credential_format, proxy_id
FROM subscription_accounts
WHERE id=$1`, accountID).
		Scan(&provider, &identity, &nonce, &cipher, &format, &proxyID)
	if err != nil {
		return "", "", subscriptionCredential{}, nil, err
	}
	cred, err = s.store.openSubscriptionCredential(provider, identity, format, nonce, cipher)
	if err != nil {
		return provider, identity, subscriptionCredential{}, proxyID, err
	}
	if !cred.valid(provider, time.Now()) && strings.TrimSpace(cred.RefreshToken) != "" {
		if refreshed, rErr := s.refreshSubscription(ctx, accountID, provider); rErr == nil {
			cred = refreshed
		}
	}
	return provider, identity, cred, proxyID, nil
}

func (s *Server) fetchLiveCodexModels(ctx context.Context, cred subscriptionCredential, proxyID *int64) ([]accountDiscoveredModel, error) {
	client, cleanup, err := s.httpClientForAccountProxy(ctx, proxyID, 15*time.Second)
	if err != nil {
		return nil, fmt.Errorf("初始化代理客户端失败: %w", err)
	}
	defer cleanup()
	clientVer := resolveCodexModelsClientVersion(ctx)
	u, err := url.Parse(codexUpstreamModelsURL)
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if q.Get("client_version") == "" {
		q.Set("client_version", clientVer)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+cred.AccessToken)
	if strings.TrimSpace(cred.AccountID) != "" {
		req.Header.Set("ChatGPT-Account-Id", strings.TrimSpace(cred.AccountID))
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Originator", codexModelsOriginator)
	req.Header.Set("User-Agent", codexModelsUserAgentForVersion(clientVer))
	req.Header.Set("Version", clientVer)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 OpenAI 模型列表失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 180 {
			msg = msg[:180] + "..."
		}
		return nil, fmt.Errorf("上游返回 HTTP %d: %s", resp.StatusCode, msg)
	}
	models := parseCodexModelsResponseBody(body)
	if len(models) == 0 {
		return nil, errors.New("上游未返回可见的正式模型（可能是 Free 套餐或尚未开通 Codex 模型权限）")
	}
	return models, nil
}

// syncGroupChannelsFromAccounts rebuilds a subscription group's channels from the union of
// selected_models across all bound accounts in that group.
// If no account in the group has explicit selected_models configured, existing channels are
// preserved (or platform defaults are seeded when empty) so legacy groups stay intact.
func (s *Store) syncGroupChannelsFromAccounts(ctx context.Context, tx pgx.Tx, groupID int64) error {
	if groupID <= 0 {
		return nil
	}
	var groupName, provider string
	err := tx.QueryRow(ctx, `SELECT name, COALESCE(subscription_provider, '') FROM groups WHERE id=$1`, groupID).Scan(&groupName, &provider)
	if err != nil || provider == "" {
		return nil
	}

	rows, err := tx.Query(ctx, `
SELECT a.selected_models, a.identity, a.enabled
FROM subscription_group_members m
JOIN subscription_accounts a ON a.id = m.account_id
WHERE m.group_id = $1 AND a.provider = $2
ORDER BY a.id ASC`, groupID, provider)
	if err != nil {
		return err
	}
	defer rows.Close()

	unionOrder := make([]string, 0)
	unionMap := make(map[string]string) // virtual -> upstream
	hasExplicitSelection := false

	for rows.Next() {
		var rawModels []byte
		var identity string
		var enabled bool
		if err := rows.Scan(&rawModels, &identity, &enabled); err != nil {
			return err
		}
		if !enabled {
			continue
		}
		var list []string
		if len(rawModels) > 0 {
			_ = json.Unmarshal(rawModels, &list)
		}
		list = normalizeModelIDList(list)
		if len(list) == 0 {
			continue
		}
		hasExplicitSelection = true
		realm := "cn"
		if provider == workBuddyProtocol && strings.HasPrefix(strings.ToLower(identity), "global:") {
			realm = "global"
		}
		for _, m := range list {
			virtual := strings.TrimPrefix(strings.TrimPrefix(m, "cn:"), "global:")
			upstream := m
			if provider == workBuddyProtocol && !strings.HasPrefix(upstream, "cn:") && !strings.HasPrefix(upstream, "global:") {
				switch virtual {
				case "workbuddy-auto":
					upstream = realm + ":auto"
				case "kimi-k3.1":
					upstream = realm + ":kimi-k3-1"
				case "hy4flash":
					upstream = realm + ":hy4flash-free"
				default:
					upstream = realm + ":" + virtual
				}
			}
			if _, exists := unionMap[virtual]; !exists {
				unionOrder = append(unionOrder, virtual)
				unionMap[virtual] = upstream
			}
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}

	if !hasExplicitSelection {
		defaults := s.defaultModelsForProvider(provider)
		if _, err := tx.Exec(ctx, `UPDATE channels SET enabled=FALSE, pool_group_id=NULL, archived_at=now() WHERE pool_group_id=$1`, groupID); err != nil {
			return err
		}
		for _, m := range defaults {
			if _, err := tx.Exec(ctx, `
INSERT INTO channels(name, protocol, base_url, api_key_nonce, api_key_ciphertext, virtual_model, upstream_model, enabled, pool_group_id)
VALUES($1, $2, '', '\x'::bytea, '\x'::bytea, $3, $4, TRUE, $5)`,
				groupName, provider, m.Model, m.UpstreamModel, groupID); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE config_revision SET version=version+1 WHERE singleton`)
		return err
	}

	sort.Strings(unionOrder)
	if _, err := tx.Exec(ctx, `UPDATE channels SET enabled=FALSE, pool_group_id=NULL, archived_at=now() WHERE pool_group_id=$1`, groupID); err != nil {
		return err
	}
	for _, virtual := range unionOrder {
		upstream := unionMap[virtual]
		if _, err := tx.Exec(ctx, `
INSERT INTO channels(name, protocol, base_url, api_key_nonce, api_key_ciphertext, virtual_model, upstream_model, enabled, pool_group_id)
VALUES($1, $2, '', '\x'::bytea, '\x'::bytea, $3, $4, TRUE, $5)`,
			groupName, provider, virtual, upstream, groupID); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE config_revision SET version=version+1 WHERE singleton`)
	return err
}

func (s *Store) syncAllGroupsForAccount(ctx context.Context, tx pgx.Tx, accountID int64) error {
	rows, err := tx.Query(ctx, `SELECT group_id FROM subscription_group_members WHERE account_id=$1`, accountID)
	if err != nil {
		return err
	}
	var groupIDs []int64
	for rows.Next() {
		var gid int64
		if err := rows.Scan(&gid); err != nil {
			rows.Close()
			return err
		}
		groupIDs = append(groupIDs, gid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, gid := range groupIDs {
		if err := s.syncGroupChannelsFromAccounts(ctx, tx, gid); err != nil {
			return err
		}
	}
	return nil
}

// POST /admin/api/v1/accounts/{id}/models/fetch
func (s *Server) handleFetchSub2AccountModels(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	provider, identity, cred, proxyID, err := s.resolveValidAccountCredential(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号凭据失败："+err.Error())
		return
	}

	var currentSelectedRaw []byte
	_ = s.store.pool.QueryRow(ctx, `SELECT selected_models FROM subscription_accounts WHERE id=$1`, id).Scan(&currentSelectedRaw)
	var currentSelected []string
	if len(currentSelectedRaw) > 0 {
		_ = json.Unmarshal(currentSelectedRaw, &currentSelected)
	}
	currentSelected = normalizeModelIDList(currentSelected)

	var models []accountDiscoveredModel
	source := "upstream"
	warning := ""

	if provider == codexProtocol {
		live, fetchErr := s.fetchLiveCodexModels(ctx, cred, proxyID)
		if fetchErr != nil {
			source = "fallback"
			warning = "实时拉取 OpenAI 订阅模型失败（" + fetchErr.Error() + "），已回退展示平台已知模型目录，仍可自由勾选或手动添加。"
			models = s.store.catalogModelsForProvider(provider, "")
		} else {
			models = live
		}
	} else {
		realm := firstNonEmpty(cred.Realm, strings.Split(identity, ":")[0], "cn")
		source = "catalog"
		models = s.store.catalogModelsForProvider(provider, realm)
	}

	if encoded, err := json.Marshal(models); err == nil {
		_, _ = s.store.pool.Exec(r.Context(), `UPDATE subscription_accounts SET discovered_models=$2::jsonb, updated_at=now() WHERE id=$1`, id, string(encoded))
	}

	msg := fmt.Sprintf("已从订阅实时获取到 %d 个可用模型", len(models))
	if source == "fallback" {
		msg = fmt.Sprintf("实时获取受限，已加载 %d 个目录模型供勾选", len(models))
	} else if source == "catalog" {
		msg = fmt.Sprintf("已加载 %d 个平台模型供勾选", len(models))
	}

	writeJSON(w, 200, map[string]any{
		"account_id":      id,
		"source":          source,
		"warning":         warning,
		"message":         msg,
		"models":          models,
		"selected_models": currentSelected,
	})
}

// PUT /admin/api/v1/accounts/{id}/models
func (s *Server) handleUpdateSub2AccountModels(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	var req struct {
		SelectedModels []string `json:"selected_models"`
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数格式错误")
		return
	}
	cleaned := normalizeModelIDList(req.SelectedModels)
	encoded, _ := json.Marshal(cleaned)

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "更新账号模型失败")
		return
	}
	defer tx.Rollback(r.Context())

	tag, err := tx.Exec(r.Context(), `UPDATE subscription_accounts SET selected_models=$2::jsonb, updated_at=now() WHERE id=$1`, id, string(encoded))
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存模型配置失败")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err := s.store.syncAllGroupsForAccount(r.Context(), tx, id); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "同步分组路由失败："+err.Error())
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交保存失败")
		return
	}

	items, _, err := s.loadSub2Accounts(r.Context(), "WHERE a.id = $1", []any{id}, "a.id DESC", 1, 0)
	if err == nil && len(items) > 0 {
		writeJSON(w, 200, items[0])
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "selected_models": cleaned})
}
