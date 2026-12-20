package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func resolveCodexHomeDir() string {
	if custom := strings.TrimSpace(os.Getenv("SAKURA_CODEX_HOME")); custom != "" {
		return custom
	}
	if home := strings.TrimSpace(os.Getenv("CODEX_HOME")); home != "" {
		return home
	}
	if userHome, err := os.UserHomeDir(); err == nil && userHome != "" {
		return filepath.Join(userHome, ".codex")
	}
	return ""
}

func currentDesktopCodexAccountID() string {
	dir := resolveCodexHomeDir()
	if dir == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(dir, "auth.json"))
	if err != nil {
		return ""
	}
	var doc struct {
		Tokens struct {
			AccountID   string `json:"account_id"`
			AccessToken string `json:"access_token"`
		} `json:"tokens"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	if doc.Tokens.AccountID != "" {
		return doc.Tokens.AccountID
	}
	return parseCodexJWTClaims(doc.Tokens.AccessToken).AccountID
}

func (s *Server) handleListCodexDesktopAccounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rows, err := s.store.pool.Query(r.Context(), `
SELECT id, identity, credential_nonce, credential_ciphertext, credential_format, enabled
FROM subscription_accounts
WHERE provider=$1 AND enabled
ORDER BY id DESC`, codexProtocol)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取 Codex 账号列表失败")
		return
	}
	defer rows.Close()

	activeID := currentDesktopCodexAccountID()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var identity string
		var nonce, cipher []byte
		var format int
		var enabled bool
		if err := rows.Scan(&id, &identity, &nonce, &cipher, &format, &enabled); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "解析 Codex 账号失败")
			return
		}
		cred, decErr := s.store.openSubscriptionCredential(codexProtocol, identity, format, nonce, cipher)
		if decErr != nil {
			continue
		}
		claims := parseCodexJWTClaims(cred.AccessToken)
		if claims.Email == "" && cred.IDToken != "" {
			idClaims := parseCodexJWTClaims(cred.IDToken)
			if idClaims.Email != "" {
				claims.Email = idClaims.Email
			}
			if claims.PlanType == "" {
				claims.PlanType = idClaims.PlanType
			}
		}
		name := firstNonEmpty(cred.Email, claims.Email, cred.AccountID, identity)
		var plan any
		if claims.PlanType != "" {
			plan = claims.PlanType
		}
		accID := firstNonEmpty(cred.AccountID, claims.AccountID, identity)
		list = append(list, map[string]any{
			"id":           id,
			"name":         name,
			"plan":         plan,
			"active":       activeID != "" && accID == activeID,
			"desktopReady": cred.AccessToken != "",
		})
	}
	if err := rows.Err(); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取 Codex 账号中断")
		return
	}
	writeJSON(w, 200, map[string]any{"data": list})
}

func (s *Server) handleSwitchCodexDesktop(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		AccountID int64 `json:"accountId"`
	}
	if decodeJSON(r, 4096, &req) != nil || req.AccountID <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请指定有效的 Codex 账号 ID")
		return
	}
	dir := resolveCodexHomeDir()
	if dir == "" {
		writeAPIError(w, 400, "invalid_request_error", "codex_home_unavailable", "未找到 Codex 目录，请在「GPT 账号工具」导出 auth.json 后手动替换")
		return
	}
	var identity string
	var nonce, cipher []byte
	var format int
	err := s.store.pool.QueryRow(r.Context(), `
SELECT identity, credential_nonce, credential_ciphertext, credential_format
FROM subscription_accounts WHERE id=$1 AND provider=$2 AND enabled`, req.AccountID, codexProtocol).Scan(&identity, &nonce, &cipher, &format)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "Codex 账号不存在或已停用")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取 Codex 账号失败")
		return
	}
	cred, err := s.store.openSubscriptionCredential(codexProtocol, identity, format, nonce, cipher)
	if err != nil || cred.AccessToken == "" {
		writeAPIError(w, 400, "invalid_request_error", "credential_unavailable", "账号缺少可用的 OAuth 凭据，请重新授权")
		return
	}
	authDoc := BuildOfficialAuthJSON(CodexExtractedAccount{
		Email:        cred.Email,
		AccessToken:  cred.AccessToken,
		RefreshToken: cred.RefreshToken,
		IDToken:      cred.IDToken,
		AccountID:    firstNonEmpty(cred.AccountID, identity),
		UserID:       cred.UserID,
		PlanType:     parseCodexJWTClaims(cred.AccessToken).PlanType,
		ExpiresAt:    cred.ExpiresAt,
	})
	authJSON, err := json.MarshalIndent(authDoc, "", "  ")
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "生成 Codex auth.json 失败")
		return
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "codex_home_unavailable", "无法写入 Codex 目录（Docker 环境请在「GPT 账号工具」导出 auth.json，或挂载宿主机 ~/.codex 目录）")
		return
	}
	target := filepath.Join(dir, "auth.json")
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, authJSON, 0600); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "codex_home_unavailable", "无法写入 auth.json（Docker 环境请在「GPT 账号工具」导出 auth.json）")
		return
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		writeAPIError(w, 500, "server_error", "internal_error", "替换 auth.json 失败")
		return
	}
	writeJSON(w, 200, map[string]int64{"accountId": req.AccountID})
}

func (s *Server) handleCodexAccountStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	var identity string
	var nonce, cipher []byte
	var format int
	err = s.store.pool.QueryRow(r.Context(), `
SELECT identity, credential_nonce, credential_ciphertext, credential_format
FROM subscription_accounts WHERE id=$1 AND provider=$2`, id, codexProtocol).Scan(&identity, &nonce, &cipher, &format)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号失败")
		return
	}
	cred, err := s.store.openSubscriptionCredential(codexProtocol, identity, format, nonce, cipher)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "解密账号凭据失败")
		return
	}
	claims := parseCodexJWTClaims(cred.AccessToken)
	var planVal any
	if claims.PlanType != "" {
		planVal = claims.PlanType
	}
	nowUnix := time.Now().Unix()
	statusResp := map[string]any{
		"planType":                planVal,
		"subscriptionStartedAt":   nil,
		"subscriptionExpiresAt":   nil,
		"windows":                 []map[string]any{},
		"resetCredits":            nil,
		"subscriptionError":       nil,
		"usageError":              nil,
		"checkedAt":               nowUnix,
	}

	if cred.AccessToken == "" {
		statusResp["usageError"] = "账号缺少有效访问令牌"
		writeJSON(w, 200, statusResp)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "https://chatgpt.com/backend-api/wham/usage", nil)
	if err != nil {
		statusResp["usageError"] = "无法构造额度查询请求"
		writeJSON(w, 200, statusResp)
		return
	}
	req.Header.Set("Authorization", "Bearer "+cred.AccessToken)
	if accID := firstNonEmpty(cred.AccountID, claims.AccountID); accID != "" {
		req.Header.Set("ChatGPT-Account-Id", accID)
	}
	req.Header.Set("originator", "codex_cli_rs")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		statusResp["usageError"] = "暂时无法连接上游查询额度"
		writeJSON(w, 200, statusResp)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode != 200 {
		statusResp["usageError"] = "上游额度查询返回 HTTP " + strconv.Itoa(resp.StatusCode)
		writeJSON(w, 200, statusResp)
		return
	}
	var wham struct {
		PlanType  string `json:"plan_type"`
		RateLimit struct {
			PrimaryWindow *struct {
				UsedPercent        float64 `json:"used_percent"`
				LimitWindowSeconds int64   `json:"limit_window_seconds"`
				ResetAt            int64   `json:"reset_at"`
			} `json:"primary_window"`
			SecondaryWindow *struct {
				UsedPercent        float64 `json:"used_percent"`
				LimitWindowSeconds int64   `json:"limit_window_seconds"`
				ResetAt            int64   `json:"reset_at"`
			} `json:"secondary_window"`
		} `json:"rate_limit"`
	}
	if json.Unmarshal(body, &wham) == nil {
		if wham.PlanType != "" {
			statusResp["planType"] = wham.PlanType
		}
		wins := make([]map[string]any, 0, 2)
		if w1 := wham.RateLimit.PrimaryWindow; w1 != nil && w1.LimitWindowSeconds > 0 {
			wins = append(wins, map[string]any{
				"durationSeconds": w1.LimitWindowSeconds,
				"usedPercent":     w1.UsedPercent,
				"resetsAt":        w1.ResetAt,
			})
		}
		if w2 := wham.RateLimit.SecondaryWindow; w2 != nil && w2.LimitWindowSeconds > 0 {
			wins = append(wins, map[string]any{
				"durationSeconds": w2.LimitWindowSeconds,
				"usedPercent":     w2.UsedPercent,
				"resetsAt":        w2.ResetAt,
			})
		}
		statusResp["windows"] = wins
	}
	writeJSON(w, 200, statusResp)
}

func (s *Server) handleStartCodexDesktopOAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	poolID, err := s.store.ensureDefaultCodexPool(r.Context(), currentUser(r).ID)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "无法准备默认 Codex 账号池")
		return
	}
	state, err := randomHex(32)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "生成授权状态失败")
		return
	}
	verifier, err := randomHex(32)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "生成授权校验码失败")
		return
	}
	digest := sha256.Sum256([]byte(verifier))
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
	pending := pendingSubscriptionAuthorization{
		groupID:  poolID,
		ownerID:  currentUser(r).ID,
		provider: codexProtocol,
		verifier: verifier,
		expires:  time.Now().Add(10 * time.Minute),
	}
	if !s.subscriptionAuth.add(state, pending) {
		writeAPIError(w, 503, "server_error", "authorization_busy", "待确认的授权过多，请稍后再试")
		return
	}
	writeJSON(w, 200, map[string]string{
		"url":   codexAuthorizeURL + "?" + params.Encode(),
		"state": state,
	})
}

func (s *Server) handleConfirmCodexDesktopOAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		State    string `json:"state"`
		Callback string `json:"callback"`
	}
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil || len(req.State) != 64 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的授权参数")
		return
	}
	// Look up pending group ID via a direct acquire across current owner.
	s.subscriptionAuth.mu.Lock()
	entry, exists := s.subscriptionAuth.pending[req.State]
	s.subscriptionAuth.mu.Unlock()
	if !exists {
		writeAPIError(w, 400, "invalid_request_error", "invalid_state", "授权状态无效或已过期")
		return
	}
	pending, ok := s.subscriptionAuth.acquire(req.State, entry.groupID, currentUser(r).ID)
	if !ok {
		writeAPIError(w, 400, "invalid_request_error", "invalid_state", "授权状态无效或已过期")
		return
	}
	retry := false
	defer func() { s.subscriptionAuth.finish(req.State, retry) }()

	code, err := codexCallbackCode(req.Callback, req.State)
	if err != nil {
		retry = true
		writeAPIError(w, 400, "invalid_request_error", "invalid_callback", "回调地址格式无效")
		return
	}
	cred, err := s.finishCodexOAuth(r.Context(), code, pending.verifier)
	if err != nil || !cred.valid(codexProtocol, time.Now()) {
		writeAPIError(w, 502, "upstream_error", "authorization_failed", "Codex 授权交换失败")
		return
	}
	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存授权账号失败")
		return
	}
	defer tx.Rollback(r.Context())
	if err := s.store.attachSubscriptionAccount(r.Context(), tx, pending.groupID, codexProtocol, cred, true); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存授权账号失败")
		return
	}
	var accID int64
	_ = tx.QueryRow(r.Context(), `SELECT id FROM subscription_accounts WHERE provider=$1 AND identity=$2`, codexProtocol, cred.identity(codexProtocol)).Scan(&accID)
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交授权账号失败")
		return
	}
	writeJSON(w, 200, map[string]int64{"id": accID})
}
