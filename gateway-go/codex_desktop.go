package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var codexBackendAPIBase = "https://chatgpt.com/backend-api"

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

type codexResetCreditOption struct {
	ID          string  `json:"id"`
	Label       string  `json:"label"`
	Description *string `json:"description"`
	ExpiresAt   int64   `json:"expiresAt"`
}

type codexResetCreditsView struct {
	AvailableCount *int                     `json:"availableCount"`
	Options        []codexResetCreditOption `json:"options"`
	Error          *string                  `json:"error"`
}

func newRandomUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func parseFlexibleEpochSeconds(v any) int64 {
	switch t := v.(type) {
	case float64:
		sec := int64(t)
		if sec > 100_000_000_000 {
			sec /= 1000
		}
		if sec > 0 && sec < 253_402_300_800 {
			return sec
		}
	case int64:
		sec := t
		if sec > 100_000_000_000 {
			sec /= 1000
		}
		if sec > 0 && sec < 253_402_300_800 {
			return sec
		}
	case json.Number:
		if f, err := t.Float64(); err == nil {
			return parseFlexibleEpochSeconds(f)
		}
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return parseFlexibleEpochSeconds(f)
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02 15:04:05", "2006-01-02"} {
			if parsed, err := time.Parse(layout, s); err == nil {
				return parsed.Unix()
			}
		}
	}
	return 0
}

func firstEpochFromMap(m map[string]any, keys ...string) *int64 {
	for _, k := range keys {
		if raw, ok := m[k]; ok && raw != nil {
			if sec := parseFlexibleEpochSeconds(raw); sec > 0 {
				v := sec
				return &v
			}
		}
	}
	return nil
}

func firstIntFromMap(m map[string]any, keys ...string) (int, bool) {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok || raw == nil {
			continue
		}
		switch t := raw.(type) {
		case float64:
			return int(t), true
		case int64:
			return int(t), true
		case int:
			return t, true
		case json.Number:
			if i, err := t.Int64(); err == nil {
				return int(i), true
			}
		case string:
			if i, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
				return i, true
			}
		}
	}
	return 0, false
}

func firstStringFromMap(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if raw, ok := m[k]; ok && raw != nil {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func codexBackendRequest(ctx context.Context, method, path string, body io.Reader, accessToken, accountID, clientVer string) (*http.Request, error) {
	base := strings.TrimRight(codexBackendAPIBase, "/")
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	if strings.TrimSpace(accountID) != "" {
		req.Header.Set("ChatGPT-Account-Id", strings.TrimSpace(accountID))
	}
	req.Header.Set("Origin", "https://chatgpt.com")
	req.Header.Set("Referer", "https://chatgpt.com/")
	req.Header.Set("Originator", codexModelsOriginator)
	req.Header.Set("User-Agent", codexModelsUserAgentForVersion(clientVer))
	req.Header.Set("Version", clientVer)
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func parseCodexResetCreditsPayload(raw []byte, summaryCount int, errMsg string, nowUnix int64) codexResetCreditsView {
	out := codexResetCreditsView{
		Options: make([]codexResetCreditOption, 0),
	}
	if strings.TrimSpace(errMsg) != "" {
		e := strings.TrimSpace(errMsg)
		out.Error = &e
	}

	count := -1
	var items []any
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 {
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil && obj != nil {
			if supported, ok := obj["is_supported_by_plan"].(bool); ok && !supported {
				zero := 0
				out.AvailableCount = &zero
				return out
			}
			if c, ok := firstIntFromMap(obj, "available_count", "availableCount"); ok {
				count = c
			}
			for _, key := range []string{"credits", "rate_limit_reset_credits", "items", "data"} {
				if arr, ok := obj[key].([]any); ok {
					items = arr
					break
				}
			}
		} else {
			var arr []any
			if json.Unmarshal(trimmed, &arr) == nil {
				items = arr
			}
		}
	}

	for _, entry := range items {
		m, ok := entry.(map[string]any)
		if !ok || m == nil {
			continue
		}
		id := firstStringFromMap(m, "id", "credit_id", "creditId")
		expPtr := firstEpochFromMap(m, "expires_at", "expiresAt")
		resetType := firstStringFromMap(m, "reset_type", "resetType")
		status := firstStringFromMap(m, "status")
		if status == "" {
			status = "available"
		}
		if (resetType != "" && !strings.EqualFold(resetType, "codex_rate_limits")) ||
			id == "" || expPtr == nil || *expPtr <= nowUnix ||
			!strings.EqualFold(status, "available") {
			continue
		}
		label := firstStringFromMap(m, "title", "label")
		if label == "" {
			label = "额度重置券"
		}
		var descPtr *string
		if desc := firstStringFromMap(m, "description"); desc != "" {
			d := desc
			descPtr = &d
		}
		out.Options = append(out.Options, codexResetCreditOption{
			ID:          id,
			Label:       label,
			Description: descPtr,
			ExpiresAt:   *expPtr,
		})
	}
	if len(out.Options) > count {
		count = len(out.Options)
	}
	if count < 0 && summaryCount >= 0 {
		count = summaryCount
	}
	if count < 0 && out.Error == nil {
		// Upstream responded cleanly (200/404) with no credits available -> 0 instead of "未知".
		count = 0
	}
	if count >= 0 {
		c := count
		out.AvailableCount = &c
	}
	return out
}

func fetchCodexResetCredits(ctx context.Context, client *http.Client, accessToken, accountID, clientVer string, summaryCount int, nowUnix int64) codexResetCreditsView {
	req, err := codexBackendRequest(ctx, http.MethodGet, "/wham/rate-limit-reset-credits", nil, accessToken, accountID, clientVer)
	if err != nil {
		return parseCodexResetCreditsPayload(nil, summaryCount, "无法构造重置券查询请求", nowUnix)
	}
	resp, err := client.Do(req)
	if err != nil {
		return parseCodexResetCreditsPayload(nil, summaryCount, "暂时无法查询重置券次数", nowUnix)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode == http.StatusNotFound {
		return parseCodexResetCreditsPayload(nil, summaryCount, "", nowUnix)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseCodexResetCreditsPayload(nil, summaryCount, "查询重置券返回 HTTP "+strconv.Itoa(resp.StatusCode), nowUnix)
	}
	return parseCodexResetCreditsPayload(body, summaryCount, "", nowUnix)
}

func (s *Server) handleCodexAccountStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	provider, _, cred, proxyID, err := s.resolveValidAccountCredential(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号凭据失败")
		return
	}
	if provider != codexProtocol {
		writeAPIError(w, 400, "invalid_request_error", "unsupported_provider", "仅支持 OpenAI / Codex 账号查询额度")
		return
	}

	claims := parseCodexJWTClaims(cred.AccessToken)
	idClaims := parseCodexJWTClaims(cred.IDToken)
	accID := firstNonEmpty(cred.AccountID, claims.AccountID, idClaims.AccountID)
	var planVal any
	if p := firstNonEmpty(claims.PlanType, idClaims.PlanType); p != "" {
		planVal = p
	}
	nowUnix := time.Now().Unix()
	var subExpiresUnix int64
	if claims.SubscriptionExpiresAt > 0 {
		subExpiresUnix = claims.SubscriptionExpiresAt
	} else if idClaims.SubscriptionExpiresAt > 0 {
		subExpiresUnix = idClaims.SubscriptionExpiresAt
	}
	var initialSubExpires any
	if subExpiresUnix > 0 {
		initialSubExpires = subExpiresUnix
	}
	statusResp := map[string]any{
		"planType":              planVal,
		"subscriptionStartedAt": nil,
		"subscriptionExpiresAt": initialSubExpires,
		"windows":               []map[string]any{},
		"resetCredits":          nil,
		"subscriptionError":     nil,
		"usageError":            nil,
		"checkedAt":             nowUnix,
	}

	if strings.TrimSpace(cred.AccessToken) == "" {
		statusResp["usageError"] = "账号缺少有效访问令牌"
		writeJSON(w, 200, statusResp)
		return
	}

	client, cleanup, err := s.httpClientForAccountProxy(r.Context(), proxyID, 12*time.Second)
	if err != nil {
		statusResp["usageError"] = "初始化代理客户端失败: " + err.Error()
		writeJSON(w, 200, statusResp)
		return
	}
	defer cleanup()

	clientVer := resolveCodexModelsClientVersion(r.Context())

	// 1. Optional subscription period metadata (/subscriptions?account_id=...)
	if accID != "" {
		if subReq, reqErr := codexBackendRequest(r.Context(), http.MethodGet, "/subscriptions?account_id="+url.QueryEscape(accID), nil, cred.AccessToken, accID, clientVer); reqErr == nil {
			if subResp, doErr := client.Do(subReq); doErr == nil {
				subBody, _ := io.ReadAll(io.LimitReader(subResp.Body, 256*1024))
				_ = subResp.Body.Close()
				if subResp.StatusCode >= 200 && subResp.StatusCode < 300 {
					var subMap map[string]any
					if json.Unmarshal(subBody, &subMap) == nil && subMap != nil {
						if p := firstStringFromMap(subMap, "plan_type"); p != "" {
							statusResp["planType"] = p
						}
						if started := firstEpochFromMap(subMap, "active_since", "active_from", "subscription_started_at", "started_at", "start_date", "created_at"); started != nil {
							statusResp["subscriptionStartedAt"] = *started
						}
						if until := firstEpochFromMap(subMap, "active_until"); until != nil {
							statusResp["subscriptionExpiresAt"] = *until
							subExpiresUnix = *until
						}
					}
				}
			}
		}
	}

	// 2. Query /wham/usage for 5h / weekly / 24h windows & reset credit summary count
	summaryCount := -1
	req, err := codexBackendRequest(r.Context(), http.MethodGet, "/wham/usage", nil, cred.AccessToken, accID, clientVer)
	if err != nil {
		statusResp["usageError"] = "无法构造额度查询请求"
	} else if resp, doErr := client.Do(req); doErr != nil {
		statusResp["usageError"] = "暂时无法连接上游查询额度"
	} else {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		_ = resp.Body.Close()
		if resp.StatusCode != 200 {
			statusResp["usageError"] = "上游额度查询返回 HTTP " + strconv.Itoa(resp.StatusCode)
		} else {
			var wham struct {
				PlanType  string `json:"plan_type"`
				RateLimit struct {
					PrimaryWindow *struct {
						UsedPercent        *float64 `json:"used_percent"`
						LimitWindowSeconds int64    `json:"limit_window_seconds"`
						ResetAt            any      `json:"reset_at"`
						ResetAfterSeconds  int64    `json:"reset_after_seconds"`
					} `json:"primary_window"`
					SecondaryWindow *struct {
						UsedPercent        *float64 `json:"used_percent"`
						LimitWindowSeconds int64    `json:"limit_window_seconds"`
						ResetAt            any      `json:"reset_at"`
						ResetAfterSeconds  int64    `json:"reset_after_seconds"`
					} `json:"secondary_window"`
				} `json:"rate_limit"`
				ResetCredits *struct {
					AvailableCount *int `json:"available_count"`
				} `json:"rate_limit_reset_credits"`
			}
			if json.Unmarshal(body, &wham) == nil {
				if wham.PlanType != "" && statusResp["planType"] == nil {
					statusResp["planType"] = wham.PlanType
				}
				if wham.ResetCredits != nil && wham.ResetCredits.AvailableCount != nil {
					summaryCount = *wham.ResetCredits.AvailableCount
				}
				type winItem struct {
					dur  int64
					data map[string]any
				}
				winMap := make(map[int64]map[string]any, 2)
				addWin := func(dur int64, used *float64, resetAtRaw any, resetAfter int64) {
					if dur <= 0 {
						return
					}
					if _, exists := winMap[dur]; exists {
						return
					}
					var usedVal any
					if used != nil {
						u := *used
						if u < 0 {
							u = 0
						} else if u > 100 {
							u = 100
						}
						usedVal = u
					}
					var resetVal any
					if sec := parseFlexibleEpochSeconds(resetAtRaw); sec > 0 {
						resetVal = sec
					} else if resetAfter > 0 && resetAfter <= dur {
						resetVal = nowUnix + resetAfter
					}
					winMap[dur] = map[string]any{
						"durationSeconds": dur,
						"usedPercent":     usedVal,
						"resetsAt":        resetVal,
					}
				}
				if w1 := wham.RateLimit.PrimaryWindow; w1 != nil {
					addWin(w1.LimitWindowSeconds, w1.UsedPercent, w1.ResetAt, w1.ResetAfterSeconds)
				}
				if w2 := wham.RateLimit.SecondaryWindow; w2 != nil {
					addWin(w2.LimitWindowSeconds, w2.UsedPercent, w2.ResetAt, w2.ResetAfterSeconds)
				}
				sorted := make([]winItem, 0, len(winMap))
				for dur, data := range winMap {
					sorted = append(sorted, winItem{dur: dur, data: data})
				}
				sort.Slice(sorted, func(i, j int) bool { return sorted[i].dur < sorted[j].dur })
				var p5, p7 *float64
				var r5, r7 *time.Time
				wins := make([]map[string]any, 0, len(sorted))
				for _, item := range sorted {
					var resetUnix int64
					if rv, ok := item.data["resetsAt"].(int64); ok && rv > 0 {
						resetUnix = rv
					}
					var winStart time.Time
					if resetUnix > nowUnix {
						winStart = time.Unix(resetUnix-item.dur, 0).UTC()
					} else {
						winStart = time.Unix(nowUnix-item.dur, 0).UTC()
					}
					if s.store != nil && s.store.pool != nil {
						var reqs, toks, costMicro int64
						if qErr := s.store.pool.QueryRow(r.Context(), `
SELECT count(*),
       COALESCE(SUM(input_tokens + output_tokens), 0),
       COALESCE(SUM(cost_micro), 0)
FROM request_logs
WHERE subscription_account_id = $1 AND created_at >= $2`, id, winStart).Scan(&reqs, &toks, &costMicro); qErr == nil && (reqs > 0 || toks > 0 || costMicro > 0) {
							item.data["windowStats"] = map[string]int64{
								"requests":  reqs,
								"tokens":    toks,
								"costMicro": costMicro,
							}
						}
					}
					if uv, ok := item.data["usedPercent"].(float64); ok {
						uCopy := uv
						var rCopy *time.Time
						if resetUnix > 0 {
							t := time.Unix(resetUnix, 0).UTC()
							rCopy = &t
						}
						if item.dur <= 86400 {
							p5 = &uCopy
							r5 = rCopy
						} else {
							p7 = &uCopy
							r7 = rCopy
						}
					}
					wins = append(wins, item.data)
				}
				statusResp["windows"] = wins
				var subExpTime *time.Time
				if subExpiresUnix > 0 {
					t := time.Unix(subExpiresUnix, 0).UTC()
					subExpTime = &t
				}
				planStr, _ := statusResp["planType"].(string)
				s.persistCodexUsageSnapshot(r.Context(), id, p5, r5, p7, r7, planStr, nil, nil, subExpTime)
			}
		}
	}

	// 3. Query /wham/rate-limit-reset-credits for available count & redeemable reset vouchers
	statusResp["resetCredits"] = fetchCodexResetCredits(r.Context(), client, cred.AccessToken, accID, clientVer, summaryCount, nowUnix)
	writeJSON(w, 200, statusResp)
}

func (s *Server) handleResetCodexQuota(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的账号 ID")
		return
	}
	var reqBody struct {
		CreditID string `json:"creditId"`
	}
	if err := decodeJSON(r, 16*1024, &reqBody); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数格式无效")
		return
	}
	creditID := strings.TrimSpace(reqBody.CreditID)
	if creditID == "" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请选择要使用的重置券")
		return
	}

	provider, _, cred, proxyID, err := s.resolveValidAccountCredential(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "账号不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号凭据失败")
		return
	}
	if provider != codexProtocol {
		writeAPIError(w, 400, "invalid_request_error", "unsupported_provider", "仅支持 OpenAI / Codex 账号重置额度")
		return
	}
	claims := parseCodexJWTClaims(cred.AccessToken)
	accID := firstNonEmpty(cred.AccountID, claims.AccountID)
	if accID == "" {
		writeAPIError(w, 400, "invalid_request_error", "missing_account_id", "授权中缺少 ChatGPT 账号标识")
		return
	}

	client, cleanup, err := s.httpClientForAccountProxy(r.Context(), proxyID, 15*time.Second)
	if err != nil {
		writeAPIError(w, 502, "upstream_error", "proxy_error", "初始化代理客户端失败: "+err.Error())
		return
	}
	defer cleanup()

	clientVer := resolveCodexModelsClientVersion(r.Context())
	nowUnix := time.Now().Unix()
	credits := fetchCodexResetCredits(r.Context(), client, cred.AccessToken, accID, clientVer, -1, nowUnix)
	if credits.Error != nil && *credits.Error != "" {
		writeAPIError(w, 502, "upstream_error", "credits_fetch_failed", *credits.Error)
		return
	}
	found := false
	for _, opt := range credits.Options {
		if opt.ID == creditID {
			found = true
			break
		}
	}
	if !found {
		writeAPIError(w, 409, "invalid_request_error", "credit_unavailable", "该重置券不可用，请刷新后重新选择")
		return
	}

	payload, _ := json.Marshal(map[string]string{
		"credit_id":         creditID,
		"redeem_request_id": newRandomUUIDv4(),
	})
	req, err := codexBackendRequest(r.Context(), http.MethodPost, "/wham/rate-limit-reset-credits/consume", bytes.NewReader(payload), cred.AccessToken, accID, clientVer)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "无法构造重置额度请求")
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		writeAPIError(w, 502, "upstream_error", "reset_failed", "连接上游重置额度失败: "+err.Error())
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBody))
		if len(msg) > 180 {
			msg = msg[:180] + "..."
		}
		writeAPIError(w, 502, "upstream_error", "reset_failed", fmt.Sprintf("上游重置额度返回 HTTP %d: %s", resp.StatusCode, msg))
		return
	}
	var res struct {
		WindowsReset *int `json:"windows_reset"`
	}
	if json.Unmarshal(respBody, &res) != nil || res.WindowsReset == nil || *res.WindowsReset < 0 {
		writeAPIError(w, 502, "upstream_error", "reset_unconfirmed", "上游未确认重置结果，请核对剩余次数和额度")
		return
	}
	writeJSON(w, 200, map[string]int{"windowsReset": *res.WindowsReset})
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
