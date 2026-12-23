package main

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/png"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

type codexJWTClaims struct {
	AccountID             string
	UserID                string
	OrganizationID        string
	PlanType              string
	Email                 string
	AuthProvider          string
	ExpiresAt             int64
	SubscriptionExpiresAt int64
}

func parseCodexJWTClaims(token string) codexJWTClaims {
	var out codexJWTClaims
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 || len(parts[1]) == 0 || len(parts[1]) > 65536 {
		return out
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		padded := parts[1] + strings.Repeat("=", (4-len(parts[1])%4)%4)
		raw, err = base64.URLEncoding.DecodeString(padded)
		if err != nil {
			return out
		}
	}
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil {
		return out
	}
	auth, _ := payload["https://api.openai.com/auth"].(map[string]any)
	out.AccountID = firstNonEmpty(
		mapString(auth, "chatgpt_account_id"),
		mapString(auth, "account_id"),
	)
	out.UserID = firstNonEmpty(
		mapString(auth, "chatgpt_user_id"),
		mapString(auth, "user_id"),
		mapString(payload, "sub"),
	)
	out.OrganizationID = firstNonEmpty(
		mapString(auth, "organization_id"),
		mapString(auth, "poid"),
	)
	out.PlanType = mapString(auth, "chatgpt_plan_type")
	out.Email = firstNonEmpty(
		mapString(payload, "email"),
		mapString(auth, "email"),
	)
	out.AuthProvider = mapString(payload, "auth_provider")
	if exp := mapUnixTime(payload["exp"]); exp > 0 {
		out.ExpiresAt = exp
	}
	if subExp := mapUnixTime(auth["chatgpt_subscription_active_until"]); subExp > 0 {
		out.SubscriptionExpiresAt = subExp
	}
	return out
}

func mapString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case json.Number:
		return strings.TrimSpace(t.String())
	case float64:
		return strconv.FormatInt(int64(t), 10)
	default:
		return ""
	}
}

func mapUnixTime(v any) int64 {
	if v == nil {
		return 0
	}
	switch t := v.(type) {
	case float64:
		n := int64(t)
		if n >= 1_000_000_000_000 {
			return n / 1000
		}
		return n
	case int64:
		if t >= 1_000_000_000_000 {
			return t / 1000
		}
		return t
	case json.Number:
		if n, err := t.Int64(); err == nil {
			if n >= 1_000_000_000_000 {
				return n / 1000
			}
			return n
		}
		if f, err := t.Float64(); err == nil {
			n := int64(f)
			if n >= 1_000_000_000_000 {
				return n / 1000
			}
			return n
		}
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			if n >= 1_000_000_000_000 {
				return n / 1000
			}
			return n
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z07:00"} {
			if parsed, err := time.Parse(layout, s); err == nil {
				return parsed.Unix()
			}
		}
	}
	return 0
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// CodexExtractedAccount is the normalized representation of an OpenAI / Codex OAuth
// account used to produce Sub2API, Cockpit Tools, and single-account Codex auth.json configs.
type CodexExtractedAccount struct {
	AccessToken     string `json:"access_token"`
	RefreshToken    string `json:"refresh_token"`
	IDToken         string `json:"id_token,omitempty"`
	ClientID        string `json:"client_id"`
	AccountID       string `json:"chatgpt_account_id"`
	UserID          string `json:"chatgpt_user_id,omitempty"`
	OrganizationID  string `json:"organization_id,omitempty"`
	PlanType        string `json:"plan_type,omitempty"`
	AuthProvider    string `json:"auth_provider,omitempty"`
	Email           string `json:"email"`
	AccountName     string `json:"account_name,omitempty"`
	ExpiresAt       int64  `json:"expires_at"`
	LastRefresh     string `json:"last_refresh"`
	AccountPassword string `json:"-"`
	TwoFactorSecret string `json:"-"`
	AccountNote     string `json:"-"`
}

func (a *CodexExtractedAccount) normalize() {
	accessClaims := parseCodexJWTClaims(a.AccessToken)
	idClaims := parseCodexJWTClaims(a.IDToken)
	a.ClientID = firstNonEmpty(a.ClientID, codexOAuthClient)
	a.AccountID = firstNonEmpty(a.AccountID, accessClaims.AccountID, idClaims.AccountID)
	a.UserID = firstNonEmpty(a.UserID, idClaims.UserID, accessClaims.UserID)
	a.OrganizationID = firstNonEmpty(a.OrganizationID, idClaims.OrganizationID, accessClaims.OrganizationID)
	a.PlanType = firstNonEmpty(a.PlanType, idClaims.PlanType, accessClaims.PlanType)
	a.AuthProvider = firstNonEmpty(a.AuthProvider, idClaims.AuthProvider, accessClaims.AuthProvider)
	a.Email = firstNonEmpty(a.Email, idClaims.Email, accessClaims.Email)
	a.AccountName = firstNonEmpty(a.AccountName, a.Email, a.AccountID)
	if a.ExpiresAt <= 0 {
		a.ExpiresAt = accessClaims.ExpiresAt
	}
	if a.ExpiresAt <= 0 {
		a.ExpiresAt = idClaims.ExpiresAt
	}
	if a.LastRefresh == "" {
		a.LastRefresh = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
}

func (a CodexExtractedAccount) toSubscriptionCredential() subscriptionCredential {
	a.normalize()
	return subscriptionCredential{
		AccessToken:  a.AccessToken,
		RefreshToken: a.RefreshToken,
		IDToken:      a.IDToken,
		Email:        a.Email,
		ClientID:     a.ClientID,
		AccountID:    a.AccountID,
		UserID:       a.UserID,
		ExpiresAt:    a.ExpiresAt,
	}
}

func codexAccountFromSubscription(cred subscriptionCredential, fallbackName string) CodexExtractedAccount {
	acc := CodexExtractedAccount{
		AccessToken:  cred.AccessToken,
		RefreshToken: cred.RefreshToken,
		IDToken:      cred.IDToken,
		ClientID:     cred.ClientID,
		AccountID:    cred.AccountID,
		UserID:       cred.UserID,
		Email:        cred.Email,
		AccountName:  fallbackName,
		ExpiresAt:    cred.ExpiresAt,
	}
	acc.normalize()
	return acc
}

// Sub2APIDataExport matches Wei-Shaw/sub2api data file format (`sub2api-data` v1).
type Sub2APIDataExport struct {
	ExportedAt string                 `json:"exported_at"`
	Proxies    []any                  `json:"proxies"`
	Accounts   []Sub2APIAccountExport `json:"accounts"`
	Type       string                 `json:"type"`
	Version    int                    `json:"version"`
}

type Sub2APIAccountExport struct {
	Name               string         `json:"name"`
	Platform           string         `json:"platform"`
	Type               string         `json:"type"`
	Credentials        map[string]any `json:"credentials"`
	Extra              map[string]any `json:"extra,omitempty"`
	Concurrency        int            `json:"concurrency"`
	Priority           int            `json:"priority"`
	ExpiresAt          *int64         `json:"expires_at,omitempty"`
	AutoPauseOnExpired *bool          `json:"auto_pause_on_expired,omitempty"`
}

// BuildSub2APIExport generates a Sub2API v1 data import bundle compatible with Sub2API Admin Data Import.
func BuildSub2APIExport(accounts []CodexExtractedAccount) Sub2APIDataExport {
	items := make([]Sub2APIAccountExport, 0, len(accounts))
	for _, acc := range accounts {
		acc.normalize()
		creds := map[string]any{
			"access_token": acc.AccessToken,
		}
		if acc.ExpiresAt > 0 {
			creds["expires_at"] = time.Unix(acc.ExpiresAt, 0).UTC().Format("2006-01-02T15:04:05.000Z")
		}
		if acc.RefreshToken != "" {
			creds["refresh_token"] = acc.RefreshToken
			creds["client_id"] = firstNonEmpty(acc.ClientID, codexOAuthClient)
		}
		if acc.IDToken != "" {
			creds["id_token"] = acc.IDToken
		}
		if acc.Email != "" {
			creds["email"] = acc.Email
		}
		if acc.AccountID != "" {
			creds["chatgpt_account_id"] = acc.AccountID
		}
		if acc.UserID != "" {
			creds["chatgpt_user_id"] = acc.UserID
		}
		if acc.OrganizationID != "" {
			creds["organization_id"] = acc.OrganizationID
		}
		if acc.PlanType != "" {
			creds["plan_type"] = acc.PlanType
		}

		var extra map[string]any
		if acc.AuthProvider != "" {
			extra = map[string]any{"auth_provider": acc.AuthProvider}
		}

		item := Sub2APIAccountExport{
			Name:        firstNonEmpty(acc.AccountName, acc.Email, acc.AccountID, "openai-oauth"),
			Platform:    "openai",
			Type:        "oauth",
			Credentials: creds,
			Extra:       extra,
			Concurrency: 3,
			Priority:    50,
		}
		if acc.RefreshToken == "" && acc.ExpiresAt > 0 {
			exp := acc.ExpiresAt
			pause := true
			item.ExpiresAt = &exp
			item.AutoPauseOnExpired = &pause
		}
		items = append(items, item)
	}
	return Sub2APIDataExport{
		ExportedAt: time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		Proxies:    []any{},
		Accounts:   items,
		Type:       "sub2api-data",
		Version:    1,
	}
}

// BuildCockpitToolsExport generates Cockpit Tools portable JSON accepted by jlcodes99/cockpit-tools.
func BuildCockpitToolsExport(accounts []CodexExtractedAccount, includeSensitive bool) []map[string]any {
	out := make([]map[string]any, 0, len(accounts))
	for _, acc := range accounts {
		acc.normalize()
		expired := ""
		if acc.ExpiresAt > 0 {
			expired = time.Unix(acc.ExpiresAt, 0).UTC().Format("2006-01-02T15:04:05.000Z")
		}
		entry := map[string]any{
			"id_token":      acc.IDToken,
			"access_token":  acc.AccessToken,
			"refresh_token": acc.RefreshToken,
			"account_id":    acc.AccountID,
			"last_refresh":  acc.LastRefresh,
			"email":         acc.Email,
			"type":          "codex",
			"expired":       expired,
		}
		if acc.AccountName != "" {
			entry["account_name"] = acc.AccountName
		}
		if includeSensitive {
			if acc.AccountPassword != "" {
				entry["account_password"] = acc.AccountPassword
			}
			if acc.TwoFactorSecret != "" {
				entry["two_factor_secret"] = acc.TwoFactorSecret
			}
			if acc.AccountNote != "" {
				entry["account_note"] = acc.AccountNote
			}
		}
		out = append(out, entry)
	}
	return out
}

// BuildOfficialAuthJSON generates official single-account Codex CLI ~/.codex/auth.json format.
func BuildOfficialAuthJSON(acc CodexExtractedAccount) map[string]any {
	acc.normalize()
	return map[string]any{
		"OPENAI_API_KEY": nil,
		"tokens": map[string]any{
			"id_token":      acc.IDToken,
			"access_token":  acc.AccessToken,
			"refresh_token": acc.RefreshToken,
			"account_id":    acc.AccountID,
		},
		"last_refresh": acc.LastRefresh,
		"type":         "codex",
	}
}

// BuildCPAExport generates the CPA (CLI Proxy API) JSON credential format matching gpt-token-extractor.
func BuildCPAExport(acc CodexExtractedAccount) map[string]any {
	acc.normalize()
	tz := time.FixedZone("CST", 8*3600)
	now := time.Now().In(tz)
	expired := ""
	if acc.ExpiresAt > 0 {
		expired = time.Unix(acc.ExpiresAt, 0).In(tz).Format("2006-01-02T15:04:05+08:00")
	}
	return map[string]any{
		"access_token":  acc.AccessToken,
		"account_id":    acc.AccountID,
		"disabled":      false,
		"email":         acc.Email,
		"expired":       expired,
		"id_token":      acc.IDToken,
		"last_refresh":  now.Format("2006-01-02T15:04:05+08:00"),
		"refresh_token": acc.RefreshToken,
		"type":          "codex",
	}
}

// BuildCPACredentialFilename returns a safe codex-{email}-plus.json filename matching gpt-token-extractor.
func BuildCPACredentialFilename(email string) string {
	clean := strings.TrimSpace(email)
	if clean == "" {
		clean = "account"
	}
	var b strings.Builder
	for _, r := range clean {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '@' || r == '.' || r == '-' || r == '_' || r == '+' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		out = "account"
	}
	return "codex-" + out + "-plus.json"
}

// ParseCodexImportJSON strictly parses Sub2API export, Cockpit Tools export, official auth.json, or Sakura raw array.
func ParseCodexImportJSON(raw []byte) ([]subscriptionCredential, string, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return nil, "", errors.New("空的导入 JSON")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, "", fmt.Errorf("JSON 格式无效: %w", err)
	}
	// Reject any trailing non-whitespace JSON tokens (P1-06).
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, "", errors.New("JSON 包含多余的尾随内容")
	}

	var entries []map[string]any
	format := "cockpit"

	switch v := root.(type) {
	case []any:
		for i, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, "", fmt.Errorf("第 %d 项不是合法对象", i+1)
			}
			entries = append(entries, m)
		}
	case map[string]any:
		dataObj := v
		if nested, ok := v["data"].(map[string]any); ok {
			// Validate outer wrapper type (reject non-string or unsupported values) and version (P1-06).
			if rawType, hasType := v["type"]; hasType && rawType != nil {
				tStr, ok := rawType.(string)
				if !ok {
					return nil, "sub2api", errors.New("外层 type 字段必须为字符串")
				}
				if t := strings.ToLower(strings.TrimSpace(tStr)); t != "" && t != "sub2api-data" && t != "sub2api-bundle" {
					return nil, "sub2api", fmt.Errorf("不支持的外层数据类型: %s", t)
				}
			}
			if verRaw, hasVer := v["version"]; hasVer && verRaw != nil {
				if mapInt(verRaw) != 1 {
					return nil, "sub2api", fmt.Errorf("不支持的外层导出版本: %v（仅支持 version=1）", verRaw)
				}
			}
			dataObj = nested
		}
		if accs, ok := dataObj["accounts"].([]any); ok {
			format = "sub2api"
			if rawType, hasType := dataObj["type"]; hasType && rawType != nil {
				tStr, ok := rawType.(string)
				if !ok {
					return nil, format, errors.New("Sub2API type 字段必须为字符串")
				}
				if t := strings.ToLower(strings.TrimSpace(tStr)); t != "" && t != "sub2api-data" && t != "sub2api-bundle" {
					return nil, format, fmt.Errorf("不支持的 Sub2API 数据类型: %s", t)
				}
			}
			if verRaw, hasVer := dataObj["version"]; hasVer && verRaw != nil {
				ver := mapInt(verRaw)
				if ver != 1 {
					return nil, format, fmt.Errorf("不支持的 Sub2API 导出版本: %v（仅支持 version=1）", verRaw)
				}
			}
			for i, item := range accs {
				m, ok := item.(map[string]any)
				if !ok {
					return nil, format, fmt.Errorf("第 %d 个账号不是合法对象", i+1)
				}
				entries = append(entries, m)
			}
		} else {
			if _, hasTokens := v["tokens"].(map[string]any); hasTokens {
				if _, hasAPIKeyField := v["OPENAI_API_KEY"]; hasAPIKeyField {
					format = "auth_json"
				}
			}
			entries = append(entries, v)
		}
	default:
		return nil, "", errors.New("不支持的 JSON 顶层结构")
	}

	if len(entries) == 0 || len(entries) > 500 {
		return nil, "", errors.New("账号数量必须在 1 到 500 之间")
	}

	now := time.Now()
	result := make([]subscriptionCredential, 0, len(entries))
	seen := make(map[string]bool, len(entries))

	for i, item := range entries {
		if rawType, hasType := item["type"]; hasType && rawType != nil {
			if _, ok := rawType.(string); !ok {
				return nil, format, fmt.Errorf("第 %d 个账号 type 字段必须为字符串", i+1)
			}
		}
		var cred subscriptionCredential
		var err error
		if format == "sub2api" {
			platform := strings.ToLower(mapString(item, "platform"))
			accType := strings.ToLower(mapString(item, "type"))
			if platform != "" && platform != "openai" {
				continue
			}
			if accType != "" && accType != "oauth" {
				continue
			}
			src, _ := item["credentials"].(map[string]any)
			if src == nil {
				return nil, format, fmt.Errorf("第 %d 个账号缺少 credentials", i+1)
			}
			cred, err = extractCodexCredentialFromMap(src, nil, mapString(item, "name"), item["expires_at"])
		} else {
			if itemType := strings.ToLower(mapString(item, "type")); itemType != "" && itemType != "codex" {
				return nil, format, fmt.Errorf("第 %d 个账号 type 不受支持: %s（仅支持 codex）", i+1, itemType)
			}
			tokens, _ := item["tokens"].(map[string]any)
			cred, err = extractCodexCredentialFromMap(item, tokens, mapString(item, "account_name"), item["expired"])
		}
		if err != nil {
			return nil, format, fmt.Errorf("第 %d 个账号: %w", i+1, err)
		}
		if cred.AccountID == "" {
			return nil, format, fmt.Errorf("第 %d 个账号缺少 chatgpt_account_id / account_id", i+1)
		}
		if !cred.valid(codexProtocol, now) && (cred.RefreshToken == "" || !credentialCanRefresh(cred, codexProtocol, now)) {
			return nil, format, fmt.Errorf("第 %d 个账号凭证无效、缺少明确过期时间或已过期且无 refresh_token", i+1)
		}
		if seen[cred.AccountID] {
			return nil, format, fmt.Errorf("第 %d 个账号与前面账号的 account_id (%s) 重复", i+1, cred.AccountID)
		}
		seen[cred.AccountID] = true
		result = append(result, cred)
	}

	if len(result) == 0 {
		return nil, format, errors.New("未找到可导入的 OpenAI / Codex OAuth 账号")
	}
	return result, format, nil
}

// ParseCodexConvertInput parses Sub2API, Cockpit Tools, CPA, or official Codex auth.json
// into normalized CodexExtractedAccount items for lossless format conversion (Sub2API <-> Cockpit <-> CPA <-> auth.json).
func ParseCodexConvertInput(raw []byte) ([]CodexExtractedAccount, string, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	if len(trimmed) == 0 {
		return nil, "", errors.New("请输入或上传要转换的 JSON 配置")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, "", fmt.Errorf("JSON 格式无效: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, "", errors.New("JSON 包含多余的尾随内容")
	}

	var entries []map[string]any
	format := "cockpit"

	switch v := root.(type) {
	case []any:
		hasDisabled := false
		for i, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, "", fmt.Errorf("第 %d 项不是合法对象", i+1)
			}
			if _, ok := m["disabled"]; ok {
				hasDisabled = true
			}
			entries = append(entries, m)
		}
		if hasDisabled {
			format = "cpa"
		}
	case map[string]any:
		dataObj := v
		if nested, ok := v["data"].(map[string]any); ok {
			dataObj = nested
		}
		if accs, ok := dataObj["accounts"].([]any); ok {
			format = "sub2api"
			for i, item := range accs {
				m, ok := item.(map[string]any)
				if !ok {
					return nil, format, fmt.Errorf("第 %d 个账号不是合法对象", i+1)
				}
				entries = append(entries, m)
			}
		} else {
			if _, hasTokens := v["tokens"].(map[string]any); hasTokens {
				if _, hasAPIKeyField := v["OPENAI_API_KEY"]; hasAPIKeyField {
					format = "auth_json"
				}
			} else if _, hasDisabled := v["disabled"]; hasDisabled {
				format = "cpa"
			}
			entries = append(entries, v)
		}
	default:
		return nil, "", errors.New("不支持的 JSON 顶层结构")
	}

	if len(entries) == 0 || len(entries) > 500 {
		return nil, "", errors.New("账号数量必须在 1 到 500 之间")
	}

	out := make([]CodexExtractedAccount, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for i, item := range entries {
		var acc CodexExtractedAccount
		if format == "sub2api" {
			platform := strings.ToLower(mapString(item, "platform"))
			accType := strings.ToLower(mapString(item, "type"))
			if platform != "" && platform != "openai" {
				continue
			}
			if accType != "" && accType != "oauth" {
				continue
			}
			src, _ := item["credentials"].(map[string]any)
			if src == nil {
				return nil, format, fmt.Errorf("第 %d 个账号缺少 credentials", i+1)
			}
			extraMap, _ := item["extra"].(map[string]any)
			acc = CodexExtractedAccount{
				AccessToken:    mapString(src, "access_token"),
				RefreshToken:   mapString(src, "refresh_token"),
				IDToken:        mapString(src, "id_token"),
				ClientID:       firstNonEmpty(mapString(src, "client_id"), codexOAuthClient),
				AccountID:      firstNonEmpty(mapString(src, "chatgpt_account_id"), mapString(src, "account_id")),
				UserID:         firstNonEmpty(mapString(src, "chatgpt_user_id"), mapString(src, "user_id")),
				OrganizationID: mapString(src, "organization_id"),
				PlanType:       mapString(src, "plan_type"),
				AuthProvider:   mapString(extraMap, "auth_provider"),
				Email:          firstNonEmpty(mapString(src, "email"), mapString(item, "name")),
				AccountName:    firstNonEmpty(mapString(item, "name"), mapString(src, "email")),
				ExpiresAt:      mapUnixTime(src["expires_at"]),
			}
			if acc.ExpiresAt <= 0 {
				acc.ExpiresAt = mapUnixTime(item["expires_at"])
			}
		} else {
			if itemType := strings.ToLower(mapString(item, "type")); itemType != "" && itemType != "codex" {
				return nil, format, fmt.Errorf("第 %d 个账号 type 不受支持: %s（仅支持 codex）", i+1, itemType)
			}
			tokens, _ := item["tokens"].(map[string]any)
			acc = CodexExtractedAccount{
				AccessToken:     firstNonEmpty(mapString(item, "access_token"), mapString(tokens, "access_token")),
				RefreshToken:    firstNonEmpty(mapString(item, "refresh_token"), mapString(tokens, "refresh_token")),
				IDToken:         firstNonEmpty(mapString(item, "id_token"), mapString(tokens, "id_token")),
				ClientID:        firstNonEmpty(mapString(item, "client_id"), mapString(tokens, "client_id"), codexOAuthClient),
				AccountID:       firstNonEmpty(mapString(item, "account_id"), mapString(item, "chatgpt_account_id"), mapString(tokens, "account_id"), mapString(tokens, "chatgpt_account_id")),
				UserID:          firstNonEmpty(mapString(item, "chatgpt_user_id"), mapString(item, "user_id"), mapString(tokens, "chatgpt_user_id")),
				OrganizationID:  firstNonEmpty(mapString(item, "organization_id"), mapString(tokens, "organization_id")),
				PlanType:        firstNonEmpty(mapString(item, "plan_type"), mapString(tokens, "plan_type")),
				Email:           firstNonEmpty(mapString(item, "email"), mapString(tokens, "email")),
				AccountName:     firstNonEmpty(mapString(item, "account_name"), mapString(item, "name"), mapString(item, "email")),
				ExpiresAt:       mapUnixTime(item["expired"]),
				LastRefresh:     mapString(item, "last_refresh"),
				AccountPassword: mapString(item, "account_password"),
				TwoFactorSecret: mapString(item, "two_factor_secret"),
				AccountNote:     mapString(item, "account_note"),
			}
			if acc.ExpiresAt <= 0 {
				acc.ExpiresAt = mapUnixTime(item["expires_at"])
			}
			if acc.ExpiresAt <= 0 && tokens != nil {
				acc.ExpiresAt = mapUnixTime(tokens["expires_at"])
			}
		}

		acc.normalize()
		if acc.AccessToken == "" && acc.RefreshToken == "" {
			return nil, format, fmt.Errorf("第 %d 个账号缺少 access_token 和 refresh_token", i+1)
		}
		dedupKey := firstNonEmpty(acc.AccountID, strings.ToLower(acc.Email), acc.RefreshToken, acc.AccessToken)
		if dedupKey != "" && seen[dedupKey] {
			continue
		}
		if dedupKey != "" {
			seen[dedupKey] = true
		}
		out = append(out, acc)
	}
	if len(out) == 0 {
		return nil, format, errors.New("未找到可转换的 OpenAI / Codex 账号配置")
	}
	return out, format, nil
}

func mapInt(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		if t == float64(int(t)) {
			return int(t)
		}
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n)
		}
	}
	return -1
}

func extractCodexCredentialFromMap(primary, nested map[string]any, fallbackName string, fallbackExp any) (subscriptionCredential, error) {
	access := firstNonEmpty(mapString(primary, "access_token"), mapString(nested, "access_token"))
	refresh := firstNonEmpty(mapString(primary, "refresh_token"), mapString(nested, "refresh_token"))
	idToken := firstNonEmpty(mapString(primary, "id_token"), mapString(nested, "id_token"))
	clientID := firstNonEmpty(mapString(primary, "client_id"), mapString(nested, "client_id"), codexOAuthClient)

	accessClaims := parseCodexJWTClaims(access)
	idClaims := parseCodexJWTClaims(idToken)

	// Reject conflicting explicit account IDs across fields or JWT claims (P1-06).
	idCandidates := []string{
		mapString(primary, "chatgpt_account_id"),
		mapString(primary, "account_id"),
		mapString(nested, "chatgpt_account_id"),
		mapString(nested, "account_id"),
		accessClaims.AccountID,
		idClaims.AccountID,
	}
	accountID := ""
	for _, cand := range idCandidates {
		if cand == "" {
			continue
		}
		if accountID != "" && accountID != cand {
			return subscriptionCredential{}, fmt.Errorf("账号标识冲突 (%s != %s)", accountID, cand)
		}
		accountID = cand
	}

	userID := firstNonEmpty(
		mapString(primary, "chatgpt_user_id"),
		mapString(primary, "user_id"),
		mapString(nested, "chatgpt_user_id"),
		mapString(nested, "user_id"),
		idClaims.UserID,
		accessClaims.UserID,
	)
	email := firstNonEmpty(
		mapString(primary, "email"),
		mapString(nested, "email"),
		idClaims.Email,
		accessClaims.Email,
		fallbackName,
	)

	// Never synthesize an artificial expiry when expiry is completely unknown (P1-06).
	exp := mapUnixTime(primary["expires_at"])
	if exp <= 0 {
		exp = mapUnixTime(primary["expired"])
	}
	if exp <= 0 && nested != nil {
		exp = mapUnixTime(nested["expires_at"])
	}
	if exp <= 0 {
		exp = mapUnixTime(fallbackExp)
	}
	if exp <= 0 {
		exp = accessClaims.ExpiresAt
	}
	if exp <= 0 {
		exp = idClaims.ExpiresAt
	}

	return subscriptionCredential{
		AccessToken:  access,
		RefreshToken: refresh,
		IDToken:      idToken,
		Email:        email,
		ClientID:     clientID,
		AccountID:    accountID,
		UserID:       userID,
		ExpiresAt:    exp,
	}, nil
}

func isKnown2FAHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "2fa.live", "www.2fa.live", "2fa.fb.rip", "2fa.zone":
		return true
	}
	return false
}

func is2FAPathPrefix(seg string) bool {
	switch strings.ToLower(strings.TrimSpace(seg)) {
	case "tok", "2fa", "totp", "otp", "token":
		return true
	}
	return false
}

// classify2FAURL unifies URL recognition and malformed-2FA-URL detection using one exact rule set (P1-01/P1-02):
// - Recognized 2FA prefix path: /tok/<tail>, /2fa/<tail>, /totp/<tail>, /otp/<tail>, /token/<tail> (including empty tail like /token/)
// - Or exact known 2FA hosts (2fa.live, 2fa.fb.rip, 2fa.zone) with a single path segment or recognized prefix
// Never fetches any URL; purely local string inspection.
func classify2FAURL(raw string) (is2FAURL bool, tail string, parseErr error) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
		return false, "", nil
	}
	u, err := url.Parse(s)
	if err != nil {
		// Detect malformed explicit 2FA URLs with the EXACT same host/path rules even when url.Parse fails
		// (e.g. https://2fa.fb.rip/%zz or https://example.invalid/otp/%zz), while ignoring unrelated hosts like not2fa.live.
		afterScheme := s[strings.Index(s, "://")+3:]
		hostEnd := strings.IndexAny(afterScheme, "/?#")
		rawHostPort := afterScheme
		rawPathPart := ""
		if hostEnd >= 0 {
			rawHostPort = afterScheme[:hostEnd]
			rawPathPart = afterScheme[hostEnd:]
			if qIdx := strings.IndexAny(rawPathPart, "?#"); qIdx >= 0 {
				rawPathPart = rawPathPart[:qIdx]
			}
		}
		if at := strings.LastIndexByte(rawHostPort, '@'); at >= 0 {
			rawHostPort = rawHostPort[at+1:]
		}
		rawHost := rawHostPort
		if h, _, splitErr := net.SplitHostPort(rawHostPort); splitErr == nil {
			rawHost = h
		} else {
			rawHost = strings.Trim(rawHost, "[]")
		}
		if isKnown2FAHost(rawHost) {
			return true, "", errors.New("2FA 网址格式无效")
		}
		trimmedRawPath := strings.TrimPrefix(rawPathPart, "/")
		if trimmedRawPath != "" {
			rawParts := strings.Split(trimmedRawPath, "/")
			if (len(rawParts) >= 2 && is2FAPathPrefix(rawParts[len(rawParts)-2])) || (len(rawParts) == 1 && is2FAPathPrefix(rawParts[0])) {
				return true, "", errors.New("2FA 网址格式无效")
			}
		}
		return false, "", nil
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return false, "", nil
	}
	host := strings.ToLower(u.Hostname())
	rawPath := strings.TrimPrefix(u.Path, "/")
	if strings.Contains(strings.ToLower(rawPath), "://") {
		return true, "", errors.New("2FA 网址包含多余链接，格式无效")
	}
	if rawPath == "" {
		if isKnown2FAHost(host) {
			return true, "", nil
		}
		return false, "", nil
	}
	// Preserve trailing empty segment (e.g. "/token/") so missing secret is flagged as an explicit 2FA error.
	parts := strings.Split(rawPath, "/")
	if len(parts) >= 2 && is2FAPathPrefix(parts[len(parts)-2]) {
		return true, strings.TrimSpace(parts[len(parts)-1]), nil
	}
	if len(parts) == 1 && is2FAPathPrefix(parts[0]) {
		return true, "", nil
	}
	if isKnown2FAHost(host) && len(parts) == 1 {
		return true, strings.TrimSpace(parts[0]), nil
	}
	return false, "", nil
}

// isExplicit2FAToken reports whether a token explicitly declares itself as a 2FA URI/URL
// (so malformed explicit 2FA tokens are reported as errors instead of silently ignored as notes).
func isExplicit2FAToken(tok string) bool {
	s := strings.TrimSpace(tok)
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "otpauth://") {
		return true
	}
	isURL, _, _ := classify2FAURL(s)
	return isURL
}

// MaskTOTPSecret masks a normalized Base32 secret for safe UI preview display.
func MaskTOTPSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}

// NormalizeTOTPSecret accepts:
// 1. Raw Base32 secret (>= 16 chars, with optional spaces/hyphens/lowercase)
// 2. Strict otpauth://totp/... URI (SHA1, 6 digits, 30s, no duplicate/malformed params)
// 3. Recognized 2FA token URL prefix carrying a trailing Base32 token (e.g. https://2fa.live/tok/<BASE32>)
//    — the URL prefix is purely stripped locally as irrelevant noise; NO network call is ever made.
func NormalizeTOTPSecret(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", errors.New("otpauth 链接格式无效")
		}
		if !strings.EqualFold(u.Host, "totp") {
			return "", fmt.Errorf("仅支持 TOTP 类型的 otpauth 链接，不支持 %q", u.Host)
		}
		q, err := url.ParseQuery(u.RawQuery)
		if err != nil {
			return "", errors.New("otpauth 链接查询参数包含非法编码")
		}
		for _, param := range []string{"secret", "algorithm", "digits", "period"} {
			if vals := q[param]; len(vals) > 1 {
				return "", fmt.Errorf("otpauth 链接包含重复参数: %s", param)
			}
		}
		if alg := strings.TrimSpace(q.Get("algorithm")); alg != "" && !strings.EqualFold(alg, "SHA1") {
			return "", fmt.Errorf("不支持的 TOTP 算法: %s（仅支持 SHA1）", alg)
		}
		if digits := strings.TrimSpace(q.Get("digits")); digits != "" && digits != "6" {
			return "", fmt.Errorf("不支持的 TOTP 位数: %s（仅支持 6 位）", digits)
		}
		if period := strings.TrimSpace(q.Get("period")); period != "" && period != "30" {
			return "", fmt.Errorf("不支持的 TOTP 周期: %s（仅支持 30 秒）", period)
		}
		s = strings.TrimSpace(q.Get("secret"))
	} else if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		// Pure string stripping of recognized 2FA URL prefixes such as "https://2fa.live/tok/" — never fetches the URL.
		isURL, tail, parseErr := classify2FAURL(s)
		if parseErr != nil {
			return "", parseErr
		}
		if !isURL {
			return "", errors.New("不是受支持的 2FA 密钥网址（仅支持如 https://2fa.live/tok/<密钥> 或 otpauth://totp/...）")
		}
		if tail == "" {
			return "", errors.New("网址末尾缺少有效的 2FA Base32 密钥")
		}
		s = tail
	}
	s = strip2FALabelFromRawSecret(s)
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(s))
	if len(clean) < 16 || len(clean) > 128 {
		return "", errors.New("2FA 密钥长度无效（需为至少 16 位 Base32 密钥或 otpauth://totp 链接）")
	}
	padded := clean
	if rem := len(padded) % 8; rem != 0 {
		padded += strings.Repeat("=", 8-rem)
	}
	if _, err := base32.StdEncoding.DecodeString(padded); err != nil {
		return "", errors.New("2FA 密钥不是有效的 Base32 编码")
	}
	if _, err := totp.GenerateCode(clean, time.Now()); err != nil {
		return "", errors.New("无法使用该 2FA 密钥生成验证码")
	}
	return clean, nil
}

var (
	nonBase32SecretLabelRE = regexp.MustCompile(`(?i)^(?:(?:这个是|这是|我的|账号|登录|谷歌|动态)?(?:2fa|totp|mfa|两步验证|双重验证|验证器|秘钥|密钥)(?:密钥|秘钥|码)?[:：=\s]+|(?:这个是|这是|我的|账号|登录|谷歌|动态)(?:2fa|totp|mfa|两步验证|双重验证|验证器|秘钥|密钥)[:：=\s]*|(?:2fa|totp|mfa)(?:密钥|秘钥|码)[:：=\s]*|(?:两步验证|双重验证|验证器|秘钥|密钥)[:：=\s]*)(.+)$`)
	upperBase32BodyRE      = regexp.MustCompile(`^[A-Z2-7\s-]+$`)
)

func isValidRFC4648Base32Secret(raw string) bool {
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(raw))
	if len(clean) < 16 || len(clean) > 128 {
		return false
	}
	padded := clean
	if rem := len(padded) % 8; rem != 0 {
		padded += strings.Repeat("=", 8-rem)
	}
	_, err := base32.StdEncoding.DecodeString(padded)
	return err == nil
}

// strip2FALabelFromRawSecret strips common glued prefixes like "2fa<UPPERCASE_BASE32>"
// (including inside URLs such as https://2fa.live/tok/2fa<BASE32>) or Chinese labels
// without ever altering a legitimate all-uppercase Base32 key that happens to begin with "2FA".
func strip2FALabelFromRawSecret(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return s
	}
	if m := nonBase32SecretLabelRE.FindStringSubmatch(s); len(m) == 2 {
		if tail := strings.TrimSpace(m[1]); tail != "" {
			return tail
		}
	}
	if len(s) >= 19 && strings.EqualFold(s[:3], "2fa") {
		tail := strings.TrimSpace(s[3:])
		// Mixed/lowercase "2fa" glued before an uppercase Base32 key (e.g. "2faJBSWY3DPEHPK3PXP").
		if s[:3] != "2FA" && upperBase32BodyRE.MatchString(tail) && isValidRFC4648Base32Secret(tail) {
			return tail
		}
		// All-uppercase "2FA" glued before a Base32 key when the combined string is invalid Base32 (e.g. 3+32=35 chars).
		if !isValidRFC4648Base32Secret(s) && isValidRFC4648Base32Secret(tail) {
			return tail
		}
	}
	return s
}

// GenerateTOTPWithWait generates a fresh 6-digit RFC 6238 code and waits for the next 30s step if
// fewer than 3 seconds remain or if lastStep was already used.
func GenerateTOTPWithWait(ctx context.Context, secret string, lastStep int64) (string, int64, error) {
	clean, err := NormalizeTOTPSecret(secret)
	if err != nil || clean == "" {
		return "", 0, errors.New("缺少有效的 2FA 密钥")
	}
	for {
		now := time.Now()
		step := now.Unix() / 30
		rem := 30 - (now.Unix() % 30)
		if step > lastStep && rem >= 3 {
			code, err := totp.GenerateCode(clean, now)
			if err != nil {
				return "", 0, err
			}
			return code, step, nil
		}
		wait := time.Duration(rem)*time.Second + 350*time.Millisecond
		if step <= lastStep && rem < 1 {
			wait = 500 * time.Millisecond
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", 0, ctx.Err()
		case <-timer.C:
		}
	}
}

// RenderTOTPQRDataURL builds an otpauth://totp URI and encodes a 256x256 PNG QR code as a data URL.
func RenderTOTPQRDataURL(email, secret string) (string, string, error) {
	clean, err := NormalizeTOTPSecret(secret)
	if err != nil || clean == "" {
		return "", "", errors.New("无效的 2FA 密钥")
	}
	account := firstNonEmpty(strings.TrimSpace(email), "chatgpt-account")
	uri := fmt.Sprintf("otpauth://totp/OpenAI:%s?secret=%s&issuer=OpenAI&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(account), url.QueryEscape(clean))
	key, err := otp.NewKeyFromURL(uri)
	if err != nil {
		return uri, "", err
	}
	img, err := key.Image(256, 256)
	if err != nil {
		return uri, "", err
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return uri, "", err
	}
	return uri, "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// GPTAccountInput holds credentials for a single GPT automation task (in-memory only, never persisted).
type GPTAccountInput struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	TOTPSecret string `json:"totp_secret"`
	Note       string `json:"note,omitempty"`
}

// ParseGPTAccountBatch parses batch lines using the first delimiter immediately following the email address,
// preserving passwords without trimming and reporting ambiguous/invalid lines cleanly.
func ParseGPTAccountBatch(text string) []GPTAccountInput {
	accounts, _ := ParseGPTAccountBatchStrict(text)
	return accounts
}

func ParseGPTAccountBatchStrict(text string) ([]GPTAccountInput, []string) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]GPTAccountInput, 0, len(lines))
	var issues []string
	seen := make(map[string]bool)
	for idx, rawLine := range lines {
		lineNo := idx + 1
		if strings.TrimSpace(rawLine) == "" || strings.HasPrefix(strings.TrimSpace(rawLine), "#") {
			continue
		}
		parts, err := splitAccountLineStrict(rawLine)
		if err != nil {
			issues = append(issues, fmt.Sprintf("第 %d 行: %s", lineNo, err.Error()))
			continue
		}
		email := strings.TrimSpace(parts[0])
		password := parts[1] // Preserve exact password without trimming (P2-02).
		totpSecret := ""
		if len(parts) >= 3 {
			totpSecret = strings.TrimSpace(parts[2])
		}
		if email == "" || !strings.Contains(email, "@") || password == "" {
			issues = append(issues, fmt.Sprintf("第 %d 行: 缺少有效邮箱或密码", lineNo))
			continue
		}
		key := strings.ToLower(email)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, GPTAccountInput{
			Email:      email,
			Password:   password,
			TOTPSecret: totpSecret,
		})
	}
	return out, issues
}

// ParseGPTAccountSmart extracts GPT account rows (email + password + optional 2FA) from noisy pasted text:
// - Ignores blank lines, comments, pure URLs, and irrelevant chatter lines without an email+delimiter.
// - Strips URL prefixes like "https://2fa.live/tok/" purely as text so only the trailing Base32 2FA remains.
// - Ignores extra trailing noise columns (dates, notes, unrelated links) when separated by ---- / | / Tab.
// - Preserves exact passwords without trimming.
func ParseGPTAccountSmart(text string) ([]GPTAccountInput, int, []string) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]GPTAccountInput, 0, len(lines))
	issues := make([]string, 0)
	skipped := 0
	seen := make(map[string]bool)

	for idx, rawLine := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		low := strings.ToLower(trimmed)
		// Pure standalone URL line, wrapped query/path fragment (e.g. getcode?id=user@domain),
		// or chatter without '@' is irrelevant noise -> skip cleanly.
		atPos := strings.IndexByte(trimmed, '@')
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || atPos <= 0 {
			skipped++
			continue
		}
		beforeAt := trimmed[:atPos]
		if strings.Contains(beforeAt, "://") || strings.Contains(beforeAt, "/") || strings.Contains(beforeAt, "?") {
			skipped++
			continue
		}
		parts, err := splitAccountLineSmart(rawLine)
		if err != nil {
			// If a line contains '@' only inside chatter (no valid email@domain), skip as noise.
			if errors.Is(err, errIrrelevantLine) {
				skipped++
				continue
			}
			issues = append(issues, fmt.Sprintf("第 %d 行: %s", lineNo, err.Error()))
			continue
		}
		email := strings.TrimSpace(parts[0])
		password := parts[1] // Preserve exact password without trimming.
		totpSecret := ""
		if len(parts) >= 3 && strings.TrimSpace(parts[2]) != "" {
			norm, err := NormalizeTOTPSecret(parts[2])
			if err != nil {
				issues = append(issues, fmt.Sprintf("第 %d 行 (%s): %s", lineNo, email, err.Error()))
				continue
			}
			totpSecret = norm
		}
		if email == "" || !looksLikeEmail(email) || (password == "" && totpSecret == "") {
			skipped++
			continue
		}
		key := strings.ToLower(email)
		if seen[key] {
			skipped++
			continue
		}
		seen[key] = true
		out = append(out, GPTAccountInput{
			Email:      email,
			Password:   password,
			TOTPSecret: totpSecret,
		})
	}
	return out, skipped, issues
}

var errIrrelevantLine = errors.New("irrelevant line")

func looksLikeEmail(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 5 || len(s) > 254 {
		return false
	}
	if strings.Count(s, "@") != 1 {
		return false
	}
	at := strings.IndexByte(s, '@')
	local := s[:at]
	domain := s[at+1:]
	if len(local) == 0 || len(local) > 64 || len(domain) < 3 || len(domain) > 253 {
		return false
	}
	for i := 0; i < len(local); i++ {
		c := local[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.IndexByte(".!#$%&'*+/=?^_`{|}~-", c) >= 0
		if !ok {
			return false
		}
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return false
	}
	dot := strings.LastIndexByte(domain, '.')
	if dot <= 0 || dot >= len(domain)-2 {
		return false
	}
	for i := 0; i < len(domain); i++ {
		c := domain[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func isAllowedAccountPrefix(prefix string) bool {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return true
	}
	// Strip enclosing list markers / trailing label separators.
	clean := strings.TrimRight(p, ":：-—= \t.、)）]】")
	clean = strings.TrimLeft(clean, "#([（【-•* \t")
	clean = strings.TrimSpace(clean)
	if clean == "" {
		return true
	}
	// Numeric list index like "1.", "02)", "#3"
	allDigits := true
	for _, r := range clean {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	switch strings.ToLower(clean) {
	case "账号", "账户", "邮箱", "账号邮箱", "gpt", "gpt账号", "gpt账户", "openai", "chatgpt",
		"email", "e-mail", "mail", "account", "acct", "user", "username", "login", "id":
		return true
	}
	return false
}

var gluedEmailPrefixRE = regexp.MustCompile(`(?i)^(?:gpt账号|gpt账户|gpt邮箱|openai账号|chatgpt账号|账号邮箱|登录邮箱|登录账号|账号|账户|邮箱)[:：=\-—\s]*([^\s:：,，;；]+@[^\s:：,，;；]+)$`)

// extractEmailPrefix allows lines with clean leading labels like "账号:user@example.com", "账号user@example.com", or "1. user@example.com",
// while rejecting arbitrary natural-language prose like "请联系 user@example.com: 感谢支持".
func extractEmailPrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if looksLikeEmail(s) {
		return s
	}
	// Handle glued Chinese/explicit account labels with no space/colon (e.g. "账号user@example.com").
	if m := gluedEmailPrefixRE.FindStringSubmatch(s); len(m) == 2 && looksLikeEmail(m[1]) {
		return strings.TrimSpace(m[1])
	}
	// Find the boundary immediately before the trailing email token.
	splitIdx := strings.LastIndexAny(s, " \t:：,，;；()[]{}<>\"'、")
	if splitIdx < 0 || splitIdx >= len(s)-1 {
		return ""
	}
	// Handle "1.user@example.com" if no space after dot? Usually "1. user@..." has space, handled above.
	prefix := s[:splitIdx+1]
	email := strings.TrimSpace(s[splitIdx+1:])
	if !looksLikeEmail(email) {
		return ""
	}
	if !isAllowedAccountPrefix(prefix) {
		return ""
	}
	return email
}

var (
	gluedChinesePasswordPrefixRE  = regexp.MustCompile(`^(?:账号密码|登录密码|账户密码|gpt密码|GPT密码|密码|口令)[:：=\s]*(.+)$`)
	labeledEnglishPasswordPrefixRE = regexp.MustCompile(`(?i)^(?:password|passwd|pass|pwd)[:：=]\s*(.+)$`)
	strictUpperBase32RE           = regexp.MustCompile(`^[A-Z2-7\s-]+$`)
)

func stripLabeledPasswordPrefix(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw
	}
	if m := gluedChinesePasswordPrefixRE.FindStringSubmatch(trimmed); len(m) == 2 && m[1] != "" {
		return m[1]
	}
	if m := labeledEnglishPasswordPrefixRE.FindStringSubmatch(trimmed); len(m) == 2 && m[1] != "" {
		return m[1]
	}
	return raw
}

// looksLikeStandalone2FASecret detects values that are unmistakably a 2FA secret rather than a password
// (explicit otpauth/2fa.live URL, labeled "2faXXXX" token, or pure uppercase Base32 TOTP seed).
func looksLikeStandalone2FASecret(raw string) (string, bool) {
	cand := trimSmartSubtoken(strings.TrimSpace(raw))
	if cand == "" {
		return "", false
	}
	if isExplicit2FAToken(cand) {
		if norm, err := NormalizeTOTPSecret(cand); err == nil && norm != "" {
			return norm, true
		}
		return "", false
	}
	if norm, ok := extractLabeled2FASecret(cand); ok {
		return norm, true
	}
	if !strictUpperBase32RE.MatchString(cand) {
		return "", false
	}
	compact := strings.NewReplacer(" ", "", "-", "").Replace(cand)
	if len(compact) < 16 || len(compact) > 64 {
		return "", false
	}
	hasDigit := strings.ContainsAny(compact, "234567")
	standardLen := len(compact) == 16 || len(compact) == 26 || len(compact) == 32 || len(compact) == 52
	if !hasDigit && !standardLen {
		return "", false
	}
	norm, err := NormalizeTOTPSecret(compact)
	if err != nil || norm == "" {
		return "", false
	}
	return norm, true
}

func appendUniqueSecret(list []string, val string) []string {
	for _, existing := range list {
		if existing == val {
			return list
		}
	}
	return append(list, val)
}

func trimSmartSubtoken(tok string) string {
	low := strings.ToLower(tok)
	if strings.HasPrefix(low, "otpauth://") || strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		// Preserve URL/URI trailing characters (such as '!' or '=') so invalid 2FA URLs are NOT silently sanitized.
		return strings.Trim(tok, "()[]{}<>\"'。，；！？")
	}
	return strings.Trim(tok, ".,;!?()[]{}<>\"'。，；！？")
}

// splitColonFields splits a colon-delimited tail into fields without splitting the scheme colon inside
// http://, https://, or otpauth:// (nor an otpauth issuer:account label before '?'), while cleanly splitting
// consecutive URLs (e.g. ":https://...:https://..." or ":http://...:otpauth://...") or trailing tokens (P1-02).
func splitColonFields(rest string) []string {
	var fields []string
	low := strings.ToLower(rest)
	n := len(rest)
	start := 0
	inURL := false
	isOTPAuth := false
	seenQuery := false
	schemeEnd := 0

	startsURLAt := func(pos int) (bool, bool, int) {
		sub := low[pos:]
		if strings.HasPrefix(sub, "otpauth://") {
			return true, true, pos + len("otpauth://")
		}
		if strings.HasPrefix(sub, "https://") {
			return true, false, pos + len("https://")
		}
		if strings.HasPrefix(sub, "http://") {
			return true, false, pos + len("http://")
		}
		return false, false, 0
	}

	inURL, isOTPAuth, schemeEnd = startsURLAt(0)
	for i := 0; i < n; i++ {
		if inURL && rest[i] == '?' {
			seenQuery = true
		}
		if rest[i] != ':' {
			continue
		}
		if !inURL {
			fields = append(fields, rest[start:i])
			start = i + 1
			inURL, isOTPAuth, schemeEnd = startsURLAt(start)
			seenQuery = false
			continue
		}
		// Inside a URL/URI: ignore scheme colon (before schemeEnd).
		if i < schemeEnd {
			continue
		}
		// Another URL starting right after ':' ALWAYS begins a new field.
		if nextIsURL, nextIsOTP, nextSchemeEnd := startsURLAt(i + 1); nextIsURL {
			fields = append(fields, rest[start:i])
			start = i + 1
			inURL, isOTPAuth, schemeEnd = true, nextIsOTP, nextSchemeEnd
			seenQuery = false
			continue
		}
		if isOTPAuth {
			// In otpauth://totp/Issuer:account?secret=..., allow label colons before '?', but split after '?'.
			if seenQuery {
				fields = append(fields, rest[start:i])
				start = i + 1
				inURL, isOTPAuth, schemeEnd = startsURLAt(start)
				seenQuery = false
			}
			continue
		}
		// In http(s)://host:port/path, keep numeric port right inside authority (before first '/'),
		// otherwise a colon after the path starts a new colon-delimited field.
		if strings.Contains(rest[schemeEnd:i], "/") {
			fields = append(fields, rest[start:i])
			start = i + 1
			inURL, isOTPAuth, schemeEnd = startsURLAt(start)
			seenQuery = false
		}
	}
	fields = append(fields, rest[start:])
	return fields
}

var labeled2FAPrefixRE = regexp.MustCompile(`(?i)^(?:(?:这个是|这是|我的|账号|登录|谷歌|动态)?(?:2fa|totp|mfa|两步验证|双重验证|验证器|秘钥|密钥)(?:密钥|秘钥|码|地址|链接)?[:：=\s]*)(.+)$`)

func extractLabeled2FASecret(raw string) (string, bool) {
	cand := strings.TrimSpace(raw)
	if cand == "" {
		return "", false
	}
	if idx := strings.IndexAny(cand, "，。；！\t\r\n"); idx > 0 {
		cand = strings.TrimSpace(cand[:idx])
	}
	m := labeled2FAPrefixRE.FindStringSubmatch(cand)
	if len(m) != 2 {
		return "", false
	}
	tail := trimSmartSubtoken(strings.TrimSpace(m[1]))
	if tail == "" {
		return "", false
	}
	norm, err := NormalizeTOTPSecret(tail)
	if err != nil || norm == "" {
		return "", false
	}
	return norm, true
}

func splitTrailing2FAFromPassword(password string) (string, string, bool) {
	seps := []string{"----", "---", "--", "——", "\t", "|", " "}
	for _, sep := range seps {
		searchFrom := 0
		for {
			rel := strings.Index(password[searchFrom:], sep)
			if rel < 0 {
				break
			}
			idx := searchFrom + rel
			searchFrom = idx + len(sep)
			left := password[:idx]
			right := strings.TrimSpace(password[idx+len(sep):])
			if left == "" || right == "" {
				continue
			}
			firstClause := right
			if cIdx := strings.IndexAny(firstClause, "，。；！\t\r\n"); cIdx > 0 {
				firstClause = strings.TrimSpace(firstClause[:cIdx])
			}
			if norm, ok := extractLabeled2FASecret(firstClause); ok {
				return left, norm, true
			}
			trimmedRight := trimSmartSubtoken(firstClause)
			if isExplicit2FAToken(trimmedRight) {
				if norm, err := NormalizeTOTPSecret(trimmedRight); err == nil && norm != "" {
					return left, norm, true
				}
			}
			if sep != " " {
				if norm, err := NormalizeTOTPSecret(trimmedRight); err == nil && norm != "" {
					return left, norm, true
				}
			}
		}
	}
	return password, "", false
}

func splitAccountLineSmart(line string) ([]string, error) {
	// Prefer explicit multi-column delimiters first when present right after an email.
	trimmedLeft := strings.TrimLeft(line, " \t")
	atIdx := strings.IndexByte(trimmedLeft, '@')
	if atIdx <= 0 {
		return nil, errIrrelevantLine
	}

	delims := []string{"----", "---", "--", "——", "\t", "|", ";", ",", ":"}
	bestDelim := ""
	bestPos := len(trimmedLeft) + 1
	for _, d := range delims {
		searchFrom := atIdx + 1
		for searchFrom < len(trimmedLeft) {
			rel := strings.Index(trimmedLeft[searchFrom:], d)
			if rel < 0 {
				break
			}
			absPos := searchFrom + rel
			searchFrom = absPos + len(d)
			if extractEmailPrefix(trimmedLeft[:absPos]) == "" {
				continue
			}
			if absPos < bestPos || (absPos == bestPos && len(d) > len(bestDelim)) {
				bestPos = absPos
				bestDelim = d
			}
			break
		}
	}
	if bestDelim == "" {
		return nil, errIrrelevantLine
	}

	email := extractEmailPrefix(trimmedLeft[:bestPos])
	if email == "" {
		return nil, errIrrelevantLine
	}
	rest := trimmedLeft[bestPos+len(bestDelim):]
	if rest == "" {
		return nil, errors.New("缺少密码")
	}

	var cols []string
	if bestDelim == ":" {
		cols = splitColonFields(rest)
		if len(cols) == 1 {
			if cols[0] == "" {
				return nil, errors.New("缺少密码")
			}
			if sec, ok := looksLikeStandalone2FASecret(cols[0]); ok {
				return []string{email, "", sec}, nil
			}
			if cleanPW, sec, ok := splitTrailing2FAFromPassword(cols[0]); ok {
				return []string{email, stripLabeledPasswordPrefix(cleanPW), sec}, nil
			}
			return []string{email, stripLabeledPasswordPrefix(cols[0])}, nil
		}
		var allMatches []string
		first2FAIdx := -1
		matchIdxSet := make(map[int]bool)
		for i := 1; i < len(cols); i++ {
			cand := strings.TrimSpace(cols[i])
			if cand == "" {
				continue
			}
			if isExplicit2FAToken(cand) {
				norm, err := NormalizeTOTPSecret(cand)
				if err != nil {
					return nil, err
				}
				allMatches = appendUniqueSecret(allMatches, norm)
				if first2FAIdx < 0 {
					first2FAIdx = i
				}
				matchIdxSet[i] = true
				continue
			}
			if norm, err := NormalizeTOTPSecret(cand); err == nil && norm != "" {
				allMatches = appendUniqueSecret(allMatches, norm)
				if first2FAIdx < 0 {
					first2FAIdx = i
				}
				matchIdxSet[i] = true
				continue
			}
			if norm, ok := extractLabeled2FASecret(cand); ok {
				allMatches = appendUniqueSecret(allMatches, norm)
				if first2FAIdx < 0 {
					first2FAIdx = i
				}
				matchIdxSet[i] = true
			}
		}
		if len(allMatches) > 1 {
			return nil, errors.New("该行包含多个不同的 2FA 密钥候选，存在解析歧义，请改用单账号表单")
		}
		if len(allMatches) == 1 {
			// Ensure no unrecognized non-2FA segments appear AFTER the first 2FA token on a colon line.
			for i := first2FAIdx + 1; i < len(cols); i++ {
				if !matchIdxSet[i] {
					return nil, errors.New("冒号分隔行包含多个冒号，存在解析歧义，请改用 ---- 或单账号表单")
				}
			}
			// Preserve colons inside passwords preceding the 2FA token (e.g. "pw:part:https://2fa.live/tok/..."),
			// never silently truncating the password (P1-02).
			password := stripLabeledPasswordPrefix(strings.Join(cols[:first2FAIdx], ":"))
			if password == "" {
				return nil, errors.New("缺少密码")
			}
			return []string{email, password, allMatches[0]}, nil
		}
		if len(cols) > 2 {
			return nil, errors.New("冒号分隔行包含多个冒号，存在解析歧义，请改用 ---- 或单账号表单")
		}
		if cols[0] == "" {
			return nil, errors.New("缺少密码")
		}
		// Single 3rd column on colon line: pass through so ParseGPTAccountSmart validates it strictly.
		return []string{email, stripLabeledPasswordPrefix(cols[0]), cols[1]}, nil
	}

	cols = strings.Split(rest, bestDelim)
	password := cols[0]
	if password == "" {
		// Handle lines like "email--------2FA" where password is empty between delimiters.
		if len(cols) >= 2 {
			if sec, ok := looksLikeStandalone2FASecret(cols[1]); ok {
				return []string{email, "", sec}, nil
			}
		}
		return nil, errors.New("缺少密码")
	}
	if len(cols) == 1 {
		if sec, ok := looksLikeStandalone2FASecret(password); ok {
			return []string{email, "", sec}, nil
		}
		if cleanPW, sec, ok := splitTrailing2FAFromPassword(password); ok {
			return []string{email, stripLabeledPasswordPrefix(cleanPW), sec}, nil
		}
		return []string{email, stripLabeledPasswordPrefix(password)}, nil
	}

	var allMatches []string
	for _, rawCol := range cols[1:] {
		cand := strings.TrimSpace(rawCol)
		if cand == "" {
			continue
		}
		if isExplicit2FAToken(cand) {
			norm, err := NormalizeTOTPSecret(cand)
			if err != nil {
				return nil, err
			}
			allMatches = appendUniqueSecret(allMatches, norm)
			continue
		}
		if norm, err := NormalizeTOTPSecret(cand); err == nil && norm != "" {
			allMatches = appendUniqueSecret(allMatches, norm)
			continue
		}
		if norm, ok := extractLabeled2FASecret(cand); ok {
			allMatches = appendUniqueSecret(allMatches, norm)
			continue
		}
		for _, rawTok := range strings.Fields(cand) {
			tok := trimSmartSubtoken(rawTok)
			if tok == "" {
				continue
			}
			if isExplicit2FAToken(tok) {
				norm, err := NormalizeTOTPSecret(tok)
				if err != nil {
					return nil, err
				}
				allMatches = appendUniqueSecret(allMatches, norm)
				continue
			}
			if norm, err := NormalizeTOTPSecret(tok); err == nil && norm != "" {
				allMatches = appendUniqueSecret(allMatches, norm)
				continue
			}
			if norm, ok := extractLabeled2FASecret(tok); ok {
				allMatches = appendUniqueSecret(allMatches, norm)
			}
		}
	}
	// Unified ambiguity check across ALL delimiters: if >1 distinct valid 2FA candidates exist, never guess (P1-02).
	if len(allMatches) > 1 {
		return nil, errors.New("该行包含多个不同的 2FA 密钥候选，存在解析歧义，请改用单账号表单")
	}
	if len(allMatches) == 1 {
		cleanPW := stripLabeledPasswordPrefix(password)
		if splitPW, trailingSec, ok := splitTrailing2FAFromPassword(cleanPW); ok {
			if trailingSec == allMatches[0] {
				cleanPW = stripLabeledPasswordPrefix(splitPW)
			} else {
				return nil, errors.New("该行包含多个不同的 2FA 密钥候选，存在解析歧义，请改用单账号表单")
			}
		}
		return []string{email, cleanPW, allMatches[0]}, nil
	}
	// If column 0 itself is unmistakably a 2FA secret (e.g. "email----2FA----password" or "email----2FA----http://..."),
	// never treat it as the password.
	if sec, ok := looksLikeStandalone2FASecret(password); ok {
		altPW := ""
		for _, rawCol := range cols[1:] {
			c := strings.TrimSpace(rawCol)
			lowC := strings.ToLower(c)
			if c == "" || strings.HasPrefix(lowC, "http://") || strings.HasPrefix(lowC, "https://") || strings.HasPrefix(lowC, "otpauth://") {
				continue
			}
			altPW = stripLabeledPasswordPrefix(rawCol)
			break
		}
		return []string{email, altPW, sec}, nil
	}
	if cleanPW, sec, ok := splitTrailing2FAFromPassword(password); ok {
		return []string{email, stripLabeledPasswordPrefix(cleanPW), sec}, nil
	}
	// No valid or explicit 2FA found in extra columns -> treat extra columns as irrelevant notes.
	return []string{email, stripLabeledPasswordPrefix(password)}, nil
}

// splitAccountLineStrict chooses the delimiter that appears FIRST right after the email address
// so passwords containing commas/colons/other characters are not mis-split (P2-02).
func splitAccountLineStrict(line string) ([]string, error) {
	trimmedLeft := strings.TrimLeft(line, " \t")
	atIdx := strings.IndexByte(trimmedLeft, '@')
	if atIdx <= 0 {
		return nil, errors.New("缺少有效邮箱")
	}

	delims := []string{"----", "\t", "|", ";", ",", ":"}
	bestDelim := ""
	bestPos := len(trimmedLeft) + 1
	for _, d := range delims {
		if pos := strings.Index(trimmedLeft[atIdx+1:], d); pos >= 0 {
			absPos := atIdx + 1 + pos
			if absPos < bestPos || (absPos == bestPos && len(d) > len(bestDelim)) {
				bestPos = absPos
				bestDelim = d
			}
		}
	}
	if bestDelim == "" {
		return nil, errors.New("未识别到字段分隔符（支持 ----、Tab、|、;、,、:）")
	}

	email := trimmedLeft[:bestPos]
	rest := trimmedLeft[bestPos+len(bestDelim):]
	if rest == "" {
		return nil, errors.New("缺少密码")
	}

	// For colon delimiter, keep otpauth://... and http(s)://... tails intact.
	if bestDelim == ":" {
		lowRest := strings.ToLower(rest)
		for _, prefix := range []string{":otpauth://", ":https://", ":http://"} {
			if pIdx := strings.Index(lowRest, prefix); pIdx > 0 {
				return []string{email, rest[:pIdx], rest[pIdx+1:]}, nil
			}
		}
	}
	if nextIdx := strings.Index(rest, bestDelim); nextIdx >= 0 {
		pw := rest[:nextIdx]
		tail := rest[nextIdx+len(bestDelim):]
		if bestDelim != ":" && strings.Contains(tail, bestDelim) {
			return nil, errors.New("该行包含过多分隔符，存在解析歧义，请改用 ---- 或单账号表单")
		}
		if bestDelim == ":" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(tail)), "otpauth://") &&
			!strings.HasPrefix(strings.ToLower(strings.TrimSpace(tail)), "http://") &&
			!strings.HasPrefix(strings.ToLower(strings.TrimSpace(tail)), "https://") &&
			strings.Contains(tail, ":") {
			return nil, errors.New("冒号分隔行包含多个冒号，存在解析歧义，请改用 ---- 或单账号表单")
		}
		return []string{email, pw, tail}, nil
	}
	return []string{email, rest}, nil
}
