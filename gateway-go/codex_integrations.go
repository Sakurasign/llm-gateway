package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const codexIntegrationsSchema = `
CREATE TABLE IF NOT EXISTS codex_extractor_integrations (
 kind TEXT PRIMARY KEY CHECK (kind IN ('mail', 'cpa', 'sub2api', 'cockpit', 'sms')),
 base_url TEXT NOT NULL DEFAULT '',
 username TEXT NOT NULL DEFAULT '',
 extra_json TEXT NOT NULL DEFAULT '{}',
 enabled BOOLEAN NOT NULL DEFAULT FALSE,
 secret_nonce BYTEA NOT NULL DEFAULT '\x'::bytea,
 secret_ciphertext BYTEA NOT NULL DEFAULT '\x'::bytea,
 has_secret BOOLEAN NOT NULL DEFAULT FALSE,
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE codex_extractor_integrations DROP CONSTRAINT IF EXISTS codex_extractor_integrations_kind_check;
ALTER TABLE codex_extractor_integrations ADD CONSTRAINT codex_extractor_integrations_kind_check CHECK (kind IN ('mail', 'cpa', 'sub2api', 'cockpit', 'sms'));`

type codexIntegrationRecord struct {
	Kind      string
	BaseURL   string
	Username  string
	ExtraJSON string
	Enabled   bool
	Secret    string
	HasSecret bool
}

type codexMailConfig struct {
	BaseURL         string   `json:"base_url"`
	AdminKey        string   `json:"admin_key,omitempty"`
	HasAdminKey     bool     `json:"has_admin_key"`
	AutoMailDomains []string `json:"auto_mail_domains"`
	Enabled         bool     `json:"enabled"`
}

type codexCPAConfig struct {
	BaseURL          string `json:"base_url"`
	ManagementKey    string `json:"management_key,omitempty"`
	HasManagementKey bool   `json:"has_management_key"`
	Enabled          bool   `json:"enabled"`
}

type codexSub2APIConfig struct {
	BaseURL          string `json:"base_url"`
	AdminEmail       string `json:"admin_email"`
	AdminPassword    string `json:"admin_password,omitempty"`
	HasAdminPassword bool   `json:"has_admin_password"`
	Enabled          bool   `json:"enabled"`
}

type codexCockpitConfig struct {
	BaseURL          string `json:"base_url"`
	APIKey           string `json:"api_key,omitempty"`
	HasAPIKey        bool   `json:"has_api_key"`
	IncludeSensitive bool   `json:"include_sensitive"`
	Enabled          bool   `json:"enabled"`
}

type codexIntegrationsResponse struct {
	Mail    codexMailConfig    `json:"mail"`
	CPA     codexCPAConfig     `json:"cpa"`
	Sub2API codexSub2APIConfig `json:"sub2api"`
	Cockpit codexCockpitConfig `json:"cockpit"`
	SMS     codexSMSConfig     `json:"sms"`
}

func codexIntegrationAAD(kind string) []byte {
	return []byte("sakura-codex-integration-v1\x00" + kind)
}

func (s *Store) sealIntegrationSecret(kind, secret string) ([]byte, []byte, error) {
	if secret == "" {
		return []byte{}, []byte{}, nil
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, s.aead.Seal(nil, nonce, []byte(secret), codexIntegrationAAD(kind)), nil
}

func (s *Store) openIntegrationSecret(kind string, nonce, ciphertext []byte) (string, error) {
	if len(ciphertext) == 0 {
		return "", nil
	}
	if len(nonce) != s.aead.NonceSize() {
		return "", errors.New("invalid integration secret nonce")
	}
	raw, err := s.aead.Open(nil, nonce, ciphertext, codexIntegrationAAD(kind))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// validateIntegrationBaseURL validates an external/local service URL (Mail API, CPA, or Sub2API)
// while blocking cloud metadata/link-local SSRF targets and honoring SAKURA_ALLOW_PRIVATE_PROXY.
func validateIntegrationBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("服务地址不能包含空白或控制字符")
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("服务地址须为 http:// 或 https:// 格式")
	}
	if u.User != nil {
		return "", errors.New("服务地址请勿包含内嵌账号密码")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("服务地址请勿包含查询参数或锚点")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", errors.New("服务主机不能为空")
	}
	if host == "metadata" || host == "metadata.google.internal" || host == "instance-data" ||
		strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
		return "", errors.New("不允许指向云元数据或内部保留域名")
	}
	allowPrivate := os.Getenv("SAKURA_ALLOW_PRIVATE_PROXY") == "1"
	_, aliyunMetadataNet, _ := net.ParseCIDR("100.64.0.0/10")
	awsIPv6Metadata := net.ParseIP("fd00:ec2::254")
	checkIP := func(ip net.IP) error {
		if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return errors.New("不允许使用链路本地或未指定地址")
		}
		if (aliyunMetadataNet != nil && aliyunMetadataNet.Contains(ip)) || (awsIPv6Metadata != nil && ip.Equal(awsIPv6Metadata)) {
			return errors.New("不允许使用云平台元数据地址")
		}
		if ip.IsPrivate() && !ip.IsLoopback() && !allowPrivate {
			return errors.New("默认禁止指向内网私有地址（如需允许请在服务端设置 SAKURA_ALLOW_PRIVATE_PROXY=1）")
		}
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := checkIP(ip); err != nil {
			return "", err
		}
	} else if host != "localhost" {
		addrs, err := net.LookupIP(host)
		if err != nil || len(addrs) == 0 {
			return "", errors.New("无法解析目标服务域名")
		}
		for _, ip := range addrs {
			if err := checkIP(ip); err != nil {
				return "", err
			}
		}
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u.String(), nil
}

func (s *Store) loadCodexIntegration(ctx context.Context, kind string) (codexIntegrationRecord, error) {
	rec := codexIntegrationRecord{Kind: kind, ExtraJSON: "{}"}
	if s == nil || s.pool == nil {
		return rec, nil
	}
	var nonce, cipher []byte
	err := s.pool.QueryRow(ctx, `
SELECT base_url, username, extra_json, enabled, secret_nonce, secret_ciphertext, has_secret
FROM codex_extractor_integrations WHERE kind=$1`, kind).Scan(
		&rec.BaseURL, &rec.Username, &rec.ExtraJSON, &rec.Enabled, &nonce, &cipher, &rec.HasSecret,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return rec, nil
	}
	if err != nil {
		return rec, err
	}
	if rec.HasSecret {
		secret, err := s.openIntegrationSecret(kind, nonce, cipher)
		if err != nil {
			return rec, err
		}
		rec.Secret = secret
	}
	return rec, nil
}

func (s *Store) saveCodexIntegration(ctx context.Context, kind, baseURL, username, extraJSON string, enabled bool, newSecret *string, clearSecret bool) error {
	if s == nil || s.pool == nil {
		return errors.New("数据库未初始化")
	}
	existing, err := s.loadCodexIntegration(ctx, kind)
	if err != nil {
		return err
	}
	secret := existing.Secret
	if clearSecret {
		secret = ""
	} else if newSecret != nil && *newSecret != "" {
		secret = *newSecret
	}
	if extraJSON == "" {
		extraJSON = "{}"
	}
	nonce, cipher, err := s.sealIntegrationSecret(kind, secret)
	if err != nil {
		return err
	}
	hasSecret := secret != ""
	_, err = s.pool.Exec(ctx, `
INSERT INTO codex_extractor_integrations(kind, base_url, username, extra_json, enabled, secret_nonce, secret_ciphertext, has_secret, updated_at)
VALUES($1, $2, $3, $4, $5, $6, $7, $8, now())
ON CONFLICT (kind) DO UPDATE SET
 base_url = EXCLUDED.base_url,
 username = EXCLUDED.username,
 extra_json = EXCLUDED.extra_json,
 enabled = EXCLUDED.enabled,
 secret_nonce = EXCLUDED.secret_nonce,
 secret_ciphertext = EXCLUDED.secret_ciphertext,
 has_secret = EXCLUDED.has_secret,
 updated_at = now()`,
		kind, baseURL, username, extraJSON, enabled, nonce, cipher, hasSecret,
	)
	return err
}

func parseMailExtraDomains(extraJSON string) []string {
	var extra struct {
		AutoMailDomains []string `json:"auto_mail_domains"`
	}
	_ = json.Unmarshal([]byte(extraJSON), &extra)
	out := make([]string, 0, len(extra.AutoMailDomains))
	seen := make(map[string]bool)
	for _, d := range extra.AutoMailDomains {
		clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out
}

func parseCockpitExtraSensitive(extraJSON string) bool {
	var extra struct {
		IncludeSensitive bool `json:"include_sensitive"`
	}
	_ = json.Unmarshal([]byte(extraJSON), &extra)
	return extra.IncludeSensitive
}

func parseSMSExtraCountry(extraJSON string) string {
	var extra struct {
		Country string `json:"country"`
	}
	_ = json.Unmarshal([]byte(extraJSON), &extra)
	return normalizeSMSCountry(extra.Country)
}

func (s *Store) loadCodexSMSConfig(ctx context.Context) (codexSMSConfig, error) {
	rec, err := s.loadCodexIntegration(ctx, "sms")
	if err != nil {
		return codexSMSConfig{}, err
	}
	baseURL := rec.BaseURL
	if baseURL == "" {
		baseURL = defaultChataiSMSBaseURL
	}
	return codexSMSConfig{
		BaseURL:   baseURL,
		APIKey:    rec.Secret,
		HasAPIKey: rec.HasSecret,
		Country:   parseSMSExtraCountry(rec.ExtraJSON),
		Enabled:   rec.Enabled,
	}, nil
}

func (s *Store) loadAllCodexIntegrations(ctx context.Context) (codexMailConfig, codexCPAConfig, codexSub2APIConfig, codexCockpitConfig, error) {
	mailRec, err := s.loadCodexIntegration(ctx, "mail")
	if err != nil {
		return codexMailConfig{}, codexCPAConfig{}, codexSub2APIConfig{}, codexCockpitConfig{}, err
	}
	cpaRec, err := s.loadCodexIntegration(ctx, "cpa")
	if err != nil {
		return codexMailConfig{}, codexCPAConfig{}, codexSub2APIConfig{}, codexCockpitConfig{}, err
	}
	subRec, err := s.loadCodexIntegration(ctx, "sub2api")
	if err != nil {
		return codexMailConfig{}, codexCPAConfig{}, codexSub2APIConfig{}, codexCockpitConfig{}, err
	}
	cockpitRec, err := s.loadCodexIntegration(ctx, "cockpit")
	if err != nil {
		return codexMailConfig{}, codexCPAConfig{}, codexSub2APIConfig{}, codexCockpitConfig{}, err
	}
	mailCfg := codexMailConfig{
		BaseURL:         mailRec.BaseURL,
		AdminKey:        mailRec.Secret,
		HasAdminKey:     mailRec.HasSecret,
		AutoMailDomains: parseMailExtraDomains(mailRec.ExtraJSON),
		Enabled:         mailRec.Enabled,
	}
	cpaCfg := codexCPAConfig{
		BaseURL:          cpaRec.BaseURL,
		ManagementKey:    cpaRec.Secret,
		HasManagementKey: cpaRec.HasSecret,
		Enabled:          cpaRec.Enabled,
	}
	subCfg := codexSub2APIConfig{
		BaseURL:          subRec.BaseURL,
		AdminEmail:       subRec.Username,
		AdminPassword:    subRec.Secret,
		HasAdminPassword: subRec.HasSecret,
		Enabled:          subRec.Enabled,
	}
	cockpitCfg := codexCockpitConfig{
		BaseURL:          cockpitRec.BaseURL,
		APIKey:           cockpitRec.Secret,
		HasAPIKey:        cockpitRec.HasSecret,
		IncludeSensitive: parseCockpitExtraSensitive(cockpitRec.ExtraJSON),
		Enabled:          cockpitRec.Enabled,
	}
	return mailCfg, cpaCfg, subCfg, cockpitCfg, nil
}

func (s *Server) handleGetCodexIntegrations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	mailCfg, cpaCfg, subCfg, cockpitCfg, err := s.store.loadAllCodexIntegrations(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取推送与接码配置失败")
		return
	}
	smsCfg, err := s.store.loadCodexSMSConfig(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取接码配置失败")
		return
	}
	// Never return plaintext secrets on GET.
	mailCfg.AdminKey = ""
	cpaCfg.ManagementKey = ""
	subCfg.AdminPassword = ""
	cockpitCfg.APIKey = ""
	smsCfg.APIKey = ""
	writeJSON(w, 200, codexIntegrationsResponse{
		Mail:    mailCfg,
		CPA:     cpaCfg,
		Sub2API: subCfg,
		Cockpit: cockpitCfg,
		SMS:     smsCfg,
	})
}

func (s *Server) handleSaveCodexIntegrations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Mail *struct {
			BaseURL         string   `json:"base_url"`
			AdminKey        *string  `json:"admin_key"`
			ClearAdminKey   bool     `json:"clear_admin_key"`
			AutoMailDomains []string `json:"auto_mail_domains"`
			Enabled         bool     `json:"enabled"`
		} `json:"mail"`
		CPA *struct {
			BaseURL            string  `json:"base_url"`
			ManagementKey      *string `json:"management_key"`
			ClearManagementKey bool    `json:"clear_management_key"`
			Enabled            bool    `json:"enabled"`
		} `json:"cpa"`
		Sub2API *struct {
			BaseURL            string  `json:"base_url"`
			AdminEmail         string  `json:"admin_email"`
			AdminPassword      *string `json:"admin_password"`
			ClearAdminPassword bool    `json:"clear_admin_password"`
			Enabled            bool    `json:"enabled"`
		} `json:"sub2api"`
		Cockpit *struct {
			BaseURL          string  `json:"base_url"`
			APIKey           *string `json:"api_key"`
			ClearAPIKey      bool    `json:"clear_api_key"`
			IncludeSensitive bool    `json:"include_sensitive"`
			Enabled          bool    `json:"enabled"`
		} `json:"cockpit"`
		SMS *struct {
			BaseURL     string  `json:"base_url"`
			APIKey      *string `json:"api_key"`
			ClearAPIKey bool    `json:"clear_api_key"`
			Country     string  `json:"country"`
			Enabled     bool    `json:"enabled"`
		} `json:"sms"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求 JSON 格式无效")
		return
	}
	if req.Mail != nil {
		cleanURL, err := validateIntegrationBaseURL(req.Mail.BaseURL)
		if err != nil {
			writeAPIError(w, 400, "invalid_request_error", "invalid_mail_url", "邮箱 API 地址无效："+err.Error())
			return
		}
		cleanDomains := make([]string, 0, len(req.Mail.AutoMailDomains))
		seen := make(map[string]bool)
		for _, d := range req.Mail.AutoMailDomains {
			c := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
			if c == "" || seen[c] {
				continue
			}
			seen[c] = true
			cleanDomains = append(cleanDomains, c)
		}
		extraBytes, _ := json.Marshal(map[string]any{"auto_mail_domains": cleanDomains})
		if err := s.store.saveCodexIntegration(r.Context(), "mail", cleanURL, "", string(extraBytes), req.Mail.Enabled, req.Mail.AdminKey, req.Mail.ClearAdminKey); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "保存邮箱接码配置失败")
			return
		}
	}
	if req.CPA != nil {
		cleanURL, err := validateIntegrationBaseURL(req.CPA.BaseURL)
		if err != nil {
			writeAPIError(w, 400, "invalid_request_error", "invalid_cpa_url", "CPA 地址无效："+err.Error())
			return
		}
		if err := s.store.saveCodexIntegration(r.Context(), "cpa", cleanURL, "", "{}", req.CPA.Enabled, req.CPA.ManagementKey, req.CPA.ClearManagementKey); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "保存 CPA 推送配置失败")
			return
		}
	}
	if req.Sub2API != nil {
		cleanURL, err := validateIntegrationBaseURL(req.Sub2API.BaseURL)
		if err != nil {
			writeAPIError(w, 400, "invalid_request_error", "invalid_sub2api_url", "Sub2API 地址无效："+err.Error())
			return
		}
		if err := s.store.saveCodexIntegration(r.Context(), "sub2api", cleanURL, strings.TrimSpace(req.Sub2API.AdminEmail), "{}", req.Sub2API.Enabled, req.Sub2API.AdminPassword, req.Sub2API.ClearAdminPassword); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "保存 Sub2API 推送配置失败")
			return
		}
	}
	if req.Cockpit != nil {
		cleanURL, err := validateIntegrationBaseURL(req.Cockpit.BaseURL)
		if err != nil {
			writeAPIError(w, 400, "invalid_request_error", "invalid_cockpit_url", "Cockpit 接收地址无效："+err.Error())
			return
		}
		extraBytes, _ := json.Marshal(map[string]any{"include_sensitive": req.Cockpit.IncludeSensitive})
		if err := s.store.saveCodexIntegration(r.Context(), "cockpit", cleanURL, "", string(extraBytes), req.Cockpit.Enabled, req.Cockpit.APIKey, req.Cockpit.ClearAPIKey); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "保存 Cockpit 推送配置失败")
			return
		}
	}
	if req.SMS != nil {
		rawSMSURL := strings.TrimSpace(req.SMS.BaseURL)
		if rawSMSURL == "" {
			rawSMSURL = defaultChataiSMSBaseURL
		}
		cleanURL, err := validateIntegrationBaseURL(rawSMSURL)
		if err != nil {
			writeAPIError(w, 400, "invalid_request_error", "invalid_sms_url", "短信接码服务地址无效："+err.Error())
			return
		}
		cleanURL = normalizeSMSBaseURL(cleanURL)
		extraBytes, _ := json.Marshal(map[string]any{"country": normalizeSMSCountry(req.SMS.Country)})
		if err := s.store.saveCodexIntegration(r.Context(), "sms", cleanURL, "", string(extraBytes), req.SMS.Enabled, req.SMS.APIKey, req.SMS.ClearAPIKey); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "保存短信接码配置失败")
			return
		}
	}
	s.handleGetCodexIntegrations(w, r)
}

func mailConfigMatchesEmail(cfg codexMailConfig, email string) bool {
	if !cfg.Enabled || cfg.BaseURL == "" || cfg.AdminKey == "" {
		return false
	}
	parts := strings.Split(strings.ToLower(strings.TrimSpace(email)), "@")
	if len(parts) != 2 || parts[1] == "" {
		return false
	}
	domain := parts[1]
	if len(cfg.AutoMailDomains) == 0 {
		return true
	}
	for _, allowed := range cfg.AutoMailDomains {
		if allowed == "*" || domain == allowed || strings.HasSuffix(domain, "."+allowed) {
			return true
		}
	}
	return false
}

var sixDigitCodeRe = regexp.MustCompile(`\b(\d{6})\b`)

// pollMailAPIForCode polls a gpt-token-extractor compatible Mail API
// (GET {base_url}/admin/mails?limit=50 with header x-admin-auth) for a 6-digit verification code.
func pollMailAPIForCode(ctx context.Context, client *http.Client, cfg codexMailConfig, email string, skipCodes map[string]bool, onLog func(string)) (string, error) {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	endpoint := strings.TrimRight(cfg.BaseURL, "/") + "/admin/mails?limit=50"
	targetEmail := strings.ToLower(strings.TrimSpace(email))
	if onLog != nil {
		onLog("正在通过邮箱 API 自动轮询验证码...")
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for attempt := 1; attempt <= 90; attempt++ {
		reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			cancel()
			return "", err
		}
		req.Header.Set("x-admin-auth", cfg.AdminKey)
		resp, err := client.Do(req)
		if err == nil {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			_ = resp.Body.Close()
			cancel()
			if readErr == nil && resp.StatusCode == http.StatusOK {
				var payload struct {
					Results []struct {
						Address string `json:"address"`
						Raw     string `json:"raw"`
					} `json:"results"`
				}
				if json.Unmarshal(body, &payload) == nil {
					for _, msg := range payload.Results {
						if !strings.EqualFold(strings.TrimSpace(msg.Address), targetEmail) {
							continue
						}
						if m := sixDigitCodeRe.FindStringSubmatch(msg.Raw); len(m) == 2 {
							code := m[1]
							if skipCodes != nil && skipCodes[code] {
								continue
							}
							if onLog != nil {
								onLog("邮箱 API 已自动获取到 6 位验证码")
							}
							return code, nil
						}
					}
				}
			}
		} else {
			cancel()
			if onLog != nil && attempt%5 == 1 {
				onLog("邮箱 API 轮询暂未收到验证码，继续等待...")
			}
		}

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
		}
	}
	return "", errors.New("等待邮箱 API 验证码超时")
}

// uploadTokenToCPA uploads a CPA-formatted credential JSON file directly to a CPA backend,
// matching lytxsy/gpt-token-extractor's /v0/management/auth-files multipart upload flow.
func uploadTokenToCPA(ctx context.Context, client *http.Client, cfg codexCPAConfig, acc CodexExtractedAccount) error {
	baseURL, err := validateIntegrationBaseURL(cfg.BaseURL)
	if err != nil || baseURL == "" {
		return errors.New("请先在「推送与接码配置」中填写有效的 CPA 后端地址")
	}
	if strings.TrimSpace(cfg.ManagementKey) == "" {
		return errors.New("请先配置 CPA Management Key")
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	filename := BuildCPACredentialFilename(acc.Email)
	fileBytes, err := json.MarshalIndent(BuildCPAExport(acc), "", "  ")
	if err != nil {
		return err
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, filename))
	h.Set("Content-Type", "application/json")
	part, err := writer.CreatePart(h)
	if err != nil {
		return err
	}
	if _, err := part.Write(fileBytes); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}

	uploadURL := baseURL + "/v0/management/auth-files?name=" + url.QueryEscape(filename)
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, uploadURL, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.ManagementKey)
	req.Header.Set("Content-Type", writer.FormDataContentType())

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("连接 CPA 失败: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("CPA 返回 HTTP %d: %s", resp.StatusCode, sanitizeUpstreamMessage(string(respBody), cfg.ManagementKey))
	}
	return nil
}

// uploadTokenToSub2API authenticates against a Sub2API instance and registers the extracted OAuth account,
// matching lytxsy/gpt-token-extractor's login -> POST /api/v1/admin/accounts flow.
func uploadTokenToSub2API(ctx context.Context, client *http.Client, cfg codexSub2APIConfig, acc CodexExtractedAccount) error {
	baseURL, err := validateIntegrationBaseURL(cfg.BaseURL)
	if err != nil || baseURL == "" {
		return errors.New("请先在「推送与接码配置」中填写有效的 Sub2API 地址")
	}
	if strings.TrimSpace(cfg.AdminEmail) == "" || cfg.AdminPassword == "" {
		return errors.New("请先配置 Sub2API 管理员邮箱与密码")
	}
	if strings.TrimSpace(acc.RefreshToken) == "" {
		return errors.New("该账号缺少 refresh_token，无法直接推送到 Sub2API")
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}

	loginPayload, _ := json.Marshal(map[string]string{
		"email":    cfg.AdminEmail,
		"password": cfg.AdminPassword,
	})
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	loginReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, baseURL+"/api/v1/auth/login", bytes.NewReader(loginPayload))
	if err != nil {
		return err
	}
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		return fmt.Errorf("连接 Sub2API 登录接口失败: %w", err)
	}
	loginBody, _ := io.ReadAll(io.LimitReader(loginResp.Body, 65536))
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		return fmt.Errorf("Sub2API 登录失败 HTTP %d: %s", loginResp.StatusCode, sanitizeUpstreamMessage(string(loginBody), cfg.AdminPassword))
	}
	var loginParsed struct {
		Data struct {
			AccessToken string `json:"access_token"`
		} `json:"data"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(loginBody, &loginParsed); err != nil {
		return errors.New("解析 Sub2API 登录响应失败")
	}
	jwt := firstNonEmpty(loginParsed.Data.AccessToken, loginParsed.AccessToken)
	if jwt == "" {
		return errors.New("Sub2API 登录响应未包含 access_token")
	}

	acc.normalize()
	accountPayload, _ := json.Marshal(map[string]any{
		"platform": "openai",
		"type":     "oauth",
		"name":     firstNonEmpty(acc.Email, acc.AccountName, "extracted"),
		"credentials": map[string]any{
			"refresh_token": acc.RefreshToken,
			"client_id":     firstNonEmpty(acc.ClientID, codexOAuthClient),
		},
	})
	createCtx, createCancel := context.WithTimeout(ctx, 20*time.Second)
	defer createCancel()
	createReq, err := http.NewRequestWithContext(createCtx, http.MethodPost, baseURL+"/api/v1/admin/accounts", bytes.NewReader(accountPayload))
	if err != nil {
		return err
	}
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+jwt)

	createResp, err := client.Do(createReq)
	if err != nil {
		return fmt.Errorf("连接 Sub2API 创建账号接口失败: %w", err)
	}
	createBody, _ := io.ReadAll(io.LimitReader(createResp.Body, 4096))
	_ = createResp.Body.Close()
	if createResp.StatusCode >= 400 {
		return fmt.Errorf("Sub2API 创建账号失败 HTTP %d: %s", createResp.StatusCode, sanitizeUpstreamMessage(string(createBody), jwt, acc.RefreshToken))
	}
	return nil
}

// uploadTokensToCockpit posts Cockpit Tools JSON array to a configured Cockpit import/webhook endpoint.
func uploadTokensToCockpit(ctx context.Context, client *http.Client, cfg codexCockpitConfig, accounts []CodexExtractedAccount) error {
	targetURL, err := validateIntegrationBaseURL(cfg.BaseURL)
	if err != nil || targetURL == "" {
		return errors.New("请先在「自动推送 & 邮箱接码」中填写 Cockpit 接收地址（或使用「导出全站 Cockpit」直接导入桌面版 Cockpit Tools）")
	}
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	payload, err := json.MarshalIndent(BuildCockpitToolsExport(accounts, cfg.IncludeSensitive), "", "  ")
	if err != nil {
		return err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(cfg.APIKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.APIKey))
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("连接 Cockpit 接收端失败: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Cockpit 返回 HTTP %d: %s", resp.StatusCode, sanitizeUpstreamMessage(string(respBody), cfg.APIKey))
	}
	return nil
}

type codexUploadDetail struct {
	Email  string `json:"email"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

func (s *Server) runBatchUpload(ctx context.Context, target string, accounts []CodexExtractedAccount) (int, int, []codexUploadDetail, error) {
	_, cpaCfg, subCfg, cockpitCfg, err := s.store.loadAllCodexIntegrations(ctx)
	if err != nil {
		return 0, 0, nil, errors.New("读取推送配置失败")
	}
	switch target {
	case "cpa":
		if cpaCfg.BaseURL == "" || cpaCfg.ManagementKey == "" {
			return 0, 0, nil, errors.New("请先配置 CPA 后端地址与 Management Key")
		}
	case "sub2api":
		if subCfg.BaseURL == "" || subCfg.AdminEmail == "" || subCfg.AdminPassword == "" {
			return 0, 0, nil, errors.New("请先配置 Sub2API 地址与管理员账号密码")
		}
	case "cockpit":
		if cockpitCfg.BaseURL == "" {
			return 0, 0, nil, errors.New("请先配置 Cockpit 接收地址（若使用本地桌面版 Cockpit Tools，也可直接点「导出全站 Cockpit JSON」导入）")
		}
	default:
		return 0, 0, nil, errors.New("不支持的推送目标（须为 cpa、sub2api 或 cockpit）")
	}

	if target == "cockpit" {
		details := make([]codexUploadDetail, 0, len(accounts))
		if err := uploadTokensToCockpit(ctx, s.client, cockpitCfg, accounts); err != nil {
			for _, acc := range accounts {
				details = append(details, codexUploadDetail{
					Email:  firstNonEmpty(acc.Email, acc.AccountName, acc.AccountID),
					Status: "error",
					Error:  err.Error(),
				})
			}
			return 0, len(accounts), details, nil
		}
		for _, acc := range accounts {
			details = append(details, codexUploadDetail{
				Email:  firstNonEmpty(acc.Email, acc.AccountName, acc.AccountID),
				Status: "ok",
			})
		}
		return len(accounts), 0, details, nil
	}

	succeeded, failed := 0, 0
	details := make([]codexUploadDetail, 0, len(accounts))
	for _, acc := range accounts {
		var uploadErr error
		if target == "cpa" {
			uploadErr = uploadTokenToCPA(ctx, s.client, cpaCfg, acc)
		} else {
			uploadErr = uploadTokenToSub2API(ctx, s.client, subCfg, acc)
		}
		if uploadErr != nil {
			failed++
			details = append(details, codexUploadDetail{
				Email:  firstNonEmpty(acc.Email, acc.AccountName, acc.AccountID),
				Status: "error",
				Error:  uploadErr.Error(),
			})
		} else {
			succeeded++
			details = append(details, codexUploadDetail{
				Email:  firstNonEmpty(acc.Email, acc.AccountName, acc.AccountID),
				Status: "ok",
			})
		}
	}
	return succeeded, failed, details, nil
}

func (s *Server) handleUploadCodexJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	job, ok := s.codexJobs.getJobForOwner(r.PathValue("id"), currentUser(r).ID)
	if !ok {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "任务不存在或已过期")
		return
	}
	var req struct {
		Target string `json:"target"` // cpa | sub2api
		Email  string `json:"email"`  // optional: empty uploads all extracted accounts in job
	}
	if err := decodeJSON(r, 8192, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效")
		return
	}
	filterEmail := strings.ToLower(strings.TrimSpace(req.Email))
	var accounts []CodexExtractedAccount
	job.mu.Lock()
	for _, res := range job.Results {
		if res.Extracted == nil {
			continue
		}
		if filterEmail != "" && strings.ToLower(strings.TrimSpace(res.Email)) != filterEmail {
			continue
		}
		accounts = append(accounts, *res.Extracted)
	}
	job.mu.Unlock()
	if len(accounts) == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "当前任务没有可上传的已提取账号")
		return
	}

	succeeded, failed, details, err := s.runBatchUpload(r.Context(), strings.ToLower(strings.TrimSpace(req.Target)), accounts)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "upload_config_invalid", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":      failed == 0,
		"success": succeeded,
		"failed":  failed,
		"details": details,
	})
}

func (s *Server) handleUploadStoredCodexAccounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Target     string  `json:"target"` // cpa | sub2api
		AccountIDs []int64 `json:"account_ids"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效")
		return
	}
	rows, err := s.store.pool.Query(r.Context(), `SELECT id,identity,credential_nonce,credential_ciphertext,credential_format FROM subscription_accounts WHERE provider=$1 ORDER BY id DESC`, codexProtocol)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取订阅账号失败")
		return
	}
	defer rows.Close()

	filter := make(map[int64]bool, len(req.AccountIDs))
	for _, id := range req.AccountIDs {
		filter[id] = true
	}
	now := time.Now()
	var accounts []CodexExtractedAccount
	for rows.Next() {
		var id int64
		var identity string
		var nonce, cipher []byte
		var format int
		if err := rows.Scan(&id, &identity, &nonce, &cipher, &format); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "解析账号记录失败")
			return
		}
		if len(filter) > 0 && !filter[id] {
			continue
		}
		cred, err := s.store.openSubscriptionCredential(codexProtocol, identity, format, nonce, cipher)
		if err != nil || !cred.valid(codexProtocol, now) {
			continue
		}
		fallbackName := firstNonEmpty(cred.Email, identity, fmt.Sprintf("codex-%d", id))
		accounts = append(accounts, codexAccountFromSubscription(cred, fallbackName))
	}
	if len(accounts) == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "没有可推送的有效 ChatGPT / Codex 订阅账号")
		return
	}
	succeeded, failed, details, err := s.runBatchUpload(r.Context(), strings.ToLower(strings.TrimSpace(req.Target)), accounts)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "upload_config_invalid", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":      failed == 0,
		"success": succeeded,
		"failed":  failed,
		"details": details,
	})
}
