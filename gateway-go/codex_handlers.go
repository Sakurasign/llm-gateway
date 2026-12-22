package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/pquerna/otp/totp"
)

// ensureDefaultCodexPool finds an existing ENABLED ChatGPT / Codex subscription pool or atomically creates
// a default one under a transaction-scoped PostgreSQL advisory lock so concurrent calls never create duplicate pools
// and disabled pools are never silently reused (P1-01/P1-02).
func (s *Store) ensureDefaultCodexPool(ctx context.Context, ownerID int64) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext(current_schema() || ':sakura-default-codex-pool'))`); err != nil {
		return 0, err
	}

	var id int64
	err = tx.QueryRow(ctx, `SELECT id FROM groups WHERE subscription_provider=$1 AND subscription_enabled=TRUE ORDER BY id ASC LIMIT 1`, codexProtocol).Scan(&id)
	if err == nil && id > 0 {
		return id, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, err
	}

	// Only include officially priced models so 100% of created routes are immediately visible in ListModels (P1-02).
	models := s.defaultModelsForProvider(codexProtocol)
	if len(models) == 0 {
		return 0, errors.New("定价目录缺少可用的 OpenAI/Codex 默认模型")
	}

	// Pick a guaranteed non-conflicting pool name in case disabled groups already use the base name (P1-02 / P2-new02).
	const basePoolName = "ChatGPT / Codex 默认账号池"
	poolName := basePoolName
	for suffix := 2; ; suffix++ {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM groups WHERE name=$1)`, poolName).Scan(&exists); err != nil {
			return 0, err
		}
		if !exists {
			break
		}
		poolName = basePoolName + " " + strconv.Itoa(suffix)
	}

	if err := tx.QueryRow(ctx, `INSERT INTO groups(user_id,name,subscription_provider,subscription_enabled) VALUES($1,$2,$3,TRUE) RETURNING id`, ownerID, poolName, codexProtocol).Scan(&id); err != nil {
		return 0, err
	}
	for _, m := range models {
		if _, err := tx.Exec(ctx, `INSERT INTO channels(name,protocol,base_url,api_key_nonce,api_key_ciphertext,virtual_model,upstream_model,pool_group_id)
 VALUES($1,$2,'','\x'::bytea,'\x'::bytea,$3,$4,$5)`, poolName, codexProtocol, m.Model, m.UpstreamModel, id); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE config_revision SET version=version+1 WHERE singleton`); err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

// validateCodexProxy restricts outbound proxy URLs to prevent credential leakage in browser CLI args
// and block metadata/link-local/private-network SSRF targets (both IP literals and resolved hostnames) (P1-05).
func validateCodexProxy(raw string) (string, error) {
	proxy := strings.TrimSpace(raw)
	if proxy == "" {
		return "", nil
	}
	if strings.ContainsAny(proxy, " \t\r\n") {
		return "", errors.New("代理地址不能包含空白或控制字符")
	}
	u, err := url.Parse(proxy)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h") || u.Host == "" {
		return "", errors.New("代理地址须为 http://、https://、socks5:// 或 socks5h:// 格式")
	}
	if u.User != nil {
		return "", errors.New("出于安全考虑，禁止在请求参数中传递带账号密码的代理地址（避免泄露到进程参数）")
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("代理地址不得包含路径、查询参数或锚点")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return "", errors.New("代理主机不能为空")
	}
	// Always block cloud metadata and reserved internal hostnames regardless of SAKURA_ALLOW_PRIVATE_PROXY (P1-05),
	// while permitting Docker's explicit host-gateway alias (host.docker.internal).
	if host != "host.docker.internal" && host != "gateway.docker.internal" {
		if host == "metadata" || host == "metadata.google.internal" || host == "instance-data" ||
			strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".localhost") {
			return "", errors.New("不允许使用元数据或内部保留域名作为代理")
		}
	}
	allowPrivate := os.Getenv("SAKURA_ALLOW_PRIVATE_PROXY") == "1"
	_, aliyunMetadataNet, _ := net.ParseCIDR("100.64.0.0/10")
	awsIPv6Metadata := net.ParseIP("fd00:ec2::254")
	checkIP := func(ip net.IP) error {
		if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return errors.New("不允许使用链路本地、未指定或元数据地址作为代理")
		}
		// Always block cloud metadata IPs (Alibaba Cloud 100.100.100.200 in 100.64.0.0/10, AWS IPv6 fd00:ec2::254) (P1-05).
		if (aliyunMetadataNet != nil && aliyunMetadataNet.Contains(ip)) || (awsIPv6Metadata != nil && ip.Equal(awsIPv6Metadata)) {
			return errors.New("不允许使用云平台元数据地址作为代理")
		}
		if ip.IsPrivate() && !ip.IsLoopback() && !allowPrivate {
			return errors.New("默认禁止指向内网私有地址的代理（如需允许请由服务端设置 SAKURA_ALLOW_PRIVATE_PROXY=1）")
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
			return "", errors.New("无法解析代理域名，已拒绝以防 SSRF 绕过")
		}
		for _, ip := range addrs {
			if err := checkIP(ip); err != nil {
				return "", err
			}
		}
	}
	return u.Scheme + "://" + u.Host, nil
}

func (s *Server) handleCreateCodexJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req codexJobRequest
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求 JSON 格式无效")
		return
	}
	if req.Mode == "" {
		req.Mode = codexModeExtract
	}
	if req.Mode != codexModeExtract && req.Mode != codexModeRotate2FA && req.Mode != codexModeRotateAndExtract {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "不支持的任务模式")
		return
	}

	var accounts []GPTAccountInput
	seen := make(map[string]bool)
	allowPasswordless := req.Mode == codexModeExtract
	appendUnique := func(in GPTAccountInput) {
		in.Email = strings.TrimSpace(in.Email)
		// Never trim passwords so passwords with leading/trailing spaces are preserved verbatim (P2-02).
		in.TOTPSecret = strings.TrimSpace(in.TOTPSecret)
		in.Note = strings.TrimSpace(in.Note)
		if in.Email == "" || !strings.Contains(in.Email, "@") || (!allowPasswordless && in.Password == "") {
			return
		}
		key := strings.ToLower(in.Email)
		if seen[key] {
			return
		}
		seen[key] = true
		accounts = append(accounts, in)
	}
	for _, a := range req.Accounts {
		appendUnique(a)
	}
	if strings.TrimSpace(req.BatchText) != "" {
		parsed, _, issues := ParseGPTAccountSmart(req.BatchText)
		if len(issues) > 0 {
			writeAPIError(w, 400, "invalid_request_error", "invalid_batch", strings.Join(issues, "；"))
			return
		}
		for _, a := range parsed {
			appendUnique(a)
		}
		// In passwordless extract mode, also accept plain email-per-line lists (like gpt-token-extractor).
		if allowPasswordless && len(parsed) == 0 {
			for _, rawLine := range strings.Split(strings.ReplaceAll(req.BatchText, "\r\n", "\n"), "\n") {
				cand := strings.TrimSpace(rawLine)
				if looksLikeEmail(cand) {
					appendUnique(GPTAccountInput{Email: cand})
				}
			}
		}
	}
	if len(accounts) == 0 {
		if allowPasswordless {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "请至少提供一个有效的 GPT 邮箱")
		} else {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "请至少提供一个有效的 GPT 邮箱和密码")
		}
		return
	}
	if len(accounts) > 100 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "单次任务最多处理 100 个账号")
		return
	}

	for i := range accounts {
		if accounts[i].TOTPSecret != "" {
			norm, err := NormalizeTOTPSecret(accounts[i].TOTPSecret)
			if err != nil {
				writeAPIError(w, 400, "invalid_request_error", "invalid_totp", accounts[i].Email+": "+err.Error())
				return
			}
			accounts[i].TOTPSecret = norm
		}
	}

	proxy, err := s.resolveCodexProxy(r.Context(), req.ProxyID, req.Proxy)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_proxy", err.Error())
		return
	}
	req.Proxy = proxy

	if req.SMSEnabled {
		var savedSMS codexSMSConfig
		if s.store != nil {
			if sc, scErr := s.store.loadCodexSMSConfig(r.Context()); scErr == nil {
				savedSMS = sc
			}
		}
		req.SMSAPIKey = strings.TrimSpace(req.SMSAPIKey)
		if req.SMSAPIKey == "" {
			req.SMSAPIKey = savedSMS.APIKey
		}
		if req.SMSAPIKey == "" {
			writeAPIError(w, 400, "invalid_request_error", "missing_sms_key", "已勾选自动手机号接码，请填写接码密钥（API Key 或 SMS- 网页卡密）")
			return
		}
		rawSMSURL := strings.TrimSpace(req.SMSBaseURL)
		if rawSMSURL == "" {
			rawSMSURL = savedSMS.BaseURL
		}
		if rawSMSURL == "" {
			rawSMSURL = defaultChataiSMSBaseURL
		}
		cleanSMSURL, smsURLErr := validateIntegrationBaseURL(rawSMSURL)
		if smsURLErr != nil {
			writeAPIError(w, 400, "invalid_request_error", "invalid_sms_url", "接码服务地址无效："+smsURLErr.Error())
			return
		}
		req.SMSBaseURL = normalizeSMSBaseURL(cleanSMSURL)
		if strings.TrimSpace(req.SMSCountry) != "" {
			req.SMSCountry = normalizeSMSCountry(req.SMSCountry)
		} else if savedSMS.Country != "" {
			req.SMSCountry = normalizeSMSCountry(savedSMS.Country)
		} else {
			req.SMSCountry = defaultChataiSMSCountry
		}
	} else {
		req.SMSAPIKey = ""
		req.SMSBaseURL = ""
		req.SMSCountry = ""
	}

	if req.PoolGroupID > 0 {
		var provider string
		err := s.store.pool.QueryRow(r.Context(), `SELECT subscription_provider FROM groups WHERE id=$1 AND subscription_provider IS NOT NULL`, req.PoolGroupID).Scan(&provider)
		if errors.Is(err, pgx.ErrNoRows) || provider != codexProtocol {
			writeAPIError(w, 400, "invalid_request_error", "invalid_pool", "目标分组必须是 ChatGPT / Codex 订阅分组")
			return
		}
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "无法验证目标分组")
			return
		}
	}

	ownerID := currentUser(r).ID
	var bindings map[string]gptVaultBinding
	var beforeLaunch func() error
	var onRotated func(email, newSecret, recoveryCode string) (bool, error)
	// Strictly respect SaveToVault opt-in: when save_to_vault is false, never read or mutate the vault (P1-07).
	if req.SaveToVault && s.store != nil {
		vaultAccounts := make([]GPTAccountInput, 0, len(accounts))
		for _, a := range accounts {
			if a.Password != "" || strings.TrimSpace(a.TOTPSecret) != "" {
				vaultAccounts = append(vaultAccounts, a)
			}
		}
		if len(vaultAccounts) > 0 {
			beforeLaunch = func() error {
				_, b, err := s.store.upsertGPTVaultAccountsBatch(r.Context(), ownerID, vaultAccounts)
				if err != nil {
					return err
				}
				bindings = b
				return nil
			}
			onRotated = func(accEmail, newSecret, recoveryCode string) (bool, error) {
				b, ok := bindings[strings.ToLower(strings.TrimSpace(accEmail))]
				if !ok {
					return false, nil
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := s.store.updateGPTVaultRotated2FAByID(ctx, b.ID, ownerID, b.Version, accEmail, newSecret, recoveryCode); err != nil {
					return false, err
				}
				return true, nil
			}
		}
	}

	job, err := s.codexJobs.startJobWithHooks(s, ownerID, req, accounts, beforeLaunch, onRotated)
	if err != nil {
		if errors.Is(err, errCodexJobLimit) {
			writeAPIError(w, 429, "server_error", "job_limit", err.Error())
			return
		}
		writeAPIError(w, 500, "server_error", "vault_save_failed", "保存账号到 2FA 管理库失败，任务未启动")
		return
	}
	writeJSON(w, 201, job.snapshot(true))
}

func (s *Server) handleListCodexJobs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"data": s.codexJobs.listSnapshots(currentUser(r).ID)})
}

func (s *Server) handleGetCodexJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	job, ok := s.codexJobs.getJobForOwner(r.PathValue("id"), currentUser(r).ID)
	if !ok {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "任务不存在或已过期清除")
		return
	}
	writeJSON(w, 200, job.snapshot(true))
}

func (s *Server) handleCodexJobInput(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	job, ok := s.codexJobs.getJobForOwner(r.PathValue("id"), currentUser(r).ID)
	if !ok {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "任务不存在")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if decodeJSON(r, 4096, &req) != nil || strings.TrimSpace(req.Code) == "" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请输入验证码")
		return
	}
	if !job.submitInteractiveInput(req.Code) {
		writeAPIError(w, 409, "invalid_request_error", "busy", "当前任务暂未等待验证码输入")
		return
	}
	writeJSON(w, 200, map[string]bool{"accepted": true})
}

func (s *Server) handleGetCodexJobScreen(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	job, ok := s.codexJobs.getJobForOwner(r.PathValue("id"), currentUser(r).ID)
	if !ok {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "任务不存在")
		return
	}
	sess, ok := job.remoteSession()
	if !ok {
		writeAPIError(w, 409, "invalid_request_error", "screen_unavailable", "当前任务未处于等待人工验证状态")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	img, vpW, vpH, err := sess.CaptureViewportJPEG(ctx)
	if err != nil {
		writeAPIError(w, 502, "upstream_error", "screen_capture_failed", "获取远程浏览器画面失败")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("X-Viewport-Width", strconv.Itoa(vpW))
	w.Header().Set("X-Viewport-Height", strconv.Itoa(vpH))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(img)
}

func (s *Server) handleInteractCodexJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	job, ok := s.codexJobs.getJobForOwner(r.PathValue("id"), currentUser(r).ID)
	if !ok {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "任务不存在")
		return
	}
	sess, ok := job.remoteSession()
	if !ok {
		writeAPIError(w, 409, "invalid_request_error", "screen_unavailable", "当前任务未处于等待人工验证状态")
		return
	}
	var req struct {
		Type   string  `json:"type"` // click | wheel | key
		X      float64 `json:"x"`
		Y      float64 `json:"y"`
		DeltaX float64 `json:"delta_x"`
		DeltaY float64 `json:"delta_y"`
		Key    string  `json:"key"`
		Text   string  `json:"text"`
	}
	if decodeJSON(r, 4096, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "交互参数无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	var err error
	switch req.Type {
	case "click":
		if req.X < 0 || req.Y < 0 || req.X > 4096 || req.Y > 4096 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "点击坐标超出范围")
			return
		}
		err = sess.DispatchMouseClick(ctx, req.X, req.Y)
	case "wheel":
		if req.X < 0 || req.Y < 0 || req.X > 4096 || req.Y > 4096 || req.DeltaX < -4000 || req.DeltaX > 4000 || req.DeltaY < -4000 || req.DeltaY > 4000 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "滚动参数超出范围")
			return
		}
		err = sess.DispatchMouseWheel(ctx, req.X, req.Y, req.DeltaX, req.DeltaY)
	case "key":
		if len(req.Text) > 256 || (req.Text == "" && req.Key == "") {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "按键或文本参数无效")
			return
		}
		err = sess.DispatchKeyInput(ctx, req.Key, req.Text)
	default:
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "不支持的交互类型")
		return
	}
	if err != nil {
		writeAPIError(w, 502, "upstream_error", "interact_failed", "向远程浏览器发送操作失败")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) handleCancelCodexJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	job, ok := s.codexJobs.getJobForOwner(r.PathValue("id"), currentUser(r).ID)
	if !ok {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "任务不存在")
		return
	}
	job.cancelCurrent()
	job.closeLiveSession()
	writeJSON(w, 200, map[string]bool{"cancelled": true})
}

func (s *Server) handleRotateCodexJobSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	job, ok := s.codexJobs.getJobForOwner(r.PathValue("id"), currentUser(r).ID)
	if !ok {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "任务不存在或已过期")
		return
	}
	if err := s.codexJobs.rotateInLiveSession(s, job); err != nil {
		writeAPIError(w, 409, "invalid_request_error", "session_unavailable", err.Error())
		return
	}
	writeJSON(w, 200, job.snapshot(true))
}

func (s *Server) handleClearCodexJob(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.codexJobs.deleteJobForOwner(r.PathValue("id"), currentUser(r).ID) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "任务不存在")
		return
	}
	writeJSON(w, 200, map[string]bool{"cleared": true})
}

func (s *Server) handleCodexTOTPPreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Secret string `json:"secret"`
		Email  string `json:"email"`
	}
	if decodeJSON(r, 4096, &req) != nil || strings.TrimSpace(req.Secret) == "" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请输入 2FA 密钥或 otpauth 链接")
		return
	}
	clean, err := NormalizeTOTPSecret(req.Secret)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_totp", err.Error())
		return
	}
	now := time.Now()
	code, err := totp.GenerateCode(clean, now)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_totp", "生成验证码失败")
		return
	}
	uri, qr, _ := RenderTOTPQRDataURL(req.Email, clean)
	writeJSON(w, 200, map[string]any{
		"secret":            clean,
		"code":              code,
		"remaining_seconds": 30 - (now.Unix() % 30),
		"otpauth_uri":       uri,
		"qr_data_url":       qr,
	})
}

// handleExportStoredCodexAccounts exports authorized Codex subscription accounts from Sakura DB
// into Sub2API, Cockpit Tools, or single-account Codex auth.json.
func (s *Server) handleExportStoredCodexAccounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Format     string  `json:"format"` // sub2api, cockpit, auth_json
		AccountIDs []int64 `json:"account_ids"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil && !errors.Is(err, io.EOF) {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效")
		return
	}
	if req.Format == "" {
		req.Format = "sub2api"
	}
	if req.Format != "sub2api" && req.Format != "cockpit" && req.Format != "auth_json" && req.Format != "cpa" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "导出格式须为 sub2api、cockpit、cpa 或 auth_json")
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
	skipped := 0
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
		if err != nil {
			skipped++
			continue
		}
		if !cred.valid(codexProtocol, now) {
			skipped++
			continue
		}
		fallbackName := firstNonEmpty(cred.Email, identity, "codex-"+strconv.FormatInt(id, 10))
		accounts = append(accounts, codexAccountFromSubscription(cred, fallbackName))
	}
	if err := rows.Err(); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取账号列表中断")
		return
	}
	if len(accounts) == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "没有可导出的有效 ChatGPT / Codex 订阅账号")
		return
	}
	if req.Format == "auth_json" && len(accounts) > 1 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "官方 Codex auth.json 仅支持单个账号导出，多账号请选择 Sub2API 或 Cockpit Tools 格式")
		return
	}

	var payload any
	switch req.Format {
	case "sub2api":
		payload = BuildSub2APIExport(accounts)
	case "cockpit":
		payload = BuildCockpitToolsExport(accounts, false)
	case "cpa":
		if len(accounts) == 1 {
			payload = BuildCPAExport(accounts[0])
		} else {
			items := make([]map[string]any, 0, len(accounts))
			for _, a := range accounts {
				items = append(items, BuildCPAExport(a))
			}
			payload = items
		}
	case "auth_json":
		payload = BuildOfficialAuthJSON(accounts[0])
	}
	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "编码导出 JSON 失败")
		return
	}
	writeJSON(w, 200, map[string]any{
		"format":  req.Format,
		"count":   len(accounts),
		"skipped": skipped,
		"json":    string(encoded),
	})
}

// handleConvertCodexConfig converts between Sub2API, Cockpit Tools, CPA, and Codex auth.json formats.
func (s *Server) handleConvertCodexConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		RawJSON          string `json:"raw_json"`
		TargetFormat     string `json:"target_format"` // sub2api | cockpit | cpa | auth_json
		IncludeSensitive bool   `json:"include_sensitive"`
	}
	if err := decodeJSON(r, 6<<20, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效或文件过大")
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.TargetFormat))
	if target != "sub2api" && target != "cockpit" && target != "cpa" && target != "auth_json" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "目标格式须为 sub2api、cockpit、cpa 或 auth_json")
		return
	}
	accounts, sourceFormat, err := ParseCodexConvertInput([]byte(req.RawJSON))
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_import", err.Error())
		return
	}
	if target == "auth_json" && len(accounts) > 1 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Codex auth.json 仅支持单账号转换，多账号请选择 Sub2API、Cockpit Tools 或 CPA 格式")
		return
	}

	type convertedFile struct {
		Email    string `json:"email"`
		Filename string `json:"filename"`
		JSON     string `json:"json"`
	}

	var payload any
	var filename string
	var files []convertedFile

	switch target {
	case "sub2api":
		payload = BuildSub2APIExport(accounts)
		filename = "sub2api-gpt-accounts.json"
	case "cockpit":
		payload = BuildCockpitToolsExport(accounts, req.IncludeSensitive)
		filename = "cockpit-tools-gpt-accounts.json"
	case "cpa":
		files = make([]convertedFile, 0, len(accounts))
		items := make([]map[string]any, 0, len(accounts))
		for _, a := range accounts {
			cpaObj := BuildCPAExport(a)
			items = append(items, cpaObj)
			b, _ := json.MarshalIndent(cpaObj, "", "  ")
			files = append(files, convertedFile{
				Email:    firstNonEmpty(a.Email, a.AccountName, a.AccountID),
				Filename: BuildCPACredentialFilename(firstNonEmpty(a.Email, a.AccountName, a.AccountID)),
				JSON:     string(b),
			})
		}
		if len(accounts) == 1 {
			payload = items[0]
			filename = files[0].Filename
		} else {
			payload = items
			filename = "cpa-codex-accounts.json"
		}
	case "auth_json":
		payload = BuildOfficialAuthJSON(accounts[0])
		filename = "auth.json"
	}

	encoded, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "编码转换结果 JSON 失败")
		return
	}
	writeJSON(w, 200, map[string]any{
		"source_format": sourceFormat,
		"target_format": target,
		"count":         len(accounts),
		"filename":      filename,
		"json":          string(encoded),
		"files":         files,
	})
}

// handleImportSubscriptionPoolCodex imports Sub2API, Cockpit Tools, or auth.json payloads
// into an existing Codex subscription pool. By default existing credentials shared by other groups
// are preserved unless ?replace=true is explicitly passed (P1-06).
func (s *Server) handleImportSubscriptionPoolCodex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	poolID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || poolID <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的分组 ID")
		return
	}
	replaceExisting := r.URL.Query().Get("replace") == "true"

	var provider string
	err = s.store.pool.QueryRow(r.Context(), `SELECT subscription_provider FROM groups WHERE id=$1 AND subscription_provider IS NOT NULL`, poolID).Scan(&provider)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "订阅分组不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "无法读取订阅分组")
		return
	}
	if provider != codexProtocol {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "仅支持向 ChatGPT / Codex 订阅分组导入")
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20+1))
	if err != nil || len(raw) == 0 || len(raw) > 4<<20 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "导入内容为空或超过 4 MB")
		return
	}

	creds, detectedFormat, err := ParseCodexImportJSON(raw)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_import", err.Error())
		return
	}

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "无法开启导入事务")
		return
	}
	defer tx.Rollback(r.Context())

	for _, cred := range creds {
		if err := s.store.attachSubscriptionAccount(r.Context(), tx, poolID, codexProtocol, cred, replaceExisting); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "写入账号凭据失败")
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交导入事务失败")
		return
	}

	writeJSON(w, 200, map[string]any{
		"imported": len(creds),
		"format":   detectedFormat,
		"replaced": replaceExisting,
	})
}
