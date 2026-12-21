package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	defaultChataiSMSBaseURL = "https://chataiapi.online"
	defaultChataiSMSCountry = "187"
	smsDefaultPollInterval  = 1500 * time.Millisecond
	smsRateLimitBackoff     = 4 * time.Second
	smsDefaultCodeTimeout   = 60 * time.Second
	maxSMSPhoneAttempts     = 5
)

var (
	errSMSOrderCanceled = errors.New("接码订单已取消")
	errSMSCodeTimeout   = errors.New("60 秒内未收到短信验证码")
	reSMSCode6          = regexp.MustCompile(`\b(\d{6})\b`)
	reSMSCodeDigits     = regexp.MustCompile(`\d{4,8}`)
)

type codexSMSConfig struct {
	BaseURL   string `json:"base_url"`
	APIKey    string `json:"api_key,omitempty"`
	HasAPIKey bool   `json:"has_api_key"`
	Country   string `json:"country"` // "187" (美国默认自动轮换) | "custom" (美国备选号池)
	Enabled   bool   `json:"enabled"`
}

type smsOrder struct {
	ActivationID string
	RequestID    string
	Phone        string
	Country      string
	Status       string
	Code         string
	Remaining    *int
	IsWebCard    bool
	Completed    bool
}

type smsBalanceInfo struct {
	OK               bool   `json:"ok"`
	Mode             string `json:"mode"` // "openapi" | "web_card"
	Quota            int    `json:"quota,omitempty"`
	Used             int    `json:"used,omitempty"`
	Remaining        int    `json:"remaining,omitempty"`
	ConcurrencyLimit int    `json:"concurrency_limit,omitempty"`
	ActiveCount      int    `json:"active_count,omitempty"`
	AllocatingCount  int    `json:"allocating_count,omitempty"`
	Phone            string `json:"phone,omitempty"`
	Status           string `json:"status,omitempty"`
	Message          string `json:"message,omitempty"`
}

func normalizeSMSBaseURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return defaultChataiSMSBaseURL
	}
	s = strings.TrimRight(s, "/")
	for _, suffix := range []string{"/sms/api-portal", "/sms/openapi", "/sms/api", "/sms"} {
		if strings.HasSuffix(strings.ToLower(s), suffix) {
			s = s[:len(s)-len(suffix)]
			s = strings.TrimRight(s, "/")
		}
	}
	return s
}

func normalizeSMSCountry(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "custom", "backup", "备选", "美国备选":
		return "custom"
	default:
		return defaultChataiSMSCountry
	}
}

func isSMSWebCardKey(apiKey string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(apiKey)), "SMS-")
}

func normalizeUSPhone(raw string) (e164 string, national10 string, ok bool) {
	var digits strings.Builder
	for _, r := range raw {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		}
	}
	d := digits.String()
	if len(d) == 11 && strings.HasPrefix(d, "1") {
		return "+" + d, d[1:], true
	}
	if len(d) == 10 {
		return "+1" + d, d, true
	}
	if len(d) >= 7 {
		return "+" + d, d, true
	}
	return "", "", false
}

func maskPhoneForLog(raw string) string {
	e164, nat, ok := normalizeUSPhone(raw)
	if !ok {
		return "***"
	}
	if len(nat) == 10 {
		return "+1 " + nat[:3] + "-***-" + nat[6:]
	}
	if len(e164) > 6 {
		return e164[:4] + "****" + e164[len(e164)-2:]
	}
	return e164
}

func extractSMSVerificationCode(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if m := reSMSCode6.FindStringSubmatch(s); len(m) == 2 {
		return m[1]
	}
	if m := reSMSCodeDigits.FindString(s); m != "" {
		return m
	}
	return s
}

func smsDoJSON(
	ctx context.Context,
	baseClient *http.Client,
	method, fullURL, apiKey string,
	isWebCard bool,
	idempotencyKey string,
	payload any,
	timeout time.Duration,
) (int, map[string]any, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, fullURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if isWebCard {
		req.Header.Set("X-SMS-Access", strings.TrimSpace(apiKey))
	} else {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(apiKey))
	}
	if idempotencyKey != "" && !isWebCard {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}

	client := baseClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	} else if client.Timeout > 0 && client.Timeout < timeout {
		// Copy transport so long-polling SMS requests (server waits up to 30s on retry) are not cut off early.
		cloned := *client
		cloned.Timeout = timeout
		client = &cloned
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	var out map[string]any
	if len(bytes.TrimSpace(rawBody)) > 0 {
		_ = json.Unmarshal(rawBody, &out)
	}
	if out == nil {
		out = map[string]any{}
	}
	return resp.StatusCode, out, nil
}

func smsMapStr(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func smsMapInt(m map[string]any, key string) (int, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	}
	return 0, false
}

func smsMapNestedStr(m map[string]any, parent, key string) string {
	if s := smsMapStr(m, key); s != "" {
		return s
	}
	if sub, ok := m[parent].(map[string]any); ok {
		return smsMapStr(sub, key)
	}
	return ""
}

func formatSMSAPIError(httpStatus int, data map[string]any) error {
	status := smsMapStr(data, "status")
	msg := smsMapStr(data, "message")
	switch status {
	case "missing_api_key", "invalid_api_key", "not_found":
		if httpStatus == 401 || status == "invalid_api_key" {
			return errors.New("接码密钥无效或已停用，请检查后重试")
		}
	case "quota_exceeded":
		return errors.New("接码 API Key 额度已用完，请先充值后再试")
	case "us_channel_unavailable":
		return errors.New("美国接码渠道暂无可用号码，请稍后重试")
	case "POOL_EMPTY":
		return errors.New("美国备选号池暂无可用号码，请切换默认美国渠道或稍后重试")
	case "concurrency_limit":
		return errors.New("接码并发占用已达上限（30），请先完成或取消已有订单")
	case "card_transferred":
		return errors.New("该网页卡密已转入 API Key，请改用 API Key 接码")
	case "used", "web_card_used":
		return errors.New("该网页卡密已使用完毕")
	}
	if msg != "" {
		return fmt.Errorf("接码平台返回错误（HTTP %d）: %s", httpStatus, sanitizeUpstreamMessage(msg))
	}
	return fmt.Errorf("接码平台请求失败（HTTP %d）", httpStatus)
}

func smsCheckBalance(ctx context.Context, client *http.Client, cfg codexSMSConfig) (smsBalanceInfo, error) {
	key := strings.TrimSpace(cfg.APIKey)
	if key == "" {
		return smsBalanceInfo{}, errors.New("缺少接码密钥")
	}
	base := normalizeSMSBaseURL(cfg.BaseURL)
	webCard := isSMSWebCardKey(key)

	if webCard {
		status, data, err := smsDoJSON(ctx, client, http.MethodPost, base+"/sms/api/current", key, true, "", map[string]any{}, 15*time.Second)
		if err != nil {
			return smsBalanceInfo{}, fmt.Errorf("连接接码平台失败: %w", err)
		}
		st := smsMapStr(data, "status")
		msg := smsMapStr(data, "message")
		phone := smsMapNestedStr(data, "order", "phone")
		if status >= 400 && st != "ok" && st != "waiting" && st != "waiting_next" && st != "idle" && st != "ready" {
			// On /sms/api/current, an unused valid card may return 200 with ok:true or 404 no active order.
			if status == 404 && (strings.Contains(strings.ToLower(msg), "no ") || strings.Contains(msg, "暂无") || strings.Contains(msg, "未申请")) {
				return smsBalanceInfo{
					OK:      true,
					Mode:    "web_card",
					Status:  "ready",
					Message: "网页卡密可用（暂无进行中订单）",
				}, nil
			}
			return smsBalanceInfo{}, formatSMSAPIError(status, data)
		}
		if msg == "" {
			msg = "网页卡密连接正常"
		}
		return smsBalanceInfo{
			OK:      true,
			Mode:    "web_card",
			Status:  st,
			Phone:   phone,
			Message: sanitizeUpstreamMessage(msg),
		}, nil
	}

	status, data, err := smsDoJSON(ctx, client, http.MethodGet, base+"/sms/openapi/balance", key, false, "", nil, 15*time.Second)
	if err != nil {
		return smsBalanceInfo{}, fmt.Errorf("连接接码平台失败: %w", err)
	}
	if status != http.StatusOK || data["ok"] == false {
		return smsBalanceInfo{}, formatSMSAPIError(status, data)
	}
	quota, _ := smsMapInt(data, "quota")
	used, _ := smsMapInt(data, "used")
	rem, _ := smsMapInt(data, "remaining")
	limit, _ := smsMapInt(data, "concurrencyLimit")
	active, _ := smsMapInt(data, "activeCount")
	alloc, _ := smsMapInt(data, "allocatingCount")
	return smsBalanceInfo{
		OK:               true,
		Mode:             "openapi",
		Quota:            quota,
		Used:             used,
		Remaining:        rem,
		ConcurrencyLimit: limit,
		ActiveCount:      active,
		AllocatingCount:  alloc,
		Status:           "ok",
		Message:          fmt.Sprintf("API Key 有效 · 剩余额度 %d / %d（当前占用 %d/%d）", rem, quota, active, limit),
	}, nil
}

func smsRequestNumber(ctx context.Context, client *http.Client, cfg codexSMSConfig, logFn func(string)) (*smsOrder, error) {
	key := strings.TrimSpace(cfg.APIKey)
	if key == "" {
		return nil, errors.New("未配置接码密钥")
	}
	base := normalizeSMSBaseURL(cfg.BaseURL)
	country := normalizeSMSCountry(cfg.Country)
	webCard := isSMSWebCardKey(key)

	if webCard {
		// Check if this web card already has an active waiting phone order first.
		curCode, curData, curErr := smsDoJSON(ctx, client, http.MethodPost, base+"/sms/api/current", key, true, "", map[string]any{}, 15*time.Second)
		if curErr == nil && curCode == http.StatusOK {
			st := smsMapStr(curData, "status")
			actID := smsMapNestedStr(curData, "order", "activationId")
			phone := smsMapNestedStr(curData, "order", "phone")
			if actID != "" && phone != "" && (st == "waiting" || st == "waiting_next") {
				if logFn != nil {
					logFn("[SMS] 复用网页卡密已有待收码手机号: " + maskPhoneForLog(phone))
				}
				return &smsOrder{
					ActivationID: actID,
					Phone:        phone,
					Country:      country,
					Status:       st,
					IsWebCard:    true,
				}, nil
			}
		}
		if logFn != nil {
			logFn(fmt.Sprintf("[SMS] 正在通过网页卡密申请手机号（渠道: %s）...", country))
		}
		status, data, err := smsDoJSON(ctx, client, http.MethodPost, base+"/sms/api/request", key, true, "", map[string]any{
			"country": country,
		}, 75*time.Second)
		if err != nil {
			return nil, fmt.Errorf("网页卡密取号失败: %w", err)
		}
		if status >= 400 || data["ok"] == false || data["allocationFailed"] == true {
			return nil, formatSMSAPIError(status, data)
		}
		actID := smsMapNestedStr(data, "order", "activationId")
		phone := smsMapNestedStr(data, "order", "phone")
		if actID == "" || phone == "" {
			return nil, errors.New("接码平台未返回有效手机号或订单号")
		}
		return &smsOrder{
			ActivationID: actID,
			Phone:        phone,
			Country:      smsMapStr(data, "country"),
			Status:       smsMapStr(data, "status"),
			IsWebCard:    true,
		}, nil
	}

	// OpenAPI mode with persistent idempotent requestId per api-docs.md.
	randID, err := randomHex(10)
	if err != nil {
		return nil, err
	}
	reqID := "sakura-" + randID
	if logFn != nil {
		logFn(fmt.Sprintf("[SMS] 正在申请美国接码手机号（渠道: %s，requestId: %s）...", country, reqID))
	}

	netFailures := 0
	for attempt := 0; attempt < 20; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		status, data, err := smsDoJSON(ctx, client, http.MethodPost, base+"/sms/openapi/request", key, false, reqID, map[string]any{
			"country":   country,
			"service":   "dr",
			"requestId": reqID,
		}, 75*time.Second)
		if err != nil {
			netFailures++
			if netFailures > 3 {
				return nil, fmt.Errorf("申请接码手机号连续网络异常（requestId=%s）: %w", reqID, err)
			}
			if logFn != nil {
				logFn(fmt.Sprintf("[SMS] 取号请求超时或网络波动，1.5 秒后复用原 requestId 恢复（%d/3）...", netFailures))
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(smsDefaultPollInterval):
				continue
			}
		}
		netFailures = 0

		st := smsMapStr(data, "status")
		if status == http.StatusAccepted || st == "allocating" {
			if logFn != nil {
				logFn("[SMS] 接码平台正在分配号码（allocating），1.5 秒后复用原 requestId 查询结果...")
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(smsDefaultPollInterval):
				continue
			}
		}

		if status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout {
			if st == "allocation_failed" {
				return nil, errors.New("接码平台本次取号失败（未扣次），请稍后重试")
			}
			netFailures++
			if netFailures > 3 {
				return nil, formatSMSAPIError(status, data)
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(smsDefaultPollInterval):
				continue
			}
		}

		if status >= 400 || data["ok"] == false {
			return nil, formatSMSAPIError(status, data)
		}

		if st == "canceled" {
			return nil, errSMSOrderCanceled
		}

		actID := smsMapStr(data, "activationId")
		phone := smsMapStr(data, "phone")
		if actID == "" || phone == "" {
			return nil, errors.New("接码平台未返回有效手机号或 activationId")
		}
		order := &smsOrder{
			ActivationID: actID,
			RequestID:    reqID,
			Phone:        phone,
			Country:      smsMapStr(data, "country"),
			Status:       st,
			Code:         extractSMSVerificationCode(smsMapStr(data, "code")),
			IsWebCard:    false,
			Completed:    st == "completed" || st == "received",
		}
		if rem, ok := smsMapInt(data, "remaining"); ok {
			order.Remaining = &rem
		}
		return order, nil
	}
	return nil, errors.New("等待接码平台分配号码超时")
}

func smsPollCode(
	ctx context.Context,
	client *http.Client,
	cfg codexSMSConfig,
	order *smsOrder,
	pollInterval time.Duration,
	waitTimeout time.Duration,
	logFn func(string),
) (string, error) {
	if order == nil || order.ActivationID == "" {
		return "", errors.New("缺少有效的接码订单 ID")
	}
	if order.Code != "" {
		order.Completed = true
		return order.Code, nil
	}
	if pollInterval <= 0 {
		pollInterval = smsDefaultPollInterval
	}
	if waitTimeout <= 0 {
		waitTimeout = smsDefaultCodeTimeout
	}
	base := normalizeSMSBaseURL(cfg.BaseURL)
	endpoint := base + "/sms/openapi/check"
	if order.IsWebCard {
		endpoint = base + "/sms/api/check"
	}

	startedAt := time.Now()
	deadline := startedAt.Add(waitTimeout)
	lastWaitLogAt := startedAt
	pollCount := 0
	for {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if time.Now().After(deadline) {
			return "", errSMSCodeTimeout
		}
		pollCount++
		nextSleep := pollInterval
		status, data, err := smsDoJSON(ctx, client, http.MethodPost, endpoint, cfg.APIKey, order.IsWebCard, "", map[string]any{
			"activationId": order.ActivationID,
		}, 15*time.Second)
		if err != nil {
			if logFn != nil && pollCount%3 == 1 {
				logFn("[SMS] 查询验证码遇到网络波动，稍后继续重试...")
			}
		} else if status >= 500 || status == http.StatusTooManyRequests {
			if status == http.StatusTooManyRequests && nextSleep < smsRateLimitBackoff {
				nextSleep = smsRateLimitBackoff
			}
			if logFn != nil && pollCount%3 == 1 {
				logFn(fmt.Sprintf("[SMS] 上游查询返回 HTTP %d，稍后继续重试...", status))
			}
		} else if status >= 400 || data["ok"] == false {
			return "", formatSMSAPIError(status, data)
		} else {
			st := smsMapStr(data, "status")
			code := extractSMSVerificationCode(smsMapStr(data, "code"))
			if code != "" || st == "completed" || st == "received" {
				if code != "" {
					order.Code = code
					order.Status = st
					order.Completed = true
					return code, nil
				}
			}
			if st == "canceled" {
				order.Status = "canceled"
				return "", errSMSOrderCanceled
			}
			if logFn != nil && time.Since(lastWaitLogAt) >= 10*time.Second {
				lastWaitLogAt = time.Now()
				logFn(fmt.Sprintf("[SMS] 仍在等待短信验证码（%s，已等待约 %d 秒）...", maskPhoneForLog(order.Phone), int(time.Since(startedAt)/time.Second)))
			}
		}

		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(nextSleep):
		}
	}
}

func smsCancelOrder(ctx context.Context, client *http.Client, cfg codexSMSConfig, order *smsOrder, logFn func(string)) (string, error) {
	if order == nil || order.ActivationID == "" || order.Completed || order.Status == "canceled" {
		return "", nil
	}
	base := normalizeSMSBaseURL(cfg.BaseURL)
	endpoint := base + "/sms/openapi/cancel"
	if order.IsWebCard {
		endpoint = base + "/sms/api/cancel"
	}
	status, data, err := smsDoJSON(ctx, client, http.MethodPost, endpoint, cfg.APIKey, order.IsWebCard, "", map[string]any{
		"activationId": order.ActivationID,
	}, 15*time.Second)
	if err != nil {
		return "", err
	}
	st := smsMapStr(data, "status")
	code := extractSMSVerificationCode(smsMapStr(data, "code"))
	if (status == http.StatusForbidden || st == "received" || st == "completed") && code != "" {
		order.Code = code
		order.Completed = true
		return code, nil
	}
	if st == "canceled" || status == http.StatusOK {
		order.Status = "canceled"
		if logFn != nil {
			logFn("[SMS] 已取消未收码号码并释放预扣额度: " + maskPhoneForLog(order.Phone))
		}
		return "", nil
	}
	return "", formatSMSAPIError(status, data)
}

func (s *Server) handleTestCodexSMSBalance(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		BaseURL string `json:"base_url"`
		APIKey  string `json:"api_key"`
		Country string `json:"country"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求 JSON 格式无效")
		return
	}
	saved, _ := s.store.loadCodexSMSConfig(r.Context())
	baseURL := strings.TrimSpace(req.BaseURL)
	if baseURL == "" {
		baseURL = saved.BaseURL
	}
	if baseURL == "" {
		baseURL = defaultChataiSMSBaseURL
	}
	cleanURL, err := validateIntegrationBaseURL(baseURL)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_sms_url", "接码服务地址无效："+err.Error())
		return
	}
	apiKey := strings.TrimSpace(req.APIKey)
	if apiKey == "" {
		apiKey = saved.APIKey
	}
	if apiKey == "" {
		writeAPIError(w, 400, "invalid_request_error", "missing_sms_key", "请输入接码 API Key 或网页卡密")
		return
	}
	info, err := smsCheckBalance(r.Context(), s.client, codexSMSConfig{
		BaseURL: cleanURL,
		APIKey:  apiKey,
		Country: normalizeSMSCountry(req.Country),
		Enabled: true,
	})
	if err != nil {
		writeAPIError(w, 400, "upstream_error", "sms_check_failed", err.Error())
		return
	}
	writeJSON(w, 200, info)
}
