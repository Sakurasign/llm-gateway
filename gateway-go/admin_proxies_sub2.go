package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type proxyExitInfo struct {
	IP          string `json:"ip_address"`
	City        string `json:"city"`
	Region      string `json:"region"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
}

type proxyQualityCheckItem struct {
	Target     string `json:"target"`
	Status     string `json:"status"` // pass | warn | fail | challenge
	HTTPStatus int    `json:"http_status,omitempty"`
	LatencyMs  int64  `json:"latency_ms,omitempty"`
	Message    string `json:"message,omitempty"`
	CFRay      string `json:"cf_ray,omitempty"`
}

type proxyQualityCheckResult struct {
	ProxyID        int64                   `json:"proxy_id"`
	Score          int                     `json:"score"`
	Grade          string                  `json:"grade"`
	Summary        string                  `json:"summary"`
	Status         string                  `json:"status"`
	ExitIP         string                  `json:"exit_ip,omitempty"`
	Country        string                  `json:"country,omitempty"`
	CountryCode    string                  `json:"country_code,omitempty"`
	Region         string                  `json:"region,omitempty"`
	City           string                  `json:"city,omitempty"`
	BaseLatencyMs  int64                   `json:"base_latency_ms,omitempty"`
	PassedCount    int                     `json:"passed_count"`
	WarnCount      int                     `json:"warn_count"`
	FailedCount    int                     `json:"failed_count"`
	ChallengeCount int                     `json:"challenge_count"`
	CheckedAt      int64                   `json:"checked_at"`
	Items          []proxyQualityCheckItem `json:"items"`
}

type proxyTestResult struct {
	Success        bool   `json:"success"`
	Message        string `json:"message"`
	LatencyMs      int64  `json:"latency_ms,omitempty"`
	IPAddress      string `json:"ip_address,omitempty"`
	City           string `json:"city,omitempty"`
	Region         string `json:"region,omitempty"`
	Country        string `json:"country,omitempty"`
	CountryCode    string `json:"country_code,omitempty"`
	UpstreamStatus int    `json:"upstreamStatus,omitempty"`
}

type sub2ProxyItem struct {
	ID              int64                   `json:"id"`
	Name            string                  `json:"name"`
	Protocol        string                  `json:"protocol"`
	Host            string                  `json:"host"`
	Port            int                     `json:"port"`
	Username        *string                 `json:"username"`
	HasPassword     bool                    `json:"hasPassword"`
	Status          string                  `json:"status"`
	Accounts        int64                   `json:"accounts"`
	AccountCount    int64                   `json:"account_count"`
	ExpiresAt       *string                 `json:"expires_at"`
	ExpiresAtUnix   *int64                  `json:"expires_at_unix"`
	FallbackMode    string                  `json:"fallback_mode"`
	BackupProxyID   *int64                  `json:"backup_proxy_id"`
	ExpiryWarnDays  int                     `json:"expiry_warn_days"`
	IPAddress       string                  `json:"ip_address,omitempty"`
	Country         string                  `json:"country,omitempty"`
	CountryCode     string                  `json:"country_code,omitempty"`
	Region          string                  `json:"region,omitempty"`
	City            string                  `json:"city,omitempty"`
	LatencyStatus   string                  `json:"latency_status,omitempty"`
	LatencyMs       *int64                  `json:"latency_ms,omitempty"`
	LatencyMessage  string                  `json:"latency_message,omitempty"`
	QualityStatus   string                  `json:"quality_status,omitempty"`
	QualityScore    *int                    `json:"quality_score,omitempty"`
	QualityGrade    string                  `json:"quality_grade,omitempty"`
	QualitySummary  string                  `json:"quality_summary,omitempty"`
	QualityChecked  *int64                  `json:"quality_checked,omitempty"`
	QualityItems    []proxyQualityCheckItem `json:"quality_items,omitempty"`
	CreatedAt       string                  `json:"created_at"`
}

type sub2QualityTarget struct {
	Target          string
	URL             string
	Method          string
	AllowedStatuses map[int]struct{}
}

var sub2ProxyQualityTargets = []sub2QualityTarget{
	{
		Target: "openai",
		URL:    "https://api.openai.com/v1/models",
		Method: http.MethodGet,
		AllowedStatuses: map[int]struct{}{
			http.StatusUnauthorized: {},
			http.StatusOK:           {},
		},
	},
	{
		Target: "chatgpt",
		URL:    "https://chatgpt.com/cdn-cgi/trace",
		Method: http.MethodGet,
		AllowedStatuses: map[int]struct{}{
			http.StatusOK: {},
		},
	},
	{
		Target: "anthropic",
		URL:    "https://api.anthropic.com/v1/messages",
		Method: http.MethodGet,
		AllowedStatuses: map[int]struct{}{
			http.StatusUnauthorized:     {},
			http.StatusMethodNotAllowed: {},
			http.StatusNotFound:         {},
			http.StatusBadRequest:       {},
		},
	},
	{
		Target: "gemini",
		URL:    "https://generativelanguage.googleapis.com/$discovery/rest?version=v1beta",
		Method: http.MethodGet,
		AllowedStatuses: map[int]struct{}{
			http.StatusOK: {},
		},
	},
	{
		Target: "grok",
		URL:    "https://api.x.ai/v1/models",
		Method: http.MethodGet,
		AllowedStatuses: map[int]struct{}{
			http.StatusUnauthorized: {},
			http.StatusOK:           {},
		},
	},
}

const sub2ProxyQualityUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"

var (
	sub2CFHTMLMarkers = []string{
		"just a moment",
		"cf-browser-verification",
		"challenges.cloudflare.com",
		"_cf_chl_opt",
		"attention required! | cloudflare",
		"checking your browser",
		"cf-turnstile",
	}
	sub2CFRayRe = regexp.MustCompile(`(?i)cf-ray["']?\s*[:=]\s*["']?([0-9a-f-]+(?:-[a-z]{3})?)`)
)

func isSub2CloudflareChallenge(statusCode int, headers http.Header, body []byte) bool {
	if statusCode != http.StatusForbidden && statusCode != http.StatusTooManyRequests && statusCode != http.StatusServiceUnavailable {
		return false
	}
	if headers != nil && strings.EqualFold(strings.TrimSpace(headers.Get("cf-mitigated")), "challenge") {
		return true
	}
	preview := body
	if len(preview) > 4096 {
		preview = preview[:4096]
	}
	low := strings.ToLower(string(preview))
	for _, m := range sub2CFHTMLMarkers {
		if strings.Contains(low, m) {
			return true
		}
	}
	ct := ""
	if headers != nil {
		ct = strings.ToLower(strings.TrimSpace(headers.Get("content-type")))
	}
	if strings.Contains(ct, "text/html") &&
		(strings.Contains(low, "<html") || strings.Contains(low, "<!doctype html")) &&
		(strings.Contains(low, "cloudflare") || strings.Contains(low, "challenge")) {
		return true
	}
	return false
}

func extractSub2CloudflareRayID(headers http.Header, body []byte) string {
	if headers != nil {
		if ray := strings.TrimSpace(headers.Get("cf-ray")); ray != "" {
			return ray
		}
	}
	preview := body
	if len(preview) > 8192 {
		preview = preview[:8192]
	}
	if m := sub2CFRayRe.FindStringSubmatch(string(preview)); len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func buildSub2ProxyHTTPClient(rec *outboundProxyRecord, timeout time.Duration) (*http.Client, func(), error) {
	transport := &http.Transport{
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
	}
	if rec != nil {
		if rec.Protocol == "socks5" || rec.Protocol == "socks5h" {
			hostPort := rec.hostPort()
			user, pass := rec.Username, rec.Password
			transport.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
				return dialViaSOCKS5(dctx, hostPort, user, pass, addr)
			}
		} else {
			pu, err := url.Parse(rec.addr())
			if err != nil {
				return nil, nil, err
			}
			if rec.Username != "" || rec.Password != "" {
				pu.User = url.UserPassword(rec.Username, rec.Password)
			}
			transport.Proxy = http.ProxyURL(pu)
		}
	} else {
		// Direct mode: bypass environment proxy so we genuinely measure direct server egress IP.
		transport.Proxy = nil
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
	return client, transport.CloseIdleConnections, nil
}

func probeSub2ExitInfo(ctx context.Context, client *http.Client) (*proxyExitInfo, int64, error) {
	probes := []struct {
		url    string
		parser string
	}{
		{"http://ip-api.com/json/?lang=zh-CN", "ip-api"},
		{"https://chatgpt.com/cdn-cgi/trace", "chatgpt-trace"},
		{"http://api64.ipify.org?format=json", "ipify"},
	}
	var lastErr error
	for _, p := range probes {
		start := time.Now()
		reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, p.url, nil)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", sub2ProxyQualityUA)
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
		_ = resp.Body.Close()
		cancel()
		latencyMs := time.Since(start).Milliseconds()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		switch p.parser {
		case "ip-api":
			var r struct {
				Status      string `json:"status"`
				Message     string `json:"message"`
				Query       string `json:"query"`
				City        string `json:"city"`
				Region      string `json:"region"`
				RegionName  string `json:"regionName"`
				Country     string `json:"country"`
				CountryCode string `json:"countryCode"`
			}
			if json.Unmarshal(body, &r) == nil && strings.EqualFold(r.Status, "success") && r.Query != "" {
				region := r.RegionName
				if region == "" {
					region = r.Region
				}
				return &proxyExitInfo{
					IP:          r.Query,
					City:        r.City,
					Region:      region,
					Country:     r.Country,
					CountryCode: r.CountryCode,
				}, latencyMs, nil
			}
			lastErr = errors.New("ip-api 响应解析失败")
		case "chatgpt-trace":
			var ip, loc string
			for _, line := range strings.Split(string(body), "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
				if !ok {
					continue
				}
				switch k {
				case "ip":
					ip = strings.TrimSpace(v)
				case "loc":
					loc = strings.TrimSpace(v)
				}
			}
			if ip != "" {
				return &proxyExitInfo{IP: ip, CountryCode: loc, Country: loc}, latencyMs, nil
			}
			lastErr = errors.New("trace 响应缺少 IP")
		case "ipify":
			var r struct {
				IP string `json:"ip"`
			}
			if json.Unmarshal(body, &r) == nil && r.IP != "" {
				return &proxyExitInfo{IP: r.IP}, latencyMs, nil
			}
			lastErr = errors.New("ipify 响应解析失败")
		}
	}
	if lastErr == nil {
		lastErr = errors.New("出口 IP 探测失败")
	}
	return nil, 0, lastErr
}

func runSub2QualityTarget(ctx context.Context, client *http.Client, target sub2QualityTarget) proxyQualityCheckItem {
	item := proxyQualityCheckItem{Target: target.Target}
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, target.Method, target.URL, nil)
	if err != nil {
		item.Status = "fail"
		item.Message = "构建请求失败: " + err.Error()
		return item
	}
	req.Header.Set("Accept", "application/json,text/html,*/*")
	req.Header.Set("User-Agent", sub2ProxyQualityUA)

	start := time.Now()
	resp, err := client.Do(req)
	item.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		item.Status = "fail"
		item.Message = "请求失败: " + sanitizeUpstreamMessage(err.Error())
		return item
	}
	defer resp.Body.Close()
	item.HTTPStatus = resp.StatusCode
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024))

	if isSub2CloudflareChallenge(resp.StatusCode, resp.Header, body) {
		item.Status = "challenge"
		item.CFRay = extractSub2CloudflareRayID(resp.Header, body)
		item.Message = "命中 Cloudflare challenge"
		return item
	}
	if _, ok := target.AllowedStatuses[resp.StatusCode]; ok {
		item.Status = "pass"
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			item.Message = fmt.Sprintf("HTTP %d", resp.StatusCode)
		} else {
			item.Message = fmt.Sprintf("HTTP %d（目标可达）", resp.StatusCode)
		}
		return item
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		item.Status = "warn"
		item.Message = "目标返回 429，可能存在频控"
		return item
	}
	item.Status = "fail"
	item.Message = fmt.Sprintf("非预期状态码: HTTP %d", resp.StatusCode)
	return item
}

func finalizeSub2QualityResult(res *proxyQualityCheckResult) {
	score := 100 - res.WarnCount*10 - res.FailedCount*22 - res.ChallengeCount*30
	if score < 0 {
		score = 0
	}
	res.Score = score
	switch {
	case score >= 90:
		res.Grade = "A"
	case score >= 75:
		res.Grade = "B"
	case score >= 60:
		res.Grade = "C"
	case score >= 40:
		res.Grade = "D"
	default:
		res.Grade = "F"
	}
	switch {
	case res.ChallengeCount > 0:
		res.Status = "challenge"
	case res.FailedCount > 0:
		res.Status = "failed"
	case res.WarnCount > 0:
		res.Status = "warn"
	case res.PassedCount > 0:
		res.Status = "healthy"
	default:
		res.Status = "failed"
	}
	res.Summary = fmt.Sprintf("通过 %d 项，告警 %d 项，失败 %d 项，挑战 %d 项", res.PassedCount, res.WarnCount, res.FailedCount, res.ChallengeCount)
}

func executeSub2ProxyQualityCheck(ctx context.Context, proxyID int64, rec *outboundProxyRecord) (*proxyQualityCheckResult, error) {
	res := &proxyQualityCheckResult{
		ProxyID:   proxyID,
		Score:     100,
		Grade:     "A",
		CheckedAt: time.Now().Unix(),
		Items:     make([]proxyQualityCheckItem, 0, len(sub2ProxyQualityTargets)+1),
	}
	client, cleanup, err := buildSub2ProxyHTTPClient(rec, 15*time.Second)
	if err != nil {
		res.Items = append(res.Items, proxyQualityCheckItem{
			Target:  "base_connectivity",
			Status:  "fail",
			Message: "创建检测客户端失败: " + err.Error(),
		})
		res.FailedCount++
		finalizeSub2QualityResult(res)
		return res, nil
	}
	defer cleanup()

	exitInfo, baseLatency, err := probeSub2ExitInfo(ctx, client)
	if err != nil {
		res.Items = append(res.Items, proxyQualityCheckItem{
			Target:    "base_connectivity",
			Status:    "fail",
			LatencyMs: baseLatency,
			Message:   sanitizeUpstreamMessage(err.Error()),
		})
		res.FailedCount++
		finalizeSub2QualityResult(res)
		return res, nil
	}

	res.ExitIP = exitInfo.IP
	res.Country = exitInfo.Country
	res.CountryCode = exitInfo.CountryCode
	res.Region = exitInfo.Region
	res.City = exitInfo.City
	res.BaseLatencyMs = baseLatency
	res.Items = append(res.Items, proxyQualityCheckItem{
		Target:    "base_connectivity",
		Status:    "pass",
		LatencyMs: baseLatency,
		Message:   "出口连通正常",
	})
	res.PassedCount++

	targetItems := make([]proxyQualityCheckItem, len(sub2ProxyQualityTargets))
	var wg sync.WaitGroup
	for i, tgt := range sub2ProxyQualityTargets {
		wg.Add(1)
		go func(idx int, t sub2QualityTarget) {
			defer wg.Done()
			targetItems[idx] = runSub2QualityTarget(ctx, client, t)
		}(i, tgt)
	}
	wg.Wait()

	for _, item := range targetItems {
		res.Items = append(res.Items, item)
		switch item.Status {
		case "pass":
			res.PassedCount++
		case "warn":
			res.WarnCount++
		case "challenge":
			res.ChallengeCount++
		default:
			res.FailedCount++
		}
	}
	finalizeSub2QualityResult(res)
	return res, nil
}

func (s *Store) saveProxyProbeSnapshot(ctx context.Context, proxyID int64, ok bool, latencyMs *int64, msg string, exit *proxyExitInfo) {
	if s == nil || s.pool == nil || proxyID <= 0 {
		return
	}
	status := "failed"
	if ok {
		status = "success"
	}
	ip, country, cc, region, city := "", "", "", "", ""
	if exit != nil {
		ip, country, cc, region, city = exit.IP, exit.Country, exit.CountryCode, exit.Region, exit.City
	}
	_, _ = s.pool.Exec(ctx, `
UPDATE outbound_proxies
SET latency_status=$2,
    latency_ms=$3,
    latency_message=$4,
    exit_ip=CASE WHEN $5<>'' THEN $5 ELSE exit_ip END,
    country=CASE WHEN $6<>'' THEN $6 ELSE country END,
    country_code=CASE WHEN $7<>'' THEN $7 ELSE country_code END,
    region=CASE WHEN $8<>'' THEN $8 ELSE region END,
    city=CASE WHEN $9<>'' THEN $9 ELSE city END,
    updated_at=now()
WHERE id=$1`, proxyID, status, latencyMs, sanitizeUpstreamMessage(msg), ip, country, cc, region, city)
}

func (s *Store) saveProxyQualitySnapshot(ctx context.Context, proxyID int64, res *proxyQualityCheckResult) {
	if s == nil || s.pool == nil || proxyID <= 0 || res == nil {
		return
	}
	itemsBytes, _ := json.Marshal(res.Items)
	baseOK := len(res.Items) > 0 && res.Items[0].Target == "base_connectivity" && res.Items[0].Status == "pass"
	latStatus := "failed"
	var latMs *int64
	if baseOK {
		latStatus = "success"
		v := res.BaseLatencyMs
		latMs = &v
	}
	_, _ = s.pool.Exec(ctx, `
UPDATE outbound_proxies
SET latency_status=$2,
    latency_ms=COALESCE($3, latency_ms),
    latency_message=$4,
    exit_ip=CASE WHEN $5<>'' THEN $5 ELSE exit_ip END,
    country=CASE WHEN $6<>'' THEN $6 ELSE country END,
    country_code=CASE WHEN $7<>'' THEN $7 ELSE country_code END,
    region=CASE WHEN $8<>'' THEN $8 ELSE region END,
    city=CASE WHEN $9<>'' THEN $9 ELSE city END,
    quality_status=$10,
    quality_score=$11,
    quality_grade=$12,
    quality_summary=$13,
    quality_checked_at=$14,
    quality_items_json=$15,
    updated_at=now()
WHERE id=$1`,
		proxyID, latStatus, latMs, res.Summary,
		res.ExitIP, res.Country, res.CountryCode, res.Region, res.City,
		res.Status, res.Score, res.Grade, res.Summary, res.CheckedAt, string(itemsBytes),
	)
}

func (s *Server) handleListSub2Proxies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	page := parsePositiveInt(q.Get("page"), 1, 1, 10000)
	pageSize := parsePositiveInt(q.Get("page_size"), 100, 1, 500)

	clauses := make([]string, 0)
	args := make([]any, 0)
	addArg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if search := strings.TrimSpace(q.Get("search")); search != "" {
		p := addArg("%" + search + "%")
		clauses = append(clauses, fmt.Sprintf(`(p.name ILIKE %s OR p.host ILIKE %s OR p.exit_ip ILIKE %s OR p.country ILIKE %s)`, p, p, p, p))
	}
	if proto := strings.ToLower(strings.TrimSpace(q.Get("protocol"))); proto != "" {
		clauses = append(clauses, "p.protocol = "+addArg(proto))
	}
	if st := strings.ToLower(strings.TrimSpace(q.Get("status"))); st != "" {
		clauses = append(clauses, "p.status = "+addArg(st))
	}
	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = "WHERE " + strings.Join(clauses, " AND ")
	}

	var total int64
	if err := s.store.pool.QueryRow(r.Context(), `SELECT count(*) FROM outbound_proxies p `+whereSQL, args...).Scan(&total); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "统计代理数量失败")
		return
	}

	orderDir := "DESC"
	if strings.EqualFold(strings.TrimSpace(q.Get("sort_order")), "asc") {
		orderDir = "ASC"
	}
	var orderSQL string
	switch strings.ToLower(strings.TrimSpace(q.Get("sort_by"))) {
	case "name":
		orderSQL = "p.name " + orderDir + ", p.id DESC"
	case "protocol":
		orderSQL = "p.protocol " + orderDir + ", p.id DESC"
	case "status":
		orderSQL = "p.status " + orderDir + ", p.id DESC"
	case "latency_ms":
		orderSQL = "p.latency_ms " + orderDir + " NULLS LAST, p.id DESC"
	case "created_at":
		orderSQL = "p.created_at " + orderDir
	default:
		orderSQL = "p.id " + orderDir
	}

	queryArgs := append([]any{}, args...)
	queryArgs = append(queryArgs, pageSize, (page-1)*pageSize)
	query := fmt.Sprintf(`
SELECT p.id, p.name, p.protocol, p.host, p.port, p.username, p.has_password,
       p.status, p.expires_at, p.fallback_mode, p.backup_proxy_id, p.expiry_warn_days,
       p.exit_ip, p.country, p.country_code, p.region, p.city,
       p.latency_status, p.latency_ms, p.latency_message,
       p.quality_status, p.quality_score, p.quality_grade, p.quality_summary, p.quality_checked_at, p.quality_items_json,
       p.created_at,
       (SELECT count(*) FROM subscription_accounts a WHERE a.proxy_id = p.id) AS accounts
FROM outbound_proxies p
%s
ORDER BY %s
LIMIT $%d OFFSET $%d`, whereSQL, orderSQL, len(queryArgs)-1, len(queryArgs))

	rows, err := s.store.pool.Query(r.Context(), query, queryArgs...)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取出站代理列表失败")
		return
	}
	defer rows.Close()

	items := make([]sub2ProxyItem, 0)
	for rows.Next() {
		var it sub2ProxyItem
		var username, itemsJSON string
		var expiresAt *time.Time
		var createdAt time.Time
		if err := rows.Scan(
			&it.ID, &it.Name, &it.Protocol, &it.Host, &it.Port, &username, &it.HasPassword,
			&it.Status, &expiresAt, &it.FallbackMode, &it.BackupProxyID, &it.ExpiryWarnDays,
			&it.IPAddress, &it.Country, &it.CountryCode, &it.Region, &it.City,
			&it.LatencyStatus, &it.LatencyMs, &it.LatencyMessage,
			&it.QualityStatus, &it.QualityScore, &it.QualityGrade, &it.QualitySummary, &it.QualityChecked, &itemsJSON,
			&createdAt, &it.Accounts,
		); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "解析代理记录失败")
			return
		}
		it.AccountCount = it.Accounts
		if username != "" {
			u := username
			it.Username = &u
		}
		if expiresAt != nil {
			s := expiresAt.UTC().Format(time.RFC3339)
			u := expiresAt.Unix()
			it.ExpiresAt = &s
			it.ExpiresAtUnix = &u
		}
		if it.FallbackMode == "" {
			it.FallbackMode = "none"
		}
		if it.Status == "" {
			it.Status = "active"
		}
		it.CreatedAt = createdAt.UTC().Format(time.RFC3339)
		if itemsJSON != "" && itemsJSON != "[]" {
			_ = json.Unmarshal([]byte(itemsJSON), &it.QualityItems)
		}
		items = append(items, it)
	}
	pages := int((total + int64(pageSize) - 1) / int64(pageSize))
	if pages == 0 {
		pages = 1
	}
	writeJSON(w, 200, map[string]any{
		"data":      items,
		"items":     items,
		"total":     total,
		"page":      page,
		"page_size": pageSize,
		"pages":     pages,
	})
}

func (s *Server) handleSub2TestProxy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的代理 ID")
		return
	}
	rec, err := s.store.loadOutboundProxy(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "代理不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取代理失败")
		return
	}
	if _, err := validateCodexProxy(rec.addr()); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_proxy", err.Error())
		return
	}

	client, cleanup, err := buildSub2ProxyHTTPClient(&rec, 12*time.Second)
	if err != nil {
		s.store.saveProxyProbeSnapshot(r.Context(), id, false, nil, err.Error(), nil)
		writeJSON(w, 200, proxyTestResult{Success: false, Message: err.Error()})
		return
	}
	defer cleanup()

	exitInfo, latencyMs, err := probeSub2ExitInfo(r.Context(), client)
	if err != nil {
		msg := sanitizeUpstreamMessage(err.Error(), rec.Password)
		s.store.saveProxyProbeSnapshot(r.Context(), id, false, nil, msg, nil)
		writeJSON(w, 200, proxyTestResult{Success: false, Message: "代理连接失败: " + msg})
		return
	}
	lat := latencyMs
	s.store.saveProxyProbeSnapshot(r.Context(), id, true, &lat, "代理连通正常", exitInfo)
	writeJSON(w, 200, proxyTestResult{
		Success:        true,
		Message:        "代理连通正常",
		LatencyMs:      latencyMs,
		IPAddress:      exitInfo.IP,
		City:           exitInfo.City,
		Region:         exitInfo.Region,
		Country:        exitInfo.Country,
		CountryCode:    exitInfo.CountryCode,
		UpstreamStatus: 200,
	})
}

func (s *Server) handleSub2CheckProxyQuality(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的代理 ID")
		return
	}
	rec, err := s.store.loadOutboundProxy(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "代理不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取代理失败")
		return
	}
	if _, err := validateCodexProxy(rec.addr()); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_proxy", err.Error())
		return
	}

	res, err := executeSub2ProxyQualityCheck(r.Context(), id, &rec)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "执行质量检测失败")
		return
	}
	s.store.saveProxyQualitySnapshot(r.Context(), id, res)
	writeJSON(w, 200, res)
}

func (s *Server) handleSub2DirectIPQualityCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	res, err := executeSub2ProxyQualityCheck(r.Context(), 0, nil)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "执行直连 IP 检测失败")
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) handleSub2ProxyAccounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的代理 ID")
		return
	}
	rows, err := s.store.pool.Query(r.Context(), `
SELECT id, name, email, identity, provider, account_type, enabled, notes
FROM subscription_accounts WHERE proxy_id=$1 ORDER BY id DESC`, id)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "查询关联账号失败")
		return
	}
	defer rows.Close()
	out := make([]map[string]any, 0)
	for rows.Next() {
		var aid int64
		var name, email, identity, provider, accType, notes string
		var enabled bool
		if rows.Scan(&aid, &name, &email, &identity, &provider, &accType, &enabled, &notes) == nil {
			if name == "" {
				if email != "" {
					name = email
				} else {
					name = identity
				}
			}
			st := "active"
			if !enabled {
				st = "inactive"
			}
			out = append(out, map[string]any{
				"id":       aid,
				"name":     name,
				"email":    email,
				"platform": providerToSub2Platform(provider),
				"type":     accType,
				"status":   st,
				"notes":    notes,
			})
		}
	}
	writeJSON(w, 200, map[string]any{"data": out})
}

func parseProxyURLTextLine(line string) (outboundProxyInput, bool) {
	raw := strings.TrimSpace(line)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return outboundProxyInput{}, false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Port() == "" {
		return outboundProxyInput{}, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return outboundProxyInput{}, false
	}
	proto := strings.ToLower(u.Scheme)
	if proto != "http" && proto != "https" && proto != "socks5" && proto != "socks5h" {
		return outboundProxyInput{}, false
	}
	in := outboundProxyInput{
		Name:     fmt.Sprintf("%s-%s:%d", strings.ToUpper(proto), u.Hostname(), port),
		Protocol: proto,
		Host:     u.Hostname(),
		Port:     port,
	}
	if u.User != nil {
		user := u.User.Username()
		in.Username = &user
		if pw, ok := u.User.Password(); ok {
			in.Password = &pw
		}
	}
	return in, true
}

func (s *Server) handleSub2BatchCreateProxies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Text  string               `json:"text"`
		Items []outboundProxyInput `json:"items"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求 JSON 格式无效")
		return
	}
	items := req.Items
	if strings.TrimSpace(req.Text) != "" {
		for _, line := range strings.Split(strings.ReplaceAll(req.Text, "\r\n", "\n"), "\n") {
			if parsed, ok := parseProxyURLTextLine(line); ok {
				items = append(items, parsed)
			}
		}
	}
	if len(items) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "未识别到有效的代理地址")
		return
	}
	if len(items) > 200 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "单次批量导入最多 200 条代理")
		return
	}

	created := 0
	skipped := 0
	errs := make([]string, 0)
	for i, item := range items {
		if strings.TrimSpace(item.Name) == "" {
			item.Name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(item.Protocol), item.Host, item.Port)
		}
		name, proto, host, port, username, err := normalizeOutboundProxyInput(item)
		if err != nil {
			skipped++
			errs = append(errs, fmt.Sprintf("第 %d 条: %s", i+1, err.Error()))
			continue
		}
		password := ""
		if item.Password != nil {
			password = *item.Password
		}
		// Ensure unique name on collision
		finalName := name
		for suffix := 2; suffix < 50; suffix++ {
			var exists bool
			if s.store.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM outbound_proxies WHERE name=$1)`, finalName).Scan(&exists) == nil && !exists {
				break
			}
			finalName = fmt.Sprintf("%s-%d", name, suffix)
		}
		var id int64
		err = s.store.pool.QueryRow(r.Context(), `
INSERT INTO outbound_proxies (name, protocol, host, port, username, has_password, status)
VALUES ($1,$2,$3,$4,$5,$6,'active') RETURNING id`, finalName, proto, host, port, username, password != "").Scan(&id)
		if err != nil {
			skipped++
			errs = append(errs, fmt.Sprintf("第 %d 条写入失败", i+1))
			continue
		}
		if password != "" {
			if nonce, cipher, err := s.store.sealProxyPassword(id, proto, host, port, password); err == nil {
				_, _ = s.store.pool.Exec(r.Context(), `UPDATE outbound_proxies SET password_nonce=$2, password_ciphertext=$3 WHERE id=$1`, id, nonce, cipher)
			}
		}
		created++
	}
	writeJSON(w, 200, map[string]any{
		"created": created,
		"skipped": skipped,
		"errors":  errs,
	})
}

func (s *Server) handleSub2BatchDeleteProxies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil || len(req.IDs) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请选择要删除的代理")
		return
	}
	deletedIDs := make([]int64, 0)
	skipped := make([]map[string]any, 0)
	for _, id := range req.IDs {
		var cnt int64
		if err := s.store.pool.QueryRow(r.Context(), `SELECT count(*) FROM subscription_accounts WHERE proxy_id=$1`, id).Scan(&cnt); err != nil {
			skipped = append(skipped, map[string]any{"id": id, "reason": "检查关联账号失败"})
			continue
		}
		if cnt > 0 {
			skipped = append(skipped, map[string]any{"id": id, "reason": fmt.Sprintf("仍有 %d 个账号正在使用此代理", cnt)})
			continue
		}
		tag, err := s.store.pool.Exec(r.Context(), `DELETE FROM outbound_proxies WHERE id=$1`, id)
		if err != nil || tag.RowsAffected() == 0 {
			skipped = append(skipped, map[string]any{"id": id, "reason": "代理不存在或删除失败"})
			continue
		}
		deletedIDs = append(deletedIDs, id)
	}
	writeJSON(w, 200, map[string]any{
		"deleted_ids": deletedIDs,
		"skipped":     skipped,
	})
}

func (s *Server) handleSub2ExportProxies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		IDs []int64 `json:"ids"`
	}
	_ = decodeJSON(r, maxAdminBodyBytes, &req)
	query := `SELECT id, name, protocol, host, port, username, password_nonce, password_ciphertext, has_password, status, fallback_mode FROM outbound_proxies`
	args := []any{}
	if len(req.IDs) > 0 {
		query += ` WHERE id = ANY($1)`
		args = append(args, req.IDs)
	}
	query += ` ORDER BY id ASC`
	rows, err := s.store.pool.Query(r.Context(), query, args...)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "导出代理失败")
		return
	}
	defer rows.Close()
	proxies := make([]map[string]any, 0)
	for rows.Next() {
		var id int64
		var name, proto, host, username, status, fallback string
		var port int
		var nonce, cipher []byte
		var hasPass bool
		if rows.Scan(&id, &name, &proto, &host, &port, &username, &nonce, &cipher, &hasPass, &status, &fallback) == nil {
			pw := ""
			if hasPass {
				pw, _ = s.store.openProxyPassword(id, proto, host, port, nonce, cipher)
			}
			proxies = append(proxies, map[string]any{
				"name":          name,
				"protocol":      proto,
				"host":          host,
				"port":          port,
				"username":      username,
				"password":      pw,
				"status":        status,
				"fallback_mode": fallback,
			})
		}
	}
	payload := map[string]any{
		"type":        "sub2api-proxies",
		"version":     1,
		"exported_at": time.Now().UTC().Format(time.RFC3339),
		"proxies":     proxies,
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	writeJSON(w, 200, map[string]any{
		"count": len(proxies),
		"json":  string(b),
	})
}

func (s *Server) handleSub2ImportProxies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		RawJSON string `json:"raw_json"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil || strings.TrimSpace(req.RawJSON) == "" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请提供代理 JSON 数据")
		return
	}
	var items []outboundProxyInput
	var wrapped struct {
		Proxies []outboundProxyInput `json:"proxies"`
	}
	if json.Unmarshal([]byte(req.RawJSON), &wrapped) == nil && len(wrapped.Proxies) > 0 {
		items = wrapped.Proxies
	} else {
		_ = json.Unmarshal([]byte(req.RawJSON), &items)
	}
	if len(items) == 0 {
		// Also accept newline-separated URLs pasted directly!
		for _, line := range strings.Split(strings.ReplaceAll(req.RawJSON, "\r\n", "\n"), "\n") {
			if parsed, ok := parseProxyURLTextLine(line); ok {
				items = append(items, parsed)
			}
		}
	}
	if len(items) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "未解析到有效代理条目")
		return
	}
	created := 0
	skipped := 0
	for _, item := range items {
		if strings.TrimSpace(item.Name) == "" {
			item.Name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(item.Protocol), item.Host, item.Port)
		}
		name, proto, host, port, username, err := normalizeOutboundProxyInput(item)
		if err != nil {
			skipped++
			continue
		}
		password := ""
		if item.Password != nil {
			password = *item.Password
		}
		finalName := name
		for suffix := 2; suffix < 50; suffix++ {
			var exists bool
			if s.store.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM outbound_proxies WHERE name=$1)`, finalName).Scan(&exists) == nil && !exists {
				break
			}
			finalName = fmt.Sprintf("%s-%d", name, suffix)
		}
		var id int64
		if err := s.store.pool.QueryRow(r.Context(), `
INSERT INTO outbound_proxies (name, protocol, host, port, username, has_password, status)
VALUES ($1,$2,$3,$4,$5,$6,'active') RETURNING id`, finalName, proto, host, port, username, password != "").Scan(&id); err != nil {
			skipped++
			continue
		}
		if password != "" {
			if nonce, cipher, err := s.store.sealProxyPassword(id, proto, host, port, password); err == nil {
				_, _ = s.store.pool.Exec(r.Context(), `UPDATE outbound_proxies SET password_nonce=$2, password_ciphertext=$3 WHERE id=$1`, id, nonce, cipher)
			}
		}
		created++
	}
	writeJSON(w, 200, map[string]any{"created": created, "skipped": skipped})
}
