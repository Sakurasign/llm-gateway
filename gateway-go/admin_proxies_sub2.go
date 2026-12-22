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
	HasNodeConfig   bool                    `json:"has_node_config"`
	SubscriptionID  *int64                  `json:"subscription_id,omitempty"`
	SourceTag       string                  `json:"source_tag,omitempty"`
	EntryIP         string                  `json:"entry_ip,omitempty"`
	EntryDNS        string                  `json:"entry_dns,omitempty"`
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

func (s *Server) executeSub2ProxyQualityCheck(ctx context.Context, proxyID int64, rec *outboundProxyRecord) (*proxyQualityCheckResult, error) {
	res := &proxyQualityCheckResult{
		ProxyID:   proxyID,
		Score:     100,
		Grade:     "A",
		CheckedAt: time.Now().Unix(),
		Items:     make([]proxyQualityCheckItem, 0, len(sub2ProxyQualityTargets)+1),
	}
	client, cleanup, err := s.buildManagedProxyHTTPClient(ctx, rec, 15*time.Second)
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
		clauses = append(clauses, fmt.Sprintf(`(p.name ILIKE %s OR p.host ILIKE %s OR p.exit_ip ILIKE %s OR p.country ILIKE %s OR p.source_tag ILIKE %s OR p.entry_ip ILIKE %s)`, p, p, p, p, p, p))
	}
	if proto := strings.ToLower(strings.TrimSpace(q.Get("protocol"))); proto != "" {
		clauses = append(clauses, "p.protocol = "+addArg(proto))
	}
	if st := strings.ToLower(strings.TrimSpace(q.Get("status"))); st != "" {
		clauses = append(clauses, "p.status = "+addArg(st))
	}
	if subIDStr := strings.TrimSpace(q.Get("subscription_id")); subIDStr != "" {
		if sid, err := strconv.ParseInt(subIDStr, 10, 64); err == nil && sid > 0 {
			clauses = append(clauses, "p.subscription_id = "+addArg(sid))
		}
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
       p.has_node_config, p.subscription_id, p.source_tag, p.entry_ip, p.entry_dns,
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
			&it.HasNodeConfig, &it.SubscriptionID, &it.SourceTag, &it.EntryIP, &it.EntryDNS,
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
	if _, err := validateProxyHost(rec.Host); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_proxy", err.Error())
		return
	}

	client, cleanup, err := s.buildManagedProxyHTTPClient(r.Context(), &rec, 14*time.Second)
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
	if _, err := validateProxyHost(rec.Host); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_proxy", err.Error())
		return
	}

	res, err := s.executeSub2ProxyQualityCheck(r.Context(), id, &rec)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "执行质量检测失败")
		return
	}
	s.store.saveProxyQualitySnapshot(r.Context(), id, res)
	writeJSON(w, 200, res)
}

func (s *Server) handleSub2DirectIPQualityCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	res, err := s.executeSub2ProxyQualityCheck(r.Context(), 0, nil)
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
	res := parseProxyContentText(line, "http")
	if len(res.Nodes) == 0 {
		return outboundProxyInput{}, false
	}
	return parsedNodeToOutboundInput(res.Nodes[0]), true
}

func parsedNodeToOutboundInput(n parsedProxyNode) outboundProxyInput {
	in := outboundProxyInput{
		Name:       n.Name,
		Protocol:   n.Protocol,
		Host:       n.Host,
		Port:       n.Port,
		NodeConfig: n.NodeConfig,
		RawURI:     n.RawURI,
		SourceTag:  n.SourceFormat,
		EntryIP:    n.EntryIP,
		EntryDNS:   n.EntryDNS,
	}
	if n.Username != "" {
		u := n.Username
		in.Username = &u
	}
	if n.Password != "" {
		p := n.Password
		in.Password = &p
	}
	return in
}

func (s *Server) handleProxyCoreStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, s.getProxyCoreStatus())
}

func (s *Server) handleParseProxyPreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Text            string `json:"text"`
		DefaultProtocol string `json:"default_protocol"`
		CustomDNS       string `json:"custom_dns"`
	}
	if err := decodeJSON(r, 16<<20, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求 JSON 格式无效")
		return
	}
	res, err := fetchAndParseProxyInput(r.Context(), req.Text, req.DefaultProtocol, req.CustomDNS)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "parse_failed", err.Error())
		return
	}
	if len(res.Nodes) > 1000 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("订阅包含 %d 个节点，预览已截断为前 1000 个", len(res.Nodes)))
		res.Nodes = res.Nodes[:1000]
	}

	// Mark which nodes already exist in outbound_proxies so the UI can show duplicate badges.
	existingSet := map[string]struct{}{}
	if rows, qErr := s.store.pool.Query(r.Context(), `SELECT LOWER(protocol), LOWER(host), port, username FROM outbound_proxies`); qErr == nil {
		for rows.Next() {
			var p, h, u string
			var port int
			if rows.Scan(&p, &h, &port, &u) == nil {
				existingSet[fmt.Sprintf("%s|%s|%d|%s", p, h, port, u)] = struct{}{}
			}
		}
		rows.Close()
	}

	type previewItem struct {
		parsedProxyNode
		Duplicate bool `json:"duplicate"`
	}
	items := make([]previewItem, 0, len(res.Nodes))
	coreNeeded := 0
	for _, n := range res.Nodes {
		key := fmt.Sprintf("%s|%s|%d|%s", strings.ToLower(n.Protocol), strings.ToLower(n.Host), n.Port, n.Username)
		_, dup := existingSet[key]
		if n.NeedsCore {
			coreNeeded++
		}
		items = append(items, previewItem{parsedProxyNode: n, Duplicate: dup})
	}

	coreStatus := s.getProxyCoreStatus()
	writeJSON(w, 200, map[string]any{
		"nodes":              items,
		"total":              len(items),
		"detected_format":    res.DetectedFormat,
		"source_urls":        res.SourceURLs,
		"suggested_name":     res.SuggestedName,
		"warnings":           res.Warnings,
		"skipped_lines":      res.SkippedLines,
		"dns_policy_count":   res.DNSPolicyCount,
		"pinned_entry_count": res.PinnedEntryCount,
		"core_needed_count":  coreNeeded,
		"core_status":        coreStatus,
	})
}

func (s *Server) handleResolveProxyEntryIP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的代理 ID")
		return
	}
	var req struct {
		CustomDNS string `json:"custom_dns"`
	}
	_ = decodeJSON(r, 4096, &req)

	rec, err := s.store.loadOutboundProxy(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "代理不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取代理失败")
		return
	}
	if net.ParseIP(rec.Host) != nil {
		writeJSON(w, 200, map[string]any{"entry_ip": rec.Host, "entry_dns": "direct-ip", "message": "代理主机本身已是 IP 地址，无需 DNS 固定"})
		return
	}

	dnsList := cleanDNSServerList([]string{req.CustomDNS, rec.EntryDNS})
	if len(rec.NodeConfig) > 0 {
		if pm := toStringAnyMap(rec.NodeConfig["_sakura_dns_policy"]); pm != nil {
			for _, v := range pm {
				dnsList = append(dnsList, cleanDNSServerList(toStringSlice(v))...)
			}
		}
		dnsList = append(dnsList, cleanDNSServerList(toStringSlice(rec.NodeConfig["_sakura_proxy_dns"]))...)
	}
	dnsList = cleanDNSServerList(dnsList)
	if len(dnsList) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "missing_dns", "该节点未关联专用 DNS，请提供 DNS 服务器地址（如 tcp://x.x.x.x:8080）")
		return
	}

	var resolvedIP, usedDNS string
	var lastErr error
	for _, srv := range dnsList {
		ip, rErr := resolveIPv4ViaCustomDNS(r.Context(), rec.Host, srv)
		if rErr == nil && ip != "" {
			resolvedIP = ip
			usedDNS = srv
			break
		}
		lastErr = rErr
	}
	if resolvedIP == "" {
		msg := "专用 DNS 解析失败"
		if lastErr != nil {
			msg += ": " + lastErr.Error()
		}
		writeAPIError(w, 502, "upstream_error", "dns_resolve_failed", msg)
		return
	}

	if rec.NodeConfig != nil {
		rec.NodeConfig["_sakura_entry_ip"] = resolvedIP
		rec.NodeConfig["_sakura_entry_host"] = rec.Host
		rec.NodeConfig["_sakura_entry_dns"] = usedDNS
	}
	ncNonce, ncCipher, hasNC, sealErr := s.store.sealProxyNodeConfig(rec.ID, rec.Protocol, rec.Host, rec.Port, proxyNodeConfigPayload{
		Clash:  rec.NodeConfig,
		RawURI: rec.RawURI,
	})
	if sealErr != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存节点配置失败")
		return
	}
	if _, err := s.store.pool.Exec(r.Context(), `
UPDATE outbound_proxies
SET entry_ip=$2, entry_dns=$3, node_config_nonce=$4, node_config_ciphertext=$5, has_node_config=$6, updated_at=now()
WHERE id=$1`, rec.ID, resolvedIP, usedDNS, ncNonce, ncCipher, hasNC); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "更新入口 IP 失败")
		return
	}
	s.invalidateProxyRuntime(rec.ID)
	writeJSON(w, 200, map[string]any{
		"entry_ip":  resolvedIP,
		"entry_dns": usedDNS,
		"message":   fmt.Sprintf("已通过 %s 解析并固定入口 IPv4：%s", usedDNS, resolvedIP),
	})
}

type insertProxyBatchOptions struct {
	SubscriptionID *int64
	SourceTag      string
	SkipDuplicates bool
	UpdateExisting bool
}

func (s *Server) insertOutboundProxyBatch(ctx context.Context, items []outboundProxyInput, opts insertProxyBatchOptions) (created, updated, skipped int, errs []string) {
	if len(items) > 1000 {
		items = items[:1000]
		errs = append(errs, "单次最多导入 1000 个节点，超出部分已截断")
	}

	// Preload existing nodes for fast deduplication/update lookup.
	type existingRow struct {
		ID             int64
		SubscriptionID *int64
	}
	existingByTuple := map[string]existingRow{}
	if rows, err := s.store.pool.Query(ctx, `SELECT id, LOWER(protocol), LOWER(host), port, username, subscription_id FROM outbound_proxies`); err == nil {
		for rows.Next() {
			var id int64
			var p, h, u string
			var port int
			var sid *int64
			if rows.Scan(&id, &p, &h, &port, &u, &sid) == nil {
				key := fmt.Sprintf("%s|%s|%d|%s", p, h, port, u)
				if _, ok := existingByTuple[key]; !ok {
					existingByTuple[key] = existingRow{ID: id, SubscriptionID: sid}
				}
			}
		}
		rows.Close()
	}

	for i, item := range items {
		hydrateProxyInputFromRawLine(&item)
		if strings.TrimSpace(item.Name) == "" {
			item.Name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(item.Protocol), item.Host, item.Port)
		}
		name, proto, host, port, username, err := normalizeOutboundProxyInput(item)
		if err != nil {
			skipped++
			if len(errs) < 20 {
				errs = append(errs, fmt.Sprintf("第 %d 条 (%s): %s", i+1, item.Name, err.Error()))
			}
			continue
		}
		password := ""
		if item.Password != nil {
			password = *item.Password
		}
		sourceTag := strings.TrimSpace(opts.SourceTag)
		if sourceTag == "" {
			sourceTag = strings.TrimSpace(item.SourceTag)
		}
		subID := opts.SubscriptionID
		if subID == nil {
			subID = item.SubscriptionID
		}
		entryIP := strings.TrimSpace(item.EntryIP)
		entryDNS := strings.TrimSpace(item.EntryDNS)

		tupleKey := fmt.Sprintf("%s|%s|%d|%s", strings.ToLower(proto), strings.ToLower(host), port, username)
		if ex, exists := existingByTuple[tupleKey]; exists {
			if opts.UpdateExisting && (subID == nil || (ex.SubscriptionID != nil && *ex.SubscriptionID == *subID)) {
				// Update credentials, node_config, and pinned entry_ip on sync!
				nonce, cipher, _ := s.store.sealProxyPassword(ex.ID, proto, host, port, password)
				ncNonce, ncCipher, hasNC, _ := s.store.sealProxyNodeConfig(ex.ID, proto, host, port, proxyNodeConfigPayload{
					Clash:  item.NodeConfig,
					RawURI: strings.TrimSpace(item.RawURI),
				})
				if _, uErr := s.store.pool.Exec(ctx, `
UPDATE outbound_proxies
SET password_nonce=$2, password_ciphertext=$3, has_password=$4,
    node_config_nonce=$5, node_config_ciphertext=$6, has_node_config=$7,
    entry_ip=CASE WHEN $8<>'' THEN $8 ELSE entry_ip END,
    entry_dns=CASE WHEN $9<>'' THEN $9 ELSE entry_dns END,
    source_tag=CASE WHEN $10<>'' THEN $10 ELSE source_tag END,
    updated_at=now()
WHERE id=$1`, ex.ID, nonce, cipher, password != "", ncNonce, ncCipher, hasNC, entryIP, entryDNS, sourceTag); uErr == nil {
					s.invalidateProxyRuntime(ex.ID)
					updated++
					continue
				}
			}
			if opts.SkipDuplicates {
				skipped++
				continue
			}
		}

		// Ensure unique name on collision
		finalName := name
		for suffix := 2; suffix < 500; suffix++ {
			var exists bool
			if s.store.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM outbound_proxies WHERE name=$1)`, finalName).Scan(&exists) == nil && !exists {
				break
			}
			finalName = fmt.Sprintf("%s-%d", name, suffix)
		}

		var id int64
		err = s.store.pool.QueryRow(ctx, `
INSERT INTO outbound_proxies (name, protocol, host, port, username, has_password, status, subscription_id, source_tag, entry_ip, entry_dns)
VALUES ($1,$2,$3,$4,$5,$6,'active',$7,$8,$9,$10) RETURNING id`,
			finalName, proto, host, port, username, password != "", subID, sourceTag, entryIP, entryDNS,
		).Scan(&id)
		if err != nil {
			skipped++
			if len(errs) < 20 {
				errs = append(errs, fmt.Sprintf("第 %d 条 (%s) 写入失败", i+1, finalName))
			}
			continue
		}
		if password != "" {
			if nonce, cipher, err := s.store.sealProxyPassword(id, proto, host, port, password); err == nil {
				_, _ = s.store.pool.Exec(ctx, `UPDATE outbound_proxies SET password_nonce=$2, password_ciphertext=$3 WHERE id=$1`, id, nonce, cipher)
			}
		}
		if len(item.NodeConfig) > 0 || strings.TrimSpace(item.RawURI) != "" {
			if nNonce, nCipher, hasNC, err := s.store.sealProxyNodeConfig(id, proto, host, port, proxyNodeConfigPayload{
				Clash:  item.NodeConfig,
				RawURI: strings.TrimSpace(item.RawURI),
			}); err == nil && hasNC {
				_, _ = s.store.pool.Exec(ctx, `UPDATE outbound_proxies SET node_config_nonce=$2, node_config_ciphertext=$3, has_node_config=TRUE WHERE id=$1`, id, nNonce, nCipher)
			}
		}
		existingByTuple[tupleKey] = existingRow{ID: id, SubscriptionID: subID}
		created++
	}
	return created, updated, skipped, errs
}

func (s *Server) handleSub2BatchCreateProxies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Text             string               `json:"text"`
		DefaultProtocol  string               `json:"default_protocol"`
		CustomDNS        string               `json:"custom_dns"`
		SkipDuplicates   *bool                `json:"skip_duplicates"`
		SourceTag        string               `json:"source_tag"`
		SaveSubscription bool                 `json:"save_subscription"`
		SubscriptionName string               `json:"subscription_name"`
		Items            []outboundProxyInput `json:"items"`
	}
	if err := decodeJSON(r, 16<<20, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求 JSON 格式无效")
		return
	}
	skipDup := true
	if req.SkipDuplicates != nil {
		skipDup = *req.SkipDuplicates
	}

	items := req.Items
	var subID *int64
	sourceTag := strings.TrimSpace(req.SourceTag)
	var parseWarnings []string
	detectedFormat := "items"
	pinnedCount := 0

	if strings.TrimSpace(req.Text) != "" && len(items) == 0 {
		res, err := fetchAndParseProxyInput(r.Context(), req.Text, req.DefaultProtocol, req.CustomDNS)
		if err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
			return
		}
		detectedFormat = res.DetectedFormat
		parseWarnings = res.Warnings
		pinnedCount = res.PinnedEntryCount
		if sourceTag == "" {
			if strings.TrimSpace(req.SubscriptionName) != "" {
				sourceTag = strings.TrimSpace(req.SubscriptionName)
			} else if res.SuggestedName != "" {
				sourceTag = res.SuggestedName
			} else {
				sourceTag = res.DetectedFormat
			}
		}
		// Optionally persist the subscription URL into proxy_subscriptions for future 1-click sync!
		if req.SaveSubscription && len(res.SourceURLs) > 0 {
			subName := strings.TrimSpace(req.SubscriptionName)
			if subName == "" {
				subName = res.SuggestedName
			}
			if subName == "" {
				subName = "订阅-" + time.Now().Format("0102-1504")
			}
			if sid, err := s.upsertProxySubscriptionMeta(r.Context(), subName, res.SourceURLs[0], normalizeDefaultProxyProtocol(req.DefaultProtocol), strings.TrimSpace(req.CustomDNS), len(res.Nodes), "ok", ""); err == nil && sid > 0 {
				subID = &sid
			}
		}
		for _, n := range res.Nodes {
			items = append(items, parsedNodeToOutboundInput(n))
		}
	}

	if len(items) == 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "未识别到有效的代理节点")
		return
	}
	created, updated, skipped, errs := s.insertOutboundProxyBatch(r.Context(), items, insertProxyBatchOptions{
		SubscriptionID: subID,
		SourceTag:      sourceTag,
		SkipDuplicates: skipDup,
		UpdateExisting: false,
	})
	if subID != nil {
		_, _ = s.store.pool.Exec(r.Context(), `UPDATE proxy_subscriptions SET node_count=(SELECT count(*) FROM outbound_proxies WHERE subscription_id=$1), last_synced_at=now(), updated_at=now() WHERE id=$1`, *subID)
	}
	writeJSON(w, 200, map[string]any{
		"created":            created,
		"updated":            updated,
		"skipped":            skipped,
		"detected_format":    detectedFormat,
		"pinned_entry_count": pinnedCount,
		"subscription_id":    subID,
		"warnings":           parseWarnings,
		"errors":             errs,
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
		s.invalidateProxyRuntime(id)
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
	query := `
SELECT id, name, protocol, host, port, username, password_nonce, password_ciphertext, has_password,
       status, fallback_mode, has_node_config, node_config_nonce, node_config_ciphertext, source_tag, entry_ip, entry_dns
FROM outbound_proxies`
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
		var name, proto, host, username, status, fallback, sourceTag, entryIP, entryDNS string
		var port int
		var nonce, cipher, ncNonce, ncCipher []byte
		var hasPass, hasNC bool
		if rows.Scan(&id, &name, &proto, &host, &port, &username, &nonce, &cipher, &hasPass, &status, &fallback, &hasNC, &ncNonce, &ncCipher, &sourceTag, &entryIP, &entryDNS) == nil {
			pw := ""
			if hasPass {
				pw, _ = s.store.openProxyPassword(id, proto, host, port, nonce, cipher)
			}
			item := map[string]any{
				"name":          name,
				"protocol":      proto,
				"host":          host,
				"port":          port,
				"username":      username,
				"password":      pw,
				"status":        status,
				"fallback_mode": fallback,
			}
			if sourceTag != "" {
				item["source_tag"] = sourceTag
			}
			if entryIP != "" {
				item["entry_ip"] = entryIP
			}
			if entryDNS != "" {
				item["entry_dns"] = entryDNS
			}
			if hasNC && len(ncCipher) > 0 {
				if payload, err := s.store.openProxyNodeConfig(id, proto, host, port, ncNonce, ncCipher); err == nil {
					if len(payload.Clash) > 0 {
						item["node_config"] = payload.Clash
					}
					if payload.RawURI != "" {
						item["raw_uri"] = payload.RawURI
					}
				}
			}
			proxies = append(proxies, item)
		}
	}
	payload := map[string]any{
		"type":        "sub2api-proxies",
		"version":     2,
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
		RawJSON         string `json:"raw_json"`
		DefaultProtocol string `json:"default_protocol"`
		CustomDNS       string `json:"custom_dns"`
		SkipDuplicates  *bool  `json:"skip_duplicates"`
	}
	if err := decodeJSON(r, 16<<20, &req); err != nil || strings.TrimSpace(req.RawJSON) == "" {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请提供代理配置、订阅链接或节点列表")
		return
	}
	res, err := fetchAndParseProxyInput(r.Context(), req.RawJSON, req.DefaultProtocol, req.CustomDNS)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
		return
	}
	items := make([]outboundProxyInput, 0, len(res.Nodes))
	for _, n := range res.Nodes {
		items = append(items, parsedNodeToOutboundInput(n))
	}
	skipDup := true
	if req.SkipDuplicates != nil {
		skipDup = *req.SkipDuplicates
	}
	sourceTag := res.SuggestedName
	if sourceTag == "" {
		sourceTag = res.DetectedFormat
	}
	created, updated, skipped, errs := s.insertOutboundProxyBatch(r.Context(), items, insertProxyBatchOptions{
		SourceTag:      sourceTag,
		SkipDuplicates: skipDup,
	})
	writeJSON(w, 200, map[string]any{
		"created":            created,
		"updated":            updated,
		"skipped":            skipped,
		"detected_format":    res.DetectedFormat,
		"pinned_entry_count": res.PinnedEntryCount,
		"warnings":           res.Warnings,
		"errors":             errs,
	})
}

// =========================================================================
// Saved Proxy Subscription Sources (订阅源管理与一键同步拆分节点)
// =========================================================================

type proxySubscriptionView struct {
	ID              int64   `json:"id"`
	Name            string  `json:"name"`
	URL             string  `json:"url"`
	DefaultProtocol string  `json:"default_protocol"`
	CustomDNS       string  `json:"custom_dns"`
	LastSyncedAt    *string `json:"last_synced_at"`
	LastStatus      string  `json:"last_status"`
	LastError       string  `json:"last_error"`
	NodeCount       int     `json:"node_count"`
	CreatedAt       string  `json:"created_at"`
}

func (s *Server) upsertProxySubscriptionMeta(ctx context.Context, name, subURL, defaultProto, customDNS string, nodeCount int, status, lastErr string) (int64, error) {
	finalName := strings.TrimSpace(name)
	if finalName == "" {
		finalName = "订阅源"
	}
	var existingID int64
	if err := s.store.pool.QueryRow(ctx, `SELECT id FROM proxy_subscriptions WHERE url=$1 LIMIT 1`, subURL).Scan(&existingID); err == nil && existingID > 0 {
		_, err = s.store.pool.Exec(ctx, `
UPDATE proxy_subscriptions
SET default_protocol=$2, custom_dns=$3, node_count=$4, last_status=$5, last_error=$6, last_synced_at=now(), updated_at=now()
WHERE id=$1`, existingID, defaultProto, customDNS, nodeCount, status, lastErr)
		return existingID, err
	}
	baseName := finalName
	for suffix := 2; suffix < 100; suffix++ {
		var exists bool
		if s.store.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM proxy_subscriptions WHERE name=$1)`, finalName).Scan(&exists) == nil && !exists {
			break
		}
		finalName = fmt.Sprintf("%s-%d", baseName, suffix)
	}
	var id int64
	err := s.store.pool.QueryRow(ctx, `
INSERT INTO proxy_subscriptions (name, url, default_protocol, custom_dns, node_count, last_status, last_error, last_synced_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,now()) RETURNING id`,
		finalName, subURL, defaultProto, customDNS, nodeCount, status, lastErr,
	).Scan(&id)
	return id, err
}

func (s *Server) handleListProxySubscriptions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rows, err := s.store.pool.Query(r.Context(), `
SELECT ps.id, ps.name, ps.url, ps.default_protocol, ps.custom_dns, ps.last_synced_at, ps.last_status, ps.last_error,
       (SELECT count(*) FROM outbound_proxies p WHERE p.subscription_id = ps.id) AS live_count,
       ps.created_at
FROM proxy_subscriptions ps
ORDER BY ps.id DESC`)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取代理订阅列表失败")
		return
	}
	defer rows.Close()
	out := make([]proxySubscriptionView, 0)
	for rows.Next() {
		var v proxySubscriptionView
		var lastSynced *time.Time
		var createdAt time.Time
		if rows.Scan(&v.ID, &v.Name, &v.URL, &v.DefaultProtocol, &v.CustomDNS, &lastSynced, &v.LastStatus, &v.LastError, &v.NodeCount, &createdAt) == nil {
			if lastSynced != nil {
				s := lastSynced.UTC().Format(time.RFC3339)
				v.LastSyncedAt = &s
			}
			v.CreatedAt = createdAt.UTC().Format(time.RFC3339)
			out = append(out, v)
		}
	}
	writeJSON(w, 200, map[string]any{"data": out})
}

func (s *Server) handleCreateProxySubscription(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Name            string `json:"name"`
		URL             string `json:"url"`
		DefaultProtocol string `json:"default_protocol"`
		CustomDNS       string `json:"custom_dns"`
		AutoSync        *bool  `json:"auto_sync"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请求参数无效")
		return
	}
	rawURL := strings.TrimSpace(req.URL)
	if _, err := validateSubscriptionFetchURL(rawURL); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "invalid_url", err.Error())
		return
	}
	defaultProto := normalizeDefaultProxyProtocol(req.DefaultProtocol)
	customDNS := strings.TrimSpace(req.CustomDNS)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
			name = u.Hostname()
		} else {
			name = "订阅-" + time.Now().Format("0102-1504")
		}
	}

	var id int64
	err := s.store.pool.QueryRow(r.Context(), `
INSERT INTO proxy_subscriptions (name, url, default_protocol, custom_dns)
VALUES ($1,$2,$3,$4) RETURNING id`, name, rawURL, defaultProto, customDNS).Scan(&id)
	if isUniqueViolation(err) {
		writeAPIError(w, 409, "invalid_request_error", "conflict", "订阅名称已存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存订阅失败")
		return
	}

	autoSync := true
	if req.AutoSync != nil {
		autoSync = *req.AutoSync
	}
	if !autoSync {
		writeJSON(w, 201, map[string]any{"id": id, "created": 0, "updated": 0, "skipped": 0})
		return
	}

	syncRes, syncErr := s.syncProxySubscriptionByID(r.Context(), id, false)
	if syncErr != nil {
		writeJSON(w, 201, map[string]any{
			"id":         id,
			"created":    0,
			"updated":    0,
			"skipped":    0,
			"sync_error": syncErr.Error(),
		})
		return
	}
	syncRes["id"] = id
	writeJSON(w, 201, syncRes)
}

func (s *Server) handleSyncProxySubscription(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的订阅 ID")
		return
	}
	var req struct {
		PruneMissing bool `json:"prune_missing"`
	}
	_ = decodeJSON(r, 4096, &req)
	res, err := s.syncProxySubscriptionByID(r.Context(), id, req.PruneMissing)
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "订阅不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 502, "upstream_error", "sync_failed", err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) syncProxySubscriptionByID(ctx context.Context, id int64, pruneMissing bool) (map[string]any, error) {
	var name, subURL, defaultProto, customDNS string
	err := s.store.pool.QueryRow(ctx, `SELECT name, url, default_protocol, custom_dns FROM proxy_subscriptions WHERE id=$1`, id).
		Scan(&name, &subURL, &defaultProto, &customDNS)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			return nil, ErrNotFound
		}
		return nil, err
	}

	parsed, err := fetchAndParseProxyInput(ctx, subURL, defaultProto, customDNS)
	if err != nil {
		_, _ = s.store.pool.Exec(ctx, `UPDATE proxy_subscriptions SET last_synced_at=now(), last_status='error', last_error=$2, updated_at=now() WHERE id=$1`, id, err.Error())
		return nil, err
	}

	items := make([]outboundProxyInput, 0, len(parsed.Nodes))
	freshTuples := map[string]struct{}{}
	for _, n := range parsed.Nodes {
		items = append(items, parsedNodeToOutboundInput(n))
		freshTuples[fmt.Sprintf("%s|%s|%d|%s", strings.ToLower(n.Protocol), strings.ToLower(n.Host), n.Port, n.Username)] = struct{}{}
	}

	sid := id
	created, updated, skipped, errs := s.insertOutboundProxyBatch(ctx, items, insertProxyBatchOptions{
		SubscriptionID: &sid,
		SourceTag:      name,
		SkipDuplicates: true,
		UpdateExisting: true,
	})

	pruned := 0
	if pruneMissing && len(freshTuples) > 0 {
		if rows, qErr := s.store.pool.Query(ctx, `
SELECT p.id, LOWER(p.protocol), LOWER(p.host), p.port, p.username,
       (SELECT count(*) FROM subscription_accounts a WHERE a.proxy_id = p.id) AS acc_cnt
FROM outbound_proxies p WHERE p.subscription_id=$1`, id); qErr == nil {
			var toDelete []int64
			for rows.Next() {
				var pid, accCnt int64
				var p, h, u string
				var port int
				if rows.Scan(&pid, &p, &h, &port, &u, &accCnt) == nil && accCnt == 0 {
					if _, keep := freshTuples[fmt.Sprintf("%s|%s|%d|%s", p, h, port, u)]; !keep {
						toDelete = append(toDelete, pid)
					}
				}
			}
			rows.Close()
			for _, pid := range toDelete {
				if tag, dErr := s.store.pool.Exec(ctx, `DELETE FROM outbound_proxies WHERE id=$1`, pid); dErr == nil && tag.RowsAffected() > 0 {
					s.invalidateProxyRuntime(pid)
					pruned++
				}
			}
		}
	}

	_, _ = s.store.pool.Exec(ctx, `
UPDATE proxy_subscriptions
SET last_synced_at=now(), last_status='ok', last_error='',
    node_count=(SELECT count(*) FROM outbound_proxies WHERE subscription_id=$1),
    updated_at=now()
WHERE id=$1`, id)

	return map[string]any{
		"created":            created,
		"updated":            updated,
		"skipped":            skipped,
		"pruned":             pruned,
		"total_parsed":       len(parsed.Nodes),
		"pinned_entry_count": parsed.PinnedEntryCount,
		"warnings":           parsed.Warnings,
		"errors":             errs,
	}, nil
}

func (s *Server) handleDeleteProxySubscription(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的订阅 ID")
		return
	}
	deleteNodes := r.URL.Query().Get("delete_nodes") == "1" || strings.EqualFold(r.URL.Query().Get("delete_nodes"), "true")
	deletedNodes := 0
	if deleteNodes {
		if rows, qErr := s.store.pool.Query(r.Context(), `
SELECT p.id FROM outbound_proxies p
WHERE p.subscription_id=$1
  AND NOT EXISTS (SELECT 1 FROM subscription_accounts a WHERE a.proxy_id = p.id)`, id); qErr == nil {
			var ids []int64
			for rows.Next() {
				var pid int64
				if rows.Scan(&pid) == nil {
					ids = append(ids, pid)
				}
			}
			rows.Close()
			for _, pid := range ids {
				if tag, dErr := s.store.pool.Exec(r.Context(), `DELETE FROM outbound_proxies WHERE id=$1`, pid); dErr == nil && tag.RowsAffected() > 0 {
					s.invalidateProxyRuntime(pid)
					deletedNodes++
				}
			}
		}
	}
	tag, err := s.store.pool.Exec(r.Context(), `DELETE FROM proxy_subscriptions WHERE id=$1`, id)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "删除订阅失败")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "订阅不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "deleted_nodes": deletedNodes})
}
