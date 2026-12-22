package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type parsedProxyNode struct {
	Name         string         `json:"name"`
	Protocol     string         `json:"protocol"`
	Host         string         `json:"host"`
	Port         int            `json:"port"`
	Username     string         `json:"username,omitempty"`
	Password     string         `json:"password,omitempty"`
	EntryIP      string         `json:"entry_ip,omitempty"`
	EntryDNS     string         `json:"entry_dns,omitempty"`
	NodeConfig   map[string]any `json:"node_config,omitempty"`
	RawURI       string         `json:"raw_uri,omitempty"`
	SourceFormat string         `json:"source_format,omitempty"`
	Summary      string         `json:"summary,omitempty"`
	NeedsCore    bool           `json:"needs_core"`
}

type parseProxyContentResult struct {
	Nodes            []parsedProxyNode `json:"nodes"`
	DetectedFormat   string            `json:"detected_format"`
	SourceURLs       []string          `json:"source_urls,omitempty"`
	SuggestedName    string            `json:"suggested_name,omitempty"`
	Warnings         []string          `json:"warnings,omitempty"`
	SkippedLines     int               `json:"skipped_lines"`
	DNSPolicyCount   int               `json:"dns_policy_count,omitempty"`
	PinnedEntryCount int               `json:"pinned_entry_count,omitempty"`
	dnsCtx           clashDNSContext
}

func isDirectDialProxyProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "http", "https", "socks5", "socks5h":
		return true
	default:
		return false
	}
}

func isCoreProxyProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "vless", "vmess", "trojan", "ss", "ssr", "hysteria2", "hysteria", "tuic", "anytls", "wireguard", "snell", "ssh":
		return true
	default:
		return false
	}
}

func isSupportedProxyProtocol(proto string) bool {
	return isDirectDialProxyProtocol(proto) || isCoreProxyProtocol(proto)
}

func normalizeProxyProtocolAlias(raw string) string {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "http", "https", "socks5", "socks5h", "vless", "vmess", "trojan", "ss", "ssr", "hysteria2", "hysteria", "tuic", "anytls", "wireguard", "snell", "ssh":
		return p
	case "socks", "socks4", "socks4a":
		return "socks5"
	case "shadowsocks":
		return "ss"
	case "shadowsocksr":
		return "ssr"
	case "hy2":
		return "hysteria2"
	case "hy", "hysteria1":
		return "hysteria"
	case "wg":
		return "wireguard"
	default:
		return ""
	}
}

func normalizeDefaultProxyProtocol(raw string) string {
	p := normalizeProxyProtocolAlias(raw)
	if isDirectDialProxyProtocol(p) {
		return p
	}
	return "http"
}

// validateProxyHost validates a proxy server hostname or IP for storage/dialing.
// Unlike strict browser CLI validation, it allows host.docker.internal (mapped in docker-compose),
// skips live DNS resolution during bulk import so geo-DNS airport domains don't fail import,
// and always blocks cloud metadata / link-local / unspecified SSRF targets.
func validateProxyHost(rawHost string) (string, error) {
	host := strings.TrimSpace(rawHost)
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "" || len(host) > 255 || strings.ContainsAny(host, " \t\r\n/@?#") {
		return "", errors.New("代理主机格式无效")
	}
	low := strings.ToLower(strings.TrimSuffix(host, "."))
	if low == "" {
		return "", errors.New("代理主机不能为空")
	}
	// Always allow Docker host gateway alias explicitly configured in docker-compose.yml.
	if low == "host.docker.internal" || low == "gateway.docker.internal" {
		return host, nil
	}
	if low == "metadata" || low == "metadata.google.internal" || low == "instance-data" ||
		strings.HasSuffix(low, ".internal") {
		return "", errors.New("不允许使用云元数据或保留内部域名作为代理主机")
	}
	allowPrivate := os.Getenv("SAKURA_ALLOW_PRIVATE_PROXY") == "1"
	_, aliyunMetadataNet, _ := net.ParseCIDR("100.64.0.0/10")
	awsIPv6Metadata := net.ParseIP("fd00:ec2::254")
	if ip := net.ParseIP(low); ip != nil {
		if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return "", errors.New("不允许使用链路本地、未指定或元数据地址作为代理")
		}
		if (aliyunMetadataNet != nil && aliyunMetadataNet.Contains(ip)) || (awsIPv6Metadata != nil && ip.Equal(awsIPv6Metadata)) {
			return "", errors.New("不允许使用云平台元数据地址作为代理")
		}
		if ip.IsPrivate() && !ip.IsLoopback() && !allowPrivate {
			return "", errors.New("默认禁止指向内网私有地址的代理（如需允许请在环境变量设置 SAKURA_ALLOW_PRIVATE_PROXY=1）")
		}
	}
	return host, nil
}

func validateSubscriptionFetchURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("订阅链接必须是有效的 http:// 或 https:// 地址")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "metadata" || host == "metadata.google.internal" || host == "instance-data" ||
		(strings.HasSuffix(host, ".internal") && host != "host.docker.internal") {
		return nil, errors.New("订阅链接主机不允许指向云平台元数据或内部保留地址")
	}
	allowPrivate := os.Getenv("SAKURA_ALLOW_PRIVATE_PROXY") == "1"
	_, aliyunMetadataNet, _ := net.ParseCIDR("100.64.0.0/10")
	awsIPv6Metadata := net.ParseIP("fd00:ec2::254")
	checkIP := func(ip net.IP) error {
		if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return errors.New("订阅链接不允许指向链路本地或元数据地址")
		}
		if (aliyunMetadataNet != nil && aliyunMetadataNet.Contains(ip)) || (awsIPv6Metadata != nil && ip.Equal(awsIPv6Metadata)) {
			return errors.New("订阅链接不允许指向云平台元数据地址")
		}
		if ip.IsPrivate() && !ip.IsLoopback() && !allowPrivate {
			return errors.New("订阅链接默认不允许指向内网私有地址（如需允许请设置 SAKURA_ALLOW_PRIVATE_PROXY=1）")
		}
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := checkIP(ip); err != nil {
			return nil, err
		}
	} else if host != "localhost" && host != "host.docker.internal" {
		if addrs, err := net.LookupIP(host); err == nil {
			for _, ip := range addrs {
				if err := checkIP(ip); err != nil {
					return nil, err
				}
			}
		}
	}
	return u, nil
}

// isLikelySubscriptionURL determines whether a single-line http(s):// URL is a
// subscription/API endpoint to fetch (as opposed to an HTTP/HTTPS proxy server address).
func isLikelySubscriptionURL(line string) bool {
	s := strings.TrimSpace(line)
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return false
	}
	// If it has explicit query params or a non-root path, it's a subscription/API URL, not a proxy endpoint.
	if u.RawQuery != "" {
		return true
	}
	if u.Path != "" && u.Path != "/" {
		return true
	}
	return false
}

func fetchSubscriptionBody(ctx context.Context, rawURL, userAgent string) (body []byte, suggestedName string, err error) {
	u, err := validateSubscriptionFetchURL(rawURL)
	if err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(userAgent) == "" {
		userAgent = "clash-verge/v2.2.3 clash.meta"
	}
	client := &http.Client{
		Timeout: 25 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return errors.New("订阅重定向次数过多")
			}
			_, vErr := validateSubscriptionFetchURL(req.URL.String())
			return vErr
		},
	}
	reqCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("拉取订阅失败: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, "", fmt.Errorf("订阅地址返回 HTTP %d", resp.StatusCode)
	}
	// Extract suggested subscription name from headers if available.
	if pt := strings.TrimSpace(resp.Header.Get("profile-title")); pt != "" {
		if strings.HasPrefix(strings.ToLower(pt), "base64:") {
			if dec, decErr := decodeFlexibleBase64(pt[7:]); decErr == nil && strings.TrimSpace(string(dec)) != "" {
				suggestedName = strings.TrimSpace(string(dec))
			}
		} else {
			suggestedName = pt
		}
	}
	if suggestedName == "" {
		if cd := resp.Header.Get("Content-Disposition"); cd != "" {
			if _, params, pErr := mime.ParseMediaType(cd); pErr == nil {
				if fn := strings.TrimSpace(params["filename"]); fn != "" {
					suggestedName = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(fn, ".yaml"), ".yml"), ".txt")
				}
			}
		}
	}
	if suggestedName == "" {
		suggestedName = u.Hostname()
	}
	const maxSubBytes = 16 << 20 // 16 MiB
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSubBytes+1))
	if err != nil {
		return nil, suggestedName, fmt.Errorf("读取订阅内容失败: %w", err)
	}
	if len(data) > maxSubBytes {
		return nil, suggestedName, errors.New("订阅内容超过 10MB 限制")
	}
	return data, suggestedName, nil
}

// fetchAndParseProxyInput is the top-level entry point for universal proxy & subscription parsing.
// It accepts:
//   - One or more subscription/API URLs (auto-fetched and unpacked into individual nodes)
//   - Clash / Mihomo YAML (full config or proxies list)
//   - sing-box JSON / Sub2API JSON / generic residential IP JSON
//   - Base64-encoded subscriptions (V2Ray / Shadowrocket / Quantumult X)
//   - Multi-line share URIs (vless://, vmess://, trojan://, ss://, ssr://, hy2://, hysteria2://, hysteria://, tuic://, anytls://, wireguard://, socks://, socks5://, socks5h://, http://, https://)
//   - Multi-line residential / static ISP proxy formats (ip:port:user:pass, user:pass:ip:port, socks5://ip:port:user:pass, ip:port|user|pass, ip:port,user,pass, ip:port user pass, host:port, etc.)
func fetchAndParseProxyInput(ctx context.Context, rawText, defaultProtocol string, customDNS ...string) (*parseProxyContentResult, error) {
	defaultProto := normalizeDefaultProxyProtocol(defaultProtocol)
	overrideDNS := ""
	if len(customDNS) > 0 {
		overrideDNS = strings.TrimSpace(customDNS[0])
	}
	trimmed := strings.TrimSpace(strings.TrimPrefix(rawText, "\ufeff"))
	if trimmed == "" {
		return nil, errors.New("请输入订阅链接、Clash YAML、节点分享链接或代理地址")
	}

	applyEntryDNS := func(r *parseProxyContentResult) {
		if r == nil || len(r.Nodes) == 0 {
			return
		}
		if overrideDNS != "" {
			r.dnsCtx.ProxyServerDNS = append([]string{overrideDNS}, r.dnsCtx.ProxyServerDNS...)
		}
		r.DNSPolicyCount = len(r.dnsCtx.NameserverPolicy) + len(r.dnsCtx.ProxyServerDNS) + len(r.dnsCtx.Hosts)
		if r.DNSPolicyCount > 0 {
			if warns := resolveNodesDedicatedEntryIPs(ctx, r.Nodes, r.dnsCtx); len(warns) > 0 {
				r.Warnings = append(r.Warnings, warns...)
			}
		}
		pinned := 0
		for _, n := range r.Nodes {
			if n.EntryIP != "" {
				pinned++
			}
		}
		r.PinnedEntryCount = pinned
	}

	// Check if the input consists of subscription URL(s) (or lines mixing subscription URLs with direct nodes).
	lines := splitNonEmptyLines(trimmed)
	var subURLs []string
	var nonSubLines []string
	for _, line := range lines {
		if isLikelySubscriptionURL(line) {
			subURLs = append(subURLs, line)
		} else {
			nonSubLines = append(nonSubLines, line)
		}
	}

	if len(subURLs) > 0 {
		if len(subURLs) > 10 {
			return nil, errors.New("单次最多同时拉取 10 个订阅链接")
		}
		combined := &parseProxyContentResult{
			DetectedFormat: "subscription_url",
			SourceURLs:     subURLs,
		}
		for _, subURL := range subURLs {
			body, sName, err := fetchSubscriptionBody(ctx, subURL, "clash-verge/v2.2.3 clash.meta")
			if err != nil {
				combined.Warnings = append(combined.Warnings, fmt.Sprintf("%s: %s", subURL, err.Error()))
				continue
			}
			if combined.SuggestedName == "" && sName != "" {
				combined.SuggestedName = sName
			}
			subRes := parseProxyContentText(string(body), defaultProto)
			// Some airports return empty or non-node HTML unless v2rayN UA is used; retry once with v2rayN UA.
			if len(subRes.Nodes) == 0 {
				if body2, sName2, err2 := fetchSubscriptionBody(ctx, subURL, "v2rayN/6.45"); err2 == nil {
					subRes2 := parseProxyContentText(string(body2), defaultProto)
					if len(subRes2.Nodes) > 0 {
						subRes = subRes2
						if combined.SuggestedName == "" && sName2 != "" {
							combined.SuggestedName = sName2
						}
					}
				}
			}
			if len(subRes.Nodes) == 0 {
				combined.Warnings = append(combined.Warnings, fmt.Sprintf("订阅 %s 拉取成功但未解析到可用节点", subURL))
			} else {
				applyEntryDNS(subRes)
				combined.Nodes = append(combined.Nodes, subRes.Nodes...)
				combined.Warnings = append(combined.Warnings, subRes.Warnings...)
				combined.SkippedLines += subRes.SkippedLines
				combined.DNSPolicyCount += subRes.DNSPolicyCount
				combined.PinnedEntryCount += subRes.PinnedEntryCount
			}
		}
		if len(nonSubLines) > 0 {
			extra := parseProxyContentText(strings.Join(nonSubLines, "\n"), defaultProto)
			applyEntryDNS(extra)
			combined.Nodes = append(combined.Nodes, extra.Nodes...)
			combined.Warnings = append(combined.Warnings, extra.Warnings...)
			combined.SkippedLines += extra.SkippedLines
			combined.DNSPolicyCount += extra.DNSPolicyCount
			combined.PinnedEntryCount += extra.PinnedEntryCount
		}
		finalizeParsedNodes(combined.Nodes)
		if len(combined.Nodes) == 0 {
			if len(combined.Warnings) > 0 {
				return combined, errors.New(strings.Join(combined.Warnings, "；"))
			}
			return combined, errors.New("订阅中未解析到有效的代理节点")
		}
		return combined, nil
	}

	res := parseProxyContentText(trimmed, defaultProto)
	applyEntryDNS(res)
	finalizeParsedNodes(res.Nodes)
	if len(res.Nodes) == 0 {
		if len(res.Warnings) > 0 {
			return res, errors.New(res.Warnings[0])
		}
		return res, errors.New("未识别到有效的代理节点（支持订阅链接、Clash YAML、Base64、VLESS/VMess/Trojan/SS/Hy2/TUIC、HTTP/SOCKS5 及 ip:port:user:pass 等格式）")
	}
	return res, nil
}

func parseProxyContentText(rawText, defaultProto string) *parseProxyContentResult {
	defaultProto = normalizeDefaultProxyProtocol(defaultProto)
	trimmed := strings.TrimSpace(strings.TrimPrefix(rawText, "\ufeff"))
	if trimmed == "" {
		return &parseProxyContentResult{}
	}

	// 1. Try JSON (Sub2API, sing-box, generic residential IP API JSON)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if res := parseProxyJSON(trimmed, defaultProto); len(res.Nodes) > 0 {
			return res
		}
	}

	// 2. Try Clash / Mihomo YAML (full config with proxies:, or YAML list of proxy maps)
	if looksLikeClashYAML(trimmed) {
		if res := parseClashYAML(trimmed); len(res.Nodes) > 0 {
			return res
		}
	}

	// 3. Try Base64 subscription payload (V2Ray / Shadowrocket / Airport Base64)
	if decoded, ok := tryDecodeSubscriptionBase64(trimmed); ok {
		res := parseProxyContentText(decoded, defaultProto)
		if len(res.Nodes) > 0 {
			if res.DetectedFormat == "" || res.DetectedFormat == "text_lines" || res.DetectedFormat == "share_links" {
				res.DetectedFormat = "base64_subscription"
			}
			return res
		}
	}

	// 4. Line-by-line parsing (share URIs, Quantumult X lines, flexible residential/static IP text lines)
	res := &parseProxyContentResult{DetectedFormat: "text_lines"}
	shareCount := 0
	for _, rawLine := range strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		if node, ok := parseShareLinkURI(line); ok {
			res.Nodes = append(res.Nodes, node)
			shareCount++
			continue
		}
		if node, ok := parseQuantumultXLine(line); ok {
			res.Nodes = append(res.Nodes, node)
			shareCount++
			continue
		}
		if node, ok := parseFlexibleProxyLine(line, defaultProto); ok {
			res.Nodes = append(res.Nodes, node)
			continue
		}
		res.SkippedLines++
	}
	if shareCount > 0 && shareCount == len(res.Nodes) {
		res.DetectedFormat = "share_links"
	} else if shareCount > 0 {
		res.DetectedFormat = "mixed"
	}
	return res
}

func splitNonEmptyLines(text string) []string {
	raw := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "//") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func finalizeParsedNodes(nodes []parsedProxyNode) {
	for i := range nodes {
		nodes[i].Protocol = normalizeProxyProtocolAlias(nodes[i].Protocol)
		nodes[i].Host = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(nodes[i].Host), "]"), "[")
		nodes[i].Name = cleanNodeName(nodes[i].Name)
		if nodes[i].Name == "" {
			nodes[i].Name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(nodes[i].Protocol), nodes[i].Host, nodes[i].Port)
		}
		if len([]rune(nodes[i].Name)) > 120 {
			nodes[i].Name = string([]rune(nodes[i].Name)[:120])
		}
		nodes[i].NeedsCore = isCoreProxyProtocol(nodes[i].Protocol)
		if nodes[i].Summary == "" {
			nodes[i].Summary = buildNodeSummary(nodes[i])
		}
		if nodes[i].NeedsCore && nodes[i].NodeConfig != nil {
			nodes[i].NodeConfig["name"] = nodes[i].Name
		}
	}
}

func cleanNodeName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if unesc, err := url.QueryUnescape(s); err == nil && strings.TrimSpace(unesc) != "" {
		s = strings.TrimSpace(unesc)
	}
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

func buildNodeSummary(n parsedProxyNode) string {
	var parts []string
	if n.EntryIP != "" {
		if n.EntryDNS != "" && n.EntryDNS != "hosts" {
			parts = append(parts, "专用DNS+固定IP("+n.EntryIP+")")
		} else {
			parts = append(parts, "固定入口IP("+n.EntryIP+")")
		}
	} else if n.EntryDNS != "" {
		parts = append(parts, "专用DNS("+n.EntryDNS+")")
	}
	if n.Username != "" {
		parts = append(parts, "含账密")
	}
	if cfg := n.NodeConfig; cfg != nil {
		if netw := strings.TrimSpace(asString(cfg["network"])); netw != "" && netw != "tcp" {
			parts = append(parts, strings.ToUpper(netw))
		}
		if _, hasReality := cfg["reality-opts"]; hasReality {
			parts = append(parts, "Reality")
		} else if asBool(cfg["tls"]) {
			parts = append(parts, "TLS")
		}
		if flow := strings.TrimSpace(asString(cfg["flow"])); flow != "" {
			parts = append(parts, "Vision")
		}
		if cipher := strings.TrimSpace(asString(cfg["cipher"])); cipher != "" && n.Protocol == "ss" {
			parts = append(parts, cipher)
		}
	}
	return strings.Join(parts, " · ")
}

func decodeFlexibleBase64(raw string) ([]byte, error) {
	s := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, strings.TrimSpace(raw))
	if s == "" {
		return nil, errors.New("empty base64")
	}
	// Normalize URL-safe chars and padding.
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if rem := len(s) % 4; rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	return base64.StdEncoding.DecodeString(s)
}

func tryDecodeSubscriptionBase64(raw string) (string, bool) {
	if strings.Contains(raw, "://") || strings.Contains(raw, "proxies:") {
		return "", false
	}
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, raw)
	if len(cleaned) < 16 {
		return "", false
	}
	for _, r := range cleaned {
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '-' || r == '_' || r == '=') {
			return "", false
		}
	}
	dec, err := decodeFlexibleBase64(cleaned)
	if err != nil || len(dec) == 0 {
		return "", false
	}
	txt := string(dec)
	if strings.Contains(txt, "://") || looksLikeClashYAML(txt) || strings.Contains(txt, ":") {
		return txt, true
	}
	return "", false
}

func looksLikeClashYAML(text string) bool {
	if strings.Contains(text, "\nproxies:") || strings.HasPrefix(text, "proxies:") {
		return true
	}
	if strings.Contains(text, "server:") && strings.Contains(text, "port:") && strings.Contains(text, "type:") {
		return true
	}
	if strings.Contains(text, "{name:") || strings.Contains(text, "{ name:") {
		if strings.Contains(text, "server:") && strings.Contains(text, "port:") {
			return true
		}
	}
	return false
}

// =========================================================================
// Clash / Mihomo YAML Parser
// =========================================================================

func parseClashYAML(text string) *parseProxyContentResult {
	res := &parseProxyContentResult{DetectedFormat: "clash_yaml"}
	var rawList []map[string]any

	// Single-pass unmarshal of only dns, hosts, and proxies so giant Clash configs with
	// 10,000+ rules parse rapidly without allocating rule slices.
	var doc struct {
		DNS     map[string]any   `yaml:"dns"`
		Hosts   map[string]any   `yaml:"hosts"`
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(text), &doc); err == nil {
		if len(doc.DNS) > 0 || len(doc.Hosts) > 0 {
			res.dnsCtx = extractClashDNSContext(map[string]any{
				"dns":   doc.DNS,
				"hosts": doc.Hosts,
			})
		}
		if len(doc.Proxies) > 0 {
			rawList = doc.Proxies
		}
	}
	if len(rawList) == 0 {
		// Also accept a bare YAML list of proxy objects: `- {name: ..., type: ..., server: ..., port: ...}`
		var list []map[string]any
		if err := yaml.Unmarshal([]byte(text), &list); err == nil && len(list) > 0 {
			rawList = list
		} else {
			// Single YAML proxy map
			var single map[string]any
			if err := yaml.Unmarshal([]byte(text), &single); err == nil && single["server"] != nil && single["port"] != nil {
				rawList = []map[string]any{single}
			}
		}
	}

	for _, item := range rawList {
		node, ok := clashMapToParsedNode(item)
		if !ok {
			res.SkippedLines++
			continue
		}
		node.SourceFormat = "clash_yaml"
		res.Nodes = append(res.Nodes, node)
	}
	return res
}

func clashMapToParsedNode(raw map[string]any) (parsedProxyNode, bool) {
	if len(raw) == 0 {
		return parsedProxyNode{}, false
	}
	proto := normalizeProxyProtocolAlias(asString(raw["type"]))
	if proto == "" {
		return parsedProxyNode{}, false
	}
	if proto == "http" && asBool(raw["tls"]) {
		proto = "https"
	}
	host := strings.TrimSpace(asString(raw["server"]))
	if host == "" {
		host = strings.TrimSpace(asString(raw["host"]))
	}
	port := asInt(raw["port"])
	if host == "" || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	name := strings.TrimSpace(asString(raw["name"]))
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(proto), host, port)
	}
	username := strings.TrimSpace(asString(raw["username"]))
	password := asString(raw["password"])

	node := parsedProxyNode{
		Name:     name,
		Protocol: proto,
		Host:     host,
		Port:     port,
		Username: username,
		Password: password,
	}
	if isCoreProxyProtocol(proto) {
		cleaned := sanitizeYAMLMap(raw)
		cleaned["name"] = name
		cleaned["server"] = host
		cleaned["port"] = port
		if proto == "ss" {
			cleaned["type"] = "ss"
		} else if proto == "hysteria2" {
			cleaned["type"] = "hysteria2"
		} else {
			cleaned["type"] = proto
		}
		node.NodeConfig = cleaned
		node.NeedsCore = true
	}
	return node, true
}

func sanitizeYAMLMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = sanitizeYAMLValue(v)
	}
	return out
}

func sanitizeYAMLValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return sanitizeYAMLMap(x)
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[fmt.Sprint(k)] = sanitizeYAMLValue(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = sanitizeYAMLValue(val)
		}
		return out
	default:
		return v
	}
}

// =========================================================================
// JSON Parser (Sub2API / sing-box / generic residential IP JSON)
// =========================================================================

func parseProxyJSON(text, defaultProto string) *parseProxyContentResult {
	res := &parseProxyContentResult{DetectedFormat: "json"}
	var top any
	if err := json.Unmarshal([]byte(text), &top); err != nil {
		return res
	}

	switch obj := top.(type) {
	case map[string]any:
		// 1. sing-box config: {"outbounds": [...]}
		if outbounds, ok := obj["outbounds"].([]any); ok && len(outbounds) > 0 {
			res.DetectedFormat = "singbox_json"
			for _, item := range outbounds {
				if m, ok := item.(map[string]any); ok {
					if node, ok := singboxOutboundToParsedNode(m); ok {
						node.SourceFormat = "singbox_json"
						res.Nodes = append(res.Nodes, node)
					}
				}
			}
			if len(res.Nodes) > 0 {
				return res
			}
		}
		// 2. Wrapped arrays: proxies / data / list / items / nodes / result
		for _, key := range []string{"proxies", "data", "list", "items", "nodes", "result", "ips"} {
			if rawVal, exists := obj[key]; exists {
				switch arr := rawVal.(type) {
				case []any:
					parseGenericJSONArray(arr, defaultProto, res)
					if len(res.Nodes) > 0 {
						if key == "proxies" {
							res.DetectedFormat = "sub2api_json"
						}
						return res
					}
				case map[string]any:
					for _, subKey := range []string{"list", "items", "proxies", "proxy_list", "data"} {
						if subArr, ok := arr[subKey].([]any); ok {
							parseGenericJSONArray(subArr, defaultProto, res)
							if len(res.Nodes) > 0 {
								return res
							}
						}
					}
				}
			}
		}
		// 3. Single proxy object
		if node, ok := genericJSONMapToParsedNode(obj, defaultProto); ok {
			res.Nodes = append(res.Nodes, node)
		}
	case []any:
		parseGenericJSONArray(obj, defaultProto, res)
	}
	return res
}

func parseGenericJSONArray(arr []any, defaultProto string, res *parseProxyContentResult) {
	for _, elem := range arr {
		switch v := elem.(type) {
		case string:
			if node, ok := parseShareLinkURI(v); ok {
				res.Nodes = append(res.Nodes, node)
			} else if node, ok := parseFlexibleProxyLine(v, defaultProto); ok {
				res.Nodes = append(res.Nodes, node)
			} else {
				res.SkippedLines++
			}
		case map[string]any:
			if node, ok := genericJSONMapToParsedNode(v, defaultProto); ok {
				res.Nodes = append(res.Nodes, node)
			} else {
				res.SkippedLines++
			}
		}
	}
}

func genericJSONMapToParsedNode(m map[string]any, defaultProto string) (parsedProxyNode, bool) {
	// If it already contains an embedded Clash node_config, honor it directly!
	if nc, ok := m["node_config"].(map[string]any); ok && len(nc) > 0 {
		if node, ok := clashMapToParsedNode(nc); ok {
			if name := firstNonEmptyStr(m, "name", "remark", "tag", "ps", "label"); name != "" {
				node.Name = name
			}
			return node, true
		}
	}
	// If it looks like a Clash proxy map (has `type` and `server`), delegate to Clash parser.
	if t := normalizeProxyProtocolAlias(asString(m["type"])); isCoreProxyProtocol(t) && asString(m["server"]) != "" {
		if node, ok := clashMapToParsedNode(m); ok {
			return node, true
		}
	}
	// If it looks like a sing-box outbound (`type` + `server` + `server_port`)
	if asString(m["server"]) != "" && asInt(m["server_port"]) > 0 {
		if node, ok := singboxOutboundToParsedNode(m); ok {
			return node, true
		}
	}

	// If a single field contains a full URL (`url`, `proxy`, `uri`, `link`)
	if rawURL := firstNonEmptyStr(m, "url", "proxy", "uri", "link", "proxy_url"); rawURL != "" {
		if node, ok := parseShareLinkURI(rawURL); ok {
			if name := firstNonEmptyStr(m, "name", "remark", "tag", "ps", "label"); name != "" {
				node.Name = name
			}
			return node, true
		}
		if node, ok := parseFlexibleProxyLine(rawURL, defaultProto); ok {
			if name := firstNonEmptyStr(m, "name", "remark", "tag", "ps", "label"); name != "" {
				node.Name = name
			}
			return node, true
		}
	}

	host := firstNonEmptyStr(m, "host", "ip", "server", "address", "addr", "proxy_host")
	port := firstValidPort(m, "port", "server_port", "proxy_port")
	// Handle "ip": "1.2.3.4:8080" combined field
	if host != "" && port == 0 && strings.Contains(host, ":") {
		if h, p, ok := splitHostPortFlexible(host); ok {
			host = h
			port = p
		}
	}
	if host == "" || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	proto := normalizeProxyProtocolAlias(firstNonEmptyStr(m, "protocol", "type", "scheme", "proto"))
	if proto == "" {
		proto = defaultProto
	}
	if !isSupportedProxyProtocol(proto) {
		return parsedProxyNode{}, false
	}
	name := firstNonEmptyStr(m, "name", "remark", "tag", "ps", "label", "title")
	username := firstNonEmptyStr(m, "username", "user", "account", "auth_user", "proxy_user")
	password := firstNonEmptyStr(m, "password", "pass", "pwd", "auth_pass", "proxy_pass")
	return parsedProxyNode{
		Name:         name,
		Protocol:     proto,
		Host:         host,
		Port:         port,
		Username:     username,
		Password:     password,
		SourceFormat: "json",
	}, true
}

func singboxOutboundToParsedNode(m map[string]any) (parsedProxyNode, bool) {
	rawType := strings.ToLower(strings.TrimSpace(asString(m["type"])))
	switch rawType {
	case "direct", "block", "dns", "selector", "urltest":
		return parsedProxyNode{}, false
	}
	proto := normalizeProxyProtocolAlias(rawType)
	if proto == "" {
		return parsedProxyNode{}, false
	}
	host := strings.TrimSpace(asString(m["server"]))
	port := asInt(m["server_port"])
	if port == 0 {
		port = asInt(m["port"])
	}
	if host == "" || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	name := firstNonEmptyStr(m, "tag", "name")
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(proto), host, port)
	}
	if isDirectDialProxyProtocol(proto) {
		if proto == "http" {
			if tlsMap, ok := m["tls"].(map[string]any); ok && asBool(tlsMap["enabled"]) {
				proto = "https"
			}
		}
		return parsedProxyNode{
			Name:         name,
			Protocol:     proto,
			Host:         host,
			Port:         port,
			Username:     asString(m["username"]),
			Password:     asString(m["password"]),
			SourceFormat: "singbox_json",
		}, true
	}

	clash := map[string]any{
		"name":   name,
		"type":   proto,
		"server": host,
		"port":   port,
		"udp":    true,
	}
	switch proto {
	case "vless":
		clash["uuid"] = asString(m["uuid"])
		if flow := asString(m["flow"]); flow != "" {
			clash["flow"] = flow
		}
	case "vmess":
		clash["uuid"] = asString(m["uuid"])
		clash["alterId"] = asInt(m["alter_id"])
		cipher := asString(m["security"])
		if cipher == "" {
			cipher = "auto"
		}
		clash["cipher"] = cipher
	case "trojan":
		clash["password"] = asString(m["password"])
	case "ss":
		clash["cipher"] = asString(m["method"])
		clash["password"] = asString(m["password"])
		if plugin := asString(m["plugin"]); plugin != "" {
			clash["plugin"] = plugin
		}
	case "hysteria2":
		clash["password"] = asString(m["password"])
		if obfs, ok := m["obfs"].(map[string]any); ok {
			if ot := asString(obfs["type"]); ot != "" {
				clash["obfs"] = ot
			}
			if op := asString(obfs["password"]); op != "" {
				clash["obfs-password"] = op
			}
		}
	case "tuic":
		clash["uuid"] = asString(m["uuid"])
		clash["password"] = asString(m["password"])
		if cc := asString(m["congestion_control"]); cc != "" {
			clash["congestion-controller"] = cc
		}
		if urm := asString(m["udp_relay_mode"]); urm != "" {
			clash["udp-relay-mode"] = urm
		}
	case "anytls":
		clash["password"] = asString(m["password"])
	case "wireguard":
		clash["private-key"] = asString(m["private_key"])
		clash["public-key"] = asString(m["peer_public_key"])
		if la, ok := m["local_address"].([]any); ok && len(la) > 0 {
			clash["ip"] = strings.Split(asString(la[0]), "/")[0]
		}
	}

	// TLS / Reality
	if tlsMap, ok := m["tls"].(map[string]any); ok && asBool(tlsMap["enabled"]) {
		clash["tls"] = true
		if sni := asString(tlsMap["server_name"]); sni != "" {
			if proto == "trojan" || proto == "hysteria2" || proto == "tuic" || proto == "anytls" {
				clash["sni"] = sni
			} else {
				clash["servername"] = sni
			}
		}
		if asBool(tlsMap["insecure"]) {
			clash["skip-cert-verify"] = true
		}
		if alpn, ok := tlsMap["alpn"].([]any); ok && len(alpn) > 0 {
			clash["alpn"] = alpn
		}
		if utls, ok := tlsMap["utls"].(map[string]any); ok && asBool(utls["enabled"]) {
			if fp := asString(utls["fingerprint"]); fp != "" {
				clash["client-fingerprint"] = fp
			}
		}
		if reality, ok := tlsMap["reality"].(map[string]any); ok && asBool(reality["enabled"]) {
			ro := map[string]any{}
			if pbk := asString(reality["public_key"]); pbk != "" {
				ro["public-key"] = pbk
			}
			if sid := asString(reality["short_id"]); sid != "" {
				ro["short-id"] = sid
			}
			clash["reality-opts"] = ro
		}
	}

	// Transport (ws / grpc / http / httpupgrade)
	if tr, ok := m["transport"].(map[string]any); ok {
		trType := strings.ToLower(asString(tr["type"]))
		switch trType {
		case "ws":
			clash["network"] = "ws"
			wsOpts := map[string]any{}
			if p := asString(tr["path"]); p != "" {
				wsOpts["path"] = p
			}
			if h, ok := tr["headers"].(map[string]any); ok && len(h) > 0 {
				wsOpts["headers"] = h
			}
			clash["ws-opts"] = wsOpts
		case "grpc":
			clash["network"] = "grpc"
			grpcOpts := map[string]any{}
			if sn := asString(tr["service_name"]); sn != "" {
				grpcOpts["grpc-service-name"] = sn
			}
			clash["grpc-opts"] = grpcOpts
		case "http", "h2":
			clash["network"] = "h2"
			h2Opts := map[string]any{}
			if p := asString(tr["path"]); p != "" {
				h2Opts["path"] = p
			}
			if hosts, ok := tr["host"].([]any); ok && len(hosts) > 0 {
				h2Opts["host"] = hosts
			}
			clash["h2-opts"] = h2Opts
		case "httpupgrade":
			clash["network"] = "ws"
			wsOpts := map[string]any{"v2ray-http-upgrade": true}
			if p := asString(tr["path"]); p != "" {
				wsOpts["path"] = p
			}
			if h := asString(tr["host"]); h != "" {
				wsOpts["headers"] = map[string]any{"Host": h}
			}
			clash["ws-opts"] = wsOpts
		}
	}

	return parsedProxyNode{
		Name:         name,
		Protocol:     proto,
		Host:         host,
		Port:         port,
		NodeConfig:   clash,
		SourceFormat: "singbox_json",
		NeedsCore:    true,
	}, true
}

// =========================================================================
// Share Link URI Parsers (vless, vmess, trojan, ss, ssr, hy2, hysteria, tuic, anytls, wireguard, socks)
// =========================================================================

func parseShareLinkURI(line string) (parsedProxyNode, bool) {
	s := strings.TrimSpace(line)
	idx := strings.Index(s, "://")
	if idx <= 0 {
		return parsedProxyNode{}, false
	}
	scheme := strings.ToLower(s[:idx])
	switch scheme {
	case "vless":
		return parseVLESSURI(s)
	case "vmess":
		return parseVMessURI(s)
	case "trojan":
		return parseTrojanURI(s)
	case "ss":
		return parseShadowsocksURI(s)
	case "ssr":
		return parseShadowsocksRURI(s)
	case "hy2", "hysteria2":
		return parseHysteria2URI(s)
	case "hysteria", "hy":
		return parseHysteria1URI(s)
	case "tuic":
		return parseTUICURI(s)
	case "anytls":
		return parseAnyTLSURI(s)
	case "wireguard", "wg":
		return parseWireGuardURI(s)
	case "socks":
		return parseSocksShareURI(s)
	default:
		return parsedProxyNode{}, false
	}
}

func parseVLESSURI(raw string) (parsedProxyNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return parsedProxyNode{}, false
	}
	uuid := strings.TrimSpace(u.User.Username())
	port, err := strconv.Atoi(u.Port())
	if uuid == "" || err != nil || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	q := u.Query()
	name := cleanNodeName(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("VLESS-%s:%d", u.Hostname(), port)
	}
	clash := map[string]any{
		"name":   name,
		"type":   "vless",
		"server": u.Hostname(),
		"port":   port,
		"uuid":   uuid,
		"udp":    true,
	}
	if flow := strings.TrimSpace(q.Get("flow")); flow != "" {
		clash["flow"] = flow
	}
	if enc := strings.TrimSpace(q.Get("encryption")); enc != "" && enc != "none" {
		clash["encryption"] = enc
	}
	sec := strings.ToLower(strings.TrimSpace(q.Get("security")))
	if sec == "tls" || sec == "reality" || sec == "xtls" {
		clash["tls"] = true
	}
	if sni := firstQueryVal(q, "sni", "servername", "peer"); sni != "" {
		clash["servername"] = sni
	}
	if fp := firstQueryVal(q, "fp", "fingerprint"); fp != "" {
		clash["client-fingerprint"] = fp
	}
	if alpn := strings.TrimSpace(q.Get("alpn")); alpn != "" {
		clash["alpn"] = splitCommaClean(alpn)
	}
	if isTruthyStr(firstQueryVal(q, "allowInsecure", "insecure", "skip-cert-verify")) {
		clash["skip-cert-verify"] = true
	}
	if sec == "reality" {
		ro := map[string]any{}
		if pbk := strings.TrimSpace(q.Get("pbk")); pbk != "" {
			ro["public-key"] = pbk
		}
		if sid := strings.TrimSpace(q.Get("sid")); sid != "" {
			ro["short-id"] = sid
		}
		if len(ro) > 0 {
			clash["reality-opts"] = ro
		}
	}
	applyURITransport(clash, q)

	return parsedProxyNode{
		Name:         name,
		Protocol:     "vless",
		Host:         u.Hostname(),
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

func parseVMessURI(raw string) (parsedProxyNode, bool) {
	body := strings.TrimPrefix(raw, "vmess://")
	// Standard V2RayN Base64 JSON format: vmess://eyJ2IjoiMiIs...
	if !strings.Contains(body, "@") {
		dec, err := decodeFlexibleBase64(body)
		if err != nil {
			return parsedProxyNode{}, false
		}
		var m map[string]any
		if err := json.Unmarshal(dec, &m); err != nil {
			return parsedProxyNode{}, false
		}
		host := strings.TrimSpace(asString(m["add"]))
		port := asInt(m["port"])
		uuid := strings.TrimSpace(asString(m["id"]))
		if host == "" || port < 1 || port > 65535 || uuid == "" {
			return parsedProxyNode{}, false
		}
		name := cleanNodeName(asString(m["ps"]))
		if name == "" {
			name = fmt.Sprintf("VMESS-%s:%d", host, port)
		}
		cipher := strings.TrimSpace(asString(m["scy"]))
		if cipher == "" {
			cipher = "auto"
		}
		clash := map[string]any{
			"name":    name,
			"type":    "vmess",
			"server":  host,
			"port":    port,
			"uuid":    uuid,
			"alterId": asInt(m["aid"]),
			"cipher":  cipher,
			"udp":     true,
		}
		if strings.EqualFold(asString(m["tls"]), "tls") || asBool(m["tls"]) {
			clash["tls"] = true
		}
		if sni := firstNonEmptyStr(m, "sni", "host"); sni != "" && asBool(clash["tls"]) {
			clash["servername"] = sni
		}
		if fp := asString(m["fp"]); fp != "" {
			clash["client-fingerprint"] = fp
		}
		if alpn := asString(m["alpn"]); alpn != "" {
			clash["alpn"] = splitCommaClean(alpn)
		}
		if asBool(m["skip-cert-verify"]) || asBool(m["allowInsecure"]) {
			clash["skip-cert-verify"] = true
		}
		netw := strings.ToLower(strings.TrimSpace(asString(m["net"])))
		path := asString(m["path"])
		hHeader := asString(m["host"])
		switch netw {
		case "ws":
			clash["network"] = "ws"
			wsOpts := map[string]any{}
			if path != "" {
				wsOpts["path"] = path
			}
			if hHeader != "" {
				wsOpts["headers"] = map[string]any{"Host": hHeader}
			}
			clash["ws-opts"] = wsOpts
		case "grpc":
			clash["network"] = "grpc"
			grpcOpts := map[string]any{}
			if path != "" {
				grpcOpts["grpc-service-name"] = path
			}
			clash["grpc-opts"] = grpcOpts
		case "h2":
			clash["network"] = "h2"
			h2Opts := map[string]any{}
			if path != "" {
				h2Opts["path"] = path
			}
			if hHeader != "" {
				h2Opts["host"] = splitCommaClean(hHeader)
			}
			clash["h2-opts"] = h2Opts
		case "http":
			clash["network"] = "http"
			httpOpts := map[string]any{}
			if path != "" {
				httpOpts["path"] = []string{path}
			}
			if hHeader != "" {
				httpOpts["headers"] = map[string]any{"Host": splitCommaClean(hHeader)}
			}
			clash["http-opts"] = httpOpts
		}
		return parsedProxyNode{
			Name:         name,
			Protocol:     "vmess",
			Host:         host,
			Port:         port,
			NodeConfig:   clash,
			RawURI:       raw,
			SourceFormat: "share_links",
			NeedsCore:    true,
		}, true
	}

	// Shadowrocket / URI style: vmess://method:uuid@host:port?remarks=...#name
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return parsedProxyNode{}, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	uuid := u.User.Username()
	cipher := "auto"
	if pw, ok := u.User.Password(); ok && pw != "" {
		cipher = uuid
		uuid = pw
	}
	q := u.Query()
	name := cleanNodeName(u.Fragment)
	if name == "" {
		name = cleanNodeName(q.Get("remarks"))
	}
	if name == "" {
		name = fmt.Sprintf("VMESS-%s:%d", u.Hostname(), port)
	}
	clash := map[string]any{
		"name":    name,
		"type":    "vmess",
		"server":  u.Hostname(),
		"port":    port,
		"uuid":    uuid,
		"alterId": asInt(q.Get("alterId")),
		"cipher":  cipher,
		"udp":     true,
	}
	if isTruthyStr(q.Get("tls")) || strings.EqualFold(q.Get("security"), "tls") {
		clash["tls"] = true
	}
	if sni := firstQueryVal(q, "sni", "peer", "obfsParam"); sni != "" {
		clash["servername"] = sni
	}
	applyURITransport(clash, q)
	return parsedProxyNode{
		Name:         name,
		Protocol:     "vmess",
		Host:         u.Hostname(),
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

func parseTrojanURI(raw string) (parsedProxyNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return parsedProxyNode{}, false
	}
	password := u.User.Username()
	if pw, ok := u.User.Password(); ok && pw != "" {
		password = password + ":" + pw
	}
	port, err := strconv.Atoi(u.Port())
	if password == "" || err != nil || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	q := u.Query()
	name := cleanNodeName(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("TROJAN-%s:%d", u.Hostname(), port)
	}
	clash := map[string]any{
		"name":     name,
		"type":     "trojan",
		"server":   u.Hostname(),
		"port":     port,
		"password": password,
		"udp":      true,
	}
	if sni := firstQueryVal(q, "sni", "peer", "servername"); sni != "" {
		clash["sni"] = sni
	}
	if fp := firstQueryVal(q, "fp", "fingerprint"); fp != "" {
		clash["client-fingerprint"] = fp
	}
	if alpn := strings.TrimSpace(q.Get("alpn")); alpn != "" {
		clash["alpn"] = splitCommaClean(alpn)
	}
	if isTruthyStr(firstQueryVal(q, "allowInsecure", "insecure", "skip-cert-verify")) {
		clash["skip-cert-verify"] = true
	}
	if strings.EqualFold(q.Get("security"), "reality") {
		ro := map[string]any{}
		if pbk := strings.TrimSpace(q.Get("pbk")); pbk != "" {
			ro["public-key"] = pbk
		}
		if sid := strings.TrimSpace(q.Get("sid")); sid != "" {
			ro["short-id"] = sid
		}
		if len(ro) > 0 {
			clash["reality-opts"] = ro
		}
	}
	applyURITransport(clash, q)
	return parsedProxyNode{
		Name:         name,
		Protocol:     "trojan",
		Host:         u.Hostname(),
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

func parseShadowsocksURI(raw string) (parsedProxyNode, bool) {
	body := strings.TrimPrefix(raw, "ss://")
	name := ""
	if hashIdx := strings.Index(body, "#"); hashIdx >= 0 {
		name = cleanNodeName(body[hashIdx+1:])
		body = body[:hashIdx]
	}
	rawQuery := ""
	if qIdx := strings.Index(body, "?"); qIdx >= 0 {
		rawQuery = body[qIdx+1:]
		body = body[:qIdx]
	}
	var method, password, host string
	var port int

	if atIdx := strings.LastIndex(body, "@"); atIdx >= 0 {
		// SIP002: base64(method:password)@host:port OR plain method:password@host:port
		userPart := body[:atIdx]
		hostPort := body[atIdx+1:]
		h, p, ok := splitHostPortFlexible(hostPort)
		if !ok {
			return parsedProxyNode{}, false
		}
		host, port = h, p
		if unesc, err := url.QueryUnescape(userPart); err == nil {
			userPart = unesc
		}
		if strings.Contains(userPart, ":") {
			method, password, _ = strings.Cut(userPart, ":")
		} else if dec, err := decodeFlexibleBase64(userPart); err == nil {
			method, password, _ = strings.Cut(string(dec), ":")
		}
	} else {
		// Legacy: ss://base64(method:password@host:port)
		dec, err := decodeFlexibleBase64(body)
		if err != nil {
			return parsedProxyNode{}, false
		}
		decoded := string(dec)
		atIdx := strings.LastIndex(decoded, "@")
		if atIdx < 0 {
			return parsedProxyNode{}, false
		}
		method, password, _ = strings.Cut(decoded[:atIdx], ":")
		h, p, ok := splitHostPortFlexible(decoded[atIdx+1:])
		if !ok {
			return parsedProxyNode{}, false
		}
		host, port = h, p
	}
	method = strings.TrimSpace(method)
	if method == "" || host == "" || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	if name == "" {
		name = fmt.Sprintf("SS-%s:%d", host, port)
	}
	clash := map[string]any{
		"name":     name,
		"type":     "ss",
		"server":   host,
		"port":     port,
		"cipher":   method,
		"password": password,
		"udp":      true,
	}
	if rawQuery != "" {
		if q, err := url.ParseQuery(rawQuery); err == nil {
			if pluginRaw := strings.TrimSpace(q.Get("plugin")); pluginRaw != "" {
				parts := strings.Split(pluginRaw, ";")
				pName := strings.TrimSpace(parts[0])
				if pName == "obfs-local" || pName == "simple-obfs" {
					pName = "obfs"
				}
				clash["plugin"] = pName
				pOpts := map[string]any{}
				for _, kv := range parts[1:] {
					k, v, ok := strings.Cut(kv, "=")
					if !ok {
						if kv == "tls" {
							pOpts["tls"] = true
						}
						continue
					}
					k = strings.TrimSpace(k)
					v = strings.TrimSpace(v)
					switch k {
					case "obfs":
						pOpts["mode"] = v
					case "obfs-host":
						pOpts["host"] = v
					default:
						pOpts[k] = v
					}
				}
				if len(pOpts) > 0 {
					clash["plugin-opts"] = pOpts
				}
			}
		}
	}
	return parsedProxyNode{
		Name:         name,
		Protocol:     "ss",
		Host:         host,
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

func parseShadowsocksRURI(raw string) (parsedProxyNode, bool) {
	body := strings.TrimPrefix(raw, "ssr://")
	dec, err := decodeFlexibleBase64(body)
	if err != nil {
		return parsedProxyNode{}, false
	}
	mainPart, queryPart, _ := strings.Cut(string(dec), "/?")
	fields := strings.Split(mainPart, ":")
	if len(fields) < 6 {
		return parsedProxyNode{}, false
	}
	port, err := strconv.Atoi(fields[1])
	if err != nil || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	host := fields[0]
	protocol := fields[2]
	cipher := fields[3]
	obfs := fields[4]
	pwBytes, err := decodeFlexibleBase64(fields[5])
	if err != nil {
		return parsedProxyNode{}, false
	}
	password := string(pwBytes)
	name := fmt.Sprintf("SSR-%s:%d", host, port)
	clash := map[string]any{
		"name":     name,
		"type":     "ssr",
		"server":   host,
		"port":     port,
		"cipher":   cipher,
		"password": password,
		"protocol": protocol,
		"obfs":     obfs,
		"udp":      true,
	}
	if queryPart != "" {
		if q, err := url.ParseQuery(queryPart); err == nil {
			if rem := q.Get("remarks"); rem != "" {
				if rb, err := decodeFlexibleBase64(rem); err == nil && len(rb) > 0 {
					name = cleanNodeName(string(rb))
					clash["name"] = name
				}
			}
			if op := q.Get("obfsparam"); op != "" {
				if b, err := decodeFlexibleBase64(op); err == nil {
					clash["obfs-param"] = string(b)
				}
			}
			if pp := q.Get("protoparam"); pp != "" {
				if b, err := decodeFlexibleBase64(pp); err == nil {
					clash["protocol-param"] = string(b)
				}
			}
		}
	}
	return parsedProxyNode{
		Name:         name,
		Protocol:     "ssr",
		Host:         host,
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

func parseHysteria2URI(raw string) (parsedProxyNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return parsedProxyNode{}, false
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	password := ""
	if u.User != nil {
		password = u.User.Username()
		if pw, ok := u.User.Password(); ok && pw != "" {
			password = password + ":" + pw
		}
	}
	q := u.Query()
	if password == "" {
		password = q.Get("auth")
	}
	name := cleanNodeName(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("HY2-%s:%d", u.Hostname(), port)
	}
	clash := map[string]any{
		"name":     name,
		"type":     "hysteria2",
		"server":   u.Hostname(),
		"port":     port,
		"password": password,
	}
	if sni := firstQueryVal(q, "sni", "peer"); sni != "" {
		clash["sni"] = sni
	}
	if obfs := strings.TrimSpace(q.Get("obfs")); obfs != "" && obfs != "none" {
		clash["obfs"] = obfs
		if op := strings.TrimSpace(q.Get("obfs-password")); op != "" {
			clash["obfs-password"] = op
		}
	}
	if isTruthyStr(firstQueryVal(q, "insecure", "allowInsecure", "skip-cert-verify")) {
		clash["skip-cert-verify"] = true
	}
	if alpn := strings.TrimSpace(q.Get("alpn")); alpn != "" {
		clash["alpn"] = splitCommaClean(alpn)
	}
	if ports := firstQueryVal(q, "mport", "ports"); ports != "" {
		clash["ports"] = ports
	}
	if pin := firstQueryVal(q, "pinSHA256", "fingerprint"); pin != "" {
		clash["fingerprint"] = pin
	}
	return parsedProxyNode{
		Name:         name,
		Protocol:     "hysteria2",
		Host:         u.Hostname(),
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

func parseHysteria1URI(raw string) (parsedProxyNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return parsedProxyNode{}, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	q := u.Query()
	name := cleanNodeName(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("HY-%s:%d", u.Hostname(), port)
	}
	up := firstQueryVal(q, "upmbps", "up")
	if up == "" {
		up = "50"
	}
	down := firstQueryVal(q, "downmbps", "down")
	if down == "" {
		down = "100"
	}
	clash := map[string]any{
		"name":     name,
		"type":     "hysteria",
		"server":   u.Hostname(),
		"port":     port,
		"auth-str": firstQueryVal(q, "auth", "auth_str"),
		"up":       up,
		"down":     down,
		"protocol": firstQueryVal(q, "protocol"),
	}
	if clash["protocol"] == "" {
		clash["protocol"] = "udp"
	}
	if sni := firstQueryVal(q, "peer", "sni"); sni != "" {
		clash["sni"] = sni
	}
	if obfs := strings.TrimSpace(q.Get("obfsParam")); obfs != "" {
		clash["obfs"] = obfs
	}
	if alpn := strings.TrimSpace(q.Get("alpn")); alpn != "" {
		clash["alpn"] = splitCommaClean(alpn)
	}
	if isTruthyStr(firstQueryVal(q, "insecure", "allowInsecure")) {
		clash["skip-cert-verify"] = true
	}
	return parsedProxyNode{
		Name:         name,
		Protocol:     "hysteria",
		Host:         u.Hostname(),
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

func parseTUICURI(raw string) (parsedProxyNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return parsedProxyNode{}, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	uuid := u.User.Username()
	password, _ := u.User.Password()
	q := u.Query()
	name := cleanNodeName(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("TUIC-%s:%d", u.Hostname(), port)
	}
	clash := map[string]any{
		"name":     name,
		"type":     "tuic",
		"server":   u.Hostname(),
		"port":     port,
		"uuid":     uuid,
		"password": password,
	}
	if sni := firstQueryVal(q, "sni", "peer"); sni != "" {
		clash["sni"] = sni
	}
	if cc := firstQueryVal(q, "congestion_control", "congestion-controller"); cc != "" {
		clash["congestion-controller"] = cc
	}
	if urm := firstQueryVal(q, "udp_relay_mode", "udp-relay-mode"); urm != "" {
		clash["udp-relay-mode"] = urm
	}
	if alpn := strings.TrimSpace(q.Get("alpn")); alpn != "" {
		clash["alpn"] = splitCommaClean(alpn)
	}
	if isTruthyStr(firstQueryVal(q, "allow_insecure", "insecure", "allowInsecure")) {
		clash["skip-cert-verify"] = true
	}
	if isTruthyStr(q.Get("disable_sni")) {
		clash["disable-sni"] = true
	}
	return parsedProxyNode{
		Name:         name,
		Protocol:     "tuic",
		Host:         u.Hostname(),
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

func parseAnyTLSURI(raw string) (parsedProxyNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return parsedProxyNode{}, false
	}
	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	password := u.User.Username()
	if pw, ok := u.User.Password(); ok && pw != "" {
		password = password + ":" + pw
	}
	q := u.Query()
	name := cleanNodeName(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("ANYTLS-%s:%d", u.Hostname(), port)
	}
	clash := map[string]any{
		"name":     name,
		"type":     "anytls",
		"server":   u.Hostname(),
		"port":     port,
		"password": password,
		"udp":      true,
	}
	if sni := firstQueryVal(q, "sni", "peer"); sni != "" {
		clash["sni"] = sni
	}
	if fp := firstQueryVal(q, "fp", "fingerprint"); fp != "" {
		clash["client-fingerprint"] = fp
	}
	if alpn := strings.TrimSpace(q.Get("alpn")); alpn != "" {
		clash["alpn"] = splitCommaClean(alpn)
	}
	if isTruthyStr(firstQueryVal(q, "insecure", "allowInsecure")) {
		clash["skip-cert-verify"] = true
	}
	return parsedProxyNode{
		Name:         name,
		Protocol:     "anytls",
		Host:         u.Hostname(),
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

func parseWireGuardURI(raw string) (parsedProxyNode, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User == nil {
		return parsedProxyNode{}, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return parsedProxyNode{}, false
	}
	privKey, _ := url.QueryUnescape(u.User.Username())
	q := u.Query()
	name := cleanNodeName(u.Fragment)
	if name == "" {
		name = fmt.Sprintf("WG-%s:%d", u.Hostname(), port)
	}
	clash := map[string]any{
		"name":        name,
		"type":        "wireguard",
		"server":      u.Hostname(),
		"port":        port,
		"private-key": privKey,
		"public-key":  firstQueryVal(q, "publickey", "public-key", "pbk"),
		"udp":         true,
	}
	if addr := strings.TrimSpace(q.Get("address")); addr != "" {
		for _, a := range strings.Split(addr, ",") {
			ip := strings.Split(strings.TrimSpace(a), "/")[0]
			if strings.Contains(ip, ":") {
				clash["ipv6"] = ip
			} else if ip != "" {
				clash["ip"] = ip
			}
		}
	}
	if mtu := asInt(q.Get("mtu")); mtu > 0 {
		clash["mtu"] = mtu
	}
	return parsedProxyNode{
		Name:         name,
		Protocol:     "wireguard",
		Host:         u.Hostname(),
		Port:         port,
		NodeConfig:   clash,
		RawURI:       raw,
		SourceFormat: "share_links",
		NeedsCore:    true,
	}, true
}

// parseSocksShareURI parses socks:// links including Shadowrocket/V2RayN base64-userinfo form:
// socks://BASE64(user:pass)@host:port#name OR socks://user:pass@host:port#name OR socks://host:port#name
func parseSocksShareURI(raw string) (parsedProxyNode, bool) {
	body := strings.TrimPrefix(raw, "socks://")
	name := ""
	if hashIdx := strings.Index(body, "#"); hashIdx >= 0 {
		name = cleanNodeName(body[hashIdx+1:])
		body = body[:hashIdx]
	}
	if qIdx := strings.Index(body, "?"); qIdx >= 0 {
		body = body[:qIdx]
	}
	var user, pass, host string
	var port int
	if atIdx := strings.LastIndex(body, "@"); atIdx >= 0 {
		authPart := body[:atIdx]
		hostPort := body[atIdx+1:]
		h, p, ok := splitHostPortFlexible(hostPort)
		if !ok {
			return parsedProxyNode{}, false
		}
		host, port = h, p
		if strings.Contains(authPart, ":") {
			user, pass, _ = strings.Cut(authPart, ":")
			if u2, err := url.QueryUnescape(user); err == nil {
				user = u2
			}
			if p2, err := url.QueryUnescape(pass); err == nil {
				pass = p2
			}
		} else if dec, err := decodeFlexibleBase64(authPart); err == nil && strings.Contains(string(dec), ":") {
			user, pass, _ = strings.Cut(string(dec), ":")
		} else {
			user = authPart
		}
	} else {
		h, p, ok := splitHostPortFlexible(body)
		if !ok {
			return parsedProxyNode{}, false
		}
		host, port = h, p
	}
	if name == "" {
		name = fmt.Sprintf("SOCKS5-%s:%d", host, port)
	}
	return parsedProxyNode{
		Name:         name,
		Protocol:     "socks5",
		Host:         host,
		Port:         port,
		Username:     user,
		Password:     pass,
		RawURI:       raw,
		SourceFormat: "share_links",
	}, true
}

func applyURITransport(clash map[string]any, q url.Values) {
	netw := strings.ToLower(strings.TrimSpace(firstQueryVal(q, "type", "net", "network")))
	switch netw {
	case "ws", "websocket":
		clash["network"] = "ws"
		wsOpts := map[string]any{}
		if p := strings.TrimSpace(q.Get("path")); p != "" {
			wsOpts["path"] = p
		}
		if h := strings.TrimSpace(q.Get("host")); h != "" {
			wsOpts["headers"] = map[string]any{"Host": h}
		}
		if len(wsOpts) > 0 {
			clash["ws-opts"] = wsOpts
		}
	case "httpupgrade":
		clash["network"] = "ws"
		wsOpts := map[string]any{"v2ray-http-upgrade": true}
		if p := strings.TrimSpace(q.Get("path")); p != "" {
			wsOpts["path"] = p
		}
		if h := strings.TrimSpace(q.Get("host")); h != "" {
			wsOpts["headers"] = map[string]any{"Host": h}
		}
		clash["ws-opts"] = wsOpts
	case "grpc":
		clash["network"] = "grpc"
		grpcOpts := map[string]any{}
		if sn := firstQueryVal(q, "serviceName", "service-name", "path"); sn != "" {
			grpcOpts["grpc-service-name"] = sn
		}
		if len(grpcOpts) > 0 {
			clash["grpc-opts"] = grpcOpts
		}
	case "h2":
		clash["network"] = "h2"
		h2Opts := map[string]any{}
		if p := strings.TrimSpace(q.Get("path")); p != "" {
			h2Opts["path"] = p
		}
		if h := strings.TrimSpace(q.Get("host")); h != "" {
			h2Opts["host"] = splitCommaClean(h)
		}
		if len(h2Opts) > 0 {
			clash["h2-opts"] = h2Opts
		}
	case "http":
		clash["network"] = "http"
		httpOpts := map[string]any{}
		if p := strings.TrimSpace(q.Get("path")); p != "" {
			httpOpts["path"] = []string{p}
		}
		if h := strings.TrimSpace(q.Get("host")); h != "" {
			httpOpts["headers"] = map[string]any{"Host": splitCommaClean(h)}
		}
		if len(httpOpts) > 0 {
			clash["http-opts"] = httpOpts
		}
	}
}

// =========================================================================
// Quantumult X line parser (e.g. `http=1.2.3.4:8080, username=u, password=p, tag=US1`)
// =========================================================================

func parseQuantumultXLine(line string) (parsedProxyNode, bool) {
	eq := strings.Index(line, "=")
	if eq <= 0 {
		return parsedProxyNode{}, false
	}
	lhs := strings.ToLower(strings.TrimSpace(line[:eq]))
	proto := ""
	switch lhs {
	case "http", "https", "socks5":
		proto = lhs
	case "shadowsocks":
		proto = "ss"
	case "trojan":
		proto = "trojan"
	case "vmess":
		proto = "vmess"
	default:
		return parsedProxyNode{}, false
	}
	parts := strings.Split(line[eq+1:], ",")
	if len(parts) == 0 {
		return parsedProxyNode{}, false
	}
	host, port, ok := splitHostPortFlexible(strings.TrimSpace(parts[0]))
	if !ok {
		return parsedProxyNode{}, false
	}
	kv := map[string]string{}
	for _, p := range parts[1:] {
		k, v, found := strings.Cut(strings.TrimSpace(p), "=")
		if found {
			kv[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	name := kv["tag"]
	if name == "" {
		name = fmt.Sprintf("%s-%s:%d", strings.ToUpper(proto), host, port)
	}
	if isDirectDialProxyProtocol(proto) {
		if proto == "http" && isTruthyStr(kv["over-tls"]) {
			proto = "https"
		}
		return parsedProxyNode{
			Name:         name,
			Protocol:     proto,
			Host:         host,
			Port:         port,
			Username:     kv["username"],
			Password:     kv["password"],
			SourceFormat: "quantumultx",
		}, true
	}
	clash := map[string]any{
		"name":   name,
		"type":   proto,
		"server": host,
		"port":   port,
		"udp":    true,
	}
	switch proto {
	case "ss":
		clash["cipher"] = kv["method"]
		clash["password"] = kv["password"]
	case "trojan":
		clash["password"] = kv["password"]
		if sni := kv["tls-host"]; sni != "" {
			clash["sni"] = sni
		}
	case "vmess":
		clash["uuid"] = kv["password"]
		cipher := kv["method"]
		if cipher == "" || cipher == "none" {
			cipher = "auto"
		}
		clash["cipher"] = cipher
		clash["alterId"] = 0
		if kv["obfs"] == "wss" || kv["obfs"] == "over-tls" {
			clash["tls"] = true
		}
	}
	return parsedProxyNode{
		Name:         name,
		Protocol:     proto,
		Host:         host,
		Port:         port,
		NodeConfig:   clash,
		SourceFormat: "quantumultx",
		NeedsCore:    true,
	}, true
}

// =========================================================================
// Flexible Residential / Static ISP HTTP & SOCKS5 Proxy Line Parser
// Handles:
//   - http://host:port
//   - http://user:pass@host:port#节点名 (even with unescaped @ / : in password!)
//   - socks5://host:port:user:pass / http://host:port:user:pass
//   - user:pass@host:port
//   - host:port:user:pass  AND  user:pass:host:port
//   - host:port
//   - [ipv6]:port  AND  [ipv6]:port:user:pass
//   - host:port|user|pass  /  host|port|user|pass
//   - host:port,user,pass  /  host,port,user,pass
//   - host:port;user;pass  /  host:port user pass  /  host:port\tuser\tpass
//   - socks5 1.2.3.4 1080 user pass
//   - 备注名|socks5://...  OR  备注名 1.2.3.4:1080:user:pass
// =========================================================================

var leadingIndexRe = regexp.MustCompile(`^\s*(?:\d+[\.\)、]|[-•*])\s+`)

func parseFlexibleProxyLine(line, defaultProto string) (parsedProxyNode, bool) {
	defaultProto = normalizeDefaultProxyProtocol(defaultProto)
	s := strings.TrimSpace(line)
	if s == "" {
		return parsedProxyNode{}, false
	}
	s = leadingIndexRe.ReplaceAllString(s, "")
	s = strings.TrimSpace(s)

	// Extract trailing #remark (only when not inside password or after valid host:port)
	name := ""
	if hashIdx := strings.LastIndex(s, "#"); hashIdx > 0 {
		candidateLeft := strings.TrimSpace(s[:hashIdx])
		candidateRight := strings.TrimSpace(s[hashIdx+1:])
		// Treat as remark if left side already looks like a host:port or URL
		if strings.Contains(candidateLeft, ":") && candidateRight != "" {
			s = candidateLeft
			name = cleanNodeName(candidateRight)
		}
	}

	// Check if there is a leading label before a share/proxy URI, e.g. `日本节点1 http://1.2.3.4:8080` or `US1|socks5://...`
	if idx := strings.Index(s, "://"); idx > 0 {
		schemeStart := idx - 1
		for schemeStart >= 0 && ((s[schemeStart] >= 'a' && s[schemeStart] <= 'z') || (s[schemeStart] >= 'A' && s[schemeStart] <= 'Z') || (s[schemeStart] >= '0' && s[schemeStart] <= '9') || s[schemeStart] == '+' || s[schemeStart] == '-' || s[schemeStart] == '.') {
			schemeStart--
		}
		schemeStart++
		if schemeStart > 0 {
			prefix := strings.TrimSpace(strings.TrimRight(s[:schemeStart], "|:;, \t-"))
			uriPart := strings.TrimSpace(s[schemeStart:])
			if node, ok := parseShareLinkURI(uriPart); ok {
				if prefix != "" && (node.Name == "" || strings.HasPrefix(node.Name, strings.ToUpper(node.Protocol)+"-")) {
					node.Name = cleanNodeName(prefix)
				}
				return node, true
			}
			if name == "" && prefix != "" {
				name = cleanNodeName(prefix)
			}
			s = uriPart
		}
	}

	// 1. Standard or tolerant scheme://... (http / https / socks5 / socks5h / socks)
	if idx := strings.Index(s, "://"); idx > 0 {
		proto := normalizeProxyProtocolAlias(s[:idx])
		if !isDirectDialProxyProtocol(proto) {
			return parsedProxyNode{}, false
		}
		rest := strings.TrimSpace(s[idx+3:])
		// Strip trailing slash
		rest = strings.TrimRight(rest, "/")
		if node, ok := parseProxyBodyWithoutScheme(rest, proto); ok {
			if name != "" {
				node.Name = name
			}
			node.RawURI = line
			return node, true
		}
		return parsedProxyNode{}, false
	}

	// 2. Whitespace / pipe / comma / semicolon delimited formats
	for _, sep := range []string{"|", "\t", ",", ";"} {
		if strings.Contains(s, sep) {
			parts := splitAndTrim(s, sep)
			if node, ok := parseDelimitedProxyFields(parts, defaultProto, name); ok {
				return node, true
			}
		}
	}
	if fields := strings.Fields(s); len(fields) >= 2 {
		if node, ok := parseDelimitedProxyFields(fields, defaultProto, name); ok {
			return node, true
		}
	}

	// 3. Direct body without scheme: user:pass@host:port, host:port:user:pass, user:pass:host:port, host:port
	if node, ok := parseProxyBodyWithoutScheme(s, defaultProto); ok {
		if name != "" {
			node.Name = name
		}
		return node, true
	}

	return parsedProxyNode{}, false
}

func parseDelimitedProxyFields(fields []string, defaultProto, name string) (parsedProxyNode, bool) {
	if len(fields) == 0 {
		return parsedProxyNode{}, false
	}
	proto := defaultProto
	idx := 0

	// Optional leading protocol token: e.g. `socks5 1.2.3.4 1080 user pass`
	if p := normalizeProxyProtocolAlias(fields[0]); isDirectDialProxyProtocol(p) && len(fields) >= 2 {
		proto = p
		idx = 1
	}

	rem := fields[idx:]
	if len(rem) == 0 {
		return parsedProxyNode{}, false
	}

	// Pattern A: First token is already `host:port` (or `user:pass@host:port` or `host:port:user:pass`)
	// e.g. `1.2.3.4:1080 | user | pass` or `1.2.3.4:1080 | user:pass` or `1.2.3.4:1080:u:p | 日本节点`
	if node, ok := parseProxyBodyWithoutScheme(rem[0], proto); ok {
		if len(rem) == 2 {
			if node.Username == "" && strings.Contains(rem[1], ":") {
				u, p, _ := strings.Cut(rem[1], ":")
				node.Username = strings.TrimSpace(u)
				node.Password = p
			} else if name == "" {
				name = cleanNodeName(rem[1])
			}
		} else if len(rem) >= 3 && node.Username == "" {
			node.Username = rem[1]
			node.Password = rem[2]
			if len(rem) >= 4 && name == "" {
				name = cleanNodeName(rem[3])
			}
		}
		if name != "" {
			node.Name = name
		}
		return node, true
	}

	// Pattern B: `host | port | [user] | [pass] | [remark]`
	if len(rem) >= 2 && isPlausibleHost(rem[0]) {
		if port, ok := parsePortNum(rem[1]); ok {
			node := parsedProxyNode{
				Name:     name,
				Protocol: proto,
				Host:     strings.TrimPrefix(strings.TrimSuffix(rem[0], "]"), "["),
				Port:     port,
			}
			if len(rem) >= 3 {
				if len(rem) == 3 && strings.Contains(rem[2], ":") {
					u, p, _ := strings.Cut(rem[2], ":")
					node.Username = u
					node.Password = p
				} else {
					node.Username = rem[2]
				}
			}
			if len(rem) >= 4 {
				node.Password = rem[3]
			}
			if len(rem) >= 5 && node.Name == "" {
				node.Name = cleanNodeName(rem[4])
			}
			return node, true
		}
	}

	// Pattern C: Leading remark/label token, e.g. `美国住宅1 | 1.2.3.4:1080:user:pass` or `US1 | 1.2.3.4 | 1080 | user | pass`
	if len(rem) >= 2 && !isPlausibleHost(rem[0]) {
		label := rem[0]
		if node, ok := parseDelimitedProxyFields(rem[1:], proto, label); ok {
			return node, true
		}
	}

	return parsedProxyNode{}, false
}

func parseProxyBodyWithoutScheme(body, proto string) (parsedProxyNode, bool) {
	s := strings.TrimSpace(body)
	if s == "" {
		return parsedProxyNode{}, false
	}
	// Strip path/query if someone pasted `http://host:port/`
	if slash := strings.Index(s, "/"); slash > 0 && !strings.Contains(s[:slash], "@") {
		s = s[:slash]
	}

	// Case 1: Contains `@` -> `user:pass@host:port` (split on LAST `@` so passwords containing `@` work!)
	if atIdx := strings.LastIndex(s, "@"); atIdx > 0 {
		authPart := s[:atIdx]
		hostPortPart := s[atIdx+1:]
		if slash := strings.Index(hostPortPart, "/"); slash > 0 {
			hostPortPart = hostPortPart[:slash]
		}
		if h, p, ok := splitHostPortFlexible(hostPortPart); ok {
			user, pass, _ := strings.Cut(authPart, ":")
			if u2, err := url.QueryUnescape(user); err == nil {
				user = u2
			}
			if p2, err := url.QueryUnescape(pass); err == nil {
				pass = p2
			}
			return parsedProxyNode{
				Protocol: proto,
				Host:     h,
				Port:     p,
				Username: user,
				Password: pass,
			}, true
		}
	}

	// Case 2: IPv6 bracketed `[ipv6]:port` or `[ipv6]:port:user:pass`
	if strings.HasPrefix(s, "[") {
		if closeIdx := strings.Index(s, "]"); closeIdx > 1 && closeIdx+1 < len(s) && s[closeIdx+1] == ':' {
			host := s[1:closeIdx]
			tail := s[closeIdx+2:]
			parts := strings.SplitN(tail, ":", 3)
			if port, ok := parsePortNum(parts[0]); ok {
				node := parsedProxyNode{Protocol: proto, Host: host, Port: port}
				if len(parts) >= 2 {
					node.Username = parts[1]
				}
				if len(parts) >= 3 {
					node.Password = parts[2]
				}
				return node, true
			}
		}
		return parsedProxyNode{}, false
	}

	// Case 3: Colon-separated forms:
	//   - host:port
	//   - host:port:user:pass  (also allows colons inside pass!)
	//   - user:pass:host:port
	colonParts := strings.Split(s, ":")
	switch len(colonParts) {
	case 2:
		if isPlausibleHost(colonParts[0]) {
			if port, ok := parsePortNum(colonParts[1]); ok {
				return parsedProxyNode{
					Protocol: proto,
					Host:     colonParts[0],
					Port:     port,
				}, true
			}
		}
	case 3:
		// host:port:user (password empty) or host:port:remark? Treat 3rd as username only if no spaces.
		if isPlausibleHost(colonParts[0]) {
			if port, ok := parsePortNum(colonParts[1]); ok {
				return parsedProxyNode{
					Protocol: proto,
					Host:     colonParts[0],
					Port:     port,
					Username: colonParts[2],
				}, true
			}
		}
	default:
		if len(colonParts) >= 4 {
			// Check `host:port:user:pass` first (most common residential IP format!)
			if isPlausibleHost(colonParts[0]) {
				if port, ok := parsePortNum(colonParts[1]); ok {
					return parsedProxyNode{
						Protocol: proto,
						Host:     colonParts[0],
						Port:     port,
						Username: colonParts[2],
						Password: strings.Join(colonParts[3:], ":"),
					}, true
				}
			}
			// Check `user:pass:host:port` (when last field is port and second-to-last is host!)
			n := len(colonParts)
			if isPlausibleHost(colonParts[n-2]) {
				if port, ok := parsePortNum(colonParts[n-1]); ok {
					return parsedProxyNode{
						Protocol: proto,
						Host:     colonParts[n-2],
						Port:     port,
						Username: colonParts[0],
						Password: strings.Join(colonParts[1:n-2], ":"),
					}, true
				}
			}
		}
	}
	return parsedProxyNode{}, false
}

func splitHostPortFlexible(s string) (string, int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", 0, false
	}
	h, pStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, false
	}
	port, ok := parsePortNum(pStr)
	if !ok || !isPlausibleHost(h) {
		return "", 0, false
	}
	return strings.TrimPrefix(strings.TrimSuffix(h, "]"), "["), port, true
}

func parsePortNum(s string) (int, bool) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func isPlausibleHost(raw string) bool {
	h := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(raw), "]"), "[")
	if h == "" || len(h) > 253 || strings.ContainsAny(h, " \t\r\n/@?#") {
		return false
	}
	if net.ParseIP(h) != nil {
		return true
	}
	low := strings.ToLower(h)
	if low == "localhost" || low == "host.docker.internal" || low == "gateway.docker.internal" {
		return true
	}
	if !strings.Contains(h, ".") || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	// Reject pure numbers like "12345"
	if _, err := strconv.Atoi(strings.ReplaceAll(h, ".", "")); err == nil {
		// Pure dotted decimals that failed net.ParseIP are invalid IPv4!
		return false
	}
	for _, r := range h {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// =========================================================================
// Helper utilities
// =========================================================================

func asString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		if x {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprint(x)
	}
}

func asInt(v any) int {
	if v == nil {
		return 0
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		n, _ := strconv.Atoi(strings.TrimSpace(fmt.Sprint(x)))
		return n
	}
}

func asBool(v any) bool {
	if v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case string:
		return isTruthyStr(x)
	default:
		return false
	}
}

func isTruthyStr(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func firstNonEmptyStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s := strings.TrimSpace(asString(v)); s != "" {
				return s
			}
		}
	}
	return ""
}

func firstValidPort(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if p := asInt(v); p >= 1 && p <= 65535 {
				return p
			}
		}
	}
	return 0
}

func firstQueryVal(q url.Values, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			return v
		}
	}
	return ""
}

func splitCommaClean(s string) []string {
	raw := strings.Split(s, ",")
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if t := strings.TrimSpace(item); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func splitAndTrim(s, sep string) []string {
	raw := strings.Split(s, sep)
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if t := strings.TrimSpace(item); t != "" {
			out = append(out, t)
		}
	}
	return out
}
