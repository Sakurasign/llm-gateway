package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// clashDNSContext carries DNS policies and static host mappings extracted from a Clash/Mihomo YAML subscription.
type clashDNSContext struct {
	NameserverPolicy     map[string][]string
	ProxyServerDNS       []string
	DefaultNameservers   []string
	Hosts                map[string]string
}

func extractClashDNSContext(doc map[string]any) clashDNSContext {
	ctx := clashDNSContext{
		NameserverPolicy: map[string][]string{},
		Hosts:            map[string]string{},
	}
	if len(doc) == 0 {
		return ctx
	}
	if hostsRaw, ok := doc["hosts"]; ok {
		if hm := toStringAnyMap(hostsRaw); hm != nil {
			for k, v := range hm {
				hostKey := strings.ToLower(strings.TrimSpace(k))
				if hostKey == "" {
					continue
				}
				for _, val := range toStringSlice(v) {
					ip := net.ParseIP(strings.TrimSpace(val))
					if ip != nil && ip.To4() != nil {
						ctx.Hosts[hostKey] = ip.To4().String()
						break
					}
				}
			}
		}
	}
	dnsMap := toStringAnyMap(doc["dns"])
	if dnsMap == nil {
		return ctx
	}
	ctx.ProxyServerDNS = cleanDNSServerList(toStringSlice(dnsMap["proxy-server-nameserver"]))
	ctx.DefaultNameservers = cleanDNSServerList(toStringSlice(dnsMap["default-nameserver"]))
	if np := toStringAnyMap(dnsMap["nameserver-policy"]); np != nil {
		for rawPattern, rawServers := range np {
			servers := cleanDNSServerList(toStringSlice(rawServers))
			if len(servers) == 0 {
				continue
			}
			for _, pat := range strings.Split(rawPattern, ",") {
				p := strings.TrimSpace(pat)
				if p == "" {
					continue
				}
				ctx.NameserverPolicy[p] = append(ctx.NameserverPolicy[p], servers...)
			}
		}
	}
	return ctx
}

func toStringAnyMap(v any) map[string]any {
	switch m := v.(type) {
	case map[string]any:
		return m
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, val := range m {
			out[fmt.Sprint(k)] = val
		}
		return out
	default:
		return nil
	}
}

func toStringSlice(v any) []string {
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil
		}
		return []string{strings.TrimSpace(x)}
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			if s := strings.TrimSpace(asString(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func cleanDNSServerList(list []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" || strings.EqualFold(s, "system") || strings.EqualFold(s, "dhcp://system") {
			continue
		}
		// Strip Clash egress tags like `#DIRECT` or `#PROXY`
		if idx := strings.Index(s, "#"); idx > 0 {
			s = strings.TrimSpace(s[:idx])
		}
		if s == "" {
			continue
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// matchClashNameserverPolicy returns all dedicated DNS servers matching a domain
// according to Clash/Mihomo's nameserver-policy rules, plus the matching patterns.
func (c clashDNSContext) matchDomain(domain string) (servers []string, matchedPatterns map[string][]string, staticHostIP string) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" || net.ParseIP(d) != nil {
		return nil, nil, ""
	}
	if ip, ok := c.Hosts[d]; ok && ip != "" {
		staticHostIP = ip
	}
	matchedPatterns = map[string][]string{}
	seen := map[string]struct{}{}
	addServers := func(pat string, list []string) {
		if pat != "" {
			matchedPatterns[pat] = list
		}
		for _, s := range list {
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				servers = append(servers, s)
			}
		}
	}
	for pat, list := range c.NameserverPolicy {
		if clashDomainPatternMatches(pat, d) {
			addServers(pat, list)
		}
	}
	if len(servers) == 0 && len(c.ProxyServerDNS) > 0 {
		addServers("", c.ProxyServerDNS)
	}
	return servers, matchedPatterns, staticHostIP
}

func clashDomainPatternMatches(rawPattern, domain string) bool {
	p := strings.ToLower(strings.TrimSpace(rawPattern))
	if p == "" || strings.HasPrefix(p, "geosite:") || strings.HasPrefix(p, "rule-set:") {
		return false
	}
	p = strings.TrimPrefix(p, "domain:")
	if strings.HasPrefix(p, "domain-suffix,") {
		p = "+." + strings.TrimPrefix(p, "domain-suffix,")
	} else if strings.HasPrefix(p, "domain,") {
		p = strings.TrimPrefix(p, "domain,")
	}
	p = strings.TrimSuffix(p, ".")
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "+.") {
		base := p[2:]
		return domain == base || strings.HasSuffix(domain, "."+base)
	}
	if strings.HasPrefix(p, "*.") {
		base := p[2:]
		if !strings.HasSuffix(domain, "."+base) {
			return false
		}
		prefix := strings.TrimSuffix(domain, "."+base)
		return prefix != "" && !strings.Contains(prefix, ".")
	}
	if strings.HasPrefix(p, ".") {
		base := p[1:]
		return strings.HasSuffix(domain, "."+base)
	}
	return domain == p
}

// resolveNodesDedicatedEntryIPs resolves entry IPv4 addresses for nodes that match
// dedicated DNS servers (from Clash nameserver-policy / proxy-server-nameserver / hosts),
// pinning the resolved IPv4 into node.EntryIP & node.NodeConfig metadata so Mihomo
// connects directly to the verified entry IP without falling back to broken VPS DNS.
func resolveNodesDedicatedEntryIPs(ctx context.Context, nodes []parsedProxyNode, dnsCtx clashDNSContext) []string {
	if len(nodes) == 0 {
		return nil
	}
	type domainTask struct {
		domain   string
		servers  []string
		patterns map[string][]string
		staticIP string
	}
	tasksByDomain := map[string]*domainTask{}
	nodeDomains := make([]string, len(nodes))

	for i := range nodes {
		host := strings.ToLower(strings.TrimSpace(nodes[i].Host))
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		servers, patterns, staticIP := dnsCtx.matchDomain(host)
		if staticIP == "" && len(servers) == 0 {
			continue
		}
		nodeDomains[i] = host
		if _, exists := tasksByDomain[host]; !exists {
			tasksByDomain[host] = &domainTask{
				domain:   host,
				servers:  servers,
				patterns: patterns,
				staticIP: staticIP,
			}
		}
	}
	if len(tasksByDomain) == 0 {
		return nil
	}

	type resolveResult struct {
		ip        string
		usedDNS   string
		errMsg    string
	}
	results := make(map[string]resolveResult, len(tasksByDomain))
	var mu sync.Mutex
	sem := make(chan struct{}, 12)
	var wg sync.WaitGroup

	for domain, task := range tasksByDomain {
		if task.staticIP != "" {
			results[domain] = resolveResult{ip: task.staticIP, usedDNS: "hosts"}
			continue
		}
		wg.Add(1)
		go func(d string, t *domainTask) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var resolvedIP, usedDNS string
			var lastErr error
			for _, srv := range t.servers {
				qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				ip, err := resolveIPv4ViaCustomDNS(qCtx, d, srv)
				cancel()
				if err == nil && ip != "" {
					resolvedIP = ip
					usedDNS = srv
					break
				}
				lastErr = err
			}
			mu.Lock()
			if resolvedIP != "" {
				results[d] = resolveResult{ip: resolvedIP, usedDNS: usedDNS}
			} else if lastErr != nil {
				results[d] = resolveResult{errMsg: fmt.Sprintf("专用 DNS 解析 %s 失败: %s", d, lastErr.Error())}
			}
			mu.Unlock()
		}(domain, task)
	}
	wg.Wait()

	var warnings []string
	warned := map[string]struct{}{}
	for i := range nodes {
		d := nodeDomains[i]
		if d == "" {
			continue
		}
		task := tasksByDomain[d]
		res := results[d]
		if res.errMsg != "" {
			if _, ok := warned[d]; !ok {
				warned[d] = struct{}{}
				warnings = append(warnings, res.errMsg)
			}
		}
		if res.ip != "" {
			nodes[i].EntryIP = res.ip
			nodes[i].EntryDNS = res.usedDNS
		} else if len(task.servers) > 0 {
			nodes[i].EntryDNS = task.servers[0]
		}
		if nodes[i].NodeConfig == nil && isCoreProxyProtocol(nodes[i].Protocol) {
			nodes[i].NodeConfig = map[string]any{}
		}
		if nodes[i].NodeConfig != nil {
			if res.ip != "" {
				nodes[i].NodeConfig["_sakura_entry_ip"] = res.ip
				nodes[i].NodeConfig["_sakura_entry_host"] = nodes[i].Host
			}
			if nodes[i].EntryDNS != "" {
				nodes[i].NodeConfig["_sakura_entry_dns"] = nodes[i].EntryDNS
			}
			if len(task.patterns) > 0 {
				pol := make(map[string]any, len(task.patterns))
				for k, v := range task.patterns {
					pol[k] = v
				}
				nodes[i].NodeConfig["_sakura_dns_policy"] = pol
			}
			if len(dnsCtx.ProxyServerDNS) > 0 {
				nodes[i].NodeConfig["_sakura_proxy_dns"] = dnsCtx.ProxyServerDNS
			}
		}
	}
	return warnings
}

// resolveIPv4ViaCustomDNS performs a pure-Go RFC 1035 A-record lookup against a dedicated
// TCP DNS (tcp://ip:port), UDP DNS (udp://ip:port or ip:port), or DoH (https://.../dns-query) server.
func resolveIPv4ViaCustomDNS(ctx context.Context, domain, server string) (string, error) {
	srv := strings.TrimSpace(server)
	if srv == "" {
		return "", errors.New("DNS 服务器为空")
	}
	if idx := strings.Index(srv, "#"); idx > 0 {
		srv = strings.TrimSpace(srv[:idx])
	}
	queryPkt, txID, err := buildDNSAQuery(domain)
	if err != nil {
		return "", err
	}

	low := strings.ToLower(srv)
	var respPkt []byte
	switch {
	case strings.HasPrefix(low, "https://"):
		respPkt, err = exchangeDNSOverHTTPS(ctx, srv, queryPkt)
	case strings.HasPrefix(low, "tcp://"):
		addr := ensureDNSPort(strings.TrimPrefix(srv[6:], "//"), "53")
		respPkt, err = exchangeDNSOverTCP(ctx, addr, queryPkt)
	case strings.HasPrefix(low, "udp://"):
		addr := ensureDNSPort(strings.TrimPrefix(srv[6:], "//"), "53")
		respPkt, err = exchangeDNSOverUDP(ctx, addr, queryPkt)
	case strings.HasPrefix(low, "tls://"), strings.HasPrefix(low, "quic://"), strings.HasPrefix(low, "h3://"):
		return "", fmt.Errorf("暂不支持在预处理阶段直接解析 %s，已保留写入 Mihomo 配置", srv)
	default:
		addr := ensureDNSPort(srv, "53")
		respPkt, err = exchangeDNSOverUDP(ctx, addr, queryPkt)
		if err != nil {
			// Fallback to TCP on the same address (some airport DNS only listen on TCP!)
			if tcpResp, tcpErr := exchangeDNSOverTCP(ctx, addr, queryPkt); tcpErr == nil {
				respPkt = tcpResp
				err = nil
			}
		}
	}
	if err != nil {
		return "", err
	}
	ips, err := parseDNSAResponse(respPkt, txID)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		parsed := net.ParseIP(ip)
		if parsed == nil || parsed.To4() == nil {
			continue
		}
		if parsed.IsUnspecified() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() || parsed.IsMulticast() {
			continue
		}
		return parsed.To4().String(), nil
	}
	return "", errors.New("DNS 未返回有效公网 IPv4 入口地址")
}

func ensureDNSPort(hostPort, defaultPort string) string {
	s := strings.TrimSpace(strings.TrimRight(hostPort, "/"))
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	if strings.Contains(s, ":") && !strings.HasPrefix(s, "[") {
		return "[" + s + "]:" + defaultPort
	}
	return net.JoinHostPort(strings.Trim(s, "[]"), defaultPort)
}

func buildDNSAQuery(domain string) ([]byte, uint16, error) {
	d := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if d == "" || len(d) > 253 {
		return nil, 0, errors.New("无效域名")
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	txID := binary.BigEndian.Uint16(idBytes[:])

	buf := make([]byte, 0, 64)
	// Header: ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
	buf = append(buf, idBytes[0], idBytes[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(d, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, errors.New("域名标签长度无效")
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00)       // root label
	buf = append(buf, 0x00, 0x01) // QTYPE = A
	buf = append(buf, 0x00, 0x01) // QCLASS = IN
	return buf, txID, nil
}

func exchangeDNSOverTCP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	}
	var lenPrefix [2]byte
	binary.BigEndian.PutUint16(lenPrefix[:], uint16(len(query)))
	pkt := append(lenPrefix[:], query...)
	if _, err := conn.Write(pkt); err != nil {
		return nil, err
	}
	var respLenBuf [2]byte
	if _, err := io.ReadFull(conn, respLenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(respLenBuf[:]))
	if respLen < 12 || respLen > 65535 {
		return nil, errors.New("TCP DNS 响应长度无效")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func exchangeDNSOverUDP(ctx context.Context, addr string, query []byte) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n >= 12 && (buf[2]&0x02) != 0 {
		// Truncated (TC=1), retry over TCP
		return exchangeDNSOverTCP(ctx, addr, query)
	}
	return buf[:n], nil
}

func exchangeDNSOverHTTPS(ctx context.Context, rawURL string, query []byte) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("DoH 地址无效")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH 返回 HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 65536))
}

func parseDNSAResponse(pkt []byte, expectedTxID uint16) ([]string, error) {
	if len(pkt) < 12 {
		return nil, errors.New("DNS 响应报文过短")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != expectedTxID {
		return nil, errors.New("DNS 响应事务 ID 不匹配")
	}
	rcode := pkt[3] & 0x0F
	if rcode != 0 {
		return nil, fmt.Errorf("DNS 返回错误码 RCODE=%d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))

	offset := 12
	for range qdCount {
		next, err := skipDNSName(pkt, offset)
		if err != nil || next+4 > len(pkt) {
			return nil, errors.New("DNS Question 解析失败")
		}
		offset = next + 4 // QTYPE + QCLASS
	}

	var ips []string
	for range anCount {
		next, err := skipDNSName(pkt, offset)
		if err != nil || next+10 > len(pkt) {
			break
		}
		rType := binary.BigEndian.Uint16(pkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdLen > len(pkt) {
			break
		}
		if rType == 1 && rdLen == 4 { // A record
			ip := net.IPv4(pkt[rdataStart], pkt[rdataStart+1], pkt[rdataStart+2], pkt[rdataStart+3]).String()
			ips = append(ips, ip)
		}
		offset = rdataStart + rdLen
	}
	if len(ips) == 0 {
		return nil, errors.New("DNS 未返回 A 记录")
	}
	return ips, nil
}

func skipDNSName(pkt []byte, offset int) (int, error) {
	for steps := 0; steps < 128; steps++ {
		if offset >= len(pkt) {
			return 0, errors.New("DNS 名称越界")
		}
		b := pkt[offset]
		if b == 0 {
			return offset + 1, nil
		}
		if (b & 0xC0) == 0xC0 {
			if offset+2 > len(pkt) {
				return 0, errors.New("DNS 压缩指针越界")
			}
			return offset + 2, nil
		}
		offset += 1 + int(b)
	}
	return 0, errors.New("DNS 名称过长")
}
