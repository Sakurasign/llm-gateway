package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type proxyCoreStatus struct {
	Available       bool   `json:"available"`
	BinaryPath      string `json:"binary_path,omitempty"`
	Version         string `json:"version,omitempty"`
	Running         bool   `json:"running"`
	ActiveListeners int    `json:"active_listeners"`
	BridgeCount     int    `json:"bridge_count"`
	InstallHint     string `json:"install_hint,omitempty"`
}

type mihomoNodeSlot struct {
	ProxyID    int64
	Port       int
	ConfigHash string
	Host       string
	EntryIP    string
	EntryDNS   string
	ClashMap   map[string]any
	DNSPolicy  map[string][]string
	ProxyDNS   []string
}

type localAuthBridgeSlot struct {
	ProxyID    int64
	ConfigHash string
	Addr       string
	Listener   net.Listener
}

type cachedAccountProxyClient struct {
	ConfigHash string
	Client     *http.Client
	Transport  *http.Transport
}

type proxyRuntimeManager struct {
	mu sync.Mutex

	// Mihomo daemon state
	mihomoCmd        *exec.Cmd
	mihomoWorkDir    string
	mihomoConfigPath string
	mihomoCtrlAddr   string
	mihomoSecret     string
	mihomoNodes      map[int64]*mihomoNodeSlot
	mihomoVersion    string
	mihomoBinCache   string

	// Pure-Go local loopback bridges for authenticated HTTP/HTTPS/SOCKS5 proxies (used by Chromium)
	bridges map[int64]*localAuthBridgeSlot

	// Pooled HTTP clients for upstream API relay & refresh per proxyID
	clients map[int64]*cachedAccountProxyClient
}

func newProxyRuntimeManager() *proxyRuntimeManager {
	return &proxyRuntimeManager{
		mihomoNodes: make(map[int64]*mihomoNodeSlot),
		bridges:     make(map[int64]*localAuthBridgeSlot),
		clients:     make(map[int64]*cachedAccountProxyClient),
	}
}

func (s *Server) proxyRT() *proxyRuntimeManager {
	if s.proxyRuntime == nil {
		s.proxyRuntime = newProxyRuntimeManager()
	}
	return s.proxyRuntime
}

// CloseProxyRuntime shuts down the managed Mihomo subprocess and all local proxy bridges cleanly.
func (s *Server) CloseProxyRuntime() {
	if s == nil || s.proxyRuntime == nil {
		return
	}
	s.proxyRuntime.Close()
}

func (m *proxyRuntimeManager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, br := range m.bridges {
		if br.Listener != nil {
			_ = br.Listener.Close()
		}
		delete(m.bridges, id)
	}
	for id, cl := range m.clients {
		if cl.Transport != nil {
			cl.Transport.CloseIdleConnections()
		}
		delete(m.clients, id)
	}
	m.stopMihomoLocked()
	if m.mihomoWorkDir != "" {
		_ = os.RemoveAll(m.mihomoWorkDir)
		m.mihomoWorkDir = ""
	}
}

func (s *Server) invalidateProxyRuntime(proxyID int64) {
	if s == nil || s.proxyRuntime == nil || proxyID <= 0 {
		return
	}
	m := s.proxyRuntime
	m.mu.Lock()
	defer m.mu.Unlock()
	if br, ok := m.bridges[proxyID]; ok {
		if br.Listener != nil {
			_ = br.Listener.Close()
		}
		delete(m.bridges, proxyID)
	}
	if cl, ok := m.clients[proxyID]; ok {
		if cl.Transport != nil {
			cl.Transport.CloseIdleConnections()
		}
		delete(m.clients, proxyID)
	}
	if _, ok := m.mihomoNodes[proxyID]; ok {
		delete(m.mihomoNodes, proxyID)
		if m.mihomoCmd != nil && m.mihomoCmd.Process != nil {
			_ = m.reloadOrRestartMihomoLocked(m.findMihomoBinaryLocked())
		}
	}
}

func (m *proxyRuntimeManager) findMihomoBinaryLocked() string {
	if m.mihomoBinCache != "" {
		if st, err := os.Stat(m.mihomoBinCache); err == nil && !st.IsDir() {
			return m.mihomoBinCache
		}
		m.mihomoBinCache = ""
	}
	candidates := make([]string, 0, 10)
	if envPath := strings.TrimSpace(os.Getenv("SAKURA_MIHOMO_PATH")); envPath != "" {
		candidates = append(candidates, envPath)
	}
	binName := "mihomo"
	if runtime.GOOS == "windows" {
		binName = "mihomo.exe"
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, binName),
			filepath.Join(exeDir, "bin", binName),
			filepath.Join(exeDir, "..", "data", "bin", binName),
		)
	}
	if wd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(wd, "data", "bin", binName),
			filepath.Join(wd, binName),
		)
	}
	if runtime.GOOS != "windows" {
		candidates = append(candidates, "/usr/local/bin/mihomo", "/usr/bin/mihomo")
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			if abs, err := filepath.Abs(c); err == nil {
				m.mihomoBinCache = abs
			} else {
				m.mihomoBinCache = c
			}
			return m.mihomoBinCache
		}
	}
	for _, name := range []string{"mihomo", "clash-meta"} {
		if found, err := exec.LookPath(name); err == nil && found != "" {
			m.mihomoBinCache = found
			return found
		}
	}
	return ""
}

func (s *Server) getProxyCoreStatus() proxyCoreStatus {
	m := s.proxyRT()
	m.mu.Lock()
	defer m.mu.Unlock()
	bin := m.findMihomoBinaryLocked()
	st := proxyCoreStatus{
		Available:       bin != "",
		BinaryPath:      bin,
		Running:         m.mihomoCmd != nil && m.mihomoCmd.Process != nil,
		ActiveListeners: len(m.mihomoNodes),
		BridgeCount:     len(m.bridges),
	}
	if bin != "" {
		if m.mihomoVersion == "" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			out, err := exec.CommandContext(ctx, bin, "-v").CombinedOutput()
			cancel()
			if err == nil {
				line := strings.TrimSpace(strings.Split(strings.TrimSpace(string(out)), "\n")[0])
				m.mihomoVersion = line
			}
		}
		st.Version = m.mihomoVersion
	} else {
		if runtime.GOOS == "windows" {
			st.InstallHint = "未检测到 mihomo 内核：重新运行 start-host-headed.ps1 将自动下载到 data\\bin\\mihomo.exe，或手动设置环境变量 SAKURA_MIHOMO_PATH"
		} else {
			st.InstallHint = "未检测到 mihomo 内核：请使用最新 Dockerfile 重新构建镜像（docker compose up -d --build），或设置 SAKURA_MIHOMO_PATH"
		}
	}
	return st
}

func computeProxyRecordHash(rec outboundProxyRecord) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d|%s|%s|%d|%s|%s|%s|%s", rec.ID, rec.Protocol, rec.Host, rec.Port, rec.Username, rec.Password, rec.EntryIP, rec.EntryDNS)
	if len(rec.NodeConfig) > 0 {
		b, _ := json.Marshal(rec.NodeConfig)
		_, _ = h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil)[:12])
}

func reserveFreeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func extractNodeSlotFromRecord(rec outboundProxyRecord) (*mihomoNodeSlot, error) {
	if !isCoreProxyProtocol(rec.Protocol) {
		return nil, errors.New("非内核加密协议节点")
	}
	var rawMap map[string]any
	if len(rec.NodeConfig) > 0 {
		rawMap = rec.NodeConfig
	} else if strings.TrimSpace(rec.RawURI) != "" {
		if parsed, ok := parseShareLinkURI(rec.RawURI); ok && len(parsed.NodeConfig) > 0 {
			rawMap = parsed.NodeConfig
		}
	}
	if len(rawMap) == 0 {
		return nil, errors.New("该节点缺少加密协议详细配置，请重新导入")
	}

	clashMap := make(map[string]any, len(rawMap))
	dnsPolicy := map[string][]string{}
	var proxyDNS []string
	entryIP := strings.TrimSpace(rec.EntryIP)
	entryDNS := strings.TrimSpace(rec.EntryDNS)

	for k, v := range rawMap {
		switch k {
		case "_sakura_entry_ip":
			if entryIP == "" {
				entryIP = strings.TrimSpace(asString(v))
			}
		case "_sakura_entry_dns":
			if entryDNS == "" {
				entryDNS = strings.TrimSpace(asString(v))
			}
		case "_sakura_entry_host":
			// metadata only
		case "_sakura_dns_policy":
			if pm := toStringAnyMap(v); pm != nil {
				for pat, sv := range pm {
					if list := cleanDNSServerList(toStringSlice(sv)); len(list) > 0 {
						dnsPolicy[pat] = list
					}
				}
			}
		case "_sakura_proxy_dns":
			proxyDNS = append(proxyDNS, cleanDNSServerList(toStringSlice(v))...)
		default:
			if !strings.HasPrefix(k, "_sakura_") {
				clashMap[k] = v
			}
		}
	}
	if entryDNS != "" && entryDNS != "hosts" {
		proxyDNS = append(proxyDNS, entryDNS)
	}
	clashMap["name"] = fmt.Sprintf("n-%d", rec.ID)
	if asString(clashMap["type"]) == "" {
		clashMap["type"] = rec.Protocol
	}
	if asString(clashMap["server"]) == "" {
		clashMap["server"] = rec.Host
	}
	if asInt(clashMap["port"]) == 0 {
		clashMap["port"] = rec.Port
	}

	return &mihomoNodeSlot{
		ProxyID:    rec.ID,
		ConfigHash: computeProxyRecordHash(rec),
		Host:       strings.TrimSpace(asString(clashMap["server"])),
		EntryIP:    entryIP,
		EntryDNS:   entryDNS,
		ClashMap:   clashMap,
		DNSPolicy:  dnsPolicy,
		ProxyDNS:   cleanDNSServerList(proxyDNS),
	}, nil
}

// ensureCoreProxyListener guarantees the managed Mihomo core has an active local loopback
// mixed (SOCKS5H + HTTP) listener for the given encrypted node and returns "127.0.0.1:<port>".
func (s *Server) ensureCoreProxyListener(ctx context.Context, rec outboundProxyRecord) (string, error) {
	m := s.proxyRT()
	m.mu.Lock()
	defer m.mu.Unlock()

	bin := m.findMihomoBinaryLocked()
	if bin == "" {
		return "", errors.New("当前环境未检测到内置 mihomo 代理内核，无法连接 VLESS/VMess/Trojan/SS/Hy2/TUIC 等节点（Docker 请重新构建镜像，Windows 请运行 start-host-headed.ps1 自动安装）")
	}

	slot, err := extractNodeSlotFromRecord(rec)
	if err != nil {
		return "", err
	}

	if existing, ok := m.mihomoNodes[rec.ID]; ok && existing.ConfigHash == slot.ConfigHash && m.mihomoCmd != nil && m.mihomoCmd.Process != nil {
		addr := fmt.Sprintf("127.0.0.1:%d", existing.Port)
		if isTCPPortOpen(addr, 300*time.Millisecond) {
			return addr, nil
		}
	}

	prevSlot := m.mihomoNodes[rec.ID]
	if prevSlot != nil && prevSlot.Port > 0 {
		slot.Port = prevSlot.Port
	} else {
		port, err := reserveFreeLoopbackPort()
		if err != nil {
			return "", fmt.Errorf("分配本地代理转发端口失败: %w", err)
		}
		slot.Port = port
	}

	m.mihomoNodes[rec.ID] = slot
	if err := m.reloadOrRestartMihomoLocked(bin); err != nil {
		// Roll back this node so other working nodes aren't poisoned by one malformed node!
		if prevSlot != nil {
			m.mihomoNodes[rec.ID] = prevSlot
		} else {
			delete(m.mihomoNodes, rec.ID)
		}
		return "", err
	}

	addr := fmt.Sprintf("127.0.0.1:%d", slot.Port)
	waitCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	for {
		if isTCPPortOpen(addr, 150*time.Millisecond) {
			return addr, nil
		}
		select {
		case <-waitCtx.Done():
			return "", fmt.Errorf("内置代理内核启动超时，未能监听本地端口 %s", addr)
		case <-time.After(40 * time.Millisecond):
		}
	}
}

func (m *proxyRuntimeManager) buildMihomoConfigLocked() ([]byte, error) {
	if m.mihomoCtrlAddr == "" {
		ctrlPort, err := reserveFreeLoopbackPort()
		if err != nil {
			return nil, err
		}
		m.mihomoCtrlAddr = fmt.Sprintf("127.0.0.1:%d", ctrlPort)
	}
	if m.mihomoSecret == "" {
		var b [16]byte
		_, _ = rand.Read(b[:])
		m.mihomoSecret = hex.EncodeToString(b[:])
	}

	ids := make([]int64, 0, len(m.mihomoNodes))
	for id := range m.mihomoNodes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	hosts := map[string]string{}
	nameserverPolicy := map[string]any{}
	proxyServerNS := make([]string, 0)
	proxyNSSeen := map[string]struct{}{}
	addProxyNS := func(s string) {
		if _, ok := proxyNSSeen[s]; !ok {
			proxyNSSeen[s] = struct{}{}
			proxyServerNS = append(proxyServerNS, s)
		}
	}

	listeners := make([]map[string]any, 0, len(ids))
	proxies := make([]map[string]any, 0, len(ids))

	for _, id := range ids {
		slot := m.mihomoNodes[id]
		nodeCopy := make(map[string]any, len(slot.ClashMap))
		for k, v := range slot.ClashMap {
			nodeCopy[k] = v
		}
		// Apply pinned entry IPv4:
		// If the node's server is a domain and we have a verified EntryIP:
		//  - Prefer pinning in Mihomo top-level `hosts:` (zero DNS delay + keeps TLS SNI / WS Host intact!)
		//  - If another node already pinned a DIFFERENT IP for the same domain, pin per-node by setting `server: EntryIP`
		//    while preserving `sni`/`servername` so TLS handshakes still succeed!
		if slot.EntryIP != "" && slot.Host != "" && net.ParseIP(slot.Host) == nil {
			hostKey := strings.ToLower(slot.Host)
			if existingIP, exists := hosts[hostKey]; !exists || existingIP == slot.EntryIP {
				hosts[hostKey] = slot.EntryIP
			} else {
				// Per-node override on domain collision
				proto := strings.ToLower(asString(nodeCopy["type"]))
				if proto == "trojan" || proto == "hysteria2" || proto == "hysteria" || proto == "tuic" || proto == "anytls" {
					if asString(nodeCopy["sni"]) == "" {
						nodeCopy["sni"] = slot.Host
					}
				} else {
					if asString(nodeCopy["servername"]) == "" && asString(nodeCopy["sni"]) == "" {
						nodeCopy["servername"] = slot.Host
					}
				}
				nodeCopy["server"] = slot.EntryIP
			}
		}
		for pat, srvs := range slot.DNSPolicy {
			if len(srvs) == 1 {
				nameserverPolicy[pat] = srvs[0]
			} else if len(srvs) > 1 {
				nameserverPolicy[pat] = srvs
			}
		}
		for _, ns := range slot.ProxyDNS {
			addProxyNS(ns)
		}

		proxyName := fmt.Sprintf("n-%d", id)
		nodeCopy["name"] = proxyName
		proxies = append(proxies, nodeCopy)
		listeners = append(listeners, map[string]any{
			"name":   fmt.Sprintf("l-%d", id),
			"type":   "mixed",
			"port":   slot.Port,
			"listen": "127.0.0.1",
			"proxy":  proxyName,
		})
	}

	// Ensure standard fallback DNS are appended after any airport-specific DNS
	addProxyNS("223.5.5.5")
	addProxyNS("8.8.8.8")

	dnsSection := map[string]any{
		"enable":                  true,
		"enhanced-mode":           "normal",
		"use-hosts":               true,
		"respect-rules":           false,
		"default-nameserver":      []string{"223.5.5.5", "8.8.8.8"},
		"nameserver":              []string{"223.5.5.5", "8.8.8.8"},
		"proxy-server-nameserver": proxyServerNS,
	}
	if len(nameserverPolicy) > 0 {
		dnsSection["nameserver-policy"] = nameserverPolicy
	}

	cfg := map[string]any{
		"allow-lan":           false,
		"bind-address":        "127.0.0.1",
		"mode":                "direct",
		"log-level":           "warning",
		"ipv6":                true,
		"external-controller": m.mihomoCtrlAddr,
		"secret":              m.mihomoSecret,
		"dns":                 dnsSection,
		"listeners":           listeners,
		"proxies":             proxies,
	}
	if len(hosts) > 0 {
		cfg["hosts"] = hosts
	}
	return yaml.Marshal(cfg)
}

func (m *proxyRuntimeManager) reloadOrRestartMihomoLocked(bin string) error {
	if bin == "" {
		return errors.New("mihomo 内核不可用")
	}
	if m.mihomoWorkDir == "" {
		dir, err := os.MkdirTemp("", "sakura-mihomo-*")
		if err != nil {
			return fmt.Errorf("创建代理内核工作目录失败: %w", err)
		}
		m.mihomoWorkDir = dir
		m.mihomoConfigPath = filepath.Join(dir, "config.yaml")
	}

	cfgBytes, err := m.buildMihomoConfigLocked()
	if err != nil {
		return fmt.Errorf("生成代理内核配置失败: %w", err)
	}

	// Validate config first with `mihomo -t -d <dir> -f <tmp>` so one broken node never kills the running daemon!
	tmpPath := filepath.Join(m.mihomoWorkDir, "config.candidate.yaml")
	if err := os.WriteFile(tmpPath, cfgBytes, 0o600); err != nil {
		return fmt.Errorf("写入代理内核候选配置失败: %w", err)
	}
	valCtx, valCancel := context.WithTimeout(context.Background(), 5*time.Second)
	valOut, valErr := exec.CommandContext(valCtx, bin, "-t", "-d", m.mihomoWorkDir, "-f", tmpPath).CombinedOutput()
	valCancel()
	if valErr != nil {
		msg := strings.TrimSpace(string(valOut))
		if len(msg) > 320 {
			msg = msg[len(msg)-320:]
		}
		return fmt.Errorf("节点配置校验未通过（mihomo）: %s", msg)
	}
	if err := os.WriteFile(m.mihomoConfigPath, cfgBytes, 0o600); err != nil {
		return fmt.Errorf("写入代理内核配置失败: %w", err)
	}

	// If Mihomo is already running, try fast zero-downtime hot reload via external-controller API!
	if m.mihomoCmd != nil && m.mihomoCmd.Process != nil && isTCPPortOpen(m.mihomoCtrlAddr, 200*time.Millisecond) {
		payload, _ := json.Marshal(map[string]string{"path": m.mihomoConfigPath})
		reqCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodPut, "http://"+m.mihomoCtrlAddr+"/configs?force=true", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+m.mihomoSecret)
		req.Header.Set("Content-Type", "application/json")
		resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
		cancel()
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				return nil
			}
		}
	}

	// Otherwise start (or restart) Mihomo cleanly.
	m.stopMihomoLocked()
	cmd := exec.Command(bin, "-d", m.mihomoWorkDir, "-f", m.mihomoConfigPath)
	var logBuf bytes.Buffer
	cmd.Stdout = &limitedSyncWriter{buf: &logBuf, limit: 8192}
	cmd.Stderr = &limitedSyncWriter{buf: &logBuf, limit: 8192}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动内置代理内核失败: %w", err)
	}
	m.mihomoCmd = cmd
	go func(c *exec.Cmd) {
		_ = c.Wait()
		m.mu.Lock()
		if m.mihomoCmd == c {
			m.mihomoCmd = nil
		}
		m.mu.Unlock()
	}(cmd)

	// Wait for external controller port to come up (typically 50~200ms)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if isTCPPortOpen(m.mihomoCtrlAddr, 100*time.Millisecond) {
			return nil
		}
		time.Sleep(40 * time.Millisecond)
	}
	log.Printf("mihomo start warning: controller %s not ready in 4s", m.mihomoCtrlAddr)
	return nil
}

func (m *proxyRuntimeManager) stopMihomoLocked() {
	if m.mihomoCmd != nil && m.mihomoCmd.Process != nil {
		_ = m.mihomoCmd.Process.Kill()
		m.mihomoCmd = nil
	}
}

type limitedSyncWriter struct {
	mu    sync.Mutex
	buf   *bytes.Buffer
	limit int
}

func (w *limitedSyncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len() < w.limit {
		remain := w.limit - w.buf.Len()
		if len(p) > remain {
			_, _ = w.buf.Write(p[:remain])
		} else {
			_, _ = w.buf.Write(p)
		}
	}
	return len(p), nil
}

func isTCPPortOpen(addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// =========================================================================
// Pure-Go Local Unauthenticated HTTP Proxy Bridge (for Chromium + Auth Proxies)
// =========================================================================

func (s *Server) ensureLocalAuthBridge(rec outboundProxyRecord) (string, error) {
	m := s.proxyRT()
	m.mu.Lock()
	defer m.mu.Unlock()

	hash := computeProxyRecordHash(rec)
	if br, ok := m.bridges[rec.ID]; ok && br.ConfigHash == hash && br.Listener != nil {
		return br.Addr, nil
	}
	if old, ok := m.bridges[rec.ID]; ok {
		if old.Listener != nil {
			_ = old.Listener.Close()
		}
		delete(m.bridges, rec.ID)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("启动本地代理认证转发桥失败: %w", err)
	}
	slot := &localAuthBridgeSlot{
		ProxyID:    rec.ID,
		ConfigHash: hash,
		Addr:       ln.Addr().String(),
		Listener:   ln,
	}
	m.bridges[rec.ID] = slot
	go serveLocalAuthBridge(ln, rec)
	return slot.Addr, nil
}

func serveLocalAuthBridge(ln net.Listener, rec outboundProxyRecord) {
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleLocalAuthBridgeConn(clientConn, rec)
	}
}

func effectiveDirectProxyHostPort(rec outboundProxyRecord) string {
	host := rec.Host
	if strings.TrimSpace(rec.EntryIP) != "" {
		host = strings.TrimSpace(rec.EntryIP)
	}
	return net.JoinHostPort(host, strconv.Itoa(rec.Port))
}

func dialUpstreamTargetViaDirectProxy(ctx context.Context, rec outboundProxyRecord, targetAddr string) (net.Conn, error) {
	upstreamAddr := effectiveDirectProxyHostPort(rec)
	switch rec.Protocol {
	case "socks5", "socks5h":
		return dialViaSOCKS5(ctx, upstreamAddr, rec.Username, rec.Password, targetAddr)
	case "https":
		var d net.Dialer
		rawConn, err := d.DialContext(ctx, "tcp", upstreamAddr)
		if err != nil {
			return nil, err
		}
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: rec.Host})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		if err := performHTTPConnectOnConn(ctx, tlsConn, rec.Username, rec.Password, targetAddr); err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		return tlsConn, nil
	default:
		return dialViaHTTPConnect(ctx, upstreamAddr, rec.Username, rec.Password, targetAddr)
	}
}

func performHTTPConnectOnConn(ctx context.Context, conn net.Conn, username, password, targetAddr string) error {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	var b strings.Builder
	b.WriteString("CONNECT " + targetAddr + " HTTP/1.1\r\n")
	b.WriteString("Host: " + targetAddr + "\r\n")
	if username != "" || password != "" {
		token := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		b.WriteString("Proxy-Authorization: Basic " + token + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTPS 代理 CONNECT 失败：HTTP %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

func handleLocalAuthBridgeConn(clientConn net.Conn, rec outboundProxyRecord) {
	defer clientConn.Close()
	_ = clientConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(clientConn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = clientConn.SetReadDeadline(time.Time{})

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if req.Method == http.MethodConnect {
		targetAddr := req.Host
		if _, _, err := net.SplitHostPort(targetAddr); err != nil {
			targetAddr = net.JoinHostPort(targetAddr, "443")
		}
		upConn, err := dialUpstreamTargetViaDirectProxy(ctx, rec, targetAddr)
		if err != nil {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		defer upConn.Close()
		_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(upConn, br)
			if tc, ok := upConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		go func() {
			defer wg.Done()
			_, _ = io.Copy(clientConn, upConn)
			if tc, ok := clientConn.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		}()
		wg.Wait()
		return
	}

	// Plain HTTP proxy request
	targetHost := req.URL.Host
	if targetHost == "" {
		targetHost = req.Host
	}
	if _, _, err := net.SplitHostPort(targetHost); err != nil {
		targetHost = net.JoinHostPort(targetHost, "80")
	}
	upConn, err := dialUpstreamTargetViaDirectProxy(ctx, rec, targetHost)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer upConn.Close()
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	if err := req.Write(upConn); err != nil {
		return
	}
	_, _ = io.Copy(clientConn, upConn)
}

// =========================================================================
// Unified Proxy HTTP Client Builder (ALL protocols: HTTP/HTTPS/SOCKS5/SOCKS5H + Mihomo Core)
// =========================================================================

// resolveEffectiveOutboundProxy loads a proxy by ID and applies expiry/status fallback rules.
// Returns (nil, nil) if the proxy fell back to direct connection.
func (s *Server) resolveEffectiveOutboundProxy(ctx context.Context, proxyID int64) (*outboundProxyRecord, error) {
	if s.store == nil || proxyID <= 0 {
		return nil, nil
	}
	rec, err := s.store.loadOutboundProxy(ctx, proxyID)
	if err != nil {
		return nil, err
	}
	expired := rec.ExpiresAt != nil && time.Now().After(*rec.ExpiresAt)
	inactive := strings.EqualFold(rec.Status, "inactive")
	if !expired && !inactive {
		return &rec, nil
	}
	switch strings.ToLower(strings.TrimSpace(rec.FallbackMode)) {
	case "direct":
		return nil, nil
	case "proxy":
		if rec.BackupProxyID != nil && *rec.BackupProxyID > 0 && *rec.BackupProxyID != rec.ID {
			backup, bErr := s.store.loadOutboundProxy(ctx, *rec.BackupProxyID)
			if bErr == nil && !strings.EqualFold(backup.Status, "inactive") && (backup.ExpiresAt == nil || time.Now().Before(*backup.ExpiresAt)) {
				return &backup, nil
			}
		}
		return nil, errors.New("主代理已停用或过期，且备用代理不可用")
	default:
		if expired {
			return nil, fmt.Errorf("出站代理「%s」已过期", rec.Name)
		}
		return nil, fmt.Errorf("出站代理「%s」已停用", rec.Name)
	}
}

// buildManagedProxyTransport builds an *http.Transport that routes through ANY managed outboundProxyRecord.
//   - For airport/encrypted nodes: dials Mihomo's local loopback listener via SOCKS5H (remote DNS on exit node!).
//   - For SOCKS5/SOCKS5H: dials via native Go SOCKS5H (with pinned EntryIP if present).
//   - For HTTP/HTTPS: uses http.ProxyURL (with pinned EntryIP if present).
func (s *Server) buildManagedProxyTransport(ctx context.Context, rec *outboundProxyRecord) (*http.Transport, error) {
	transport := &http.Transport{
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       60 * time.Second,
	}
	if rec == nil {
		transport.Proxy = nil
		return transport, nil
	}
	if isCoreProxyProtocol(rec.Protocol) {
		localAddr, err := s.ensureCoreProxyListener(ctx, *rec)
		if err != nil {
			return nil, err
		}
		// Use SOCKS5H (ATYP=0x03 DOMAINNAME) to Mihomo's local mixed listener so target domain DNS
		// resolves strictly on the remote US/JP/HK/SG exit node, never leaking local VPS DNS!
		transport.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialViaSOCKS5(dctx, localAddr, "", "", addr)
		}
		return transport, nil
	}
	if rec.Protocol == "socks5" || rec.Protocol == "socks5h" {
		hostPort := effectiveDirectProxyHostPort(*rec)
		user, pass := rec.Username, rec.Password
		transport.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialViaSOCKS5(dctx, hostPort, user, pass, addr)
		}
		return transport, nil
	}
	proxyHost := rec.Host
	if strings.TrimSpace(rec.EntryIP) != "" {
		proxyHost = strings.TrimSpace(rec.EntryIP)
	}
	if strings.Contains(proxyHost, ":") && !strings.HasPrefix(proxyHost, "[") {
		proxyHost = "[" + proxyHost + "]"
	}
	pu, err := url.Parse(fmt.Sprintf("%s://%s:%d", rec.Protocol, proxyHost, rec.Port))
	if err != nil {
		return nil, err
	}
	if rec.Username != "" || rec.Password != "" {
		pu.User = url.UserPassword(rec.Username, rec.Password)
	}
	transport.Proxy = http.ProxyURL(pu)
	return transport, nil
}

// buildManagedProxyHTTPClient builds a dedicated short-lived HTTP client (e.g. for testing/quality checks).
func (s *Server) buildManagedProxyHTTPClient(ctx context.Context, rec *outboundProxyRecord, timeout time.Duration) (*http.Client, func(), error) {
	transport, err := s.buildManagedProxyTransport(ctx, rec)
	if err != nil {
		return nil, nil, err
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
	return client, transport.CloseIdleConnections, nil
}

// pooledHTTPClientForProxyID returns a long-lived pooled *http.Client for upstream API relay & token refresh.
// If proxyID is nil/0 or degrades to direct, returns s.client.
func (s *Server) pooledHTTPClientForProxyID(ctx context.Context, proxyID *int64) (*http.Client, error) {
	if proxyID == nil || *proxyID <= 0 || s.store == nil {
		return s.client, nil
	}
	rec, err := s.resolveEffectiveOutboundProxy(ctx, *proxyID)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return s.client, nil
	}
	hash := computeProxyRecordHash(*rec)
	m := s.proxyRT()

	m.mu.Lock()
	if cached, ok := m.clients[rec.ID]; ok && cached.ConfigHash == hash {
		client := cached.Client
		m.mu.Unlock()
		// For core proxies, ensure listener is still alive (fast path check inside).
		if isCoreProxyProtocol(rec.Protocol) {
			if _, err := s.ensureCoreProxyListener(ctx, *rec); err != nil {
				return nil, err
			}
		}
		return client, nil
	}
	m.mu.Unlock()

	transport, err := s.buildManagedProxyTransport(ctx, rec)
	if err != nil {
		return nil, err
	}
	// Match NewUpstreamHTTPClient settings (no hard total Timeout because SSE streams run long).
	transport.ResponseHeaderTimeout = 60 * time.Second
	client := &http.Client{Transport: transport}

	m.mu.Lock()
	if old, ok := m.clients[rec.ID]; ok && old.Transport != nil {
		old.Transport.CloseIdleConnections()
	}
	m.clients[rec.ID] = &cachedAccountProxyClient{
		ConfigHash: hash,
		Client:     client,
		Transport:  transport,
	}
	m.mu.Unlock()
	return client, nil
}

func (s *Server) lookupAccountProxyID(ctx context.Context, accountID int64) *int64 {
	if s.store == nil || accountID <= 0 {
		return nil
	}
	var proxyID *int64
	if err := s.store.pool.QueryRow(ctx, `SELECT proxy_id FROM subscription_accounts WHERE id=$1`, accountID).Scan(&proxyID); err != nil {
		return nil
	}
	return proxyID
}
