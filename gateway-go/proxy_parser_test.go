package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"gopkg.in/yaml.v3"
)

// startMockTCPDNSServer spins up an in-process RFC 1035 TCP DNS responder that resolves
// domain->ipv4 entries (simulating airport dedicated TCP DNS like ONE airport port 8080).
func startMockTCPDNSServer(t *testing.T, records map[string]string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock tcp dns: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				var lenBuf [2]byte
				if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
					return
				}
				qLen := int(binary.BigEndian.Uint16(lenBuf[:]))
				req := make([]byte, qLen)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				if len(req) < 12 {
					return
				}
				// Decode QNAME
				var labels []string
				pos := 12
				for pos < len(req) && req[pos] != 0 {
					l := int(req[pos])
					pos++
					if pos+l > len(req) {
						return
					}
					labels = append(labels, string(req[pos:pos+l]))
					pos += l
				}
				qEnd := pos + 1 + 4 // root + QTYPE + QCLASS
				if qEnd > len(req) {
					return
				}
				qName := strings.ToLower(strings.Join(labels, "."))
				ipStr, ok := records[qName]
				if !ok {
					return
				}
				ip4 := net.ParseIP(ipStr).To4()
				if ip4 == nil {
					return
				}

				// Build DNS response
				resp := make([]byte, 0, qEnd+16)
				resp = append(resp, req[0], req[1])     // TxID
				resp = append(resp, 0x81, 0x80)         // QR=1, RD=1, RA=1, RCODE=0
				resp = append(resp, 0x00, 0x01)         // QDCOUNT=1
				resp = append(resp, 0x00, 0x01)         // ANCOUNT=1
				resp = append(resp, 0x00, 0x00, 0x00, 0x00)
				resp = append(resp, req[12:qEnd]...)    // Question verbatim
				resp = append(resp, 0xC0, 0x0C)         // Compression ptr to QNAME
				resp = append(resp, 0x00, 0x01)         // TYPE A
				resp = append(resp, 0x00, 0x01)         // CLASS IN
				resp = append(resp, 0x00, 0x00, 0x00, 0x3C) // TTL 60
				resp = append(resp, 0x00, 0x04)         // RDLENGTH 4
				resp = append(resp, ip4...)

				var outLen [2]byte
				binary.BigEndian.PutUint16(outLen[:], uint16(len(resp)))
				_, _ = c.Write(append(outLen[:], resp...))
			}(conn)
		}
	}()
	return ln.Addr().String()
}

func TestFlexibleResidentialProxyFormats(t *testing.T) {
	input := strings.Join([]string{
		"# comment line",
		"198.51.100.1:8080:alice:p@ss:word",
		"bob:secret99:198.51.100.2:1080",
		"socks5://198.51.100.3:1080:carol:pw3#日本住宅1",
		"http://dave:p@ss:4@198.51.100.4:3128#%E7%BE%8E%E5%9B%BD%E4%BD%8F%E5%AE%85",
		"198.51.100.5:8888|eve|pw5",
		"198.51.100.6,9000,frank,pw6",
		"socks5 198.51.100.7 1080 grace pw7",
		"新加坡节点 198.51.100.8:8080:heidi:pw8",
		"[2001:db8::1]:1080:ivan:pw9",
		"http=198.51.100.10:8080, username=judy, password=pw10, tag=QX-US",
		"198.51.100.11:7890",
	}, "\n")

	res := parseProxyContentText(input, "socks5")
	finalizeParsedNodes(res.Nodes)

	if len(res.Nodes) != 11 {
		t.Fatalf("expected 11 parsed nodes, got %d (skipped=%d): %+v", len(res.Nodes), res.SkippedLines, res.Nodes)
	}

	// 1. host:port:user:pass (with colon inside password!)
	if res.Nodes[0].Protocol != "socks5" || res.Nodes[0].Host != "198.51.100.1" || res.Nodes[0].Port != 8080 || res.Nodes[0].Username != "alice" || res.Nodes[0].Password != "p@ss:word" {
		t.Fatalf("node[0] mismatch: %+v", res.Nodes[0])
	}
	// 2. user:pass:host:port
	if res.Nodes[1].Host != "198.51.100.2" || res.Nodes[1].Port != 1080 || res.Nodes[1].Username != "bob" || res.Nodes[1].Password != "secret99" {
		t.Fatalf("node[1] mismatch: %+v", res.Nodes[1])
	}
	// 3. socks5://host:port:user:pass#remark
	if res.Nodes[2].Protocol != "socks5" || res.Nodes[2].Name != "日本住宅1" || res.Nodes[2].Username != "carol" || res.Nodes[2].Password != "pw3" {
		t.Fatalf("node[2] mismatch: %+v", res.Nodes[2])
	}
	// 4. http://user:p@ss:4@host:port#%E7%BE%8E%E5%9B%BD%E4%BD%8F%E5%AE%85
	if res.Nodes[3].Protocol != "http" || res.Nodes[3].Name != "美国住宅" || res.Nodes[3].Username != "dave" || res.Nodes[3].Password != "p@ss:4" {
		t.Fatalf("node[3] mismatch: %+v", res.Nodes[3])
	}
	// 5. pipe delimited
	if res.Nodes[4].Host != "198.51.100.5" || res.Nodes[4].Username != "eve" || res.Nodes[4].Password != "pw5" {
		t.Fatalf("node[4] mismatch: %+v", res.Nodes[4])
	}
	// 6. comma delimited
	if res.Nodes[5].Host != "198.51.100.6" || res.Nodes[5].Port != 9000 || res.Nodes[5].Username != "frank" {
		t.Fatalf("node[5] mismatch: %+v", res.Nodes[5])
	}
	// 7. space delimited with explicit protocol
	if res.Nodes[6].Protocol != "socks5" || res.Nodes[6].Host != "198.51.100.7" || res.Nodes[6].Password != "pw7" {
		t.Fatalf("node[6] mismatch: %+v", res.Nodes[6])
	}
	// 8. leading Chinese label + host:port:user:pass
	if res.Nodes[7].Name != "新加坡节点" || res.Nodes[7].Host != "198.51.100.8" || res.Nodes[7].Username != "heidi" {
		t.Fatalf("node[7] mismatch: %+v", res.Nodes[7])
	}
	// 9. IPv6
	if res.Nodes[8].Host != "2001:db8::1" || res.Nodes[8].Port != 1080 || res.Nodes[8].Username != "ivan" {
		t.Fatalf("node[8] mismatch: %+v", res.Nodes[8])
	}
	// 10. Quantumult X
	if res.Nodes[9].Name != "QX-US" || res.Nodes[9].Host != "198.51.100.10" || res.Nodes[9].Username != "judy" {
		t.Fatalf("node[9] mismatch: %+v", res.Nodes[9])
	}
	// 11. bare host:port inherits default protocol
	if res.Nodes[10].Protocol != "socks5" || res.Nodes[10].Host != "198.51.100.11" || res.Nodes[10].Port != 7890 {
		t.Fatalf("node[10] mismatch: %+v", res.Nodes[10])
	}
}

func TestBase64SubscriptionAndShareURIs(t *testing.T) {
	vmessJSON := `{"v":"2","ps":"日本 VMess WS","add":"jp.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","type":"none","host":"jp.example.com","path":"/ws","tls":"tls","sni":"jp.example.com"}`
	ssUser := base64.StdEncoding.EncodeToString([]byte("aes-256-gcm:ss-pass-123"))
	socksAuth := base64.StdEncoding.EncodeToString([]byte("suser:spass"))

	links := strings.Join([]string{
		"vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@us.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY123&sid=abcd#美国 Reality",
		"vmess://" + base64.StdEncoding.EncodeToString([]byte(vmessJSON)),
		"trojan://tr-pass@sg.example.com:443?security=tls&sni=sg.example.com&type=grpc&serviceName=trgrpc#新加坡 Trojan",
		"ss://" + ssUser + "@hk.example.com:8388#香港 SS",
		"hy2://hy2-secret@tw.example.com:8443?sni=tw.example.com&obfs=salamander&obfs-password=obfspw&insecure=1#台湾 Hy2",
		"tuic://12345678-1234-1234-1234-1234567890ab:tuic-pw@kr.example.com:443?congestion_control=bbr&alpn=h3&sni=kr.example.com#韩国 TUIC",
		"anytls://any-pw@de.example.com:443?sni=de.example.com#德国 AnyTLS",
		"socks://" + socksAuth + "@198.51.100.20:1080#住宅 SOCKS",
	}, "\n")

	b64Sub := base64.StdEncoding.EncodeToString([]byte(links))
	res := parseProxyContentText(b64Sub, "http")
	finalizeParsedNodes(res.Nodes)

	if res.DetectedFormat != "base64_subscription" {
		t.Fatalf("expected base64_subscription, got %s", res.DetectedFormat)
	}
	if len(res.Nodes) != 8 {
		t.Fatalf("expected 8 nodes, got %d", len(res.Nodes))
	}

	// Verify VLESS Reality fields
	vless := res.Nodes[0]
	if vless.Protocol != "vless" || vless.Name != "美国 Reality" || !vless.NeedsCore {
		t.Fatalf("vless mismatch: %+v", vless)
	}
	ro, _ := vless.NodeConfig["reality-opts"].(map[string]any)
	if asString(ro["public-key"]) != "PUBKEY123" || asString(ro["short-id"]) != "abcd" {
		t.Fatalf("vless reality-opts mismatch: %+v", vless.NodeConfig)
	}

	// Verify Hy2 obfs
	hy2 := res.Nodes[4]
	if hy2.Protocol != "hysteria2" || asString(hy2.NodeConfig["obfs"]) != "salamander" || asString(hy2.NodeConfig["obfs-password"]) != "obfspw" {
		t.Fatalf("hy2 mismatch: %+v", hy2)
	}

	// Verify Shadowrocket base64 socks://
	sk := res.Nodes[7]
	if sk.Protocol != "socks5" || sk.Username != "suser" || sk.Password != "spass" || sk.NeedsCore {
		t.Fatalf("socks share uri mismatch: %+v", sk)
	}
}

func TestClashYAMLWithDedicatedTCPDNSAndEntryIPPinning(t *testing.T) {
	dnsAddr := startMockTCPDNSServer(t, map[string]string{
		"us01.one-node.net": "198.51.100.77",
		"jp01.one-node.net": "198.51.100.88",
	})

	clashYAML := fmt.Sprintf(`
dns:
  enable: true
  nameserver:
    - https://dns.alidns.com/dns-query
  nameserver-policy:
    "+.one-node.net": "tcp://%s"
hosts:
  "hk01.static-host.net": "203.0.113.55"
proxies:
  - name: "美国 01"
    type: vless
    server: us01.one-node.net
    port: 443
    uuid: 11111111-1111-1111-1111-111111111111
    tls: true
    servername: us01.one-node.net
    network: ws
    ws-opts:
      path: /vless
  - name: "日本 01"
    type: trojan
    server: jp01.one-node.net
    port: 443
    password: tr-password
    sni: jp01.one-node.net
  - name: "香港 01"
    type: ss
    server: hk01.static-host.net
    port: 8388
    cipher: aes-256-gcm
    password: ss-password
`, dnsAddr)

	// Serve it from a mock subscription HTTP server with profile-title header
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("profile-title", "base64:"+base64.StdEncoding.EncodeToString([]byte("ONE 机场订阅")))
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = io.WriteString(w, clashYAML)
	}))
	defer subSrv.Close()

	res, err := fetchAndParseProxyInput(context.Background(), subSrv.URL+"/api/v1/client/subscribe?token=abc", "http")
	if err != nil {
		t.Fatalf("fetchAndParseProxyInput failed: %v", err)
	}
	if res.SuggestedName != "ONE 机场订阅" {
		t.Fatalf("expected suggested name ONE 机场订阅, got %q", res.SuggestedName)
	}
	if len(res.Nodes) != 3 {
		t.Fatalf("expected 3 nodes, got %d", len(res.Nodes))
	}
	if res.PinnedEntryCount != 3 {
		t.Fatalf("expected 3 pinned entry IPs, got %d (warnings=%v)", res.PinnedEntryCount, res.Warnings)
	}
	if res.Nodes[0].EntryIP != "198.51.100.77" || res.Nodes[0].EntryDNS != "tcp://"+dnsAddr {
		t.Fatalf("node[0] entry IP/DNS mismatch: ip=%q dns=%q", res.Nodes[0].EntryIP, res.Nodes[0].EntryDNS)
	}
	if res.Nodes[1].EntryIP != "198.51.100.88" {
		t.Fatalf("node[1] entry IP mismatch: %+v", res.Nodes[1])
	}
	if res.Nodes[2].EntryIP != "203.0.113.55" || res.Nodes[2].EntryDNS != "hosts" {
		t.Fatalf("node[2] static hosts pin mismatch: ip=%q dns=%q", res.Nodes[2].EntryIP, res.Nodes[2].EntryDNS)
	}

	// Verify generated Mihomo config contains hosts + dns.nameserver-policy + listeners + clean proxies
	rt := newProxyRuntimeManager()
	for i, n := range res.Nodes {
		rec := outboundProxyRecord{
			ID:         int64(i + 1),
			Name:       n.Name,
			Protocol:   n.Protocol,
			Host:       n.Host,
			Port:       n.Port,
			NodeConfig: n.NodeConfig,
			EntryIP:    n.EntryIP,
			EntryDNS:   n.EntryDNS,
		}
		slot, err := extractNodeSlotFromRecord(rec)
		if err != nil {
			t.Fatalf("extractNodeSlotFromRecord[%d]: %v", i, err)
		}
		slot.Port = 18001 + i
		rt.mihomoNodes[rec.ID] = slot
	}
	cfgBytes, err := rt.buildMihomoConfigLocked()
	if err != nil {
		t.Fatalf("buildMihomoConfigLocked: %v", err)
	}
	var parsedCfg map[string]any
	if err := yaml.Unmarshal(cfgBytes, &parsedCfg); err != nil {
		t.Fatalf("unmarshal generated mihomo yaml: %v", err)
	}
	hostsMap := toStringAnyMap(parsedCfg["hosts"])
	if asString(hostsMap["us01.one-node.net"]) != "198.51.100.77" || asString(hostsMap["jp01.one-node.net"]) != "198.51.100.88" {
		t.Fatalf("expected pinned hosts in mihomo yaml, got: %+v", hostsMap)
	}
	dnsSec := toStringAnyMap(parsedCfg["dns"])
	npMap := toStringAnyMap(dnsSec["nameserver-policy"])
	if asString(npMap["+.one-node.net"]) != "tcp://"+dnsAddr {
		t.Fatalf("expected nameserver-policy preserved in mihomo yaml, got: %+v", npMap)
	}

	// If local mihomo binary is installed, validate generated YAML with real `mihomo -t`!
	if bin := rt.findMihomoBinaryLocked(); bin != "" {
		tmpDir := t.TempDir()
		rt.mihomoWorkDir = tmpDir
		rt.mihomoConfigPath = tmpDir + "/config.yaml"
		if err := rt.reloadOrRestartMihomoLocked(bin); err != nil {
			t.Fatalf("real mihomo validation/start failed: %v", err)
		}
		t.Cleanup(func() { rt.Close() })
		if !isTCPPortOpen("127.0.0.1:18001", 2*time.Second) {
			t.Fatalf("expected mihomo listener 127.0.0.1:18001 to be open")
		}
	}
}

func TestSingboxAndGenericJSONParsing(t *testing.T) {
	sbJSON := `{
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{
				"type": "vless",
				"tag": "SB-US",
				"server": "us-sb.example.com",
				"server_port": 443,
				"uuid": "22222222-3333-4444-5555-666666666666",
				"flow": "xtls-rprx-vision",
				"tls": {
					"enabled": true,
					"server_name": "www.apple.com",
					"utls": {"enabled": true, "fingerprint": "chrome"},
					"reality": {"enabled": true, "public_key": "SB_PBK", "short_id": "1234"}
				}
			}
		]
	}`
	res := parseProxyContentText(sbJSON, "http")
	finalizeParsedNodes(res.Nodes)
	if res.DetectedFormat != "singbox_json" || len(res.Nodes) != 1 || res.Nodes[0].Name != "SB-US" || res.Nodes[0].Protocol != "vless" {
		t.Fatalf("sing-box parse mismatch: %+v", res)
	}

	ispJSON := `{"code":0,"data":[{"ip":"198.51.100.90","port":"10800","user":"isp1","pass":"ispPass","type":"socks5","remark":"ISP-US-1"}]}`
	res2 := parseProxyContentText(ispJSON, "http")
	finalizeParsedNodes(res2.Nodes)
	if len(res2.Nodes) != 1 || res2.Nodes[0].Host != "198.51.100.90" || res2.Nodes[0].Port != 10800 || res2.Nodes[0].Protocol != "socks5" || res2.Nodes[0].Name != "ISP-US-1" {
		t.Fatalf("generic ISP JSON parse mismatch: %+v", res2)
	}
}

func TestLocalAuthBridgeForAuthenticatedHTTPProxy(t *testing.T) {
	// Mock upstream HTTP proxy requiring Basic auth `alice:secret`
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-through-auth-proxy")
	}))
	defer target.Close()

	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer proxyLn.Close()

	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method != http.MethodConnect || req.Header.Get("Proxy-Authorization") != expectedAuth {
					_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
					return
				}
				dst, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer dst.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go io.Copy(dst, br)
				_, _ = io.Copy(conn, dst)
			}(c)
		}
	}()

	proxyAddr := proxyLn.Addr().(*net.TCPAddr)
	srv := NewServer(nil, nil)
	defer srv.CloseProxyRuntime()

	bridgeAddr, err := srv.ensureLocalAuthBridge(outboundProxyRecord{
		ID:       99,
		Name:     "auth-http",
		Protocol: "http",
		Host:     "127.0.0.1",
		Port:     proxyAddr.Port,
		Username: "alice",
		Password: "secret",
	})
	if err != nil {
		t.Fatalf("ensureLocalAuthBridge: %v", err)
	}

	// Unauthenticated client (like Chromium) connects via bridge -> succeeds against auth proxy!
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialViaHTTPConnect(ctx, bridgeAddr, "", "", addr)
			},
		},
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("request through local auth bridge failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello-through-auth-proxy" {
		t.Fatalf("unexpected body through auth bridge: %q", string(body))
	}
}

func TestValidateProxyHostAllowsDockerInternal(t *testing.T) {
	if h, err := validateProxyHost("host.docker.internal"); err != nil || h != "host.docker.internal" {
		t.Fatalf("expected host.docker.internal allowed, got h=%q err=%v", h, err)
	}
	if _, err := validateProxyHost("169.254.169.254"); err == nil {
		t.Fatal("expected AWS metadata IP rejected")
	}
	if _, err := validateProxyHost("100.100.100.200"); err == nil {
		t.Fatal("expected Aliyun metadata IP rejected")
	}
	if _, err := validateProxyHost("metadata.google.internal"); err == nil {
		t.Fatal("expected GCP metadata hostname rejected")
	}
	// Private IP respects SAKURA_ALLOW_PRIVATE_PROXY
	orig := os.Getenv("SAKURA_ALLOW_PRIVATE_PROXY")
	t.Cleanup(func() { _ = os.Setenv("SAKURA_ALLOW_PRIVATE_PROXY", orig) })
	_ = os.Setenv("SAKURA_ALLOW_PRIVATE_PROXY", "0")
	if _, err := validateProxyHost("192.168.1.50"); err == nil {
		t.Fatal("expected private IP rejected when SAKURA_ALLOW_PRIVATE_PROXY=0")
	}
	_ = os.Setenv("SAKURA_ALLOW_PRIVATE_PROXY", "1")
	if _, err := validateProxyHost("192.168.1.50"); err != nil {
		t.Fatalf("expected private IP allowed when SAKURA_ALLOW_PRIVATE_PROXY=1, got %v", err)
	}
}

func TestProxySubscriptionUnpackAPI_EndToEnd(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set; skipping DB integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	bootstrap, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatalf("bootstrap pool: %v", err)
	}
	defer bootstrap.Close()
	schemaID, _ := randomHex(6)
	schema := "sakura_proxy_sub_test_" + schemaID
	if _, err := bootstrap.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatalf("create schema: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cleanCancel()
		_, _ = bootstrap.Exec(cleanCtx, "DROP SCHEMA IF EXISTS "+pgx.Identifier{schema}.Sanitize()+" CASCADE")
	})
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatalf("openPool: %v", err)
	}
	defer pool.Close()

	store, err := NewStore(pool, bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.MigrateAndSeed(ctx, "proxyadmin", "StrongPass!123"); err != nil {
		t.Fatalf("MigrateAndSeed: %v", err)
	}
	_, token, err := store.AuthenticateUser(ctx, "proxyadmin", "StrongPass!123", "")
	if err != nil {
		t.Fatalf("AuthenticateUser: %v", err)
	}

	srv := NewServer(store, NewUpstreamHTTPClient())
	defer srv.CloseProxyRuntime()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	reqJSON := func(method, path string, body any) (int, map[string]any) {
		t.Helper()
		var reader io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			reader = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, ts.URL+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return resp.StatusCode, out
	}

	dnsAddr := startMockTCPDNSServer(t, map[string]string{
		"us01.one-test.net": "198.51.100.201",
	})
	subYAML := fmt.Sprintf(`
dns:
  enable: true
  nameserver-policy:
    "+.one-test.net": "tcp://%s"
proxies:
  - name: "ONE-美国"
    type: vless
    server: us01.one-test.net
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: us01.one-test.net
  - name: "住宅-日本"
    type: socks5
    server: 198.51.100.202
    port: 1080
    username: u1
    password: p1
`, dnsAddr)

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/yaml")
		_, _ = io.WriteString(w, subYAML)
	}))
	defer subSrv.Close()

	// 1. Parse preview
	code, preview := reqJSON("POST", "/admin/api/v1/proxies/parse-preview", map[string]any{
		"text": subSrv.URL + "/sub?token=xyz",
	})
	if code != 200 || int(preview["total"].(float64)) != 2 || int(preview["pinned_entry_count"].(float64)) != 1 {
		t.Fatalf("parse-preview unexpected: code=%d body=%+v", code, preview)
	}

	// 2. Batch create with save_subscription=true
	code, created := reqJSON("POST", "/admin/api/v1/proxies/batch-create", map[string]any{
		"text":              subSrv.URL + "/sub?token=xyz",
		"save_subscription": true,
		"subscription_name": "ONE-测试订阅",
	})
	if code != 200 || int(created["created"].(float64)) != 2 {
		t.Fatalf("batch-create unexpected: code=%d body=%+v", code, created)
	}

	// 3. List proxies & verify entry_ip, entry_dns, has_node_config, source_tag
	code, listRes := reqJSON("GET", "/admin/api/v1/proxies?page=1&page_size=20", nil)
	if code != 200 || int(listRes["total"].(float64)) != 2 {
		t.Fatalf("list proxies unexpected: code=%d body=%+v", code, listRes)
	}
	items := listRes["items"].([]any)
	foundPinned := false
	for _, raw := range items {
		m := raw.(map[string]any)
		if m["protocol"] == "vless" && m["entry_ip"] == "198.51.100.201" && m["has_node_config"] == true {
			foundPinned = true
		}
	}
	if !foundPinned {
		t.Fatalf("expected vless node with pinned entry_ip=198.51.100.201 in list: %+v", items)
	}

	// 4. List & re-sync subscription
	code, subsRes := reqJSON("GET", "/admin/api/v1/proxy-subscriptions", nil)
	if code != 200 {
		t.Fatalf("list subscriptions failed: %d %+v", code, subsRes)
	}
	subs := subsRes["data"].([]any)
	if len(subs) != 1 {
		t.Fatalf("expected 1 saved subscription, got %d", len(subs))
	}
	subID := int64(subs[0].(map[string]any)["id"].(float64))
	code, syncRes := reqJSON("POST", fmt.Sprintf("/admin/api/v1/proxy-subscriptions/%d/sync", subID), map[string]any{"prune_missing": false})
	if code != 200 || int(syncRes["updated"].(float64)) != 2 {
		t.Fatalf("sync subscription unexpected: code=%d body=%+v", code, syncRes)
	}

	// 5. Export proxies & verify node_config is preserved
	code, expRes := reqJSON("POST", "/admin/api/v1/proxies/data/export", map[string]any{})
	if code != 200 || !strings.Contains(expRes["json"].(string), `"entry_ip": "198.51.100.201"`) {
		t.Fatalf("export unexpected: code=%d body=%+v", code, expRes)
	}
}
