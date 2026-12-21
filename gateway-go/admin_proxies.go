package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const proxySchema = `
CREATE TABLE IF NOT EXISTS outbound_proxies (
 id BIGSERIAL PRIMARY KEY,
 name TEXT NOT NULL UNIQUE,
 protocol TEXT NOT NULL CHECK (protocol IN ('http', 'https', 'socks5', 'socks5h')),
 host TEXT NOT NULL,
 port INT NOT NULL CHECK (port >= 1 AND port <= 65535),
 username TEXT NOT NULL DEFAULT '',
 password_nonce BYTEA NOT NULL DEFAULT '\x'::bytea,
 password_ciphertext BYTEA NOT NULL DEFAULT '\x'::bytea,
 has_password BOOLEAN NOT NULL DEFAULT FALSE,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE outbound_proxies DROP CONSTRAINT IF EXISTS outbound_proxies_protocol_check;
ALTER TABLE outbound_proxies ADD CONSTRAINT outbound_proxies_protocol_check CHECK (protocol IN ('http', 'https', 'socks5', 'socks5h'));
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS fallback_mode TEXT NOT NULL DEFAULT 'none';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS backup_proxy_id BIGINT REFERENCES outbound_proxies(id) ON DELETE SET NULL;
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS expiry_warn_days INT NOT NULL DEFAULT 7;
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS exit_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS country TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS country_code TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS region TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS city TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS latency_status TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS latency_ms BIGINT;
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS latency_message TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS quality_status TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS quality_score INT;
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS quality_grade TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS quality_summary TEXT NOT NULL DEFAULT '';
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS quality_checked_at BIGINT;
ALTER TABLE outbound_proxies ADD COLUMN IF NOT EXISTS quality_items_json TEXT NOT NULL DEFAULT '[]';`

type outboundProxyRecord struct {
	ID          int64
	Name        string
	Protocol    string
	Host        string
	Port        int
	Username    string
	Password    string
	HasPassword bool
}

func (p outboundProxyRecord) addr() string {
	host := p.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s://%s:%d", p.Protocol, host, p.Port)
}

func (p outboundProxyRecord) hostPort() string {
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

func outboundProxyAAD(id int64, protocol, host string, port int) []byte {
	return []byte("sakura-outbound-proxy-v1\x00" + strconv.FormatInt(id, 10) + "\x00" + protocol + "\x00" + strings.ToLower(host) + "\x00" + strconv.Itoa(port))
}

func (s *Store) sealProxyPassword(id int64, protocol, host string, port int, password string) ([]byte, []byte, error) {
	if password == "" {
		return []byte{}, []byte{}, nil
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, s.aead.Seal(nil, nonce, []byte(password), outboundProxyAAD(id, protocol, host, port)), nil
}

func (s *Store) openProxyPassword(id int64, protocol, host string, port int, nonce, ciphertext []byte) (string, error) {
	if len(ciphertext) == 0 {
		return "", nil
	}
	if len(nonce) != s.aead.NonceSize() {
		return "", errors.New("invalid proxy password nonce")
	}
	raw, err := s.aead.Open(nil, nonce, ciphertext, outboundProxyAAD(id, protocol, host, port))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *Store) loadOutboundProxy(ctx context.Context, id int64) (outboundProxyRecord, error) {
	var rec outboundProxyRecord
	var nonce, cipher []byte
	err := s.pool.QueryRow(ctx, `
SELECT id, name, protocol, host, port, username, password_nonce, password_ciphertext, has_password
FROM outbound_proxies WHERE id=$1`, id).Scan(
		&rec.ID, &rec.Name, &rec.Protocol, &rec.Host, &rec.Port, &rec.Username, &nonce, &cipher, &rec.HasPassword,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return rec, ErrNotFound
	}
	if err != nil {
		return rec, err
	}
	if rec.HasPassword {
		pwd, err := s.openProxyPassword(rec.ID, rec.Protocol, rec.Host, rec.Port, nonce, cipher)
		if err != nil {
			return rec, err
		}
		rec.Password = pwd
	}
	return rec, nil
}

type outboundProxyInput struct {
	Name           string  `json:"name"`
	Protocol       string  `json:"protocol"`
	Host           string  `json:"host"`
	Port           int     `json:"port"`
	Username       *string `json:"username"`
	Password       *string `json:"password"`
	Status         string  `json:"status"`
	ExpiresAt      *int64  `json:"expires_at"`
	ClearExpiresAt bool    `json:"clear_expires_at"`
	FallbackMode   string  `json:"fallback_mode"`
	BackupProxyID  *int64  `json:"backup_proxy_id"`
	ExpiryWarnDays *int    `json:"expiry_warn_days"`
}

func normalizeOutboundProxyInput(in outboundProxyInput) (name, protocol, host string, port int, username string, err error) {
	name = strings.TrimSpace(in.Name)
	if name == "" || len(name) > 128 {
		return "", "", "", 0, "", errors.New("代理名称不能为空且不超过 128 字符")
	}
	protocol = strings.ToLower(strings.TrimSpace(in.Protocol))
	if protocol != "http" && protocol != "https" && protocol != "socks5" && protocol != "socks5h" {
		return "", "", "", 0, "", errors.New("协议仅支持 http、https、socks5 或 socks5h")
	}
	host = strings.TrimSpace(in.Host)
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if host == "" || len(host) > 255 || strings.ContainsAny(host, " \t\r\n/@?#") {
		return "", "", "", 0, "", errors.New("代理主机格式无效")
	}
	port = in.Port
	if port < 1 || port > 65535 {
		return "", "", "", 0, "", errors.New("代理端口须在 1 到 65535 之间")
	}
	if in.Username != nil {
		username = strings.TrimSpace(*in.Username)
		if len(username) > 128 || strings.ContainsAny(username, "\r\n\x00") {
			return "", "", "", 0, "", errors.New("代理用户名格式无效")
		}
	}
	if in.Password != nil && (len(*in.Password) > 256 || strings.ContainsAny(*in.Password, "\r\n\x00")) {
		return "", "", "", 0, "", errors.New("代理密码格式无效")
	}
	candidate := outboundProxyRecord{Protocol: protocol, Host: host, Port: port}.addr()
	if _, err := validateCodexProxy(candidate); err != nil {
		return "", "", "", 0, "", err
	}
	return name, protocol, host, port, username, nil
}

func (s *Server) handleListProxies(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rows, err := s.store.pool.Query(r.Context(), `
SELECT p.id, p.name, p.protocol, p.host, p.port, p.username, p.has_password,
       (SELECT count(*) FROM subscription_accounts a WHERE a.proxy_id = p.id) AS accounts
FROM outbound_proxies p
ORDER BY p.id DESC`)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取出站代理列表失败")
		return
	}
	defer rows.Close()
	data := make([]map[string]any, 0)
	for rows.Next() {
		var id, accountCount int64
		var name, protocol, host, username string
		var port int
		var hasPassword bool
		if err := rows.Scan(&id, &name, &protocol, &host, &port, &username, &hasPassword, &accountCount); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "解析出站代理失败")
			return
		}
		var userVal any
		if username != "" {
			userVal = username
		}
		data = append(data, map[string]any{
			"id":          id,
			"name":        name,
			"protocol":    protocol,
			"host":        host,
			"port":        port,
			"username":    userVal,
			"hasPassword": hasPassword,
			"accounts":    accountCount,
		})
	}
	if err := rows.Err(); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取出站代理中断")
		return
	}
	writeJSON(w, 200, map[string]any{"data": data})
}

func (s *Server) handleCreateProxy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req outboundProxyInput
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "代理配置 JSON 无效")
		return
	}
	name, protocol, host, port, username, err := normalizeOutboundProxyInput(req)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
		return
	}
	password := ""
	if req.Password != nil {
		password = *req.Password
	}

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存代理失败")
		return
	}
	defer tx.Rollback(r.Context())

	status := strings.ToLower(strings.TrimSpace(req.Status))
	if status != "inactive" {
		status = "active"
	}
	fallbackMode := strings.ToLower(strings.TrimSpace(req.FallbackMode))
	if fallbackMode != "proxy" && fallbackMode != "direct" {
		fallbackMode = "none"
	}
	warnDays := 7
	if req.ExpiryWarnDays != nil && *req.ExpiryWarnDays >= 0 {
		warnDays = *req.ExpiryWarnDays
	}
	var expiresAt *time.Time
	if req.ExpiresAt != nil && *req.ExpiresAt > 0 {
		t := time.Unix(*req.ExpiresAt, 0).UTC()
		expiresAt = &t
	}
	var backupProxyID *int64
	if fallbackMode == "proxy" && req.BackupProxyID != nil && *req.BackupProxyID > 0 {
		backupProxyID = req.BackupProxyID
	}

	var id int64
	err = tx.QueryRow(r.Context(), `
INSERT INTO outbound_proxies (name, protocol, host, port, username, has_password, status, expires_at, fallback_mode, backup_proxy_id, expiry_warn_days)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
RETURNING id`, name, protocol, host, port, username, password != "", status, expiresAt, fallbackMode, backupProxyID, warnDays).Scan(&id)
	if isUniqueViolation(err) {
		writeAPIError(w, 409, "invalid_request_error", "conflict", "代理名称已存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "保存代理失败")
		return
	}
	if password != "" {
		nonce, cipher, err := s.store.sealProxyPassword(id, protocol, host, port, password)
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "加密代理密码失败")
			return
		}
		if _, err := tx.Exec(r.Context(), `UPDATE outbound_proxies SET password_nonce=$2, password_ciphertext=$3 WHERE id=$1`, id, nonce, cipher); err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "保存代理密码失败")
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交代理失败")
		return
	}
	writeJSON(w, 201, map[string]int64{"id": id})
}

func (s *Server) handleUpdateProxy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的代理 ID")
		return
	}
	var req outboundProxyInput
	if decodeJSON(r, maxAdminBodyBytes, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "代理配置 JSON 无效")
		return
	}
	name, protocol, host, port, username, err := normalizeOutboundProxyInput(req)
	if err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
		return
	}

	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "更新代理失败")
		return
	}
	defer tx.Rollback(r.Context())

	var oldProtocol, oldHost string
	var oldPort int
	var oldNonce, oldCipher []byte
	var oldHasPassword bool
	err = tx.QueryRow(r.Context(), `
SELECT protocol, host, port, password_nonce, password_ciphertext, has_password
FROM outbound_proxies WHERE id=$1 FOR UPDATE`, id).Scan(&oldProtocol, &oldHost, &oldPort, &oldNonce, &oldCipher, &oldHasPassword)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "代理不存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "读取代理失败")
		return
	}

	password := ""
	if req.Password != nil && *req.Password != "" {
		password = *req.Password
	} else if oldHasPassword && username != "" {
		// Preserve existing password when omitted on edit (re-encrypt with updated AAD if host/port/protocol changed).
		prev, err := s.store.openProxyPassword(id, oldProtocol, oldHost, oldPort, oldNonce, oldCipher)
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "读取已保存代理密码失败")
			return
		}
		password = prev
	}
	nonce, cipher, err := s.store.sealProxyPassword(id, protocol, host, port, password)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "加密代理密码失败")
		return
	}
	status := strings.ToLower(strings.TrimSpace(req.Status))
	if status != "active" && status != "inactive" {
		status = "active"
	}
	fallbackMode := strings.ToLower(strings.TrimSpace(req.FallbackMode))
	if fallbackMode != "proxy" && fallbackMode != "direct" {
		fallbackMode = "none"
	}
	warnDays := 7
	if req.ExpiryWarnDays != nil && *req.ExpiryWarnDays >= 0 {
		warnDays = *req.ExpiryWarnDays
	}
	var expiresAt *time.Time
	if req.ExpiresAt != nil && *req.ExpiresAt > 0 {
		t := time.Unix(*req.ExpiresAt, 0).UTC()
		expiresAt = &t
	}
	var backupProxyID *int64
	if fallbackMode == "proxy" && req.BackupProxyID != nil && *req.BackupProxyID > 0 && *req.BackupProxyID != id {
		backupProxyID = req.BackupProxyID
	}
	_, err = tx.Exec(r.Context(), `
UPDATE outbound_proxies
SET name=$2, protocol=$3, host=$4, port=$5, username=$6, password_nonce=$7, password_ciphertext=$8, has_password=$9,
    status=$10, expires_at=$11, fallback_mode=$12, backup_proxy_id=$13, expiry_warn_days=$14, updated_at=now()
WHERE id=$1`, id, name, protocol, host, port, username, nonce, cipher, password != "", status, expiresAt, fallbackMode, backupProxyID, warnDays)
	if isUniqueViolation(err) {
		writeAPIError(w, 409, "invalid_request_error", "conflict", "代理名称已存在")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "更新代理失败")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "提交代理更新失败")
		return
	}
	writeJSON(w, 200, map[string]int64{"id": id})
}

func (s *Server) handleDeleteProxy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "无效的代理 ID")
		return
	}
	tag, err := s.store.pool.Exec(r.Context(), `DELETE FROM outbound_proxies WHERE id=$1`, id)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "删除代理失败")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "代理不存在")
		return
	}
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

// dialViaSOCKS5 establishes a TCP tunnel through a SOCKS5 proxy (RFC 1928 / RFC 1929) using only stdlib.
func dialViaSOCKS5(ctx context.Context, proxyAddr, username, password, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, errors.New("invalid target port")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	cleanup := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}

	// Greeting
	methods := []byte{0x00}
	if username != "" || password != "" {
		methods = []byte{0x00, 0x02}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return cleanup(err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return cleanup(err)
	}
	if resp[0] != 0x05 {
		return cleanup(errors.New("SOCKS5 响应版本无效"))
	}
	switch resp[1] {
	case 0x00:
		// No auth required
	case 0x02:
		if len(username) > 255 || len(password) > 255 {
			return cleanup(errors.New("SOCKS5 用户名或密码过长"))
		}
		authBuf := make([]byte, 0, 3+len(username)+len(password))
		authBuf = append(authBuf, 0x01, byte(len(username)))
		authBuf = append(authBuf, username...)
		authBuf = append(authBuf, byte(len(password)))
		authBuf = append(authBuf, password...)
		if _, err := conn.Write(authBuf); err != nil {
			return cleanup(err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return cleanup(err)
		}
		if authResp[1] != 0x00 {
			return cleanup(errors.New("SOCKS5 代理鉴权失败"))
		}
	default:
		return cleanup(errors.New("SOCKS5 代理拒绝了认证方式"))
	}

	// CONNECT request
	reqBuf := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			reqBuf = append(reqBuf, 0x01)
			reqBuf = append(reqBuf, ip4...)
		} else {
			reqBuf = append(reqBuf, 0x04)
			reqBuf = append(reqBuf, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return cleanup(errors.New("目标域名过长"))
		}
		reqBuf = append(reqBuf, 0x03, byte(len(host)))
		reqBuf = append(reqBuf, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(portNum))
	reqBuf = append(reqBuf, portBytes[:]...)
	if _, err := conn.Write(reqBuf); err != nil {
		return cleanup(err)
	}

	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return cleanup(err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return cleanup(fmt.Errorf("SOCKS5 连接目标失败（状态码 0x%02x）", head[1]))
	}
	var skipLen int
	switch head[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return cleanup(err)
		}
		skipLen = int(dlen[0]) + 2
	default:
		return cleanup(errors.New("SOCKS5 返回未知地址类型"))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skipLen)); err != nil {
		return cleanup(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// dialViaHTTPConnect opens a CONNECT tunnel through an upstream HTTP proxy (with optional Basic auth).
func dialViaHTTPConnect(ctx context.Context, proxyAddr, username, password, targetAddr string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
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
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("HTTP 代理 CONNECT 失败：HTTP %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (s *Server) handleTestProxy(w http.ResponseWriter, r *http.Request) {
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

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	transport := &http.Transport{
		TLSHandshakeTimeout: 8 * time.Second,
	}
	if rec.Protocol == "socks5" {
		transport.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
			return dialViaSOCKS5(dctx, rec.hostPort(), rec.Username, rec.Password, addr)
		}
	} else {
		pu, _ := url.Parse(rec.addr())
		if rec.Username != "" || rec.Password != "" {
			pu.User = url.UserPassword(rec.Username, rec.Password)
		}
		transport.Proxy = http.ProxyURL(pu)
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	testReq, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://chatgpt.com/robots.txt", nil)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "构造代理测试请求失败")
		return
	}
	testReq.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(testReq)
	if err != nil {
		writeAPIError(w, 502, "upstream_error", "proxy_test_failed", "代理连接测试失败："+sanitizeUpstreamMessage(err.Error(), rec.Password))
		return
	}
	_ = resp.Body.Close()
	writeJSON(w, 200, map[string]int{"upstreamStatus": resp.StatusCode})
}

// resolveCodexProxy resolves either a managed outbound_proxies row (by proxyID) or a raw proxy URL.
// For authenticated saved proxies, Chromium cannot accept credentials safely in CLI flags, so a
// rejection or clean unauthenticated proxy URL is returned.
func (s *Server) resolveCodexProxy(ctx context.Context, proxyID int64, rawProxy string) (string, error) {
	if proxyID > 0 {
		if s.store == nil {
			return "", errors.New("代理库不可用")
		}
		rec, err := s.store.loadOutboundProxy(ctx, proxyID)
		if errors.Is(err, ErrNotFound) {
			return "", errors.New("所选出站代理不存在，请刷新后重试")
		}
		if err != nil {
			return "", errors.New("读取所选出站代理失败")
		}
		clean, err := validateCodexProxy(rec.addr())
		if err != nil {
			return "", err
		}
		if rec.Username != "" || rec.HasPassword {
			return "", errors.New("当前浏览器自动化暂不支持带账密认证的出站代理，请使用免密代理或通过本地代理转发")
		}
		return clean, nil
	}
	return validateCodexProxy(rawProxy)
}

// resolveOrCreateOutboundProxyForOAuth binds a newly OAuth-authorized account to the exact proxy node
// used during authorization:
//   - If proxyID > 0, returns that managed outbound_proxies row.
//   - Else if rawProxy is non-empty, finds an existing outbound_proxies row with the same protocol/host/port/username,
//     or auto-creates one so Account Management displays and routes through the same node by default.
//   - Else (direct mode), returns nil so the account defaults to direct connection.
func (s *Store) resolveOrCreateOutboundProxyForOAuth(ctx context.Context, tx pgx.Tx, proxyID int64, rawProxy string) (*int64, string, error) {
	if proxyID > 0 {
		var id int64
		var name string
		err := tx.QueryRow(ctx, `SELECT id, name FROM outbound_proxies WHERE id=$1`, proxyID).Scan(&id, &name)
		if err == nil && id > 0 {
			return &id, name, nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, "", err
		}
	}

	trimmed := strings.TrimSpace(rawProxy)
	if trimmed == "" {
		return nil, "", nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return nil, "", nil
	}
	proto := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch proto {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, "", nil
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	port := 0
	if p := u.Port(); p != "" {
		if n, convErr := strconv.Atoi(p); convErr == nil && n > 0 && n <= 65535 {
			port = n
		}
	}
	if port == 0 {
		switch proto {
		case "https":
			port = 443
		case "socks5", "socks5h":
			port = 1080
		default:
			port = 80
		}
	}
	username := ""
	password := ""
	if u.User != nil {
		username = u.User.Username()
		password, _ = u.User.Password()
	}

	var existingID int64
	var existingName string
	err = tx.QueryRow(ctx, `
SELECT id, name FROM outbound_proxies
WHERE LOWER(protocol)=$1 AND LOWER(host)=$2 AND port=$3 AND username=$4
ORDER BY (status='active') DESC, id ASC
LIMIT 1`, proto, host, port, username).Scan(&existingID, &existingName)
	if err == nil && existingID > 0 {
		return &existingID, existingName, nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, "", err
	}

	baseName := fmt.Sprintf("授权节点 %s://%s:%d", proto, host, port)
	name := baseName
	for suffix := 2; ; suffix++ {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM outbound_proxies WHERE name=$1)`, name).Scan(&exists); err != nil {
			return nil, "", err
		}
		if !exists {
			break
		}
		name = fmt.Sprintf("%s #%d", baseName, suffix)
	}

	var newID int64
	err = tx.QueryRow(ctx, `
INSERT INTO outbound_proxies (name, protocol, host, port, username, has_password, status)
VALUES ($1, $2, $3, $4, $5, $6, 'active')
RETURNING id`, name, proto, host, port, username, password != "").Scan(&newID)
	if err != nil {
		return nil, "", err
	}
	if password != "" {
		nonce, cipher, sealErr := s.sealProxyPassword(newID, proto, host, port, password)
		if sealErr != nil {
			return nil, "", sealErr
		}
		if _, err := tx.Exec(ctx, `UPDATE outbound_proxies SET password_nonce=$2, password_ciphertext=$3 WHERE id=$1`, newID, nonce, cipher); err != nil {
			return nil, "", err
		}
	}
	return &newID, name, nil
}
