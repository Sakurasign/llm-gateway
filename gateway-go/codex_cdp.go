package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const maxCDPMessageBytes = 32 << 20

// Pure-Go minimal RFC 6455 WebSocket client for local Chrome DevTools Protocol (CDP).
type cdpWS struct {
	conn net.Conn
	br   *bufio.Reader
	wmu  sync.Mutex
}

func dialCDPWebSocket(ctx context.Context, rawURL string) (*cdpWS, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = conn.Close()
		return nil, err
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes)

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	req := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.Host, secKey,
	)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 64*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = conn.Close()
		return nil, fmt.Errorf("CDP WebSocket handshake failed: HTTP %d", resp.StatusCode)
	}
	sum := sha1.Sum([]byte(secKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	expectedAccept := base64.StdEncoding.EncodeToString(sum[:])
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != expectedAccept {
		_ = conn.Close()
		return nil, errors.New("CDP WebSocket invalid accept key")
	}
	_ = conn.SetDeadline(time.Time{})
	return &cdpWS{conn: conn, br: br}, nil
}

func (w *cdpWS) writeFrame(opcode byte, payload []byte) error {
	w.wmu.Lock()
	defer w.wmu.Unlock()

	var header [14]byte
	header[0] = 0x80 | (opcode & 0x0f)
	n := 2
	length := len(payload)
	switch {
	case length < 126:
		header[1] = 0x80 | byte(length)
	case length <= 0xffff:
		header[1] = 0x80 | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(length))
		n = 4
	default:
		header[1] = 0x80 | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(length))
		n = 10
	}
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	copy(header[n:n+4], mask[:])
	n += 4

	masked := make([]byte, length)
	for i := 0; i < length; i++ {
		masked[i] = payload[i] ^ mask[i&3]
	}

	_ = w.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	if _, err := w.conn.Write(header[:n]); err != nil {
		return err
	}
	if length > 0 {
		if _, err := w.conn.Write(masked); err != nil {
			return err
		}
	}
	return nil
}

func (w *cdpWS) readMessage() ([]byte, error) {
	var assembled []byte
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(w.br, hdr[:]); err != nil {
			return nil, err
		}
		fin := (hdr[0] & 0x80) != 0
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		length := int64(hdr[1] & 0x7f)

		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			length = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return nil, err
			}
			length = int64(binary.BigEndian.Uint64(ext[:]))
		}
		// Enforce both per-frame AND cumulative fragmented message size cap (P2-04).
		if length < 0 || length > maxCDPMessageBytes || int64(len(assembled))+length > maxCDPMessageBytes {
			return nil, errors.New("CDP message exceeds 32 MiB limit")
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(w.br, payload); err != nil {
				return nil, err
			}
			if masked {
				for i := range payload {
					payload[i] ^= mask[i&3]
				}
			}
		}

		switch opcode {
		case 0x8: // close
			return nil, io.EOF
		case 0x9: // ping
			_ = w.writeFrame(0xA, payload)
			continue
		case 0xA: // pong
			continue
		case 0x0, 0x1, 0x2:
			assembled = append(assembled, payload...)
			if fin {
				return assembled, nil
			}
		}
	}
}

func (w *cdpWS) Close() error {
	_ = w.writeFrame(0x8, nil)
	return w.conn.Close()
}

type cdpSession struct {
	cmd             *exec.Cmd
	profileDir      string
	ws              *cdpWS
	headless        bool
	preserveOnClose atomic.Bool
	nextID          atomic.Int64

	mu       sync.Mutex
	pending  map[int64]chan cdpResponse
	closed   bool
	closeErr error

	callbackMu    sync.Mutex
	callbackURL   string
	callbackMatch string
}

type cdpResponse struct {
	Result json.RawMessage
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}
}

type cdpLaunchOptions struct {
	Proxy         string
	Headless      bool
	CallbackMatch string
}

var allowedBrowserBasenames = map[string]bool{
	"chrome":               true,
	"chrome.exe":           true,
	"msedge":               true,
	"msedge.exe":           true,
	"chromium":             true,
	"chromium.exe":         true,
	"chromium-browser":     true,
	"google-chrome":        true,
	"google-chrome-stable": true,
	"google chrome":        true,
	"microsoft edge":       true,
	"microsoft-edge":       true,
}

func isTrustedBrowserExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	base := strings.ToLower(filepath.Base(path))
	return allowedBrowserBasenames[base]
}

// findChromiumBrowser only discovers trusted Chrome/Edge binaries from server-side config or fixed OS paths.
// HTTP callers cannot supply arbitrary executable paths (P0-03).
func findChromiumBrowser() (string, error) {
	if env := strings.TrimSpace(os.Getenv("SAKURA_BROWSER_PATH")); env != "" {
		cleaned := filepath.Clean(env)
		if filepath.IsAbs(cleaned) && isTrustedBrowserExecutable(cleaned) {
			return cleaned, nil
		}
		return "", errors.New("SAKURA_BROWSER_PATH 未指向受信任的 Chrome/Edge 浏览器可执行文件")
	}

	var candidates []string
	if runtime.GOOS == "windows" {
		localApp := os.Getenv("LOCALAPPDATA")
		pf := os.Getenv("ProgramFiles")
		pf86 := os.Getenv("ProgramFiles(x86)")
		candidates = []string{
			filepath.Join(pf, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(pf86, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(localApp, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(pf86, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(pf, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(localApp, "Microsoft", "Edge", "Application", "msedge.exe"),
			"chrome.exe",
			"msedge.exe",
		}
	} else if runtime.GOOS == "darwin" {
		candidates = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"google-chrome",
			"chromium",
		}
	} else {
		candidates = []string{
			"google-chrome",
			"google-chrome-stable",
			"chromium",
			"chromium-browser",
			"microsoft-edge",
		}
	}

	for _, c := range candidates {
		if c == "" {
			continue
		}
		if filepath.IsAbs(c) {
			if isTrustedBrowserExecutable(c) {
				return c, nil
			}
		} else if p, err := exec.LookPath(c); err == nil && isTrustedBrowserExecutable(p) {
			return p, nil
		}
	}
	return "", errors.New("未找到本地 Chrome 或 Edge 浏览器，请安装 Edge/Chrome 或在服务端配置 SAKURA_BROWSER_PATH")
}

func pickFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// isBrowserHeadlessForced reports whether the server environment has no graphical display or
// explicitly enforces headless Chromium (e.g., Docker containers) so requests cannot fail trying to open X11 windows.
func isBrowserHeadlessForced() bool {
	if os.Getenv("SAKURA_BROWSER_FORCE_HEADLESS") == "1" {
		return true
	}
	if runtime.GOOS == "linux" && strings.TrimSpace(os.Getenv("DISPLAY")) == "" && strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
		return true
	}
	return false
}

func launchCDPSession(ctx context.Context, opts cdpLaunchOptions) (*cdpSession, error) {
	browserPath, err := findChromiumBrowser()
	if err != nil {
		return nil, err
	}
	debugPort, err := pickFreePort()
	if err != nil {
		return nil, err
	}
	profileDir, err := os.MkdirTemp("", "sakura-gpt-browser-*")
	if err != nil {
		return nil, err
	}

	args := []string{
		fmt.Sprintf("--remote-debugging-port=%d", debugPort),
		"--remote-debugging-address=127.0.0.1",
		"--user-data-dir=" + profileDir,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-default-apps",
		"--disable-sync",
		"--disable-popup-blocking",
		"--window-size=1280,900",
	}
	if strings.Contains(strings.ToLower(filepath.Base(browserPath)), "edge") {
		args = append(args, "--inprivate")
	} else {
		args = append(args, "--incognito")
	}
	isHeadless := opts.Headless || isBrowserHeadlessForced()
	if isHeadless {
		args = append(args, "--headless=new", "--disable-gpu")
	} else if os.Getenv("SAKURA_BROWSER_VIRTUAL_DISPLAY") == "1" || os.Getenv("SAKURA_BROWSER_NO_SANDBOX") == "1" {
		// In Docker Xvfb virtual display mode there is no Vulkan/GPU device; without --disable-gpu
		// Alpine Chromium's GPU process crashes in a loop and stalls CDP Page.enable until timeout.
		args = append(args, "--disable-gpu")
		if runtime.GOOS == "linux" && strings.TrimSpace(os.Getenv("DISPLAY")) != "" {
			args = append(args, "--ozone-platform=x11")
		}
	}
	// Only enabled via server-side container configuration (never from HTTP input) for Docker Chromium.
	if os.Getenv("SAKURA_BROWSER_NO_SANDBOX") == "1" {
		args = append(args, "--no-sandbox", "--disable-dev-shm-usage")
	}
	if p := strings.TrimSpace(opts.Proxy); p != "" {
		args = append(args, "--proxy-server="+p, "--proxy-bypass-list=localhost;127.0.0.1;[::1]")
	}
	args = append(args, "about:blank")

	cmd := exec.Command(browserPath, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(profileDir)
		return nil, fmt.Errorf("启动浏览器失败: %w", err)
	}

	cleanup := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = os.RemoveAll(profileDir)
	}

	wsURL, err := waitForCDPPageTarget(ctx, debugPort)
	if err != nil {
		cleanup()
		return nil, err
	}

	ws, err := dialCDPWebSocket(ctx, wsURL)
	if err != nil {
		cleanup()
		return nil, err
	}

	sess := &cdpSession{
		cmd:           cmd,
		profileDir:    profileDir,
		ws:            ws,
		headless:      isHeadless,
		pending:       make(map[int64]chan cdpResponse),
		callbackMatch: opts.CallbackMatch,
	}
	go sess.readLoop(ws)

	if err := sess.Call(ctx, "Page.enable", nil, nil); err != nil {
		sess.Close()
		return nil, err
	}
	_ = sess.Call(ctx, "Network.enable", nil, nil)
	_ = sess.Call(ctx, "Runtime.enable", nil, nil)
	if !isHeadless {
		_ = sess.Call(ctx, "Page.bringToFront", nil, nil)
	}
	if isHeadless {
		_ = sess.Call(ctx, "Emulation.setDeviceMetricsOverride", map[string]any{
			"width":             1280,
			"height":            900,
			"deviceScaleFactor": 1,
			"mobile":            false,
		}, nil)
	}
	return sess, nil
}

func waitForCDPPageTarget(ctx context.Context, port int) (string, error) {
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
		},
	}
	listURL := fmt.Sprintf("http://127.0.0.1:%d/json/list", port)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, listURL, nil)
		resp, err := client.Do(req)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			var targets []struct {
				Type                 string `json:"type"`
				URL                  string `json:"url"`
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			if json.Unmarshal(body, &targets) == nil {
				for _, t := range targets {
					if t.Type == "page" && t.WebSocketDebuggerURL != "" {
						return t.WebSocketDebuggerURL, nil
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(80 * time.Millisecond):
		}
	}
	return "", errors.New("等待本地浏览器 DevTools 端口超时")
}

func (s *cdpSession) readLoop(ws *cdpWS) {
	if ws == nil {
		return
	}
	for {
		msg, err := ws.readMessage()
		if err != nil {
			s.mu.Lock()
			s.closed = true
			s.closeErr = err
			for id, ch := range s.pending {
				close(ch)
				delete(s.pending, id)
			}
			s.mu.Unlock()
			return
		}
		var envelope struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(msg, &envelope) != nil {
			continue
		}
		if envelope.ID > 0 {
			s.mu.Lock()
			ch := s.pending[envelope.ID]
			delete(s.pending, envelope.ID)
			s.mu.Unlock()
			if ch != nil {
				ch <- cdpResponse{Result: envelope.Result, Error: envelope.Error}
			}
			continue
		}
		if envelope.Method != "" {
			s.handleEvent(envelope.Method, envelope.Params)
		}
	}
}

func (s *cdpSession) handleEvent(method string, params json.RawMessage) {
	// Always synchronize callbackMatch reads with ResetCallbackMatch writes (P1-02).
	s.callbackMu.Lock()
	match := s.callbackMatch
	s.callbackMu.Unlock()
	if match == "" {
		return
	}

	var candidate string
	switch method {
	case "Page.frameNavigated":
		var ev struct {
			Frame struct {
				URL string `json:"url"`
			} `json:"frame"`
		}
		if json.Unmarshal(params, &ev) == nil {
			candidate = ev.Frame.URL
		}
	case "Page.navigatedWithinDocument":
		var ev struct {
			URL string `json:"url"`
		}
		if json.Unmarshal(params, &ev) == nil {
			candidate = ev.URL
		}
	case "Network.requestWillBeSent":
		var ev struct {
			Request struct {
				URL string `json:"url"`
			} `json:"request"`
		}
		if json.Unmarshal(params, &ev) == nil {
			candidate = ev.Request.URL
		}
	}
	if candidate != "" && strings.Contains(candidate, match) {
		s.callbackMu.Lock()
		if s.callbackMatch == match && s.callbackURL == "" {
			s.callbackURL = candidate
		}
		s.callbackMu.Unlock()
	}
}

func (s *cdpSession) ObservedCallbackURL() string {
	s.callbackMu.Lock()
	defer s.callbackMu.Unlock()
	return s.callbackURL
}

func (s *cdpSession) ResetCallbackMatch(match string) {
	s.callbackMu.Lock()
	s.callbackMatch = match
	s.callbackURL = ""
	s.callbackMu.Unlock()
}

func (s *cdpSession) Call(ctx context.Context, method string, params any, out any) error {
	id := s.nextID.Add(1)
	ch := make(chan cdpResponse, 1)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("浏览器会话已关闭")
	}
	s.pending[id] = ch
	s.mu.Unlock()

	payload, err := json.Marshal(map[string]any{
		"id":     id,
		"method": method,
		"params": params,
	})
	if err != nil {
		return err
	}
	if err := s.ws.writeFrame(0x1, payload); err != nil {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return err
	}

	callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	select {
	case <-callCtx.Done():
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return callCtx.Err()
	case resp, ok := <-ch:
		if !ok {
			return errors.New("浏览器连接中断")
		}
		if resp.Error != nil {
			return fmt.Errorf("CDP %s: %s", method, resp.Error.Message)
		}
		if out != nil && len(resp.Result) > 0 {
			return json.Unmarshal(resp.Result, out)
		}
		return nil
	}
}

func (s *cdpSession) Navigate(ctx context.Context, targetURL string) error {
	return s.Call(ctx, "Page.navigate", map[string]any{"url": targetURL}, nil)
}

func (s *cdpSession) EvalJSON(ctx context.Context, expression string, out any) error {
	var resp struct {
		Result struct {
			Type  string          `json:"type"`
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	err := s.Call(ctx, "Runtime.evaluate", map[string]any{
		"expression":    expression,
		"returnByValue": true,
		"awaitPromise":  true,
	}, &resp)
	if err != nil {
		return err
	}
	if resp.ExceptionDetails != nil {
		return fmt.Errorf("JS error: %s", resp.ExceptionDetails.Text)
	}
	if out == nil || len(resp.Result.Value) == 0 || resp.Result.Type == "undefined" {
		return nil
	}
	return json.Unmarshal(resp.Result.Value, out)
}

func (s *cdpSession) InsertText(ctx context.Context, text string) error {
	return s.Call(ctx, "Input.insertText", map[string]any{"text": text}, nil)
}

func (s *cdpSession) CaptureViewportJPEG(ctx context.Context) ([]byte, int, int, error) {
	vpWidth, vpHeight := 1280, 900
	var metrics struct {
		CSSVisualViewport struct {
			ClientWidth  float64 `json:"clientWidth"`
			ClientHeight float64 `json:"clientHeight"`
		} `json:"cssVisualViewport"`
		VisualViewport struct {
			ClientWidth  float64 `json:"clientWidth"`
			ClientHeight float64 `json:"clientHeight"`
		} `json:"visualViewport"`
	}
	if err := s.Call(ctx, "Page.getLayoutMetrics", nil, &metrics); err == nil {
		if metrics.CSSVisualViewport.ClientWidth > 0 && metrics.CSSVisualViewport.ClientHeight > 0 {
			vpWidth = int(metrics.CSSVisualViewport.ClientWidth)
			vpHeight = int(metrics.CSSVisualViewport.ClientHeight)
		} else if metrics.VisualViewport.ClientWidth > 0 && metrics.VisualViewport.ClientHeight > 0 {
			vpWidth = int(metrics.VisualViewport.ClientWidth)
			vpHeight = int(metrics.VisualViewport.ClientHeight)
		}
	}
	var shot struct {
		Data string `json:"data"`
	}
	if err := s.Call(ctx, "Page.captureScreenshot", map[string]any{
		"format":  "jpeg",
		"quality": 78,
	}, &shot); err != nil {
		return nil, 0, 0, err
	}
	raw, err := base64.StdEncoding.DecodeString(shot.Data)
	if err != nil {
		return nil, 0, 0, err
	}
	return raw, vpWidth, vpHeight, nil
}

func (s *cdpSession) DispatchMouseClick(ctx context.Context, x, y float64) error {
	if err := s.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type": "mouseMoved",
		"x":    x,
		"y":    y,
	}, nil); err != nil {
		return err
	}
	if err := s.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type":       "mousePressed",
		"x":          x,
		"y":          y,
		"button":     "left",
		"buttons":    1,
		"clickCount": 1,
	}, nil); err != nil {
		return err
	}
	return s.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type":       "mouseReleased",
		"x":          x,
		"y":          y,
		"button":     "left",
		"buttons":    0,
		"clickCount": 1,
	}, nil)
}

func (s *cdpSession) DispatchMouseWheel(ctx context.Context, x, y, deltaX, deltaY float64) error {
	return s.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type":   "mouseWheel",
		"x":      x,
		"y":      y,
		"deltaX": deltaX,
		"deltaY": deltaY,
	}, nil)
}

func (s *cdpSession) DispatchKeyInput(ctx context.Context, key, text string) error {
	if text != "" {
		return s.InsertText(ctx, text)
	}
	type keySpec struct {
		key  string
		code string
		vk   int
	}
	specs := map[string]keySpec{
		"Enter":     {key: "Enter", code: "Enter", vk: 13},
		"Backspace": {key: "Backspace", code: "Backspace", vk: 8},
		"Tab":       {key: "Tab", code: "Tab", vk: 9},
		"Escape":    {key: "Escape", code: "Escape", vk: 27},
	}
	spec, ok := specs[key]
	if !ok {
		return errors.New("不支持的按键")
	}
	if err := s.Call(ctx, "Input.dispatchKeyEvent", map[string]any{
		"type":                  "rawKeyDown",
		"key":                   spec.key,
		"code":                  spec.code,
		"windowsVirtualKeyCode": spec.vk,
		"nativeVirtualKeyCode":  spec.vk,
	}, nil); err != nil {
		return err
	}
	if key == "Enter" {
		if err := s.Call(ctx, "Input.dispatchKeyEvent", map[string]any{
			"type":                  "char",
			"text":                  "\r",
			"unmodifiedText":        "\r",
			"key":                   spec.key,
			"code":                  spec.code,
			"windowsVirtualKeyCode": spec.vk,
			"nativeVirtualKeyCode":  spec.vk,
		}, nil); err != nil {
			return err
		}
	}
	return s.Call(ctx, "Input.dispatchKeyEvent", map[string]any{
		"type":                  "keyUp",
		"key":                   spec.key,
		"code":                  spec.code,
		"windowsVirtualKeyCode": spec.vk,
		"nativeVirtualKeyCode":  spec.vk,
	}, nil)
}

// SetPreserveWindow prevents Close() from killing a visible (non-headless) Chromium window
// or deleting its profile directory. Armed during 2FA rotation so visible desktop windows
// remain open both on failure (anti-lockout) and after verification (for manual inspection/closing),
// while headless and Docker virtual-display sessions still clean up cleanly.
func (s *cdpSession) SetPreserveWindow(preserve bool) {
	if s == nil {
		return
	}
	s.preserveOnClose.Store(preserve)
}

func (s *cdpSession) PreservesWindow() bool {
	if s == nil {
		return false
	}
	if os.Getenv("SAKURA_BROWSER_VIRTUAL_DISPLAY") == "1" {
		return false
	}
	return !s.headless && s.preserveOnClose.Load()
}

func (s *cdpSession) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	ws := s.ws
	s.ws = nil
	preserve := s.PreservesWindow()
	var cmd *exec.Cmd
	var profileDir string
	if !preserve {
		cmd = s.cmd
		s.cmd = nil
		profileDir = s.profileDir
		s.profileDir = ""
	}
	s.mu.Unlock()

	if ws != nil {
		_ = ws.Close()
	}
	if preserve {
		// Detach CDP only: keep the visible logged-in Chromium window and its profile alive.
		return
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
	if profileDir != "" {
		if os.RemoveAll(profileDir) != nil && cmd != nil {
			// On Windows, child Chromium processes can release profile locks slightly after Kill;
			// retry cleanup asynchronously so closing the authorization window returns immediately.
			go func(dir string) {
				for i := 0; i < 8; i++ {
					time.Sleep(150 * time.Millisecond)
					if os.RemoveAll(dir) == nil {
						return
					}
				}
			}(profileDir)
		}
	}
}
