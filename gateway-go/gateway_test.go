package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"time"
)

func TestBuildUpstreamURL(t *testing.T) {
	cases := []struct {
		base, path, want string
		wantErr          bool
	}{
		{"http://127.0.0.1:9000", "/v1/chat/completions", "http://127.0.0.1:9000/v1/chat/completions", false},
		{"http://127.0.0.1:9000/", "/v1/chat/completions", "http://127.0.0.1:9000/v1/chat/completions", false},
		{"http://127.0.0.1:9000/v1", "/v1/chat/completions", "http://127.0.0.1:9000/v1/chat/completions", false},
		{"http://127.0.0.1:9000/v1/", "/v1/responses", "http://127.0.0.1:9000/v1/responses", false},
		{"https://api.example.com/openai/v1", "/v1/chat/completions", "https://api.example.com/openai/v1/chat/completions", false},
		{"https://api.example.com/custom/v2", "/v1/messages", "https://api.example.com/custom/v2/messages", false},
		{"https://api.example.com/proxy", "/v1/messages", "https://api.example.com/proxy/v1/messages", false},
		{"https://api.example.com/v1/chat/completions", "/v1/chat/completions", "https://api.example.com/v1/chat/completions", false},
		{"https://api.example.com/v1?api-version=2024-10-01", "/v1/responses", "", true},
		{"https://private:secret@api.example.com/v1", "/v1/responses", "", true},
		{"https://api.example.com/v1#fragment", "/v1/responses", "", true},
		{"ftp://example.com", "/v1/chat/completions", "", true},
	}
	for _, tc := range cases {
		got, err := BuildUpstreamURL(tc.base, tc.path)
		if (err != nil) != tc.wantErr {
			t.Fatalf("BuildUpstreamURL(%q, %q) err=%v wantErr=%v", tc.base, tc.path, err, tc.wantErr)
		}
		if got != tc.want {
			t.Fatalf("BuildUpstreamURL(%q, %q) = %q, want %q", tc.base, tc.path, got, tc.want)
		}
	}
}

func TestBuildUpstreamHeaders(t *testing.T) {
	in := http.Header{}
	in.Set("Authorization", "Bearer sk-client-secret")
	in.Set("X-Api-Key", "client-x-key")
	in.Set("Cookie", "sid=evil")
	in.Set("X-Forwarded-For", "1.2.3.4")
	in.Set("User-Agent", "sakura-test/1.0")
	in.Set("Openai-Beta", "assistants=v2")
	in.Set("Anthropic-Beta", "prompt-caching-2024-07-31")

	hOpenAI := BuildUpstreamHeaders(in, "openai", "/v1/chat/completions", "up-openai-key")
	if got := hOpenAI.Get("Authorization"); got != "Bearer up-openai-key" {
		t.Fatalf("openai Authorization=%q", got)
	}
	if hOpenAI.Get("X-Api-Key") != "" || hOpenAI.Get("Cookie") != "" || hOpenAI.Get("X-Forwarded-For") != "" || hOpenAI.Get("Anthropic-Beta") != "" {
		t.Fatalf("unexpected leaked header in openai headers: %v", hOpenAI)
	}
	if hOpenAI.Get("User-Agent") != "sakura-test/1.0" || hOpenAI.Get("Openai-Beta") != "assistants=v2" {
		t.Fatalf("allowlisted headers missing: %v", hOpenAI)
	}

	hAnth := BuildUpstreamHeaders(in, "anthropic", "/v1/messages", "up-anth-key")
	if got := hAnth.Get("X-Api-Key"); got != "up-anth-key" {
		t.Fatalf("anthropic X-Api-Key=%q", got)
	}
	if hAnth.Get("Authorization") != "" {
		t.Fatalf("anthropic should not send Authorization: %q", hAnth.Get("Authorization"))
	}
	if hAnth.Get("Anthropic-Version") != "2023-06-01" {
		t.Fatalf("missing default Anthropic-Version: %q", hAnth.Get("Anthropic-Version"))
	}
	if hAnth.Get("Anthropic-Beta") != "prompt-caching-2024-07-31" || hAnth.Get("Openai-Beta") != "" {
		t.Fatalf("missing Anthropic-Beta")
	}
}

func TestRewriteModelAndStream(t *testing.T) {
	raw := []byte(`{"model":"virt-mini","max_tokens":128,"temperature":0.2,"messages":[{"role":"user","content":"hi"}]}`)
	vm, maxOut, isStream, m, err := ParseProxyRequest(raw)
	if err != nil || vm != "virt-mini" || maxOut != 128 || isStream {
		t.Fatalf("unexpected parse: vm=%q maxOut=%d stream=%v err=%v", vm, maxOut, isStream, err)
	}
	rewritten, err := RewriteModel(m, "gpt-4o-mini")
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(rewritten, &out); err != nil {
		t.Fatal(err)
	}
	if out["model"] != "gpt-4o-mini" || out["temperature"] != 0.2 {
		t.Fatalf("unexpected rewritten body: %s", string(rewritten))
	}

	_, _, isStream, _, err = ParseProxyRequest([]byte(`{"model":"gpt-4o-mini","stream":true}`))
	if err != nil || !isStream {
		t.Fatalf("expected stream=true detection")
	}
}

func TestRedirectPolicy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	var sameHostSrv *httptest.Server
	sameHostSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross":
			http.Redirect(w, r, target.URL, http.StatusFound)
		case "/same":
			http.Redirect(w, r, sameHostSrv.URL+"/ok", http.StatusFound)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer sameHostSrv.Close()

	client := NewUpstreamHTTPClient()
	if _, err := client.Get(sameHostSrv.URL + "/cross"); err == nil || !strings.Contains(err.Error(), "cross-host redirect blocked") {
		t.Fatalf("expected cross-host redirect block, got err=%v", err)
	}
	resp, err := client.Get(sameHostSrv.URL + "/same")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected same-host loopback redirect to succeed, got resp=%v err=%v", resp, err)
	}
	resp.Body.Close()
}

func TestExactMicroUSDBilling(t *testing.T) {
	gptMini := Pricing{
		Model:                "gpt-4o-mini",
		InputMicroPer1M:      150_000,
		OutputMicroPer1M:     600_000,
		CacheReadMicroPer1M:  75_000,
		CacheWriteMicroPer1M: 150_000,
	}
	// OpenAI chat: prompt_tokens=1000 includes cached_tokens=400 -> 600 uncached + 400 cached + 200 out
	// (600*150_000 + 400*75_000 + 200*600_000) / 1_000_000 = 240 micro-USD
	chatUsage := ParseUsage("/v1/chat/completions", []byte(`{"usage":{"prompt_tokens":1000,"completion_tokens":200,"prompt_tokens_details":{"cached_tokens":400}}}`))
	gotChat, err := CalculateCostMicro(gptMini, chatUsage)
	if err != nil || gotChat != 240 {
		t.Fatalf("gpt-4o-mini chat cost=%d err=%v, want 240 (usage=%+v)", gotChat, err, chatUsage)
	}

	// OpenAI responses: input_tokens=1000 includes cached_tokens=400 -> same 240 micro-USD
	respUsage := ParseUsage("/v1/responses", []byte(`{"usage":{"input_tokens":1000,"output_tokens":200,"input_tokens_details":{"cached_tokens":400}}}`))
	gotResp, err := CalculateCostMicro(gptMini, respUsage)
	if err != nil || gotResp != 240 {
		t.Fatalf("gpt-4o-mini responses cost=%d err=%v, want 240", gotResp, err)
	}

	// Round half up on 1 GPT-4o-mini input token: 0.15 micro-USD rounds to 0
	gotRounded, err := CalculateCostMicro(gptMini, TokenUsage{InputTokens: 1})
	if err != nil || gotRounded != 0 {
		t.Fatalf("rounded cost=%d err=%v, want 0", gotRounded, err)
	}

	// Anthropic claude-sonnet-4-6: input_tokens is exclusive of cache read/write
	// (1000*3_000_000 + 500*15_000_000 + 2000*300_000 + 400*3_750_000) / 1_000_000 = 12_600 micro-USD
	claude := Pricing{
		Model:                "claude-sonnet-4-6",
		InputMicroPer1M:      3_000_000,
		OutputMicroPer1M:     15_000_000,
		CacheReadMicroPer1M:  300_000,
		CacheWriteMicroPer1M: 3_750_000,
	}
	anthUsage := ParseUsage("/v1/messages", []byte(`{"usage":{"input_tokens":1000,"output_tokens":500,"cache_read_input_tokens":2000,"cache_creation_input_tokens":400}}`))
	gotAnth, err := CalculateCostMicro(claude, anthUsage)
	if err != nil || gotAnth != 12_600 {
		t.Fatalf("claude-sonnet-4-6 cost=%d err=%v, want 12600 (usage=%+v)", gotAnth, err, anthUsage)
	}

	// Decimal USD parsing without float64 drift
	if v, err := ParseUSDToMicro("1.5"); err != nil || v != 1_500_000 {
		t.Fatalf("ParseUSDToMicro(1.5)=%d err=%v", v, err)
	}
	if v, err := ParseUSDToMicro("0.000001"); err != nil || v != 1 {
		t.Fatalf("ParseUSDToMicro(0.000001)=%d err=%v", v, err)
	}
	if _, err := ParseUSDToMicro("-1"); err == nil {
		t.Fatalf("expected error on negative usd")
	}
	if _, err := ParseUSDToMicro("1.0000001"); err == nil {
		t.Fatalf("expected error on >6 decimal places")
	}
}

func TestAESGCMChannelSecret(t *testing.T) {
	key, _ := hex.DecodeString("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	st, err := NewStore(nil, key)
	if err != nil {
		t.Fatal(err)
	}
	n1, c1, err := st.EncryptSecret("sk-upstream-secret")
	if err != nil {
		t.Fatal(err)
	}
	n2, c2, err := st.EncryptSecret("sk-upstream-secret")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(n1, n2) || bytes.Equal(c1, c2) {
		t.Fatalf("expected unique nonce/ciphertext per encryption")
	}
	plain, err := st.DecryptSecret(n1, c1)
	if err != nil || plain != "sk-upstream-secret" {
		t.Fatalf("decrypt=%q err=%v", plain, err)
	}
	c1[0] ^= 0xff
	if _, err := st.DecryptSecret(n1, c1); err == nil {
		t.Fatalf("expected authentication error on tampered ciphertext")
	}
}

func TestEndToEndLoopbackPG(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("SAKURA_DATABASE_URL"))
	if dsn == "" {
		t.Skip("SAKURA_DATABASE_URL not set; skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test DSN")
	}
	host := cfg.ConnConfig.Host
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		t.Fatal("test database must be loopback")
	}
	bootstrap, err := pgxpool.NewWithConfig(ctx, cfg.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer bootstrap.Close()
	schemaID, err := randomHex(6)
	if err != nil {
		t.Fatal(err)
	}
	schema := "sakura_test_" + schemaID
	if _, err := bootstrap.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	key, _ := hex.DecodeString("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	store, err := NewStore(pool, key)
	if err != nil {
		t.Fatal(err)
	}
	suffix, _ := randomHex(4)
	adminName := "admin_" + suffix
	if err := store.MigrateAndSeed(ctx, adminName, "admin-pass-123"); err != nil {
		t.Fatal(err)
	}
	if err := store.MigrateAndSeed(ctx, "second_"+suffix, "second-secret-123"); err == nil {
		t.Fatal("a second bootstrap super administrator was accepted")
	}
	var superAdminCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE role='SUPER_ADMIN'`).Scan(&superAdminCount); err != nil || superAdminCount != 1 {
		t.Fatalf("expected one root, got %d (%v)", superAdminCount, err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/chat/completions":
			if r.Header.Get("Authorization") != "Bearer up-openai-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"id":"chatcmpl-1","usage":{"prompt_tokens":1000,"completion_tokens":200,"prompt_tokens_details":{"cached_tokens":400}}}`))
		case "/v1/responses":
			var request struct {
				Model  string `json:"model"`
				Stream bool   `json:"stream"`
			}
			if json.NewDecoder(r.Body).Decode(&request) != nil || request.Model != "gpt-4o-mini" || r.Header.Get("Authorization") != "Bearer up-responses-secret" {
				http.Error(w, "invalid upstream request", 400)
				return
			}
			if request.Stream {
				w.Header().Set("Content-Type", "text/event-stream")
				io.WriteString(w, "event: response.created\ndata: {\"type\":\"response.created\"}\n\n")
				w.(http.Flusher).Flush()
				io.WriteString(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":1000,\"output_tokens\":200,\"input_tokens_details\":{\"cached_tokens\":400}}}}\n\n")
			} else {
				io.WriteString(w, `{"usage":{"input_tokens":1000,"output_tokens":200,"input_tokens_details":{"cached_tokens":400}}}`)
			}

		case "/v1/messages":
			if r.Header.Get("X-Api-Key") != "up-anth-secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"id":"msg-1","usage":{"input_tokens":1000,"output_tokens":500,"cache_read_input_tokens":2000,"cache_creation_input_tokens":400}}`))
		case "/gemini/v1beta/models/gemini-3.5-flash-lite:generateContent":
			if r.Header.Get("X-Goog-Api-Key") != "up-gemini-secret" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Api-Key") != "" {
				http.Error(w, "incorrect authentication", 401)
				return
			}
			var body struct {
				Contents []geminiContent `json:"contents"`
			}
			if json.NewDecoder(r.Body).Decode(&body) != nil || len(body.Contents) != 1 || len(body.Contents[0].Parts) != 1 || body.Contents[0].Parts[0].Text != "hi" {
				http.Error(w, "incorrect model request", 400)
				return
			}
			io.WriteString(w, `{"candidates":[{"content":{"parts":[{"text":"hi back"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":100,"cachedContentTokenCount":20,"candidatesTokenCount":10,"thoughtsTokenCount":5}}`)

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	server := NewServer(store, nil)
	server.reviewJournal = reviewJournal(t.TempDir())
	gw := httptest.NewServer(server.Handler())
	defer gw.Close()

	doJSON := func(method, path, bearer string, body any) *http.Response {
		var rdr bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&rdr).Encode(body)
		}
		req, err := http.NewRequest(method, gw.URL+path, &rdr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// 1. Login admin
	resp := doJSON("POST", "/portal/api/v1/login", "", map[string]string{"username": adminName, "password": "admin-pass-123"})
	var loginRes struct {
		Token string `json:"token"`
		Role  string `json:"role"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginRes)
	resp.Body.Close()
	if resp.StatusCode != 200 || loginRes.Token == "" || loginRes.Role != "SUPER_ADMIN" {
		t.Fatalf("admin login failed: status=%d res=%+v", resp.StatusCode, loginRes)
	}

	// 2. Create user + addCredit $1.5
	userName := "user_" + suffix
	resp = doJSON("POST", "/admin/api/v1/users", loginRes.Token, map[string]string{"username": userName, "password": "user-pass-123"})
	var createdUser User
	_ = json.NewDecoder(resp.Body).Decode(&createdUser)
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("create user status=%d", resp.StatusCode)
	}
	resp = doJSON("POST", "/admin/api/v1/users/"+itoa(createdUser.ID)+"/credit", loginRes.Token, map[string]any{"usd": 1.5})
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("addCredit status=%d", resp.StatusCode)
	}

	// 3. Create custom-provider channels
	vmOpenAI := "gpt-4o-mini"
	resp = doJSON("POST", "/admin/api/v1/channels/custom-provider", loginRes.Token, map[string]string{
		"name": "local-openai", "protocol": "openai", "baseUrl": upstream.URL + "/v1",
		"apiKey": "up-openai-secret", "virtualModel": vmOpenAI, "upstreamModel": "gpt-4o-mini",
	})
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("create openai channel status=%d", resp.StatusCode)
	}

	resp = doJSON("POST", "/admin/api/v1/channels/custom-provider", loginRes.Token, map[string]string{
		"name": "local-anth", "protocol": "anthropic", "baseUrl": upstream.URL,
		"apiKey": "up-anth-secret", "virtualModel": "claude-sonnet-4-6", "upstreamModel": "claude-sonnet-4-6",
	})
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("create anthropic channel status=%d", resp.StatusCode)
	}

	resp = doJSON("POST", "/admin/api/v1/channels/custom-provider", loginRes.Token, map[string]string{
		"name": "local-responses", "protocol": "OPENAI_RESPONSES", "baseUrl": upstream.URL + "/v1/",
		"apiKey": "up-responses-secret", "virtualModel": "response-fixture", "upstreamModel": "gpt-4o-mini",
	})
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("responses provider status=%d", resp.StatusCode)
	}

	resp = doJSON("POST", "/admin/api/v1/channels/custom-provider", loginRes.Token, map[string]string{
		"name": "local-gemini", "protocol": "GEMINI", "baseUrl": upstream.URL + "/gemini/v1beta/",
		"apiKey": "up-gemini-secret", "virtualModel": "gemini-fixture", "upstreamModel": "gemini-3.5-flash-lite",
	})
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatalf("gemini provider status=%d", resp.StatusCode)
	}

	// 4. User login + create key {name, groupId: 0}
	resp = doJSON("POST", "/portal/api/v1/login", "", map[string]string{"username": userName, "password": "user-pass-123"})
	var uLogin struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&uLogin)
	resp.Body.Close()

	checkStatus := func(resp *http.Response, want int) {
		t.Helper()
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d", resp.Request.Method, resp.Request.URL.Path, resp.StatusCode, want)
		}
	}
	rolePath := "/admin/api/v1/users/" + itoa(createdUser.ID) + "/role"
	checkStatus(doJSON("PUT", rolePath, uLogin.Token, map[string]string{"role": "ADMIN"}), 403)
	checkStatus(doJSON("PUT", rolePath, loginRes.Token, map[string]string{"role": "ADMIN"}), 200)
	checkStatus(doJSON("PUT", rolePath, uLogin.Token, map[string]string{"role": "USER"}), 403)
	checkStatus(doJSON("PUT", rolePath, loginRes.Token, map[string]string{"role": "USER"}), 200)
	checkStatus(doJSON("PUT", rolePath, uLogin.Token, map[string]string{"role": "ADMIN"}), 403)
	checkStatus(doJSON("POST", "/portal/api/v1/keys", uLogin.Token, map[string]any{"name": "missing group"}), 400)
	checkStatus(doJSON("POST", "/portal/api/v1/keys", uLogin.Token, map[string]any{"name": "invalid-group", "groupId": 9999}), 404)
	resp = doJSON("POST", "/portal/api/v1/keys", uLogin.Token, map[string]any{"name": "default", "groupId": 0})
	var keyRes struct {
		ID     int64  `json:"id"`
		APIKey string `json:"apiKey"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&keyRes)
	resp.Body.Close()
	if resp.StatusCode != 201 || keyRes.APIKey == "" {
		t.Fatalf("create key failed: status=%d", resp.StatusCode)
	}

	// A known client alias must not be billed as a different, unknown upstream model.
	checkStatus(doJSON("POST", "/admin/api/v1/channels/custom-provider", loginRes.Token, map[string]string{
		"name": "unpriced", "protocol": "OPENAI_CHAT", "baseUrl": upstream.URL, "apiKey": "placeholder", "virtualModel": "claude-sonnet-4-6", "upstreamModel": "unlisted-model",
	}), 201)
	checkStatus(doJSON("POST", "/v1/chat/completions", keyRes.APIKey, map[string]string{"model": "claude-sonnet-4-6"}), 503)

	// 5. Proxy /v1/chat/completions (cost=240) and /v1/messages (cost=12600)
	resp = doJSON("POST", "/v1/chat/completions", keyRes.APIKey, map[string]any{"model": "gpt-4o-mini", "max_tokens": 200, "messages": []any{}})
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("chat proxy status=%d", resp.StatusCode)
	}
	resp = doJSON("POST", "/v1/messages", keyRes.APIKey, map[string]any{"model": "claude-sonnet-4-6", "max_tokens": 500, "messages": []any{}})
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("messages proxy status=%d", resp.StatusCode)
	}

	checkStatus(doJSON("POST", "/v1/responses", keyRes.APIKey, map[string]any{"model": "response-fixture", "max_output_tokens": 200}), 200)
	resp = doJSON("POST", "/v1/responses", keyRes.APIKey, map[string]any{"model": "response-fixture", "max_output_tokens": 200, "stream": true})
	streamBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" || !strings.Contains(string(streamBody), "event: response.completed") {
		t.Fatalf("bad response SSE, status=%d, err=%v", resp.StatusCode, err)
	}

	resp = doJSON("POST", "/v1/messages", keyRes.APIKey, map[string]any{"model": "gemini-fixture", "max_tokens": 50, "messages": []map[string]string{{"role": "user", "content": "hi"}}})
	var geminiReply struct {
		Model   string       `json:"model"`
		Content []geminiPart `json:"content"`
	}
	err = json.NewDecoder(resp.Body).Decode(&geminiReply)
	resp.Body.Close()
	if resp.StatusCode != 200 || err != nil || geminiReply.Model != "gemini-fixture" || len(geminiReply.Content) != 1 || geminiReply.Content[0].Text != "hi back" {
		t.Fatalf("invalid translated Gemini response: %d (%v)", resp.StatusCode, err)
	}

	resp = doJSON("GET", "/portal/api/v1/balance?version=1", uLogin.Token, nil)
	var balRes struct {
		BalanceMicro int64 `json:"balance_micro"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&balRes)
	resp.Body.Close()
	wantBal := int64(1_500_000 - 240 - 12_600 - 240 - 240 - 62)
	if balRes.BalanceMicro != wantBal {
		t.Fatalf("balance_micro=%d, want %d", balRes.BalanceMicro, wantBal)
	}

	resp = doJSON("GET", "/portal/api/v1/usage?trend=true", uLogin.Token, nil)
	var actualUsage struct {
		Summary struct {
			Requests int64 `json:"requests"`
			Cost     int64 `json:"cost_micro"`
		}
		Data []any `json:"data"`
	}
	err = json.NewDecoder(resp.Body).Decode(&actualUsage)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || actualUsage.Summary.Requests != 5 || actualUsage.Summary.Cost != 1_500_000-wantBal || len(actualUsage.Data) != 5 {
		t.Fatalf("wrong portal usage summary: %+v, err=%v", actualUsage, err)
	}

	for _, section := range []string{"overview", "by-model", "by-channel", "timeseries"} {
		path := "/admin/api/v1/stats/" + section
		checkStatus(doJSON("GET", path, uLogin.Token, nil), 403)
		resp := doJSON("GET", path, loginRes.Token, nil)
		var result struct {
			Requests int64    `json:"requests"`
			Errors   int64    `json:"errors"`
			Cost     int64    `json:"cost_micro"`
			Avg      *float64 `json:"avg_ms"`
			Data     []struct {
				Requests int64 `json:"requests"`
			} `json:"data"`
		}
		err := json.NewDecoder(resp.Body).Decode(&result)
		resp.Body.Close()
		if resp.StatusCode != 200 || err != nil {
			t.Fatalf("statistics %s status=%d (%v)", section, resp.StatusCode, err)
		}
		if section == "overview" {
			if result.Requests != 5 || result.Errors != 0 || result.Cost != 1_500_000-wantBal || result.Avg == nil {
				t.Fatalf("bad overview: %+v", result)
			}
		} else {
			var total int64
			for _, row := range result.Data {
				total += row.Requests
			}
			if total != 5 {
				t.Fatalf("statistics %s total=%d", section, total)
			}
		}
	}

	const logsPath = "/admin/api/v1/logs"
	checkStatus(doJSON("GET", logsPath, uLogin.Token, nil), 403)
	checkStatus(doJSON("GET", logsPath+"?from=2026-11-30&to=2026-11-01", loginRes.Token, nil), 400)
	resp = doJSON("GET", logsPath+"?model=response-fixture&status=200&size=1", loginRes.Token, nil)
	var page struct {
		Total int `json:"total"`
		Data  []struct {
			ID     string `json:"request_id"`
			Stream bool   `json:"gateway_stream"`
		} `json:"data"`
	}
	err = json.NewDecoder(resp.Body).Decode(&page)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || page.Total != 2 || len(page.Data) != 1 || page.Data[0].ID == "" {
		t.Fatalf("invalid filtered admin logs: %+v (%v)", page, err)
	}
	checkStatus(doJSON("GET", logsPath+"/"+page.Data[0].ID, uLogin.Token, nil), 403)
	checkStatus(doJSON("GET", logsPath+"/"+page.Data[0].ID, loginRes.Token, nil), 200)
	checkStatus(doJSON("GET", logsPath+"/unknown", loginRes.Token, nil), 404)

	// 6. Concurrent reserve safety + exact 429 contract on insufficient balance
	brokeUser, err := store.CreateUser(ctx, "broke_"+suffix, "pass123", "USER")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddCredit(ctx, brokeUser.ID, 500, "small credit"); err != nil {
		t.Fatal(err)
	}
	brokeKeyInfo, brokeKey, err := store.CreateAPIKey(ctx, brokeUser.ID, 0, "k")
	if err != nil {
		t.Fatal(err)
	}

	secondKey, _, err := store.CreateAPIKey(ctx, brokeUser.ID, 0, "second")
	if err != nil {
		t.Fatal(err)
	}

	// 10 concurrent 200-micro reserves against 500-micro balance -> at most 2 succeed, 8 get ErrInsufficientBalance
	chatChannels, err := store.channelCandidates(ctx, "/v1/chat/completions", vmOpenAI, 0)
	if err != nil {
		t.Fatal(err)
	}
	var okCount, insuffCount atomic.Int32
	var wg sync.WaitGroup
	var firstReqID string
	var mu sync.Mutex
	for i := 0; i < 10; i++ {
		keyID := brokeKeyInfo.ID
		if i%2 == 0 {
			keyID = secondKey.ID
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			rid, _ := NewRequestID()
			err := store.Reserve(ctx, ReserveParams{
				RequestID: rid, UserID: brokeUser.ID, APIKeyID: keyID, ChannelID: chatChannels[0].ID,
				Endpoint: "/v1/chat/completions", VirtualModel: "gpt-4o-mini", UpstreamModel: "gpt-4o-mini",
				ReserveMicro: 200,
			})
			if err == nil {
				okCount.Add(1)
				mu.Lock()
				if firstReqID == "" {
					firstReqID = rid
				}
				mu.Unlock()
			} else if err == ErrInsufficientBalance {
				insuffCount.Add(1)
			} else {
				t.Errorf("reserve error: %v", err)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 2 || insuffCount.Load() != 8 {
		t.Fatalf("concurrent reserve: ok=%d insuff=%d, want 2 and 8", okCount.Load(), insuffCount.Load())
	}

	// Idempotent settlement
	applied1, bal1, err := store.Settle(ctx, SettleParams{RequestID: firstReqID, UserID: brokeUser.ID, HTTPStatus: 200, CostMicro: 50})
	if err != nil || !applied1 || bal1 != 250 {
		t.Fatalf("first settle: applied=%v bal=%d err=%v", applied1, bal1, err)
	}
	applied2, bal2, err := store.Settle(ctx, SettleParams{RequestID: firstReqID, UserID: brokeUser.ID, HTTPStatus: 200, CostMicro: 50})
	if err != nil || applied2 || bal2 != 250 {
		t.Fatalf("second settle should be no-op: applied=%v bal=%d err=%v", applied2, bal2, err)
	}

	// Verify HTTP 429 payload on insufficient balance
	resp = doJSON("POST", "/v1/messages", brokeKey, map[string]any{"model": "claude-sonnet-4-6", "max_tokens": 1000})
	var errBody struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Code    string `json:"code"`
		} `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&errBody)
	resp.Body.Close()
	if resp.StatusCode != 429 || errBody.Error.Code != "rate_limit_exceeded" || errBody.Error.Type != "rate_limit_error" || errBody.Error.Message != "Too Many Requests" {
		t.Fatalf("unexpected 429 response: status=%d body=%+v", resp.StatusCode, errBody)
	}
	t.Run("billing reconciliation and negative balance", func(t *testing.T) {
		verifyBillingRecovery(t, server, doJSON, loginRes.Token, uLogin.Token, keyRes.APIKey)
	})
	t.Run("subscription pools through scoped user keys and mock upstreams", func(t *testing.T) {
		verifySubscriptionPools(t, store, loginRes.Token, uLogin.Token, keyRes.APIKey)
	})
	t.Run("HTTP idle-first channels", func(t *testing.T) {
		verifyHTTPIdleFirst(t, store, gw.URL, keyRes.APIKey)
	})
	t.Run("versioned custom channel operations", func(t *testing.T) {
		channelPath := "/admin/api/v1/channels"
		var conf struct {
			Version int64
			Data    []Channel
		}
		resp := doJSON("GET", channelPath, loginRes.Token, nil)
		if err := json.NewDecoder(resp.Body).Decode(&conf); err != nil || resp.StatusCode != 200 {
			t.Fatalf("load channels (%v)", err)
		}
		resp.Body.Close()
		var id int64
		for _, channel := range conf.Data {
			if channel.Name == "local-openai" {
				id = channel.ID
				break
			}
		}
		if id == 0 {
			t.Fatal("editable direct channel not found")
		}
		urlWithVersion := func(v int64) string { return channelPath + "/" + itoa(id) + "?version=" + itoa(v) }
		payload := map[string]any{"name": "changed-direct-channel", "protocol": "OPENAI_CHAT", "baseUrl": "http://127.0.0.1:9", "virtualModel": vmOpenAI, "upstreamModel": "gpt-4o-mini", "enabled": true}
		checkStatus(doJSON("PUT", urlWithVersion(conf.Version), loginRes.Token, payload), 400)
		payload["baseUrl"] = upstream.URL + "/v1"
		checkStatus(doJSON("PUT", urlWithVersion(conf.Version-1), loginRes.Token, payload), 409)
		checkStatus(doJSON("PUT", urlWithVersion(conf.Version), loginRes.Token, payload), 200)
		routes, err := store.channelCandidates(ctx, "/v1/chat/completions", vmOpenAI, 0)
		if err != nil || len(routes) != 1 || routes[0].Name != "changed-direct-channel" {
			t.Fatalf("updated channel not in route table (%v)", err)
		}
		secret, err := store.DecryptSecret(routes[0].nonce, routes[0].ciphertext)
		if err != nil || secret != "up-openai-secret" {
			t.Fatal("credential did not survive same-origin edit")
		}
		checkStatus(doJSON("GET", "/admin/api/v1/models", loginRes.Token, nil), 200)
		checkStatus(doJSON("PATCH", urlWithVersion(conf.Version+1)+"&enabled=false", loginRes.Token, nil), 200)
		if _, err := store.channelCandidates(ctx, "/v1/chat/completions", vmOpenAI, 0); !errors.Is(err, ErrNotFound) {
			t.Fatal("paused channel still routed")
		}
		checkStatus(doJSON("DELETE", urlWithVersion(conf.Version+2), loginRes.Token, nil), 200)
		checkStatus(doJSON("PATCH", urlWithVersion(conf.Version+3)+"&enabled=true", loginRes.Token, nil), 404)
	})

	checkStatus(doJSON("GET", "/admin/api/v1/keys", uLogin.Token, nil), 403)
	checkStatus(doJSON("DELETE", "/admin/api/v1/keys/"+itoa(keyRes.ID), uLogin.Token, nil), 403)
	checkStatus(doJSON("DELETE", "/admin/api/v1/keys/"+itoa(keyRes.ID), loginRes.Token, nil), 200)
	checkStatus(doJSON("GET", "/v1/models", keyRes.APIKey, nil), 401)
	checkStatus(doJSON("POST", "/v1/chat/completions", keyRes.APIKey, map[string]string{"model": vmOpenAI}), 401)
	resp = doJSON("GET", "/admin/api/v1/keys", loginRes.Token, nil)
	meta, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || !strings.Contains(string(meta), `"revoked_by":"`+adminName+`"`) || strings.Contains(string(meta), keyRes.APIKey) {
		t.Fatalf("revocation audit missing or raw key exposed (%v)", err)
	}

	t.Run("subscription inventory and portal MFA", func(t *testing.T) {
		const inventory = "/admin/api/v1/subscription-accounts"
		checkStatus(doJSON("GET", inventory, uLogin.Token, nil), 403)
		r := doJSON("GET", inventory, loginRes.Token, nil)
		data, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || r.StatusCode != 200 || !bytes.Contains(data, []byte(`"provider"`)) || bytes.Contains(data, []byte("credential")) || bytes.Contains(data, []byte("fixture-")) || bytes.Contains(data, []byte("identity")) {
			t.Fatal("invalid account inventory")
		}
		post := func(path, token string, body map[string]string, status int) map[string]any {
			t.Helper()
			r := doJSON("POST", "/portal/api/v1/"+path, token, body)
			defer r.Body.Close()
			if r.StatusCode != status {
				t.Fatalf("%s: status %d, want %d", path, r.StatusCode, status)
			}
			var out map[string]any
			if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
				t.Fatal(err)
			}
			return out
		}
		login := func(code string, status int) map[string]any {
			return post("login", "", map[string]string{"username": userName, "password": "user-pass-123", "code": code}, status)
		}
		start := func(session, code string, status int) map[string]any {
			return post("mfa/start", session, map[string]string{"password": "user-pass-123", "code": code}, status)
		}
		confirm := func(session, code string, status int) map[string]any {
			return post("mfa/confirm", session, map[string]string{"code": code}, status)
		}
		other := login("", 200)["token"].(string)
		setup := start(uLogin.Token, "", 200)
		confirm(other, "123456", 409)
		confirm(uLogin.Token, "bad", 400)
		code, err := totp.GenerateCode(setup["secret"].(string), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		codes := confirm(uLogin.Token, code, 200)["codes"].([]any)
		checkStatus(doJSON("GET", "/portal/api/v1/session", other, nil), 401)
		login("", 401)
		login(code, 401)
		recovered := login(codes[0].(string), 200)["token"].(string)
		login(codes[0].(string), 401)
		next := start(recovered, "", 200)
		newCode, err := totp.GenerateCode(next["secret"].(string), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		fresh := confirm(recovered, newCode, 200)["codes"].([]any)
		login(codes[1].(string), 401)
		checkStatus(doJSON("GET", "/portal/api/v1/session", recovered, nil), 401)
		if _, err := store.pool.Exec(ctx, `UPDATE portal_mfa SET last_step=-1 WHERE user_id=$1`, createdUser.ID); err != nil {
			t.Fatal(err)
		}
		good := login(newCode, 200)["token"].(string)
		login(newCode, 401)
		start(good, "", 403)
		for range 4 {
			login("bad", 401)
		}
		login(fresh[0].(string), 401)
	})

}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestUpstreamReusesBurstConnections(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.RemoteAddr)
	}))
	defer upstream.Close()
	client := NewUpstreamHTTPClient()
	defer client.CloseIdleConnections()
	peers := make(map[string]bool)
	for range 2 {
		// Hold response bodies open until the entire burst has a connection.
		var bodies []io.ReadCloser
		for range defaultChannelMaxInFlight {
			resp, err := client.Get(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			bodies = append(bodies, resp.Body)
		}
		for _, body := range bodies {
			peer, err := io.ReadAll(body)
			body.Close()
			if err != nil {
				t.Fatal(err)
			}
			peers[string(peer)] = true
		}
	}
	if len(peers) != defaultChannelMaxInFlight {
		t.Fatalf("two bursts used %d connections, want %d", len(peers), defaultChannelMaxInFlight)
	}
}
