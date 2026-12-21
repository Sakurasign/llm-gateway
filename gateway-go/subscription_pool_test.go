package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type subscriptionFixtureTransport func(*http.Request) (*http.Response, error)

func (f subscriptionFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func verifySubscriptionPools(t *testing.T, store *Store, rootToken, userToken, directKey string) {
	t.Helper()
	seen := make(chan string, 20)
	var workRefreshCalls atomic.Int32
	var codexRefreshCalls atomic.Int32
	unblock := make(chan struct{})
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			if r.ParseForm() != nil || r.Form.Get("grant_type") != "refresh_token" || r.Form.Get("refresh_token") != "codex-fixture-refresh" || r.Form.Get("client_id") != codexOAuthClient || r.Header.Get("Authorization") != "" {
				w.WriteHeader(400)
				return
			}
			codexRefreshCalls.Add(1)
			io.WriteString(w, `{"access_token":"codex-fixture-10","refresh_token":"codex-fixture-rotated","expires_in":3600}`)
			return
		}
		if r.URL.Path == "/v2/plugin/auth/token/refresh" {
			if r.Header.Get("X-Refresh-Token") != "work-refresh-fixture" || r.Header.Get("X-User-Id") != "work-uid" || r.Header.Get("Authorization") != "" {
				w.WriteHeader(400)
				return
			}
			workRefreshCalls.Add(1)
			io.WriteString(w, `{"code":0,"data":{"accessToken":"work-fixture","refreshToken":"work-fixture-rotated","expiresIn":3600}}`)
			return
		}
		var body map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || string(body["stream"]) != "true" {
			http.Error(w, "invalid request body", 400)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		switch r.URL.Path {
		case "/backend-api/codex/responses":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer codex-fixture-") ||
				r.Header.Get("Chatgpt-Account-Id") == "forged" || r.Header.Get("Chatgpt-Account-Id") == "" || r.Header.Get("Originator") != "codex_cli_rs" ||
				r.Header.Get("X-Api-Key") != "" || string(body["store"]) != "false" || string(body["model"]) != `"gpt-4o-mini"` ||
				string(body["input"]) != `[{"content":[{"text":"hi","type":"input_text"}],"role":"user","type":"message"}]` || body["temperature"] != nil {
				http.Error(w, "invalid Codex request", 400)
				return
			}
			select {
			case seen <- r.Header.Get("Authorization"):
			case <-r.Context().Done():
				return
			}
			select {
			case <-unblock:
			case <-r.Context().Done():
				return
			}
			io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":8,\"output_tokens\":8}}}\n\n")
		case "/v2/chat/completions":
			if r.Header.Get("Authorization") != "Bearer work-fixture" || r.Header.Get("X-User-Id") != "work-uid" || r.Header.Get("X-Device-Token") != "work-device" ||
				r.Header.Get("Origin") != "https://www.workbuddy.ai" || !strings.Contains(string(body["stream_options"]), `"include_usage":true`) {
				http.Error(w, "invalid WorkBuddy request", 400)
				return
			}
			switch string(body["model"]) {
			case `"gpt-4o-mini"`:
				io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"he\"}}]}\n\ndata: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"llo\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":8}}\n\ndata: [DONE]\n\n")
			case `"hy4flash"`:
				// Simulate a free WorkBuddy model that omits usage chunks in SSE.
				io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"free-wb\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
			case `"hy4trunc"`:
				// Simulate a truncated WorkBuddy stream (EOF without [DONE]).
				io.WriteString(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\"}}]}\n\n")
			default:
				http.Error(w, "invalid WorkBuddy model", 400)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	defer mock.Close()
	defer func() {
		select {
		case <-unblock:
		default:
			close(unblock)
		}
	}()
	target, err := url.Parse(mock.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := NewUpstreamHTTPClient()
	transport := http.DefaultTransport
	client.Transport = subscriptionFixtureTransport(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "chatgpt.com", "auth.openai.com", "www.workbuddy.ai":
			copy := r.Clone(r.Context())
			copy.URL.Scheme, copy.URL.Host = target.Scheme, target.Host
			return transport.RoundTrip(copy)
		default:
			return nil, fmt.Errorf("unmocked subscription target")
		}
	})
	gateway := httptest.NewServer(NewServer(store, client).Handler())
	defer gateway.Close()
	userClient := &http.Client{Timeout: 8 * time.Second}
	do := func(method, path, token string, body any) (int, []byte, string, error) {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		r, err := http.NewRequest(method, gateway.URL+path, bytes.NewReader(data))
		if err != nil {
			return 0, nil, "", err
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("ChatGPT-Account-Id", "forged")
		r.Header.Set("X-Api-Key", "forged")
		res, err := userClient.Do(r)
		if err != nil {
			return 0, nil, "", err
		}
		defer res.Body.Close()
		payload, err := io.ReadAll(res.Body)
		return res.StatusCode, payload, res.Header.Get("X-Request-Id"), err
	}
	check := func(method, path, token string, data any, want int) ([]byte, string) {
		t.Helper()
		status, b, id, err := do(method, path, token, data)
		if err != nil || status != want {
			t.Fatalf("%s %s status=%d expected=%d (%v)", method, path, status, want, err)
		}
		return b, id
	}
	expires := time.Now().Add(time.Hour).Unix()
	creds := make([]subscriptionCredential, 0, 10)
	for i := 1; i <= 10; i++ {
		creds = append(creds, subscriptionCredential{AccessToken: fmt.Sprintf("codex-fixture-%d", i), AccountID: fmt.Sprintf("account-fixture-%d", i), ExpiresAt: expires})
	}
	creds[9].ExpiresAt = time.Now().Add(-time.Hour).Unix()
	creds[9].RefreshToken = "codex-fixture-refresh"
	adminPath := "/admin/api/v1/subscription-pools"
	pool := func(name, model, provider, upstream string, accounts []subscriptionCredential) int64 {
		t.Helper()
		payload := map[string]any{"name": name, "provider": provider, "models": []map[string]string{{"model": model, "upstreamModel": upstream}}, "accounts": accounts}
		b, _ := check("POST", adminPath, rootToken, payload, 201)
		var result struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(b, &result); err != nil || result.ID <= 0 {
			t.Fatalf("invalid group (%v)", err)
		}
		return result.ID
	}
	check("POST", adminPath, userToken, map[string]string{}, 403)
	codex := pool("Codex mock", "codex-mock", codexProtocol, "gpt-4o-mini", creds)
	work := pool("WorkBuddy mock", "work-mock", workBuddyProtocol, "global:gpt-4o-mini", []subscriptionCredential{
		{AccessToken: "expired-work-fixture", UID: "work-uid", Realm: "global", DeviceToken: "work-device", ExpiresAt: time.Now().Add(-time.Hour).Unix(), RefreshToken: "work-refresh-fixture"},
		{AccessToken: "unused-cn-fixture", UID: "work-uid", Realm: "cn", ExpiresAt: expires},
	})
	b, _ := check("GET", "/portal/api/v1/groups", userToken, nil, 200)
	if !strings.Contains(string(b), "Codex mock") || !strings.Contains(string(b), "WorkBuddy mock") {
		t.Fatal("missing personal key groups")
	}
	create := func(groupID int64) string {
		t.Helper()
		b, _ := check("POST", "/portal/api/v1/keys", userToken, map[string]any{"groupId": groupID, "name": "pool-fixture"}, 201)
		var k struct {
			APIKey string `json:"apiKey"`
		}
		if err := json.Unmarshal(b, &k); err != nil || k.APIKey == "" {
			t.Fatalf("key creation failed (%v)", err)
		}
		return k.APIKey
	}
	codexKey, workKey := create(codex), create(work)
	b, _ = check("GET", "/v1/models", codexKey, nil, 200)
	if !strings.Contains(string(b), "codex-mock") || strings.Contains(string(b), "work-mock") || strings.Contains(string(b), "gpt-4o-mini") {
		t.Fatal("API key model listings exceed group")
	}
	check("POST", "/v1/responses", directKey, map[string]any{"model": "codex-mock", "stream": true}, 404)
	check("POST", "/v1/chat/completions", codexKey, map[string]any{"model": "work-mock", "stream": true}, 404)
	check("POST", "/v1/responses", codexKey, map[string]any{"model": "codex-mock", "stream": true, "previous_response_id": "unsupported"}, 400)
	_, workID := check("POST", "/v1/chat/completions", workKey, map[string]any{"model": "work-mock", "stream": true}, 200)
	results := make(chan error, 11)
	send := func() {
		status, body, _, err := do("POST", "/v1/responses", codexKey, map[string]any{"model": "codex-mock", "stream": true, "input": "hi", "temperature": 0})
		if err != nil || status != 200 || !strings.Contains(string(body), "response.completed") {
			err = fmt.Errorf("Codex request failed status=%d (%v)", status, err)
		}
		results <- err
	}
	for range 10 {
		go send()
	}
	seenAuth := map[string]bool{}
	waitAuth := func() string {
		t.Helper()
		select {
		case auth := <-seen:
			return auth
		case err := <-results:
			t.Fatalf("request finished before release (%v)", err)
		case <-time.After(5 * time.Second):
			t.Fatal("subscription upstream did not receive requests")
		}
		return ""
	}
	for range 10 {
		auth := waitAuth()
		if seenAuth[auth] {
			t.Fatal("subscription scheduler reused a busy account while idle accounts remained")
		}
		seenAuth[auth] = true
	}
	go send()
	if auth := waitAuth(); auth != "Bearer codex-fixture-10" {
		t.Fatalf("non-idle fallback did not follow pool order: got %q", auth)
	}
	close(unblock)
	for range 11 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	b, _ = check("POST", "/v1/responses", codexKey, map[string]any{"model": "codex-mock", "input": "hi"}, 200)
	if !strings.Contains(string(b), `"input_tokens":8`) || strings.Contains(string(b), "data:") {
		t.Fatal("Codex completion was not collected into JSON")
	}
	b, _ = check("POST", "/v1/chat/completions", workKey, map[string]any{"model": "work-mock"}, 200)
	if !strings.Contains(string(b), `"content":"hello"`) || strings.Contains(string(b), "data:") {
		t.Fatal("WorkBuddy completion was not assembled into JSON")
	}

	if workRefreshCalls.Load() != 1 || codexRefreshCalls.Load() != 1 {
		t.Fatalf("unexpected OAuth refresh counts work=%d codex=%d", workRefreshCalls.Load(), codexRefreshCalls.Load())
	}
	adminList, _ := check("GET", adminPath, rootToken, nil, 200)
	if !strings.Contains(string(adminList), "Codex mock") || strings.Contains(string(adminList), "codex-fixture") || strings.Contains(string(adminList), "work-refresh-fixture") {
		t.Fatal("subscription list missing safe metadata or exposed a credential")
	}
	check("PUT", adminPath+"/"+itoa(codex)+"/enabled", userToken, map[string]bool{"enabled": false}, 403)
	check("PUT", adminPath+"/"+itoa(codex)+"/enabled", rootToken, map[string]bool{"enabled": false}, 200)
	check("POST", "/v1/responses", codexKey, map[string]any{"model": "codex-mock", "input": "hi"}, 404)
	b, _ = check("GET", "/v1/models", codexKey, nil, 200)
	if strings.Contains(string(b), "codex-mock") {
		t.Fatal("disabled group still exposes a model")
	}

	b, _ = check("GET", "/admin/api/v1/logs/"+workID, rootToken, nil, 200)
	if !strings.Contains(string(b), `"billing_status":"SETTLED"`) || !strings.Contains(string(b), `"billing_mode":"SUBSCRIPTION"`) || strings.Contains(string(b), `"account_id":null`) || !strings.Contains(string(b), `"cost_micro":0`) || !strings.Contains(string(b), `"reserved_micro":0`) {
		t.Fatalf("WorkBuddy usage did not settle free: %s", string(b))
	}

	// Verify Codex still strictly requires pricing, while WorkBuddy allows arbitrary unpriced models freely ($0).
	check("POST", adminPath, rootToken, map[string]any{
		"name":     "Codex Unpriced Reject",
		"provider": codexProtocol,
		"models":   []map[string]string{{"model": "codex-unpriced", "upstreamModel": "global:hy4flash"}},
		"accounts": []subscriptionCredential{},
	}, 400)
	wbFreePool := pool("WorkBuddy Free Open", "wb-hy4flash", workBuddyProtocol, "global:hy4flash", []subscriptionCredential{
		{AccessToken: "work-fixture", UID: "work-uid", Realm: "global", DeviceToken: "work-device", ExpiresAt: expires},
	})
	// Create a $0-balance user and verify they can see the unpriced WorkBuddy pool, list its model, and call it with $0 cost.
	check("POST", "/admin/api/v1/users", rootToken, map[string]any{"username": "wb-zero-user", "password": "wb-zero-password", "role": "USER"}, 201)
	zeroLoginRaw, _ := check("POST", "/portal/api/v1/login", "", map[string]any{"username": "wb-zero-user", "password": "wb-zero-password"}, 200)
	var zeroLogin struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(zeroLoginRaw, &zeroLogin); err != nil || zeroLogin.Token == "" {
		t.Fatalf("zero-balance user login failed: %v", err)
	}
	b, _ = check("GET", "/portal/api/v1/groups", zeroLogin.Token, nil, 200)
	if !strings.Contains(string(b), "WorkBuddy Free Open") {
		t.Fatalf("unpriced WorkBuddy pool missing from portal groups: %s", string(b))
	}
	zeroKeyRaw, _ := check("POST", "/portal/api/v1/keys", zeroLogin.Token, map[string]any{"groupId": wbFreePool, "name": "wb-free-key"}, 201)
	var zeroKeyObj struct {
		APIKey string `json:"apiKey"`
	}
	if err := json.Unmarshal(zeroKeyRaw, &zeroKeyObj); err != nil || zeroKeyObj.APIKey == "" {
		t.Fatalf("zero-balance WorkBuddy key creation failed: %v", err)
	}
	b, _ = check("GET", "/v1/models", zeroKeyObj.APIKey, nil, 200)
	if !strings.Contains(string(b), `"id":"wb-hy4flash"`) {
		t.Fatalf("unpriced WorkBuddy model missing from /v1/models: %s", string(b))
	}
	b, wbFreeReqID := check("POST", "/v1/chat/completions", zeroKeyObj.APIKey, map[string]any{"model": "wb-hy4flash"}, 200)
	if !strings.Contains(string(b), `"content":"free-wb"`) {
		t.Fatalf("unpriced WorkBuddy chat completion failed: %s", string(b))
	}
	b, _ = check("GET", "/admin/api/v1/logs/"+wbFreeReqID, rootToken, nil, 200)
	if !strings.Contains(string(b), `"billing_status":"SETTLED"`) || !strings.Contains(string(b), `"cost_micro":0`) || !strings.Contains(string(b), `"reserved_micro":0`) {
		t.Fatalf("unpriced WorkBuddy free request did not settle cleanly: %s", string(b))
	}
	b, _ = check("GET", "/admin/api/v1/pricing", rootToken, nil, 200)
	if !strings.Contains(string(b), `"model":"wb-hy4flash"`) || !strings.Contains(string(b), `"source":"FREE"`) {
		t.Fatalf("WorkBuddy model missing FREE pricing status: %s", string(b))
	}

	// Regression checks for P1-new01, P2-new01, P2-new02, and truncated free SSE:
	ctx := context.Background()
	var zeroUserID, paidChID, wbChID, wbKeyID int64
	if err := store.pool.QueryRow(ctx, `SELECT id FROM users WHERE username='wb-zero-user'`).Scan(&zeroUserID); err != nil {
		t.Fatalf("lookup zero user: %v", err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT id FROM channels WHERE protocol=$1 LIMIT 1`, codexProtocol).Scan(&paidChID); err != nil {
		t.Fatalf("lookup paid channel: %v", err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT id FROM channels WHERE pool_group_id=$1 LIMIT 1`, wbFreePool).Scan(&wbChID); err != nil {
		t.Fatalf("lookup wb channel: %v", err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT id FROM api_keys WHERE user_id=$1 LIMIT 1`, zeroUserID).Scan(&wbKeyID); err != nil {
		t.Fatalf("lookup wb key: %v", err)
	}
	// P2-new01: paid channel must reject ReserveMicro==0; free channel must reject ReserveMicro>0.
	if err := store.Reserve(ctx, ReserveParams{RequestID: "req_paid_zero_reject", UserID: zeroUserID, APIKeyID: wbKeyID, ChannelID: paidChID, Endpoint: "/v1/responses", VirtualModel: "codex-mock", UpstreamModel: "gpt-4o-mini", ReserveMicro: 0}); err == nil {
		t.Fatal("paid channel unexpectedly accepted zero ReserveMicro")
	}
	if err := store.Reserve(ctx, ReserveParams{RequestID: "req_wb_nonzero_reject", UserID: zeroUserID, APIKeyID: wbKeyID, ChannelID: wbChID, Endpoint: "/v1/chat/completions", VirtualModel: "wb-hy4flash", UpstreamModel: "global:hy4flash", ReserveMicro: 1}); err == nil {
		t.Fatal("WorkBuddy channel unexpectedly accepted non-zero ReserveMicro")
	}
	// P1-new01: expired WorkBuddy reservation finalizes idempotently as REFUNDED ($0), never REVIEW_REQUIRED, and rejects non-zero settlement.
	const expiredWBReq = "req_wb_expired_free_01"
	if err := store.Reserve(ctx, ReserveParams{RequestID: expiredWBReq, UserID: zeroUserID, APIKeyID: wbKeyID, ChannelID: wbChID, Endpoint: "/v1/chat/completions", VirtualModel: "wb-hy4flash", UpstreamModel: "global:hy4flash", ReserveMicro: 0}); err != nil {
		t.Fatalf("reserve free wb request: %v", err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE request_logs SET created_at=now()-interval '11 minutes' WHERE request_id=$1`, expiredWBReq); err != nil {
		t.Fatalf("age wb reservation: %v", err)
	}
	if err := store.flagExpiredReservations(ctx); err != nil {
		t.Fatalf("flagExpiredReservations(1): %v", err)
	}
	if err := store.flagExpiredReservations(ctx); err != nil {
		t.Fatalf("flagExpiredReservations(2): %v", err)
	}
	var stStatus string
	var stCost, userBal int64
	if err := store.pool.QueryRow(ctx, `SELECT status, cost_micro FROM request_logs WHERE request_id=$1`, expiredWBReq).Scan(&stStatus, &stCost); err != nil || stStatus != "REFUNDED" || stCost != 0 {
		t.Fatalf("expired free wb status=%s cost=%d (%v)", stStatus, stCost, err)
	}
	// Direct Settle and HTTP reconcile with non-zero cost MUST be rejected for free WorkBuddy requests.
	if _, _, err := store.Settle(ctx, SettleParams{RequestID: expiredWBReq, UserID: zeroUserID, CostMicro: 1, HTTPStatus: 200}); !errors.Is(err, ErrFreeRequestCost) {
		t.Fatalf("direct Settle non-zero on free wb expected ErrFreeRequestCost, got: %v", err)
	}
	const forcedReviewWBReq = "req_wb_review_guard_01"
	if err := store.Reserve(ctx, ReserveParams{RequestID: forcedReviewWBReq, UserID: zeroUserID, APIKeyID: wbKeyID, ChannelID: wbChID, Endpoint: "/v1/chat/completions", VirtualModel: "wb-hy4flash", UpstreamModel: "global:hy4flash", ReserveMicro: 0}); err != nil {
		t.Fatalf("reserve review guard wb: %v", err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE request_logs SET status='REVIEW_REQUIRED' WHERE request_id=$1`, forcedReviewWBReq); err != nil {
		t.Fatalf("force review state: %v", err)
	}
	check("POST", "/admin/api/v1/reconciliation/"+forcedReviewWBReq, rootToken, map[string]any{"action": "settle", "cost_micro": 1, "evidence": "should reject"}, 400)
	check("POST", "/admin/api/v1/reconciliation/"+forcedReviewWBReq, rootToken, map[string]any{"action": "settle", "cost_micro": 0, "evidence": "zero allowed"}, 200)
	// Journal replay (flagReview) on a RESERVED free request must finalize idempotently at $0 (REFUNDED).
	const journalWBReq = "req_wb_journal_free_01"
	if err := store.Reserve(ctx, ReserveParams{RequestID: journalWBReq, UserID: zeroUserID, APIKeyID: wbKeyID, ChannelID: wbChID, Endpoint: "/v1/chat/completions", VirtualModel: "wb-hy4flash", UpstreamModel: "global:hy4flash", ReserveMicro: 0}); err != nil {
		t.Fatalf("reserve journal wb: %v", err)
	}
	if err := store.flagReview(ctx, journalWBReq, reviewObservation{Reason: "upstream_transport_error", Status: 502}); err != nil {
		t.Fatalf("flagReview(1) free wb: %v", err)
	}
	if err := store.flagReview(ctx, journalWBReq, reviewObservation{Reason: "upstream_transport_error", Status: 502}); err != nil {
		t.Fatalf("flagReview(2) free wb idempotent: %v", err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT status, cost_micro FROM request_logs WHERE request_id=$1`, journalWBReq).Scan(&stStatus, &stCost); err != nil || stStatus != "REFUNDED" || stCost != 0 {
		t.Fatalf("journal free wb status=%s cost=%d (%v)", stStatus, stCost, err)
	}
	if err := store.pool.QueryRow(ctx, `SELECT balance_micro FROM users WHERE id=$1`, zeroUserID).Scan(&userBal); err != nil || userBal != 0 {
		t.Fatalf("zero user balance drifted to %d (%v)", userBal, err)
	}
	// Truncated WorkBuddy SSE (no [DONE]) must record REFUNDED, not SETTLED.
	wbTruncPool := pool("WorkBuddy Trunc", "wb-hy4trunc", workBuddyProtocol, "global:hy4trunc", []subscriptionCredential{
		{AccessToken: "work-fixture", UID: "work-uid", Realm: "global", DeviceToken: "work-device", ExpiresAt: expires},
	})
	truncKeyRaw, _ := check("POST", "/portal/api/v1/keys", zeroLogin.Token, map[string]any{"groupId": wbTruncPool, "name": "wb-trunc-key"}, 201)
	var truncKeyObj struct {
		APIKey string `json:"apiKey"`
	}
	_ = json.Unmarshal(truncKeyRaw, &truncKeyObj)
	_, truncStreamID := check("POST", "/v1/chat/completions", truncKeyObj.APIKey, map[string]any{"model": "wb-hy4trunc", "stream": true}, 200)
	b, _ = check("GET", "/admin/api/v1/logs/"+truncStreamID, rootToken, nil, 200)
	if !strings.Contains(string(b), `"billing_status":"REFUNDED"`) || !strings.Contains(string(b), `"cost_micro":0`) {
		t.Fatalf("truncated WorkBuddy SSE should be REFUNDED at $0: %s", string(b))
	}
	check("POST", "/v1/chat/completions", truncKeyObj.APIKey, map[string]any{"model": "wb-hy4trunc"}, 502)

	// P2-new02: ensureDefaultCodexPool must produce unique names beyond 20 disabled pools.
	var rootID int64
	if err := store.pool.QueryRow(ctx, `SELECT id FROM users WHERE role='SUPER_ADMIN' LIMIT 1`).Scan(&rootID); err != nil {
		t.Fatalf("lookup super admin: %v", err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE groups SET subscription_enabled=FALSE WHERE subscription_provider=$1`, codexProtocol); err != nil {
		t.Fatalf("disable codex pools: %v", err)
	}
	seenDefaultNames := make(map[string]bool)
	for i := 0; i < 23; i++ {
		pid, err := store.ensureDefaultCodexPool(ctx, rootID)
		if err != nil {
			t.Fatalf("ensureDefaultCodexPool(%d): %v", i, err)
		}
		var pname string
		if err := store.pool.QueryRow(ctx, `SELECT name FROM groups WHERE id=$1`, pid).Scan(&pname); err != nil {
			t.Fatalf("read default pool name: %v", err)
		}
		if seenDefaultNames[pname] {
			t.Fatalf("duplicate default Codex pool name %q at iteration %d", pname, i)
		}
		seenDefaultNames[pname] = true
		if _, err := store.pool.Exec(ctx, `UPDATE groups SET subscription_enabled=FALSE WHERE id=$1`, pid); err != nil {
			t.Fatalf("disable created default pool: %v", err)
		}
	}
}
