package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestChataiSMSClientOpenAPIAndWebCard(t *testing.T) {
	var mu sync.Mutex
	seenReqID := ""
	allocAttempts := 0
	checkAttempts := 0
	canceledID := ""

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/sms/openapi/balance":
			if r.Header.Get("Authorization") != "Bearer test-api-key" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"ok":false,"status":"invalid_api_key","message":"invalid key"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "quota": 50, "used": 2, "remaining": 48,
				"concurrencyLimit": 30, "activeCount": 1, "allocatingCount": 0,
			})
		case "/sms/openapi/request":
			if r.Header.Get("Authorization") != "Bearer test-api-key" {
				w.WriteHeader(401)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			reqID, _ := body["requestId"].(string)
			mu.Lock()
			if seenReqID == "" {
				seenReqID = reqID
			} else if seenReqID != reqID {
				mu.Unlock()
				t.Errorf("requestId changed across allocating retry: %q vs %q", seenReqID, reqID)
				w.WriteHeader(400)
				return
			}
			allocAttempts++
			attempt := allocAttempts
			mu.Unlock()
			if attempt == 1 {
				w.WriteHeader(202)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true, "status": "allocating", "requestId": reqID, "remaining": 47,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "status": "waiting", "requestId": reqID,
				"activationId": "US_ORD_01", "phone": "18305550199", "country": "187", "remaining": 47,
			})
		case "/sms/openapi/check":
			mu.Lock()
			checkAttempts++
			n := checkAttempts
			mu.Unlock()
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": "waiting", "activationId": "US_ORD_01"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "status": "completed", "completed": true,
				"activationId": "US_ORD_01", "code": "Your OpenAI code is 842916",
			})
		case "/sms/openapi/cancel":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			canceledID, _ = body["activationId"].(string)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "status": "canceled", "activationId": canceledID, "remaining": 48,
			})
		case "/sms/api/current":
			if r.Header.Get("X-SMS-Access") != "SMS-TEST-CARD-01" {
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "message": "暂无进行中订单"})
		case "/sms/api/request":
			if r.Header.Get("X-SMS-Access") != "SMS-TEST-CARD-01" {
				w.WriteHeader(401)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "status": "waiting", "activationId": "WEB_ORD_01", "phone": "14155550123", "country": "187",
			})
		case "/sms/api/check":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "status": "received", "activationId": "WEB_ORD_01", "code": "654321",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Helpers
	if got := normalizeSMSBaseURL("https://chataiapi.online/sms/"); got != "https://chataiapi.online" {
		t.Fatalf("normalizeSMSBaseURL got %q", got)
	}
	if e164, nat, ok := normalizeUSPhone("18305550199"); !ok || e164 != "+18305550199" || nat != "8305550199" {
		t.Fatalf("normalizeUSPhone mismatch: %q %q %v", e164, nat, ok)
	}
	if !isSMSWebCardKey("sms-abcd-1234") || isSMSWebCardKey("sk_live_abc") {
		t.Fatal("isSMSWebCardKey detection failed")
	}

	// OpenAPI balance + allocating retry + check + cancel
	cfg := codexSMSConfig{BaseURL: srv.URL + "/sms/", APIKey: "test-api-key", Country: "187", Enabled: true}
	bal, err := smsCheckBalance(context.Background(), srv.Client(), cfg)
	if err != nil || !bal.OK || bal.Mode != "openapi" || bal.Remaining != 48 {
		t.Fatalf("smsCheckBalance openapi failed: %+v err=%v", bal, err)
	}

	// Fast retry test: call check/cancel directly + request with allocating retry (uses 5s wait on 202, so allow 10s ctx).
	reqCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	order, err := smsRequestNumber(reqCtx, srv.Client(), cfg, nil)
	if err != nil || order.ActivationID != "US_ORD_01" || order.Phone != "18305550199" {
		t.Fatalf("smsRequestNumber openapi failed: %+v err=%v", order, err)
	}
	code, err := smsPollCode(reqCtx, srv.Client(), cfg, order, 50*time.Millisecond, 5*time.Second, nil)
	if err != nil || code != "842916" || !order.Completed {
		t.Fatalf("smsPollCode openapi failed: code=%q err=%v", code, err)
	}
	cancelOrder := &smsOrder{ActivationID: "US_ORD_CANCEL", Phone: "18305550100"}
	if _, err := smsCancelOrder(context.Background(), srv.Client(), cfg, cancelOrder, nil); err != nil {
		t.Fatalf("smsCancelOrder failed: %v", err)
	}
	mu.Lock()
	gotCanceled := canceledID
	mu.Unlock()
	if gotCanceled != "US_ORD_CANCEL" {
		t.Fatalf("expected cancel for US_ORD_CANCEL, got %q", gotCanceled)
	}

	// Web card mode
	webCfg := codexSMSConfig{BaseURL: srv.URL, APIKey: "SMS-TEST-CARD-01", Country: "187", Enabled: true}
	webBal, err := smsCheckBalance(context.Background(), srv.Client(), webCfg)
	if err != nil || !webBal.OK || webBal.Mode != "web_card" {
		t.Fatalf("smsCheckBalance web_card failed: %+v err=%v", webBal, err)
	}
	webOrder, err := smsRequestNumber(context.Background(), srv.Client(), webCfg, nil)
	if err != nil || !webOrder.IsWebCard || webOrder.ActivationID != "WEB_ORD_01" {
		t.Fatalf("smsRequestNumber web_card failed: %+v err=%v", webOrder, err)
	}
	webCode, err := smsPollCode(context.Background(), srv.Client(), webCfg, webOrder, 50*time.Millisecond, 5*time.Second, nil)
	if err != nil || webCode != "654321" {
		t.Fatalf("smsPollCode web_card failed: code=%q err=%v", webCode, err)
	}
}

func TestCodexOAuthWithAutoSMSPhoneVerificationEndToEnd(t *testing.T) {
	if _, err := findChromiumBrowser(); err != nil {
		t.Skipf("no browser binary installed for CDP E2E test: %v", err)
	}

	var mu sync.Mutex
	smsOrderSeq := 0
	canceledOrders := make([]string, 0)
	submittedPhones := make([]string, 0)
	submittedSMSCode := ""

	// Mock chataiapi.online SMS API
	smsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "Bearer e2e-sms-key" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/sms/openapi/request":
			mu.Lock()
			smsOrderSeq++
			n := smsOrderSeq
			mu.Unlock()
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true, "status": "waiting", "activationId": "US_BAD_1", "phone": "18305550001", "country": "187",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "status": "waiting", "activationId": "US_GOOD_2", "phone": "18305550002", "country": "187",
			})
		case "/sms/openapi/cancel":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id, _ := body["activationId"].(string)
			mu.Lock()
			canceledOrders = append(canceledOrders, id)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": "canceled", "activationId": id})
		case "/sms/openapi/check":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id, _ := body["activationId"].(string)
			if id == "US_GOOD_2" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true, "status": "completed", "completed": true, "activationId": id, "code": "739204",
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "status": "waiting", "activationId": id})
		default:
			http.NotFound(w, r)
		}
	}))
	defer smsSrv.Close()

	// Mock OpenAI OAuth flow requiring Email -> Password -> Phone (rejects 1st number, accepts 2nd) -> SMS Code -> Callback
	const wantEmail = "sms-user@example.invalid"
	const wantPass = "Pass#SMS2026"
	var lastRedirect, lastState string

	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth/authorize":
			mu.Lock()
			lastRedirect = r.URL.Query().Get("redirect_uri")
			lastState = r.URL.Query().Get("state")
			mu.Unlock()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>Log in</title></head><body>
				<form method="POST" action="/login/email">
					<input type="email" name="email" autocomplete="username" />
					<button type="submit">Continue</button>
				</form></body></html>`)
		case "/login/email":
			_ = r.ParseForm()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>Enter password</title></head><body>
				<form method="POST" action="/login/password">
					<input type="password" name="password" autocomplete="current-password" />
					<button type="submit">Continue</button>
				</form></body></html>`)
		case "/login/password":
			_ = r.ParseForm()
			http.Redirect(w, r, "/phone-verification", http.StatusSeeOther)
		case "/phone-verification":
			errBanner := ""
			if r.URL.Query().Get("err") == "1" {
				errBanner = `<div role="alert" class="error-message">This phone number is already linked to the maximum number of accounts.</div>`
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>Verify your phone number</title></head><body>
				<h1>Verify your phone number</h1>
				%s
				<form method="POST" action="/phone-verification/submit">
					<select name="country"><option value="CN">China (+86)</option><option value="US">United States (+1)</option></select>
					<input type="tel" name="phoneNumber" autocomplete="tel-national" placeholder="Phone number" />
					<button type="submit">Send code via SMS</button>
				</form></body></html>`, errBanner)
		case "/phone-verification/submit":
			_ = r.ParseForm()
			phone := strings.TrimSpace(r.FormValue("phoneNumber"))
			country := strings.TrimSpace(r.FormValue("country"))
			mu.Lock()
			submittedPhones = append(submittedPhones, country+":"+phone)
			mu.Unlock()
			if strings.HasSuffix(phone, "0001") {
				http.Redirect(w, r, "/phone-verification?err=1", http.StatusSeeOther)
				return
			}
			if country != "US" || phone != "8305550002" {
				http.Redirect(w, r, "/phone-verification?err=1", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/phone-verification/code", http.StatusSeeOther)
		case "/phone-verification/code":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>Enter SMS code</title></head><body>
				<h1>Enter the code we sent to +1 830-555-0002 via SMS</h1>
				<form method="POST" action="/phone-verification/verify">
					<input name="code" inputmode="numeric" autocomplete="one-time-code" />
					<button type="submit">Verify</button>
				</form></body></html>`)
		case "/phone-verification/verify":
			_ = r.ParseForm()
			code := strings.TrimSpace(r.FormValue("code"))
			mu.Lock()
			submittedSMSCode = code
			redir, st := lastRedirect, lastState
			mu.Unlock()
			if code != "739204" {
				http.Error(w, "bad sms code", 400)
				return
			}
			http.Redirect(w, r, redir+"?code=sms-verified-auth-code&state="+url.QueryEscape(st), http.StatusSeeOther)
		case "/oauth/token":
			accessJWT := makeSyntheticJWT(map[string]any{
				"exp": time.Now().Add(24 * time.Hour).Unix(),
				"https://api.openai.com/auth": map[string]any{
					"chatgpt_account_id": "acct-sms-e2e-001",
					"chatgpt_user_id":    "user-sms-e2e-001",
					"chatgpt_plan_type":  "plus",
				},
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  accessJWT,
				"refresh_token": "rt-sms-e2e-secret",
				"id_token":      "id-sms-e2e",
				"expires_in":    3600,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer oauthSrv.Close()

	srv := &Server{client: &http.Client{Timeout: 10 * time.Second}}
	mgr := &codexAutomationManager{}
	mgr.setEndpoints(codexAutomationEndpoints{
		AuthorizeURL:       oauthSrv.URL + "/oauth/authorize",
		TokenURL:           oauthSrv.URL + "/oauth/token",
		ChatGPTLoginURL:    oauthSrv.URL + "/oauth/authorize",
		ChatGPTSecurityURL: oauthSrv.URL + "/security",
		CallbackPort:       0,
		SMSPollInterval:    80 * time.Millisecond,
	})

	job, err := mgr.startJob(srv, 1, codexJobRequest{
		Mode:           codexModeExtract,
		Headless:       true,
		TimeoutSeconds: 45,
		SMSEnabled:     true,
		SMSAPIKey:      "e2e-sms-key",
		SMSCountry:     "187",
		SMSBaseURL:     smsSrv.URL,
	}, []GPTAccountInput{{Email: wantEmail, Password: wantPass}})
	if err != nil {
		t.Fatalf("startJob failed: %v", err)
	}

	deadline := time.Now().Add(35 * time.Second)
	var snap codexJobSnapshot
	for time.Now().Before(deadline) {
		snap = job.snapshot(true)
		if snap.Status == "completed" || snap.Status == "failed" || snap.Status == "cancelled" {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if snap.Status != "completed" || snap.ExtractedCount != 1 {
		t.Fatalf("expected completed E2E SMS extraction, got status=%s extracted=%d results=%+v logs=%+v", snap.Status, snap.ExtractedCount, snap.Results, snap.Logs)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(canceledOrders) != 1 || canceledOrders[0] != "US_BAD_1" {
		t.Fatalf("expected rejected first phone order US_BAD_1 to be canceled for refund, got %v", canceledOrders)
	}
	if len(submittedPhones) != 2 || submittedPhones[0] != "US:8305550001" || submittedPhones[1] != "US:8305550002" {
		t.Fatalf("unexpected submitted phones: %v", submittedPhones)
	}
	if submittedSMSCode != "739204" {
		t.Fatalf("expected submitted SMS code 739204, got %q", submittedSMSCode)
	}
}
