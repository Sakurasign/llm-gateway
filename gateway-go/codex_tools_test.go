package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
)

func makeSyntheticJWT(payload map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	body, _ := json.Marshal(payload)
	pl := base64.RawURLEncoding.EncodeToString(body)
	return hdr + "." + pl + ".synthetic-sig"
}

func TestCodexFormatsSub2AndCockpit(t *testing.T) {
	exp := time.Now().Add(24 * time.Hour).Unix()
	accessJWT := makeSyntheticJWT(map[string]any{
		"exp": exp,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-synthetic-001",
			"chatgpt_user_id":    "user-synthetic-001",
			"organization_id":    "org-synthetic-001",
			"chatgpt_plan_type":  "plus",
		},
	})
	idJWT := makeSyntheticJWT(map[string]any{
		"sub":           "auth0|synthetic-001",
		"email":         "demo@example.invalid",
		"auth_provider": "auth0",
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-synthetic-001",
			"chatgpt_user_id":    "user-synthetic-001",
			"chatgpt_plan_type":  "plus",
		},
	})

	secret, err := NormalizeTOTPSecret("otpauth://totp/OpenAI:demo@example.invalid?secret=jbsw-y3dp-ehpk-3pxp&issuer=OpenAI&algorithm=SHA1&digits=6&period=30")
	if err != nil || secret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("NormalizeTOTPSecret got %q err=%v", secret, err)
	}
	// Reject HOTP and unsupported TOTP parameters (P2-03).
	for _, badURI := range []string{
		"otpauth://hotp/OpenAI:demo@example.invalid?secret=JBSWY3DPEHPK3PXP&counter=1",
		"otpauth://totp/OpenAI:demo@example.invalid?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256",
		"otpauth://totp/OpenAI:demo@example.invalid?secret=JBSWY3DPEHPK3PXP&digits=8",
		"otpauth://totp/OpenAI:demo@example.invalid?secret=JBSWY3DPEHPK3PXP&period=60",
	} {
		if _, err := NormalizeTOTPSecret(badURI); err == nil {
			t.Fatalf("expected NormalizeTOTPSecret to reject %q", badURI)
		}
	}

	uri, qr, err := RenderTOTPQRDataURL("demo@example.invalid", secret)
	if err != nil || !strings.HasPrefix(uri, "otpauth://totp/") || !strings.HasPrefix(qr, "data:image/png;base64,") {
		t.Fatalf("RenderTOTPQRDataURL failed: uri=%q qrLen=%d err=%v", uri, len(qr), err)
	}

	acc := CodexExtractedAccount{
		AccessToken:     accessJWT,
		RefreshToken:    "rt-synthetic-001",
		IDToken:         idJWT,
		Email:           "demo@example.invalid",
		AccountPassword: "synthetic-password",
		TwoFactorSecret: secret,
	}

	// 1. Sub2API export & re-import round-trip.
	sub2 := BuildSub2APIExport([]CodexExtractedAccount{acc})
	if sub2.Type != "sub2api-data" || sub2.Version != 1 || len(sub2.Accounts) != 1 {
		t.Fatalf("unexpected sub2api header: %+v", sub2)
	}
	item := sub2.Accounts[0]
	if item.Platform != "openai" || item.Type != "oauth" || item.Credentials["client_id"] != codexOAuthClient {
		t.Fatalf("unexpected sub2api item: %+v", item)
	}
	sub2Bytes, err := json.Marshal(sub2)
	if err != nil {
		t.Fatal(err)
	}
	parsedSub2, fmtSub2, err := ParseCodexImportJSON(sub2Bytes)
	if err != nil || fmtSub2 != "sub2api" || len(parsedSub2) != 1 {
		t.Fatalf("ParseCodexImportJSON(sub2api) failed: fmt=%q len=%d err=%v", fmtSub2, len(parsedSub2), err)
	}
	if parsedSub2[0].AccountID != "acct-synthetic-001" || parsedSub2[0].RefreshToken != "rt-synthetic-001" || parsedSub2[0].Email != "demo@example.invalid" {
		t.Fatalf("parsed sub2api mismatch: %+v", parsedSub2[0])
	}

	// 2. Cockpit Tools export (with & without sensitive notes) & re-import round-trip.
	cockpitNoSens := BuildCockpitToolsExport([]CodexExtractedAccount{acc}, false)
	if _, hasPw := cockpitNoSens[0]["account_password"]; hasPw {
		t.Fatal("account_password leaked when includeSensitive=false")
	}
	cockpitSens := BuildCockpitToolsExport([]CodexExtractedAccount{acc}, true)
	if cockpitSens[0]["type"] != "codex" || cockpitSens[0]["account_id"] != "acct-synthetic-001" ||
		cockpitSens[0]["two_factor_secret"] != secret || cockpitSens[0]["account_password"] != "synthetic-password" {
		t.Fatalf("unexpected cockpit sensitive export: %+v", cockpitSens[0])
	}
	cockpitBytes, err := json.Marshal(cockpitSens)
	if err != nil {
		t.Fatal(err)
	}
	parsedCockpit, fmtCockpit, err := ParseCodexImportJSON(cockpitBytes)
	if err != nil || fmtCockpit != "cockpit" || len(parsedCockpit) != 1 || parsedCockpit[0].AccountID != "acct-synthetic-001" {
		t.Fatalf("ParseCodexImportJSON(cockpit) failed: fmt=%q len=%d err=%v", fmtCockpit, len(parsedCockpit), err)
	}

	// 3. Official auth.json export & strict format classification (P1-08).
	authBytes, err := json.Marshal(BuildOfficialAuthJSON(acc))
	if err != nil {
		t.Fatal(err)
	}
	parsedAuth, fmtAuth, err := ParseCodexImportJSON(authBytes)
	if err != nil || fmtAuth != "auth_json" || len(parsedAuth) != 1 || parsedAuth[0].AccountID != "acct-synthetic-001" {
		t.Fatalf("ParseCodexImportJSON(auth_json) failed: fmt=%q len=%d err=%v", fmtAuth, len(parsedAuth), err)
	}

	// 4. Strict import rejections (P1-06): trailing JSON, bad version, conflicting IDs, unknown expiry.
	if _, _, err := ParseCodexImportJSON(append(authBytes, []byte(`{"trailing":true}`)...)); err == nil {
		t.Fatal("expected trailing JSON to be rejected")
	}
	if _, _, err := ParseCodexImportJSON([]byte(`{"type":"sub2api-data","version":999,"accounts":[{"platform":"openai","type":"oauth","credentials":{"access_token":"x","chatgpt_account_id":"a","expires_at":9999999999}}]}`)); err == nil {
		t.Fatal("expected unsupported version=999 to be rejected")
	}
	if _, _, err := ParseCodexImportJSON([]byte(`{"type":"codex","account_id":"acct-1","tokens":{"account_id":"acct-2","access_token":"x"},"expires_at":9999999999}`)); err == nil {
		t.Fatal("expected conflicting account_id to be rejected")
	}
	if _, _, err := ParseCodexImportJSON([]byte(`{"type":"codex","account_id":"acct-1","access_token":"non-jwt-without-expiry"}`)); err == nil {
		t.Fatal("expected unknown expiry without refresh_token to be rejected")
	}

	// 5. Batch parser: preserves password characters/spaces & resolves delimiter right after email (P2-02).
	batch, issues := ParseGPTAccountBatchStrict("a@example.invalid---- pw1 ----JBSWY3DPEHPK3PXP\nfixture@example.invalid:pw,word\nc@example.invalid:pw3:otpauth://totp/OpenAI:c@example.invalid?secret=JBSWY3DPEHPK3PXP\n")
	if len(issues) != 0 || len(batch) != 3 {
		t.Fatalf("ParseGPTAccountBatchStrict unexpected issues=%v batch=%+v", issues, batch)
	}
	if batch[0].Password != " pw1 " || batch[1].Password != "pw,word" || !strings.HasPrefix(batch[2].TOTPSecret, "otpauth://") {
		t.Fatalf("ParseGPTAccountBatchStrict mismatch: %+v", batch)
	}

	// 6. Pure string stripping of URL prefix (e.g. https://2fa.live/tok/<BASE32>) & noisy text filtering.
	stripped, err := NormalizeTOTPSecret("https://2fa.live/tok/JBSWY3DPEHPK3PXP")
	if err != nil || stripped != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("NormalizeTOTPSecret(https://2fa.live/tok/...) got %q err=%v", stripped, err)
	}
	if _, err := NormalizeTOTPSecret("https://2fa.live/tok/not-valid-base32!!!"); err == nil {
		t.Fatal("expected invalid URL trailing segment to be rejected")
	}
	noisy := `
这是无关说明文字，应该被自动忽略
https://example.invalid/unrelated-link
账号: synthetic_one@example.invalid----$p@ss#1!----https://2fa.live/tok/JBSWY3DPEHPK3PXP
synthetic_two@example.invalid----pw#2----无关备注----https://2fa.live/tok/GEZDGNBVGY3TQOJQ----2026-12-20
`
	smart, skipped, smartIssues := ParseGPTAccountSmart(noisy)
	if len(smartIssues) != 0 || skipped != 2 || len(smart) != 2 {
		t.Fatalf("ParseGPTAccountSmart mismatch: len=%d skipped=%d issues=%v smart=%+v", len(smart), skipped, smartIssues, smart)
	}
	if smart[0].Email != "synthetic_one@example.invalid" || smart[0].Password != "$p@ss#1!" || smart[0].TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("smart[0] mismatch: %+v", smart[0])
	}
	if smart[1].Email != "synthetic_two@example.invalid" || smart[1].Password != "pw#2" || smart[1].TOTPSecret != "GEZDGNBVGY3TQOJQ" {
		t.Fatalf("smart[1] mismatch: %+v", smart[1])
	}
}

func TestCodexSecurityIsolationAndValidation(t *testing.T) {
	srv := NewServer(nil, nil)

	// 1. P0-03: SAKURA_BROWSER_PATH must reject non-browser executables.
	tmpFile := filepath.Join(t.TempDir(), "not-a-browser.exe")
	if err := os.WriteFile(tmpFile, []byte("noop"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SAKURA_BROWSER_PATH", tmpFile)
	if _, err := findChromiumBrowser(); err == nil {
		t.Fatal("expected findChromiumBrowser to reject untrusted executable name")
	}
	t.Setenv("SAKURA_BROWSER_PATH", "")

	// 2. P1-05: Proxy validation blocks credentials, metadata IP, and private IPs; allows clean loopback.
	if _, err := validateCodexProxy("http://127.0.0.1:7890"); err != nil {
		t.Fatalf("expected loopback proxy to be allowed: %v", err)
	}
	for _, badProxy := range []string{
		"http://user:pass@127.0.0.1:7890",
		"http://169.254.169.254:80",
		"http://192.168.1.10:8080",
		"http://0.0.0.0:7890",
		"ftp://127.0.0.1:21",
	} {
		if _, err := validateCodexProxy(badProxy); err == nil {
			t.Fatalf("expected validateCodexProxy to reject %q", badProxy)
		}
	}

	// 3. P1-04: Origin check rejects untrusted hosts.
	officialEP := defaultCodexAutomationEndpoints()
	if !isTrustedAutomationURL("https://auth.openai.com/u/login", officialEP) ||
		!isTrustedAutomationURL("https://chatgpt.com/#settings/Security", officialEP) ||
		isTrustedAutomationURL("https://evil.example.invalid/phish", officialEP) {
		t.Fatal("isTrustedAutomationURL host validation failed")
	}

	// 4. P0-01 & P1-03 & P1-07: Cross-admin isolation, summary redaction, closed-job input rejection, live-session release.
	job := &codexJob{
		ID:               "job-owner-a",
		OwnerID:          101,
		Mode:             codexModeExtract,
		Status:           "completed",
		CreatedAt:        time.Now(),
		UpdatedAt:        time.Now(),
		IncludeSensitive: true,
		Results: []codexAccountResult{{
			Email:         "a@example.invalid",
			Status:        "success",
			NewTOTPSecret: "JBSWY3DPEHPK3PXP",
			QRDataURL:     "data:image/png;base64,AAA",
			RecoveryCode:  "REC-SECRET",
			Extracted: &CodexExtractedAccount{
				AccessToken:     "tok-secret",
				RefreshToken:    "rt-secret",
				AccountID:       "acct-a",
				Email:           "a@example.invalid",
				AccountPassword: "pw-secret",
				TwoFactorSecret: "JBSWY3DPEHPK3PXP",
			},
		}},
		inputCh: make(chan string, 1),
		liveAcc: GPTAccountInput{Email: "a@example.invalid", Password: "pw-secret"},
		liveReq: codexJobRequest{Proxy: "http://127.0.0.1:7890"},
	}
	srv.codexJobs.mu.Lock()
	srv.codexJobs.jobs = map[string]*codexJob{job.ID: job}
	srv.codexJobs.mu.Unlock()

	// Completed job must reject interactive input (P1-07).
	if job.submitInteractiveInput("123456") {
		t.Fatal("completed job accepted interactive input")
	}

	// closeLiveSession must release liveAcc/liveReq references (P1-03).
	job.closeLiveSession()
	if job.liveAcc.Password != "" || job.liveAcc.Email != "" || job.liveReq.Proxy != "" {
		t.Fatalf("closeLiveSession did not clear credential/request references: %+v %+v", job.liveAcc, job.liveReq)
	}

	// Admin B (ID=202) must NOT see Admin A's job in list or access detail/cancel/clear/rotate/input (P0-01).
	withAdmin := func(id int64, req *http.Request) *http.Request {
		return req.WithContext(context.WithValue(req.Context(), ctxUserKey, User{ID: id, Username: "admin", Role: "ADMIN"}))
	}

	recBList := httptest.NewRecorder()
	srv.handleListCodexJobs(recBList, withAdmin(202, httptest.NewRequest(http.MethodGet, "/admin/api/v1/codex-tools/jobs", nil)))
	if strings.Contains(recBList.Body.String(), "job-owner-a") || strings.Contains(recBList.Body.String(), "JBSWY3DPEHPK3PXP") {
		t.Fatalf("Admin B list leaked Admin A job: %s", recBList.Body.String())
	}

	// Even Admin A's list summary must NOT contain 2FA secrets, QR, recovery codes, or tokens (P0-01).
	recAList := httptest.NewRecorder()
	srv.handleListCodexJobs(recAList, withAdmin(101, httptest.NewRequest(http.MethodGet, "/admin/api/v1/codex-tools/jobs", nil)))
	if strings.Contains(recAList.Body.String(), "JBSWY3DPEHPK3PXP") || strings.Contains(recAList.Body.String(), "REC-SECRET") || strings.Contains(recAList.Body.String(), "tok-secret") {
		t.Fatalf("Admin A list summary leaked secrets: %s", recAList.Body.String())
	}

	reqBGet := withAdmin(202, httptest.NewRequest(http.MethodGet, "/admin/api/v1/codex-tools/jobs/job-owner-a", nil))
	reqBGet.SetPathValue("id", "job-owner-a")
	recBGet := httptest.NewRecorder()
	srv.handleGetCodexJob(recBGet, reqBGet)
	if recBGet.Code != http.StatusNotFound {
		t.Fatalf("Admin B GET job got HTTP %d, want 404", recBGet.Code)
	}

	reqBClear := withAdmin(202, httptest.NewRequest(http.MethodPost, "/admin/api/v1/codex-tools/jobs/job-owner-a/clear", nil))
	reqBClear.SetPathValue("id", "job-owner-a")
	recBClear := httptest.NewRecorder()
	srv.handleClearCodexJob(recBClear, reqBClear)
	if recBClear.Code != http.StatusNotFound {
		t.Fatalf("Admin B clear job got HTTP %d, want 404", recBClear.Code)
	}

	// 5. Vault AEAD domain-separation & parse endpoint non-leakage.
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	memStore, err := NewStore(nil, key)
	if err != nil {
		t.Fatal(err)
	}
	nonce, cipher, err := memStore.sealGPTVault(101, "v@example.invalid", gptVaultPayload{
		Password:   "VaultPass!99",
		TOTPSecret: "JBSWY3DPEHPK3PXP",
	})
	if err != nil {
		t.Fatal(err)
	}
	opened, err := memStore.openGPTVault(101, "v@example.invalid", nonce, cipher)
	if err != nil || opened.Password != "VaultPass!99" || opened.TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("openGPTVault mismatch: %+v err=%v", opened, err)
	}
	// Wrong owner or wrong email MUST fail AEAD decryption.
	if _, err := memStore.openGPTVault(202, "v@example.invalid", nonce, cipher); err == nil {
		t.Fatal("openGPTVault allowed wrong owner AAD")
	}
	if _, err := memStore.openGPTVault(101, "other@example.invalid", nonce, cipher); err == nil {
		t.Fatal("openGPTVault allowed wrong email AAD")
	}

	parseBody := `{"text":"无关文字\nhttps://example.invalid/\nsynthetic@example.invalid----SecretPw!123----https://2fa.live/tok/JBSWY3DPEHPK3PXP"}`
	reqParse := withAdmin(101, httptest.NewRequest(http.MethodPost, "/admin/api/v1/codex-tools/parse", strings.NewReader(parseBody)))
	recParse := httptest.NewRecorder()
	srv.handleParseCodexAccounts(recParse, reqParse)
	if recParse.Code != http.StatusOK || !strings.Contains(recParse.Body.String(), "JBSW****3PXP") || strings.Contains(recParse.Body.String(), "JBSWY3DPEHPK3PXP") || strings.Contains(recParse.Body.String(), "SecretPw!123") || strings.Contains(recParse.Body.String(), "2fa.live") {
		t.Fatalf("handleParseCodexAccounts unexpected response (%d): %s", recParse.Code, recParse.Body.String())
	}
}

func TestCodexExtractAndRotate2FAEndToEnd(t *testing.T) {
	oldSecret := "JBSWY3DPEHPK3PXP"
	newSecret := "GEZDGNBVGY3TQOJQ"
	expectedEmail := "fixture-user@example.invalid"
	expectedPassword := "FixturePass!2026"
	expectedRecovery := "REC-9941-8822-7711"
	const sessionCookieName = "sakura_mock_sid"

	var mu sync.Mutex
	oauthRedirect := ""
	oauthState := ""
	oauthChallenge := ""
	mfaEnabled := true
	currentSecret := oldSecret
	validSID := ""
	passwordPosts := 0
	rejectEnrollment := false
	usedCodes := make(map[string]bool)
	repeatedCodes := 0

	hasValidCookie := func(r *http.Request) bool {
		c, err := r.Cookie(sessionCookieName)
		mu.Lock()
		want := validSID
		mu.Unlock()
		return err == nil && want != "" && c.Value == want
	}

	exp := time.Now().Add(12 * time.Hour).Unix()
	accessJWT := makeSyntheticJWT(map[string]any{
		"exp": exp,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-e2e-9001",
			"chatgpt_user_id":    "user-e2e-9001",
			"chatgpt_plan_type":  "plus",
		},
	})
	idJWT := makeSyntheticJWT(map[string]any{
		"sub":   "auth0|e2e-9001",
		"email": expectedEmail,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-e2e-9001",
			"chatgpt_user_id":    "user-e2e-9001",
		},
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		oauthRedirect = r.URL.Query().Get("redirect_uri")
		oauthState = r.URL.Query().Get("state")
		oauthChallenge = r.URL.Query().Get("code_challenge")
		mu.Unlock()
		if hasValidCookie(r) && r.URL.Query().Get("prompt") != "login" {
			http.Redirect(w, r, "/oauth/consent", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/login/email?next=oauth", http.StatusFound)
	})

	mux.HandleFunc("/mock/chatgpt/login", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/login/email?next=chatgpt", http.StatusFound)
	})

	mux.HandleFunc("/login/email", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if r.FormValue("email") != expectedEmail {
				http.Error(w, "wrong email", 400)
				return
			}
			http.Redirect(w, r, "/login/password?next="+url.QueryEscape(next), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body><h1>Log in</h1><form method="POST"><input name="email" type="email" required /><button type="submit">Continue</button></form></body></html>`)
	})

	mux.HandleFunc("/login/password", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			mu.Lock()
			passwordPosts++
			mu.Unlock()
			if r.FormValue("password") != expectedPassword {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, `<!doctype html><html><body><div role="alert">Wrong email or password</div></body></html>`)
				return
			}
			http.Redirect(w, r, "/login/mfa?next="+url.QueryEscape(next), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body><h1>Enter password</h1><form method="POST"><input name="password" type="password" required /><button type="submit">Continue</button></form></body></html>`)
	})

	mux.HandleFunc("/login/mfa", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			code := strings.TrimSpace(r.FormValue("code"))
			mu.Lock()
			sec := currentSecret
			key := sec + ":" + code
			if usedCodes[key] {
				repeatedCodes++
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, `<!doctype html><html><body><div role="alert">Code already used</div></body></html>`)
				return
			}
			if !totp.Validate(code, sec) {
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				fmt.Fprintf(w, `<!doctype html><html><body><div role="alert">Invalid authenticator code</div><form method="POST"><input name="code" autocomplete="one-time-code" /><button type="submit">Verify</button></form></body></html>`)
				return
			}
			usedCodes[key] = true
			sid := fmt.Sprintf("sid-%d", time.Now().UnixNano())
			validSID = sid
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: sessionCookieName, Value: sid, Path: "/", HttpOnly: true})
			if next == "chatgpt" {
				http.Redirect(w, r, "/mock/chatgpt/app", http.StatusFound)
				return
			}
			http.Redirect(w, r, "/oauth/consent", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body><h1>Two-factor authentication</h1><p>Enter the 6-digit code from your authenticator app.</p><form method="POST"><input name="code" autocomplete="one-time-code" /><button type="submit">Continue</button></form></body></html>`)
	})

	mux.HandleFunc("/oauth/consent", func(w http.ResponseWriter, r *http.Request) {
		if !hasValidCookie(r) {
			http.Error(w, "unauthenticated", 401)
			return
		}
		if r.Method == http.MethodPost {
			mu.Lock()
			redir := oauthRedirect
			st := oauthState
			mu.Unlock()
			http.Redirect(w, r, redir+"?code=mock-auth-code-777&state="+url.QueryEscape(st), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body><h1>Authorize Codex</h1><form method="POST"><button type="submit">Allow</button></form></body></html>`)
	})

	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.FormValue("code") != "mock-auth-code-777" {
			http.Error(w, "bad code", 400)
			return
		}
		verifier := r.FormValue("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		mu.Lock()
		wantChallenge := oauthChallenge
		mu.Unlock()
		if gotChallenge != wantChallenge {
			http.Error(w, "pkce mismatch", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  accessJWT,
			"refresh_token": "rt-e2e-9001",
			"id_token":      idJWT,
			"expires_in":    43200,
		})
	})

	mux.HandleFunc("/mock/chatgpt/app", func(w http.ResponseWriter, r *http.Request) {
		if !hasValidCookie(r) {
			http.Error(w, "unauthenticated", 401)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body><div data-sakura-chatgpt-ready="1">ChatGPT Ready</div></body></html>`)
	})

	mux.HandleFunc("/mock/chatgpt/security", func(w http.ResponseWriter, r *http.Request) {
		if !hasValidCookie(r) {
			http.Error(w, "unauthenticated", 401)
			return
		}
		mu.Lock()
		enabled := mfaEnabled
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if enabled {
			fmt.Fprintf(w, `<!doctype html><html><body>
				<div data-testid="settings-security-panel">
					<h1>Security</h1>
					<button data-testid="mfa-disable-button" onclick="document.getElementById('disable-modal').style.display='block'">Turn off</button>
					<form id="disable-modal" style="display:none" method="POST" action="/mock/chatgpt/security/disable">
						<input name="code" autocomplete="one-time-code" />
						<button data-testid="mfa-confirm-disable" type="submit">Confirm disable</button>
					</form>
				</div></body></html>`)
			return
		}
		fmt.Fprintf(w, `<!doctype html><html><body>
			<div data-testid="settings-security-panel">
				<h1>Security</h1>
				<button data-testid="mfa-enable-button" onclick="document.getElementById('enroll-modal').style.display='block'">Enable</button>
				<div id="enroll-modal" style="display:none">
					<button data-testid="mfa-reveal-secret" type="button" onclick="document.getElementById('secret-box').style.display='block'">Can't scan</button>
					<div id="secret-box" style="display:none"><code data-testid="mfa-secret">%s</code></div>
					<form method="POST" action="/mock/chatgpt/security/enable">
						<input name="code" autocomplete="one-time-code" />
						<button type="submit">Verify</button>
					</form>
				</div>
			</div></body></html>`, newSecret)
	})

	mux.HandleFunc("/mock/chatgpt/security/disable", func(w http.ResponseWriter, r *http.Request) {
		if !hasValidCookie(r) {
			http.Error(w, "unauthenticated", 401)
			return
		}
		_ = r.ParseForm()
		code := strings.TrimSpace(r.FormValue("code"))
		mu.Lock()
		key := oldSecret + ":" + code
		if usedCodes[key] {
			repeatedCodes++
			mu.Unlock()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, `<!doctype html><html><body><div role="alert">Code already used</div></body></html>`)
			return
		}
		if !totp.Validate(code, oldSecret) {
			mu.Unlock()
			http.Error(w, "invalid old totp", 400)
			return
		}
		usedCodes[key] = true
		mfaEnabled = false
		mu.Unlock()
		http.Redirect(w, r, "/mock/chatgpt/security", http.StatusFound)
	})

	mux.HandleFunc("/mock/chatgpt/security/enable", func(w http.ResponseWriter, r *http.Request) {
		if !hasValidCookie(r) {
			http.Error(w, "unauthenticated", 401)
			return
		}
		_ = r.ParseForm()
		mu.Lock()
		rej := rejectEnrollment
		mu.Unlock()
		if rej || !totp.Validate(strings.TrimSpace(r.FormValue("code")), newSecret) {
			// P0-02 regression: return error alert alongside a generic Done button; must NOT report success!
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `<!doctype html><html><body><div role="alert">Enrollment rejected by server</div><button>Done</button></body></html>`)
			return
		}
		mu.Lock()
		mfaEnabled = true
		currentSecret = newSecret
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body>
			<h1>2FA Enabled</h1>
			<div class="recovery-box"><code data-testid="recovery-code">%s</code></div>
			<button data-testid="mfa-done-button" onclick="window.location='/mock/chatgpt/app'">Done</button>
		</body></html>`, expectedRecovery)
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()

	srv := NewServer(nil, mockSrv.Client())
	srv.codexJobs.setEndpoints(codexAutomationEndpoints{
		AuthorizeURL:       mockSrv.URL + "/oauth/authorize",
		TokenURL:           mockSrv.URL + "/oauth/token",
		ChatGPTLoginURL:    mockSrv.URL + "/mock/chatgpt/login",
		ChatGPTSecurityURL: mockSrv.URL + "/mock/chatgpt/security",
		CallbackPort:       0,
	})

	// Test 1: Extract with KeepSession -> live-session 2FA rotation (real session cookie + cross-stage anti-replay + 1 password login!).
	job1, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:             codexModeExtract,
		Headless:         true,
		IncludeSensitive: true,
		KeepSession:      true,
		TimeoutSeconds:   90,
	}, []GPTAccountInput{{
		Email:      expectedEmail,
		Password:   expectedPassword,
		TOTPSecret: oldSecret,
	}})
	if err != nil {
		t.Fatalf("startJob(extract) failed: %v", err)
	}
	snap1 := waitForTestCodexJob(t, job1, 60*time.Second)
	if snap1.Status != "completed" || snap1.Succeeded != 1 || snap1.ExtractedCount != 1 || !snap1.HasLiveSession {
		t.Fatalf("extract job failed or missing live session: status=%s hasLive=%v results=%+v logs=%+v", snap1.Status, snap1.HasLiveSession, snap1.Results, snap1.Logs)
	}
	if !strings.Contains(snap1.Sub2APIJSON, `"type": "sub2api-data"`) || !strings.Contains(snap1.Sub2APIJSON, `"acct-e2e-9001"`) {
		t.Fatalf("invalid sub2api_json: %s", snap1.Sub2APIJSON)
	}
	if !strings.Contains(snap1.CockpitJSON, `"type": "codex"`) || !strings.Contains(snap1.CockpitJSON, oldSecret) {
		t.Fatalf("invalid cockpit_json: %s", snap1.CockpitJSON)
	}

	if err := srv.codexJobs.rotateInLiveSession(srv, job1); err != nil {
		t.Fatalf("rotateInLiveSession failed: %v", err)
	}
	snap1Rotated := waitForTestCodexJob(t, job1, 60*time.Second)
	if snap1Rotated.Status != "completed" || snap1Rotated.Results[0].NewTOTPSecret != newSecret || snap1Rotated.Results[0].RecoveryCode != expectedRecovery {
		t.Fatalf("live-session rotate failed: status=%s res=%+v logs=%+v", snap1Rotated.Status, snap1Rotated.Results, snap1Rotated.Logs)
	}
	if !strings.Contains(snap1Rotated.CockpitJSON, newSecret) || strings.Contains(snap1Rotated.CockpitJSON, oldSecret) {
		t.Fatalf("cockpit_json after live-session rotate should contain newSecret, got: %s", snap1Rotated.CockpitJSON)
	}
	mu.Lock()
	posts1 := passwordPosts
	rep1 := repeatedCodes
	mfaEnabled = true
	currentSecret = oldSecret
	validSID = ""
	usedCodes = make(map[string]bool)
	rejectEnrollment = true
	mu.Unlock()
	if posts1 != 1 || rep1 != 0 {
		t.Fatalf("expected 1 login and 0 repeated TOTP codes, got logins=%d repeated=%d", posts1, rep1)
	}

	// Test 1B: rotate_and_extract MUST run OAuth authorize FIRST (capturing /auth/callback and extracting configs),
	// THEN reuse the same authenticated session to rotate 2FA with only 1 password login!
	mu.Lock()
	passwordPosts = 0
	repeatedCodes = 0
	mfaEnabled = true
	currentSecret = oldSecret
	validSID = ""
	usedCodes = make(map[string]bool)
	rejectEnrollment = false
	mu.Unlock()

	jobBoth, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:             codexModeRotateAndExtract,
		Headless:         true,
		IncludeSensitive: true,
		TimeoutSeconds:   90,
	}, []GPTAccountInput{{
		Email:      expectedEmail,
		Password:   expectedPassword,
		TOTPSecret: oldSecret,
	}})
	if err != nil {
		t.Fatalf("startJob(rotate_and_extract) failed: %v", err)
	}
	snapBoth := waitForTestCodexJob(t, jobBoth, 60*time.Second)
	if snapBoth.Status != "completed" || snapBoth.ExtractedCount != 1 || snapBoth.Results[0].NewTOTPSecret != newSecret {
		t.Fatalf("rotate_and_extract failed: status=%s extracted=%d res=%+v logs=%+v", snapBoth.Status, snapBoth.ExtractedCount, snapBoth.Results, snapBoth.Logs)
	}
	if !strings.Contains(snapBoth.Sub2APIJSON, `"type": "sub2api-data"`) || !strings.Contains(snapBoth.CockpitJSON, newSecret) {
		t.Fatalf("rotate_and_extract missing expected configs: sub2=%s cockpit=%s", snapBoth.Sub2APIJSON, snapBoth.CockpitJSON)
	}
	mu.Lock()
	postsBoth := passwordPosts
	repBoth := repeatedCodes
	mfaEnabled = true
	currentSecret = oldSecret
	validSID = ""
	usedCodes = make(map[string]bool)
	rejectEnrollment = true
	mu.Unlock()
	if postsBoth != 1 || repBoth != 0 {
		t.Fatalf("rotate_and_extract expected 1 login and 0 repeated TOTP codes, got logins=%d repeated=%d", postsBoth, repBoth)
	}

	// Test 2 (P0-02 regression): Rejected MFA enrollment MUST fail and NEVER publish NewTOTPSecret!
	jobRej, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:           codexModeRotate2FA,
		Headless:       true,
		TimeoutSeconds: 90,
	}, []GPTAccountInput{{
		Email:      expectedEmail,
		Password:   expectedPassword,
		TOTPSecret: oldSecret,
	}})
	if err != nil {
		t.Fatalf("startJob(rejected mfa) failed: %v", err)
	}
	snapRej := waitForTestCodexJob(t, jobRej, 60*time.Second)
	if snapRej.Status != "failed" || snapRej.Results[0].NewTOTPSecret != "" {
		t.Fatalf("rejected MFA enrollment must fail without reporting new secret: status=%s res=%+v", snapRej.Status, snapRej.Results)
	}
}

func waitForTestCodexJob(t *testing.T, job *codexJob, timeout time.Duration) codexJobSnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snap := job.snapshot(true)
		if snap.Status == "completed" || snap.Status == "failed" || snap.Status == "cancelled" {
			return snap
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("codex job timed out: %+v", job.snapshot(false))
	return codexJobSnapshot{}
}

func TestCodexWave2Regressions(t *testing.T) {
	const mail = "user@example.invalid"
	const key = "JBSWY3DPEHPK3PXP"
	const pw = "  SyntH!@#:;|,  "

	// P1-01, P1-02, P1-03, P2-01 smart parsing edge cases.
	for _, tc := range []struct {
		name, line, wantPW, wantKey string
		expectInvalid               bool
	}{
		{"preserve", mail + "----" + pw + "----https://2fa.live/tok/" + key, pw, key, false},
		{"urlNoise", mail + "----pw----https://example.invalid/download----" + key, "pw", key, false},
		{"noteNoise", mail + "----pw----standard----" + key, "pw", key, false},
		{"badURI", mail + "----pw----otpauth://totp/x?secret=" + key + "&digits=8", "", "", true},
		{"badURL", mail + "----pw----https://2fa.live/tok/invalid!", "", "", true},
		{"colon", mail + ":pw,word:otpauth://totp/test?secret=" + key, "pw,word", key, false},
		{"noSpaceLabel", "账号:" + mail + "----pw----" + key, "pw", key, false},
		{"noiseSentence", "请联系 " + mail + ": 感谢支持", "", "", false},
		{"trailingNoise", mail + ",pw," + key + ",备注", "pw", key, false},
		{"multiAmbiguous", mail + "----pw----" + key + "----GEZDGNBVGY3TQOJQ", "", "", true},
		{"mixedExplicitPlainAmbiguous", mail + "----pw----" + key + "----https://2fa.live/tok/GEZDGNBVGY3TQOJQ", "", "", true},
		{"badOtpURL", mail + "----pw----https://example.invalid/otp/bad!!!", "", "", true},
		{"badTokenURL", mail + "----pw----https://example.invalid/token/bad!!!", "", "", true},
		{"emptyTokenURL", mail + "----pw----https://example.invalid/token/", "", "", true},
		{"substringHostNoise", mail + "----pw----https://my2fa-docs.example.invalid/guide/intro----" + key, "pw", key, false},
		{"badKnownHostFbRip", mail + "----pw----https://2fa.fb.rip/%zz", "", "", true},
		{"badKnownHostZone", mail + "----pw----https://2fa.zone/%zz", "", "", true},
		{"not2faLiveNoise", mail + "----pw----https://not2fa.live/%zz----" + key, "pw", key, false},
		{"colonAmbiguousBareAndURL", mail + ":pw:" + key + ":https://2fa.live/tok/GEZDGNBVGY3TQOJQ", "", "", true},
		{"colonPasswordWithColonHTTPS", mail + ":pw:part:https://2fa.live/tok/" + key, "pw:part", key, false},
		{"colonPasswordWithColonOTPAuth", mail + ":pw:part:otpauth://totp/OpenAI:u@example.invalid?secret=" + key, "pw:part", key, false},
		{"colonPasswordWithColonBare", mail + ":pw:part:" + key, "pw:part", key, false},
		{"colonSameKeyDedupNoPollution", mail + ":pw:" + key + ":https://2fa.live/tok/" + key, "pw", key, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _, iss := ParseGPTAccountSmart(tc.line)
			if tc.expectInvalid {
				if len(got) != 0 || len(iss) == 0 {
					t.Fatalf("expected invalid issue, got rows=%d issues=%v", len(got), iss)
				}
				return
			}
			if tc.wantPW == "" {
				if len(got) != 0 {
					t.Fatalf("expected noise to be skipped, got %+v", got)
				}
				return
			}
			if len(got) != 1 || len(iss) != 0 {
				t.Fatalf("expected 1 row and 0 issues, got rows=%d issues=%v", len(got), iss)
			}
			if got[0].Email != mail || got[0].Password != tc.wantPW || got[0].TOTPSecret != tc.wantKey {
				t.Fatalf("mismatch got=%+v wantEmail=%q wantPW=%q wantKey=%q", got[0], mail, tc.wantPW, tc.wantKey)
			}
		})
	}

	// P1-02: Full 6-delimiter x 6-candidate-pair conflict matrix (36/36) must NEVER silently pick one key over another.
	const keyB = "GEZDGNBVGY3TQOJQ"
	conflictPairs := [][2]string{
		{key, keyB},
		{key, "https://2fa.live/tok/" + keyB},
		{"https://2fa.live/tok/" + key, keyB},
		{"https://2fa.live/tok/" + key, "otpauth://totp/OpenAI:u@example.invalid?secret=" + keyB},
		{"http://2fa.live/tok/" + key, "https://2fa.live/tok/" + keyB},
		{"https://2fa.live/tok/" + key, "https://2fa.live/tok/" + keyB},
	}
	for _, delim := range []string{"----", "\t", "|", ";", ",", ":"} {
		for idx, pair := range conflictPairs {
			line := mail + delim + "pw" + delim + pair[0] + delim + pair[1]
			got, _, iss := ParseGPTAccountSmart(line)
			if len(got) != 0 || len(iss) == 0 {
				t.Fatalf("conflict matrix failed delim=%q pair=%d line=%q -> rows=%d issues=%v", delim, idx, line, len(got), iss)
			}
		}
	}

	// P1-03: /parse must never echo password fragments and must mask preview secrets.
	body, _ := json.Marshal(map[string]string{"text": mail + "|part1|PASSWORD|" + key})
	rec := httptest.NewRecorder()
	NewServer(nil, nil).handleParseCodexAccounts(rec, httptest.NewRequest("POST", "/", strings.NewReader(string(body))))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "PASSWORD") || strings.Contains(rec.Body.String(), key) || !strings.Contains(rec.Body.String(), "JBSW****3PXP") {
		t.Fatalf("unexpected parse preview response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// P2-05: buildPostgresDSN safely encodes special password characters for pgxpool.ParseConfig.
	for _, specialPW := range []string{"test/a", "test#b", "test?c", "test%X", "p@ss:word 123"} {
		dsn := buildPostgresDSN("postgres", "5432", "sakura", specialPW, "sakura_go", "disable")
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil || cfg.ConnConfig.Password != specialPW || cfg.ConnConfig.Host != "postgres" {
			t.Fatalf("buildPostgresDSN failed roundtrip for %q: dsn=%q err=%v", specialPW, dsn, err)
		}
	}

	// P1-06: SAKURA_BROWSER_FORCE_HEADLESS=1 forces headless mode.
	t.Setenv("SAKURA_BROWSER_FORCE_HEADLESS", "1")
	if !isBrowserHeadlessForced() {
		t.Fatal("expected isBrowserHeadlessForced()=true when SAKURA_BROWSER_FORCE_HEADLESS=1")
	}

	// P0-01: matchesSecurityEndpoint checks URL fragment when expected URL has one.
	if matchesSecurityEndpoint("https://chatgpt.com/#settings/Notifications", "https://chatgpt.com/#settings/Security") {
		t.Fatal("expected different #settings fragment to be rejected")
	}
	if !matchesSecurityEndpoint("https://chatgpt.com/#settings/Security", "https://chatgpt.com/#settings/Security") {
		t.Fatal("expected matching #settings/Security fragment to pass")
	}

	// P0-03: startJobWithHooks must NOT invoke beforeLaunch when 64-job limit is reached.
	mgr := &codexAutomationManager{jobs: map[string]*codexJob{}}
	for i := 0; i < 64; i++ {
		mgr.jobs[fmt.Sprint(i)] = &codexJob{Status: "running"}
	}
	called := false
	_, err := mgr.startJobWithHooks(nil, 1, codexJobRequest{Mode: codexModeRotate2FA}, []GPTAccountInput{{Email: mail, Password: "x"}}, func() error {
		called = true
		return nil
	}, nil)
	if !errors.Is(err, errCodexJobLimit) || called {
		t.Fatalf("expected errCodexJobLimit without beforeLaunch call, got err=%v called=%v", err, called)
	}
}

func TestCodexRotate2FAChatGPTChineseSwitchModalFlow(t *testing.T) {

	const (
		expectedEmail    = "switch-flow@example.invalid"
		expectedPassword = "SwitchFlow#Password!2026"
		oldSecret        = "JBSWY3DPEHPK3PXP"
		newSecret        = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	)

	var (
		mu         sync.Mutex
		mfaEnabled = true
		smsClicks  = 0
		qrClicks   = 0
		validSID   = ""
	)

	hasValidCookie := func(r *http.Request) bool {
		c, err := r.Cookie("mock_sid")
		if err != nil {
			return false
		}
		mu.Lock()
		defer mu.Unlock()
		return validSID != "" && c.Value == validSID
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/mock/chatgpt/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodGet {
			fmt.Fprintf(w, `<!doctype html><html><body><form method="POST">
				<input type="email" name="email" />
				<button type="submit">继续</button>
			</form></body></html>`)
			return
		}
		_ = r.ParseForm()
		if strings.TrimSpace(r.FormValue("email")) != expectedEmail {
			http.Error(w, "bad email", 400)
			return
		}
		http.Redirect(w, r, "/mock/chatgpt/password", http.StatusFound)
	})

	mux.HandleFunc("/mock/chatgpt/password", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method == http.MethodGet {
			fmt.Fprintf(w, `<!doctype html><html><body><form method="POST">
				<input type="password" name="password" />
				<button type="submit">继续</button>
			</form></body></html>`)
			return
		}
		_ = r.ParseForm()
		if r.FormValue("password") != expectedPassword {
			http.Error(w, "bad password", 400)
			return
		}
		mu.Lock()
		validSID = "sid-switch-1"
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "mock_sid", Value: "sid-switch-1", Path: "/"})
		http.Redirect(w, r, "/mock/chatgpt/app", http.StatusFound)
	})

	mux.HandleFunc("/mock/chatgpt/app", func(w http.ResponseWriter, r *http.Request) {
		if !hasValidCookie(r) {
			http.Error(w, "unauthenticated", 401)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body><div data-sakura-chatgpt-ready="1">ChatGPT Ready</div></body></html>`)
	})

	mux.HandleFunc("/mock/chatgpt/security/remove", func(w http.ResponseWriter, r *http.Request) {
		if !hasValidCookie(r) {
			http.Error(w, "unauthenticated", 401)
			return
		}
		mu.Lock()
		mfaEnabled = false
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/mock/chatgpt/security/enroll", func(w http.ResponseWriter, r *http.Request) {
		if !hasValidCookie(r) {
			http.Error(w, "unauthenticated", 401)
			return
		}
		var payload struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&payload)
		if !totp.Validate(strings.TrimSpace(payload.Code), newSecret) {
			http.Error(w, "验证码无效", 400)
			return
		}
		mu.Lock()
		mfaEnabled = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/mock/chatgpt/security/sms-click", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		smsClicks++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/mock/chatgpt/security/qr-click", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		qrClicks++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc("/mock/chatgpt/security", func(w http.ResponseWriter, r *http.Request) {
		if !hasValidCookie(r) {
			http.Error(w, "unauthenticated", 401)
			return
		}
		mu.Lock()
		enabled := mfaEnabled
		mu.Unlock()
		checked := "false"
		if enabled {
			checked = "true"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body>
			<div role="dialog" aria-label="设置">
				<div class="sidebar">
					<button role="tab">常规</button>
					<button role="tab">账号安全与登录</button>
				</div>
				<div class="content">
					<h2>账号安全与登录</h2>
					<div>多因素身份验证 (MFA)</div>
					<div class="mfa-row">
						<div>
							<div>Authenticator app</div>
							<div>使用验证器应用生成的一次性验证码</div>
						</div>
						<button id="auth-switch" role="switch" aria-checked="%s" onclick="onAuthSwitch()"></button>
					</div>
					<div class="sms-row">
						<div>
							<div>Text message</div>
							<div>通过短信接收验证码</div>
						</div>
						<button id="sms-switch" role="switch" aria-checked="false" onclick="fetch('/mock/chatgpt/security/sms-click',{method:'POST'})"></button>
					</div>
				</div>
			</div>

			<div id="remove-modal" role="alertdialog" style="display:none">
				<h3>移除验证器应用</h3>
				<p>移除验证器应用后，你将无法再使用此方式进行两步验证。</p>
				<button type="button" onclick="document.getElementById('remove-modal').style.display='none'">取消</button>
				<button type="button" onclick="confirmRemove()">移除</button>
			</div>

			<div id="enroll-modal" role="dialog" style="display:none">
				<h3>关联验证器应用</h3>
				<p>第一步：在验证器应用中输入以下密钥，然后输入该应用中显示的六位验证码。</p>
				<div class="plain-key">%s</div>
				<button type="button" onclick="navigator.clipboard && navigator.clipboard.writeText('%s')">复制密钥</button>
				<a href="javascript:void(0)" onclick="fetch('/mock/chatgpt/security/qr-click',{method:'POST'})">改用显示二维码</a>
				<p>第二步：输入 6 位验证码</p>
				<input id="enroll-code" type="text" placeholder="输入 6 位验证码" />
				<div id="enroll-err" role="alert" style="display:none"></div>
				<button type="button" onclick="document.getElementById('enroll-modal').style.display='none'">取消</button>
				<button type="button" onclick="submitEnroll()">继续</button>
			</div>

			<script>
				function onAuthSwitch() {
					const sw = document.getElementById('auth-switch');
					if (sw.getAttribute('aria-checked') === 'true') {
						document.getElementById('remove-modal').style.display = 'block';
					} else {
						document.getElementById('enroll-modal').style.display = 'block';
					}
				}
				async function confirmRemove() {
					await fetch('/mock/chatgpt/security/remove', { method: 'POST' });
					document.getElementById('remove-modal').style.display = 'none';
					document.getElementById('auth-switch').setAttribute('aria-checked', 'false');
				}
				async function submitEnroll() {
					const code = document.getElementById('enroll-code').value;
					const resp = await fetch('/mock/chatgpt/security/enroll', {
						method: 'POST',
						headers: { 'Content-Type': 'application/json' },
						body: JSON.stringify({ code })
					});
					if (!resp.ok) {
						const err = document.getElementById('enroll-err');
						err.textContent = '验证码无效';
						err.style.display = 'block';
						return;
					}
					document.getElementById('enroll-modal').style.display = 'none';
					document.getElementById('auth-switch').setAttribute('aria-checked', 'true');
				}
			</script>
		</body></html>`, checked, newSecret, newSecret)
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()

	srv := NewServer(nil, mockSrv.Client())
	srv.codexJobs.setEndpoints(codexAutomationEndpoints{
		AuthorizeURL:       mockSrv.URL + "/oauth/authorize",
		TokenURL:           mockSrv.URL + "/oauth/token",
		ChatGPTLoginURL:    mockSrv.URL + "/mock/chatgpt/login",
		ChatGPTSecurityURL: mockSrv.URL + "/mock/chatgpt/security",
		CallbackPort:       0,
	})

	job, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:           codexModeRotate2FA,
		Headless:       true,
		TimeoutSeconds: 60,
	}, []GPTAccountInput{{
		Email:      expectedEmail,
		Password:   expectedPassword,
		TOTPSecret: oldSecret,
	}})
	if err != nil {
		t.Fatalf("startJob failed: %v", err)
	}
	snap := waitForTestCodexJob(t, job, 45*time.Second)
	if snap.Status != "completed" || len(snap.Results) != 1 {
		t.Fatalf("Chinese switch modal rotation failed: status=%s results=%+v logs=%+v", snap.Status, snap.Results, snap.Logs)
	}
	res := snap.Results[0]
	if res.NewTOTPSecret != newSecret {
		t.Fatalf("expected new_totp_secret=%q, got %q", newSecret, res.NewTOTPSecret)
	}
	if !totp.Validate(res.NewTOTPCode, newSecret) {
		t.Fatalf("expected live valid new_totp_code for %q, got %q", newSecret, res.NewTOTPCode)
	}
	mu.Lock()
	gotSMS := smsClicks
	gotQR := qrClicks
	mu.Unlock()
	if gotSMS != 0 {
		t.Fatalf("Text message switch must never be clicked, got %d clicks", gotSMS)
	}
	if gotQR != 0 {
		t.Fatalf("QR switch link must never be clicked when key is already shown, got %d clicks", gotQR)
	}
}

func TestCodexRotate2FAFourStepChineseWizard(t *testing.T) {
	if _, err := findChromiumBrowser(); err != nil {
		t.Skip("no Chromium/Edge browser binary installed")
	}
	const (
		expectedEmail    = "four-step@example.invalid"
		expectedPassword = "Password!456"
		oldSecret        = "JBSWY3DPEHPK3PXP"
		newSecret        = "DKHGVZEQASBP3U54L63HGDHCIHGL2AQS"
	)

	var mu sync.Mutex
	mfaEnabled := true
	activeSecret := oldSecret

	mux := http.NewServeMux()
	mux.HandleFunc("/mock/chatgpt/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, "/mock/chatgpt/password", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><h1>登录或注册</h1><form method="POST"><input name="email" type="email" placeholder="电子邮箱地址"><button type="submit">继续</button></form></body></html>`)
	})
	mux.HandleFunc("/mock/chatgpt/password", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, "/mock/chatgpt/app", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><form method="POST"><input name="password" type="password"><button type="submit">继续</button></form></body></html>`)
	})
	mux.HandleFunc("/mock/chatgpt/app", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html><body><div data-sakura-chatgpt-ready="1">ChatGPT Ready</div></body></html>`)
	})
	mux.HandleFunc("/mock/chatgpt/api/disable", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mfaEnabled = false
		mu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/mock/chatgpt/api/verify", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if !totp.Validate(strings.TrimSpace(req.Code), newSecret) {
			http.Error(w, "验证码无效", 400)
			return
		}
		mu.Lock()
		mfaEnabled = true
		activeSecret = newSecret
		mu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/mock/chatgpt/security", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		en := mfaEnabled
		mu.Unlock()
		checked := "false"
		if en {
			checked = "true"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><body>
			<div data-testid="settings-security-panel">
				<h2>多因素身份验证 (MFA)</h2>
				<div class="mfa-row">
					<span id="auth-lbl">身份验证器应用</span>
					<button id="auth-switch" role="switch" aria-labelledby="auth-lbl" aria-checked="%s" onclick="onToggle()">切换</button>
				</div>
			</div>

			<!-- Remove confirmation modal (exact 2026 Chinese copy) -->
			<div id="remove-modal" role="dialog" style="display:none">
				<h3>要移除身份验证方式吗?</h3>
				<p>你将无法再使用此方式登录账户</p>
				<button type="button" onclick="hide('remove-modal')">取消</button>
				<button type="button" onclick="confirmRemove()">移除</button>
			</div>

			<!-- Step 1: Intro modal -->
			<div id="step1-modal" role="dialog" style="display:none">
				<h3>设置身份验证器应用</h3>
				<p>你需要使用身份验证器应用或能够生成验证码的密码管理器。可以使用已有的应用，也可以下载以下任意一款:</p>
				<div>Apple 密码</div><div>Google 身份验证器</div><div>Microsoft Authenticator</div>
				<button type="button" onclick="goStep2()">继续</button>
			</div>

			<!-- Step 2 & 3: Add account to app (QR / Key segmented tabs + wrapped 2-line secret) -->
			<div id="step2-modal" role="dialog" style="display:none">
				<h3>将账户添加到应用中</h3>
				<p>将设置密钥复制并粘贴到身份验证器应用中，或直接使用该应用扫描二维码</p>
				<div role="tablist">
					<button id="tab-key" role="tab" aria-selected="false" onclick="showKey()">密钥</button>
					<button id="tab-qr" role="tab" aria-selected="true">二维码</button>
				</div>
				<div id="qr-pane">[QR CODE]</div>
				<div id="key-pane" style="display:none">
					<div>%s<br>%s</div>
					<button type="button">复制</button>
				</div>
				<button type="button" onclick="goStep4()">继续</button>
			</div>

			<!-- Step 4: Enter 6-digit code (placeholder="000000") -->
			<div id="step4-modal" role="dialog" style="display:none">
				<h3>输入验证码</h3>
				<p>输入身份验证器应用中显示的 6 位验证码，完成设置</p>
				<label>验证码</label>
				<input id="otp-input" type="text" placeholder="000000">
				<div id="otp-err" role="alert" style="display:none"></div>
				<button type="button" onclick="submitCode()">继续</button>
			</div>

			<script>
				const show = id => { document.getElementById(id).style.display = 'block'; };
				const hide = id => { document.getElementById(id).style.display = 'none'; };
				function onToggle() {
					const sw = document.getElementById('auth-switch');
					if (sw.getAttribute('aria-checked') === 'true') show('remove-modal');
					else show('step1-modal');
				}
				async function confirmRemove() {
					await fetch('/mock/chatgpt/api/disable', { method: 'POST' });
					hide('remove-modal');
					document.getElementById('auth-switch').setAttribute('aria-checked', 'false');
				}
				function goStep2() { hide('step1-modal'); show('step2-modal'); }
				function showKey() {
					document.getElementById('tab-key').setAttribute('aria-selected', 'true');
					document.getElementById('tab-qr').setAttribute('aria-selected', 'false');
					hide('qr-pane'); show('key-pane');
				}
				function goStep4() { hide('step2-modal'); show('step4-modal'); }
				async function submitCode() {
					const code = document.getElementById('otp-input').value;
					const resp = await fetch('/mock/chatgpt/api/verify', {
						method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ code })
					});
					if (!resp.ok) {
						const err = document.getElementById('otp-err');
						err.textContent = '验证码无效';
						err.style.display = 'block';
						return;
					}
					hide('step4-modal');
					document.getElementById('auth-switch').setAttribute('aria-checked', 'true');
				}
			</script>
		</body></html>`, checked, newSecret[:22], newSecret[22:])
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()

	srv := NewServer(nil, mockSrv.Client())
	srv.codexJobs.setEndpoints(codexAutomationEndpoints{
		AuthorizeURL:       mockSrv.URL + "/oauth/authorize",
		TokenURL:           mockSrv.URL + "/oauth/token",
		ChatGPTLoginURL:    mockSrv.URL + "/mock/chatgpt/login",
		ChatGPTSecurityURL: mockSrv.URL + "/mock/chatgpt/security",
		CallbackPort:       0,
	})

	job, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:           codexModeRotate2FA,
		Headless:       true,
		TimeoutSeconds: 60,
	}, []GPTAccountInput{{
		Email:      expectedEmail,
		Password:   expectedPassword,
		TOTPSecret: oldSecret,
	}})
	if err != nil {
		t.Fatalf("startJob failed: %v", err)
	}
	snap := waitForTestCodexJob(t, job, 45*time.Second)
	if snap.Status != "completed" || len(snap.Results) != 1 {
		t.Fatalf("4-step Chinese wizard failed: status=%s results=%+v logs=%+v", snap.Status, snap.Results, snap.Logs)
	}
	if snap.Results[0].NewTOTPSecret != newSecret {
		t.Fatalf("expected new_totp_secret=%q, got %q", newSecret, snap.Results[0].NewTOTPSecret)
	}
	mu.Lock()
	gotActive := activeSecret
	mu.Unlock()
	if gotActive != newSecret {
		t.Fatalf("expected active secret updated to %q, got %q", newSecret, gotActive)
	}
}

func TestCodexRotate2FAPopupDismissAndBottomLeftProfileMenuFlow(t *testing.T) {
	if _, err := findChromiumBrowser(); err != nil {
		t.Skipf("no browser binary installed for CDP E2E test: %v", err)
	}

	const (
		expectedEmail    = "popup-sidebar-2fa@example.invalid"
		expectedPassword = "Popup#Pass2026"
		oldSecret        = "JBSWY3DPEHPK3PXP"
		newSecret        = "NBSWY3DPEHPK3PXQ44556677AABBCCDD"
	)

	var (
		mu             sync.Mutex
		mfaEnabled     = true
		activeSecret   = oldSecret
		popup1Closed   = false
		popup2Closed   = false
		profileClicked = false
		settingsOpened = false
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/mock/chatgpt/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>Log in</title></head><body>
			<form method="POST" action="/mock/chatgpt/login/submit">
				<input name="email" type="email" />
				<input name="password" type="password" />
				<button type="submit">继续</button>
			</form></body></html>`)
	})
	mux.HandleFunc("/mock/chatgpt/login/submit", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/mock/chatgpt/workspace", http.StatusFound)
	})
	mux.HandleFunc("/mock/chatgpt/api/event", func(w http.ResponseWriter, r *http.Request) {
		ev := r.URL.Query().Get("name")
		mu.Lock()
		switch ev {
		case "popup1":
			popup1Closed = true
		case "popup2":
			popup2Closed = true
		case "profile":
			profileClicked = true
		case "settings":
			settingsOpened = true
		}
		mu.Unlock()
		w.WriteHeader(200)
	})
	mux.HandleFunc("/mock/chatgpt/api/disable", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mfaEnabled = false
		mu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/mock/chatgpt/api/verify", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !totp.Validate(strings.TrimSpace(body.Code), newSecret) {
			http.Error(w, "验证码无效", 400)
			return
		}
		mu.Lock()
		mfaEnabled = true
		activeSecret = newSecret
		mu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/mock/chatgpt/workspace", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		en := mfaEnabled
		p1 := popup1Closed
		p2 := popup2Closed
		mu.Unlock()
		checked := "false"
		if en {
			checked = "true"
		}
		p1Style := "block"
		p2Style := "block"
		if p1 {
			p1Style = "none"
		}
		if p2 {
			p2Style = "none"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Simulates real 2026 ChatGPT:
		// 1) Two stacked new-account welcome popups on entry
		// 2) #settings/Security does NOT auto-open Settings
		// 3) Bottom-left sidebar profile button (no profile data-testid -> tests bottom-left nav coordinate fallback + Radix pointerdown!)
		// 4) Radix-style <div role="menuitem">设置</div> -> Settings dialog -> <div role="tab">安全与登录</div> -> Security panel
		fmt.Fprintf(w, `<!doctype html><html><head><style>
			html, body { margin:0; padding:0; height:100%%; }
			nav { position:fixed; left:0; top:0; bottom:0; width:240px; background:#f5f5f5; display:flex; flex-direction:column; justify-content:space-between; }
			#avatar-trigger { margin:12px; padding:10px 14px; background:#fff; border:1px solid #ddd; cursor:pointer; }
			#user-menu { position:fixed; left:12px; bottom:70px; width:200px; background:#fff; border:1px solid #ccc; display:none; z-index:20; }
			[role="menuitem"] { padding:10px; cursor:pointer; }
			.overlay { position:fixed; inset:0; background:rgba(0,0,0,0.4); z-index:50; }
			.card { position:fixed; left:300px; top:120px; width:360px; background:#fff; padding:20px; border:1px solid #ccc; z-index:60; }
		</style></head><body>
			<nav>
				<div><button type="button">新聊天</button></div>
				<div id="avatar-trigger" role="button" aria-haspopup="menu">Demo User</div>
			</nav>
			<main style="margin-left:260px;padding:24px;">
				<div class="ProseMirror" contenteditable="true">询问 ChatGPT</div>
			</main>

			<!-- Two stacked welcome/onboarding popups on first load -->
			<div id="popup-welcome-1" role="dialog" class="card" style="display:%s">
				<h3>欢迎使用 ChatGPT</h3>
				<p>体验全新模型与功能</p>
				<button type="button" onclick="closeP1()">暂时跳过</button>
			</div>
			<div id="popup-welcome-2" role="dialog" class="card" style="display:%s">
				<h3>个性化你的体验</h3>
				<button type="button" aria-label="Close" style="position:absolute;right:8px;top:8px;width:28px;height:28px" onclick="closeP2()">×</button>
				<p>随时可在设置中修改</p>
			</div>

			<!-- Radix-style user menu opened ONLY via pointerdown (not synthetic click alone) -->
			<div id="user-menu" role="menu">
				<div role="menuitem" onclick="openSettings()">设置</div>
				<div role="menuitem">退出登录</div>
			</div>

			<!-- Settings modal (initially closed; opens on General tab, requires clicking 安全与登录 tab; includes 安全与健康 + 活动会话 traps) -->
			<div id="settings-modal" role="dialog" class="card" style="display:none;width:540px;">
				<div role="tablist">
					<div role="tab" aria-selected="true">常规</div>
					<div role="tab" aria-selected="false" onclick="alert('wrong tab')">安全与健康</div>
					<div role="tab" aria-selected="false" onclick="openSecurityTab()">账户安全与登录</div>
					<div role="tab" aria-selected="false">数据控制</div>
				</div>
				<div id="tab-general">常规设置内容</div>
				<div id="tab-security" data-testid="settings-security-panel" style="display:none">
					<h2>多因素身份验证 (MFA)</h2>
					<div class="mfa-row">
						<span id="auth-lbl">身份验证器应用</span>
						<button id="auth-switch" role="switch" aria-labelledby="auth-lbl" aria-checked="%s" onclick="onToggle()">切换</button>
					</div>
					<div class="sessions-trap">
						<button type="button" onclick="window.location.href='/mock/chatgpt/workspace?view=sessions'">活动会话 查看当前已开启会话的设备，或使用“全部登出”</button>
					</div>
				</div>
			</div>

			<div id="remove-modal" role="dialog" class="card" style="display:none;z-index:80">
				<h3>要移除身份验证方式吗?</h3>
				<p>你将无法再使用此方式登录账户</p>
				<button type="button" onclick="hide('remove-modal')">取消</button>
				<button type="button" onclick="confirmRemove()">移除</button>
			</div>

			<div id="step1-modal" role="dialog" class="card" style="display:none;z-index:80">
				<h3>设置身份验证器应用</h3>
				<div>Apple 密码</div><div>Google 身份验证器</div><div>Microsoft Authenticator</div>
				<button type="button" onclick="goStep2()">继续</button>
			</div>

			<div id="step2-modal" role="dialog" class="card" style="display:none;z-index:80">
				<h3>将账户添加到应用中</h3>
				<div role="tablist">
					<button id="tab-key" role="tab" aria-selected="false" onclick="showKey()">密钥</button>
					<button id="tab-qr" role="tab" aria-selected="true">二维码</button>
				</div>
				<div id="qr-pane">[QR CODE]</div>
				<div id="key-pane" style="display:none">
					<div>%s<br>%s</div>
					<button type="button">复制</button>
				</div>
				<button type="button" onclick="goStep4()">继续</button>
			</div>

			<div id="step4-modal" role="dialog" class="card" style="display:none;z-index:80">
				<h3>输入验证码</h3>
				<input id="otp-input" type="text" placeholder="000000">
				<div id="otp-err" role="alert" style="display:none"></div>
				<button type="button" onclick="submitCode()">继续</button>
			</div>

			<script>
				const show = id => { document.getElementById(id).style.display = 'block'; };
				const hide = id => { document.getElementById(id).style.display = 'none'; };
				function closeP1() { hide('popup-welcome-1'); fetch('/mock/chatgpt/api/event?name=popup1'); }
				function closeP2() { hide('popup-welcome-2'); fetch('/mock/chatgpt/api/event?name=popup2'); }
				document.getElementById('avatar-trigger').addEventListener('pointerdown', (e) => {
					if (e.button !== 0) return;
					show('user-menu');
					fetch('/mock/chatgpt/api/event?name=profile');
				});
				function openSettings() {
					hide('user-menu');
					show('settings-modal');
					fetch('/mock/chatgpt/api/event?name=settings');
				}
				function openSecurityTab() {
					hide('tab-general');
					show('tab-security');
					location.hash = '#settings/Security';
				}
				function onToggle() {
					const sw = document.getElementById('auth-switch');
					if (sw.getAttribute('aria-checked') === 'true') show('remove-modal');
					else show('step1-modal');
				}
				async function confirmRemove() {
					await fetch('/mock/chatgpt/api/disable', { method: 'POST' });
					hide('remove-modal');
					document.getElementById('auth-switch').setAttribute('aria-checked', 'false');
				}
				function goStep2() { hide('step1-modal'); show('step2-modal'); }
				function showKey() {
					document.getElementById('tab-key').setAttribute('aria-selected', 'true');
					document.getElementById('tab-qr').setAttribute('aria-selected', 'false');
					hide('qr-pane'); show('key-pane');
				}
				function goStep4() { hide('step2-modal'); show('step4-modal'); }
				async function submitCode() {
					const code = document.getElementById('otp-input').value;
					const resp = await fetch('/mock/chatgpt/api/verify', {
						method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ code })
					});
					if (!resp.ok) {
						const err = document.getElementById('otp-err');
						err.textContent = '验证码无效';
						err.style.display = 'block';
						return;
					}
					hide('step4-modal');
					document.getElementById('auth-switch').setAttribute('aria-checked', 'true');
				}
			</script>
		</body></html>`, p1Style, p2Style, checked, newSecret[:22], newSecret[22:])
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()

	srv := NewServer(nil, mockSrv.Client())
	srv.codexJobs.setEndpoints(codexAutomationEndpoints{
		AuthorizeURL:       mockSrv.URL + "/oauth/authorize",
		TokenURL:           mockSrv.URL + "/oauth/token",
		ChatGPTLoginURL:    mockSrv.URL + "/mock/chatgpt/login",
		ChatGPTSecurityURL: mockSrv.URL + "/mock/chatgpt/workspace#settings/Security",
		CallbackPort:       0,
	})

	started := time.Now()
	job, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:           codexModeRotate2FA,
		Headless:       true,
		TimeoutSeconds: 45,
	}, []GPTAccountInput{{
		Email:      expectedEmail,
		Password:   expectedPassword,
		TOTPSecret: oldSecret,
	}})
	if err != nil {
		t.Fatalf("startJob failed: %v", err)
	}
	snap := waitForTestCodexJob(t, job, 30*time.Second)
	elapsed := time.Since(started)
	if snap.Status != "completed" || len(snap.Results) != 1 {
		t.Fatalf("popup + bottom-left profile menu 2FA flow failed (elapsed=%v): status=%s results=%+v logs=%+v", elapsed, snap.Status, snap.Results, snap.Logs)
	}
	if snap.Results[0].NewTOTPSecret != newSecret {
		t.Fatalf("expected new_totp_secret=%q, got %q", newSecret, snap.Results[0].NewTOTPSecret)
	}
	mu.Lock()
	gotP1, gotP2, gotProf, gotSet, gotActive := popup1Closed, popup2Closed, profileClicked, settingsOpened, activeSecret
	mu.Unlock()
	if !gotP1 || !gotP2 || !gotProf || !gotSet || gotActive != newSecret {
		t.Fatalf("missing expected flow steps: popup1=%v popup2=%v profile=%v settings=%v active=%q", gotP1, gotP2, gotProf, gotSet, gotActive)
	}
	t.Logf("Popup dismiss + bottom-left Radix avatar -> Settings -> Security -> 4-step 2FA finished in %v", elapsed)
}

func TestCDPSessionPreserveWindowOnClose(t *testing.T) {
	// Non-headless session with preserveOnClose armed must NOT delete its profile dir or kill process on Close().
	dir := t.TempDir()
	vis := &cdpSession{
		profileDir: dir,
		headless:   false,
	}
	vis.SetPreserveWindow(true)
	if !vis.PreservesWindow() {
		t.Fatal("expected non-headless session with preserve=true to report PreservesWindow()=true")
	}
	vis.Close()
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("expected preserved non-headless profile dir to remain intact after Close(), got err=%v", err)
	}

	// Once cleared (e.g. after new 2FA is verified), Close() must clean up normally.
	vis.SetPreserveWindow(false)
	if vis.PreservesWindow() {
		t.Fatal("expected PreservesWindow()=false after clearing flag")
	}
	vis.Close()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected profile dir removed after clearing preserve flag and calling Close(), err=%v", err)
	}

	// Headless sessions must always clean up on Close() to prevent leaking invisible Chromium processes.
	hDir := t.TempDir()
	hl := &cdpSession{
		profileDir: hDir,
		headless:   true,
	}
	hl.SetPreserveWindow(true)
	if hl.PreservesWindow() {
		t.Fatal("expected headless session to report PreservesWindow()=false")
	}
	hl.Close()
	if _, err := os.Stat(hDir); !os.IsNotExist(err) {
		t.Fatalf("expected headless profile dir removed on Close(), err=%v", err)
	}
}

func TestCodexRotate2FASecurityRecommendationsScrollBelowFold(t *testing.T) {
	if _, err := findChromiumBrowser(); err != nil {
		t.Skipf("no browser binary installed for CDP E2E test: %v", err)
	}

	const (
		expectedEmail    = "sec-recs-scroll@example.invalid"
		expectedPassword = "Scroll#Pass2026"
		oldSecret        = "JBSWY3DPEHPK3PXP"
		newSecret        = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"
	)

	var (
		mu                   sync.Mutex
		mfaEnabled           = true
		activeSecret         = oldSecret
		scrolledBeforeToggle = false
		smsToggled           = false
		securityPageLoads    = 0
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/mock/chatgpt/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, "/mock/chatgpt/app", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>登录或注册</h1><form method="POST"><input name="email" type="email"><input name="password" type="password"><button type="submit">继续</button></form></body></html>`)
	})
	mux.HandleFunc("/mock/chatgpt/app", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><div data-sakura-chatgpt-ready="1">ChatGPT Ready</div></body></html>`)
	})
	mux.HandleFunc("/mock/chatgpt/api/event", func(w http.ResponseWriter, r *http.Request) {
		ev := r.URL.Query().Get("name")
		mu.Lock()
		switch ev {
		case "scrolled_before_toggle":
			scrolledBeforeToggle = true
		case "sms_toggled":
			smsToggled = true
		}
		mu.Unlock()
		w.WriteHeader(200)
	})
	mux.HandleFunc("/mock/chatgpt/api/disable", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mfaEnabled = false
		mu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/mock/chatgpt/api/verify", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !totp.Validate(strings.TrimSpace(body.Code), newSecret) {
			http.Error(w, "验证码无效", 400)
			return
		}
		mu.Lock()
		mfaEnabled = true
		activeSecret = newSecret
		mu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/settings/security", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		securityPageLoads++
		en := mfaEnabled
		mu.Unlock()
		checked := "false"
		if en {
			checked = "true"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Simulates the real ChatGPT /settings/security layout where "安全建议" + "登录方式" push
		// "多因素身份验证 (MFA)" below the initial fold inside a scrollable <main> container,
		// AND the MFA section only mounts once the right pane scrolls down past 300px.
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><style>
			html, body { margin:0; padding:0; height:100%%; overflow:hidden; font-family:sans-serif; }
			.layout { display:flex; height:100vh; }
			aside { width:240px; height:100vh; overflow-y:auto; border-right:1px solid #eee; padding:16px; box-sizing:border-box; }
			main { flex:1; height:100vh; overflow-y:auto; padding:24px 48px; box-sizing:border-box; }
			.recs-card { border:1px solid #e5e7eb; border-radius:16px; padding:16px; min-height:460px; margin:16px 0 32px; }
			.login-methods { min-height:620px; margin-bottom:40px; }
			.mfa-section { padding:24px 0 120px; }
			.mfa-row { display:flex; align-items:center; justify-content:space-between; padding:16px 0; border-bottom:1px solid #eee; }
			.sr-only { position:absolute; width:1px; height:1px; padding:0; margin:-1px; overflow:hidden; clip:rect(0px,0px,0px,0px); white-space:nowrap; border:0; }
			.modal { position:fixed; left:50%%; top:50%%; transform:translate(-50%%,-50%%); background:#fff; border:1px solid #ccc; padding:20px; z-index:99; display:none; }
		</style></head><body>
			<div class="layout">
				<aside>
					<div style="height:1400px">
						<a href="/settings/security">账户安全与登录</a>
						<div>账户</div>
						<div>家长控制</div>
					</div>
				</aside>
				<main id="security-scroll">
					<h1>账户安全与登录</h1>
					<p>管理你的登录方式及可访问你账户的应用</p>
					<section class="recs-card">
						<h2>安全建议</h2>
						<button type="button" onclick="alert('wrong rec 1')">添加通行密钥 更快捷、更安全地登录。</button>
						<button type="button" onclick="alert('wrong rec 2')">启用短信验证作为备用方式 无需使用身份验证器应用，也能获取登录验证码。</button>
						<button type="button" onclick="alert('wrong rec 3')">查看当前登录的设备 在所有你不熟悉的设备上退出登录。</button>
					</section>
					<section class="login-methods">
						<h2>登录方式</h2>
						<div>通行密钥和安全密钥 <button type="button">添加</button></div>
						<div>密码 <button type="button">更改</button></div>
						<div>账户 PIN 码</div>
					</section>
					<section id="mfa-host" class="mfa-section"></section>
				</main>
			</div>

			<div id="remove-modal" role="dialog" class="modal">
				<h3>要移除身份验证方式吗?</h3>
				<p>你将无法再使用此方式登录账户</p>
				<button type="button" onclick="hide('remove-modal')">取消</button>
				<button type="button" onclick="confirmRemove()">移除</button>
			</div>
			<div id="step1-modal" role="dialog" class="modal">
				<h3>设置身份验证器应用</h3>
				<div>Apple 密码</div><div>Google 身份验证器</div><div>Microsoft Authenticator</div>
				<button type="button" onclick="goStep2()">继续</button>
			</div>
			<div id="step2-modal" role="dialog" class="modal">
				<h3>将账户添加到应用中</h3>
				<div role="tablist">
					<button id="tab-key" role="tab" aria-selected="false" onclick="showKey()">密钥</button>
					<button id="tab-qr" role="tab" aria-selected="true">二维码</button>
				</div>
				<div id="qr-pane">[QR]</div>
				<div id="key-pane" style="display:none"><div>%s<br>%s</div><button type="button">复制</button></div>
				<button type="button" onclick="goStep4()">继续</button>
			</div>
			<div id="step4-modal" role="dialog" class="modal">
				<h3>输入验证码</h3>
				<input id="otp-input" type="text" placeholder="000000">
				<div id="otp-err" role="alert" style="display:none"></div>
				<button type="button" onclick="submitCode()">继续</button>
			</div>

			<script>
				const initialChecked = %q;
				let mfaMounted = false;
				const mainPane = document.getElementById('security-scroll');
				const show = id => { document.getElementById(id).style.display = 'block'; };
				const hide = id => { document.getElementById(id).style.display = 'none'; };

				function mountMFA() {
					if (mfaMounted) return;
					mfaMounted = true;
					document.getElementById('mfa-host').innerHTML =
						'<h2>多因素身份验证 (MFA)</h2>' +
						'<div>添加其他验证方式，以防账号被锁定</div>' +
						'<div class="mfa-row">' +
						'  <div><div>身份验证器应用</div><div>使用身份验证器应用生成的一次性验证码</div></div>' +
						'  <div><span><button id="auth-switch" type="button" role="switch" aria-checked="' + initialChecked + '" onclick="onAuthToggle()">切换</button><input class="sr-only" type="checkbox" aria-hidden="true"></span></div>' +
						'</div>' +
						'<div class="mfa-row">' +
						'  <div><div>短信</div><div>根据你的国家/地区代码，通过短信或 WhatsApp 获取 6 位验证码</div></div>' +
						'  <div><button id="sms-switch" type="button" role="switch" aria-checked="false" onclick="onSMSToggle()">切换</button></div>' +
						'</div>';
				}
				mainPane.addEventListener('scroll', () => {
					if (mainPane.scrollTop >= 300) mountMFA();
				});
				function onAuthToggle() {
					const sw = document.getElementById('auth-switch');
					const r = sw.getBoundingClientRect();
					if (r.top >= 0 && r.bottom <= window.innerHeight && mainPane.scrollTop >= 300) {
						fetch('/mock/chatgpt/api/event?name=scrolled_before_toggle');
					} else {
						return;
					}
					if (sw.getAttribute('aria-checked') === 'true') show('remove-modal');
					else show('step1-modal');
				}
				function onSMSToggle() { fetch('/mock/chatgpt/api/event?name=sms_toggled'); }
				async function confirmRemove() {
					await fetch('/mock/chatgpt/api/disable', { method: 'POST' });
					hide('remove-modal');
					document.getElementById('auth-switch').setAttribute('aria-checked', 'false');
				}
				function goStep2() { hide('step1-modal'); show('step2-modal'); }
				function showKey() {
					document.getElementById('tab-key').setAttribute('aria-selected', 'true');
					document.getElementById('tab-qr').setAttribute('aria-selected', 'false');
					hide('qr-pane'); show('key-pane');
				}
				function goStep4() { hide('step2-modal'); show('step4-modal'); }
				async function submitCode() {
					const code = document.getElementById('otp-input').value;
					const resp = await fetch('/mock/chatgpt/api/verify', {
						method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ code })
					});
					if (!resp.ok) {
						const err = document.getElementById('otp-err');
						err.textContent = '验证码无效';
						err.style.display = 'block';
						return;
					}
					hide('step4-modal');
					document.getElementById('auth-switch').setAttribute('aria-checked', 'true');
				}
			</script>
		</body></html>`, newSecret[:20], newSecret[20:], checked)
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()

	srv := NewServer(nil, mockSrv.Client())
	srv.codexJobs.setEndpoints(codexAutomationEndpoints{
		AuthorizeURL:       mockSrv.URL + "/oauth/authorize",
		TokenURL:           mockSrv.URL + "/oauth/token",
		ChatGPTLoginURL:    mockSrv.URL + "/mock/chatgpt/login",
		ChatGPTSecurityURL: mockSrv.URL + "/settings/security",
		CallbackPort:       0,
	})

	job, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:           codexModeRotate2FA,
		Headless:       true,
		TimeoutSeconds: 45,
	}, []GPTAccountInput{{
		Email:      expectedEmail,
		Password:   expectedPassword,
		TOTPSecret: oldSecret,
	}})
	if err != nil {
		t.Fatalf("startJob failed: %v", err)
	}
	snap := waitForTestCodexJob(t, job, 35*time.Second)
	if snap.Status != "completed" || len(snap.Results) != 1 {
		t.Fatalf("security recommendations scroll 2FA flow failed: status=%s results=%+v logs=%+v", snap.Status, snap.Results, snap.Logs)
	}
	if snap.Results[0].NewTOTPSecret != newSecret {
		t.Fatalf("expected new_totp_secret=%q, got %q", newSecret, snap.Results[0].NewTOTPSecret)
	}
	if code, err := totp.GenerateCode(snap.Results[0].NewTOTPSecret, time.Now()); err != nil || len(code) != 6 || !totp.Validate(code, newSecret) {
		t.Fatalf("returned 2FA secret failed live TOTP validation: code=%q err=%v", code, err)
	}
	if len(snap.Logs) == 0 || snap.Logs[len(snap.Logs)-1].Message != "已确认 2FA 开启，请用户手动关闭页面" {
		t.Fatalf("expected final log to be manual-close confirmation, got logs=%+v", snap.Logs)
	}
	mu.Lock()
	gotScrolled, gotSMS, gotActive, gotLoads := scrolledBeforeToggle, smsToggled, activeSecret, securityPageLoads
	mu.Unlock()
	if !gotScrolled {
		t.Fatal("expected automation to scroll the security pane so MFA switch is in viewport before toggling")
	}
	if gotSMS {
		t.Fatal("automation must never click the SMS switch")
	}
	if gotLoads != 1 {
		t.Fatalf("expected /settings/security to stay on the live page without reload/about:blank (loads=1), got loads=%d", gotLoads)
	}
	if gotActive != newSecret {
		t.Fatalf("expected active secret=%q, got %q", newSecret, gotActive)
	}
}

func TestCodexLoginEmailVerificationWithMFAQueryParamSwitchesToPassword(t *testing.T) {
	if _, err := findChromiumBrowser(); err != nil {
		t.Skipf("no browser binary installed for CDP E2E test: %v", err)
	}

	const (
		expectedEmail    = "mate-piazzas-3u@example.invalid"
		expectedPassword = "Password#Switch2026"
		oldSecret        = "JBSWY3DPEHPK3PXP"
		newSecret        = "NBSWY3DPEHPK3PXQ55667744AABBCCDD"
	)

	var (
		mu                  sync.Mutex
		emailCodePosts      = 0
		passwordPosts       = 0
		mfaPosts            = 0
		mfaEnabled          = true
		activeSecret        = oldSecret
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/mock/chatgpt/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			// Exact screenshot scenario: query string auth_page accidentally contains "mfa"!
			http.Redirect(w, r, "/email-verification?auth_page=dsjeoBKd8aNyhqDJefbj_cR6rHN0mfaS", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>登录或注册</h1><form method="POST"><input name="email" type="email"><button type="submit">继续</button></form></body></html>`)
	})
	mux.HandleFunc("/email-verification", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			mu.Lock()
			emailCodePosts++
			mu.Unlock()
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>检查你的收件箱</h1><div role="alert">代码不正确</div></body></html>`)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Delayed mounting of "使用密码继续" button (250ms) to verify automation waits and switches instead of typing TOTP!
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body>
			<h1>检查你的收件箱</h1>
			<p>输入我们刚刚向 %s 发送的验证码</p>
			<form method="POST">
				<input name="code" autocomplete="one-time-code" inputmode="numeric" aria-label="验证码" />
				<button type="submit">继续</button>
			</form>
			<button type="button">不登录，继续使用</button>
			<button type="button">重新发送电子邮件</button>
			<div id="switch-host"></div>
			<script>
				setTimeout(() => {
					document.getElementById('switch-host').innerHTML = '<button type="button" onclick="window.location=\'/mock/chatgpt/password\'">使用密码继续</button>';
				}, 250);
			</script>
		</body></html>`, expectedEmail)
	})
	mux.HandleFunc("/mock/chatgpt/password", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			mu.Lock()
			passwordPosts++
			mu.Unlock()
			http.Redirect(w, r, "/mock/chatgpt/mfa", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>输入你的密码</h1><form method="POST"><input name="password" type="password"><button type="submit">继续</button></form></body></html>`)
	})
	mux.HandleFunc("/mock/chatgpt/mfa", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			if !totp.Validate(strings.TrimSpace(r.FormValue("code")), oldSecret) {
				http.Error(w, "bad totp", 400)
				return
			}
			mu.Lock()
			mfaPosts++
			mu.Unlock()
			http.Redirect(w, r, "/mock/chatgpt/app", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>两步验证</h1><p>输入身份验证器应用中的验证码</p><form method="POST"><input name="code" autocomplete="one-time-code"><button type="submit">继续</button></form></body></html>`)
	})
	mux.HandleFunc("/mock/chatgpt/app", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><div data-sakura-chatgpt-ready="1">ChatGPT Ready</div></body></html>`)
	})
	mux.HandleFunc("/mock/chatgpt/api/disable", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		mfaEnabled = false
		mu.Unlock()
		w.WriteHeader(200)
	})
	mux.HandleFunc("/mock/chatgpt/api/verify", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !totp.Validate(strings.TrimSpace(body.Code), newSecret) {
			http.Error(w, "验证码无效", 400)
			return
		}
		mu.Lock()
		mfaEnabled = true
		activeSecret = newSecret
		mu.Unlock()
		w.WriteHeader(200)
	})
	mux.HandleFunc("/settings/security", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		en := mfaEnabled
		mu.Unlock()
		checked := "false"
		if en {
			checked = "true"
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body>
			<div data-testid="settings-security-panel">
				<h2>多因素身份验证 (MFA)</h2>
				<div class="mfa-row">
					<span id="auth-lbl">身份验证器应用</span>
					<button id="auth-switch" role="switch" aria-labelledby="auth-lbl" aria-checked="%s" onclick="onToggle()">切换</button>
				</div>
			</div>
			<div id="remove-modal" role="dialog" style="display:none">
				<h3>要移除身份验证方式吗?</h3>
				<button type="button" onclick="confirmRemove()">移除</button>
			</div>
			<div id="step2-modal" role="dialog" style="display:none">
				<h3>将账户添加到应用中</h3>
				<div>%s</div>
				<input id="otp-input" type="text" placeholder="000000">
				<button type="button" onclick="submitCode()">继续</button>
			</div>
			<script>
				const show = id => { document.getElementById(id).style.display = 'block'; };
				const hide = id => { document.getElementById(id).style.display = 'none'; };
				function onToggle() {
					const sw = document.getElementById('auth-switch');
					if (sw.getAttribute('aria-checked') === 'true') show('remove-modal');
					else show('step2-modal');
				}
				async function confirmRemove() {
					await fetch('/mock/chatgpt/api/disable', { method: 'POST' });
					hide('remove-modal');
					document.getElementById('auth-switch').setAttribute('aria-checked', 'false');
				}
				async function submitCode() {
					const code = document.getElementById('otp-input').value;
					const resp = await fetch('/mock/chatgpt/api/verify', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ code }) });
					if (resp.ok) { hide('step2-modal'); document.getElementById('auth-switch').setAttribute('aria-checked', 'true'); }
				}
			</script>
		</body></html>`, checked, newSecret)
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()

	srv := NewServer(nil, mockSrv.Client())
	srv.codexJobs.setEndpoints(codexAutomationEndpoints{
		AuthorizeURL:       mockSrv.URL + "/oauth/authorize",
		TokenURL:           mockSrv.URL + "/oauth/token",
		ChatGPTLoginURL:    mockSrv.URL + "/mock/chatgpt/login",
		ChatGPTSecurityURL: mockSrv.URL + "/settings/security",
		CallbackPort:       0,
	})

	job, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:           codexModeRotate2FA,
		Headless:       true,
		TimeoutSeconds: 45,
	}, []GPTAccountInput{{
		Email:      expectedEmail,
		Password:   expectedPassword,
		TOTPSecret: oldSecret,
	}})
	if err != nil {
		t.Fatalf("startJob failed: %v", err)
	}
	snap := waitForTestCodexJob(t, job, 35*time.Second)
	if snap.Status != "completed" || len(snap.Results) != 1 || snap.Results[0].NewTOTPSecret != newSecret {
		t.Fatalf("email-verification switch-to-password flow failed: status=%s results=%+v logs=%+v", snap.Status, snap.Results, snap.Logs)
	}
	mu.Lock()
	gotEmailPosts, gotPassPosts, gotMFAPosts, gotActive := emailCodePosts, passwordPosts, mfaPosts, activeSecret
	mu.Unlock()
	if gotEmailPosts != 0 {
		t.Fatalf("must NEVER submit TOTP into /email-verification?auth_page=...mfa..., got emailCodePosts=%d", gotEmailPosts)
	}
	if gotPassPosts != 1 || gotMFAPosts != 1 || gotActive != newSecret {
		t.Fatalf("expected passwordPosts=1 mfaPosts=1 active=%q, got pass=%d mfa=%d active=%q", newSecret, gotPassPosts, gotMFAPosts, gotActive)
	}
}

func TestCodexOAuthLoginLandingButtonAndHiddenTurnstileNoStall(t *testing.T) {
	if _, err := findChromiumBrowser(); err != nil {
		t.Skipf("no browser binary installed for CDP E2E test: %v", err)
	}

	const (
		expectedEmail    = "fast-oauth-login@example.invalid"
		expectedPassword = "FastLogin#2026"
	)

	var (
		mu              sync.Mutex
		oauthState      string
		oauthRedirect   string
		oauthChallenge  string
		loginClicked    = false
		pwFocusCount    = 0
		emailFocusCount = 0
		closedBeforeTok = false
	)
	var jobRef *codexJob

	idJWT := makeSyntheticJWT(map[string]any{
		"email": expectedEmail,
		"sub":   "user-fast-login",
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-fast-login",
			"chatgpt_user_id":    "user-fast-login",
			"chatgpt_plan_type":  "plus",
		},
	})
	accessJWT := makeSyntheticJWT(map[string]any{
		"sub": "user-fast-login",
		"exp": time.Now().Add(8 * time.Hour).Unix(),
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		oauthState = r.URL.Query().Get("state")
		oauthRedirect = r.URL.Query().Get("redirect_uri")
		oauthChallenge = r.URL.Query().Get("code_challenge")
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Simulates a landing screen with a "登录" button + tiny 1x1 background Cloudflare iframe (must NOT stall as human challenge!).
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<iframe src="https://challenges.cloudflare.com/cdn-cgi/challenge-platform/invisible" style="width:1px;height:1px;border:0"></iframe>
			<h1>欢迎使用 OpenAI Codex</h1>
			<button data-testid="login-button" type="button" onclick="window.location='/oauth/email'">登录</button>
		</body></html>`)
	})
	mux.HandleFunc("/oauth/email", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			http.Redirect(w, r, "/oauth/password", http.StatusFound)
			return
		}
		mu.Lock()
		loginClicked = true
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Submit button starts disabled for 220ms (simulates hydration/validation) to verify we don't stall 2.2s!
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form method="POST">
				<input name="email" type="email" />
				<button id="email-submit" type="submit" disabled>继续</button>
			</form>
			<script>setTimeout(() => { document.getElementById('email-submit').disabled = false; }, 220);</script>
		</body></html>`)
	})
	mux.HandleFunc("/oauth/event", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		switch r.URL.Query().Get("name") {
		case "pw_focus":
			pwFocusCount++
		case "email_focus":
			emailFocusCount++
		}
		mu.Unlock()
		w.WriteHeader(200)
	})
	mux.HandleFunc("/oauth/password", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			mu.Lock()
			redir := oauthRedirect
			st := oauthState
			mu.Unlock()
			http.Redirect(w, r, redir+"?code=fast-code-123&state="+url.QueryEscape(st), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Simulates OpenAI's real "输入密码" screen: readonly email + editable password + grey loading spinner button
		// that stays disabled/empty for 700ms before turning into clickable "继续".
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body>
			<h1>输入密码</h1>
			<form method="POST">
				<input name="email" type="email" value="%s" readonly onfocus="fetch('/oauth/event?name=email_focus')" />
				<input name="password" type="password" onfocus="fetch('/oauth/event?name=pw_focus')" />
				<button id="pw-submit" type="submit" disabled aria-busy="true"></button>
			</form>
			<script>
				setTimeout(() => {
					const b = document.getElementById('pw-submit');
					b.disabled = false;
					b.removeAttribute('aria-busy');
					b.textContent = '继续';
				}, 700);
			</script>
		</body></html>`, expectedEmail)
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		jr := jobRef
		mu.Unlock()
		if jr != nil && !jr.snapshot(false).HasActiveSession {
			mu.Lock()
			closedBeforeTok = true
			mu.Unlock()
		}
		_ = r.ParseForm()
		verifier := r.FormValue("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		mu.Lock()
		wantChallenge := oauthChallenge
		mu.Unlock()
		if gotChallenge != wantChallenge {
			http.Error(w, "pkce mismatch", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  accessJWT,
			"refresh_token": "rt-fast-login-123",
			"id_token":      idJWT,
			"expires_in":    43200,
		})
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()

	srv := NewServer(nil, mockSrv.Client())
	srv.codexJobs.setEndpoints(codexAutomationEndpoints{
		AuthorizeURL:       mockSrv.URL + "/oauth/authorize",
		TokenURL:           mockSrv.URL + "/oauth/token",
		ChatGPTLoginURL:    mockSrv.URL + "/oauth/authorize",
		ChatGPTSecurityURL: mockSrv.URL + "/settings/security",
		CallbackPort:       0,
	})

	started := time.Now()
	job, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:           codexModeExtract,
		Headless:       true,
		TimeoutSeconds: 30,
	}, []GPTAccountInput{{
		Email:    expectedEmail,
		Password: expectedPassword,
	}})
	if err != nil {
		t.Fatalf("startJob failed: %v", err)
	}
	mu.Lock()
	jobRef = job
	mu.Unlock()
	snap := waitForTestCodexJob(t, job, 20*time.Second)
	elapsed := time.Since(started)
	if snap.Status != "completed" || snap.ExtractedCount != 1 {
		t.Fatalf("fast OAuth login failed (elapsed=%v): status=%s extracted=%d logs=%+v", elapsed, snap.Status, snap.ExtractedCount, snap.Logs)
	}
	mu.Lock()
	clicked, pwF, emF, earlyClosed := loginClicked, pwFocusCount, emailFocusCount, closedBeforeTok
	mu.Unlock()
	if !clicked {
		t.Fatal("expected OAuth flow to click login entry button immediately")
	}
	if emF != 0 {
		t.Fatalf("must never focus readonly email input on password screen, got emailFocusCount=%d", emF)
	}
	if pwF != 1 {
		t.Fatalf("expected password input focused/filled exactly once while spinner loads, got pwFocusCount=%d", pwF)
	}
	if !earlyClosed {
		t.Fatal("expected OAuth browser window to close immediately upon callback BEFORE /oauth/token exchange")
	}
	t.Logf("OAuth landing button + spinner password (1 fill) + early close completed in %v", elapsed)
}

func TestCodexLoginDelayedHydrationFastRetryNo3sStall(t *testing.T) {
	if _, err := findChromiumBrowser(); err != nil {
		t.Skipf("no Chromium/Edge available for delayed-hydration login test: %v", err)
	}

	const (
		expectedEmail    = "hydration-fast@example.com"
		expectedPassword = "Hydration#2026"
	)

	var (
		mu             sync.Mutex
		oauthState     string
		oauthRedirect  string
		oauthChallenge string
		emailPageAt    time.Time
		passwordPageAt time.Time
	)

	idJWT := makeSyntheticJWT(map[string]any{
		"email": expectedEmail,
		"sub":   "user-hydration-fast",
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-hydration-fast",
			"chatgpt_user_id":    "user-hydration-fast",
			"chatgpt_plan_type":  "plus",
		},
	})
	accessJWT := makeSyntheticJWT(map[string]any{
		"sub": "user-hydration-fast",
		"exp": time.Now().Add(8 * time.Hour).Unix(),
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		oauthState = r.URL.Query().Get("state")
		oauthRedirect = r.URL.Query().Get("redirect_uri")
		oauthChallenge = r.URL.Query().Get("code_challenge")
		mu.Unlock()
		http.Redirect(w, r, "/log-in", http.StatusFound)
	})
	mux.HandleFunc("/log-in", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if emailPageAt.IsZero() {
			emailPageAt = time.Now()
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// Simulates OpenAI's SSR /log-in page where React hydration finishes 350ms after load:
		// clicks before hydration do nothing AND React only captures email once an input event fires after hydration.
		_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>欢迎回来 - OpenAI</title></head><body>
			<h1>欢迎回来</h1>
			<form id="login-form">
				<input id="email" name="email" type="email" />
				<button id="continue-btn" type="submit">继续</button>
			</form>
			<script>
				const form = document.getElementById('login-form');
				const input = document.getElementById('email');
				let hydrated = false;
				let reactEmail = '';
				form.addEventListener('submit', (e) => {
					e.preventDefault();
					if (!hydrated || !reactEmail) return;
					window.location.href = '/log-in/password';
				});
				setTimeout(() => {
					hydrated = true;
					input.addEventListener('input', () => { reactEmail = input.value; });
				}, 350);
			</script>
		</body></html>`)
	})
	mux.HandleFunc("/log-in/password", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			mu.Lock()
			redir := oauthRedirect
			st := oauthState
			mu.Unlock()
			http.Redirect(w, r, redir+"?code=hydration-code-123&state="+url.QueryEscape(st), http.StatusFound)
			return
		}
		mu.Lock()
		if passwordPageAt.IsZero() {
			passwordPageAt = time.Now()
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><head><title>输入密码 - OpenAI</title></head><body>
			<h1>输入密码</h1>
			<form method="POST">
				<input name="password" type="password" />
				<button type="submit">继续</button>
			</form>
		</body></html>`)
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		verifier := r.FormValue("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		mu.Lock()
		wantChallenge := oauthChallenge
		mu.Unlock()
		if gotChallenge != wantChallenge {
			http.Error(w, "pkce mismatch", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  accessJWT,
			"refresh_token": "rt-hydration-fast",
			"id_token":      idJWT,
			"expires_in":    43200,
		})
	})

	mockSrv := httptest.NewServer(mux)
	defer mockSrv.Close()

	srv := NewServer(nil, mockSrv.Client())
	srv.codexJobs.setEndpoints(codexAutomationEndpoints{
		AuthorizeURL:       mockSrv.URL + "/oauth/authorize",
		TokenURL:           mockSrv.URL + "/oauth/token",
		ChatGPTLoginURL:    mockSrv.URL + "/oauth/authorize",
		ChatGPTSecurityURL: mockSrv.URL + "/settings/security",
		CallbackPort:       0,
	})

	job, err := srv.codexJobs.startJob(srv, 1, codexJobRequest{
		Mode:           codexModeExtract,
		Headless:       true,
		TimeoutSeconds: 30,
	}, []GPTAccountInput{{
		Email:    expectedEmail,
		Password: expectedPassword,
	}})
	if err != nil {
		t.Fatalf("startJob failed: %v", err)
	}
	snap := waitForTestCodexJob(t, job, 20*time.Second)
	if snap.Status != "completed" || snap.ExtractedCount != 1 {
		t.Fatalf("delayed-hydration login failed: status=%s extracted=%d logs=%+v", snap.Status, snap.ExtractedCount, snap.Logs)
	}
	mu.Lock()
	emAt, pwAt := emailPageAt, passwordPageAt
	mu.Unlock()
	if emAt.IsZero() || pwAt.IsZero() {
		t.Fatalf("expected both /log-in and /log-in/password to be visited, emAt=%v pwAt=%v", emAt, pwAt)
	}
	emailTransition := pwAt.Sub(emAt)
	if emailTransition > 2500*time.Millisecond {
		t.Fatalf("expected fast /log-in recovery under 2.5s (no 3.5s stall), got %v logs=%+v", emailTransition, snap.Logs)
	}
	t.Logf("delayed-hydration /log-in -> /log-in/password transition completed in %v", emailTransition)
}
