package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCodexIntegrationsPortedFromExtractor(t *testing.T) {
	exp := time.Now().Add(24 * time.Hour).Unix()
	accessJWT := makeSyntheticJWT(map[string]any{
		"exp": exp,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": "acct-cpa-001",
			"chatgpt_user_id":    "user-cpa-001",
		},
	})
	acc := CodexExtractedAccount{
		AccessToken:  accessJWT,
		RefreshToken: "rt-cpa-secret-001",
		IDToken:      "id-tok-001",
		Email:        "user@example.invalid",
		ExpiresAt:    exp,
	}

	// 1. CPA export format & safe filename
	cpa := BuildCPAExport(acc)
	if cpa["type"] != "codex" || cpa["account_id"] != "acct-cpa-001" || cpa["refresh_token"] != "rt-cpa-secret-001" || cpa["disabled"] != false {
		t.Fatalf("unexpected BuildCPAExport output: %+v", cpa)
	}
	if fn := BuildCPACredentialFilename("user@example.invalid"); fn != "codex-user@example.invalid-plus.json" {
		t.Fatalf("unexpected CPA filename: %q", fn)
	}
	if fn := BuildCPACredentialFilename("../evil/path"); strings.Contains(fn, "/") || strings.Contains(fn, "..") {
		t.Fatalf("unsafe CPA filename: %q", fn)
	}

	// 2. Integration URL validation
	if u, err := validateIntegrationBaseURL("http://127.0.0.1:8080/"); err != nil || u != "http://127.0.0.1:8080" {
		t.Fatalf("expected loopback integration URL to pass, got %q err=%v", u, err)
	}
	for _, bad := range []string{
		"http://169.254.169.254",
		"http://100.100.100.200",
		"http://192.168.1.5:8080",
		"ftp://127.0.0.1:21",
		"http://user:pass@127.0.0.1:8080",
	} {
		if _, err := validateIntegrationBaseURL(bad); err == nil {
			t.Fatalf("expected validateIntegrationBaseURL to reject %q", bad)
		}
	}

	// 3. AEAD secret encryption & domain separation
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 7)
	}
	memStore, err := NewStore(nil, key)
	if err != nil {
		t.Fatal(err)
	}
	nonce, cipher, err := memStore.sealIntegrationSecret("sub2api", "top-secret-pw")
	if err != nil {
		t.Fatal(err)
	}
	opened, err := memStore.openIntegrationSecret("sub2api", nonce, cipher)
	if err != nil || opened != "top-secret-pw" {
		t.Fatalf("openIntegrationSecret failed: %q err=%v", opened, err)
	}
	if _, err := memStore.openIntegrationSecret("cpa", nonce, cipher); err == nil {
		t.Fatal("expected cross-kind AAD decryption to fail")
	}

	// 4. Mail API polling (matching gpt-token-extractor/lib/emailService.js)
	mailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/mails" || r.Header.Get("x-admin-auth") != "mail-secret" {
			http.Error(w, "unauthorized", 401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"results": []map[string]any{
				{"address": "other@example.invalid", "raw": "Your code is 111111"},
				{"address": "user@example.invalid", "raw": "Old code 222222"},
				{"address": "user@example.invalid", "raw": "Your OpenAI verification code is 654321."},
			},
		})
	}))
	defer mailSrv.Close()

	mailCfg := codexMailConfig{
		BaseURL:         mailSrv.URL,
		AdminKey:        "mail-secret",
		AutoMailDomains: []string{"example.invalid"},
		Enabled:         true,
	}
	if !mailConfigMatchesEmail(mailCfg, "user@example.invalid") || mailConfigMatchesEmail(mailCfg, "user@other.invalid") {
		t.Fatal("mailConfigMatchesEmail mismatch")
	}
	code, err := pollMailAPIForCode(context.Background(), mailSrv.Client(), mailCfg, "user@example.invalid", map[string]bool{"222222": true}, nil)
	if err != nil || code != "654321" {
		t.Fatalf("pollMailAPIForCode got %q err=%v", code, err)
	}

	// 5. CPA multipart upload (matching gpt-token-extractor/server.js)
	var gotCPAName, gotCPAAuth, gotCPABody string
	cpaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCPAName = r.URL.Query().Get("name")
		gotCPAAuth = r.Header.Get("Authorization")
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		f, _, err := r.FormFile("file")
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		defer f.Close()
		b, _ := io.ReadAll(f)
		gotCPABody = string(b)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer cpaSrv.Close()

	err = uploadTokenToCPA(context.Background(), cpaSrv.Client(), codexCPAConfig{
		BaseURL:       cpaSrv.URL,
		ManagementKey: "cpa-key-123",
	}, acc)
	if err != nil {
		t.Fatalf("uploadTokenToCPA failed: %v", err)
	}
	if gotCPAAuth != "Bearer cpa-key-123" || gotCPAName != "codex-user@example.invalid-plus.json" || !strings.Contains(gotCPABody, "rt-cpa-secret-001") {
		t.Fatalf("CPA upload mismatch: auth=%q name=%q body=%s", gotCPAAuth, gotCPAName, gotCPABody)
	}

	// 6. Sub2API login + account creation upload (matching gpt-token-extractor/server.js)
	var gotSubAuth string
	var gotSubPayload map[string]any
	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"access_token": "sub2-jwt-xyz"},
			})
		case "/api/v1/admin/accounts":
			gotSubAuth = r.Header.Get("Authorization")
			_ = json.NewDecoder(r.Body).Decode(&gotSubPayload)
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":42}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer subSrv.Close()

	err = uploadTokenToSub2API(context.Background(), subSrv.Client(), codexSub2APIConfig{
		BaseURL:       subSrv.URL,
		AdminEmail:    "admin@sub2.local",
		AdminPassword: "sub2-password",
	}, acc)
	if err != nil {
		t.Fatalf("uploadTokenToSub2API failed: %v", err)
	}
	creds, _ := gotSubPayload["credentials"].(map[string]any)
	if gotSubAuth != "Bearer sub2-jwt-xyz" || gotSubPayload["platform"] != "openai" || gotSubPayload["type"] != "oauth" || creds["refresh_token"] != "rt-cpa-secret-001" {
		t.Fatalf("Sub2API upload mismatch: auth=%q payload=%+v", gotSubAuth, gotSubPayload)
	}

	// 7. Job snapshot redaction check: list summary must NOT expose refresh_token or cpa_json
	job := &codexJob{
		ID:      "job-cpa-redact",
		OwnerID: 1,
		Status:  "completed",
		Results: []codexAccountResult{{
			Email:        acc.Email,
			Status:       "success",
			RefreshToken: acc.RefreshToken,
			CPAJSON:      `{"refresh_token":"rt-cpa-secret-001"}`,
			Extracted:    &acc,
		}},
	}
	summary := job.snapshot(false)
	if summary.Results[0].RefreshToken != "" || summary.Results[0].CPAJSON != "" || summary.CPAJSON != "" {
		t.Fatalf("summary snapshot leaked token fields: %+v", summary)
	}
	detail := job.snapshot(true)
	if detail.Results[0].RefreshToken != acc.RefreshToken || detail.CPAJSON == "" || detail.Progress != 100 {
		t.Fatalf("detail snapshot missing token/CPA fields: %+v", detail)
	}

	// 8. Smart parser: mixed --/---- delimiters and glued Chinese 2FA label must NOT pollute password.
	mixedInput := "demo1@example.invalid----$p@ss#1!--这个是2faJBSWY3DPEHPK3PXP，登录以后输入\n" +
		"demo2@example.invalid----pw#2--https://2fa.live/tok/GEZDGNBVGY3TQOJQ\n" +
		"demo3@example.invalid:pw#3----2fa密钥JBSWY3DPEHPK3PXP\n"
	parsed, _, issues := ParseGPTAccountSmart(mixedInput)
	if len(issues) != 0 || len(parsed) != 3 {
		t.Fatalf("ParseGPTAccountSmart mixed delimiters failed: len=%d issues=%v parsed=%+v", len(parsed), issues, parsed)
	}
	if parsed[0].Password != "$p@ss#1!" || parsed[0].TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("parsed[0] mismatch: %+v", parsed[0])
	}
	if parsed[1].Password != "pw#2" || parsed[1].TOTPSecret != "GEZDGNBVGY3TQOJQ" {
		t.Fatalf("parsed[1] mismatch: %+v", parsed[1])
	}
	if parsed[2].Password != "pw#3" || parsed[2].TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("parsed[2] mismatch: %+v", parsed[2])
	}

	// 9. Trailing getcode URL with ?id=another@email (same line or wrapped) must produce ONLY 1 row.
	urlWithQueryEmail := "acct+tag@example.invalid----Sym#Pw&9!Test2026----JBSWY3DPEHPK3PXP----http://1.2.3.4:28017/api/plus/v4/getcode?id=acct@example.invalid\n" +
		"取码: http://1.2.3.4:28017/api/plus/v4/getcode?id=acct2@example.invalid\n" +
		"api/plus/v4/getcode?id=acct3@example.invalid----noise\n"
	parsedURL, _, urlIssues := ParseGPTAccountSmart(urlWithQueryEmail)
	if len(urlIssues) != 0 || len(parsedURL) != 1 || parsedURL[0].Email != "acct+tag@example.invalid" || parsedURL[0].Password != "Sym#Pw&9!Test2026" || parsedURL[0].TOTPSecret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("urlWithQueryEmail mismatch: len=%d issues=%v parsed=%+v", len(parsedURL), urlIssues, parsedURL)
	}

	// 9b. Glued Chinese prefixes ("账号...", "密码..."), mixed "--2fa...", URL tail "/tok/2fa...",
	// 2FA-only lines, and reversed "email----2FA----password" lines must NEVER put 2FA into Password.
	const key32A = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	const key32B = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	cardInput := "=== 卡密内容 ===\n" +
		"账号alpha+tag@example.invalid----密码AbC%Def123456--2fa" + key32A + "----http://1.2.3.4:28017/api/plus/v4/getcode?id=alpha@example.invalid\n" +
		"账号beta@example.invalid----密码$p0@A^BC@!defg#h----https://2fa.live/tok/2fa" + key32B + "\n" +
		"gamma@example.invalid----" + key32A + "\n" +
		"delta@example.invalid----" + key32B + "----RealPass!88\n"
	cardRows, cardSkipped, cardIssues := ParseGPTAccountSmart(cardInput)
	if len(cardIssues) != 0 || cardSkipped != 1 || len(cardRows) != 4 {
		t.Fatalf("cardInput parse mismatch: len=%d skipped=%d issues=%v rows=%+v", len(cardRows), cardSkipped, cardIssues, cardRows)
	}
	if cardRows[0].Email != "alpha+tag@example.invalid" || cardRows[0].Password != "AbC%Def123456" || cardRows[0].TOTPSecret != key32A {
		t.Fatalf("cardRows[0] mismatch: %+v", cardRows[0])
	}
	if cardRows[1].Email != "beta@example.invalid" || cardRows[1].Password != "$p0@A^BC@!defg#h" || cardRows[1].TOTPSecret != key32B {
		t.Fatalf("cardRows[1] mismatch: %+v", cardRows[1])
	}
	if cardRows[2].Email != "gamma@example.invalid" || cardRows[2].Password != "" || cardRows[2].TOTPSecret != key32A {
		t.Fatalf("cardRows[2] 2FA-only row must not treat 2FA as password: %+v", cardRows[2])
	}
	if cardRows[3].Email != "delta@example.invalid" || cardRows[3].Password != "RealPass!88" || cardRows[3].TOTPSecret != key32B {
		t.Fatalf("cardRows[3] reversed 2FA/password row mismatch: %+v", cardRows[3])
	}
	// Legitimate all-uppercase 16-char Base32 key starting with "2FA" must stay intact.
	if keep2FA, err := NormalizeTOTPSecret("2FAAAAAAAAAAAAAA"); err != nil || keep2FA != "2FAAAAAAAAAAAAAA" {
		t.Fatalf("legitimate 2FA-prefixed Base32 key was altered: got=%q err=%v", keep2FA, err)
	}

	// 10. Three-way config conversion round-trip: Cockpit <-> Sub2API <-> CPA
	cockpitRaw, _ := json.Marshal(BuildCockpitToolsExport([]CodexExtractedAccount{acc}, false))
	convFromCockpit, fmt1, err := ParseCodexConvertInput(cockpitRaw)
	if err != nil || fmt1 != "cockpit" || len(convFromCockpit) != 1 || convFromCockpit[0].RefreshToken != acc.RefreshToken {
		t.Fatalf("convert from cockpit failed: fmt=%q len=%d err=%v", fmt1, len(convFromCockpit), err)
	}
	sub2Raw, _ := json.Marshal(BuildSub2APIExport(convFromCockpit))
	convFromSub2, fmt2, err := ParseCodexConvertInput(sub2Raw)
	if err != nil || fmt2 != "sub2api" || len(convFromSub2) != 1 || convFromSub2[0].AccountID != "acct-cpa-001" {
		t.Fatalf("convert from sub2api failed: fmt=%q len=%d err=%v", fmt2, len(convFromSub2), err)
	}
	cpaRaw, _ := json.Marshal(BuildCPAExport(convFromSub2[0]))
	convFromCPA, fmt3, err := ParseCodexConvertInput(cpaRaw)
	if err != nil || fmt3 != "cpa" || len(convFromCPA) != 1 || convFromCPA[0].Email != acc.Email || convFromCPA[0].RefreshToken != acc.RefreshToken {
		t.Fatalf("convert from cpa failed: fmt=%q len=%d err=%v", fmt3, len(convFromCPA), err)
	}

	// 11. Cockpit upload endpoint
	var gotCockpitAuth, gotCockpitBody string
	cockpitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCockpitAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotCockpitBody = string(b)
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer cockpitSrv.Close()
	if err := uploadTokensToCockpit(context.Background(), cockpitSrv.Client(), codexCockpitConfig{
		BaseURL: cockpitSrv.URL,
		APIKey:  "cockpit-key-99",
	}, []CodexExtractedAccount{acc}); err != nil {
		t.Fatalf("uploadTokensToCockpit failed: %v", err)
	}
	if gotCockpitAuth != "Bearer cockpit-key-99" || !strings.Contains(gotCockpitBody, `"type": "codex"`) || !strings.Contains(gotCockpitBody, "rt-cpa-secret-001") {
		t.Fatalf("cockpit upload mismatch: auth=%q body=%s", gotCockpitAuth, gotCockpitBody)
	}
}
