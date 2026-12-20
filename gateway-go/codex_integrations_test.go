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
}
