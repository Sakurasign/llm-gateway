package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestParseCodexModelsAndCronHelpers(t *testing.T) {
	codexBody := []byte(`{"models":[
		{"slug":"gpt-5.4","display_name":"GPT-5.4","description":"Flagship coding model","visibility":"list"},
		{"slug":"gpt-5.3-codex","display_name":"GPT-5.3 Codex","visibility":"list"},
		{"slug":"codex-auto-review","display_name":"Codex Auto Review","visibility":"hide"},
		{"slug":"gpt-image-1","display_name":"Image Only","visibility":"list"},
		{"slug":"gpt-5.*","display_name":"Wildcard skipped"},
		{"slug":"gpt-5.4","display_name":"Duplicate skipped"}
	]}`)
	parsed := parseCodexModelsResponseBody(codexBody)
	if len(parsed) != 2 || parsed[0].ID != "gpt-5.4" || parsed[1].ID != "gpt-5.3-codex" {
		t.Fatalf("unexpected codex parsed models: %+v", parsed)
	}

	if err := validateCronExpr("*/30 * * * *"); err != nil {
		t.Fatalf("valid cron rejected: %v", err)
	}
	if err := validateCronExpr("bad cron"); err == nil {
		t.Fatal("invalid cron should fail")
	}
	tm := time.Date(2026, 12, 21, 14, 30, 0, 0, time.UTC)
	if !cronMatchesTime("*/30 * * * *", tm) {
		t.Fatal("expected */30 * * * * to match minute 30")
	}
	if cronMatchesTime("15 * * * *", tm) {
		t.Fatal("expected 15 * * * * not to match minute 30")
	}
}

func TestAccountModelsFetchSyncUsageAndScheduledTestsEndToEnd(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("TEST_DATABASE_URL"))
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("SAKURA_DATABASE_URL"))
	}
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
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
	schema := "sakura_acct_models_test_" + schemaID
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

	store, err := NewStore(pool, bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.MigrateAndSeed(ctx, "modelsadmin", "StrongPass!123"); err != nil {
		t.Fatalf("MigrateAndSeed: %v", err)
	}
	adminUser, token, err := store.AuthenticateUser(ctx, "modelsadmin", "StrongPass!123", "")
	if err != nil {
		t.Fatalf("AuthenticateUser: %v", err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/codex/models":
			_, _ = w.Write([]byte(`{"models":[
				{"slug":"gpt-5.4","display_name":"GPT-5.4","description":"Flagship"},
				{"slug":"gpt-5.3-codex","display_name":"GPT-5.3 Codex","description":"Codex"},
				{"slug":"gpt-5.4-preview-custom","display_name":"GPT-5.4 Preview","description":"New"}
			]}`))
		case "/wham/usage":
			_, _ = w.Write([]byte(`{
				"plan_type":"pro",
				"rate_limit":{
					"allowed":true,
					"limit_reached":false,
					"primary_window":{"used_percent":35.5,"limit_window_seconds":18000,"reset_after_seconds":3600},
					"secondary_window":{"used_percent":12.0,"limit_window_seconds":604800,"reset_after_seconds":86400}
				},
				"credits":{"has_credits":true,"unlimited":false,"balance":"25.00"}
			}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer upstream.Close()

	origModelsURL := codexUpstreamModelsURL
	origUsageURL := codexUpstreamUsageURL
	codexUpstreamModelsURL = upstream.URL + "/codex/models"
	codexUpstreamUsageURL = upstream.URL + "/wham/usage"
	defer func() {
		codexUpstreamModelsURL = origModelsURL
		codexUpstreamUsageURL = origUsageURL
	}()

	srv := NewServer(store, upstream.Client())
	h := srv.Handler()

	doJSON := func(method, path string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		var body bytes.Buffer
		if payload != nil {
			_ = json.NewEncoder(&body).Encode(payload)
		}
		req := httptest.NewRequest(method, path, &body)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	var groupID int64
	if err := store.pool.QueryRow(ctx, `INSERT INTO groups(user_id, name, subscription_provider) VALUES($1, 'codex-models-test', $2) RETURNING id`, adminUser.ID, codexProtocol).Scan(&groupID); err != nil {
		t.Fatal(err)
	}

	cred := subscriptionCredential{
		AccessToken: "test-access-token",
		AccountID:   "acct-models-1",
		Email:       "models-test@example.com",
		ExpiresAt:   time.Now().Add(time.Hour).Unix(),
	}
	tx, err := store.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.attachSubscriptionAccount(ctx, tx, groupID, codexProtocol, cred, true); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	var accID int64
	if err := tx.QueryRow(ctx, `SELECT id FROM subscription_accounts WHERE provider=$1 AND identity=$2`, codexProtocol, cred.identity(codexProtocol)).Scan(&accID); err != nil {
		tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// 1. One-click fetch models
	rec := doJSON("POST", "/admin/api/v1/accounts/"+strconv.FormatInt(accID, 10)+"/models/fetch", nil)
	if rec.Code != 200 {
		t.Fatalf("fetch models status=%d body=%s", rec.Code, rec.Body.String())
	}
	var fetchRes struct {
		Source string                   `json:"source"`
		Models []accountDiscoveredModel `json:"models"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &fetchRes); err != nil || fetchRes.Source != "upstream" || len(fetchRes.Models) != 3 {
		t.Fatalf("unexpected fetch models response: %+v", fetchRes)
	}

	// 2. Save 2 selected models (including brand-new unpriced model slug!) -> verify group channels auto-sync & scheduling filters!
	rec = doJSON("PUT", "/admin/api/v1/accounts/"+strconv.FormatInt(accID, 10)+"/models", map[string]any{
		"selected_models": []string{"gpt-5.4", "gpt-5.4-preview-custom"},
	})
	if rec.Code != 200 {
		t.Fatalf("update account models status=%d body=%s", rec.Code, rec.Body.String())
	}
	listed, err := store.ListModels(ctx, groupID)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0] != "gpt-5.4" || listed[1] != "gpt-5.4-preview-custom" {
		t.Fatalf("expected group models synced to [gpt-5.4 gpt-5.4-preview-custom], got %v", listed)
	}
	candsAllowed, err := store.subscriptionCandidates(ctx, groupID, codexProtocol, "gpt-5.4-preview-custom", 1)
	if err != nil || len(candsAllowed) != 1 {
		t.Fatalf("expected account eligible for selected model, got len=%d err=%v", len(candsAllowed), err)
	}
	candsBlocked, err := store.subscriptionCandidates(ctx, groupID, codexProtocol, "gpt-5.3-codex", 1)
	if err != nil || len(candsBlocked) != 0 {
		t.Fatalf("expected account excluded for unselected model, got len=%d err=%v", len(candsBlocked), err)
	}

	// 3. Refresh 5h/7d usage window
	rec = doJSON("POST", "/admin/api/v1/accounts/"+strconv.FormatInt(accID, 10)+"/usage/refresh", nil)
	if rec.Code != 200 {
		t.Fatalf("usage refresh status=%d body=%s", rec.Code, rec.Body.String())
	}
	var usageRes struct {
		UsageWindow sub2AccountUsageWindow `json:"usage_window"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &usageRes); err != nil || usageRes.UsageWindow.FiveHourUsedPercent == nil || *usageRes.UsageWindow.FiveHourUsedPercent != 35.5 {
		t.Fatalf("unexpected usage refresh response: %s", rec.Body.String())
	}

	// 4. Create & delete scheduled test plan
	rec = doJSON("POST", "/admin/api/v1/accounts/"+strconv.FormatInt(accID, 10)+"/scheduled-tests", map[string]any{
		"model_id":        "gpt-5.4",
		"cron_expression": "*/30 * * * *",
		"auto_recover":    true,
	})
	if rec.Code != 201 {
		t.Fatalf("create scheduled test status=%d body=%s", rec.Code, rec.Body.String())
	}
	var plan sub2ScheduledTestPlan
	_ = json.Unmarshal(rec.Body.Bytes(), &plan)
	if plan.ID <= 0 || !plan.AutoRecover {
		t.Fatalf("unexpected scheduled plan: %+v", plan)
	}
	rec = doJSON("DELETE", "/admin/api/v1/scheduled-tests/"+strconv.FormatInt(plan.ID, 10), nil)
	if rec.Code != 200 {
		t.Fatalf("delete scheduled test status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 5. Verify newly created API key is returned as Managed=true, Status=1, and Managed=false after revocation.
	createdKey, _, err := store.CreateAPIKey(ctx, adminUser.ID, groupID, "fresh-key")
	if err != nil {
		t.Fatalf("CreateAPIKey failed: %v", err)
	}
	if !createdKey.Managed {
		t.Fatalf("expected created key Managed=true")
	}
	keysList, err := store.ListAPIKeys(ctx, adminUser.ID)
	if err != nil || len(keysList) == 0 {
		t.Fatalf("ListAPIKeys failed: len=%d err=%v", len(keysList), err)
	}
	var found *APIKeyInfo
	for i := range keysList {
		if keysList[i].ID == createdKey.ID {
			found = &keysList[i]
			break
		}
	}
	if found == nil || !found.Managed || found.Status != 1 {
		t.Fatalf("expected fresh key Managed=true Status=1, got %+v", found)
	}
	if err := store.RevokeAPIKey(ctx, adminUser.ID, createdKey.ID); err != nil {
		t.Fatalf("RevokeAPIKey failed: %v", err)
	}
	keysListAfter, err := store.ListAPIKeys(ctx, adminUser.ID)
	if err != nil {
		t.Fatalf("ListAPIKeys after revoke failed: %v", err)
	}
	for i := range keysListAfter {
		if keysListAfter[i].ID == createdKey.ID {
			t.Fatalf("expected deleted key to be removed from ListAPIKeys, still found %+v", keysListAfter[i])
		}
	}

	// 6. Verify resolveOrCreateOutboundProxyForOAuth binds existing proxyID, matches by URL, auto-creates unknown URL, and returns nil for direct.
	var seedProxyID int64
	if err := store.pool.QueryRow(ctx, `INSERT INTO outbound_proxies(name, protocol, host, port, status) VALUES('JP-Node-1', 'http', '127.0.0.1', 17893, 'active') RETURNING id`).Scan(&seedProxyID); err != nil {
		t.Fatalf("seed outbound proxy failed: %v", err)
	}
	pTx, err := store.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pid1, pname1, err := store.resolveOrCreateOutboundProxyForOAuth(ctx, pTx, seedProxyID, "")
	if err != nil || pid1 == nil || *pid1 != seedProxyID || pname1 != "JP-Node-1" {
		pTx.Rollback(ctx)
		t.Fatalf("resolve by proxyID failed: id=%v name=%q err=%v", pid1, pname1, err)
	}
	pid2, pname2, err := store.resolveOrCreateOutboundProxyForOAuth(ctx, pTx, 0, "http://127.0.0.1:17893")
	if err != nil || pid2 == nil || *pid2 != seedProxyID || pname2 != "JP-Node-1" {
		pTx.Rollback(ctx)
		t.Fatalf("resolve by matching URL failed: id=%v name=%q err=%v", pid2, pname2, err)
	}
	pid3, pname3, err := store.resolveOrCreateOutboundProxyForOAuth(ctx, pTx, 0, "socks5://127.0.0.1:19999")
	if err != nil || pid3 == nil || *pid3 <= 0 || pname3 == "" {
		pTx.Rollback(ctx)
		t.Fatalf("auto-create manual proxy failed: id=%v name=%q err=%v", pid3, pname3, err)
	}
	pid4, _, err := store.resolveOrCreateOutboundProxyForOAuth(ctx, pTx, 0, "")
	if err != nil || pid4 != nil {
		pTx.Rollback(ctx)
		t.Fatalf("direct mode should return nil proxyID: id=%v err=%v", pid4, err)
	}
	if err := pTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestCodexVersionSyncAndResetCreditsParsing(t *testing.T) {
	// 1. Dynamic npm version sync updates client_version & User-Agent
	origNpm := codexNpmLatestURL
	codexVersionMu.Lock()
	origCached, origAt := codexVersionCached, codexVersionCheckedAt
	codexVersionCached = ""
	codexVersionCheckedAt = time.Time{}
	codexVersionMu.Unlock()
	t.Cleanup(func() {
		codexNpmLatestURL = origNpm
		codexVersionMu.Lock()
		codexVersionCached, codexVersionCheckedAt = origCached, origAt
		codexVersionMu.Unlock()
	})

	npmStub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"0.181.2"}`))
	}))
	defer npmStub.Close()
	codexNpmLatestURL = npmStub.URL

	gotVer := resolveCodexModelsClientVersion(context.Background())
	if gotVer != "0.181.2" {
		t.Fatalf("expected synced version 0.181.2, got %q", gotVer)
	}
	if !strings.Contains(codexModelsUserAgentForVersion(gotVer), "codex_cli_rs/0.181.2") {
		t.Fatalf("unexpected UA: %s", codexModelsUserAgentForVersion(gotVer))
	}

	// 2. Reset credits parsing: active vouchers + expired/non-codex filtering + unsupported plan + 404/empty
	now := int64(1800000000)
	raw := []byte(`{
		"available_count": 2,
		"is_supported_by_plan": true,
		"credits": [
			{"id":"cr-1","title":"每周重置券","description":"重置额度","reset_type":"codex_rate_limits","status":"available","expires_at":1800099999},
			{"id":"cr-exp","title":"过期券","reset_type":"codex_rate_limits","status":"available","expires_at":1799999999},
			{"id":"cr-other","title":"非Codex","reset_type":"image_gen","status":"available","expires_at":1800099999},
			{"id":"cr-used","title":"已用","reset_type":"codex_rate_limits","status":"redeemed","expires_at":1800099999}
		]
	}`)
	parsed := parseCodexResetCreditsPayload(raw, -1, "", now)
	if parsed.AvailableCount == nil || *parsed.AvailableCount != 2 || len(parsed.Options) != 1 || parsed.Options[0].ID != "cr-1" {
		t.Fatalf("unexpected parsed reset credits: %+v", parsed)
	}
	unsupported := parseCodexResetCreditsPayload([]byte(`{"is_supported_by_plan":false}`), 3, "", now)
	if unsupported.AvailableCount == nil || *unsupported.AvailableCount != 0 || len(unsupported.Options) != 0 {
		t.Fatalf("expected unsupported plan to report 0 credits, got %+v", unsupported)
	}
	empty404 := parseCodexResetCreditsPayload(nil, -1, "", now)
	if empty404.AvailableCount == nil || *empty404.AvailableCount != 0 || empty404.Error != nil {
		t.Fatalf("expected clean empty/404 response to report 0 credits instead of unknown, got %+v", empty404)
	}
}
