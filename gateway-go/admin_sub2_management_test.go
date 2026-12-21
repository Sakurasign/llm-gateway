package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSub2ManagementHelpers(t *testing.T) {
	if prov, plat, ok := normalizeSub2Platform("openai"); !ok || prov != codexProtocol || plat != "openai" {
		t.Fatalf("unexpected openai normalization: %q %q %v", prov, plat, ok)
	}
	if prov, plat, ok := normalizeSub2Platform("codex_subscription"); !ok || prov != codexProtocol || plat != "openai" {
		t.Fatalf("unexpected codex_subscription normalization: %q %q %v", prov, plat, ok)
	}
	if prov, plat, ok := normalizeSub2Platform("workbuddy"); !ok || prov != workBuddyProtocol || plat != "workbuddy" {
		t.Fatalf("unexpected workbuddy normalization: %q %q %v", prov, plat, ok)
	}
	if _, _, ok := normalizeSub2Platform("unknown"); ok {
		t.Fatal("expected unknown platform to be rejected")
	}

	now := time.Now()
	future := now.Add(time.Hour)
	past := now.Add(-time.Hour)
	if got := deriveSub2AccountStatus(false, "", nil, future, true, now); got != "inactive" {
		t.Fatalf("expected inactive, got %s", got)
	}
	if got := deriveSub2AccountStatus(true, "http_401", nil, future, true, now); got != "error" {
		t.Fatalf("expected error, got %s", got)
	}
	if got := deriveSub2AccountStatus(true, "", &future, future, true, now); got != "rate_limited" {
		t.Fatalf("expected rate_limited, got %s", got)
	}
	if got := deriveSub2AccountStatus(true, "", nil, past, false, now); got != "expired" {
		t.Fatalf("expected expired, got %s", got)
	}
	if got := deriveSub2AccountStatus(true, "", nil, past, true, now); got != "active" {
		t.Fatalf("expected active when refreshable, got %s", got)
	}

	wbCreds, err := parseWorkBuddyImportJSON([]byte(`{"access_token":"wb-tok","uid":"u123","realm":"cn"}`))
	if err != nil || len(wbCreds) != 1 || wbCreds[0].UID != "u123" || wbCreds[0].Realm != "cn" {
		t.Fatalf("parseWorkBuddyImportJSON failed: %v %+v", err, wbCreds)
	}

	// Verify per-channel maxInFlight is respected by channelLeases
	var leases channelLeases
	ch := Channel{ID: 42, Enabled: true, maxInFlight: 2}
	_, rel1, ok1 := leases.acquirePreferred([]Channel{ch}, 0)
	_, rel2, ok2 := leases.acquirePreferred([]Channel{ch}, 0)
	_, _, ok3 := leases.acquirePreferred([]Channel{ch}, 0)
	if !ok1 || !ok2 || ok3 {
		t.Fatalf("expected 2 slots max, got ok1=%v ok2=%v ok3=%v", ok1, ok2, ok3)
	}
	if got := leases.currentInFlight(42); got != 2 {
		t.Fatalf("expected currentInFlight=2, got %d", got)
	}
	rel1()
	rel2()
	if got := leases.currentInFlight(42); got != 0 {
		t.Fatalf("expected currentInFlight=0 after release, got %d", got)
	}
}

func TestSub2AccountsAndGroupsEndToEnd(t *testing.T) {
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
	schema := "sakura_sub2_test_" + schemaID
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

	key := bytes.Repeat([]byte{0x42}, 32)
	store, err := NewStore(pool, key)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if err := store.MigrateAndSeed(ctx, "sub2admin", "StrongPass!123"); err != nil {
		t.Fatalf("MigrateAndSeed: %v", err)
	}
	_, token, err := store.AuthenticateUser(ctx, "sub2admin", "StrongPass!123", "")
	if err != nil {
		t.Fatalf("AuthenticateUser: %v", err)
	}

	srv := NewServer(store, NewUpstreamHTTPClient())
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

	// 1. Create group without manual models -> auto-populates defaults
	code, grp := reqJSON("POST", "/admin/api/v1/groups", map[string]any{
		"name":            "Sub2 OpenAI 测试组 " + time.Now().Format("150405.000"),
		"description":     "自动化测试分组",
		"platform":        "openai",
		"rate_multiplier": 1.5,
		"is_exclusive":    true,
		"sort_order":      10,
	})
	if code != 201 {
		t.Fatalf("create group status=%d body=%v", code, grp)
	}
	groupID := int64(grp["id"].(float64))

	// 2. Duplicate group
	code, dup := reqJSON("POST", "/admin/api/v1/groups/"+itoa(groupID)+"/duplicate", nil)
	if code != 201 {
		t.Fatalf("duplicate group status=%d body=%v", code, dup)
	}
	dupID := int64(dup["id"].(float64))

	// 3. Import an account bound to groupID
	exp := time.Now().Add(2 * time.Hour).Unix()
	importPayload := map[string]any{
		"type":    "sub2api-data",
		"version": 1,
		"accounts": []map[string]any{
			{
				"name":     "tester@example.com",
				"platform": "openai",
				"type":     "oauth",
				"credentials": map[string]any{
					"access_token":       "tok-sub2-test",
					"refresh_token":      "ref-sub2-test",
					"chatgpt_account_id": "acc-sub2-test-" + time.Now().Format("150405.000"),
					"email":              "tester@example.com",
					"expires_at":         exp,
				},
			},
		},
	}
	rawImport, _ := json.Marshal(importPayload)
	code, imp := reqJSON("POST", "/admin/api/v1/accounts/data/import", map[string]any{
		"raw_json":  string(rawImport),
		"group_ids": []int64{groupID},
		"replace":   true,
	})
	if code != 200 || int(imp["imported"].(float64)) != 1 {
		t.Fatalf("import account status=%d body=%v", code, imp)
	}
	accID := int64(imp["ids"].([]any)[0].(float64))

	// 4. Edit account & toggle schedulable
	code, upd := reqJSON("PUT", "/admin/api/v1/accounts/"+itoa(accID), map[string]any{
		"name":            "主号-1",
		"notes":           "测试备注",
		"priority":        20,
		"concurrency":     8,
		"rate_multiplier": 1.2,
		"group_ids":       []int64{groupID, dupID},
	})
	if code != 200 || upd["name"] != "主号-1" {
		t.Fatalf("update account status=%d body=%v", code, upd)
	}
	code, sched := reqJSON("POST", "/admin/api/v1/accounts/"+itoa(accID)+"/schedulable", map[string]any{"schedulable": false})
	if code != 200 || sched["schedulable"] != false {
		t.Fatalf("toggle schedulable status=%d body=%v", code, sched)
	}

	// 5. Recover state & cleanup
	code, rec := reqJSON("POST", "/admin/api/v1/accounts/"+itoa(accID)+"/recover-state", nil)
	if code != 200 || rec["schedulable"] != true {
		t.Fatalf("recover state status=%d body=%v", code, rec)
	}
	code, _ = reqJSON("DELETE", "/admin/api/v1/accounts/"+itoa(accID), nil)
	if code != 200 {
		t.Fatalf("delete account status=%d", code)
	}
	code, _ = reqJSON("DELETE", "/admin/api/v1/groups/"+itoa(dupID), nil)
	if code != 200 {
		t.Fatalf("delete dup group status=%d", code)
	}
	code, _ = reqJSON("DELETE", "/admin/api/v1/groups/"+itoa(groupID), nil)
	if code != 200 {
		t.Fatalf("delete group status=%d", code)
	}
}
