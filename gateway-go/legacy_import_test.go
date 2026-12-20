package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

func TestLegacyImportLoopback(t *testing.T) {
	mysqlDSN := os.Getenv("SAKURA_TEST_MYSQL_DSN")
	postgresDSN := os.Getenv("SAKURA_DATABASE_URL")
	if mysqlDSN == "" || postgresDSN == "" {
		t.Skip("isolated MySQL and PostgreSQL test DSNs are required")
	}
	config, err := mysql.ParseDSN(mysqlDSN)
	if err != nil || config.Net != "tcp" || config.Addr != "127.0.0.1:13318" {
		t.Fatal("expected isolated local MySQL test port")
	}
	pgconfig, err := pgxpool.ParseConfig(postgresDSN)
	if err != nil || pgconfig.ConnConfig.Host != "127.0.0.1" || pgconfig.ConnConfig.Port != 15432 {
		t.Fatal("expected isolated local PostgreSQL test port")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	id, err := randomHex(6)
	if err != nil {
		t.Fatal(err)
	}
	schema := "sakura_legacy_test_" + id
	source, err := sql.Open("mysql", config.FormatDSN())
	if err != nil {
		t.Fatal("open synthetic legacy test source failed")
	}
	defer source.Close()
	if _, err := source.ExecContext(ctx, "CREATE DATABASE "+schema); err != nil {
		t.Fatal(err)
	}
	config.DBName = schema
	fixture, err := sql.Open("mysql", config.FormatDSN())
	if err != nil {
		t.Fatal("open synthetic fixture failed")
	}
	defer fixture.Close()
	for _, statement := range []string{
		`CREATE TABLE sys_user(id BIGINT PRIMARY KEY,tenant_id BIGINT,username TEXT,password_hash TEXT,role TEXT,balance_micro BIGINT,created_at DATETIME(3),status INT)`,
		`CREATE TABLE channel(id BIGINT PRIMARY KEY,name TEXT,protocol TEXT,base_url TEXT,extra JSON,status INT)`,
		`CREATE TABLE virtual_model(id BIGINT PRIMARY KEY,name TEXT,status INT)`,
		`CREATE TABLE model_route(id BIGINT PRIMARY KEY,channel_id BIGINT,virtual_model_id BIGINT,upstream_model TEXT,enabled INT)`,
		`CREATE TABLE gateway_upstream_account(id BIGINT PRIMARY KEY,provider TEXT,realm TEXT)`,
		`CREATE TABLE api_group(id BIGINT PRIMARY KEY,tenant_id BIGINT,name TEXT,account_provider VARCHAR(24),automatic BOOLEAN,enabled BOOLEAN,sort_order INT,preferred_account_id BIGINT,account_order JSON,routing_mode TEXT)`,
		`CREATE TABLE gateway_account_group_member(group_id BIGINT,account_id BIGINT)`,
		`INSERT INTO api_group VALUES (7,1,'Legacy Codex','CODEX_SUBSCRIPTION',FALSE,TRUE,10,21,JSON_ARRAY(21),'ORDER'),
            (8,1,'Legacy WorkBuddy','WORKBUDDY',TRUE,TRUE,20,NULL,NULL,'ORDER')`,
		`INSERT INTO gateway_upstream_account VALUES (21,'CODEX_SUBSCRIPTION','chatgpt'),(22,'WORKBUDDY','global'),(23,'WORKBUDDY','cn'),(24,'WORKBUDDY','global')`,
		`INSERT INTO gateway_account_group_member VALUES (7,21)`,
		`CREATE TABLE gateway_account_channel(account_id BIGINT,channel_id BIGINT)`,
		`CREATE TABLE channel_key(channel_id BIGINT,label TEXT,cipher VARBINARY(512),status INT)`,
		`CREATE TABLE api_key(id BIGINT PRIMARY KEY,tenant_id BIGINT,owner_user_id BIGINT,name TEXT,key_prefix TEXT,key_hash TEXT,status INT,expires_at DATETIME,created_at DATETIME(3),group_id BIGINT,allowed_models JSON,rpm_limit INT,tpm_limit INT,daily_quota_micro BIGINT)`,
		`CREATE TABLE gateway_client_key(key_id BIGINT PRIMARY KEY,account_id BIGINT,account_group TEXT,cipher VARBINARY(512),ip_allow TEXT,ip_deny TEXT,spend_total BIGINT,spend_5h BIGINT,spend_1d BIGINT,spend_7d BIGINT)`,
		`CREATE TABLE gateway_client_key_group(key_id BIGINT,group_id BIGINT)`,
		`CREATE TABLE quota_reservation(id BIGINT PRIMARY KEY,request_id TEXT,tenant_id BIGINT,api_key_id BIGINT,amount_micro BIGINT,status TEXT,created_at DATETIME(3))`,
		`INSERT INTO quota_reservation VALUES
            (1,'legacy-active-hold',1,12,125,'RESERVED',CURRENT_TIMESTAMP(3)-INTERVAL 20 MINUTE),
            (2,'legacy-expired-hold',1,13,200,'RESERVED',CURRENT_TIMESTAMP(3)-INTERVAL 3 HOUR),
            (3,'legacy-orphan-hold',1,99,300,'RESERVED',CURRENT_TIMESTAMP(3)),
            (4,'legacy-fixture-request',1,12,500,'RESERVED',CURRENT_TIMESTAMP(3))`,
		`CREATE TABLE relay_log(id BIGINT PRIMARY KEY,request_id TEXT,tenant_id BIGINT,api_key_id BIGINT,inbound_endpoint TEXT,virtual_model TEXT,upstream_model TEXT,status_code INT,cost_micro BIGINT,uncached_input_tokens INT,input_tokens INT,output_tokens INT,cached_tokens INT,cache_creation_tokens INT,created_at DATETIME(3))`,

		`CREATE TABLE bill_item(id BIGINT PRIMARY KEY,bill_no TEXT,tenant_id BIGINT,request_id TEXT,virtual_model TEXT,channel_id BIGINT,amount_micro BIGINT,usage_source TEXT,created_at DATETIME(3))`,
		`INSERT INTO bill_item VALUES
          (10,'BILL-FIXTURE',1,'legacy-fixture-request','example-alias',3,32,'REPORTED','2026-12-01 07:00:00'),
          (11,'BILL-FIXTURE',1,'legacy-missing-log','unknown',NULL,18,'REPORTED','2026-12-01 07:00:00'),
          (12,'BILL-OTHER',2,'legacy-other-tenant','other',NULL,20,'REPORTED','2026-12-01 07:00:00')`,

		`INSERT INTO channel VALUES(3,'legacy example','OPENAI_CHAT','http://127.0.0.1:17999/v1',NULL,1),(5,'legacy Codex channel','CODEX_SUBSCRIPTION','https://chatgpt.com',NULL,1)`,
		`INSERT INTO virtual_model VALUES(7,'example-alias',1),(8,'second-alias',1),(12,'legacy-codex-alias',1)`,
		`INSERT INTO model_route VALUES(9,3,7,'gpt-4o-mini',1),(10,3,8,'gpt-4o-mini',1),(11,5,12,'gpt-4o-mini',1)`,
		`INSERT INTO channel VALUES(6,'WB global','WORKBUDDY','https://www.workbuddy.ai',NULL,1),
            (7,'WB CN','WORKBUDDY','https://copilot.tencent.com',NULL,1),(8,'WB global 2','WORKBUDDY','https://www.workbuddy.ai',NULL,1),
            (20,'Mismatched Codex channel','WORKBUDDY','https://www.workbuddy.ai',NULL,1),
            (21,'Mismatched CN channel','OPENAI_CHAT','https://copilot.tencent.com',NULL,1)`,
		`INSERT INTO virtual_model VALUES(13,'legacy-work-alias',1),(14,'partial-work-alias',1),(15,'conflict-work-alias',1),(16,'mixed-region-conflict',1),(17,'mismatched-provider',1),(18,'cross-realm-protocol-mismatch',1),(19,'unpriced-legacy-alias',1)`,
		`INSERT INTO model_route VALUES(12,6,13,'global:gpt-4o-mini',1),(13,8,13,'global:gpt-4o-mini',1),
            (14,6,14,'global:gpt-4o-mini',1),(15,6,15,'global:gpt-4o-mini',1),(16,8,15,'global:gpt-4o',1),
            (17,6,16,'global:gpt-4o-mini',1),(18,8,16,'global:gpt-4o-mini',1),(19,7,16,'global:gpt-4o',1),(20,20,17,'gpt-4o-mini',1),
            (21,6,18,'global:gpt-4o-mini',1),(22,8,18,'global:gpt-4o-mini',1),(23,21,18,'global:gpt-4o-mini',1),(24,5,19,'unknown-fixture-model',1)`,
		`INSERT INTO gateway_account_channel VALUES(21,5),(22,6),(23,7),(24,8),(21,20),(23,21)`,
	} {
		if _, err := fixture.ExecContext(ctx, statement); err != nil {
			t.Fatalf("prepare synthetic MySQL fixture: %v", err)
		}
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("fixture-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.ExecContext(ctx, `INSERT INTO sys_user VALUES (4,1,'example-user',?,'USER',1250000,'2026-12-01 07:00:00',1)`, string(hash)); err != nil {
		t.Fatal(err)
	}
	const sourceSecret = "example-scope-secret"
	aead, err := newLegacyCipher("", sourceSecret)
	if err != nil {
		t.Fatal(err)
	}
	// Deterministic nonce is safe here because the fixture has a single synthetic ciphertext.
	nonce := make([]byte, aead.NonceSize())
	encrypted := aead.Seal(nonce, nonce, []byte("legacy-fixture-key"), []byte("channel:3"))
	if _, err := fixture.ExecContext(ctx, `INSERT INTO channel_key VALUES(3,'gateway-managed',?,1)`, encrypted); err != nil {
		t.Fatal(err)
	}
	if _, err := decryptLegacy(aead, encrypted, "channel:4"); err == nil {
		t.Fatal("legacy AAD scope mismatch was not detected")
	}
	const rawLegacyKey = "sk-lg-fixture-key-for-migration"
	if _, err := fixture.ExecContext(ctx, `INSERT INTO api_key VALUES(12,1,4,'legacy-key','sk-lg-fixture-ke',?,1,NULL,'2026-12-01 07:00:00',1,NULL,NULL,NULL,NULL),
       (13,1,4,'restricted','sk-lg-restricted',?,1,NULL,'2026-12-01 07:00:00',1,NULL,1,NULL,NULL)`, hex.EncodeToString(sha256Bytes(rawLegacyKey)), hex.EncodeToString(sha256Bytes("restricted-key"))); err != nil {
		t.Fatal(err)
	}
	keyNonce := make([]byte, aead.NonceSize())
	keyNonce[0] = 1
	keyCipher := aead.Seal(keyNonce, keyNonce, []byte(rawLegacyKey), []byte("client-key:12"))
	if _, err := fixture.ExecContext(ctx, `INSERT INTO gateway_client_key VALUES(12,0,NULL,?,NULL,NULL,0,0,0,0),(13,0,NULL,?,NULL,NULL,0,0,0,0)`, keyCipher, keyCipher); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.ExecContext(ctx, `INSERT INTO relay_log VALUES(15,'legacy-fixture-request',1,12,'/v1/chat/completions','example-alias','gpt-4o-mini',200,32,10,10,30,0,0,'2026-12-01 07:00:00'),
      (16,'legacy-orphan-request',1,99,'/v1/chat/completions','example-alias','gpt-4o-mini',200,5,2,2,3,0,0,'2026-12-01 07:00:00')`); err != nil {
		t.Fatal(err)
	}

	pg, err := pgxpool.NewWithConfig(ctx, pgconfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if _, err := pg.Exec(ctx, "CREATE SCHEMA "+pgx.Identifier{schema}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	pgconfig.ConnConfig.RuntimeParams["search_path"] = schema
	target, err := pgxpool.NewWithConfig(ctx, pgconfig)
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	key, err := hex.DecodeString("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(target, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{AdminUsername: "test-root", AdminPassword: "test-root-password"}
	dry, err := st.importLegacy(ctx, config.FormatDSN(), cfg, "", sourceSecret, false)
	if err != nil || !dry.DryRun || dry.Users != 1 || dry.ChannelRoutes != 2 || dry.SubscriptionAccounts != 0 || dry.SkippedSubscriptionAccounts != 4 || dry.SkippedSubscriptionMembers != 4 || dry.SubscriptionGroups != 2 || dry.SubscriptionRoutes != 3 || dry.SkippedSubscriptionRoutes != 5 || dry.UnpricedSubscriptionRoutes != 1 || dry.BalanceMicro != 1_250_000 || dry.QuarantinedKeys != 2 || dry.SkippedKeys != 0 || dry.UsageRows != 2 || dry.UnlinkedUsageRows != 1 || dry.HistoricalBills != 2 || dry.UnlinkedBills != 1 || dry.PendingReservations != 3 || dry.UnlinkedReservations != 1 || dry.ConflictingReservations != 0 || dry.HeldMicro != 625 {
		t.Fatalf("legacy dry run: %+v (%v)", dry, err)
	}
	if !slices.ContainsFunc(dry.SubscriptionRouteReviews, func(r legacySubscriptionRouteReview) bool {
		return r.GroupID == 7 && r.Model == "mismatched-provider" && r.Reason == "protocol_mismatch"
	}) {
		t.Fatal("legacy channel with a mismatched provider was not sent for review")
	}
	if !slices.ContainsFunc(dry.SubscriptionRouteReviews, func(r legacySubscriptionRouteReview) bool {
		return r.GroupID == 8 && r.Model == "cross-realm-protocol-mismatch" && r.Reason == "protocol_mismatch"
	}) {
		t.Fatal("cross-realm protocol mismatch did not block the same alias")
	}
	var empty bool
	if err := target.QueryRow(ctx, `SELECT to_regclass('users') IS NULL`).Scan(&empty); err != nil || !empty {
		t.Fatalf("dry run did not roll back: %v (%v)", empty, err)
	}
	if _, err := target.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := st.importLegacy(ctx, config.FormatDSN(), cfg, "", sourceSecret, false); err != nil {
		t.Fatal(err)
	}
	var last int64
	var called bool
	for _, sequence := range []string{"balance_ledger_id_seq", "channels_id_seq"} {
		if err := target.QueryRow(ctx, `SELECT last_value,is_called FROM `+sequence).Scan(&last, &called); err != nil || last != 1 || called {
			t.Fatalf("dry run changed %s: %d / %v (%v)", sequence, last, called, err)
		}
	}
	if rejected, err := st.importLegacy(ctx, config.FormatDSN(), cfg, "", sourceSecret, true); err == nil || rejected.UnlinkedReservations != 1 {
		t.Fatalf("apply allowed unlinked reservation: %+v (%v)", rejected, err)
	}
	if _, err := fixture.ExecContext(ctx, `UPDATE quota_reservation SET status='RELEASED' WHERE id=3`); err != nil {
		t.Fatal(err)
	}
	report, err := st.importLegacy(ctx, config.FormatDSN(), cfg, "", sourceSecret, true)
	if err != nil || report.DryRun || report.Users != 1 || report.ChannelRoutes != 2 || report.QuarantinedKeys != 2 || report.SkippedKeys != 0 || report.UsageRows != 2 || report.UnlinkedUsageRows != 1 || report.PendingReservations != 3 || report.HeldMicro != 625 {
		t.Fatalf("apply: %+v (%v)", report, err)
	}
	if _, err := st.importLegacy(ctx, config.FormatDSN(), cfg, "", sourceSecret, true); err == nil {
		t.Fatal("import replay overwrote the nonempty destination")
	}
	user, _, err := st.AuthenticateUser(ctx, "example-user", "fixture-password", "")
	if err != nil || user.ID != 4 || user.BalanceMicro != 1_249_375 {
		t.Fatalf("imported login failed: %v", err)
	}
	for _, raw := range []string{rawLegacyKey, "restricted-key"} {
		if _, _, _, err := st.LookupAPIKey(ctx, raw); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("old key became usable before permission review")
		}
	}
	if _, err := st.openClientKey(ctx, 4, 12); !errors.Is(err, ErrNotFound) {
		t.Fatal("old key could be recovered")
	}
	if groups, err := st.ListGroups(ctx, 4); err != nil || len(groups) != 0 {
		t.Fatalf("unverified user can see a group (%v)", err)
	}
	if _, _, err := st.CreateAPIKey(ctx, 4, 0, "broader"); !errors.Is(err, ErrKeyIssuanceDisabled) {
		t.Fatalf("legacy user can issue a broader key (%v)", err)
	}
	local, err := st.CreateUser(ctx, "local-new", "fixture-password", "USER")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateAPIKey(ctx, local.ID, 0, "default"); err != nil {
		t.Fatalf("new local user lost key issuance (%v)", err)
	}
	var opening, sum int64
	if err := target.QueryRow(ctx, `SELECT max(delta_micro) FILTER (WHERE kind='LEGACY_OPENING'),sum(delta_micro) FROM balance_ledger WHERE user_id=4`).Scan(&opening, &sum); err != nil || opening != 1_250_000 || sum != user.BalanceMicro {
		t.Fatalf("migrated opening balance/holds: %d %d (%v)", opening, sum, err)
	}
	for id, want := range map[string]int64{"legacy-active-hold": 125, "legacy-expired-hold": 0, "legacy-fixture-request": 500} {
		var hold int64
		if err := target.QueryRow(ctx, `SELECT reserved_micro FROM request_logs WHERE request_id=$1 AND status='REVIEW_REQUIRED'`, id).Scan(&hold); err != nil || hold != want {
			t.Fatalf("legacy hold %s amount=%d (%v)", id, hold, err)
		}
	}
	var cost int64
	if err := target.QueryRow(ctx, `SELECT observed_cost_micro FROM request_logs WHERE request_id='legacy-fixture-request'`).Scan(&cost); err != nil || cost != 32 {
		t.Fatalf("legacy usage import failed (%v)", err)
	}

	var archivedOwner, archivedKey *int64
	if err := target.QueryRow(ctx, `SELECT user_id,api_key_id FROM request_logs WHERE request_id='legacy-orphan-request'`).Scan(&archivedOwner, &archivedKey); err != nil || archivedOwner != nil || archivedKey != nil {
		t.Fatalf("missing legacy associations must remain unlinked (%v)", err)
	}
	var billOwner, billAmount, billCount int64
	if err := target.QueryRow(ctx, `SELECT user_id,amount_micro,(SELECT count(*) FROM legacy_bill_items)
 FROM legacy_bill_items WHERE request_id='legacy-fixture-request'`).Scan(&billOwner, &billAmount, &billCount); err != nil || billOwner != 4 || billAmount != 32 || billCount != 2 {
		t.Fatalf("incorrect legacy bill archive: user=%d amount=%d count=%d (%v)", billOwner, billAmount, billCount, err)
	}

	request := SettleParams{RequestID: "legacy-fixture-request", UserID: 4, CostMicro: 32, review: &reconciliation{actorID: 4, evidence: "receipt"}}
	if _, _, err := st.Settle(ctx, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("legacy overlap settled without proof of posting state (%v)", err)
	}
	if _, _, err := st.Settle(ctx, SettleParams{RequestID: request.RequestID, UserID: request.UserID, CostMicro: 32}); !errors.Is(err, ErrConflict) {
		t.Fatalf("automatic settlement accepted a legacy overlap (%v)", err)
	}
	request.review.legacyPosting = "posted"
	if _, _, err := st.Settle(ctx, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("posted legacy cost cannot be charged again (%v)", err)
	}

	request.CostMicro = 0
	request.RefundOnly = true
	request.review.legacyPosting = "posted"
	if applied, balance, err := st.Settle(ctx, request); err != nil || !applied || balance != 1_249_875 {
		t.Fatalf("legacy full hold release was incorrect: %v %d (%v)", applied, balance, err)
	}
	if applied, balance, err := st.Settle(ctx, request); err != nil || applied || balance != 1_249_875 {
		t.Fatalf("legacy full hold release was not idempotent: %v %d (%v)", applied, balance, err)
	}

	var importedAccounts, importedMembers, enabledGroups int
	if err := target.QueryRow(ctx, `SELECT (SELECT count(*) FROM subscription_accounts),
 (SELECT count(*) FROM subscription_group_members),(SELECT count(*) FROM groups WHERE subscription_enabled AND subscription_provider IS NOT NULL)`).Scan(&importedAccounts, &importedMembers, &enabledGroups); err != nil || importedAccounts != 0 || importedMembers != 0 || enabledGroups != 0 {
		t.Fatalf("expected empty disabled legacy pools, got accounts=%d members=%d enabled=%d (%v)", importedAccounts, importedMembers, enabledGroups, err)
	}
	for _, alias := range []string{"partial-work-alias", "conflict-work-alias", "mixed-region-conflict"} {
		var count int
		if err := target.QueryRow(ctx, `SELECT count(*) FROM channels WHERE pool_group_id=8 AND virtual_model=$1`, alias).Scan(&count); err != nil || count != 0 {
			t.Fatalf("ambiguous legacy mapping %q entered the pool (%v)", alias, err)
		}
	}
	verifyLegacySubscriptionReauthorization(t, ctx, st, local.ID)
	directModels, err := st.ListModels(ctx, 0)
	if err != nil || slices.Contains(directModels, "legacy-codex-alias") {
		t.Fatal("legacy subscription leaked into direct routing")
	}

	channels, err := st.channelCandidates(ctx, "/v1/chat/completions", "example-alias", 0)
	if err != nil || len(channels) != 1 || channels[0].ID != 9 {
		t.Fatalf("legacy route lookup (%v)", err)
	}
	second, err := st.channelCandidates(ctx, "/v1/chat/completions", "second-alias", 0)
	if err != nil || len(second) != 1 || second[0].ID == channels[0].ID {
		t.Fatalf("second legacy model route missing (%v)", err)
	}
	leases := channelLeases{maxInFlight: 1}
	_, release, ok := leases.acquire(channels)
	if !ok {
		t.Fatal("legacy route could not lease its account")
	}
	if _, duplicate, ok := leases.acquire(second); ok {
		duplicate()
		t.Fatal("two aliases exceeded the same legacy credential's concurrency limit")
	}
	release()
	if _, secondRelease, ok := leases.acquire(second); !ok {
		t.Fatal("released account could not be reused by the other alias")
	} else {
		secondRelease()
	}

	secret, err := st.DecryptSecret(channels[0].nonce, channels[0].ciphertext)
	if err != nil || secret != "legacy-fixture-key" {
		t.Fatal("legacy credential did not survive re-encryption")
	}
}

func verifyLegacySubscriptionReauthorization(t *testing.T, ctx context.Context, st *Store, userID int64) {
	t.Helper()
	if err := st.MigrateAndSeed(ctx, "test-root", "test-root-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddCredit(ctx, userID, 1_000_000, "fixture balance"); err != nil {
		t.Fatal(err)
	}
	claim := func(account string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(`{"https://api.openai.com/auth":{"chatgpt_account_id":"` + account + `"}}`))
	}
	var codexCalls, workCalls int
	mock := &http.Client{Transport: subscriptionFixtureTransport(func(r *http.Request) (*http.Response, error) {
		var body string
		headers := http.Header{"Content-Type": {"application/json"}}
		switch r.URL.Host + r.URL.Path {
		case "auth.openai.com/oauth/token":
			if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "authorization_code" {
				t.Fatal("wrong Codex authorization request")
			}
			account := r.Form.Get("code")
			if account != "fresh-codex" {
				t.Fatal("unexpected fixture authorization code")
			}
			body = `{"access_token":"fresh-codex-token","id_token":"fixture.` + claim(account) + `.fixture","expires_in":3600}`
		case "copilot.tencent.com/v2/plugin/auth/state", "www.workbuddy.ai/v2/plugin/auth/state":
			body = `{"code":0,"data":{"authUrl":"https://example.com/consent","state":"work-fixture-state"}}`
		case "copilot.tencent.com/v2/plugin/auth/token", "www.workbuddy.ai/v2/plugin/auth/token":
			body = `{"code":0,"data":{"accessToken":"fresh-work-token","expiresIn":3600}}`
		case "copilot.tencent.com/v2/plugin/login/account", "www.workbuddy.ai/v2/plugin/login/account":
			body = `{"code":0,"data":{"uid":"fresh-work-uid"}}`
		case "chatgpt.com/backend-api/codex/responses", "www.workbuddy.ai/v2/chat/completions":
			var input struct {
				Model string `json:"model"`
			}
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Model != "gpt-4o-mini" {
				t.Fatalf("incorrect reauthorized upstream body: %v (%v)", input, err)
			}
			headers.Set("Content-Type", "text/event-stream")
			if r.URL.Host == "chatgpt.com" {
				if r.Header.Get("Authorization") != "Bearer fresh-codex-token" || r.Header.Get("ChatGPT-Account-Id") != "fresh-codex" {
					t.Fatal("incorrect newly authorized Codex headers")
				}
				codexCalls++
				body = "data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":8,\"output_tokens\":8}}}\n\n"
			} else {
				if r.Header.Get("Authorization") != "Bearer fresh-work-token" || r.Header.Get("X-User-Id") != "fresh-work-uid" {
					t.Fatal("incorrect newly authorized WorkBuddy headers")
				}
				workCalls++
				body = "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: {\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":8}}\n\ndata: [DONE]\n\n"
			}
		default:
			t.Fatalf("unexpected mock upstream request: %s%s", r.URL.Host, r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Header: headers, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	handler := NewServer(st, mock).Handler()
	request := func(method, path, token, input string, want int) map[string]any {
		t.Helper()
		r := httptest.NewRequestWithContext(ctx, method, path, bytes.NewBufferString(input))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s gave %d, wanted %d: %s", method, path, w.Code, want, w.Body.String())
		}
		var result map[string]any
		if strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
		}
		return result
	}
	login := func(username, password string) string {
		payload, _ := json.Marshal(map[string]string{"username": username, "password": password})
		return request("POST", "/portal/api/v1/login", "", string(payload), 200)["token"].(string)
	}
	admin := login("test-root", "test-root-password")
	user := login("local-new", "fixture-password")
	authorize := func(groupPath, realm, code string, want int) {
		t.Helper()
		state := request("POST", groupPath+"/oauth/start", admin, `{"realm":"`+realm+`"}`, 200)["state"].(string)
		callback := ""
		if realm == "" {
			callback = codexCallbackURL + "?code=" + code + "&state=" + state
		}
		payload, _ := json.Marshal(map[string]string{"state": state, "callback": callback})
		request("POST", groupPath+"/oauth/confirm", admin, string(payload), want)
	}
	const codexPool = "/admin/api/v1/subscription-pools/7"
	const workPool = "/admin/api/v1/subscription-pools/8"
	authorize(codexPool, "", "fresh-codex", 200)
	authorize(codexPool, "", "fresh-codex", 200)
	authorize(workPool, "cn", "", 200)
	if candidates, err := st.channelCandidates(ctx, "/v1/responses", "legacy-codex-alias", 7); !errors.Is(err, ErrNotFound) || len(candidates) != 0 {
		t.Fatalf("authorization enabled disabled imported group (%v)", err)
	}
	request("PUT", codexPool+"/enabled", admin, `{"enabled":true}`, 200)
	request("PUT", workPool+"/enabled", admin, `{"enabled":true}`, 200)
	workRoutes, err := st.channelCandidates(ctx, "/v1/chat/completions", "legacy-work-alias", 8)
	if err != nil || len(workRoutes) != 1 {
		t.Fatalf("WorkBuddy region-specific route missing (%v)", err)
	}
	if rows, err := st.subscriptionCandidates(ctx, 8, workBuddyProtocol, workRoutes[0].UpstreamModel, workRoutes[0].ID); err != nil || len(rows) != 0 {
		t.Fatalf("CN account leaked into global route (%v)", err)
	}
	if groups, err := st.ListGroups(ctx, userID); err != nil || slices.ContainsFunc(groups, func(g Group) bool { return g.ID == 8 }) {
		t.Fatalf("group without a matching realm was presented as available (%v)", err)
	}
	if models, err := st.ListModels(ctx, 8); err != nil || len(models) != 0 {
		t.Fatalf("models without a matching realm were advertised (%v)", err)
	}
	request("POST", "/portal/api/v1/keys", user, `{"groupId":8,"name":"wrong region"}`, 404)
	authorize(workPool, "global", "", 200)
	rows, err := st.subscriptionCandidates(ctx, 8, workBuddyProtocol, workRoutes[0].UpstreamModel, workRoutes[0].ID)
	if err != nil || len(rows) != 1 || rows[0].subscriptionIdentity != "global:fresh-work-uid" {
		t.Fatalf("global authorization did not bind to its migrated route (%v)", err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO channels(id,name,protocol,base_url,api_key_nonce,api_key_ciphertext,virtual_model,upstream_model,pool_group_id)
 SELECT -1,name,protocol,base_url,api_key_nonce,api_key_ciphertext,'prior-build-route',upstream_model,pool_group_id FROM channels WHERE id=$1`, workRoutes[0].ID); err != nil {
		t.Fatal(err)
	}
	if candidates, err := st.subscriptionCandidates(ctx, 8, workBuddyProtocol, workRoutes[0].UpstreamModel, -1); err != nil || len(candidates) != 0 {
		t.Fatalf("negative-ID route accepted an unbound account (%v)", err)
	}
	if _, err := st.pool.Exec(ctx, `INSERT INTO legacy_subscription_route_accounts VALUES(-1,$1)`, rows[0].ID); err != nil {
		t.Fatal(err)
	}
	if candidates, err := st.subscriptionCandidates(ctx, 8, workBuddyProtocol, workRoutes[0].UpstreamModel, -1); err != nil || len(candidates) != 1 || candidates[0].ID != rows[0].ID {
		t.Fatalf("negative-ID route lost its existing binding (%v)", err)
	}
	if rows, err := st.subscriptionCandidates(ctx, 8, codexProtocol, workRoutes[0].UpstreamModel, workRoutes[0].ID); err != nil || len(rows) != 0 {
		t.Fatalf("provider without a matching account entered routing candidates (%v)", err)
	}
	codexKey := request("POST", "/portal/api/v1/keys", user, `{"groupId":7,"name":"codex reauthorized"}`, 201)["apiKey"].(string)
	workKey := request("POST", "/portal/api/v1/keys", user, `{"groupId":8,"name":"work reauthorized"}`, 201)["apiKey"].(string)
	const responses = `{"model":"legacy-codex-alias","input":"hi"}`
	const chat = `{"model":"legacy-work-alias","messages":[{"role":"user","content":"hi"}]}`
	if models, err := st.ListModels(ctx, 7); err != nil || slices.Contains(models, "unpriced-legacy-alias") {
		t.Fatalf("unpriced route was advertised (%v)", err)
	}
	failure := request("POST", "/v1/responses", codexKey, `{"model":"unpriced-legacy-alias","input":"hi"}`, 503)
	if failure["error"].(map[string]any)["code"] != "model_not_priced" {
		t.Fatal("unpriced imported model was not rejected before forwarding")
	}
	request("POST", "/v1/responses", codexKey, responses, 200)
	request("POST", "/v1/chat/completions", workKey, chat, 200)
	request("POST", "/v1/responses", workKey, responses, 404)
	request("POST", "/v1/chat/completions", codexKey, chat, 404)
	legacyUser := login("example-user", "fixture-password")
	const grantEndpoint = "/admin/api/v1/users/4/key-groups"
	const codexPermission = `{"groupIds":[7]}`
	const legacyKeyInput = `{"groupId":7,"name":"replacement key"}`
	request("POST", "/portal/api/v1/keys", legacyUser, legacyKeyInput, 403)
	request("PUT", grantEndpoint, user, codexPermission, 403)
	request("PUT", grantEndpoint, admin, `{"groupIds":[-1,7]}`, 400)
	request("PUT", grantEndpoint, admin, codexPermission, 200)
	groups := request("GET", "/portal/api/v1/groups", legacyUser, "", 200)["data"].([]any)
	if len(groups) != 1 || groups[0].(map[string]any)["id"] != float64(7) {
		t.Fatalf("migrated user could see a group outside approved scope: %v", groups)
	}
	request("POST", "/portal/api/v1/keys", legacyUser, `{"groupId":0,"name":"unapproved direct"}`, 403)
	request("POST", "/portal/api/v1/keys", legacyUser, `{"groupId":8,"name":"unapproved work"}`, 403)
	issued := request("POST", "/portal/api/v1/keys", legacyUser, legacyKeyInput, 201)["apiKey"].(string)
	request("POST", "/v1/responses", issued, responses, 200)
	request("PUT", grantEndpoint, admin, codexPermission, 200)
	request("GET", "/v1/models", issued, "", 200)
	const bothPermissions = `{"groupIds":[7,8]}`
	request("PUT", grantEndpoint, admin, bothPermissions, 200)
	legacyWorkKey := request("POST", "/portal/api/v1/keys", legacyUser, `{"groupId":8,"name":"replacement work"}`, 201)["apiKey"].(string)
	request("GET", "/v1/models", legacyWorkKey, "", 200)
	request("PUT", grantEndpoint, admin, codexPermission, 200)
	request("GET", "/v1/models", legacyWorkKey, "", 401)
	request("GET", "/v1/models", issued, "", 200)
	request("GET", "/v1/models", workKey, "", 200)
	request("PUT", grantEndpoint, admin, bothPermissions, 200)
	request("GET", "/v1/models", legacyWorkKey, "", 401)
	request("PUT", grantEndpoint, admin, `{"groupIds":[]}`, 200)
	request("GET", "/v1/models", issued, "", 401)
	request("POST", "/portal/api/v1/keys", legacyUser, legacyKeyInput, 403)
	if codexCalls != 2 || workCalls != 1 {
		t.Fatalf("unexpected upstream operation count: codex=%d work=%d", codexCalls, workCalls)
	}
}

func TestLegacyJavaConfigKeyPadding(t *testing.T) {
	key := make([]byte, 32)
	padded, err := newLegacyCipher(base64.StdEncoding.EncodeToString(key), "")
	if err != nil {
		t.Fatal(err)
	}
	unpadded, err := newLegacyCipher(base64.RawStdEncoding.EncodeToString(key), "")
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, padded.NonceSize())
	payload := padded.Seal(nonce, nonce, []byte("fixture"), []byte("channel:11"))
	text, err := decryptLegacy(unpadded, payload, "channel:11")
	if err != nil || text != "fixture" {
		t.Fatal("Java base64 compatibility failed")
	}
	if _, err := decryptLegacy(unpadded, payload[:11], "channel:11"); err == nil {
		t.Fatal("truncated credential was accepted")
	}
	if _, err := newLegacyCipher("", " "); err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatal("missing legacy encryption key must be rejected")
	}
}
