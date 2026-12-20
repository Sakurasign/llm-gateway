package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func verifyBillingRecovery(t *testing.T, server *Server, doJSON func(string, string, string, any) *http.Response, rootToken, userToken, clientKey string) {
	ctx := context.Background()
	store := server.store
	var paidCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", "provider-fixture-17")
		switch strings.Split(r.URL.Path, "/")[1] {
		case "partial":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":7,\"output_tokens\":0}}}\n\n")
		case "cancel":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":7,\"output_tokens\":0}}}\n\n")
			http.NewResponseController(w).Flush()
			<-r.Context().Done()
		case "truncated":
			w.Header().Set("Content-Length", "256")
			io.WriteString(w, `{"usage":{"prompt_tokens":10,"completion_tokens":1}}`)
		case "malformed":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\ndata: {bad\n\ndata: [DONE]\n\n")
		case "stream":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\ndata: [DONE]\n\n")
		default:
			if strings.HasPrefix(r.URL.Path, "/paid/") {
				paidCalls.Add(1)
			}
			io.WriteString(w, `{"usage":{"prompt_tokens":1000,"completion_tokens":1000}}`)
		}
	}))
	defer upstream.Close()
	for _, fixture := range []struct{ path, protocol, pricedModel string }{
		{"partial", "anthropic", "claude-sonnet-4-6"}, {"cancel", "anthropic", "claude-sonnet-4-6"},
		{"truncated", "openai", "gpt-4o-mini"}, {"stream", "openai", "gpt-4o-mini"}, {"malformed", "openai", "gpt-4o-mini"},
		{"commit", "openai", "gpt-4o-mini"}, {"paid", "openai", "gpt-4o-mini"},
	} {
		if _, _, err := store.CreateChannel(ctx, fixture.path, fixture.protocol, upstream.URL+"/"+fixture.path,
			"fixture-secret", "billing-"+fixture.path, fixture.pricedModel, nil, true); err != nil {
			t.Fatal(err)
		}
	}
	check := func(resp *http.Response, status int) {
		t.Helper()
		resp.Body.Close()
		if resp.StatusCode != status {
			t.Fatalf("%s status=%d want=%d", resp.Request.URL.Path, resp.StatusCode, status)
		}
	}
	queue := "/admin/api/v1/reconciliation"
	check(doJSON("GET", queue, userToken, nil), 403)
	_, ownerID, _, err := store.LookupAPIKey(ctx, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateUserRole(ctx, ownerID, "ADMIN"); err != nil {
		t.Fatal(err)
	}
	check(doJSON("GET", queue, userToken, nil), 403)
	if _, err := store.UpdateUserRole(ctx, ownerID, "USER"); err != nil {
		t.Fatal(err)
	}

	call := func(path, alias string, stream bool, status int) string {
		t.Helper()
		resp := doJSON("POST", path, clientKey, map[string]any{"model": "billing-" + alias, "stream": stream, "max_tokens": 10})
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		id := resp.Header.Get("X-Request-Id")
		if resp.StatusCode != status || id == "" || id == "provider-fixture-17" {
			t.Fatalf("%s status=%d id=%q", alias, resp.StatusCode, id)
		}
		return id
	}
	assertState := func(id, state, reason string, inputTokens, cost int64) int64 {
		t.Helper()
		var gotState, gotReason, upstreamID string
		var input, reserve, gotCost int64
		err := store.pool.QueryRow(ctx, `SELECT status,review_reason,upstream_request_id,input_tokens,reserved_micro,cost_micro FROM request_logs WHERE request_id=$1`, id).
			Scan(&gotState, &gotReason, &upstreamID, &input, &reserve, &gotCost)
		if err != nil || gotState != state || gotReason != reason || input != inputTokens || reserve <= 0 || gotCost != cost {
			t.Fatalf("request state=%s reason=%s reserve=%d input=%d cost=%d (%v)", gotState, gotReason, reserve, input, gotCost, err)
		}
		if gotState == "REVIEW_REQUIRED" && reason != "reservation_expired" && upstreamID != "provider-fixture-17" {
			t.Fatal("missing upstream request ID")
		}
		return reserve
	}

	valid := call("/v1/chat/completions", "stream", true, 200)
	assertState(valid, "SETTLED", "", 10, 14)
	malformed := call("/v1/chat/completions", "malformed", true, 200)
	assertState(malformed, "REVIEW_REQUIRED", "stream_missing_final_usage", 10, 0)
	var ledgerEntries int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM balance_ledger WHERE request_id=$1`, malformed).Scan(&ledgerEntries); err != nil || ledgerEntries != 1 {
		t.Fatalf("invalid stream must only record a reserve: %d (%v)", ledgerEntries, err)
	}
	partial := call("/v1/messages", "partial", true, 200)
	reserve := assertState(partial, "REVIEW_REQUIRED", "stream_missing_final_usage", 7, 0)
	truncated := call("/v1/chat/completions", "truncated", false, 502)
	assertState(truncated, "REVIEW_REQUIRED", "upstream_read_error", 0, 0)

	canceledResponse := doJSON("POST", "/v1/messages", clientKey, map[string]any{"model": "billing-cancel", "stream": true, "max_tokens": 10})
	cancelID := canceledResponse.Header.Get("X-Request-Id")
	canceledResponse.Body.Close()
	for deadline := time.Now().Add(5 * time.Second); ; {
		var current string
		if err := store.pool.QueryRow(ctx, `SELECT status FROM request_logs WHERE request_id=$1`, cancelID).Scan(&current); err != nil {
			t.Fatal(err)
		}
		if current == "REVIEW_REQUIRED" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client disconnect failed to retain the hold")
		}
		time.Sleep(25 * time.Millisecond)
	}
	assertState(cancelID, "REVIEW_REQUIRED", "stream_interrupted", 7, 0)

	if _, err := store.pool.Exec(ctx, `CREATE FUNCTION fail_fixture_commit() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'fixture deferred constraint'; END $$;
 CREATE CONSTRAINT TRIGGER fail_fixture_commit AFTER UPDATE ON request_logs DEFERRABLE INITIALLY DEFERRED
 FOR EACH ROW WHEN (NEW.status = 'SETTLED' AND NEW.virtual_model = 'billing-commit') EXECUTE FUNCTION fail_fixture_commit()`); err != nil {
		t.Fatal(err)
	}
	failedCommit := call("/v1/chat/completions", "commit", false, 503)
	assertState(failedCommit, "REVIEW_REQUIRED", "settlement_failed", 1000, 0)
	var observedCost int64
	if err := store.pool.QueryRow(ctx, `SELECT observed_cost_micro FROM request_logs WHERE request_id=$1`, failedCommit).Scan(&observedCost); err != nil || observedCost != 750 {
		t.Fatalf("wrong observed price after failed commit: %d (%v)", observedCost, err)
	}
	if _, err := store.pool.Exec(ctx, `DROP TRIGGER fail_fixture_commit ON request_logs; DROP FUNCTION fail_fixture_commit()`); err != nil {
		t.Fatal(err)
	}

	if _, err := store.pool.Exec(ctx, `CREATE FUNCTION fail_fixture_update() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'fixture database write unavailable'; END $$;
 CREATE TRIGGER fail_fixture_update BEFORE UPDATE ON request_logs FOR EACH ROW
 WHEN (NEW.virtual_model = 'billing-commit' AND NEW.status IN ('SETTLED','REVIEW_REQUIRED')) EXECUTE FUNCTION fail_fixture_update()`); err != nil {
		t.Fatal(err)
	}
	spooled := call("/v1/chat/completions", "commit", false, 503)
	assertState(spooled, "RESERVED", "", 0, 0)
	file := filepath.Join(string(server.reviewJournal), spooled+".json")
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `DROP TRIGGER fail_fixture_update ON request_logs; DROP FUNCTION fail_fixture_update()`); err != nil {
		t.Fatal(err)
	}
	recovered := NewServer(store, nil)
	recovered.reviewJournal = server.reviewJournal
	if err := recovered.replayReviewJournal(ctx, 0); err != nil {
		t.Fatal(err)
	}
	assertState(spooled, "REVIEW_REQUIRED", "settlement_failed", 1000, 0)
	if err := store.pool.QueryRow(ctx, `SELECT observed_cost_micro FROM request_logs WHERE request_id=$1`, spooled).Scan(&observedCost); err != nil || observedCost != 750 {
		t.Fatalf("wrong observed price after spool replay: %d (%v)", observedCost, err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("replayed entry was not removed: %v", err)
	}

	resp := doJSON("GET", queue, rootToken, nil)
	data, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || !strings.Contains(string(data), partial) || !strings.Contains(string(data), failedCommit) {
		t.Fatalf("reconciliation queue missing pending requests (%v)", err)
	}
	path := queue + "/" + partial
	check(doJSON("POST", path, rootToken, map[string]any{"action": "refund"}), 400)
	check(doJSON("POST", path, userToken, map[string]any{"action": "refund", "evidence": "support case 17"}), 403)
	resolution := map[string]any{"action": "settle", "cost_micro": 150, "evidence": "provider invoice 17"}
	for _, expected := range []bool{true, false} {
		resp = doJSON("POST", path, rootToken, resolution)
		var result struct{ Applied bool }
		err := json.NewDecoder(resp.Body).Decode(&result)
		resp.Body.Close()
		if resp.StatusCode != 200 || err != nil || result.Applied != expected {
			t.Fatalf("resolution applied=%v want=%v status=%d (%v)", result.Applied, expected, resp.StatusCode, err)
		}
	}
	check(doJSON("POST", path, rootToken, map[string]any{"action": "refund", "evidence": "different result"}), 409)
	var delta int64
	var actorRole, note string
	if err := store.pool.QueryRow(ctx, `SELECT l.delta_micro,u.role,l.note FROM balance_ledger l JOIN users u ON u.id=l.reconciled_by WHERE l.request_id=$1`, partial).
		Scan(&delta, &actorRole, &note); err != nil || delta != reserve-150 || actorRole != "SUPER_ADMIN" || note != "provider invoice 17" {
		t.Fatalf("reconciliation audit mismatch: %d, %s, %s (%v)", delta, actorRole, note, err)
	}
	late := reviewEntry{Observation: reviewObservation{Reason: "settlement_failed", UpstreamID: "late-upstream-fixture", Cost: &observedCost}}
	if err := server.reviewJournal.save(partial, late); err != nil {
		t.Fatal(err)
	}
	if err := recovered.replayReviewJournal(ctx, 0); err != nil {
		t.Fatal(err)
	}
	var savedID string
	var unchanged int64
	if err := store.pool.QueryRow(ctx, `SELECT late_review_evidence->>'upstream_id',cost_micro FROM request_logs WHERE request_id=$1`, partial).Scan(&savedID, &unchanged); err != nil || savedID != "late-upstream-fixture" || unchanged != 150 {
		t.Fatalf("late evidence not retained, or previously confirmed amount changed: %s %d (%v)", savedID, unchanged, err)
	}
	check(doJSON("POST", queue+"/"+truncated, rootToken, map[string]any{"action": "refund", "evidence": "provider confirmed no charge"}), 200)
	assertState(truncated, "REFUNDED", "upstream_read_error", 0, 0)

	keyID, userID, _, err := store.LookupAPIKey(ctx, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	channels, err := store.channelCandidates(ctx, "/v1/chat/completions", "billing-commit", 0)
	if err != nil || len(channels) != 1 {
		t.Fatalf("restart fixture channel: %v", err)
	}
	old := "restart-reservation-fixture"
	if err := store.Reserve(ctx, ReserveParams{RequestID: old, UserID: userID, APIKeyID: keyID, ChannelID: channels[0].ID,
		Endpoint: "/v1/chat/completions", VirtualModel: "billing-commit", UpstreamModel: "gpt-4o-mini", ReserveMicro: 17}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.pool.Exec(ctx, `UPDATE request_logs SET created_at=now()-interval '12 minutes' WHERE request_id=$1`, old); err != nil {
		t.Fatal(err)
	}
	restarted := &Store{pool: store.pool}
	if err := restarted.flagExpiredReservations(ctx); err != nil {
		t.Fatal(err)
	}
	assertState(old, "REVIEW_REQUIRED", "reservation_expired", 0, 0)
	applied, _, err := store.Settle(ctx, SettleParams{RequestID: old, UserID: userID, HTTPStatus: 200, CostMicro: 17})
	if err != nil || !applied {
		t.Fatalf("late automatic settlement failed: %v (%v)", applied, err)
	}

	unsent, err := NewRequestID()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Reserve(ctx, ReserveParams{RequestID: unsent, UserID: userID, APIKeyID: keyID, ChannelID: channels[0].ID,
		Endpoint: "/v1/chat/completions", VirtualModel: "billing-commit", UpstreamModel: "gpt-4o-mini", ReserveMicro: 17}); err != nil {
		t.Fatal(err)
	}
	if err := server.reviewJournal.save(unsent, reviewEntry{UnsentUserID: userID, Observation: reviewObservation{
		Reason: "reserve_failed_before_upstream", Status: 500}}); err != nil {
		t.Fatal(err)
	}
	if err := recovered.replayReviewJournal(ctx, 0); err != nil {
		t.Fatal(err)
	}
	assertState(unsent, "REFUNDED", "", 0, 0)

	poorUser, err := store.CreateUser(ctx, "billing-negative-fixture", "negative-user-password", "USER")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddCredit(ctx, poorUser.ID, 100, "fixture"); err != nil {
		t.Fatal(err)
	}
	_, firstKey, err := store.CreateAPIKey(ctx, poorUser.ID, 0, "first")
	if err != nil {
		t.Fatal(err)
	}
	_, secondKey, err := store.CreateAPIKey(ctx, poorUser.ID, 0, "second")
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"model": "billing-paid", "max_tokens": 1}
	check(doJSON("POST", "/v1/chat/completions", firstKey, payload), 200)
	var negative int64
	if err := store.pool.QueryRow(ctx, `SELECT balance_micro FROM users WHERE id=$1`, poorUser.ID).Scan(&negative); err != nil || negative != -650 {
		t.Fatalf("negative balance=%d (%v)", negative, err)
	}
	resp = doJSON("POST", "/v1/chat/completions", secondKey, payload)
	data, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 429 || paidCalls.Load() != 1 ||
		strings.TrimSpace(string(data)) != `{"error":{"code":"rate_limit_exceeded","message":"Too Many Requests","type":"rate_limit_error"}}` {
		t.Fatalf("negative-balance request status=%d upstream_calls=%d (%v)", resp.StatusCode, paidCalls.Load(), err)
	}
}
