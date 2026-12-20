package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type reviewObservation struct {
	Reason        string     `json:"reason"`
	UpstreamID    string     `json:"upstream_id,omitempty"`
	Status        int        `json:"status"`
	Usage         TokenUsage `json:"usage"`
	Cost          *int64     `json:"cost,omitempty"`
	ElapsedMillis *int64     `json:"elapsed_ms,omitempty"`
}

func validLegacyPosting(posting string, release bool) bool {
	if release {
		return posting == "posted" || posting == "uncharged"
	}
	return posting == "unposted"
}

// Unknown costs retain the preauthorization until a verifiable outcome is available.
// Free WorkBuddy requests have zero preauthorization and zero possible charge, so they finalize idempotently at $0.
func (s *Store) flagReview(ctx context.Context, requestID string, o reviewObservation) error {
	var freeProtocol bool
	var userID *int64
	err := s.pool.QueryRow(ctx, `SELECT free_protocol, user_id FROM request_logs WHERE request_id=$1`, requestID).Scan(&freeProtocol, &userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if freeProtocol && userID != nil {
		status := o.Status
		if status <= 0 {
			status = http.StatusServiceUnavailable
		}
		if _, _, err := s.Settle(ctx, SettleParams{
			RequestID:        requestID,
			UserID:           *userID,
			RefundOnly:       true,
			HTTPStatus:       status,
			InputTokens:      o.Usage.InputTokens,
			OutputTokens:     o.Usage.OutputTokens,
			CacheReadTokens:  o.Usage.CacheReadTokens,
			CacheWriteTokens: o.Usage.CacheWriteTokens,
			ElapsedMillis:    o.ElapsedMillis,
		}); err != nil {
			if errors.Is(err, ErrConflict) {
				tag, updateErr := s.pool.Exec(ctx, `UPDATE request_logs SET late_review_evidence=$2 WHERE request_id=$1 AND status IN ('SETTLED','REFUNDED')`, requestID, o)
				if updateErr == nil && tag.RowsAffected() == 0 {
					return ErrConflict
				}
				return updateErr
			}
			return err
		}
		if o.Reason != "" {
			_, _ = s.pool.Exec(ctx, `UPDATE request_logs SET review_reason=$2 WHERE request_id=$1 AND review_reason=''`, requestID, o.Reason)
		}
		return nil
	}
	tag, err := s.pool.Exec(ctx, `UPDATE request_logs SET status='REVIEW_REQUIRED', http_status=$2,
 review_reason=$3, upstream_request_id=$4, observed_cost_micro=$5,
 input_tokens=$6, output_tokens=$7, cache_read_tokens=$8, cache_write_tokens=$9, elapsed_ms=COALESCE($10,elapsed_ms)
 WHERE request_id=$1 AND NOT legacy_reservation AND status IN ('RESERVED','REVIEW_REQUIRED')`, requestID, o.Status,
		o.Reason, o.UpstreamID, o.Cost, o.Usage.InputTokens, o.Usage.OutputTokens, o.Usage.CacheReadTokens, o.Usage.CacheWriteTokens, o.ElapsedMillis)
	if err != nil || tag.RowsAffected() > 0 {
		return err
	}
	// A person may have completed reconciliation while the journal was queued.
	// Attach the late evidence, leaving the settled usage, balance and ledger intact.
	tag, err = s.pool.Exec(ctx, `UPDATE request_logs SET late_review_evidence=$2 WHERE request_id=$1 AND status IN ('SETTLED','REFUNDED')`, requestID, o)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Store) flagExpiredReservations(ctx context.Context) error {
	rows, err := s.pool.Query(ctx, `SELECT request_id, user_id FROM request_logs
 WHERE status='RESERVED' AND free_protocol AND created_at < now() - interval '10 minutes'
 ORDER BY created_at, request_id`)
	if err != nil {
		return err
	}
	type expiredFree struct {
		requestID string
		userID    *int64
	}
	var freeItems []expiredFree
	for rows.Next() {
		var item expiredFree
		if err := rows.Scan(&item.requestID, &item.userID); err != nil {
			rows.Close()
			return err
		}
		freeItems = append(freeItems, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, item := range freeItems {
		if item.userID == nil {
			continue
		}
		if _, _, err := s.Settle(ctx, SettleParams{
			RequestID:  item.requestID,
			UserID:     *item.userID,
			RefundOnly: true,
			HTTPStatus: http.StatusServiceUnavailable,
		}); err != nil && !errors.Is(err, ErrConflict) {
			return err
		}
		_, _ = s.pool.Exec(ctx, `UPDATE request_logs SET review_reason='reservation_expired' WHERE request_id=$1 AND review_reason=''`, item.requestID)
	}
	_, err = s.pool.Exec(ctx, `UPDATE request_logs SET status='REVIEW_REQUIRED', http_status=503,
 review_reason='reservation_expired' WHERE status='RESERVED' AND NOT free_protocol AND created_at < now() - interval '10 minutes'`)
	return err
}

func (s *Store) flagStaleReservations(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		run, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.flagExpiredReservations(run)
		cancel()
		if err != nil && ctx.Err() == nil {
			log.Printf("could not flag stale reservations (%T)", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) requireSuperAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireSession(func(w http.ResponseWriter, r *http.Request) {
		if currentUser(r).Role != "SUPER_ADMIN" {
			writeAPIError(w, 403, "permission_error", "forbidden", "Super administrator required")
			return
		}
		next(w, r)
	})
}

func (s *Server) handlePendingReconciliation(w http.ResponseWriter, r *http.Request) {
	type item struct {
		RequestID         string    `json:"request_id"`
		UserID            int64     `json:"user_id"`
		ChannelID         *int64    `json:"channel_id"`
		Endpoint          string    `json:"endpoint"`
		UpstreamModel     string    `json:"upstream_model"`
		UpstreamRequestID string    `json:"upstream_request_id"`
		Reason            string    `json:"reason"`
		HTTPStatus        int       `json:"http_status"`
		ReservedMicro     int64     `json:"reserved_micro"`
		ObservedCost      *int64    `json:"observed_cost_micro"`
		InputTokens       int64     `json:"input_tokens"`
		OutputTokens      int64     `json:"output_tokens"`
		CacheReadTokens   int64     `json:"cache_read_tokens"`
		CacheWriteTokens  int64     `json:"cache_write_tokens"`
		CreatedAt         time.Time `json:"created_at"`
	}
	offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
	if v := r.URL.Query().Get("offset"); v != "" && (err != nil || offset < 0) {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid offset")
		return
	}
	failure := func() {
		writeAPIError(w, 503, "server_error", "billing_error", "Unable to read pending reconciliations")
	}
	rows, err := s.store.pool.Query(r.Context(), `SELECT request_id,user_id,channel_id,endpoint,upstream_model,
 upstream_request_id,review_reason,http_status,reserved_micro,observed_cost_micro,input_tokens,output_tokens,
 cache_read_tokens,cache_write_tokens,created_at FROM request_logs WHERE status='REVIEW_REQUIRED'
 ORDER BY created_at,request_id LIMIT 100 OFFSET $1`, offset)
	if err != nil {
		failure()
		return
	}
	defer rows.Close()
	data := make([]item, 0)
	for rows.Next() {
		var row item
		if err := rows.Scan(&row.RequestID, &row.UserID, &row.ChannelID, &row.Endpoint, &row.UpstreamModel,
			&row.UpstreamRequestID, &row.Reason, &row.HTTPStatus, &row.ReservedMicro, &row.ObservedCost,
			&row.InputTokens, &row.OutputTokens, &row.CacheReadTokens, &row.CacheWriteTokens, &row.CreatedAt); err != nil {
			failure()
			return
		}
		data = append(data, row)
	}
	if rows.Err() != nil {
		failure()
		return
	}
	writeJSON(w, 200, map[string]any{"data": data})
}

func (s *Server) handleReconcile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action        string `json:"action"`
		CostMicro     *int64 `json:"cost_micro"`
		Evidence      string `json:"evidence"`
		LegacyPosting string `json:"legacy_posting"`
	}
	err := decodeJSON(r, maxAdminBodyBytes, &req)
	req.Evidence = strings.TrimSpace(req.Evidence)
	validPosting := req.LegacyPosting == "" || validLegacyPosting(req.LegacyPosting, req.Action == "refund")
	if err != nil || !validPosting || req.Evidence == "" || len(req.Evidence) > 512 || strings.ContainsRune(req.Evidence, 0) ||
		(req.Action != "settle" && req.Action != "refund") ||
		(req.Action == "settle" && (req.CostMicro == nil || *req.CostMicro < 0)) ||
		(req.Action == "refund" && req.CostMicro != nil) {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Provide an action and evidence. Settlement requires an explicit nonnegative cost in microdollars")
		return
	}
	p := SettleParams{RequestID: r.PathValue("id"), RefundOnly: req.Action == "refund",
		review: &reconciliation{actorID: currentUser(r).ID, evidence: req.Evidence, legacyPosting: req.LegacyPosting}}
	if req.CostMicro != nil {
		p.CostMicro = *req.CostMicro
	}
	err = s.store.pool.QueryRow(r.Context(), `SELECT user_id FROM request_logs WHERE request_id=$1`, p.RequestID).Scan(&p.UserID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "Request not found")
		return
	}
	if err == nil {
		var applied bool
		var balance int64
		applied, balance, err = s.store.Settle(r.Context(), p)
		if err == nil {
			writeJSON(w, 200, map[string]any{"applied": applied, "balance_micro": balance})
			return
		}
	}
	if errors.Is(err, ErrFreeRequestCost) {
		writeAPIError(w, 400, "invalid_request_error", "free_request_zero_cost", "Free WorkBuddy requests cannot be settled with a non-zero cost")
		return
	}
	if errors.Is(err, ErrConflict) {
		writeAPIError(w, 409, "invalid_request_error", "reconciliation_conflict", "Request state or settled outcome conflicts")
		return
	}
	writeAPIError(w, 503, "server_error", "billing_error", "Unable to reconcile request")
}
