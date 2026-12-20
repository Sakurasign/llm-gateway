package main

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

const adminLogFields = `l.request_id,l.virtual_model,l.upstream_model,c.name AS channel_name,l.endpoint AS inbound_endpoint,
 l.http_status AS status_code,l.review_reason AS error_code,l.status AS billing_status,
 l.input_tokens AS uncached_input_tokens,(l.input_tokens::numeric+l.cache_read_tokens+l.cache_write_tokens)::bigint AS input_tokens,
 l.output_tokens,l.cache_read_tokens AS cached_tokens,l.cache_write_tokens AS cache_creation_tokens,
 l.cost_micro,l.reserved_micro,l.elapsed_ms AS total_ms,l.gateway_stream,l.subscription_account_id AS account_id, c.pool_group_id AS group_id,
 CASE WHEN l.subscription_account_id IS NULL THEN 'METERED' ELSE 'SUBSCRIPTION' END AS billing_mode,
 to_char(l.created_at AT TIME ZONE 'Asia/Shanghai','YYYY-MM-DD HH24:MI:SS') AS created_at`

const adminLogTable = ` FROM request_logs l LEFT JOIN channels c ON c.id=l.channel_id`

func adminLogFailure(w http.ResponseWriter) {
	writeAPIError(w, 500, "server_error", "internal_error", "Unable to read request logs")
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.ParseInt(q.Get("page"), 10, 32)
	size, _ := strconv.ParseInt(q.Get("size"), 10, 32)
	page = max(1, page)
	if size < 1 {
		size = 20
	}
	size = min(size, 100)
	where := ` WHERE l.status <> 'RESERVED'`
	args := make([]any, 0, 8)
	add := func(wherePrefix string, value any) {
		args = append(args, value)
		where += " AND " + wherePrefix + "$" + strconv.Itoa(len(args))
	}
	for _, filter := range []struct{ param, field string }{{"model", "l.virtual_model="}, {"channel", "c.name="}, {"requestId", "l.request_id="}} {
		if val := q.Get(filter.param); val != "" {
			add(filter.field, val)
		}
	}
	if raw := q.Get("status"); raw != "" {
		status, err := strconv.Atoi(raw)
		if err != nil || status < 100 || status > 599 {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid status")
			return
		}
		add("l.http_status=", status)
	}
	for _, filter := range []struct{ param, field string }{{"accountId", "l.subscription_account_id="}, {"groupId", "c.pool_group_id="}} {
		if raw := q.Get(filter.param); raw != "" {
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid account or group ID")
				return
			}
			add(filter.field, id)
		}
	}
	if q.Get("from") == "" && q.Get("to") == "" {
		where += " AND l.created_at >= now()-interval '24 hours'"
	} else {
		tz := time.FixedZone("Asia/Shanghai", 8*3600)
		var from, to time.Time
		for _, field := range []struct {
			name string
			date *time.Time
		}{{"from", &from}, {"to", &to}} {
			if raw := q.Get(field.name); raw != "" {
				date, err := time.ParseInLocation(time.DateOnly, raw, tz)
				if err != nil {
					writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid date")
					return
				}
				*field.date = date
			}
		}
		if !to.IsZero() && from.After(to) {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "Start date exceeds end date")
			return
		}
		if !from.IsZero() {
			add("l.created_at>=", from)
		}
		if !to.IsZero() {
			add("l.created_at<", to.AddDate(0, 0, 1))
		}
	}
	var total int64
	if err := s.store.pool.QueryRow(r.Context(), `SELECT count(*)`+adminLogTable+where, args...).Scan(&total); err != nil {
		adminLogFailure(w)
		return
	}
	order := "l.created_at"
	if q.Get("modelOrder") == "true" {
		order = "l.virtual_model"
	}
	direction := " DESC"
	if q.Get("ascending") == "true" {
		direction = " ASC"
	}
	limitArg, offsetArg := strconv.Itoa(len(args)+1), strconv.Itoa(len(args)+2)
	rows, err := s.store.pool.Query(r.Context(), `SELECT `+adminLogFields+adminLogTable+where+
		` ORDER BY `+order+direction+`,l.request_id DESC LIMIT $`+limitArg+` OFFSET $`+offsetArg,
		append(args, size, (page-1)*size)...)
	if err != nil {
		adminLogFailure(w)
		return
	}
	data, err := pgx.CollectRows(rows, pgx.RowToMap)
	if err != nil {
		adminLogFailure(w)
		return
	}
	writeJSON(w, 200, map[string]any{"total": total, "page": page, "size": size, "data": data})
}

func (s *Server) handleAdminLogDetail(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.pool.Query(r.Context(), `SELECT `+adminLogFields+`,l.upstream_request_id,l.observed_cost_micro,l.late_review_evidence,
 (SELECT to_jsonb(b)-'user_id' FROM legacy_bill_items b WHERE b.request_id=l.request_id AND b.user_id IS NOT DISTINCT FROM l.user_id) AS legacy_bill`+
		adminLogTable+` WHERE l.request_id=$1 AND l.status<>'RESERVED'`, r.PathValue("id"))
	if err != nil {
		adminLogFailure(w)
		return
	}
	data, err := pgx.CollectOneRow(rows, pgx.RowToMap)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "Request not found")
		return
	}
	if err != nil {
		adminLogFailure(w)
		return
	}
	writeJSON(w, 200, data)
}
