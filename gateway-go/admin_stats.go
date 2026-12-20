package main

import (
	"net/http"

	"github.com/jackc/pgx/v5"
)

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	const requests = `count(*) AS requests, count(*) FILTER (WHERE l.http_status >= 400 OR l.status='REVIEW_REQUIRED') AS errors`
	const tokenTotals = `COALESCE(sum(l.input_tokens::numeric + l.cache_read_tokens + l.cache_write_tokens),0)::bigint AS input_tokens,
 COALESCE(sum(l.output_tokens),0)::bigint AS output_tokens`
	const cost = `COALESCE(sum(l.cost_micro),0)::bigint AS cost_micro`
	const pastDay = ` FROM request_logs l WHERE l.status <> 'RESERVED' AND l.created_at >= now()-interval '24 hours'`
	var statement string
	section := r.PathValue("section")
	switch section {
	case "overview":
		statement = `SELECT ` + requests + `,` + tokenTotals + `,` + cost + `,avg(l.elapsed_ms)::float8 AS avg_ms` + pastDay
	case "by-model":
		statement = `SELECT l.virtual_model,count(*) AS requests,` + tokenTotals + `,` + cost + pastDay +
			` GROUP BY l.virtual_model ORDER BY requests DESC,l.virtual_model`
	case "by-channel":
		statement = `SELECT COALESCE(c.name,'未记录渠道') AS channel_name,` + requests + `,` + cost + `,avg(l.elapsed_ms)::float8 AS avg_ms
 FROM request_logs l LEFT JOIN channels c ON c.id=l.channel_id WHERE l.status<>'RESERVED' AND l.created_at >= now()-interval '24 hours'
 GROUP BY channel_name ORDER BY requests DESC,channel_name`
	case "timeseries":
		statement = `SELECT to_char(date_trunc('minute',l.created_at AT TIME ZONE 'Asia/Shanghai'),'YYYY-MM-DD HH24:MI') AS ts,
 count(*) AS requests, COALESCE(sum(l.input_tokens::numeric+l.cache_read_tokens+l.cache_write_tokens+l.output_tokens),0)::bigint AS tokens,` + cost + `
 FROM request_logs l WHERE l.status<>'RESERVED' AND l.created_at >= now()-interval '2 hours' GROUP BY ts ORDER BY ts`
	default:
		writeAPIError(w, 404, "invalid_request_error", "not_found", "Statistics section not found")
		return
	}
	fail := func() { writeAPIError(w, 500, "server_error", "internal_error", "Unable to read statistics") }
	rows, err := s.store.pool.Query(r.Context(), statement)
	if err != nil {
		fail()
		return
	}
	data, err := pgx.CollectRows(rows, pgx.RowToMap)
	if err != nil {
		fail()
		return
	}
	if section == "overview" {
		row := data[0]
		total, errors := row["requests"].(int64), row["errors"].(int64)
		rate := 1.0
		if total > 0 {
			rate = float64(total-errors) / float64(total)
		}
		row["successRate"] = rate
		writeJSON(w, 200, row)
		return
	}
	writeJSON(w, 200, map[string]any{"data": data})
}
