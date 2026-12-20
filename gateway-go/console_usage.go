package main

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handlePortalUsage(w http.ResponseWriter, r *http.Request) {
	const pageSize = 30
	tz := time.FixedZone("Asia/Shanghai", 8*3600)
	ctx := r.Context()
	filters := r.URL.Query()
	where := " WHERE l.user_id = $1 AND l.status <> 'RESERVED'"
	args := []any{currentUser(r).ID}
	addCondition := func(field, comparison string, value any) {
		args = append(args, value)
		where += " AND " + field + comparison + "$" + strconv.Itoa(len(args))
	}
	var from, to time.Time
	for _, filter := range []string{"from", "to"} {
		raw := filters.Get(filter)
		if raw == "" {
			continue
		}
		date, err := time.ParseInLocation(time.DateOnly, raw, tz)
		if err != nil {
			writeJSON(w, 400, map[string]string{"message": "日期格式无效"})
			return
		}
		if filter == "from" {
			from = date
			addCondition("l.created_at", ">=", date)
		} else {
			to = date
			addCondition("l.created_at", "<", date.AddDate(0, 0, 1))
		}
	}
	if !from.IsZero() && !to.IsZero() && from.After(to) {
		writeJSON(w, 400, map[string]string{"message": "开始日期不能晚于结束日期"})
		return
	}
	if raw := filters.Get("keyId"); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeJSON(w, 400, map[string]string{"message": "密钥 ID 无效"})
			return
		}
		addCondition("l.api_key_id", "=", id)
	}
	page, err := strconv.ParseInt(filters.Get("page"), 10, 32)
	if err != nil || page < 1 {
		page = 1
	}
	failure := func() { writeAPIError(w, 500, "server_error", "internal_error", "Failed to read usage") }
	const table = ` FROM request_logs l LEFT JOIN api_keys k ON k.id=l.api_key_id AND k.user_id=l.user_id`
	var requests, input, output, cost int64
	if err := s.store.pool.QueryRow(ctx, `SELECT COUNT(*),COALESCE(SUM(l.input_tokens),0),COALESCE(SUM(l.output_tokens),0),COALESCE(SUM(l.cost_micro),0)`+table+where, args...).Scan(&requests, &input, &output, &cost); err != nil {
		failure()
		return
	}
	daily := make([]map[string]any, 0)
	if filters.Get("trend") == "true" {
		rows, err := s.store.pool.Query(ctx, `SELECT to_char(l.created_at AT TIME ZONE 'Asia/Shanghai','YYYY-MM-DD'),COUNT(*)`+table+where+` GROUP BY 1 ORDER BY 1`, args...)
		if err != nil {
			failure()
			return
		}
		defer rows.Close()
		for rows.Next() {
			var day string
			var count int64
			if err := rows.Scan(&day, &count); err != nil {
				failure()
				return
			}
			daily = append(daily, map[string]any{"day": day, "requests": count})
		}
		if rows.Err() != nil {
			failure()
			return
		}
	}
	data := make([]map[string]any, 0)
	args = append(args, (page-1)*pageSize)
	rows, err := s.store.pool.Query(ctx, `SELECT l.request_id,l.virtual_model,l.input_tokens,l.output_tokens,l.cost_micro,l.http_status,l.created_at,COALESCE(k.name,'')`+table+where+` ORDER BY l.created_at DESC,l.request_id DESC LIMIT 30 OFFSET $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		failure()
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id, model, key string
		var input, output, cost int64
		var status int
		var created time.Time
		if err := rows.Scan(&id, &model, &input, &output, &cost, &status, &created, &key); err != nil {
			failure()
			return
		}
		data = append(data, map[string]any{"request_id": id, "virtual_model": model, "input_tokens": input, "output_tokens": output, "cost_micro": cost, "status_code": status, "created_at": created, "created_at_epoch": created.Unix(), "key_name": key})
	}
	if rows.Err() != nil {
		failure()
		return
	}
	writeJSON(w, 200, map[string]any{"summary": map[string]int64{"requests": requests, "input_tokens": input, "output_tokens": output, "cost_micro": cost}, "data": data, "daily": daily, "size": pageSize})
}

func (s *Server) handlePricing(w http.ResponseWriter, r *http.Request) {
	channels, err := s.store.ListChannels(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Failed to read prices")
		return
	}
	data := make([]map[string]any, 0, len(channels))
	seen := make(map[[3]string]bool)
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		protocol := publicProtocol(ch.Protocol)
		key := [3]string{ch.VirtualModel, ch.UpstreamModel, protocol}
		if seen[key] {
			continue
		}
		seen[key] = true
		if isFreeUnpricedProtocol(ch.Protocol) {
			data = append(data, map[string]any{
				"model":     ch.VirtualModel,
				"upstream":  ch.UpstreamModel,
				"protocol":  protocol,
				"source":    "FREE",
				"sourceUrl": nil,
				"tiers": []map[string]any{{
					"inputTokensLte":       nil,
					"inputPerMillion":      0,
					"outputPerMillion":     0,
					"cacheReadPerMillion":  0,
					"cacheWritePerMillion": 0,
				}},
			})
			continue
		}
		price, err := s.store.GetPricing(ch.UpstreamModel)
		tiers := make([]map[string]any, 0, len(price.tiers))
		var sourceURL any
		source := "MISSING"
		if err == nil {
			source = "OFFICIAL"
			sourceURL = price.source
			for _, tier := range price.tiers {
				tiers = append(tiers, map[string]any{"inputTokensLte": tier.limit, "inputPerMillion": usdFromMicros(tier.price.InputMicroPer1M), "outputPerMillion": usdFromMicros(tier.price.OutputMicroPer1M), "cacheReadPerMillion": usdFromMicros(tier.price.CacheReadMicroPer1M), "cacheWritePerMillion": usdFromMicros(tier.price.CacheWriteMicroPer1M)})
			}
		}
		data = append(data, map[string]any{"model": ch.VirtualModel, "upstream": ch.UpstreamModel, "protocol": protocol, "source": source, "sourceUrl": sourceURL, "tiers": tiers})
	}
	writeJSON(w, 200, map[string]any{"data": data})
}

func usdFromMicros(micros int64) float64 { return float64(micros) / float64(microPerUSD) }

func publicProtocol(protocol string) string {
	if protocol == "openai" {
		return "OPENAI_CHAT"
	}
	return strings.ToUpper(protocol)
}
