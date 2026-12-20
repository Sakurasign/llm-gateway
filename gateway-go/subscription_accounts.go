package main

import (
	"github.com/jackc/pgx/v5"
	"net/http"
)

func (s *Server) handleSubscriptionAccounts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rows, err := s.store.pool.Query(r.Context(), `SELECT a.id,a.provider,a.expires_at,
 CASE WHEN NOT a.enabled THEN 'disabled' WHEN a.cooldown_until>now() THEN 'cooldown'
 WHEN a.expires_at>now() THEN 'active' WHEN a.refreshable THEN 'refresh' ELSE 'expired' END AS status,
 ARRAY(SELECT g.name FROM subscription_group_members m JOIN groups g ON g.id=m.group_id WHERE m.account_id=a.id ORDER BY g.id) AS groups
 FROM subscription_accounts a ORDER BY a.id DESC`)
	if err == nil {
		data, err := pgx.CollectRows(rows, pgx.RowToMap)
		if err == nil {
			writeJSON(w, 200, map[string]any{"data": data})
			return
		}
	}
	writeAPIError(w, 500, "server_error", "internal_error", "Unable to read subscription accounts")
}
