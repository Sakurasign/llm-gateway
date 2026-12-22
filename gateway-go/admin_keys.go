package main

import (
	"net/http"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"
)

func (s *Server) handleAdminKeys(w http.ResponseWriter, r *http.Request) {
	rows, err := s.store.pool.Query(r.Context(), `SELECT k.id,k.name,k.key_prefix AS prefix,COALESCE(u.username,'旧系统密钥') AS owner,
 CASE WHEN k.group_id=-1 THEN '旧密钥（已隔离）' WHEN k.group_id=0 THEN '通用渠道' ELSE COALESCE(g.name,'') END AS group_name,
 k.revoked,k.revoked_at,actor.username AS revoked_by, (k.expires_at IS NOT NULL AND k.expires_at <= now()) AS expired
 FROM api_keys k LEFT JOIN users u ON u.id=k.user_id LEFT JOIN groups g ON g.id=k.group_id LEFT JOIN users actor ON actor.id=k.revoked_by ORDER BY k.id DESC`)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to list keys")
		return
	}
	data, err := pgx.CollectRows(rows, pgx.RowToMap)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to list keys")
		return
	}
	writeJSON(w, 200, map[string]any{"data": data})
}

func (s *Server) handleAdminRevokeKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid key ID")
		return
	}
	tx, err := s.store.pool.Begin(r.Context())
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to delete key")
		return
	}
	defer tx.Rollback(r.Context())
	if _, err := tx.Exec(r.Context(), `UPDATE request_logs SET api_key_id=NULL WHERE api_key_id=$1`, id); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to delete key")
		return
	}
	tag, err := tx.Exec(r.Context(), `DELETE FROM api_keys WHERE id=$1`, id)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to delete key")
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "Key not found")
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to delete key")
		return
	}
	writeJSON(w, 200, map[string]int64{"deleted": id, "revoked": id})
}

// Updating a migrated user's grants and revoking removed keys share the user row
// lock used by issuance, so no new key can escape a concurrent removal.
func (s *Server) handleUpdateLegacyKeyGroups(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		GroupIDs []int64 `json:"groupIds"`
	}
	if err != nil || userID <= 0 || decodeJSON(r, maxAdminBodyBytes, &req) != nil || req.GroupIDs == nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "请选择可用分组")
		return
	}
	slices.Sort(req.GroupIDs)
	req.GroupIDs = slices.Compact(req.GroupIDs)
	ctx := r.Context()
	fail := func() { writeAPIError(w, 500, "server_error", "internal_error", "无法更新分组权限") }
	tx, err := s.store.pool.Begin(ctx)
	if err != nil {
		fail()
		return
	}
	defer tx.Rollback(ctx)
	var valid bool
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM unnest($1::bigint[]) ids(id)
 WHERE ids.id<>0 AND NOT EXISTS(SELECT 1 FROM groups g WHERE g.id=ids.id AND g.subscription_provider IS NOT NULL))`, req.GroupIDs).Scan(&valid); err != nil {
		fail()
		return
	}
	if !valid {
		writeAPIError(w, 400, "invalid_request_error", "invalid_group", "所选分组不存在")
		return
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET legacy_key_group_ids=$2,updated_at=now() WHERE id=$1 AND NOT can_self_issue_keys`, userID, req.GroupIDs)
	if err != nil {
		fail()
		return
	}
	if tag.RowsAffected() == 0 {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "迁入用户不存在")
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE api_keys SET revoked=TRUE,revoked_by=$3,revoked_at=now()
 WHERE user_id=$1 AND NOT revoked AND NOT (group_id=ANY($2::bigint[]))`, userID, req.GroupIDs, currentUser(r).ID); err != nil {
		fail()
		return
	}
	if err := tx.Commit(ctx); err != nil {
		fail()
		return
	}
	writeJSON(w, 200, map[string][]int64{"groupIds": req.GroupIDs})
}
