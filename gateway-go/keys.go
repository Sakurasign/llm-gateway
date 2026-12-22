package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
)

func (s *Store) sealClientKey(userID int64, secret string) ([]byte, []byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, err
	}
	scope := []byte(fmt.Sprintf("go-client-key:%d", userID))
	return nonce, s.aead.Seal(nil, nonce, []byte(secret), scope), nil
}

func (s *Store) openClientKey(ctx context.Context, userID, keyID int64) (string, error) {
	var nonce, ct, digest []byte
	err := s.pool.QueryRow(ctx, `SELECT nonce,ciphertext,key_hash FROM api_keys WHERE id=$1 AND user_id=$2 AND NOT revoked AND (expires_at IS NULL OR expires_at>now())`, keyID, userID).Scan(&nonce, &ct, &digest)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && len(nonce) == 0 {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if len(nonce) != s.aead.NonceSize() {
		return "", errors.New("invalid client key nonce")
	}
	secret, err := s.aead.Open(nil, nonce, ct, []byte(fmt.Sprintf("go-client-key:%d", userID)))
	if err != nil || subtle.ConstantTimeCompare(digest, sha256Bytes(string(secret))) != 1 {
		return "", errors.New("client key verification failed")
	}
	return string(secret), nil
}

func (s *Server) handleUsePersonalKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, 400, "invalid_request_error", "invalid_key_id", "Invalid key id")
		return
	}
	secret, err := s.store.openClientKey(r.Context(), currentUser(r).ID, id)
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "Key not found")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Key unavailable")
		return
	}
	groupID, err := s.store.keyGroupForUser(r.Context(), currentUser(r).ID, id)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Key group unavailable")
		return
	}
	platform := "general"
	groupName := "通用渠道"
	if groupID > 0 {
		var gName, subProv string
		if s.store.pool.QueryRow(r.Context(), `SELECT COALESCE(name,''), COALESCE(subscription_provider,'') FROM groups WHERE id=$1`, groupID).Scan(&gName, &subProv) == nil {
			if gName != "" {
				groupName = gName
			}
			if subProv != "" {
				platform = providerToSub2Platform(subProv)
			}
		}
	}
	models, err := s.store.ListModels(r.Context(), groupID)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Failed to list models")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"apiKey": secret, "models": models, "platform": platform, "group_name": groupName})
}

// handleAPIKeyUsage provides a CC Switch / Sub2API-compatible balance query endpoint (`GET /v1/usage`).
func (s *Server) handleAPIKeyUsage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	_, userID, _, err := s.store.LookupAPIKey(r.Context(), extractProxyKey(r))
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "Invalid API key")
		return
	}
	var balMicro int64
	if err := s.store.pool.QueryRow(r.Context(), `SELECT balance_micro FROM users WHERE id=$1`, userID).Scan(&balMicro); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to load balance")
		return
	}
	remaining := float64(balMicro) / 1_000_000.0
	writeJSON(w, http.StatusOK, map[string]any{
		"is_active": true,
		"isValid":   true,
		"remaining": remaining,
		"balance":   remaining,
		"unit":      "USD",
	})
}
