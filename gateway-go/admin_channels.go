package main

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

type customChannelInput struct {
	Name          string `json:"name"`
	Protocol      string `json:"protocol"`
	BaseURL       string `json:"baseUrl"`
	APIKey        string `json:"apiKey"`
	VirtualModel  string `json:"virtualModel"`
	UpstreamModel string `json:"upstreamModel"`
	Enabled       *bool  `json:"enabled"`
}

func validateCustomChannel(req *customChannelInput, requireKey bool) error {
	req.Name = strings.TrimSpace(req.Name)
	req.BaseURL = strings.TrimSpace(req.BaseURL)
	req.VirtualModel = strings.TrimSpace(req.VirtualModel)
	req.UpstreamModel = strings.TrimSpace(req.UpstreamModel)
	if req.Name == "" || len(req.Name) > 64 || req.BaseURL == "" || len(req.BaseURL) > 255 || (requireKey && req.APIKey == "") || len(req.APIKey) > 484 || strings.ContainsAny(req.APIKey, "\r\n\x00") ||
		req.VirtualModel == "" || len(req.VirtualModel) > 64 || req.UpstreamModel == "" || len(req.UpstreamModel) > 128 {
		return errors.New("Provide a valid name, protocol, base URL and model mapping")
	}
	proto, err := normalizeProtocol(req.Protocol)
	if err != nil {
		return err
	}
	req.Protocol = proto
	_, err = BuildUpstreamURL(req.BaseURL, "/v1/chat/completions")
	return err
}

func (s *Server) handleMutateChannel(w http.ResponseWriter, r *http.Request) {
	id, idErr := strconv.ParseInt(r.PathValue("id"), 10, 64)
	expected, versionErr := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
	if idErr != nil || versionErr != nil || id <= 0 || expected < 0 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Valid channel ID and config version are required")
		return
	}
	var req customChannelInput
	if r.Method == http.MethodPut {
		if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid channel configuration")
			return
		}
		if err := validateCustomChannel(&req, false); err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
			return
		}
	} else if r.Method == http.MethodPatch {
		enabled, err := strconv.ParseBool(r.URL.Query().Get("enabled"))
		if err != nil {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "Enabled flag is required")
			return
		}
		req.Enabled = &enabled
	}
	ctx := r.Context()
	tx, err := s.store.pool.Begin(ctx)
	failure := func() { writeAPIError(w, 500, "server_error", "internal_error", "Unable to update channel") }
	if err != nil {
		failure()
		return
	}
	defer tx.Rollback(ctx)
	var version int64
	if err := tx.QueryRow(ctx, `SELECT version FROM config_revision WHERE singleton FOR UPDATE`).Scan(&version); err != nil {
		failure()
		return
	}
	if version != expected {
		writeJSON(w, 409, map[string]string{"message": "配置冲突，请刷新后重试。"})
		return
	}
	var previousURL string
	var previousProtocol string
	err = tx.QueryRow(ctx, `SELECT base_url,protocol FROM channels WHERE id=$1 AND pool_group_id IS NULL AND archived_at IS NULL FOR UPDATE`, id).Scan(&previousURL, &previousProtocol)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "Channel not found")
		return
	}
	if err != nil {
		failure()
		return
	}
	switch r.Method {
	case http.MethodPut:
		var nonce, ciphertext []byte
		if req.APIKey != "" {
			nonce, ciphertext, err = s.store.EncryptSecret(req.APIKey)
			if err != nil {
				failure()
				return
			}
		} else {
			old, _ := parseUpstreamBase(previousURL)
			newURL, _ := parseUpstreamBase(req.BaseURL)
			if old == nil || newURL == nil || old.Scheme != newURL.Scheme || !strings.EqualFold(old.Host, newURL.Host) || previousProtocol != req.Protocol {
				writeAPIError(w, 400, "invalid_request_error", "credential_required", "Provide the new upstream credential when changing protocol or origin")
				return
			}
		}
		_, err = tx.Exec(ctx, `UPDATE channels SET name=$2,protocol=$3,base_url=$4,virtual_model=$5,upstream_model=$6,
 enabled=COALESCE($7,enabled),api_key_nonce=COALESCE($8,api_key_nonce),api_key_ciphertext=COALESCE($9,api_key_ciphertext),updated_at=now() WHERE id=$1`,
			id, req.Name, req.Protocol, req.BaseURL, req.VirtualModel, req.UpstreamModel, req.Enabled, nonce, ciphertext)
	case http.MethodPatch:
		_, err = tx.Exec(ctx, `UPDATE channels SET enabled=$2,updated_at=now() WHERE id=$1`, id, *req.Enabled)
	case http.MethodDelete:
		_, err = tx.Exec(ctx, `UPDATE channels SET enabled=FALSE,archived_at=now(),updated_at=now() WHERE id=$1`, id)
	}
	if err != nil {
		failure()
		return
	}
	if err := tx.QueryRow(ctx, `UPDATE config_revision SET version=version+1 WHERE singleton RETURNING version`).Scan(&version); err != nil {
		failure()
		return
	}
	if err := tx.Commit(ctx); err != nil {
		failure()
		return
	}
	writeJSON(w, 200, map[string]int64{"version": version})
}

func (s *Server) handleAdminModelRoutes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var version int64
	if err := s.store.pool.QueryRow(ctx, `SELECT version FROM config_revision WHERE singleton`).Scan(&version); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to read config version")
		return
	}
	channels, err := s.store.ListChannels(ctx)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to load model routes")
		return
	}
	type model struct {
		Name   string           `json:"name"`
		Routes []map[string]any `json:"routes"`
	}
	byName := make(map[string][]map[string]any)
	for _, channel := range channels {
		if channel.poolGroupID != nil {
			continue
		}
		byName[channel.VirtualModel] = append(byName[channel.VirtualModel], map[string]any{"id": channel.ID, "channelId": channel.ID, "channelName": channel.Name,
			"upstreamModel": channel.UpstreamModel, "protocol": publicProtocol(channel.Protocol), "enabled": channel.Enabled, "priceRatio": 1, "priority": 100, "weight": 100})
	}
	models := make([]model, 0, len(byName))
	for name, routes := range byName {
		models = append(models, model{Name: name, Routes: routes})
	}
	sort.Slice(models, func(i, j int) bool { return models[i].Name < models[j].Name })
	writeJSON(w, 200, map[string]any{"data": models, "version": version})
}
