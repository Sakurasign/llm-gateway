package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	maxAdminBodyBytes = 1 << 20  // 1 MiB
	maxProxyBodyBytes = 16 << 20 // 16 MiB
	maxRespBodyBytes  = 32 << 20 // 32 MiB
)

type ctxKey string

const ctxUserKey ctxKey = "user"

type Server struct {
	store               *Store
	client              *http.Client
	console             http.Handler
	leases              channelLeases
	subscriptionLeases  channelLeases
	subscriptionRefresh singleflight.Group
	workSessions        workSessionAffinity
	subscriptionAuth    subscriptionAuthorization
	codexJobs           codexAutomationManager
	reviewJournal       reviewJournal
	proxyRuntime        *proxyRuntimeManager
}

func NewServer(store *Store, client *http.Client) *Server {
	if client == nil {
		client = NewUpstreamHTTPClient()
	}
	s := &Server{store: store, client: client, proxyRuntime: newProxyRuntimeManager()}
	s.startScheduledTestsLoop()
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /actuator/health", s.handleHealth)

	mux.HandleFunc("POST /portal/api/v1/login", s.handleLogin)
	mux.HandleFunc("GET /portal/api/v1/mfa", s.requireSession(s.handleMFA))
	mux.HandleFunc("POST /portal/api/v1/mfa/{action}", s.requireSession(s.handleMFA))
	mux.HandleFunc("GET /admin/api/v1/subscription-accounts", s.requireAdmin(s.handleSubscriptionAccounts))
	mux.HandleFunc("GET /admin/api/v1/accounts", s.requireAdmin(s.handleListSub2Accounts))
	mux.HandleFunc("POST /admin/api/v1/accounts/bulk-update", s.requireAdmin(s.handleBulkUpdateSub2Accounts))
	mux.HandleFunc("POST /admin/api/v1/accounts/bulk-action", s.requireAdmin(s.handleBulkActionSub2Accounts))
	mux.HandleFunc("POST /admin/api/v1/accounts/data/import", s.requireAdmin(s.handleImportSub2AccountsData))
	mux.HandleFunc("POST /admin/api/v1/accounts/oauth/start", s.requireAdmin(s.handleStartSub2AccountOAuth))
	mux.HandleFunc("POST /admin/api/v1/accounts/oauth/confirm", s.requireAdmin(s.handleConfirmSub2AccountOAuth))
	mux.HandleFunc("GET /admin/api/v1/accounts/{id}", s.requireAdmin(s.handleGetSub2Account))
	mux.HandleFunc("PUT /admin/api/v1/accounts/{id}", s.requireAdmin(s.handleUpdateSub2Account))
	mux.HandleFunc("DELETE /admin/api/v1/accounts/{id}", s.requireAdmin(s.handleDeleteSub2Account))
	mux.HandleFunc("POST /admin/api/v1/accounts/{id}/schedulable", s.requireAdmin(s.handleSetSub2AccountSchedulable))
	mux.HandleFunc("POST /admin/api/v1/accounts/{id}/refresh", s.requireAdmin(s.handleRefreshSub2Account))
	mux.HandleFunc("POST /admin/api/v1/accounts/{id}/recover-state", s.requireAdmin(s.handleRecoverSub2AccountState))
	mux.HandleFunc("POST /admin/api/v1/accounts/{id}/test", s.requireAdmin(s.handleTestSub2Account))
	mux.HandleFunc("GET /admin/api/v1/accounts/{id}/stats", s.requireAdmin(s.handleSub2AccountStats))
	mux.HandleFunc("POST /admin/api/v1/accounts/{id}/models/fetch", s.requireAdmin(s.handleFetchSub2AccountModels))
	mux.HandleFunc("PUT /admin/api/v1/accounts/{id}/models", s.requireAdmin(s.handleUpdateSub2AccountModels))
	mux.HandleFunc("POST /admin/api/v1/accounts/{id}/usage/refresh", s.requireAdmin(s.handleRefreshSub2AccountUsage))
	mux.HandleFunc("GET /admin/api/v1/accounts/{id}/scheduled-tests", s.requireAdmin(s.handleListAccountScheduledTests))
	mux.HandleFunc("POST /admin/api/v1/accounts/{id}/scheduled-tests", s.requireAdmin(s.handleCreateAccountScheduledTest))
	mux.HandleFunc("PUT /admin/api/v1/scheduled-tests/{planId}", s.requireAdmin(s.handleUpdateAccountScheduledTest))
	mux.HandleFunc("DELETE /admin/api/v1/scheduled-tests/{planId}", s.requireAdmin(s.handleDeleteAccountScheduledTest))
	mux.HandleFunc("POST /admin/api/v1/scheduled-tests/{planId}/run", s.requireAdmin(s.handleRunAccountScheduledTest))
	mux.HandleFunc("GET /admin/api/v1/scheduled-tests/{planId}/results", s.requireAdmin(s.handleListAccountScheduledTestResults))
	mux.HandleFunc("GET /admin/api/v1/groups", s.requireAdmin(s.handleListSub2Groups))
	mux.HandleFunc("GET /admin/api/v1/groups/all", s.requireAdmin(s.handleListAllSub2Groups))
	mux.HandleFunc("POST /admin/api/v1/groups", s.requireAdmin(s.handleCreateSub2Group))
	mux.HandleFunc("PUT /admin/api/v1/groups/sort-order", s.requireAdmin(s.handleUpdateSub2GroupsSortOrder))
	mux.HandleFunc("PUT /admin/api/v1/groups/{id}", s.requireAdmin(s.handleUpdateSub2Group))
	mux.HandleFunc("DELETE /admin/api/v1/groups/{id}", s.requireAdmin(s.handleDeleteSub2Group))
	mux.HandleFunc("POST /admin/api/v1/groups/{id}/duplicate", s.requireAdmin(s.handleDuplicateSub2Group))
	mux.HandleFunc("GET /portal/api/v1/session", s.requireSession(s.handleSession))
	mux.HandleFunc("GET /portal/api/v1/balance", s.requireSession(s.handleBalance))
	mux.HandleFunc("GET /portal/api/v1/usage", s.requireSession(s.handlePortalUsage))
	mux.HandleFunc("GET /portal/api/v1/groups", s.requireSession(s.handleListGroups))
	mux.HandleFunc("GET /portal/api/v1/keys", s.requireSession(s.handleListKeys))
	mux.HandleFunc("POST /portal/api/v1/keys", s.requireSession(s.handleCreateKey))
	mux.HandleFunc("GET /portal/api/v1/keys/{id}/use", s.requireSession(s.handleUsePersonalKey))
	mux.HandleFunc("DELETE /portal/api/v1/keys/{id}", s.requireSession(s.handleRevokeKey))

	mux.HandleFunc("GET /admin/api/v1/users", s.requireAdmin(s.handleListUsers))
	mux.HandleFunc("POST /admin/api/v1/users", s.requireAdmin(s.handleCreateUser))
	mux.HandleFunc("POST /admin/api/v1/users/import", s.requireAdmin(s.handleImportUsers))
	mux.HandleFunc("POST /admin/api/v1/users/{id}/credit", s.requireAdmin(s.handleAddCredit))
	mux.HandleFunc("PUT /admin/api/v1/users/{id}/role", s.requireAdmin(s.handleUpdateUserRole))
	mux.HandleFunc("PUT /admin/api/v1/users/{id}/key-groups", s.requireSuperAdmin(s.handleUpdateLegacyKeyGroups))
	mux.HandleFunc("POST /admin/api/v1/channels/custom-provider", s.requireAdmin(s.handleCreateCustomChannel))
	mux.HandleFunc("GET /admin/api/v1/channels", s.requireAdmin(s.handleListChannels))
	mux.HandleFunc("GET /admin/api/v1/models", s.requireAdmin(s.handleAdminModelRoutes))
	mux.HandleFunc("PUT /admin/api/v1/channels/{id}", s.requireAdmin(s.handleMutateChannel))
	mux.HandleFunc("PATCH /admin/api/v1/channels/{id}", s.requireAdmin(s.handleMutateChannel))
	mux.HandleFunc("DELETE /admin/api/v1/channels/{id}", s.requireAdmin(s.handleMutateChannel))
	mux.HandleFunc("GET /admin/api/v1/keys", s.requireAdmin(s.handleAdminKeys))
	mux.HandleFunc("DELETE /admin/api/v1/keys/{id}", s.requireAdmin(s.handleAdminRevokeKey))
	mux.HandleFunc("GET /admin/api/v1/pricing", s.requireAdmin(s.handlePricing))
	mux.HandleFunc("POST /admin/api/v1/subscription-pools", s.requireAdmin(s.handleCreateSubscriptionPool))
	mux.HandleFunc("GET /admin/api/v1/subscription-pools", s.requireAdmin(s.handleListSubscriptionPools))
	mux.HandleFunc("PUT /admin/api/v1/subscription-pools/{id}/enabled", s.requireAdmin(s.handleSetSubscriptionPoolEnabled))
	mux.HandleFunc("POST /admin/api/v1/subscription-pools/{id}/oauth/start", s.requireAdmin(s.handleStartSubscriptionOAuth))
	mux.HandleFunc("POST /admin/api/v1/subscription-pools/{id}/oauth/confirm", s.requireAdmin(s.handleConfirmSubscriptionOAuth))
	mux.HandleFunc("POST /admin/api/v1/subscription-pools/{id}/import", s.requireAdmin(s.handleImportSubscriptionPoolCodex))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/jobs", s.requireAdmin(s.handleCreateCodexJob))
	mux.HandleFunc("GET /admin/api/v1/codex-tools/jobs", s.requireAdmin(s.handleListCodexJobs))
	mux.HandleFunc("GET /admin/api/v1/codex-tools/jobs/{id}", s.requireAdmin(s.handleGetCodexJob))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/jobs/{id}/input", s.requireAdmin(s.handleCodexJobInput))
	mux.HandleFunc("GET /admin/api/v1/codex-tools/jobs/{id}/screen", s.requireAdmin(s.handleGetCodexJobScreen))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/jobs/{id}/interact", s.requireAdmin(s.handleInteractCodexJob))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/jobs/{id}/rotate", s.requireAdmin(s.handleRotateCodexJobSession))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/jobs/{id}/cancel", s.requireAdmin(s.handleCancelCodexJob))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/jobs/{id}/clear", s.requireAdmin(s.handleClearCodexJob))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/totp-preview", s.requireAdmin(s.handleCodexTOTPPreview))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/parse", s.requireAdmin(s.handleParseCodexAccounts))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/export", s.requireAdmin(s.handleExportStoredCodexAccounts))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/convert", s.requireAdmin(s.handleConvertCodexConfig))
	mux.HandleFunc("GET /admin/api/v1/codex-tools/integrations", s.requireAdmin(s.handleGetCodexIntegrations))
	mux.HandleFunc("PUT /admin/api/v1/codex-tools/integrations", s.requireAdmin(s.handleSaveCodexIntegrations))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/sms/balance", s.requireAdmin(s.handleTestCodexSMSBalance))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/jobs/{id}/upload", s.requireAdmin(s.handleUploadCodexJob))
	mux.HandleFunc("POST /admin/api/v1/codex-tools/upload-stored", s.requireAdmin(s.handleUploadStoredCodexAccounts))
	mux.HandleFunc("GET /admin/api/v1/gpt-2fa/accounts", s.requireAdmin(s.handleListGPTVaultAccounts))
	mux.HandleFunc("POST /admin/api/v1/gpt-2fa/accounts", s.requireAdmin(s.handleUpsertGPTVaultAccounts))
	mux.HandleFunc("GET /admin/api/v1/gpt-2fa/accounts/{id}/secret", s.requireAdmin(s.handleGetGPTVaultSecret))
	mux.HandleFunc("DELETE /admin/api/v1/gpt-2fa/accounts/{id}", s.requireAdmin(s.handleDeleteGPTVaultAccount))
	mux.HandleFunc("POST /admin/api/v1/gpt-2fa/accounts/{id}/rotate", s.requireAdmin(s.handleRotateGPTVaultAccount))
	mux.HandleFunc("POST /admin/api/v1/gpt-2fa/accounts/{id}/extract", s.requireAdmin(s.handleExtractGPTVaultAccount))
	mux.HandleFunc("GET /admin/api/v1/codex-desktop/accounts", s.requireAdmin(s.handleListCodexDesktopAccounts))
	mux.HandleFunc("POST /admin/api/v1/codex-desktop/switch", s.requireAdmin(s.handleSwitchCodexDesktop))
	mux.HandleFunc("GET /admin/api/v1/accounts/{id}/codex-status", s.requireAdmin(s.handleCodexAccountStatus))
	mux.HandleFunc("POST /admin/api/v1/accounts/{id}/codex-status/reset", s.requireAdmin(s.handleResetCodexQuota))
	mux.HandleFunc("POST /admin/api/v1/accounts/codex/login", s.requireAdmin(s.handleStartCodexDesktopOAuth))
	mux.HandleFunc("POST /admin/api/v1/accounts/codex/confirm", s.requireAdmin(s.handleConfirmCodexDesktopOAuth))
	mux.HandleFunc("GET /admin/api/v1/proxies", s.requireAdmin(s.handleListSub2Proxies))
	mux.HandleFunc("POST /admin/api/v1/proxies", s.requireAdmin(s.handleCreateProxy))
	mux.HandleFunc("GET /admin/api/v1/proxies/core-status", s.requireAdmin(s.handleProxyCoreStatus))
	mux.HandleFunc("POST /admin/api/v1/proxies/parse-preview", s.requireAdmin(s.handleParseProxyPreview))
	mux.HandleFunc("POST /admin/api/v1/proxies/batch-create", s.requireAdmin(s.handleSub2BatchCreateProxies))
	mux.HandleFunc("POST /admin/api/v1/proxies/batch-delete", s.requireAdmin(s.handleSub2BatchDeleteProxies))
	mux.HandleFunc("POST /admin/api/v1/proxies/direct-check", s.requireAdmin(s.handleSub2DirectIPQualityCheck))
	mux.HandleFunc("POST /admin/api/v1/proxies/data/export", s.requireAdmin(s.handleSub2ExportProxies))
	mux.HandleFunc("POST /admin/api/v1/proxies/data/import", s.requireAdmin(s.handleSub2ImportProxies))
	mux.HandleFunc("PUT /admin/api/v1/proxies/{id}", s.requireAdmin(s.handleUpdateProxy))
	mux.HandleFunc("DELETE /admin/api/v1/proxies/{id}", s.requireAdmin(s.handleDeleteProxy))
	mux.HandleFunc("POST /admin/api/v1/proxies/{id}/test", s.requireAdmin(s.handleSub2TestProxy))
	mux.HandleFunc("POST /admin/api/v1/proxies/{id}/quality-check", s.requireAdmin(s.handleSub2CheckProxyQuality))
	mux.HandleFunc("POST /admin/api/v1/proxies/{id}/resolve-entry-ip", s.requireAdmin(s.handleResolveProxyEntryIP))
	mux.HandleFunc("GET /admin/api/v1/proxies/{id}/accounts", s.requireAdmin(s.handleSub2ProxyAccounts))
	mux.HandleFunc("GET /admin/api/v1/proxy-subscriptions", s.requireAdmin(s.handleListProxySubscriptions))
	mux.HandleFunc("POST /admin/api/v1/proxy-subscriptions", s.requireAdmin(s.handleCreateProxySubscription))
	mux.HandleFunc("POST /admin/api/v1/proxy-subscriptions/{id}/sync", s.requireAdmin(s.handleSyncProxySubscription))
	mux.HandleFunc("DELETE /admin/api/v1/proxy-subscriptions/{id}", s.requireAdmin(s.handleDeleteProxySubscription))
	mux.HandleFunc("GET /admin/api/v1/stats/{section}", s.requireAdmin(s.handleAdminStats))
	mux.HandleFunc("GET /admin/api/v1/logs", s.requireAdmin(s.handleAdminLogs))
	mux.HandleFunc("GET /admin/api/v1/logs/{id}", s.requireAdmin(s.handleAdminLogDetail))
	mux.HandleFunc("GET /admin/api/v1/reconciliation", s.requireSuperAdmin(s.handlePendingReconciliation))
	mux.HandleFunc("POST /admin/api/v1/reconciliation/{id}", s.requireSuperAdmin(s.handleReconcile))

	mux.HandleFunc("GET /v1/models", s.handleModels)
	mux.HandleFunc("GET /models", s.handleModels)
	mux.HandleFunc("GET /v1/usage", s.handleAPIKeyUsage)
	mux.HandleFunc("GET /usage", s.handleAPIKeyUsage)
	mux.HandleFunc("POST /v1/chat/completions", s.handleProxy("/v1/chat/completions"))
	mux.HandleFunc("POST /chat/completions", s.handleProxy("/v1/chat/completions"))
	mux.HandleFunc("POST /v1/responses", s.handleProxy("/v1/responses"))
	mux.HandleFunc("POST /responses", s.handleProxy("/v1/responses"))
	mux.HandleFunc("POST /v1/messages", s.handleProxy("/v1/messages"))
	mux.HandleFunc("POST /messages", s.handleProxy("/v1/messages"))

	if s.console != nil {
		mux.Handle("GET /{$}", s.console)
		mux.Handle("GET /assets/", s.console)
		mux.Handle("GET /favicon.svg", s.console)
		mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	}
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, errType, code, message string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]string{
			"message": message,
			"type":    errType,
			"code":    code,
		},
	})
}

func writeInsufficientBalance(w http.ResponseWriter) {
	writeAPIError(w, http.StatusTooManyRequests, "rate_limit_error", "rate_limit_exceeded", "Too Many Requests")
}

func decodeJSON(r *http.Request, maxBytes int64, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBytes))
	dec.UseNumber()
	return dec.Decode(dst)
}

func extractBearer(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func extractProxyKey(r *http.Request) string {
	if k := extractBearer(r); k != "" {
		return k
	}
	return strings.TrimSpace(r.Header.Get("X-Api-Key"))
}

func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := extractBearer(r)
		u, err := s.store.LookupSession(r.Context(), token)
		if err != nil {
			writeAPIError(w, http.StatusUnauthorized, "authentication_error", "unauthorized", "Unauthorized")
			return
		}
		ctx := context.WithValue(r.Context(), ctxUserKey, u)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireSession(func(w http.ResponseWriter, r *http.Request) {
		u := currentUser(r)
		if u.Role != "ADMIN" && u.Role != "SUPER_ADMIN" {
			writeAPIError(w, http.StatusForbidden, "permission_error", "forbidden", "Admin role required")
			return
		}
		next(w, r)
	})
}

func currentUser(r *http.Request) User {
	u, _ := r.Context().Value(ctxUserKey).(User)
	return u
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "DOWN"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "UP"})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Code     string `json:"code"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "bad_request", "Invalid JSON body")
		return
	}
	u, token, err := s.store.AuthenticateUser(r.Context(), strings.TrimSpace(req.Username), req.Password, strings.TrimSpace(req.Code))
	if errors.Is(err, ErrUnauthorized) {
		writeAPIError(w, http.StatusUnauthorized, "authentication_error", "invalid_credentials", "Invalid credentials")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Login failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       u.ID,
		"token":    token,
		"username": u.Username,
		"role":     u.Role,
	})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                  u.ID,
		"username":            u.Username,
		"role":                u.Role,
		"balance_micro":       u.BalanceMicro,
		"reconciliation":      u.Role == "SUPER_ADMIN",
		"portal_mfa":          true,
		"subscription_pools":  u.Role == "SUPER_ADMIN" || u.Role == "ADMIN",
		"browser_headless_only": isBrowserHeadlessForced(),
	})
}

func (s *Server) handleBalance(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"balance_micro": u.BalanceMicro,
	})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to list users")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req userCredentials
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "bad_request", "Invalid JSON body")
		return
	}
	username := strings.TrimSpace(req.Username)
	if problem := validateUserCredentials(username, req.Password); problem != "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "bad_request", problem)
		return
	}
	u, err := s.store.CreateUser(r.Context(), username, req.Password, "USER")
	if errors.Is(err, ErrConflict) {
		writeAPIError(w, http.StatusConflict, "invalid_request_error", "user_exists", "Username already exists")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to create user")
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) handleAddCredit(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || userID <= 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_user_id", "Invalid user id")
		return
	}
	var req struct {
		USD json.Number `json:"usd"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "bad_request", "Invalid JSON body")
		return
	}
	deltaMicro, err := ParseUSDToMicro(req.USD.String())
	if err != nil || deltaMicro <= 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_amount", "usd must be a positive decimal up to 6 places")
		return
	}
	newBal, err := s.store.AddCredit(r.Context(), userID, deltaMicro, "admin credit")
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "invalid_request_error", "not_found", "User not found")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to add credit")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":            userID,
		"added_micro":   deltaMicro,
		"balance_micro": newBal,
	})
}

func (s *Server) handleUpdateUserRole(w http.ResponseWriter, r *http.Request) {
	userID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || userID <= 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_user_id", "Invalid user id")
		return
	}
	var req struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "bad_request", "Invalid JSON body")
		return
	}
	role := strings.ToUpper(strings.TrimSpace(req.Role))
	if role != "USER" && role != "ADMIN" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_role", "role must be USER or ADMIN")
		return
	}
	if role == "USER" && currentUser(r).Role != "SUPER_ADMIN" {
		writeAPIError(w, http.StatusForbidden, "permission_error", "forbidden", "Super administrator role required")
		return
	}
	u, err := s.store.UpdateUserRole(r.Context(), userID, role)
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "invalid_request_error", "not_found", "User not found")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to update role")
		return
	}
	writeJSON(w, http.StatusOK, u)
}

func (s *Server) handleCreateCustomChannel(w http.ResponseWriter, r *http.Request) {
	var req customChannelInput
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid JSON body")
		return
	}
	if err := validateCustomChannel(&req, true); err != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", err.Error())
		return
	}
	var expected *int64
	if r.URL.Query().Has("version") {
		version, err := strconv.ParseInt(r.URL.Query().Get("version"), 10, 64)
		if err != nil || version < 0 {
			writeAPIError(w, 400, "invalid_request_error", "invalid_version", "Invalid config version")
			return
		}
		expected = &version
	}
	ch, version, err := s.store.CreateChannel(r.Context(), req.Name, req.Protocol, req.BaseURL, req.APIKey, req.VirtualModel, req.UpstreamModel, expected, req.Enabled == nil || *req.Enabled)
	if errors.Is(err, ErrConflict) {
		writeJSON(w, 409, map[string]string{"message": "配置冲突，请刷新后重试。"})
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Failed to create channel")
		return
	}
	if expected != nil {
		writeJSON(w, 200, map[string]int64{"version": version})
		return
	}
	writeJSON(w, http.StatusCreated, ch)
}

func (s *Server) handleListChannels(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var version int64
	if err := s.store.pool.QueryRow(ctx, `SELECT version FROM config_revision WHERE singleton`).Scan(&version); err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Failed to read config version")
		return
	}
	list, err := s.store.ListChannels(ctx)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Failed to list channels")
		return
	}
	data := make([]map[string]any, 0, len(list))
	for _, channel := range list {
		if channel.poolGroupID != nil {
			continue
		}
		data = append(data, map[string]any{"id": channel.ID, "name": channel.Name, "protocol": publicProtocol(channel.Protocol), "baseUrl": channel.BaseURL,
			"enabled": channel.Enabled, "hasCredential": true, "virtualModel": channel.VirtualModel, "upstreamModel": channel.UpstreamModel, "passthrough": channel.Protocol != "gemini", "apiKeyInQuery": false,
			"priority": 100, "weight": 100, "maxInflight": defaultChannelMaxInFlight, "timeoutMs": 120000})
	}
	writeJSON(w, 200, map[string]any{"data": data, "version": version})

}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.store.ListGroups(r.Context(), currentUser(r).ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to list groups")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": groups})
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	keys, err := s.store.ListAPIKeys(r.Context(), u.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to list keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": keys})
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	var req struct {
		Name    string `json:"name"`
		GroupID *int64 `json:"groupId"`
	}
	if err := decodeJSON(r, maxAdminBodyBytes, &req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "bad_request", "Invalid JSON body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || req.GroupID == nil || *req.GroupID < 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "bad_request", "valid name and groupId >= 0 required")
		return
	}
	models, err := s.store.ListModels(r.Context(), *req.GroupID)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Failed to list models")
		return
	}
	info, rawKey, err := s.store.CreateAPIKey(r.Context(), u.ID, *req.GroupID, name)
	if errors.Is(err, ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "invalid_request_error", "group_not_found", "Group not found")
		return
	}
	if errors.Is(err, ErrKeyIssuanceDisabled) {
		writeAPIError(w, http.StatusForbidden, "permission_error", "key_issuance_disabled", "Key permissions require review")
		return
	}
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to create key")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":        info.ID,
		"name":      info.Name,
		"groupId":   info.GroupID,
		"prefix":    info.KeyPrefix,
		"apiKey":    rawKey,
		"models":    models,
		"createdAt": info.CreatedAt,
	})
}

func (s *Server) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	keyID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || keyID <= 0 {
		writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_key_id", "Invalid key id")
		return
	}
	if err := s.store.RevokeAPIKey(r.Context(), u.ID, keyID); errors.Is(err, ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "invalid_request_error", "not_found", "Key not found")
		return
	} else if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to revoke key")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"deleted": keyID})
}

func (s *Server) handleProxy(endpoint string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		keyID, userID, groupID, err := s.store.LookupAPIKey(r.Context(), extractProxyKey(r))
		if err != nil {
			writeAPIError(w, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "Invalid API key")
			return
		}

		body, err := io.ReadAll(io.LimitReader(r.Body, maxProxyBodyBytes+1))
		if err != nil || int64(len(body)) > maxProxyBodyBytes {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "body_too_large", "Request body too large or unreadable")
			return
		}

		virtualModel, maxOutput, isStream, rawMap, err := ParseProxyRequest(body)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "bad_request", err.Error())
			return
		}
		if virtualModel == "" {
			writeAPIError(w, http.StatusBadRequest, "invalid_request_error", "missing_model", "model is required")
			return
		}

		candidates, err := s.store.channelCandidates(r.Context(), endpoint, virtualModel, groupID)
		if errors.Is(err, ErrNotPriced) {
			writeAPIError(w, 503, "server_error", "model_not_priced", "模型暂无美元定价")
			return
		}
		if errors.Is(err, ErrNotFound) {
			writeAPIError(w, http.StatusNotFound, "invalid_request_error", "model_not_found", "No channel configured for model")
			return
		}
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Channel lookup failed")
			return
		}

		var geminiBody []byte
		var convertErr error
		eligible := candidates[:0]
		for _, candidate := range candidates {
			if candidate.Protocol == "gemini" {
				if isStream {
					continue
				}
				if geminiBody == nil && convertErr == nil {
					geminiBody, convertErr = geminiMessagesRequest(rawMap)
				}
				if convertErr != nil {
					continue
				}
			}
			eligible = append(eligible, candidate)
		}
		if len(eligible) == 0 {
			if convertErr != nil {
				writeAPIError(w, 400, "invalid_request_error", "unsupported_request", convertErr.Error())
				return
			}
			writeAPIError(w, 501, "invalid_request_error", "streaming_not_supported", "Streaming is not supported for this Gemini route")
			return
		}
		candidates = eligible
		var ch Channel
		var connection subscriptionCredential
		var selectedAccountID int64
		var affinityKey [32]byte
		var upstreamKey string
		if groupID != 0 {
			ch = candidates[0]
			if ch.Protocol == codexProtocol && (hasNonNull(rawMap["conversation"]) || hasNonNull(rawMap["previous_response_id"])) {
				writeAPIError(w, 400, "invalid_request_error", "invalid_context", "Send full conversation context in input")
				return
			}
			if ch.Protocol == workBuddyProtocol || ch.Protocol == codexProtocol {
				affinityKey = workSessionKey(keyID, ch.ID, r.Header, rawMap)
			}
			var release func()
			connection, selectedAccountID, release, err = s.subscriptionConnection(r.Context(), groupID, ch, s.workSessions.preferred(affinityKey, time.Now()))
			if err != nil {
				writeAPIError(w, 503, "server_error", "upstream_unavailable", "No subscription account available")
				return
			}
			defer release()
		} else {
			var release func()
			var ok bool
			ch, release, ok = s.leases.acquire(candidates)
			if !ok {
				writeAPIError(w, 503, "server_error", "upstream_unavailable", "No upstream slot available")
				return
			}
			defer release()
			upstreamKey, err = s.store.DecryptSecret(ch.nonce, ch.ciphertext)
			if err != nil {
				writeAPIError(w, 500, "server_error", "internal_error", "Channel credential unavailable")
				return
			}
		}
		isFreeProtocol := isFreeUnpricedProtocol(ch.Protocol)
		var pricing Pricing
		var reserveMicro int64
		if isFreeProtocol {
			pricing = Pricing{Model: ch.UpstreamModel, source: "FREE"}
			reserveMicro = 0
		} else {
			pricing, err = s.store.GetPricingForChannel(ch.Protocol, ch.UpstreamModel)
			if err != nil {
				writeAPIError(w, 503, "server_error", "model_not_priced", "模型暂无美元定价")
				return
			}
			reserveMicro, err = EstimateReserveMicro(pricing, len(body), maxOutput)
			if err != nil {
				writeAPIError(w, http.StatusInternalServerError, "server_error", "pricing_error", "Failed to estimate cost")
				return
			}
		}

		reqID, err := NewRequestID()
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "server_error", "internal_error", "Failed to generate request id")
			return
		}

		w.Header().Set("X-Request-Id", reqID)
		var subscriptionAccountID *int64
		if selectedAccountID != 0 {
			subscriptionAccountID = &selectedAccountID
		}
		if err := s.store.Reserve(r.Context(), ReserveParams{
			RequestID:             reqID,
			UserID:                userID,
			APIKeyID:              keyID,
			ChannelID:             ch.ID,
			Endpoint:              endpoint,
			VirtualModel:          virtualModel,
			UpstreamModel:         ch.UpstreamModel,
			ReserveMicro:          reserveMicro,
			Stream:                &isStream,
			SubscriptionAccountID: subscriptionAccountID,
		}); errors.Is(err, ErrInsufficientBalance) {
			writeInsufficientBalance(w)
			return
		} else if err != nil {
			if !errors.Is(err, ErrConflict) {
				s.persistReview(reqID, reviewEntry{UnsentUserID: userID, Observation: reviewObservation{Reason: "reserve_failed_before_upstream", Status: 500}}, false)
			}
			writeAPIError(w, http.StatusInternalServerError, "server_error", "billing_error", "Failed to reserve balance")
			return
		}

		flagReview := func(o reviewObservation) {
			elapsed := time.Since(started).Milliseconds()
			o.ElapsedMillis = &elapsed
			s.persistReview(reqID, reviewEntry{Observation: o}, false)
		}

		upstreamID := ""
		settleBg := func(p SettleParams) bool {
			elapsed := time.Since(started).Milliseconds()
			p.ElapsedMillis = &elapsed
			o := reviewObservation{Reason: "settlement_failed", Status: p.HTTPStatus, UpstreamID: upstreamID, ElapsedMillis: p.ElapsedMillis}
			entry := reviewEntry{Observation: o}
			if p.RefundOnly {
				entry.UnsentUserID = p.UserID
				entry.Observation.Reason = "pre_upstream_refund_failed"
			} else {
				entry.Observation.Cost = &p.CostMicro
				entry.Observation.Usage = TokenUsage{InputTokens: p.InputTokens, OutputTokens: p.OutputTokens, CacheReadTokens: p.CacheReadTokens, CacheWriteTokens: p.CacheWriteTokens}
			}
			staged := s.stageReview(reqID, entry)
			bgCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var err error
			for range 3 {
				if _, _, err = s.store.Settle(bgCtx, p); err == nil {
					if staged {
						s.clearReview(reqID)
					}
					return true
				}
				if bgCtx.Err() != nil || errors.Is(err, ErrConflict) {
					break
				}
				time.Sleep(75 * time.Millisecond)
			}
			log.Printf("settlement failed for request %s (%T)", p.RequestID, err)
			s.persistReview(reqID, entry, staged)
			return false
		}

		var upstreamURL string
		var subscriptionHeaders http.Header
		if isSubscriptionProtocol(ch.Protocol) {
			upstreamURL, subscriptionHeaders = connection.apply(ch.Protocol, r.Header)
		} else if ch.Protocol == "gemini" {
			upstreamURL, err = geminiUpstreamURL(ch.BaseURL, ch.UpstreamModel)
		} else {
			upstreamURL, err = BuildUpstreamURL(ch.BaseURL, endpoint)
		}
		if err != nil {
			settleBg(SettleParams{RequestID: reqID, UserID: userID, RefundOnly: true, HTTPStatus: http.StatusBadGateway})
			writeAPIError(w, http.StatusBadGateway, "upstream_error", "invalid_upstream_url", "Invalid upstream URL")
			return
		}
		upstreamStreams := isStream || isSubscriptionProtocol(ch.Protocol)
		if upstreamStreams && endpoint == "/v1/chat/completions" {
			var options map[string]json.RawMessage
			_ = json.Unmarshal(rawMap["stream_options"], &options)
			if options == nil {
				options = make(map[string]json.RawMessage)
			}
			options["include_usage"] = json.RawMessage("true")
			rawMap["stream_options"], _ = json.Marshal(options)
		}
		var rewrittenBody []byte
		if isSubscriptionProtocol(ch.Protocol) {
			rewrittenBody, err = rewriteSubscriptionRequest(ch.Protocol, rawMap, ch.UpstreamModel)
		} else if ch.Protocol == "gemini" {
			rewrittenBody = geminiBody
		} else {
			rewrittenBody, err = RewriteModel(rawMap, ch.UpstreamModel)
		}
		if err != nil {
			settleBg(SettleParams{RequestID: reqID, UserID: userID, RefundOnly: true, HTTPStatus: http.StatusInternalServerError})
			writeAPIError(w, http.StatusInternalServerError, "server_error", "rewrite_error", "Failed to rewrite request")
			return
		}

		upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamURL, bytes.NewReader(rewrittenBody))
		if err != nil {
			settleBg(SettleParams{RequestID: reqID, UserID: userID, RefundOnly: true, HTTPStatus: http.StatusBadGateway})
			writeAPIError(w, http.StatusBadGateway, "upstream_error", "upstream_request_error", "Failed to build upstream request")
			return
		}
		if subscriptionHeaders != nil {
			upReq.Header = subscriptionHeaders
		} else {
			upReq.Header = BuildUpstreamHeaders(r.Header, ch.Protocol, endpoint, upstreamKey)
		}
		if upstreamStreams {
			upReq.Header.Set("Accept", "text/event-stream, application/json")
		}

		upstreamClient := s.client
		if selectedAccountID != 0 {
			if accProxyID := s.lookupAccountProxyID(r.Context(), selectedAccountID); accProxyID != nil && *accProxyID > 0 {
				if proxiedClient, pErr := s.pooledHTTPClientForProxyID(r.Context(), accProxyID); pErr == nil && proxiedClient != nil {
					upstreamClient = proxiedClient
				} else if pErr != nil {
					settleBg(SettleParams{RequestID: reqID, UserID: userID, RefundOnly: true, HTTPStatus: http.StatusBadGateway})
					writeAPIError(w, http.StatusBadGateway, "upstream_error", "proxy_unavailable", "账号绑定出站代理不可用: "+pErr.Error())
					return
				}
			}
		}

		resp, err := upstreamClient.Do(upReq)
		if err != nil {
			if isFreeProtocol {
				settleBg(SettleParams{RequestID: reqID, UserID: userID, RefundOnly: true, HTTPStatus: http.StatusBadGateway})
			} else {
				flagReview(reviewObservation{Reason: "upstream_transport_error", Status: 502})
			}
			writeAPIError(w, http.StatusBadGateway, "upstream_error", "upstream_unavailable", "Upstream request failed")
			return
		}
		defer resp.Body.Close()
		if selectedAccountID != 0 && ch.Protocol == codexProtocol {
			s.captureCodexRateLimitHeaders(selectedAccountID, resp.Header)
		}
		if selectedAccountID != 0 && (resp.StatusCode == 429 || resp.StatusCode == 402) {
			cooldownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			if err := s.store.recordSubscriptionCooldown(cooldownCtx, selectedAccountID, ch, resp); err != nil {
				log.Printf("record account cooldown for request %s (%T)", reqID, err)
			}
			cancel()
		}
		for _, name := range []string{"Request-Id", "X-Request-Id", "X-Goog-Request-Id"} {
			if id := strings.TrimSpace(resp.Header.Get(name)); len(id) > 0 && len(id) <= 256 {
				upstreamID = id
				break
			}
		}
		pending := func(reason string, status int, usage TokenUsage) {
			if isFreeProtocol {
				settleBg(SettleParams{
					RequestID: reqID, UserID: userID, RefundOnly: true, HTTPStatus: status,
					InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens,
					CacheReadTokens: usage.CacheReadTokens, CacheWriteTokens: usage.CacheWriteTokens,
				})
				return
			}
			flagReview(reviewObservation{Reason: reason, UpstreamID: upstreamID, Status: status, Usage: usage})
		}
		settleUsage := func(usage TokenUsage, metered bool, status int, missingReason string) bool {
			allowUnmeteredFree := isFreeProtocol && status >= 200 && status < 300 && (missingReason == "stream_missing_final_usage" || missingReason == "missing_final_usage")
			if !metered && !allowUnmeteredFree {
				pending(missingReason, status, usage)
				return false
			}
			var cost int64
			if !isFreeProtocol {
				var err error
				cost, err = CalculateCostMicro(pricing, usage)
				if err != nil {
					pending("pricing_error", status, usage)
					return false
				}
			}
			settled := settleBg(SettleParams{
				RequestID: reqID, UserID: userID, HTTPStatus: status, CostMicro: cost,
				InputTokens: usage.InputTokens, OutputTokens: usage.OutputTokens,
				CacheReadTokens: usage.CacheReadTokens, CacheWriteTokens: usage.CacheWriteTokens,
			})
			if settled && status >= 200 && status < 300 {
				s.workSessions.remember(affinityKey, selectedAccountID, time.Now())
			}
			return settled
		}
		responseHeaders := func(defaultContentType string) {
			for _, h := range downstreamHeaderAllowlist {
				if strings.EqualFold(h, "X-Request-Id") {
					continue
				}
				for _, value := range resp.Header.Values(h) {
					w.Header().Add(h, value)
				}
			}
			if w.Header().Get("Content-Type") == "" {
				w.Header().Set("Content-Type", defaultContentType)
			}
		}
		success := resp.StatusCode >= 200 && resp.StatusCode < 300
		if upstreamStreams && success {
			mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
			if mediaType != "text/event-stream" {
				pending("invalid_stream", resp.StatusCode, TokenUsage{})
				writeAPIError(w, http.StatusBadGateway, "upstream_error", "invalid_stream", "Upstream did not return an event stream")
				return
			}
			if !isStream {
				result, usage, metered, collectErr := collectSubscriptionResponse(resp.Body, ch.Protocol, endpoint, virtualModel)
				if collectErr != nil {
					if isFreeProtocol {
						pending("invalid_response", 502, usage)
					} else {
						settleUsage(usage, metered, resp.StatusCode, "stream_missing_final_usage")
					}
					writeAPIError(w, 502, "upstream_error", "invalid_response", "Invalid subscription response")
					return
				}
				finalized := settleUsage(usage, metered, resp.StatusCode, "stream_missing_final_usage")
				if !finalized {
					writeAPIError(w, 503, "server_error", "billing_error", "Unable to settle request")
					return
				}
				responseHeaders("application/json")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(resp.StatusCode)
				_, _ = w.Write(result)
				return
			}
			responseHeaders("text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.WriteHeader(resp.StatusCode)
			sawTerminal := false
			usage, metered, streamErr := relaySSEObserved(w, resp.Body, endpoint, func(event []byte) {
				if terminalStreamEvent(endpoint, event) {
					sawTerminal = true
				}
			})
			reason := "stream_missing_final_usage"
			if streamErr != nil {
				reason = "stream_interrupted"
			} else if isFreeProtocol && !metered && !sawTerminal {
				reason = "stream_unterminated"
			}
			settleUsage(usage, metered, resp.StatusCode, reason)
			return
		}
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxRespBodyBytes+1))
		if err != nil || len(respBody) > maxRespBodyBytes {
			pending("upstream_read_error", resp.StatusCode, TokenUsage{})
			writeAPIError(w, http.StatusBadGateway, "upstream_error", "upstream_read_error", "Failed to read upstream response")
			return
		}
		if success {
			usage, metered := eventUsage(endpoint, respBody)
			if ch.Protocol == "gemini" {
				respBody, usage, metered, err = geminiMessagesResponse(respBody, virtualModel, reqID)
				if err != nil {
					settleUsage(usage, metered, resp.StatusCode, "invalid_gemini_response")
					writeAPIError(w, 502, "upstream_error", "invalid_response", "Invalid Gemini response")
					return
				}
			}
			if !settleUsage(usage, metered, resp.StatusCode, "missing_final_usage") {
				writeAPIError(w, http.StatusServiceUnavailable, "server_error", "billing_error", "Unable to settle request")
				return
			}
		} else {
			pending("upstream_http_error", resp.StatusCode, TokenUsage{})
		}
		responseHeaders("application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(respBody)
	}
}
