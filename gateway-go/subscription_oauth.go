package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const codexCallbackURL = "http://localhost:1455/auth/callback"
const codexAuthorizeURL = "https://auth.openai.com/oauth/authorize"
const codexTokenURL = "https://auth.openai.com/oauth/token"

var errOAuthIncomplete = errors.New("upstream authorization pending")

type subscriptionAuthorization struct {
	mu      sync.Mutex
	pending map[string]pendingSubscriptionAuthorization
}

type pendingSubscriptionAuthorization struct {
	groupID, ownerID                         int64
	provider, verifier, realm, upstreamState string
	expires                                  time.Time
	inUse                                    bool
}

func (s *subscriptionAuthorization) add(state string, entry pendingSubscriptionAuthorization) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pending == nil {
		s.pending = make(map[string]pendingSubscriptionAuthorization)
	}
	for key, old := range s.pending {
		if !old.expires.After(time.Now()) {
			delete(s.pending, key)
		}
	}
	if len(s.pending) >= 256 {
		return false
	}
	s.pending[state] = entry
	return true
}

func (s *subscriptionAuthorization) acquire(state string, groupID, ownerID int64) (pendingSubscriptionAuthorization, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.pending[state]
	if !ok || entry.inUse || entry.groupID != groupID || entry.ownerID != ownerID || !time.Now().Before(entry.expires) {
		return pendingSubscriptionAuthorization{}, false
	}
	entry.inUse = true
	s.pending[state] = entry
	return entry, true
}

func (s *subscriptionAuthorization) finish(state string, retry bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.pending[state]
	if retry && ok {
		entry.inUse = false
		s.pending[state] = entry
	} else {
		delete(s.pending, state)
	}
}

func (s *Server) handleStartSubscriptionOAuth(w http.ResponseWriter, r *http.Request) {
	groupID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		Realm string `json:"realm"`
	}
	if err != nil || groupID <= 0 || decodeJSON(r, maxAdminBodyBytes, &req) != nil {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid authorization input")
		return
	}
	pending := pendingSubscriptionAuthorization{groupID: groupID, ownerID: currentUser(r).ID, expires: time.Now().Add(10 * time.Minute)}
	err = s.store.pool.QueryRow(r.Context(), `SELECT subscription_provider FROM groups WHERE id=$1 AND subscription_provider IS NOT NULL`, groupID).Scan(&pending.provider)
	if errors.Is(err, pgx.ErrNoRows) {
		writeAPIError(w, 404, "invalid_request_error", "not_found", "Subscription pool not found")
		return
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to read subscription pool")
		return
	}
	state, err := randomHex(32)
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to generate authorization state")
		return
	}
	var loginURL string
	if pending.provider == codexProtocol {
		pending.verifier, err = randomHex(32)
		if err != nil {
			writeAPIError(w, 500, "server_error", "internal_error", "Unable to generate authorization verifier")
			return
		}
		digest := sha256.Sum256([]byte(pending.verifier))
		params := url.Values{"client_id": {codexOAuthClient}, "response_type": {"code"}, "scope": {"openid profile email offline_access"},
			"redirect_uri": {codexCallbackURL}, "state": {state}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])},
			"id_token_add_organizations": {"true"}, "codex_cli_simplified_flow": {"true"}}
		loginURL = codexAuthorizeURL + "?" + params.Encode()
	} else {
		if req.Realm != "cn" && req.Realm != "global" {
			writeAPIError(w, 400, "invalid_request_error", "bad_request", "Choose a WorkBuddy realm")
			return
		}
		pending.realm = req.Realm
		var data struct {
			URL   string `json:"authUrl"`
			State string `json:"state"`
		}
		if err := s.workOAuth(r.Context(), pending.realm, http.MethodPost, "/v2/plugin/auth/state?platform=CLI", "", &data); err != nil {
			writeAPIError(w, 502, "upstream_error", "authorization_unavailable", "WorkBuddy authorization unavailable")
			return
		}
		uri, err := url.Parse(data.URL)
		if err != nil || uri.Scheme != "https" || uri.Hostname() == "" || uri.User != nil || data.State == "" {
			writeAPIError(w, 502, "upstream_error", "authorization_unavailable", "Invalid WorkBuddy authorization link")
			return
		}
		loginURL, pending.upstreamState = data.URL, data.State
	}
	if !s.subscriptionAuth.add(state, pending) {
		writeAPIError(w, 503, "server_error", "authorization_busy", "Too many pending authorizations")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]string{"url": loginURL, "state": state})
}

func (s *Server) handleConfirmSubscriptionOAuth(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		State    string `json:"state"`
		Callback string `json:"callback"`
	}
	if err != nil || id <= 0 || decodeJSON(r, maxAdminBodyBytes, &req) != nil || len(req.State) != 64 {
		writeAPIError(w, 400, "invalid_request_error", "bad_request", "Invalid authorization input")
		return
	}
	pending, ok := s.subscriptionAuth.acquire(req.State, id, currentUser(r).ID)
	if !ok {
		writeAPIError(w, 400, "invalid_request_error", "invalid_state", "Authorization state is invalid or expired")
		return
	}
	retry := false
	defer func() { s.subscriptionAuth.finish(req.State, retry) }()
	var credential subscriptionCredential
	if pending.provider == codexProtocol {
		code, err := codexCallbackCode(req.Callback, req.State)
		if err != nil {
			retry = true
			writeAPIError(w, 400, "invalid_request_error", "invalid_callback", "Invalid Codex callback")
			return
		}
		credential, err = s.finishCodexOAuth(r.Context(), code, pending.verifier)
		if err != nil {
			writeAPIError(w, 502, "upstream_error", "authorization_failed", "Codex authorization failed")
			return
		}
	} else {
		credential, err = s.finishWorkOAuth(r.Context(), pending)
		if errors.Is(err, errOAuthIncomplete) {
			retry = true
			writeAPIError(w, 409, "invalid_request_error", "authorization_incomplete", "Complete WorkBuddy authorization in the browser")
			return
		}
		if err != nil {
			retry = true
			writeAPIError(w, 502, "upstream_error", "authorization_failed", "WorkBuddy authorization failed")
			return
		}
	}
	if !credential.valid(pending.provider, time.Now()) {
		writeAPIError(w, 502, "upstream_error", "authorization_failed", "Invalid upstream credentials")
		return
	}
	tx, err := s.store.pool.Begin(r.Context())
	if err == nil {
		defer tx.Rollback(r.Context())
		err = s.store.attachSubscriptionAccount(r.Context(), tx, id, pending.provider, credential, true)
		if err == nil {
			err = tx.Commit(r.Context())
		}
	}
	if err != nil {
		writeAPIError(w, 500, "server_error", "internal_error", "Unable to save authorized account")
		return
	}
	writeJSON(w, 200, map[string]bool{"authorized": true})
}

func codexCallbackCode(callback, state string) (string, error) {
	uri, err := url.Parse(strings.TrimSpace(callback))
	if len(callback) > 8192 || err != nil || uri.Scheme != "http" || uri.Host != "localhost:1455" || uri.EscapedPath() != "/auth/callback" || uri.Fragment != "" || uri.User != nil {
		return "", ErrUnauthorized
	}
	values, err := url.ParseQuery(uri.RawQuery)
	if err != nil || len(values["state"]) != 1 || values.Get("state") != state || len(values["code"]) != 1 || values.Get("code") == "" || values.Has("error") {
		return "", ErrUnauthorized
	}
	return values.Get("code"), nil
}

func (s *Server) finishCodexOAuth(ctx context.Context, code, verifier string) (subscriptionCredential, error) {
	params := url.Values{"grant_type": {"authorization_code"}, "client_id": {codexOAuthClient}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {codexCallbackURL}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, codexTokenURL, strings.NewReader(params.Encode()))
	if err != nil {
		return subscriptionCredential{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	var token struct {
		Access    string `json:"access_token"`
		Refresh   string `json:"refresh_token"`
		IDToken   string `json:"id_token"`
		ExpiresIn int64  `json:"expires_in"`
	}
	if err := s.readOAuthJSON(req, &token); err != nil {
		return subscriptionCredential{}, err
	}
	if token.ExpiresIn <= 0 || token.ExpiresIn > 31*24*60*60 {
		return subscriptionCredential{}, ErrUnauthorized
	}
	accessClaims := parseCodexJWTClaims(token.Access)
	idClaims := parseCodexJWTClaims(token.IDToken)
	id := firstNonEmpty(accessClaims.AccountID, idClaims.AccountID)
	userID := firstNonEmpty(idClaims.UserID, accessClaims.UserID)
	email := firstNonEmpty(idClaims.Email, accessClaims.Email)
	return subscriptionCredential{
		AccessToken:  token.Access,
		RefreshToken: token.Refresh,
		IDToken:      token.IDToken,
		Email:        email,
		ClientID:     codexOAuthClient,
		AccountID:    id,
		UserID:       userID,
		ExpiresAt:    time.Now().Unix() + token.ExpiresIn,
	}, nil
}

// Identity metadata comes from the token returned by the TLS-protected exchange.
func codexClaimAccount(token string) string {
	fragments := strings.Split(token, ".")
	if len(fragments) != 3 {
		return ""
	}
	data, err := base64.RawURLEncoding.DecodeString(fragments[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Auth struct {
			Account string `json:"chatgpt_account_id"`
		} `json:"https://api.openai.com/auth"`
	}
	if json.Unmarshal(data, &claims) != nil {
		return ""
	}
	return claims.Auth.Account
}

func (s *Server) finishWorkOAuth(ctx context.Context, pending pendingSubscriptionAuthorization) (subscriptionCredential, error) {
	query := "?" + url.Values{"state": {pending.upstreamState}}.Encode()
	var token struct {
		Access    string `json:"accessToken"`
		Refresh   string `json:"refreshToken"`
		Domain    string `json:"domain"`
		ExpiresIn int64  `json:"expiresIn"`
	}
	if err := s.workOAuth(ctx, pending.realm, http.MethodGet, "/v2/plugin/auth/token"+query, "", &token); err != nil {
		return subscriptionCredential{}, err
	}
	if token.Access == "" {
		return subscriptionCredential{}, errOAuthIncomplete
	}
	if token.ExpiresIn <= 0 || token.ExpiresIn > 31*24*60*60 {
		return subscriptionCredential{}, ErrUnauthorized
	}
	var profile struct {
		UID        string `json:"uid"`
		Enterprise string `json:"enterpriseId"`
	}
	if err := s.workOAuth(ctx, pending.realm, http.MethodGet, "/v2/plugin/login/account"+query, token.Access, &profile); err != nil {
		return subscriptionCredential{}, err
	}
	return subscriptionCredential{AccessToken: token.Access, RefreshToken: token.Refresh, Realm: pending.realm, UID: profile.UID, Domain: token.Domain, EnterpriseID: profile.Enterprise, ExpiresAt: time.Now().Unix() + token.ExpiresIn}, nil
}

func (s *Server) workOAuth(ctx context.Context, realm, method, path, access string, output any) error {
	credential := subscriptionCredential{Realm: realm, AccessToken: access}
	base, h := credential.apply(workBuddyProtocol, nil)
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("{}")
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(base, "/v2/chat/completions")+path, body)
	if err != nil {
		return err
	}
	if access == "" {
		h.Del("Authorization")
	}
	req.Header = h
	var envelope struct {
		Code *int            `json:"code"`
		Data json.RawMessage `json:"data"`
	}
	if err := s.readOAuthJSON(req, &envelope); err != nil {
		return err
	}
	if envelope.Code != nil && *envelope.Code != 0 {
		if strings.HasPrefix(path, "/v2/plugin/auth/token?") {
			return errOAuthIncomplete
		}
		return ErrUnauthorized
	}
	return json.Unmarshal(envelope.Data, output)
}

func (s *Server) readOAuthJSON(req *http.Request, output any) error {
	ctx, cancel := context.WithTimeout(req.Context(), 12*time.Second)
	defer cancel()
	resp, err := s.client.Do(req.WithContext(ctx))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return ErrUnauthorized
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return ErrUnauthorized
	}
	return json.Unmarshal(data, output)
}
