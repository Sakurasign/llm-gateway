package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Concurrent requests share the refresh result for this account. Refreshes get
// an independent timeout so one client's cancellation doesn't interrupt others.
func (s *Server) refreshSubscription(ctx context.Context, accountID int64, protocol string) (subscriptionCredential, error) {
	ch := s.subscriptionRefresh.DoChan(strconv.FormatInt(accountID, 10), func() (any, error) {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
		defer cancel()
		var nonce, encrypted []byte
		var identity string
		var format int
		var proxyID *int64
		if err := s.store.pool.QueryRow(refreshCtx, `SELECT credential_nonce,credential_ciphertext,identity,credential_format,proxy_id FROM subscription_accounts WHERE id=$1 AND provider=$2`, accountID, protocol).Scan(&nonce, &encrypted, &identity, &format, &proxyID); err != nil {
			return nil, err
		}
		credential, err := s.store.openSubscriptionCredential(protocol, identity, format, nonce, encrypted)
		if err != nil {
			return nil, err
		}
		if credential.valid(protocol, time.Now()) {
			return credential, nil
		}
		if credential.RefreshToken == "" {
			return nil, ErrUnauthorized
		}
		updated, err := s.exchangeSubscriptionRefreshWithProxy(refreshCtx, protocol, credential, proxyID)
		if err != nil {
			return nil, err
		}
		newNonce, newCipher, err := s.store.sealSubscriptionCredential(protocol, updated)
		if err != nil {
			return nil, err
		}
		tag, err := s.store.pool.Exec(refreshCtx, `UPDATE subscription_accounts SET credential_nonce=$2,credential_ciphertext=$3,expires_at=$4,credential_format=1
 WHERE id=$1 AND credential_nonce=$5`, accountID, newNonce, newCipher, time.Unix(updated.ExpiresAt, 0), nonce)
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 0 {
			return nil, ErrConflict
		}
		return updated, nil
	})
	select {
	case <-ctx.Done():
		return subscriptionCredential{}, ctx.Err()
	case result := <-ch:
		if result.Err != nil {
			return subscriptionCredential{}, result.Err
		}
		return result.Val.(subscriptionCredential), nil
	}
}

type subscriptionTokenResponse struct {
	Access    string
	Refresh   string
	Domain    string
	ExpiresIn int64
}

const codexOAuthClient = "app_EMoamEEZ73f0CkXaXp7hrann"

func (s *Server) exchangeSubscriptionRefresh(ctx context.Context, protocol string, credential subscriptionCredential) (subscriptionCredential, error) {
	return s.exchangeSubscriptionRefreshWithProxy(ctx, protocol, credential, nil)
}

func (s *Server) exchangeSubscriptionRefreshWithProxy(ctx context.Context, protocol string, credential subscriptionCredential, proxyID *int64) (subscriptionCredential, error) {
	var request *http.Request
	var err error
	if protocol == codexProtocol {
		clientID := credential.ClientID
		if clientID == "" {
			clientID = codexOAuthClient
		}
		data := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {credential.RefreshToken}, "client_id": {clientID}, "scope": {"openid profile email"}}
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, codexTokenURL, strings.NewReader(data.Encode()))
		if err == nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	} else {
		modelURL, headers := credential.apply(protocol, nil)
		refreshURL := strings.TrimSuffix(modelURL, "/v2/chat/completions") + "/v2/plugin/auth/token/refresh"
		request, err = http.NewRequestWithContext(ctx, http.MethodPost, refreshURL, nil)
		if err == nil {
			headers.Del("Authorization")
			headers.Del("X-Device-Token")
			headers.Set("X-Refresh-Token", credential.RefreshToken)
			headers.Set("X-Auth-Refresh-Source", "plugin")
			request.Header = headers
		}
	}
	if err != nil {
		return credential, err
	}
	httpClient := s.client
	if proxyID != nil && *proxyID > 0 {
		if pc, pErr := s.pooledHTTPClientForProxyID(ctx, proxyID); pErr == nil && pc != nil {
			httpClient = pc
		}
	}
	resp, err := httpClient.Do(request)
	if err != nil {
		return credential, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return credential, ErrUnauthorized
	}
	backup, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil || len(backup) > 1<<20 {
		return credential, errors.New("invalid token response")
	}
	var result subscriptionTokenResponse
	if protocol == codexProtocol {
		var data struct {
			Access    string `json:"access_token"`
			Refresh   string `json:"refresh_token"`
			ExpiresIn int64  `json:"expires_in"`
		}
		if err := json.Unmarshal(backup, &data); err != nil {
			return credential, err
		}
		result = subscriptionTokenResponse{Access: data.Access, Refresh: data.Refresh, ExpiresIn: data.ExpiresIn}
	} else {
		var envelope struct {
			Code *int `json:"code"`
			Data struct {
				Access    string `json:"accessToken"`
				Refresh   string `json:"refreshToken"`
				Domain    string `json:"domain"`
				ExpiresIn int64  `json:"expiresIn"`
			} `json:"data"`
		}
		if err := json.Unmarshal(backup, &envelope); err != nil {
			return credential, err
		}
		if envelope.Code != nil && *envelope.Code != 0 {
			return credential, ErrUnauthorized
		}
		result = subscriptionTokenResponse{Access: envelope.Data.Access, Refresh: envelope.Data.Refresh, Domain: envelope.Data.Domain, ExpiresIn: envelope.Data.ExpiresIn}
	}
	if result.ExpiresIn <= 0 || result.ExpiresIn > 31*24*60*60 {
		return credential, errors.New("invalid token lifetime")
	}
	if result.Refresh != "" {
		credential.RefreshToken = result.Refresh
	}
	if result.Domain != "" {
		credential.Domain = result.Domain
	}
	credential.AccessToken = result.Access
	now := time.Now()
	credential.ExpiresAt = now.Unix() + result.ExpiresIn
	if !credential.valid(protocol, now) {
		return credential, ErrUnauthorized
	}
	return credential, nil
}
