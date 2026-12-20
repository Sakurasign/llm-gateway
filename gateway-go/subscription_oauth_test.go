package main

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSubscriptionAuthorizationStateAndCallback(t *testing.T) {
	var states subscriptionAuthorization
	entry := pendingSubscriptionAuthorization{groupID: 5, ownerID: 6, provider: codexProtocol, expires: time.Now().Add(time.Minute)}
	if !states.add("fixture-state", entry) {
		t.Fatal("could not start test authorization")
	}
	for _, id := range [][2]int64{{4, 6}, {5, 7}} {
		if _, ok := states.acquire("fixture-state", id[0], id[1]); ok {
			t.Fatal("wrong group or administrator could claim the authorization")
		}
	}
	if _, ok := states.acquire("fixture-state", 5, 6); !ok {
		t.Fatal("authorized administrator could not claim state")
	}
	if _, ok := states.acquire("fixture-state", 5, 6); ok {
		t.Fatal("two callbacks could claim the same state")
	}
	states.finish("fixture-state", false)
	if _, ok := states.acquire("fixture-state", 5, 6); ok {
		t.Fatal("used state was not invalidated")
	}
	query := url.Values{"state": {"fixture-state"}, "code": {"test authorization code"}}.Encode()
	callback := codexCallbackURL + "?" + query
	if code, err := codexCallbackCode(callback, "fixture-state"); err != nil || code != "test authorization code" {
		t.Fatal("valid callback was rejected")
	}
	for _, invalid := range []string{callback + "&state=wrong", callback + "#fragment", "https://example.com/auth/callback?" + query} {
		if _, err := codexCallbackCode(invalid, "fixture-state"); err == nil {
			t.Fatal("invalid callback was accepted")
		}
	}
}

func TestWorkBuddyAuthorizationExchangeUsesMockTransport(t *testing.T) {
	var calls []string
	client := &http.Client{Transport: subscriptionFixtureTransport(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.URL.Path)
		if r.URL.Host != "www.workbuddy.ai" || r.Method != http.MethodGet || r.URL.Query().Get("state") != "fixture" {
			t.Fatal("unexpected WorkBuddy authorization request")
		}
		result := `{"code":0,"data":{"accessToken":"synthetic","expiresIn":3600}}`
		if len(calls) == 2 {
			if r.Header.Get("Authorization") != "Bearer synthetic" {
				t.Fatal("synthetic access token not sent to profile endpoint")
			}
			result = `{"code":0,"data":{"uid":"mock-profile"}}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(result))}, nil
	})}
	server := NewServer(nil, client)
	account, err := server.finishWorkOAuth(context.Background(), pendingSubscriptionAuthorization{realm: "global", upstreamState: "fixture"})
	if err != nil || account.UID != "mock-profile" || !account.valid(workBuddyProtocol, time.Now()) || len(calls) != 2 {
		t.Fatalf("synthetic WorkBuddy authorization failed (%v)", err)
	}
}
