package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestFirstTenBusyChannelsSpreadAndEleventhRestoresOrder(t *testing.T) {
	var scheduler channelLeases
	channels := make([]Channel, 10)
	for i := range channels {
		channels[i] = Channel{ID: int64(i + 1), Enabled: true}
	}
	type selection struct {
		channel   Channel
		release   func()
		available bool
	}
	held := make(chan selection, len(channels))
	start := make(chan struct{})
	var workers sync.WaitGroup
	for range channels {
		workers.Go(func() {
			<-start
			channel, release, ok := scheduler.acquire(channels)
			held <- selection{channel, release, ok}
		})
	}
	close(start)
	workers.Wait()
	close(held)
	used := map[int64]func(){}
	for pick := range held {
		if !pick.available || used[pick.channel.ID] != nil {
			t.Fatalf("duplicate or unavailable idle channel %d", pick.channel.ID)
		}
		used[pick.channel.ID] = pick.release
	}
	if len(used) != 10 {
		t.Fatalf("expected 10 distinct channels, got %d", len(used))
	}
	channel, release, ok := scheduler.acquire(channels)
	if !ok || channel.ID != 1 {
		t.Fatalf("the 11th selection must use fallback order, got %d", channel.ID)
	}
	release()
	used[5]()
	used[5]()
	channel, release, ok = scheduler.acquire(channels)
	if !ok || channel.ID != 5 {
		t.Fatalf("released channel should be chosen first, got %d", channel.ID)
	}
	release()
	for _, release := range used {
		release()
	}
}

func verifyHTTPIdleFirst(t *testing.T, store *Store, service, key string) {
	t.Helper()
	const model = "http-schedule"
	seen := make(chan string, 11)
	unblock := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case seen <- r.Header.Get("Authorization"):
		case <-r.Context().Done():
			return
		}
		select {
		case <-unblock:
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}))
	defer upstream.Close()
	defer func() {
		select {
		case <-unblock:
		default:
			close(unblock)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := 1; i <= 10; i++ {
		label := "mock-" + itoa(int64(i))
		if _, _, err := store.CreateChannel(ctx, label, "openai", upstream.URL, label, model, "gpt-4o-mini", nil, true); err != nil {
			t.Fatal(err)
		}
	}
	results := make(chan error, 11)
	send := func() {
		req, err := http.NewRequestWithContext(ctx, "POST", service+"/v1/chat/completions", strings.NewReader(`{"model":"http-schedule","max_tokens":2,"messages":[]}`))
		if err != nil {
			results <- err
			return
		}
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			results <- err
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			results <- fmt.Errorf("gateway status %d", resp.StatusCode)
			return
		}
		results <- nil
	}
	for range 10 {
		go send()
	}
	got := map[string]bool{}
	for range 10 {
		select {
		case auth := <-seen:
			if got[auth] {
				t.Fatalf("idle request reused channel %q", auth)
			}
			got[auth] = true
		case err := <-results:
			t.Fatalf("request completed before upstream release (%v)", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	go send()
	select {
	case auth := <-seen:
		if auth != "Bearer mock-10" {
			t.Fatalf("eleventh request selected %q", auth)
		}
	case err := <-results:
		t.Fatalf("request completed before upstream release (%v)", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(unblock)
	for range 11 {
		select {
		case err := <-results:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func TestAffinityPrefersIdleBeforeBusy(t *testing.T) {
	var leases channelLeases
	candidates := []Channel{{ID: 1, Enabled: true}, {ID: 2, Enabled: true}}
	first, releaseFirst, ok := leases.acquirePreferred(candidates, 2)
	if !ok || first.ID != 2 {
		t.Fatal("preferred idle account not used")
	}
	defer releaseFirst()
	second, releaseSecond, ok := leases.acquirePreferred(candidates, 2)
	if !ok || second.ID != 1 {
		t.Fatal("affinity sent a request to a busy account while another was idle")
	}
	defer releaseSecond()
	third, releaseThird, ok := leases.acquirePreferred(candidates, 2)
	if !ok || third.ID != 2 {
		t.Fatal("preferred account not retained in busy fallback")
	}
	defer releaseThird()
	var sessions workSessionAffinity
	header := http.Header{"X-Session-Id": {"same-session"}}
	a, b := workSessionKey(123, 999, header, nil), workSessionKey(456, 999, header, nil)
	now := time.Now()
	sessions.remember(a, 2, now)
	if sessions.preferred(a, now) != 2 || sessions.preferred(b, now) != 0 || sessions.preferred(a, now.Add(affinityTTL)) != 0 {
		t.Fatal("affinity was not isolated or did not expire")
	}
}

func TestSub2SchedulingPriorityLoadRateLRU(t *testing.T) {
	var leases channelLeases

	// 1. Priority ASC wins before LRU
	byPrio := []Channel{
		{ID: 1, Enabled: true, priority: 50, lastUsedUnix: 0, maxInFlight: 5},
		{ID: 2, Enabled: true, priority: 10, lastUsedUnix: 9999, maxInFlight: 5},
	}
	pick, rel, ok := leases.acquirePreferred(byPrio, 0)
	if !ok || pick.ID != 2 {
		t.Fatalf("expected lower priority number (10) account 2, got %d", pick.ID)
	}
	rel()

	// 2. Same priority + all idle -> LRU (never-used 0 first, then oldest lastUsedUnix)
	byLRU := []Channel{
		{ID: 10, Enabled: true, priority: 50, lastUsedUnix: 2000, maxInFlight: 5},
		{ID: 11, Enabled: true, priority: 50, lastUsedUnix: 1000, maxInFlight: 5},
		{ID: 12, Enabled: true, priority: 50, lastUsedUnix: 0, maxInFlight: 5},
	}
	p1, r1, ok := leases.acquirePreferred(byLRU, 0)
	if !ok || p1.ID != 12 {
		t.Fatalf("expected never-used account 12 first, got %d", p1.ID)
	}
	p2, r2, ok := leases.acquirePreferred(byLRU, 0)
	if !ok || p2.ID != 11 {
		t.Fatalf("expected oldest-used account 11 second, got %d", p2.ID)
	}
	r1()
	r2()

	// 3. Same priority + all busy -> lower LoadRate (inFlight/concurrency) wins
	byLoad := []Channel{
		{ID: 20, Enabled: true, priority: 50, lastUsedUnix: 100, maxInFlight: 2},  // 1/2 = 50%
		{ID: 21, Enabled: true, priority: 50, lastUsedUnix: 200, maxInFlight: 10}, // 1/10 = 10%
	}
	_, relA, _ := leases.acquirePreferred(byLoad, 0) // acquires 20 (idle, oldest)
	_, relB, _ := leases.acquirePreferred(byLoad, 0) // acquires 21 (idle)
	p3, relC, ok := leases.acquirePreferred(byLoad, 0)
	if !ok || p3.ID != 21 {
		t.Fatalf("expected lower load rate account 21 (10%% vs 50%%), got %d", p3.ID)
	}
	relA()
	relB()
	relC()
}
