package main

import (
	"bufio"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnthropicSSEPreservesWireAndMergesUsage(t *testing.T) {
	input := "event: message_start\r\ndata: {\"message\":{\"usage\":\r\ndata: {\"input_tokens\":5,\"cache_read_input_tokens\":8}}}\r\n\r\n" +
		": keep-alive\n\nevent: message_delta\ndata: {\"usage\":{\"output_tokens\":9}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	response := httptest.NewRecorder()
	use, metered, err := relaySSE(response, strings.NewReader(input), "/v1/messages")
	if err != nil || !metered || use.InputTokens != 5 || use.CacheReadTokens != 8 || use.OutputTokens != 9 {
		t.Fatalf("wrong usage %+v metered=%v err=%v", use, metered, err)
	}
	if response.Body.String() != input || !response.Flushed {
		t.Fatal("SSE not forwarded unchanged and flushed")
	}
}

func TestInvalidOrUnterminatedMeteringNeedsReconciliation(t *testing.T) {
	if _, ok := eventUsage("/v1/chat/completions", []byte(`{"usage":{"prompt_tokens":5,"completion_tokens":"bad"}}`)); ok {
		t.Fatal("malformed usage was accepted")
	}
	wire := `data: {"usage":{"prompt_tokens":5,"completion_tokens":9}}` + "\n\n"
	_, ok, err := relaySSE(httptest.NewRecorder(), strings.NewReader(wire), "/v1/chat/completions")
	if err != nil || ok {
		t.Fatalf("unterminated stream was metered: %v (%v)", ok, err)
	}
}

func TestOfficialPricingSnapshotAndTiers(t *testing.T) {
	prices, err := loadPriceCatalog()
	if err != nil {
		t.Fatal(err)
	}
	store := Store{prices: prices}
	price, err := store.GetPricing("openai/gpt-6-luna-2026-01-01")
	if err != nil || price.Model != "gpt-6-luna" {
		t.Fatalf("snapshot price: %+v %v", price, err)
	}
	before, err := CalculateCostMicro(price, TokenUsage{InputTokens: 272_000, OutputTokens: 100})
	if err != nil {
		t.Fatal(err)
	}
	after, err := CalculateCostMicro(price, TokenUsage{InputTokens: 272_001, OutputTokens: 100})
	if err != nil || before != 27250 || after != 54475 {
		t.Fatalf("wrong tier pricing: %d / %d (%v)", before, after, err)
	}
}

func TestChatDoesNotReuseUsageAfterMalformedUpdate(t *testing.T) {
	initial := "data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\n"
	invalid := "data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":\"bad\"}}\n\n"
	done := "data: [DONE]\n\n"
	for _, fixture := range []struct {
		payload string
		final   bool
	}{{initial + invalid + done, false}, {initial + invalid + initial + done, true}, {initial + "data: {\"usage\":null}\n\n" + done, true}} {
		_, metered, err := relaySSE(httptest.NewRecorder(), strings.NewReader(fixture.payload), "/v1/chat/completions")
		if err != nil || metered != fixture.final {
			t.Fatalf("metered=%v expected=%v err=%v", metered, fixture.final, err)
		}
	}
}

func TestChinaSubscriptionPricing(t *testing.T) {
	prices, err := loadPriceCatalog()
	if err != nil {
		t.Fatal(err)
	}
	store := Store{prices: prices}
	for model, want := range map[string][3]int64{
		"cn:hy4flash":          {70000, 281000, 3000},
		"cn:kimi-k2.8-preview": {1000000, 4000000, 250000},
		"cn:mimo-v2.6-pro":     {417000, 834000, 3000},
		"cn:step-5-preview":    {973000, 2779000, 49000},
	} {
		p, err := store.GetPricing(model)
		if err != nil {
			t.Errorf("%s: %v", model, err)
			continue
		}
		for i, usage := range []TokenUsage{{InputTokens: 1_000_000}, {OutputTokens: 1_000_000}, {CacheReadTokens: 1_000_000}} {
			if got, err := CalculateCostMicro(p, usage); err != nil || got != want[i] {
				t.Errorf("%s %+v: got %d, want %d (%v)", model, usage, got, want[i], err)
			}
		}
	}
	for _, model := range []string{"global:hy4flash", "mimo-v2.6-pro", "cn:auto", "cn:hy4flash-free", "cn:hy4std", "cn:kimi-k3-1", "cn:space-bunny"} {
		if _, err := store.GetPricing(model); err != ErrNotFound {
			t.Errorf("unexpected pricing for %s: %v", model, err)
		}
	}
}

func TestSSELineBoundaries(t *testing.T) {
	const limit = 1 << 20
	for _, size := range []int{4095, 4096, 4097, 65536, limit} {
		line := "data: " + strings.Repeat("x", size-8) + "\r\n"
		wire := line + "\r\ndata: {\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":9}}\n\ndata: [DONE]\n\n"
		response := httptest.NewRecorder()
		usage, metered, err := relaySSE(response, strings.NewReader(wire), "/v1/chat/completions")
		if err != nil || !metered || usage.OutputTokens != 9 || response.Body.String() != wire {
			t.Fatalf("SSE line of %d bytes: metered=%v err=%v", size, metered, err)
		}
	}
	for _, wire := range []string{strings.Repeat("x", limit) + "\n", strings.Repeat("x", limit)} {
		response := httptest.NewRecorder()
		reader := bufio.NewReaderSize(strings.NewReader(wire), 7000)
		if _, _, err := relaySSE(response, reader, "/v1/chat/completions"); err == nil || response.Body.Len() != 0 {
			t.Fatal("oversized line not rejected before forwarding")
		}
	}
}

func BenchmarkSmallSSE(b *testing.B) {
	const wire = "data: {\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":9}}\n\ndata: [DONE]\n\n"
	b.ReportAllocs()
	for b.Loop() {
		if _, ok, err := relaySSE(httptest.NewRecorder(), strings.NewReader(wire), "/v1/chat/completions"); !ok || err != nil {
			b.Fatal(err)
		}
	}
}
