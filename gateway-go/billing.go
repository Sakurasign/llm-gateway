package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const microPerUSD = int64(1_000_000)

type Pricing struct {
	Model                string
	InputMicroPer1M      int64
	OutputMicroPer1M     int64
	CacheReadMicroPer1M  int64
	CacheWriteMicroPer1M int64
	tiers                []pricingTier
	source               string
}

type TokenUsage struct {
	InputTokens      int64 // Uncached input tokens
	OutputTokens     int64
	CacheReadTokens  int64
	CacheWriteTokens int64
}

// CalculateCostMicro computes exact integer micro-USD rounded half up to the nearest micro-USD.
func CalculateCostMicro(p Pricing, u TokenUsage) (int64, error) {
	if p.InputMicroPer1M < 0 || p.OutputMicroPer1M < 0 || p.CacheReadMicroPer1M < 0 || p.CacheWriteMicroPer1M < 0 {
		return 0, errors.New("negative pricing rate")
	}
	if u.InputTokens < 0 || u.OutputTokens < 0 || u.CacheReadTokens < 0 || u.CacheWriteTokens < 0 {
		return 0, errors.New("negative token count")
	}
	if len(p.tiers) > 0 {
		input := new(big.Int).Add(big.NewInt(u.InputTokens), big.NewInt(u.CacheReadTokens))
		input.Add(input, big.NewInt(u.CacheWriteTokens))
		for _, tier := range p.tiers {
			if tier.limit == nil || input.Cmp(big.NewInt(*tier.limit)) <= 0 {
				return CalculateCostMicro(tier.price, u)
			}
		}
		return CalculateCostMicro(p.tiers[len(p.tiers)-1].price, u)
	}
	total := new(big.Int)
	addTerm := func(tokens, rate int64) {
		if tokens == 0 || rate == 0 {
			return
		}
		term := new(big.Int).Mul(big.NewInt(tokens), big.NewInt(rate))
		total.Add(total, term)
	}
	addTerm(u.InputTokens, p.InputMicroPer1M)
	addTerm(u.OutputTokens, p.OutputMicroPer1M)
	addTerm(u.CacheReadTokens, p.CacheReadMicroPer1M)
	addTerm(u.CacheWriteTokens, p.CacheWriteMicroPer1M)

	if total.Sign() == 0 {
		return 0, nil
	}
	total.Add(total, big.NewInt(500_000))
	total.Quo(total, big.NewInt(1_000_000))
	if !total.IsInt64() {
		return 0, errors.New("cost overflows int64")
	}
	return total.Int64(), nil
}

// EstimateReserveMicro calculates a conservative pre-authorization hold in micro-USD.
func EstimateReserveMicro(p Pricing, bodyBytes int, requestedMaxOutput int64) (int64, error) {
	estIn := int64((bodyBytes + 3) / 4)
	if estIn < 1 {
		estIn = 1
	}
	estOut := requestedMaxOutput
	if estOut <= 0 {
		estOut = 512
	}
	if estOut > 128_000 {
		estOut = 128_000
	}
	cost, err := CalculateCostMicro(p, TokenUsage{
		InputTokens:  estIn,
		OutputTokens: estOut,
	})
	if err != nil {
		return 0, err
	}
	if cost < 1 {
		cost = 1
	}
	return cost, nil
}

// ParseUSDToMicro parses a positive decimal USD string (e.g. "1.5") into exact micro-USD without float64.
func ParseUSDToMicro(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "-") {
		return 0, errors.New("invalid usd amount")
	}
	s = strings.TrimPrefix(s, "+")
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, errors.New("invalid decimal format")
	}
	intPartStr := parts[0]
	fracPartStr := ""
	if len(parts) == 2 {
		fracPartStr = parts[1]
	}
	if intPartStr == "" && fracPartStr == "" {
		return 0, errors.New("invalid usd amount")
	}
	isDigits := func(v string) bool {
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				return false
			}
		}
		return true
	}
	if !isDigits(intPartStr) || !isDigits(fracPartStr) {
		return 0, errors.New("invalid usd digits")
	}
	if len(fracPartStr) > 6 {
		for i := 6; i < len(fracPartStr); i++ {
			if fracPartStr[i] != '0' {
				return 0, errors.New("usd precision exceeds micro-USD (6 decimals)")
			}
		}
		fracPartStr = fracPartStr[:6]
	}
	for len(fracPartStr) < 6 {
		fracPartStr += "0"
	}
	var intPart int64
	if intPartStr != "" {
		v, err := strconv.ParseInt(intPartStr, 10, 64)
		if err != nil || v > math.MaxInt64/microPerUSD {
			return 0, errors.New("usd amount overflow")
		}
		intPart = v
	}
	fracPart, err := strconv.ParseInt(fracPartStr, 10, 64)
	if err != nil {
		return 0, err
	}
	if intPart*microPerUSD > math.MaxInt64-fracPart {
		return 0, errors.New("usd amount overflow")
	}
	return intPart*microPerUSD + fracPart, nil
}

// ParseUsage extracts normalized token usage for OpenAI chat/responses (cached inclusive)
// and Anthropic messages (cached exclusive).
func ParseUsage(endpoint string, body []byte) TokenUsage {
	clamp := func(v int64) int64 {
		if v < 0 {
			return 0
		}
		return v
	}
	switch endpoint {
	case "/v1/chat/completions":
		var resp struct {
			Usage struct {
				PromptTokens        int64 `json:"prompt_tokens"`
				CompletionTokens    int64 `json:"completion_tokens"`
				PromptTokensDetails struct {
					CachedTokens int64 `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return TokenUsage{}
		}
		prompt := clamp(resp.Usage.PromptTokens)
		cached := clamp(resp.Usage.PromptTokensDetails.CachedTokens)
		if cached > prompt {
			cached = prompt
		}
		return TokenUsage{
			InputTokens:     prompt - cached,
			OutputTokens:    clamp(resp.Usage.CompletionTokens),
			CacheReadTokens: cached,
		}
	case "/v1/responses":
		var resp struct {
			Usage struct {
				InputTokens        int64 `json:"input_tokens"`
				OutputTokens       int64 `json:"output_tokens"`
				InputTokensDetails struct {
					CachedTokens int64 `json:"cached_tokens"`
				} `json:"input_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return TokenUsage{}
		}
		inputTotal := clamp(resp.Usage.InputTokens)
		cached := clamp(resp.Usage.InputTokensDetails.CachedTokens)
		if cached > inputTotal {
			cached = inputTotal
		}
		return TokenUsage{
			InputTokens:     inputTotal - cached,
			OutputTokens:    clamp(resp.Usage.OutputTokens),
			CacheReadTokens: cached,
		}
	case "/v1/messages":
		var resp struct {
			Usage struct {
				InputTokens              int64 `json:"input_tokens"`
				OutputTokens             int64 `json:"output_tokens"`
				CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
				CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return TokenUsage{}
		}
		return TokenUsage{
			InputTokens:      clamp(resp.Usage.InputTokens),
			OutputTokens:     clamp(resp.Usage.OutputTokens),
			CacheReadTokens:  clamp(resp.Usage.CacheReadInputTokens),
			CacheWriteTokens: clamp(resp.Usage.CacheCreationInputTokens),
		}
	default:
		return TokenUsage{}
	}
}

func normalizeProtocol(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "openai", "openai_chat", "openai-chat":
		return "openai", nil
	case "openai_responses", "openai-responses", "responses":
		return "openai_responses", nil
	case "anthropic", "claude", "anthropic_messages":
		return "anthropic", nil
	case "gemini":
		return "gemini", nil
	default:
		return "", fmt.Errorf("unsupported protocol %q", raw)
	}
}

func hasVersionSegment(p string) bool {
	p = strings.TrimRight(p, "/")
	if p == "" {
		return false
	}
	seg := p
	if idx := strings.LastIndex(p, "/"); idx >= 0 {
		seg = p[idx+1:]
	}
	if len(seg) < 2 || (seg[0] != 'v' && seg[0] != 'V') || seg[1] < '0' || seg[1] > '9' {
		return false
	}
	for i := 2; i < len(seg); i++ {
		c := seg[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

// BuildUpstreamURL joins a channel baseUrl and gateway /v1/... path without duplicating version segments.
func BuildUpstreamURL(baseURL, requestPath string) (string, error) {
	u, err := parseUpstreamBase(baseURL)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(requestPath, "/v1/") {
		return "", fmt.Errorf("unexpected request path %q", requestPath)
	}
	suffix := strings.TrimPrefix(requestPath, "/v1") // e.g. /chat/completions
	basePath := strings.TrimRight(u.Path, "/")
	switch {
	case strings.HasSuffix(basePath, suffix):
		u.Path = basePath
	case hasVersionSegment(basePath):
		u.Path = basePath + suffix
	default:
		u.Path = basePath + "/v1" + suffix
	}
	return u.String(), nil
}

var commonUpstreamHeaders = []string{"Accept-Language", "User-Agent", "X-Request-Id", "Idempotency-Key"}
var anthropicUpstreamHeaders = []string{
	"Anthropic-Beta", "Anthropic-Version", "X-App", "X-Stainless-Lang", "X-Stainless-Package-Version",
	"X-Stainless-Os", "X-Stainless-Arch", "X-Stainless-Runtime", "X-Stainless-Runtime-Version",
	"X-Stainless-Retry-Count", "X-Stainless-Timeout", "X-Stainless-Helper-Method",
}

var downstreamHeaderAllowlist = []string{
	"Content-Type",
	"Retry-After",
	"Openai-Processing-Ms",
	"Anthropic-Organization-Id",
}

// BuildUpstreamHeaders forwards only allowlisted headers and replaces upstream authentication.
func BuildUpstreamHeaders(in http.Header, protocol, endpoint, upstreamAPIKey string) http.Header {
	out := make(http.Header)
	copyHeaders := func(keys []string) {
		for _, key := range keys {
			for _, value := range in.Values(key) {
				out.Add(key, value)
			}
		}
	}
	copyHeaders(commonUpstreamHeaders)
	out.Set("Content-Type", "application/json")
	out.Set("Accept", "application/json")
	if protocol == "gemini" {
		out.Set("X-Goog-Api-Key", upstreamAPIKey)
	} else if protocol == "anthropic" {
		copyHeaders(anthropicUpstreamHeaders)
		out.Set("X-Api-Key", upstreamAPIKey)
		if out.Get("Anthropic-Version") == "" {
			out.Set("Anthropic-Version", "2023-06-01")
		}
	} else {
		copyHeaders([]string{"Openai-Beta"})
		out.Set("Authorization", "Bearer "+upstreamAPIKey)
	}
	return out
}

func ParseProxyRequest(body []byte) (virtualModel string, maxOutput int64, isStream bool, rawMap map[string]json.RawMessage, err error) {
	if err := json.Unmarshal(body, &rawMap); err != nil || rawMap == nil {
		return "", 0, false, nil, errors.New("request body must be a JSON object")
	}
	if rawStream, ok := rawMap["stream"]; ok {
		var s bool
		if err := json.Unmarshal(rawStream, &s); err == nil && s {
			isStream = true
		}
	}
	if rawModel, ok := rawMap["model"]; ok {
		_ = json.Unmarshal(rawModel, &virtualModel)
		virtualModel = strings.TrimSpace(virtualModel)
	}
	for _, field := range []string{"max_completion_tokens", "max_output_tokens", "max_tokens"} {
		if rawMax, ok := rawMap[field]; ok {
			var v int64
			if err := json.Unmarshal(rawMax, &v); err == nil && v > 0 {
				maxOutput = v
				break
			}
		}
	}
	return virtualModel, maxOutput, isStream, rawMap, nil
}

func RewriteModel(rawMap map[string]json.RawMessage, upstreamModel string) ([]byte, error) {
	encodedModel, err := json.Marshal(upstreamModel)
	if err != nil {
		return nil, err
	}
	cloned := make(map[string]json.RawMessage, len(rawMap))
	for k, v := range rawMap {
		cloned[k] = v
	}
	cloned["model"] = encodedModel
	return json.Marshal(cloned)
}

// NewUpstreamHTTPClient allows loopback/local hosts for testing while rejecting cross-host/cross-scheme redirects.
func NewUpstreamHTTPClient() *http.Client {
	// Concurrent channels often share one host. Reuse the existing global idle budget.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConnsPerHost = transport.MaxIdleConns
	return &http.Client{
		Transport: transport,
		Timeout:   120 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			orig := via[0].URL
			if !strings.EqualFold(req.URL.Host, orig.Host) || !strings.EqualFold(req.URL.Scheme, orig.Scheme) {
				return fmt.Errorf("cross-host redirect blocked: %s://%s -> %s://%s", orig.Scheme, orig.Host, req.URL.Scheme, req.URL.Host)
			}
			return nil
		},
	}
}
