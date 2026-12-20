package main

import (
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"regexp"
	"strings"
)

var geminiModelID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

type geminiPart struct {
	Text    string `json:"text"`
	Thought bool   `json:"thought,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

func geminiTextParts(raw json.RawMessage) ([]geminiPart, error) {
	var text *string
	if json.Unmarshal(raw, &text) == nil && text != nil {
		return []geminiPart{{Text: *text}}, nil
	}
	var blocks []struct {
		Type  string          `json:"type"`
		Text  string          `json:"text"`
		Cache json.RawMessage `json:"cache_control"`
	}
	if err := json.Unmarshal(raw, &blocks); err != nil || len(blocks) == 0 {
		return nil, errors.New("Gemini conversion requires text content")
	}
	parts := make([]geminiPart, 0, len(blocks))
	for _, block := range blocks {
		if block.Type != "text" || len(block.Cache) > 0 {
			return nil, errors.New("Gemini conversion only supports text without explicit caching")
		}
		parts = append(parts, geminiPart{Text: block.Text})
	}
	return parts, nil
}

// Adapt supported Messages inputs without silently dropping tool or attachment data.
func geminiMessagesRequest(body map[string]json.RawMessage) ([]byte, error) {
	type message struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	var messages []message
	if json.Unmarshal(body["messages"], &messages) != nil || len(messages) == 0 {
		return nil, errors.New("messages must be a nonempty array")
	}
	for field := range body {
		switch field {
		case "model", "messages", "system", "stream", "max_tokens", "temperature", "top_p", "top_k", "stop_sequences":
		default:
			return nil, errors.New("this Gemini channel accepts text-only Messages requests")
		}
	}
	contents := make([]geminiContent, 0, len(messages))
	for _, message := range messages {
		role := message.Role
		switch role {
		case "assistant":
			role = "model"
		case "user":
		default:
			return nil, errors.New("invalid Messages role")
		}
		parts, err := geminiTextParts(message.Content)
		if err != nil {
			return nil, err
		}
		contents = append(contents, geminiContent{Role: role, Parts: parts})
	}
	result := map[string]any{"contents": contents}
	if raw, ok := body["system"]; ok {
		parts, err := geminiTextParts(raw)
		if err != nil {
			return nil, err
		}
		result["systemInstruction"] = geminiContent{Parts: parts}
	}
	config := map[string]json.RawMessage{}
	for source, destination := range map[string]string{"max_tokens": "maxOutputTokens", "temperature": "temperature", "top_p": "topP", "top_k": "topK", "stop_sequences": "stopSequences"} {
		if raw, ok := body[source]; ok {
			config[destination] = raw
		}
	}
	if len(config) > 0 {
		result["generationConfig"] = config
	}
	return json.Marshal(result)
}

func geminiUpstreamURL(base, model string) (string, error) {
	model = strings.TrimPrefix(model, "models/")
	if !geminiModelID.MatchString(model) {
		return "", errors.New("invalid Gemini model ID")
	}
	u, err := parseUpstreamBase(base)
	if err != nil {
		return "", err
	}
	prefix := strings.TrimRight(u.Path, "/")
	if !hasVersionSegment(prefix) {
		prefix += "/v1beta"
	}
	u.Path = prefix + "/models/" + model + ":generateContent"
	u.RawPath = ""
	return u.String(), nil
}

func parseUpstreamBase(base string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("baseUrl must be http or https and cannot include user info, a query, or a fragment")
	}
	return u, nil
}

func geminiMessagesResponse(data []byte, virtualModel, requestID string) ([]byte, TokenUsage, bool, error) {
	var result struct {
		Candidates []struct {
			Content geminiContent `json:"content"`
			Finish  string        `json:"finishReason"`
		} `json:"candidates"`
		Usage *struct {
			Prompt   *int64 `json:"promptTokenCount"`
			Cached   int64  `json:"cachedContentTokenCount"`
			Output   int64  `json:"candidatesTokenCount"`
			Thoughts int64  `json:"thoughtsTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, TokenUsage{}, false, err
	}
	var usage TokenUsage
	metered := false
	if u := result.Usage; u != nil && u.Prompt != nil && u.Cached >= 0 && *u.Prompt >= u.Cached && u.Output >= 0 && u.Thoughts >= 0 && u.Output <= math.MaxInt64-u.Thoughts {
		usage = TokenUsage{InputTokens: *u.Prompt - u.Cached, CacheReadTokens: u.Cached, OutputTokens: u.Output + u.Thoughts}
		metered = true
	}
	content := make([]map[string]string, 0)
	reason := "end_turn"
	if len(result.Candidates) > 0 {
		c := result.Candidates[0]
		if c.Finish == "MAX_TOKENS" {
			reason = "max_tokens"
		}
		for _, part := range c.Content.Parts {
			if part.Text != "" && !part.Thought {
				content = append(content, map[string]string{"type": "text", "text": part.Text})
			}
		}
	}
	response, err := json.Marshal(map[string]any{"id": "msg_" + requestID, "type": "message", "role": "assistant", "model": virtualModel, "content": content,
		"stop_reason": reason, "stop_sequence": nil, "usage": map[string]int64{"input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens, "cache_read_input_tokens": usage.CacheReadTokens}})
	return response, usage, metered, err
}
