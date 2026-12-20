package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// Relay raw SSE bytes while observing the provider's cumulative usage events.
func relaySSE(w http.ResponseWriter, body io.Reader, endpoint string) (usage TokenUsage, metered bool, err error) {
	return relaySSEObserved(w, body, endpoint, nil)
}

func relaySSEObserved(w http.ResponseWriter, body io.Reader, endpoint string, observer func([]byte)) (usage TokenUsage, metered bool, err error) {
	const limit = 1 << 20
	reader := bufio.NewReader(body)
	var partial []byte
	var data bytes.Buffer
	controller := http.NewResponseController(w)
	var eventName string
	haveInput, haveOutput, terminal := false, false, false
	observe := func() {
		event := data.Bytes()
		if !terminal && len(event) != 0 {
			if observer != nil {
				observer(event)
			}
			next, input, output := checkedUsage(endpoint, event)
			switch endpoint {
			case "/v1/responses":
				terminal = terminalStreamEvent(endpoint, event)
				if terminal {
					usage, haveInput, haveOutput = next, input, output
				}
			case "/v1/messages":
				switch streamEventType(eventName, event) {
				case "message_start":
					usage, haveInput = next, input
				case "message_delta":
					if input {
						usage.InputTokens, haveInput = next.InputTokens, true
					}
					if output {
						usage.OutputTokens = next.OutputTokens
					}
					haveOutput = output
					usage.CacheReadTokens = max(usage.CacheReadTokens, next.CacheReadTokens)
					usage.CacheWriteTokens = max(usage.CacheWriteTokens, next.CacheWriteTokens)
				case "message_stop":
					terminal = terminalStreamEvent(endpoint, event)
				}
			case "/v1/chat/completions":
				terminal = terminalStreamEvent(endpoint, event)
				var frame struct {
					Usage json.RawMessage `json:"usage"`
				}
				if !terminal {
					if json.Unmarshal(event, &frame) != nil {
						haveInput, haveOutput = false, false
					} else if len(frame.Usage) != 0 && !bytes.Equal(bytes.TrimSpace(frame.Usage), []byte("null")) {
						usage, haveInput, haveOutput = next, input, output
					}
				}
			}
			metered = haveInput && haveOutput && terminal
		}
		data.Reset()
		eventName = ""
	}
	for {
		line, readErr := reader.ReadSlice('\n')
		size := len(partial) + len(line)
		if size > limit || (size == limit && readErr != nil) {
			return usage, metered, bufio.ErrBufferFull
		}
		if readErr == bufio.ErrBufferFull {
			partial = append(partial, line...)
			continue
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return usage, metered, readErr
		}
		if partial != nil {
			line = append(partial, line...)
			partial = nil
		}
		clean := bytes.TrimRight(line, "\r\n")
		switch {
		case len(line) != 0 && len(clean) == 0:
			observe()
		case bytes.HasPrefix(clean, []byte("event:")):
			eventName = string(bytes.TrimSpace(clean[6:]))
		case bytes.HasPrefix(clean, []byte("data:")):
			field := bytes.TrimPrefix(clean[5:], []byte(" "))
			if data.Len()+len(field)+1 > limit {
				return usage, metered, errors.New("upstream SSE event too large")
			}
			if data.Len() != 0 {
				data.WriteByte('\n')
			}
			data.Write(field)
		}
		if w != nil && len(line) > 0 {
			if _, err := w.Write(line); err != nil {
				return usage, metered, err
			}
			if len(clean) == 0 {
				if err := controller.Flush(); err != nil {
					return usage, metered, err
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			if w != nil {
				if err := controller.Flush(); err != nil {
					return usage, metered, err
				}
			}
			return usage, metered, nil
		}
	}
}

func streamEventType(name string, event []byte) string {
	var payload struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(event, &payload) != nil {
		return ""
	}
	if payload.Type != "" {
		return payload.Type
	}
	return name
}

func terminalStreamEvent(endpoint string, event []byte) bool {
	switch endpoint {
	case "/v1/chat/completions":
		return bytes.Equal(bytes.TrimSpace(event), []byte("[DONE]"))
	case "/v1/responses":
		kind := streamEventType("", event)
		return kind == "response.completed" || kind == "response.incomplete" || kind == "response.failed"
	case "/v1/messages":
		return streamEventType("", event) == "message_stop"
	default:
		return false
	}
}

func eventUsage(endpoint string, event []byte) (TokenUsage, bool) {
	usage, input, output := checkedUsage(endpoint, event)
	return usage, input && output
}

func checkedUsage(endpoint string, event []byte) (TokenUsage, bool, bool) {
	var payload struct {
		Usage    json.RawMessage `json:"usage"`
		Response json.RawMessage `json:"response"`
		Message  json.RawMessage `json:"message"`
	}
	if json.Unmarshal(event, &payload) != nil {
		return TokenUsage{}, false, false
	}
	envelope := event
	if len(payload.Usage) == 0 {
		switch endpoint {
		case "/v1/responses":
			envelope = payload.Response
		case "/v1/messages":
			envelope = payload.Message
		}
		if json.Unmarshal(envelope, &payload) != nil {
			return TokenUsage{}, false, false
		}
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(payload.Usage, &fields) != nil {
		return TokenUsage{}, false, false
	}
	inName, outName, detailsName := "input_tokens", "output_tokens", "input_tokens_details"
	if endpoint == "/v1/chat/completions" {
		inName, outName, detailsName = "prompt_tokens", "completion_tokens", "prompt_tokens_details"
	}
	integer := func(raw json.RawMessage) (int64, bool) {
		var number *int64
		if json.Unmarshal(raw, &number) != nil || number == nil || *number < 0 {
			return 0, false
		}
		return *number, true
	}
	for _, name := range []string{inName, outName, "cache_read_input_tokens", "cache_creation_input_tokens"} {
		if raw, exists := fields[name]; exists {
			if _, ok := integer(raw); !ok {
				return TokenUsage{}, false, false
			}
		}
	}
	if raw, exists := fields[detailsName]; exists && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		var details map[string]json.RawMessage
		if json.Unmarshal(raw, &details) != nil {
			return TokenUsage{}, false, false
		}
		if cached, exists := details["cached_tokens"]; exists {
			value, ok := integer(cached)
			total, haveTotal := integer(fields[inName])
			if !ok || haveTotal && value > total {
				return TokenUsage{}, false, false
			}
		}
	}
	_, input := fields[inName]
	_, output := fields[outName]
	return ParseUsage(endpoint, envelope), input, output
}
