package main

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strings"
)

// Both subscription transports stream upstream. Buffer the protocol result for
// clients that asked for JSON and retain the independent accounting verdict.
func collectSubscriptionResponse(body io.Reader, protocol, endpoint, model string) ([]byte, TokenUsage, bool, error) {
	var response json.RawMessage
	var parseErr error
	chat := subscriptionChatCollector{
		fields:  map[string]any{"model": model, "object": "chat.completion"},
		choices: make(map[int]*subscriptionChatChoice),
	}
	limited := &io.LimitedReader{R: body, N: maxRespBodyBytes + 1}
	sawDone := false
	usage, metered, streamErr := relaySSEObserved(nil, limited, endpoint, func(event []byte) {
		if strings.TrimSpace(string(event)) == "[DONE]" {
			sawDone = true
			return
		}
		if parseErr != nil {
			return
		}
		if protocol == codexProtocol {
			var frame struct {
				Response json.RawMessage `json:"response"`
			}
			if err := json.Unmarshal(event, &frame); err != nil {
				parseErr = err
			} else if terminalStreamEvent(endpoint, event) {
				response = frame.Response
			}
		} else {
			parseErr = chat.accept(event)
		}
	})
	if streamErr != nil || limited.N == 0 {
		return nil, usage, false, errors.New("incomplete or oversized subscription response")
	}
	if parseErr != nil {
		return nil, usage, metered, parseErr
	}
	if protocol == codexProtocol {
		if !hasNonNull(response) || response[0] != '{' {
			return nil, usage, metered, errors.New("no final Codex response")
		}
		return response, usage, metered, nil
	}
	if protocol == workBuddyProtocol && !sawDone {
		return nil, usage, false, errors.New("unterminated WorkBuddy stream")
	}
	result, err := chat.finish()
	return result, usage, metered, err
}

type subscriptionChatCollector struct {
	fields  map[string]any
	choices map[int]*subscriptionChatChoice
}

type subscriptionChatChoice struct {
	message map[string]any
	text    map[string]*strings.Builder
	tools   map[int]*subscriptionChatTool
	finish  json.RawMessage
}

type subscriptionChatTool struct {
	id, name string
	args     strings.Builder
}

func (c *subscriptionChatCollector) accept(event []byte) error {
	var chunk map[string]json.RawMessage
	if err := json.Unmarshal(event, &chunk); err != nil {
		return err
	}
	if hasNonNull(chunk["error"]) {
		return errors.New("upstream completion failed")
	}
	for _, name := range []string{"id", "created", "system_fingerprint", "service_tier", "usage"} {
		if field := chunk[name]; hasNonNull(field) {
			c.fields[name] = field
		}
	}
	if !hasNonNull(chunk["choices"]) {
		return nil
	}
	var choices []struct {
		Index  int             `json:"index"`
		Finish json.RawMessage `json:"finish_reason"`
		Delta  struct {
			Role      string  `json:"role"`
			Content   *string `json:"content"`
			Reasoning *string `json:"reasoning_content"`
			Refusal   *string `json:"refusal"`
			Tools     []struct {
				Index    int    `json:"index"`
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"delta"`
	}
	if err := json.Unmarshal(chunk["choices"], &choices); err != nil {
		return err
	}
	for _, entry := range choices {
		choice := c.choices[entry.Index]
		if choice == nil {
			choice = &subscriptionChatChoice{message: map[string]any{"role": "assistant", "content": nil}, text: make(map[string]*strings.Builder), tools: make(map[int]*subscriptionChatTool)}
			c.choices[entry.Index] = choice
		}
		if entry.Delta.Role != "" {
			choice.message["role"] = entry.Delta.Role
		}
		for key, value := range map[string]*string{"content": entry.Delta.Content, "reasoning_content": entry.Delta.Reasoning, "refusal": entry.Delta.Refusal} {
			if value == nil {
				continue
			}
			if choice.text[key] == nil {
				choice.text[key] = new(strings.Builder)
			}
			choice.text[key].WriteString(*value)
		}
		for _, delta := range entry.Delta.Tools {
			tool := choice.tools[delta.Index]
			if tool == nil {
				tool = &subscriptionChatTool{}
				choice.tools[delta.Index] = tool
			}
			if delta.ID != "" {
				tool.id = delta.ID
			}
			if delta.Function.Name != "" {
				tool.name = delta.Function.Name
			}
			tool.args.WriteString(delta.Function.Arguments)
		}
		if hasNonNull(entry.Finish) {
			choice.finish = entry.Finish
		}
	}
	return nil
}

func (c *subscriptionChatCollector) finish() ([]byte, error) {
	if len(c.choices) == 0 {
		return nil, errors.New("empty upstream completion")
	}
	ordered := make([]any, 0, len(c.choices))
	for _, idx := range slices.Sorted(maps.Keys(c.choices)) {
		choice := c.choices[idx]
		if !hasNonNull(choice.finish) {
			return nil, errors.New("incomplete upstream completion")
		}
		for key, value := range choice.text {
			choice.message[key] = value.String()
		}
		if len(choice.tools) > 0 {
			calls := make([]any, 0, len(choice.tools))
			for _, index := range slices.Sorted(maps.Keys(choice.tools)) {
				tool := choice.tools[index]
				calls = append(calls, map[string]any{"id": tool.id, "type": "function", "function": map[string]string{"name": tool.name, "arguments": tool.args.String()}})
			}
			choice.message["tool_calls"] = calls
		}
		ordered = append(ordered, map[string]any{"index": idx, "message": choice.message, "finish_reason": choice.finish, "logprobs": nil})
	}
	c.fields["choices"] = ordered
	return json.Marshal(c.fields)
}
