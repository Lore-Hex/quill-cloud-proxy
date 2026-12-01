package llm

import (
	"encoding/json"
	"errors"
	"io"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func scaleDownToolRequest(req *qtypes.OpenAIChatRequest) ([]byte, map[string]bool, error) {
	if req == nil || len(req.Tools) == 0 || len(req.Tools) > 64 {
		return nil, nil, errors.New("llm/scaledown: toolcall requires 1 to 64 function tools")
	}
	if req.Stream || req.ResponseFormat != nil || (req.ParallelTools != nil && *req.ParallelTools) || (req.N != nil && *req.N != 1) {
		return nil, nil, errors.New("llm/scaledown: toolcall supports one non-streamed function call, without response_format")
	}
	allowed := make(map[string]bool, len(req.Tools))
	for _, tool := range req.Tools {
		t, _ := tool.(map[string]any)
		f, _ := t["function"].(map[string]any)
		name, _ := f["name"].(string)
		parameters, _ := f["parameters"].(map[string]any)
		if t["type"] != "function" || strings.TrimSpace(name) == "" || allowed[name] || parameters == nil {
			return nil, nil, errors.New("llm/scaledown: tools must be uniquely named functions with parameter schemas")
		}
		allowed[name] = true
	}
	messages := make([]qtypes.OpenAIChatMessage, 0, len(req.Messages))
	hasUser := false
	for _, message := range req.Messages {
		switch message.Role {
		case "developer":
			message.Role = "system"
		case "system", "assistant", "tool", "user":
		default:
			return nil, nil, errors.New("llm/scaledown: unsupported message role")
		}
		content, empty := withoutProviderHistory(message.Content)
		if empty && len(message.ToolCalls) == 0 {
			continue
		}
		if (empty || content == nil) && message.Role == "assistant" && len(message.ToolCalls) != 0 {
			message.Content = nil
		} else {
			s, err := textOnlyContent(content)
			if err != nil {
				return nil, nil, err
			}
			message.Content = s
			hasUser = hasUser || (message.Role == "user" && strings.TrimSpace(s) != "")
		}
		messages = append(messages, message)
	}
	if !hasUser {
		return nil, nil, errors.New("llm/scaledown: toolcall requires a user message")
	}
	payload := map[string]any{"model": "toolcall", "messages": messages, "tools": req.Tools}
	if req.ToolChoice != nil {
		switch choice := req.ToolChoice.(type) {
		case string:
			if choice != "auto" && choice != "required" {
				return nil, nil, errors.New("llm/scaledown: toolcall cannot decline a tool")
			}
		case map[string]any:
			f, _ := choice["function"].(map[string]any)
			name, _ := f["name"].(string)
			if choice["type"] != "function" || !allowed[name] {
				return nil, nil, errors.New("llm/scaledown: tool_choice must select an offered function")
			}
			allowed = map[string]bool{name: true}
		default:
			return nil, nil, errors.New("llm/scaledown: invalid tool_choice")
		}
		payload["tool_choice"] = req.ToolChoice
	}
	raw, err := json.Marshal(payload)
	return raw, allowed, err
}

func writeScaleDownToolResult(out io.Writer, raw []byte, allowed map[string]bool) error {
	var result struct {
		Model   string
		Choices []struct {
			Finish  string `json:"finish_reason"`
			Message struct {
				Role    string
				Content json.RawMessage
				Tools   []struct {
					ID, Type string
					Function qtypes.OpenAIToolFunction
				} `json:"tool_calls"`
			}
		}
		Usage struct {
			Input  *int `json:"prompt_tokens"`
			Output *int `json:"completion_tokens"`
			Total  *int `json:"total_tokens"`
		}
	}
	if json.Unmarshal(raw, &result) != nil || result.Model != "toolcall" || len(result.Choices) != 1 {
		return errors.New("llm/scaledown: invalid toolcall completion")
	}
	choice := result.Choices[0]
	if choice.Finish != "tool_calls" || choice.Message.Role != "assistant" || string(choice.Message.Content) != "null" || len(choice.Message.Tools) != 1 {
		return errors.New("llm/scaledown: expected exactly one tool call and no text")
	}
	call := choice.Message.Tools[0]
	var args map[string]json.RawMessage
	if call.Type != "function" || strings.TrimSpace(call.ID) == "" || !allowed[call.Function.Name] || json.Unmarshal([]byte(call.Function.Arguments), &args) != nil || args == nil {
		return errors.New("llm/scaledown: invalid function call or arguments")
	}
	u := result.Usage
	if u.Input == nil || u.Output == nil || u.Total == nil || *u.Input <= 0 || *u.Input > 1<<30 || *u.Output < 0 || *u.Output > 1<<30 || *u.Total != *u.Input+*u.Output {
		return errors.New("llm/scaledown: invalid toolcall usage")
	}
	// Validate the whole reply before releasing any tool arguments to the caller.
	if err := writeAnthropicToolStart(out, 0, call.ID, call.Function.Name); err != nil {
		return err
	}
	if err := writeAnthropicToolDelta(out, 0, call.Function.Arguments); err != nil {
		return err
	}
	if err := writeAnthropicToolStop(out, 0); err != nil {
		return err
	}
	return writeAnthropicStop(out, "tool_use", &openAIStreamUsage{PromptTokens: *u.Input, CompletionTokens: *u.Output, TotalTokens: *u.Total}, nil, nil, nil)
}
