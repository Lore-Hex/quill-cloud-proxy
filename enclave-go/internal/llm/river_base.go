package llm

import (
	"encoding/json"
	"net/http"
	"strings"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func invalidRiverBaseInput() error {
	return &upstreamHTTPError{status: http.StatusBadRequest, body: "River-1-Base requires a single user text prompt without system messages, tools, reasoning or structured output"}
}

// There is no chat template. Check the normalized history before media fetches
// and use only the prepared prompt (never the original, possibly sensitive text).
func riverBaseInput(req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) bool {
	if req == nil || body == nil || req.Model != riverBaseModel ||
		len(req.Messages) != 1 || req.Messages[0].Role != "user" || req.Messages[0].Name != "" ||
		len(req.Messages[0].ToolCalls) != 0 || req.Messages[0].ToolCallID != "" ||
		body.System != "" || body.SystemRaw != nil || len(body.Messages) != 1 || body.Messages[0].Role != "user" ||
		len(body.Tools) != 0 || body.ToolChoice != nil || body.Thinking != nil || body.OutputConfig != nil ||
		len(req.Tools) != 0 || req.ToolChoice != nil || req.Reasoning != nil || req.ReasoningEffort != "" ||
		len(req.ResponseFormat) != 0 || len(req.WebSearchOptions) != 0 || req.Prediction != nil ||
		req.PromptCacheKey != "" || len(req.PromptCacheOptions) != 0 || (req.N != nil && *req.N != 1) ||
		req.TopA != nil || req.MinP != nil || req.RepetitionPenalty != nil || req.Seed != nil ||
		len(req.LogitBias) != 0 || req.Logprobs != nil || req.TopLogprobs != nil {
		return false
	}
	return riverPrompt(body.Messages[0].Content) != ""
}

func riverPrompt(content any) string {
	switch v := content.(type) {
	case string:
		return v
	case []qtypes.ChatContentPart:
		if len(v) == 1 && v[0].Type == "text" {
			return v[0].Text
		}
	default:
		if blocks, ok := anthropicContentBlocks(content); ok && len(blocks) == 1 && blocks[0]["type"] == "text" {
			text, _ := blocks[0]["text"].(string)
			return text
		}
	}
	return ""
}

func riverBasePayload(wire openAICompatibleRequest) (any, error) {
	if len(wire.Messages) != 1 || wire.Messages[0].Role != "user" || len(wire.Messages[0].ToolCalls) != 0 ||
		wire.Messages[0].ToolCallID != "" || wire.Model != riverBaseNative || len(wire.Tools) != 0 {
		return nil, invalidRiverBaseInput()
	}
	prompt := riverPrompt(wire.Messages[0].Content)
	if prompt == "" {
		return nil, invalidRiverBaseInput()
	}
	return struct {
		Model            string                        `json:"model"`
		Prompt           string                        `json:"prompt"`
		Stream           bool                          `json:"stream"`
		StreamOptions    openAICompatibleStreamOptions `json:"stream_options"`
		MaxTokens        int                           `json:"max_tokens,omitempty"`
		Temperature      *float64                      `json:"temperature,omitempty"`
		TopP             *float64                      `json:"top_p,omitempty"`
		TopK             *int                          `json:"top_k,omitempty"`
		Stop             any                           `json:"stop,omitempty"`
		FrequencyPenalty *float64                      `json:"frequency_penalty,omitempty"`
		PresencePenalty  *float64                      `json:"presence_penalty,omitempty"`
	}{
		Model: riverBaseNative, Prompt: prompt, Stream: true, StreamOptions: openAICompatibleStreamOptions{IncludeUsage: true},
		MaxTokens: wire.MaxTokens, Temperature: wire.Temperature, TopP: wire.TopP, TopK: wire.TopK, Stop: wire.Stop,
		FrequencyPenalty: wire.FrequencyPenalty, PresencePenalty: wire.PresencePenalty,
	}, nil
}

// Only a raw text choice followed by a single metered trailer is valid.
// The shared strict translator still verifies model, ID, finish and [DONE].
func riverBaseEvent(payload string, finished, metered bool) (json.RawMessage, bool) {
	var event struct {
		ID        string
		Object    string
		Choices   []map[string]json.RawMessage
		Usage     json.RawMessage
		Estimated bool `json:"usage_estimated"`
	}
	if metered || !plainUniqueKeys(json.NewDecoder(strings.NewReader(payload))) ||
		json.Unmarshal([]byte(payload), &event) != nil || event.ID == "" || event.Object != "text_completion" ||
		event.Choices == nil || event.Estimated {
		return nil, false
	}
	if finished {
		count, ok := parseStrictUsage(event.Usage)
		return nil, len(event.Choices) == 0 && ok && count.prompt > 0 && count.completion > 0 &&
			count.reasoning == 0 && count.created == 0
	}
	if len(event.Choices) != 1 || (event.Usage != nil && string(event.Usage) != "null") {
		return nil, false
	}
	choice := event.Choices[0]
	text := choice["text"]
	finish := string(choice["finish_reason"])
	return text, len(text) > 0 && text[0] == '"' && string(choice["index"]) == "0" &&
		(finish == "" || finish == "null" || finish == `"stop"` || finish == `"length"`) &&
		nullExcept(choice, "index", "text", "finish_reason", "matched_stop")
}
