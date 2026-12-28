package llm

import (
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// The limit is the one on the wire, whether it is the caller's, has room for a
// thinking budget added, or is the default of a model that thinks adaptively.
func TestAnthropicOutputLimitIsTheOneSent(t *testing.T) {
	limit := 128
	for _, tc := range []struct {
		name, model, effort string
		max                 *int
		want                int
	}{
		{"caller's limit", "anthropic/claude-haiku-5.5", "", &limit, 128},
		{"caller's limit beside adaptive thinking", "anthropic/claude-opus-5.5", "high", &limit, 128},
		{"room for a thinking budget", "us.anthropic.claude-haiku-4-5-20251001-v1:0", "low", &limit, 1024 + 128},
		{"no limit", "claude-opus-5-5", "", nil, AnthropicThinkingDefaultMaxTokens},
	} {
		req := &qtypes.OpenAIChatRequest{Model: tc.model, MaxTokens: tc.max, ReasoningEffort: tc.effort, Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "Hi"}}}
		body, err := adapter.ToAnthropic(req, tc.model)
		if err != nil {
			t.Fatal(err)
		}
		sent := BuildAnthropicRequestShape(tc.model, req, body).(anthropicWireRequest).MaxTokens
		if got := AnthropicOutputLimit(tc.model, req, body); got != sent || got != tc.want {
			t.Errorf("%s: %d, sent %d, want %d", tc.name, got, sent, tc.want)
		}
	}
	if got := AnthropicOutputLimit("claude-opus-5-5", &qtypes.OpenAIChatRequest{}, nil); got != 0 {
		t.Errorf("no request: %d", got)
	}
}
