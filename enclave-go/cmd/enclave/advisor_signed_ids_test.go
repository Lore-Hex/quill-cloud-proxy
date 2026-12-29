package main

import (
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// A Gemini signature must not make a conversation look longer to the models that
// never get it, or an advisor is asked for a summary that nobody needs.
func TestEstimateLeavesOutGeminiSignatures(t *testing.T) {
	history := func(id string) []types.OpenAIChatMessage {
		return []types.OpenAIChatMessage{
			{Role: "assistant", ToolCalls: []types.OpenAIToolCall{{ID: id, Type: "function"}}},
			{Role: "tool", ToolCallID: id, Content: "ok"},
		}
	}
	for _, marker := range []string{types.VertexSignatureMarker, types.AIStudioSignatureMarker} {
		signed := "call_1" + marker + strings.Repeat("A", 4096)
		messages := history(signed)
		if got, want := advisorEstimatedMessageTokens(messages), advisorEstimatedMessageTokens(history(types.PlainToolID(signed))); got != want {
			t.Errorf("%s: %d tokens, want %d", marker, got, want)
		}
		if messages[0].ToolCalls[0].ID != signed {
			t.Error("the estimate changed the request")
		}
	}
}
