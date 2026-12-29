package main

import (
	"context"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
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

// The selector is charged by the size of what it gets, so it gets short IDs. The
// model that it picks may be Gemini, which needs the signature.
func TestPolyphemusSelectorGetsNoGeminiSignatures(t *testing.T) {
	signed := "function-call-1" + types.AIStudioSignatureMarker + strings.Repeat("A", 4096)
	charged := map[string]int{}
	for _, id := range []string{signed, types.PlainToolID(signed)} {
		req := selectionTestRequest()
		req.Messages = append(req.Messages,
			types.OpenAIChatMessage{Role: "assistant", ToolCalls: []types.OpenAIToolCall{{ID: id, Type: "function", Function: types.OpenAIToolFunction{Name: "f", Arguments: "{}"}}}},
			types.OpenAIChatMessage{Role: "tool", ToolCallID: id, Content: "ok"})
		gateway, sent := &selectionGatewayStub{}, ""
		selector := selectionStub(func(_ context.Context, messages string, _ llm.SelectionControls, _ string) (*llm.ModelSelection, error) {
			sent = messages
			return &llm.ModelSelection{Model: "gemini-3.8-flash"}, nil
		})
		if _, err := preparePolyphemus(context.Background(), req, gateway, selector, "private-key", "log"); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(sent, "AAAA") || strings.Count(sent, types.PlainToolID(signed)) != 2 {
			t.Errorf("the selector got %d characters", len(sent))
		}
		if req.Messages[1].ToolCalls[0].ID != id || req.Messages[2].ToolCallID != id {
			t.Error("the chosen model lost the signature")
		}
		charged[id] = gateway.usage.InputTokens
	}
	if charged[signed] == 0 || charged[signed] != charged[types.PlainToolID(signed)] {
		t.Errorf("charged for %v tokens", charged)
	}
}
