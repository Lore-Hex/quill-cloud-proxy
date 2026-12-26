//go:build llm_multi

package llm

import (
	"encoding/json"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/bedrock"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Each of the bodies that carry a Claude request sends one of Anthropic's own
// tools, and the choice of it, as they came.
func TestAnthropicBuiltinToolOnEveryClaudeWire(t *testing.T) {
	const tools = `[{"max_characters":10000,"name":"str_replace_based_edit_tool","type":"text_editor_20250728"}]`
	body := &qtypes.AnthropicMessagesRequest{
		MaxTokens:  64,
		Messages:   []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}},
		ToolChoice: &qtypes.AnthropicToolChoice{Type: "tool", Name: "str_replace_based_edit_tool"},
	}
	if err := json.Unmarshal([]byte(tools), &body.Tools); err != nil {
		t.Fatal(err)
	}
	req := &qtypes.OpenAIChatRequest{Model: "anthropic/claude-haiku-5.5"}
	for name, wire := range map[string]any{
		"anthropic and azure": BuildAnthropicRequestShape("claude-haiku-5-5", req, body),
		"bedrock":             bedrock.BuildRequestShape(body),
		"vertex":              buildVertexAnthropicWireRequest("claude-haiku-5-5", body.Messages, body),
	} {
		encoded, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		var sent struct {
			Tools      json.RawMessage `json:"tools"`
			ToolChoice json.RawMessage `json:"tool_choice"`
		}
		if err := json.Unmarshal(encoded, &sent); err != nil {
			t.Fatal(err)
		}
		if string(sent.Tools) != tools || string(sent.ToolChoice) != `{"type":"tool","name":"str_replace_based_edit_tool"}` {
			t.Errorf("%s: tools=%s tool_choice=%s", name, sent.Tools, sent.ToolChoice)
		}
	}
}
