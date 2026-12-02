package llm

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const toolcallReply = `{"model":"toolcall","choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"type":"function","id":"call_test","function":{"name":"select_label","arguments":"{}"}}]}}],"usage":{"prompt_tokens":128,"completion_tokens":128,"total_tokens":256}}`

func sampleScaleDownToolRequest() *qtypes.OpenAIChatRequest {
	r := scaleDownRequest("toolcall", "Choose a label")
	r.Tools = []any{map[string]any{"type": "function", "function": map[string]any{"name": "select_label", "parameters": map[string]any{"type": "object"}}}}
	r.ToolChoice = map[string]any{"type": "function", "function": map[string]any{"name": "select_label"}}
	return r
}

func TestScaleDownToolcallRoundTrip(t *testing.T) {
	calls := 0
	client := &openAICompatibleClient{provider: "scaledown", baseURL: "https://api.scaledown.xyz", apiKey: "test-key", httpc: &http.Client{Transport: preparationTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://api.scaledown.ai/v1/chat/completions" || r.Header.Get("x-api-key") != "test-key" || r.Header.Get("Authorization") != "" {
			t.Fatal("wrong destination or auth")
		}
		var wire map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil || len(wire) != 4 || string(wire["model"]) != `"toolcall"` || wire["tools"] == nil || wire["messages"] == nil || wire["tool_choice"] == nil {
			t.Fatal("wrong fields on wire", err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(toolcallReply)), Header: make(http.Header)}, nil
	})}}
	// Keep the real measured request guard; only replace the actual network.
	client.httpc = lockProviderHTTPClient(client.httpc)
	req := sampleScaleDownToolRequest()
	req.Metadata = map[string]any{"internal": "must not be forwarded"}
	var out bytes.Buffer
	if err := client.InvokeStreaming(t.Context(), req, nil, &out, InvokeOptions{UsageType: "credits", UpstreamModel: "toolcall"}); err != nil {
		t.Fatal(err)
	}
	got, err := adapter.CollectAnthropicTextStrict(&out)
	if err != nil || calls != 1 || got.Text != "" || got.FinishReason != "tool_calls" || len(got.ToolCalls) != 1 || got.ToolCalls[0].CallID != "call_test" || got.ToolCalls[0].Arguments != "{}" || got.ToolCalls[0].Name != "select_label" || got.Usage == nil || got.Usage.InputTokens != 128 || got.Usage.OutputTokens != 128 || InputOnlyModel("scaledown/toolcall") {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
}

func TestScaleDownToolcallRejectsInvalidCompletionBeforeOutput(t *testing.T) {
	for _, edit := range [][2]string{
		{`"toolcall"`, `"other"`}, {`"tool_calls","message"`, `"stop","message"`},
		{`"content":null`, `"content":""`}, {`"select_label"`, `"not_offered"`}, {`"{}"`, `"[]"`},
		{`"id":"call_test"`, `"id":""`}, {`"completion_tokens":128,`, ""}, {`"total_tokens":256`, `"total_tokens":128`},
	} {
		var out bytes.Buffer
		err := writeScaleDownToolResult(&out, []byte(strings.Replace(toolcallReply, edit[0], edit[1], 1)), map[string]bool{"select_label": true})
		if err == nil || out.Len() != 0 {
			t.Errorf("accepted invalid field %s", edit[0])
		}
	}
}

func TestScaleDownToolcallHistoryAndForcedChoice(t *testing.T) {
	req := sampleScaleDownToolRequest()
	req.Tools = append(req.Tools, map[string]any{"type": "function", "function": map[string]any{"name": "other", "parameters": map[string]any{"type": "object"}}})
	req.Messages = append(req.Messages,
		qtypes.OpenAIChatMessage{Role: "assistant", Content: []any{map[string]any{"type": "thinking", "thinking": "private-history"}}, ToolCalls: []qtypes.OpenAIToolCall{{ID: "prior_call", Type: "function", Function: qtypes.OpenAIToolFunction{Name: "select_label", Arguments: "{}"}}}},
		qtypes.OpenAIChatMessage{Role: "tool", ToolCallID: "prior_call", Content: "ok"},
		qtypes.OpenAIChatMessage{Role: "user", Content: "Choose another label"},
	)
	raw, allowed, err := scaleDownToolRequest(req)
	if err != nil || bytes.Contains(raw, []byte("private-history")) || !bytes.Contains(raw, []byte(`"tool_call_id":"prior_call"`)) || !bytes.Contains(raw, []byte(`"content":null,"tool_calls"`)) || !allowed["select_label"] || allowed["other"] {
		t.Fatal("lost client tool history, exposed provider history, or ignored forced choice", err)
	}
}

func TestScaleDownToolcallRejectsUnsupportedRequests(t *testing.T) {
	for _, change := range []func(*qtypes.OpenAIChatRequest){
		func(r *qtypes.OpenAIChatRequest) { r.Stream = true }, func(r *qtypes.OpenAIChatRequest) { v := true; r.ParallelTools = &v },
		func(r *qtypes.OpenAIChatRequest) { r.ToolChoice = "none" }, func(r *qtypes.OpenAIChatRequest) {
			r.ToolChoice = map[string]any{"type": "function", "function": map[string]any{"name": "unknown"}}
		},
		func(r *qtypes.OpenAIChatRequest) { r.Tools = nil }, func(r *qtypes.OpenAIChatRequest) { r.Tools = append(r.Tools, r.Tools[0]) },
		func(r *qtypes.OpenAIChatRequest) { r.ResponseFormat = map[string]any{} }, func(r *qtypes.OpenAIChatRequest) { r.Messages = nil },
	} {
		req := sampleScaleDownToolRequest()
		change(req)
		if _, _, err := scaleDownToolRequest(req); err == nil {
			t.Error("accepted unsupported request")
		}
	}
}
