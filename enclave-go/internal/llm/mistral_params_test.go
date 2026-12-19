package llm

import (
	"encoding/json"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func mistralWire(t *testing.T, provider, model string, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) map[string]any {
	t.Helper()
	got := buildOpenAICompatibleRequest(provider, model, req, body, []chatMessage{{Role: "user", Content: "Reply PONG"}})
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(encoded, &wire); err != nil {
		t.Fatal(err)
	}
	return wire
}

// What an ordinary client sends: sampling settings, penalties and an effort.
func TestMistral5IsNotSentTheSettingsItRefuses(t *testing.T) {
	temperature, topP, penalty := 0.7, 0.9, 0.5
	req := func() *qtypes.OpenAIChatRequest {
		return &qtypes.OpenAIChatRequest{FrequencyPenalty: &penalty, PresencePenalty: &penalty, ReasoningEffort: "medium"}
	}
	body := func() *qtypes.AnthropicMessagesRequest {
		return &qtypes.AnthropicMessagesRequest{Temperature: &temperature, TopP: &topP, MaxTokens: 64, MaxTokensExplicit: true}
	}
	sampling := []string{"temperature", "top_p", "frequency_penalty", "presence_penalty"}
	for _, model := range []string{"mistral-5-flash", "mistral-5-nano", "mistral-5-large-2703", "mistralai/mistral-5-flash", "Mistral-5-Flash"} {
		wire := mistralWire(t, "mistral", model, req(), body())
		for _, key := range sampling {
			if value, present := wire[key]; present {
				t.Errorf("%s was sent %s=%v", model, key, value)
			}
		}
		if wire["reasoning_effort"] != "low" {
			t.Errorf("%s effort = %v, want low", model, wire["reasoning_effort"])
		}
		if wire["max_tokens"] != float64(64) {
			t.Errorf("%s max_tokens = %v, want the client's 64", model, wire["max_tokens"])
		}
	}
	// Mistral's other models, and other hosts, take all of these.
	for _, route := range [][2]string{
		{"mistral", "mistral-large-4"},
		{"mistral", "mistral-medium-3-5"},
		{"mistral", "mistral-small-2506"},
		{"mistral", "mistral-50-flash"},
		{"together", "mistralai/mistral-5-flash"},
	} {
		wire := mistralWire(t, route[0], route[1], req(), body())
		for _, key := range sampling {
			if _, present := wire[key]; !present {
				t.Errorf("%s %s lost %s", route[0], route[1], key)
			}
		}
		if wire["reasoning_effort"] != "medium" {
			t.Errorf("%s %s effort = %v, want medium", route[0], route[1], wire["reasoning_effort"])
		}
	}
}

func TestMistral5EffortRoundsDownToOneItHas(t *testing.T) {
	for _, tc := range []struct{ sent, want string }{
		{"minimal", "low"}, {"low", "low"}, {"medium", "low"},
		{"high", "high"}, {"xhigh", "high"}, {"max", "max"},
		{"none", "none"}, {"turbo", "turbo"},
	} {
		for _, req := range []*qtypes.OpenAIChatRequest{
			{ReasoningEffort: tc.sent},
			{Reasoning: map[string]any{"effort": tc.sent}},
		} {
			wire := mistralWire(t, "mistral", "mistral-5-nano", req, &qtypes.AnthropicMessagesRequest{})
			if wire["reasoning_effort"] != tc.want {
				t.Errorf("effort %q was sent as %v, want %q", tc.sent, wire["reasoning_effort"], tc.want)
			}
			if _, present := wire["reasoning"]; present {
				t.Errorf("effort %q also sent the reasoning object", tc.sent)
			}
		}
	}
	wire := mistralWire(t, "mistral", "mistral-5-nano", &qtypes.OpenAIChatRequest{}, &qtypes.AnthropicMessagesRequest{})
	if effort, present := wire["reasoning_effort"]; present {
		t.Errorf("a request with no effort was sent %v", effort)
	}
}

func TestMistral5ReasoningSwitches(t *testing.T) {
	on := []struct {
		name string
		req  *qtypes.OpenAIChatRequest
		body *qtypes.AnthropicMessagesRequest
	}{
		{"reasoning enabled", &qtypes.OpenAIChatRequest{Reasoning: map[string]any{"enabled": true}}, &qtypes.AnthropicMessagesRequest{}},
		{"thinking enabled", &qtypes.OpenAIChatRequest{}, &qtypes.AnthropicMessagesRequest{Thinking: map[string]any{"type": "enabled"}}},
		{"native thinking budget", nil, &qtypes.AnthropicMessagesRequest{NativeContent: true, Thinking: map[string]any{"type": "enabled", "budget_tokens": 4096}}},
	}
	for _, tc := range on {
		wire := mistralWire(t, "mistral", "mistral-5-flash", tc.req, tc.body)
		for _, key := range []string{"reasoning", "thinking"} {
			if value, present := wire[key]; present {
				t.Errorf("%s: was sent %s=%v, which the API refuses", tc.name, key, value)
			}
		}
	}
	// Off cannot be honoured, so the request keeps it and the provider refuses
	// it. Dropping it would reason, and bill for it, after being told not to.
	off := mistralWire(t, "mistral", "mistral-5-flash",
		&qtypes.OpenAIChatRequest{Reasoning: map[string]any{"enabled": false}}, &qtypes.AnthropicMessagesRequest{})
	if _, present := off["reasoning"]; !present {
		t.Error("reasoning off was dropped silently")
	}
	off = mistralWire(t, "mistral", "mistral-5-flash",
		nil, &qtypes.AnthropicMessagesRequest{NativeContent: true, Thinking: map[string]any{"type": "disabled"}})
	if _, present := off["thinking"]; !present {
		t.Error("thinking disabled was dropped silently")
	}
}
