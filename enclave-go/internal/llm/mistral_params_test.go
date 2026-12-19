package llm

import (
	"encoding/json"
	"reflect"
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

// An effort can arrive in four places. On adds nothing, and the API refuses the
// objects themselves.
func TestMistral5ReadsTheEffortFromEveryField(t *testing.T) {
	native := func(thinking any, effort string) *qtypes.AnthropicMessagesRequest {
		return &qtypes.AnthropicMessagesRequest{NativeContent: true, Thinking: thinking, OutputConfig: map[string]any{"effort": effort}}
	}
	for _, tc := range []struct {
		name string
		req  *qtypes.OpenAIChatRequest
		body *qtypes.AnthropicMessagesRequest
		want any
	}{
		{"reasoning enabled", &qtypes.OpenAIChatRequest{Reasoning: map[string]any{"enabled": true}}, nil, nil},
		{"bare true", &qtypes.OpenAIChatRequest{Reasoning: true}, nil, nil},
		{"on with an effort", &qtypes.OpenAIChatRequest{Reasoning: map[string]any{"enabled": true, "effort": "xhigh"}}, nil, "high"},
		{"bare effort word", &qtypes.OpenAIChatRequest{Reasoning: "medium"}, nil, "low"},
		{"blank effort", &qtypes.OpenAIChatRequest{ReasoningEffort: "  "}, nil, nil},
		{"thinking enabled", &qtypes.OpenAIChatRequest{}, &qtypes.AnthropicMessagesRequest{Thinking: map[string]any{"type": "enabled"}}, nil},
		{"native thinking budget", nil, native(map[string]any{"type": "enabled", "budget_tokens": 4096}, ""), nil},
		{"native adaptive with an effort", nil, native(map[string]any{"type": "adaptive"}, "medium"), "low"},
		{"native effort beside the request built from it", &qtypes.OpenAIChatRequest{Reasoning: map[string]any{"type": "adaptive"}}, native(map[string]any{"type": "adaptive"}, "max"), "max"},
	} {
		body := tc.body
		if body == nil {
			body = &qtypes.AnthropicMessagesRequest{}
		}
		wire := mistralWire(t, "mistral", "mistral-5-flash", tc.req, body)
		if wire["reasoning_effort"] != tc.want {
			t.Errorf("%s: reasoning_effort = %v, want %v", tc.name, wire["reasoning_effort"], tc.want)
		}
		for _, key := range []string{"reasoning", "thinking"} {
			if value, present := wire[key]; present {
				t.Errorf("%s: was sent %s=%v, which the API refuses", tc.name, key, value)
			}
		}
	}
}

// Off cannot be honoured. It must reach the provider as a refusal, never as a
// request that reasons and bills for it.
func TestMistral5OffIsAlwaysSentAsOff(t *testing.T) {
	disabled := map[string]any{"type": "disabled"}
	for _, tc := range []struct {
		name string
		req  *qtypes.OpenAIChatRequest
		body *qtypes.AnthropicMessagesRequest
	}{
		{"enabled false", &qtypes.OpenAIChatRequest{Reasoning: map[string]any{"enabled": false}}, nil},
		{"enabled false beside an effort in the object", &qtypes.OpenAIChatRequest{Reasoning: map[string]any{"enabled": false, "effort": "medium"}}, nil},
		{"enabled false beside a top-level effort", &qtypes.OpenAIChatRequest{ReasoningEffort: "high", Reasoning: map[string]any{"enabled": false}}, nil},
		{"bare false", &qtypes.OpenAIChatRequest{Reasoning: false}, nil},
		{"bare none", &qtypes.OpenAIChatRequest{Reasoning: "none"}, nil},
		{"type disabled", &qtypes.OpenAIChatRequest{Reasoning: disabled}, nil},
		{"effort off", &qtypes.OpenAIChatRequest{ReasoningEffort: "off"}, nil},
		{"native disabled", nil, &qtypes.AnthropicMessagesRequest{NativeContent: true, Thinking: disabled}},
		{"native disabled beside an effort", nil, &qtypes.AnthropicMessagesRequest{NativeContent: true, Thinking: disabled, OutputConfig: map[string]any{"effort": "high"}}},
	} {
		body := tc.body
		if body == nil {
			body = &qtypes.AnthropicMessagesRequest{}
		}
		if wire := mistralWire(t, "mistral", "mistral-5-flash", tc.req, body); wire["reasoning_effort"] != "none" {
			t.Errorf("%s: reasoning_effort = %v, want none", tc.name, wire["reasoning_effort"])
		}
	}
}

// The request is shared: a fallback attempt on another host is built from it
// next and must still hold what the client sent.
func TestMistral5LeavesTheSharedRequestAlone(t *testing.T) {
	temperature, topP, penalty := 0.7, 0.9, 0.5
	topK, seed, logprobs := 40, 7, true
	req := &qtypes.OpenAIChatRequest{
		FrequencyPenalty: &penalty, PresencePenalty: &penalty, Seed: &seed, Logprobs: &logprobs,
		Reasoning: map[string]any{"enabled": true, "effort": "medium"},
	}
	body := &qtypes.AnthropicMessagesRequest{Temperature: &temperature, TopP: &topP, TopK: &topK}
	before := mistralWire(t, "together", "mistralai/mistral-5-flash", req, body)
	wire := mistralWire(t, "mistral", "mistral-5-flash", req, body)
	// Refused by every Mistral model, so these stay and the caller is told.
	for _, key := range []string{"top_k", "seed", "logprobs"} {
		if wire[key] != before[key] || wire[key] == nil {
			t.Errorf("%s = %v, want the client's %v", key, wire[key], before[key])
		}
	}
	after := mistralWire(t, "together", "mistralai/mistral-5-flash", req, body)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("the fallback attempt changed:\nbefore %v\nafter  %v", before, after)
	}
}

func TestKeepsReasoningOffOnlyForMistral5(t *testing.T) {
	off := map[string]any{"enabled": false}
	for _, tc := range []struct {
		name string
		req  *qtypes.OpenAIChatRequest
		want bool
	}{
		{"nil", nil, false},
		{"off", &qtypes.OpenAIChatRequest{Model: "mistralai/mistral-5-flash", Reasoning: off}, true},
		{"effort none", &qtypes.OpenAIChatRequest{Model: "mistralai/mistral-5-nano", ReasoningEffort: "none"}, true},
		{"off with the family as a fallback", &qtypes.OpenAIChatRequest{Model: "other/model", Models: []string{"mistralai/mistral-5-flash"}, Reasoning: off}, true},
		{"an effort", &qtypes.OpenAIChatRequest{Model: "mistralai/mistral-5-flash", ReasoningEffort: "high"}, false},
		{"no setting", &qtypes.OpenAIChatRequest{Model: "mistralai/mistral-5-flash"}, false},
		{"off on another model", &qtypes.OpenAIChatRequest{Model: "mistralai/mistral-large-4", Reasoning: off}, false},
	} {
		if got := KeepsReasoningOff(tc.req); got != tc.want {
			t.Errorf("%s: KeepsReasoningOff = %v, want %v", tc.name, got, tc.want)
		}
	}
}
