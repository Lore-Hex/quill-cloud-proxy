package llm

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// OpenAI has no model called ...-ultrafast: the route is the plain model with
// service_tier ultrafast on the Responses API, with or without tools, on our
// key and on the customer's.
func TestUltrafastRouteAsksForTheTierOnResponses(t *testing.T) {
	for route, native := range map[string]string{
		"gpt-6-astra-ultrafast": "gpt-6-astra", "gpt-6.2-astra-ultrafast": "gpt-6.2-astra",
	} {
		for _, tools := range [][]any{nil, responsesTestTool()} {
			for _, callerTier := range []string{"", "default", "priority"} {
				for _, byok := range []bool{false, true} {
					req := &qtypes.OpenAIChatRequest{Model: "openai/" + route, ServiceTier: callerTier, Tools: tools,
						Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "hello"}}}
					body, err := adapter.ToAnthropic(req, req.Model)
					if err != nil {
						t.Fatal(err)
					}
					calls := 0
					client := &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
						calls++
						var wire map[string]any
						if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
							t.Fatal(err)
						}
						if r.URL.Path != "/v1/responses" || wire["model"] != native || wire["service_tier"] != "ultrafast" ||
							wire["stream"] != true || wire["store"] != false || wire["messages"] != nil {
							t.Fatalf("path=%s wire=%v", r.URL.Path, wire)
						}
						events := responsesTestSSE(`{"type":"response.output_text.delta","delta":"hi"}`,
							strings.Replace(responsesTestTerminal, `"default"`, `"ultrafast"`, 1))
						return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(events))}, nil
					})}
					var out bytes.Buffer
					options := InvokeOptions{Provider: "openai", UpstreamModel: route}
					if byok {
						options.ProviderAPIKey = "fixture"
						err = invokeOpenAICompatibleBYOKStreamingWithClient(t.Context(), client, "openai", req, body, &out, options)
					} else {
						credits := &openAICompatibleClient{provider: "openai", baseURL: directBaseURL("openai"), apiKey: "fixture", httpc: client}
						err = credits.InvokeStreaming(t.Context(), req, body, &out, options)
					}
					if err != nil || calls != 1 {
						t.Fatalf("%s byok=%v: calls=%d err=%v", route, byok, calls, err)
					}
					result, err := adapter.CollectAnthropicText(&out)
					if err != nil || result.Text != "hi" || result.Usage == nil || result.Usage.ServiceTier != "ultrafast" {
						t.Fatalf("result=%+v err=%v", result, err)
					}
				}
			}
		}
	}
}

func TestUltrafastIsOnlyTheReviewedOpenAIRoutes(t *testing.T) {
	for _, tc := range []struct{ provider, model string }{
		{"openai", "gpt-6.2-astra"}, {"openai", "gpt-6.3-astra-ultrafast"}, {"openai", "gpt-5.5-ultrafast"},
		{"fireworks", "gpt-6-astra-ultrafast"}, {"openrouter", "gpt-6-astra-ultrafast"},
	} {
		if got, ok := openAIUltrafastBase(tc.provider, tc.model); ok || got != tc.model {
			t.Errorf("%s %s became %s", tc.provider, tc.model, got)
		}
	}
}

func TestUltrafastStandardRouteIsUnchanged(t *testing.T) {
	req := &qtypes.OpenAIChatRequest{Model: "openai/gpt-6.2-astra", Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "hello"}}}
	body, err := adapter.ToAnthropic(req, req.Model)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := PrepareChatRequest("openai", "gpt-6.2-astra", req, body, []ChatMessage{{Role: "user", Content: "hello"}}, ChatPreparationOptions{})
	if err != nil || prepared.NativeResponses || prepared.Path != "/chat/completions" || !bytes.Contains(prepared.Bytes, []byte(`"service_tier":"default"`)) {
		t.Fatalf("%+v %s %v", prepared, prepared.Bytes, err)
	}
}

// A caller who moves from the plain model to its Ultrafast name keeps every
// reasoning control that worked: the plain model answers these on Chat.
func TestUltrafastTakesTheReasoningControlsOfThePlainModel(t *testing.T) {
	for name, tc := range map[string]struct {
		req      qtypes.OpenAIChatRequest
		thinking any
		native   bool
		effort   any
		refused  bool
	}{
		"none":             {},
		"switch":           {req: qtypes.OpenAIChatRequest{Reasoning: true}, effort: "medium"},
		"enabled":          {req: qtypes.OpenAIChatRequest{Reasoning: map[string]any{"enabled": true}}, effort: "medium"},
		"effort":           {req: qtypes.OpenAIChatRequest{ReasoningEffort: "high"}, effort: "high"},
		"summary":          {req: qtypes.OpenAIChatRequest{Reasoning: map[string]any{"effort": "low", "summary": "detailed"}}, effort: "low"},
		"adaptive message": {thinking: map[string]any{"type": "adaptive"}, native: true},
		"off":              {req: qtypes.OpenAIChatRequest{Reasoning: map[string]any{"enabled": false}}, refused: true},
		"budget":           {req: qtypes.OpenAIChatRequest{Reasoning: map[string]any{"max_tokens": float64(2000)}}, refused: true},
	} {
		for _, model := range []string{"gpt-6-astra", "gpt-6.2-astra"} {
			prepare := func(upstream string) (PreparedChatRequest, error) {
				req := tc.req
				req.Model, req.Messages = "openai/"+upstream, []qtypes.OpenAIChatMessage{{Role: "user", Content: "hello"}}
				body, err := adapter.ToAnthropic(&req, req.Model)
				if err != nil {
					t.Fatal(err)
				}
				if tc.native {
					body.NativeContent, body.Thinking = true, tc.thinking
				}
				return PrepareChatRequest("openai", upstream, &req, body, []ChatMessage{{Role: "user", Content: "hello"}}, ChatPreparationOptions{})
			}
			_, plain := prepare(model)
			got, err := prepare(model + "-ultrafast")
			if (plain != nil) != tc.refused || (err != nil) != tc.refused {
				t.Fatalf("%s %s: plain=%v ultrafast=%v", name, model, plain, err)
			}
			if tc.refused {
				continue
			}
			var wire struct{ Reasoning map[string]any }
			if err := json.Unmarshal(got.Bytes, &wire); err != nil || wire.Reasoning["effort"] != tc.effort || wire.Reasoning["summary"] != nil {
				t.Fatalf("%s %s: %s %v", name, model, got.Bytes, err)
			}
		}
	}
}

func TestUltrafastIgnoresChatOptionsLeftAtTheirDefault(t *testing.T) {
	zero, some, no, yes, none := 0.0, 0.5, false, true, 0
	for _, tc := range []struct {
		req qtypes.OpenAIChatRequest
		ok  bool
	}{
		{qtypes.OpenAIChatRequest{FrequencyPenalty: &zero, PresencePenalty: &zero, Logprobs: &no, TopLogprobs: &none}, true},
		{qtypes.OpenAIChatRequest{FrequencyPenalty: &some}, false},
		{qtypes.OpenAIChatRequest{PresencePenalty: &some}, false},
		{qtypes.OpenAIChatRequest{Logprobs: &yes}, false},
	} {
		req := tc.req
		req.Model, req.Messages = "openai/gpt-6-astra-ultrafast", []qtypes.OpenAIChatMessage{{Role: "user", Content: "hello"}}
		body, err := adapter.ToAnthropic(&req, req.Model)
		if err != nil {
			t.Fatal(err)
		}
		got, err := PrepareChatRequest("openai", "gpt-6-astra-ultrafast", &req, body, []ChatMessage{{Role: "user", Content: "hello"}}, ChatPreparationOptions{})
		if (err == nil) != tc.ok || bytes.Contains(got.Bytes, []byte("penalty")) || bytes.Contains(got.Bytes, []byte("logprobs")) {
			t.Errorf("%+v: %s %v", tc, got.Bytes, err)
		}
	}
}

// The closing events repeat the whole answer in one event.
func TestResponsesStreamTakesALongAnswer(t *testing.T) {
	part := strings.Repeat("long answer ", 1000)
	var events []string
	for range 200 {
		events = append(events, `{"type":"response.output_text.delta","delta":"`+part+`"}`)
	}
	events = append(events, `{"type":"response.output_text.done","text":"`+strings.Repeat(part, 200)+`"}`,
		strings.Replace(responsesTestTerminal, `"default"`, `"ultrafast"`, 1))
	var out bytes.Buffer
	if err := translateOpenAIResponsesStream(strings.NewReader(responsesTestSSE(events...)), &out); err != nil {
		t.Fatal(err)
	}
	result, err := adapter.CollectAnthropicText(&out)
	if err != nil || len(result.Text) != 200*len(part) || result.Usage == nil || result.Usage.ServiceTier != "ultrafast" {
		t.Fatalf("%d bytes, usage %+v, err %v", len(result.Text), result.Usage, err)
	}
}

func TestUltrafastTakesThePromptCacheOptionsOfThePlainModel(t *testing.T) {
	for _, tc := range []struct {
		options map[string]any
		ok      bool
	}{
		{map[string]any{"mode": "explicit"}, true},
		{map[string]any{"mode": "implicit", "ttl": "30m"}, true},
		// Responses would write these for 12 hours at twice the price charged.
		{map[string]any{"ttl": "12h"}, false},
	} {
		req := qtypes.OpenAIChatRequest{Model: "openai/gpt-6.2-astra-ultrafast", PromptCacheOptions: tc.options,
			Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: "hello"}}}
		body, err := adapter.ToAnthropic(&req, req.Model)
		if err != nil {
			t.Fatal(err)
		}
		got, err := PrepareChatRequest("openai", "gpt-6.2-astra-ultrafast", &req, body, []ChatMessage{{Role: "user", Content: "hello"}}, ChatPreparationOptions{})
		if (err == nil) != tc.ok {
			t.Errorf("%v: %v", tc.options, err)
			continue
		}
		var wire struct {
			Options map[string]any `json:"prompt_cache_options"`
		}
		if tc.ok && (json.Unmarshal(got.Bytes, &wire) != nil || !reflect.DeepEqual(wire.Options, tc.options)) {
			t.Errorf("%v: sent %s", tc.options, got.Bytes)
		}
	}
}
