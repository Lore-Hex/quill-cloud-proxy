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
	for model, want := range map[string]bool{
		"openai/gpt-6.2-astra-ultrafast": true, " OpenAI/GPT-6-Astra-Ultrafast ": true,
		"openai/gpt-6.2-astra": false, "gpt-6.2-astra-ultrafast": false, "z-ai/glm-5.3-flash-ultrafast": false, "": false,
	} {
		if OpenAIUltrafastModel(model) != want {
			t.Errorf("OpenAIUltrafastModel(%q) != %v", model, want)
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
