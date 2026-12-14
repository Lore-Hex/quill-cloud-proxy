//go:build llm_multi

package llm

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestManagedTextWire(t *testing.T) {
	for _, item := range []string{
		`{"model":"id","messages":[{"content":[{"type":"image_url"}]}]}`,
		`{"model":"id","messages":[{"content":"OK"}],"tools":[{"type":"web_search"}]}`,
		`{"model":"id","messages":[{"content":"OK"}],"service_tier":"flex"}`,
		`{"model":"other","messages":[{"content":"OK"}]}`,
	} {
		var wire any
		if json.Unmarshal([]byte(item), &wire) != nil || defaultTextWire(wire, "id") {
			t.Fatal("accepted non-text tariff or mismatched ID")
		}
	}
}

func TestManagedTextDispatch(t *testing.T) {
	for _, tc := range []struct{ slug, host, path, native string }{
		{"particle", "api.particle.ai", "/v1", "deepseek-ai/deepseek-v41-flash-1017"},
		{"primalabs", "api.primalabs.ai", "/v1", "primalabs-ai/Kimi-K3.1-Pro"},
		{"liquid", "api.liquid.ai", "/openai/v1", "lfm3-1.7b"},
		{"inference-net", "api.inference.net", "/v1", "ergo-1.0"},
	} {
		t.Run(tc.slug, func(t *testing.T) {
			key := "fixture-" + tc.slug
			clients := newBootstrapDirectClients(map[string]string{tc.slug: key})
			client := clients[tc.slug]
			if !approvedProviderHost(tc.host) {
				if client != nil {
					t.Fatal("client outside compiled policy")
				}
				return
			}
			if client == nil {
				t.Fatal("missing client")
			}
			calls := 0
			client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.String() != "https://"+tc.host+tc.path+"/chat/completions" || r.Header.Get("Authorization") != "Bearer "+key {
					t.Fatal("origin or credential mismatch")
				}
				var wire openAICompatibleRequest
				if json.NewDecoder(r.Body).Decode(&wire) != nil || wire.Model != tc.native || wire.ServiceTier != "" || !wire.Stream || wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
					t.Fatal("unexpected native request")
				}
				stream := `data: {"choices":[{"delta":{"content":"OK"},"finish_reason":"stop"}]}

data: {"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":6,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":4}}}

data: [DONE]

`
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
			})}
			m := &multiClient{direct: clients}
			req := qtypes.OpenAIChatRequest{Model: "example/chat"}
			body := &qtypes.AnthropicMessagesRequest{MaxTokens: 32, Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "Reply OK"}}}
			good := InvokeOptions{Provider: tc.slug, UsageType: "Credits", Model: req.Model, EndpointID: req.Model + "@" + tc.slug + "/prepaid", UpstreamModel: tc.native}
			for _, alter := range []func(*InvokeOptions, *qtypes.OpenAIChatRequest){
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.ProviderAPIKey = "other" },
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.EndpointID = "wrong" },
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = "" },
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = "../other" },
				func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UsageType = "BYOK" },
				func(_ *InvokeOptions, r *qtypes.OpenAIChatRequest) { r.ServiceTier = "flex" },
			} {
				o, r := good, req
				alter(&o, &r)
				if m.InvokeStreaming(t.Context(), &r, body, io.Discard, o) == nil || calls != 0 {
					t.Fatal("unapproved request")
				}
			}
			var out bytes.Buffer
			if err := m.InvokeStreaming(t.Context(), &req, body, &out, good); err != nil || calls != 1 {
				t.Fatalf("calls=%d err=%v", calls, err)
			}
			for _, want := range []string{"OK", `"output_tokens":6`, "message_stop"} {
				if !strings.Contains(out.String(), want) {
					t.Fatalf("missing %s", want)
				}
			}
		})
	}
}
