//go:build llm_multi

package llm

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func ontonPinnedRequest() *qtypes.OpenAIChatRequest {
	fallbacks := false
	return &qtypes.OpenAIChatRequest{
		Model: ontonNative,
		Provider: &qtypes.ProviderRouting{
			Only: qtypes.StringList{"onton"}, Usage: "credits", AllowFallbacks: &fallbacks,
		},
	}
}

func TestOntonManagedText(t *testing.T) {
	for _, model := range []string{ontonNative, "stealth/red-dolphin", "stealth/eliza-quark"} {
		t.Run(model, func(t *testing.T) { testManagedTextRoute(t, model) })
	}
}

func testManagedTextRoute(t *testing.T, model string) {
	preview := model != ontonNative
	const first = `data: {"model":"onton/ontology-neural","choices":[{"delta":{"content":"PONG"},"finish_reason":"stop"}]}` + "\n\n"
	const trailer = `data: {"model":"onton/ontology-neural","choices":[],"usage":{"prompt_tokens":22,"completion_tokens":3,"total_tokens":25}}` + "\n\n"
	const done = "data: [DONE]\n\n"
	clients := newBootstrapDirectClients(map[string]string{"onton": "test-key"})
	client := clients["onton"]
	if !approvedProviderHost("2csff3s6ypgymlqa.ontology.onton.com") {
		if client != nil {
			t.Fatal("unexpected client outside GCP")
		}
		return
	}
	if client == nil {
		t.Fatal("missing managed Onton client")
	}
	multi := &multiClient{direct: clients}
	opt := InvokeOptions{Provider: "onton", UsageType: "Credits", Model: ontonNative, UpstreamModel: ontonNative, EndpointID: ontonNative + "@onton/prepaid"}
	body := &qtypes.AnthropicMessagesRequest{MaxTokens: 64, Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "ping"}}}
	request := func() *qtypes.OpenAIChatRequest {
		r := ontonPinnedRequest()
		if preview {
			r.Model = model
			r.Provider.Only = qtypes.StringList{"stealth"}
		}
		return r
	}
	if preview {
		opt = InvokeOptions{Provider: "stealth", UsageType: "Credits", Model: model, UpstreamModel: model, EndpointID: model + "@stealth/prepaid"}
		if !multi.prepaidChatReady("stealth") {
			t.Fatal("missing preview provider")
		}
	}
	req := request()
	var stream string
	var calls int
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPost || r.URL.String() != "https://2csff3s6ypgymlqa.ontology.onton.com/v1/chat/completions" ||
			r.Header.Get("Authorization") != "Bearer test-key" {
			t.Error("wrong managed dispatch")
			return nil, errors.New("unexpected request")
		}
		var wire openAICompatibleRequest
		if json.NewDecoder(r.Body).Decode(&wire) != nil || wire.Model != ontonNative ||
			!wire.Stream || wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
			t.Error("unexpected Onton request")
			return nil, errors.New("unexpected wire shape")
		}
		if stream == "error" {
			return &http.Response{StatusCode: 429, Header: http.Header{"X-Request-Id": {"onton-private"}}, Body: io.NopCloser(strings.NewReader(ontonNative))}, nil
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
	})}

	for _, tc := range []struct {
		name string
		data string
	}{
		{"ok", first + trailer + done},
		{"unlisted", strings.ReplaceAll(first+trailer, ontonNative, "onton/ontology") + done},
		{"mixed", first + strings.ReplaceAll(trailer, ontonNative, "onton/ontology") + done},
		{"missing ID", strings.ReplaceAll(first, `"model":"onton/ontology-neural",`, "") + trailer + done},
		{"missing usage", first + done},
		{"wrong total", first + strings.ReplaceAll(trailer, ":25", ":26") + done},
		{"truncated", first + trailer},
		{"rate limited", "error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls, stream = 0, tc.data
			if preview && tc.name == "ok" {
				stream = strings.Replace(stream, `"choices"`, `"citations":["https://onton.com"],"service_tier":"onton","choices"`, 1)
			}
			var out bytes.Buffer
			err := multi.InvokeStreaming(t.Context(), req, body, &out, opt)
			if preview && (strings.Contains(out.String(), "onton") || (err != nil && strings.Contains(err.Error(), "onton")) || req.Model != model) {
				t.Fatal("leaked native metadata or changed caller request")
			}
			if tc.name == "rate limited" {
				if status, ok := HTTPStatusFromError(err); !ok || status != 429 {
					t.Fatal("lost upstream status")
				}
			}
			wantOK := tc.name == "ok"
			if calls != 1 || (err == nil) != wantOK || strings.Contains(out.String(), "message_stop") != wantOK {
				t.Fatalf("calls=%d, error=%v", calls, err)
			}
			if wantOK && (!strings.Contains(out.String(), "PONG") || !strings.Contains(out.String(), `"input_tokens":22`) || !strings.Contains(out.String(), `"output_tokens":3`)) {
				t.Fatal("missing text or usage")
			}
			if (tc.name == "unlisted" || tc.name == "missing ID") && strings.Contains(out.String(), "PONG") {
				t.Fatal("forwarded content without model identity")
			}
		})
	}
	for _, edit := range []func(*InvokeOptions, *qtypes.OpenAIChatRequest){
		func(_ *InvokeOptions, r *qtypes.OpenAIChatRequest) { r.Provider.Only = qtypes.StringList{"openai"} },
		func(_ *InvokeOptions, r *qtypes.OpenAIChatRequest) { r.Provider.MinPrivacy = "confidential" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UsageType = "BYOK" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.ProviderAPIKey = "byok" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.EndpointID = "wrong" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = "onton/ontology" },
		func(_ *InvokeOptions, r *qtypes.OpenAIChatRequest) { r.ReasoningEffort = "high" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) {
			o.Model = "onton/other"
			o.EndpointID = "onton/other@onton/prepaid"
		},
		func(_ *InvokeOptions, r *qtypes.OpenAIChatRequest) {
			r.ResponseFormat = map[string]any{"type": "json_schema"}
		},
		func(_ *InvokeOptions, r *qtypes.OpenAIChatRequest) {
			r.Tools = []any{map[string]any{"type": "function"}}
		},
	} {
		calls = 0
		o, r := opt, request()
		edit(&o, r)
		if err := multi.InvokeStreaming(t.Context(), r, body, io.Discard, o); err == nil || calls != 0 {
			t.Fatal("unsupported Onton request reached upstream")
		}
	}
	// Agent clients send tools by default. The refusal must say so, without
	// naming the provider, while provider errors stay hidden (rate limited above).
	withTools := request()
	withTools.Tools = []any{map[string]any{"type": "function"}}
	err := multi.InvokeStreaming(t.Context(), withTools, body, io.Discard, opt)
	if status, ok := HTTPStatusFromError(err); !ok || status != 400 || !strings.Contains(err.Error(), "does not accept tools") ||
		strings.Contains(err.Error(), "onton") {
		t.Fatalf("unclear tools refusal: %v", err)
	}
	if preview {
		stream = "error"
		err := multi.InvokeStreaming(t.Context(), request(), body, io.Discard, opt)
		if err == nil || !strings.Contains(err.Error(), "Preview model request failed") {
			t.Fatalf("provider error text not hidden: %v", err)
		}
		calls = 0
		other := "stealth/red-dolphin"
		if model == other {
			other = "stealth/eliza-quark"
		}
		for _, edit := range []func(*InvokeOptions, *qtypes.ProviderRouting){
			func(o *InvokeOptions, _ *qtypes.ProviderRouting) { o.UpstreamModel = other },
			func(o *InvokeOptions, _ *qtypes.ProviderRouting) { o.EndpointID = other + "@stealth/prepaid" },
			func(o *InvokeOptions, _ *qtypes.ProviderRouting) {
				o.Model, o.UpstreamModel, o.EndpointID = "stealth/other", "stealth/other", "stealth/other@stealth/prepaid"
			},
			func(o *InvokeOptions, _ *qtypes.ProviderRouting) { o.UpstreamModel = ontonNative },
			func(_ *InvokeOptions, p *qtypes.ProviderRouting) { p.Only = qtypes.StringList{"onton"} },
			func(_ *InvokeOptions, p *qtypes.ProviderRouting) { p.Ignore = qtypes.StringList{"onton"} },
			func(_ *InvokeOptions, p *qtypes.ProviderRouting) { p.MinPrivacy = "zdr" },
			func(_ *InvokeOptions, p *qtypes.ProviderRouting) { deny := true; p.ZDR = &deny },
		} {
			o, r := opt, request()
			edit(&o, r.Provider)
			if multi.InvokeStreaming(t.Context(), r, body, io.Discard, o) == nil || calls != 0 {
				t.Fatal("preview bypassed provider, model or privacy restrictions")
			}
		}
	}
}
