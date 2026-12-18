//go:build llm_multi

package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func relicCall() (*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest, InvokeOptions) {
	const model = "general-reasoning/relic-y2k-20b-chat"
	fallback := false
	req := &qtypes.OpenAIChatRequest{Model: model, Provider: &qtypes.ProviderRouting{
		Only: qtypes.StringList{"general-reasoning"}, Usage: "credits", AllowFallbacks: &fallback,
	}}
	body := &qtypes.AnthropicMessagesRequest{MaxTokens: 512, MaxTokensExplicit: true,
		Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "Reply exactly PONG."}}}
	opt := InvokeOptions{Provider: "general-reasoning", UsageType: "Credits", Model: model,
		UpstreamModel: "relic-y2k-20b-chat", EndpointID: model + "@general-reasoning/prepaid"}
	return req, body, opt
}

func TestGeneralReasoningManagedChat(t *testing.T) {
	req, body, opt := relicCall()
	m := &multiClient{direct: newBootstrapDirectClients(map[string]string{opt.Provider: "test-key"})}
	client := m.direct[opt.Provider]
	if !approvedProviderHost("api.gr.inc") {
		if client != nil {
			t.Fatal("unexpected client outside GCP")
		}
		return
	}
	if client == nil || !m.prepaidChatReady(opt.Provider) {
		t.Fatal("missing managed chat client")
	}
	const checkpoint = "relic-y2k-20b-chat/lc7chat-s3r400-step425"
	const first = `data: {"model":"` + checkpoint + `","choices":[{"index":0,"delta":{"content":"PONG"},"finish_reason":"stop"}]}` + "\n\n"
	const trailer = `data: {"model":"` + checkpoint + `","choices":[],"usage":{"prompt_tokens":14,"completion_tokens":222,"reasoning_tokens":216,"total_tokens":236}}` + "\n\n"
	const done = "data: [DONE]\n\n"
	var stream string
	var calls int
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var wire openAICompatibleRequest
		if r.Method != "POST" || r.URL.String() != "https://api.gr.inc/v1/chat/completions" ||
			r.Header.Get("Authorization") != "Bearer test-key" || json.NewDecoder(r.Body).Decode(&wire) != nil ||
			wire.Model != opt.UpstreamModel || !wire.Stream || wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
			t.Error("incorrect managed dispatch")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
	})}
	for name, data := range map[string]string{
		"valid":     first + trailer + done,
		"other":     strings.Replace(first, checkpoint, "another-model", 1) + trailer + done,
		"mixed":     first + strings.Replace(trailer, checkpoint, "other", 1) + done,
		"unmetered": first + done,
		"miscount":  first + strings.Replace(trailer, "236", "235", 1) + done,
		"truncated": first + trailer,
	} {
		stream, calls = data, 0
		var out bytes.Buffer
		err := m.InvokeStreaming(t.Context(), req, body, &out, opt)
		ok := name == "valid"
		if calls != 1 || (err == nil) != ok || strings.Contains(out.String(), "message_stop") != ok {
			t.Fatalf("%s: calls=%d err=%v", name, calls, err)
		}
		if (name == "other" && strings.Contains(out.String(), "PONG")) ||
			(ok && (!strings.Contains(out.String(), "PONG") || !strings.Contains(out.String(), `"output_tokens":222`))) {
			t.Fatalf("%s: wrong text or usage", name)
		}
	}
	for _, edit := range []func(*qtypes.OpenAIChatRequest, *InvokeOptions){
		func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) { r.Provider.MinPrivacy = "confidential" },
		func(r *qtypes.OpenAIChatRequest, _ *InvokeOptions) {
			r.Tools = []any{map[string]any{"type": "function"}}
		},
		func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UpstreamModel = "another-model" },
		func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.UsageType = "BYOK" },
		func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) { o.ProviderAPIKey = "custom" },
		func(_ *qtypes.OpenAIChatRequest, o *InvokeOptions) {
			o.Model = "general-reasoning/other"
			o.EndpointID = o.Model + "@general-reasoning/prepaid"
		},
	} {
		r, b, o := relicCall()
		edit(r, &o)
		calls = 0
		if m.InvokeStreaming(t.Context(), r, b, io.Discard, o) == nil || calls != 0 {
			t.Fatal("unapproved dispatch")
		}
	}
}

func TestLiveGeneralReasoning(t *testing.T) {
	if os.Getenv("TR_LIVE_GENERAL_REASONING") != "1" {
		t.Skip("opt in to one managed Relic chat")
	}
	req, body, opt := relicCall()
	m := &multiClient{direct: newBootstrapDirectClients(map[string]string{opt.Provider: os.Getenv("GENERAL_REASONING_API_KEY")})}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	var out bytes.Buffer
	if err := m.InvokeStreaming(ctx, req, body, &out, opt); err != nil {
		t.Fatalf("managed Relic call failed: %T", err)
	}
	if !strings.Contains(out.String(), "message_stop") || !strings.Contains(out.String(), "text_delta") {
		t.Fatal("missing terminal event or visible text")
	}
}
