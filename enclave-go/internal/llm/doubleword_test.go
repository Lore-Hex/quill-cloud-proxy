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

func TestDoublewordManagedRealtime(t *testing.T) {
	clients := newBootstrapDirectClients(map[string]string{"doubleword": "fixture-org"})
	c := clients["doubleword"]
	if !approvedProviderHost("api.doubleword.ai") {
		if c != nil {
			t.Fatal("client available outside GCP egress")
		}
		return
	}
	if c == nil {
		t.Fatal("missing compiled Doubleword client")
	}
	calls := 0
	c.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://api.doubleword.ai/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer fixture-org" {
			t.Fatal("unexpected method, origin or credential")
		}
		var w openAICompatibleRequest
		if err := json.NewDecoder(r.Body).Decode(&w); err != nil {
			t.Fatal(err)
		}
		if w.Model != doublewordKimi || w.ServiceTier != "priority" || !w.Stream || w.StreamOptions == nil || !w.StreamOptions.IncludeUsage {
			t.Fatal("incorrect model, tier or stream usage contract")
		}
		sse := "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"},\"finish_reason\":\"stop\"}]}\n\n" +
			"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":29,\"completion_tokens\":9,\"total_tokens\":38}}\n\ndata: [DONE]\n\n"
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(sse))}, nil
	})}
	m := &multiClient{direct: clients}
	good := InvokeOptions{Provider: "doubleword", UsageType: "Credits", UpstreamModel: doublewordKimi}
	req := qtypes.OpenAIChatRequest{Model: "moonshotai/kimi-k3.1-pro"}
	body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "Reply OK."}}}
	for _, mutate := range []func(*InvokeOptions, *qtypes.OpenAIChatRequest){
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UsageType = "BYOK" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.ProviderAPIKey = "other" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = "" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = strings.ToLower(doublewordKimi) },
		func(_ *InvokeOptions, r *qtypes.OpenAIChatRequest) { r.ServiceTier = "flex" },
		func(_ *InvokeOptions, r *qtypes.OpenAIChatRequest) { r.PromptCacheKey = "shared" },
	} {
		o, r := good, req
		mutate(&o, &r)
		if err := m.InvokeStreaming(t.Context(), &r, body, io.Discard, o); err == nil || calls != 0 {
			t.Fatal("unexpected egress for an ineligible request")
		}
	}
	var out bytes.Buffer
	if err := m.InvokeStreaming(t.Context(), &req, body, &out, good); err != nil || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	for _, want := range []string{"OK", `"input_tokens":29`, `"output_tokens":9`, "message_stop"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %s", want)
		}
	}
}
