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
	wantID := doublewordKimi
	c.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != "https://api.doubleword.ai/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer fixture-org" {
			t.Fatal("unexpected method, origin or credential")
		}
		var w openAICompatibleRequest
		if err := json.NewDecoder(r.Body).Decode(&w); err != nil {
			t.Fatal(err)
		}
		if w.Model != wantID || w.ServiceTier != "priority" || !w.Stream || w.StreamOptions == nil || !w.StreamOptions.IncludeUsage {
			t.Fatal("incorrect model, tier or stream usage contract")
		}
		sse := "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"},\"finish_reason\":\"stop\"}]}\n\n" +
			"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":29,\"completion_tokens\":9,\"total_tokens\":38}}\n\ndata: [DONE]\n\n"
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(sse))}, nil
	})}
	m := &multiClient{direct: clients}
	req := qtypes.OpenAIChatRequest{Model: "moonshotai/kimi-k3.1-pro"}
	good := InvokeOptions{Provider: "doubleword", UsageType: "Credits", UpstreamModel: doublewordKimi,
		Model: req.Model, EndpointID: req.Model + "@doubleword/prepaid"}
	body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "Reply OK."}}}
	for _, mutate := range []func(*InvokeOptions, *qtypes.OpenAIChatRequest){
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UsageType = "BYOK" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.ProviderAPIKey = "other" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = "" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.EndpointID = req.Model + "@other/prepaid" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = "org/model:online" },
		func(o *InvokeOptions, _ *qtypes.OpenAIChatRequest) { o.UpstreamModel = "Qwen/Qwen3-Embedding-8B" },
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
	wantID = "zai-org/GLM-5.3-Flash"
	good.Model, good.UpstreamModel = "z-ai/glm-5.3-flash", wantID
	good.EndpointID = good.Model + "@doubleword/prepaid"
	req.Model = good.Model
	if err := m.InvokeStreaming(t.Context(), &req, body, io.Discard, good); err != nil || calls != 2 {
		t.Fatalf("catalog model: calls=%d err=%v", calls, err)
	}
}

func TestDoublewordImplicitCacheOnly(t *testing.T) {
	req := &qtypes.OpenAIChatRequest{Model: "amazon/ergo"}
	block := map[string]any{"type": "text", "text": "cache_control is plain text"}
	messages := []ChatMessage{{Role: "user", Content: []any{block}}}
	if _, err := PrepareChatRequest("doubleword", "Amazon-FMR/Ergo", req, nil, messages, ChatPreparationOptions{}); err != nil {
		t.Fatal(err)
	}
	block["cache_control"] = map[string]any{"type": "ephemeral", "ttl": "1h"}
	if _, err := PrepareChatRequest("doubleword", "Amazon-FMR/Ergo", req, nil, messages, ChatPreparationOptions{}); err == nil {
		t.Fatal("explicit write tariff allowed")
	}
}

func TestDoublewordManagedEmbeddings(t *testing.T) {
	clients := newBootstrapDirectClients(map[string]string{"doubleword": "fixture-org"})
	m := &multiClient{direct: clients}
	req := &qtypes.EmbeddingRequest{Model: "qwen/qwen3-embedding-8b", Input: "PONG"}
	opt := InvokeOptions{Provider: "doubleword", UsageType: "Credits", UpstreamModel: "Qwen/Qwen3-Embedding-8B",
		Model: req.Model, EndpointID: req.Model + "@doubleword/prepaid"}
	c := clients["doubleword"]
	if !approvedProviderHost("api.doubleword.ai") {
		if _, err := m.InvokeEmbedding(t.Context(), req, opt); err == nil {
			t.Fatal("unexpected egress")
		}
		return
	}
	calls := 0
	reply := `{"model":"Qwen/Qwen3-Embedding-8B","data":[{"embedding":[0.1],"index":0}],"usage":{"prompt_tokens":3}}`
	c.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var w map[string]any
		if r.URL.String() != "https://api.doubleword.ai/v1/embeddings" || r.Header.Get("Authorization") != "Bearer fixture-org" ||
			json.NewDecoder(r.Body).Decode(&w) != nil || w["service_tier"] != "priority" || w["model"] != opt.UpstreamModel {
			t.Fatal("wrong realtime embedding payload")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})}
	for _, change := range []func(*InvokeOptions){
		func(o *InvokeOptions) { o.ProviderAPIKey = "other" },
		func(o *InvokeOptions) { o.UsageType = "BYOK" },
		func(o *InvokeOptions) { o.UpstreamModel = doublewordKimi },
		func(o *InvokeOptions) { o.EndpointID = "" },
	} {
		bad := opt
		change(&bad)
		if _, err := m.InvokeEmbedding(t.Context(), req, bad); err == nil || calls != 0 {
			t.Fatal("invalid route reached provider")
		}
	}
	got, err := m.InvokeEmbedding(t.Context(), req, opt)
	if err != nil || got.Usage.PromptTokens != 3 {
		t.Fatalf("unexpected billing: %v", err)
	}
	valid := reply
	for _, reply = range []string{strings.Replace(valid, "prompt_tokens", "missing", 1), strings.Replace(valid, opt.UpstreamModel, "wrong", 1), `{"model":"Qwen/Qwen3-Embedding-8B","data":[],"usage":{"prompt_tokens":3}}`} {
		if _, err := m.InvokeEmbedding(t.Context(), req, opt); err == nil {
			t.Fatal("accepted invalid embedding response")
		}
	}
}
