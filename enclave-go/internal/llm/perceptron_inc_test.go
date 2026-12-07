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

func TestPerceptronIncCredentialAndDispatch(t *testing.T) {
	const provider, native = "perceptron-inc", "perceptron-mk1.5"
	if c := newBootstrapDirectClients(map[string]string{provider: "pct-cloud-key", "perceptron": "inc-key"}); len(c) != 0 {
		t.Fatal("wrong issuer or key accepted")
	}
	clients := newBootstrapDirectClients(map[string]string{provider: "fixture-inc"})
	client := clients[provider]
	if !approvedProviderHost("api.perceptron.inc") {
		if client != nil {
			t.Fatal("client available outside compiled egress policy")
		}
		return
	}
	if client == nil || approvedProviderHost("perceptron.cloud") {
		t.Fatal("invalid issuer isolation")
	}
	calls := 0
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://api.perceptron.inc/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer fixture-inc" {
			t.Fatal("unexpected origin or credential")
		}
		var wire openAICompatibleRequest
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
			t.Fatal(err)
		}
		if wire.Model != native || !wire.Stream || wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
			t.Fatal("wrong native request")
		}
		stream := "data: {\"choices\":[{\"delta\":{\"content\":\"OK\"},\"finish_reason\":\"stop\"}]}\n\n" +
			"data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":6,\"total_tokens\":15}}\n\ndata: [DONE]\n\n"
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
	})}
	multi := &multiClient{direct: clients}
	req := &qtypes.OpenAIChatRequest{Model: "perceptron/perceptron-mk1.5"}
	body := &qtypes.AnthropicMessagesRequest{MaxTokens: 32, Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "Reply OK."}}}
	for _, options := range []InvokeOptions{
		{Provider: provider, UsageType: "BYOK", UpstreamModel: native},
		{Provider: provider, UsageType: "Credits", UpstreamModel: native, ProviderAPIKey: "workspace"},
		{Provider: provider, UsageType: "Credits", UpstreamModel: "unreviewed"},
		{Provider: provider, UsageType: "Credits"},
	} {
		if err := multi.InvokeStreaming(t.Context(), req, body, io.Discard, options); err == nil {
			t.Fatal("unapproved request succeeded")
		}
	}
	var out bytes.Buffer
	err := multi.InvokeStreaming(t.Context(), req, body, &out, InvokeOptions{Provider: provider, UsageType: "Credits", UpstreamModel: native})
	if err != nil || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	for _, want := range []string{"OK", `"input_tokens":9`, `"output_tokens":6`, "message_stop"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %s", want)
		}
	}
}
