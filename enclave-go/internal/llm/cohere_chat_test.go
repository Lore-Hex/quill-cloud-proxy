//go:build llm_multi

package llm

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCohereCommandChat(t *testing.T) {
	const native = "command-a-plus-05-2026"
	c := newCohere("test-managed")
	calls := 0
	c.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPost || r.URL.String() != "https://api.cohere.com/compatibility/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer test-managed" {
			t.Fatal("wrong Cohere origin, route, method or credential")
		}
		var wire openAICompatibleRequest
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil || wire.Model != native || !wire.Stream || wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage || len(wire.Messages) == 0 {
			t.Fatalf("bad stream request: %+v err=%v", wire, err)
		}
		stream := strings.Join([]string{
			`data: {"id":"c","model":"command-a-plus-05-2026","choices":[{"index":0,"delta":{"content":"PONG"}}]}`,
			`data: {"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			`data: {"id":"c","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":28,"total_tokens":33}}`,
			"data: [DONE]", "",
		}, "\n\n")
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/event-stream"}}, Body: io.NopCloser(strings.NewReader(stream))}, nil
	})}
	req, body := parsedChatFields(t, "cohere/command-a-plus", "")
	opt := InvokeOptions{Provider: "cohere", UsageType: "Credits", UpstreamModel: native}
	var out strings.Builder
	m := &multiClient{cohere: c}
	if err := m.InvokeStreaming(t.Context(), req, body, &out, opt); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PONG", `"input_tokens":5`, `"output_tokens":28`} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %s: %s", want, &out)
		}
	}
	for _, bad := range []InvokeOptions{
		{Provider: "cohere", UsageType: "BYOK", UpstreamModel: native},
		{Provider: "cohere", ProviderAPIKey: "other", UpstreamModel: native},
		{Provider: "cohere"}, {Provider: "cohere", UpstreamModel: "embed-v4.0"},
	} {
		if m.InvokeStreaming(t.Context(), req, body, io.Discard, bad) == nil {
			t.Fatal("expected unauthorized or non-chat route to fail")
		}
	}
	if calls != 1 {
		t.Fatalf("unexpected egress: %d calls", calls)
	}
}
