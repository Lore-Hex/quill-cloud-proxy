package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// What a provider receives for a Pool request and for an ordinary one of the
// same text: the same URL, credential and body, and the two Pool headers on
// the first only.
func TestProviderRequestIsMarkedOnlyWhenItIsPoolWork(t *testing.T) {
	type received struct {
		uri    string
		header http.Header
		body   map[string]any
	}
	var got received
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = received{uri: r.RequestURI, header: r.Header.Clone()}
		if err := json.NewDecoder(r.Body).Decode(&got.body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, `data: {"id":"x","choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}`+"\n\ndata: [DONE]\n\n")
	}))
	defer server.Close()

	const model, upstream = "deepseek/deepseek-v4.1-flash-1017", "deepseek-ai/DeepSeek-V4.1-Flash-1017"
	send := func(ctx context.Context) received {
		t.Helper()
		client := &openAICompatibleClient{provider: "pearl", baseURL: server.URL, apiKey: "operator-key", httpc: server.Client()}
		req := &qtypes.OpenAIChatRequest{Model: model}
		body := &qtypes.AnthropicMessagesRequest{
			Messages:  []qtypes.AnthropicMessage{{Role: "user", Content: "hello"}},
			MaxTokens: 32,
		}
		got = received{}
		if err := client.InvokeStreaming(ctx, req, body, io.Discard, InvokeOptions{
			Provider: "pearl", Model: model, UpstreamModel: upstream, UsageType: "Credits",
		}); err != nil {
			t.Fatalf("InvokeStreaming: %v", err)
		}
		return got
	}

	grantCtx, _, err := trustedrouter.WithAuctionGrant(t.Context(), trustedrouter.AuctionGrant{
		GrantID: "grant-0000000000000012345-0000001-0123456789abcdef", OrderID: "order_secret", WorkspaceID: "ws_secret",
		Provider: "pearl", Model: model, UpstreamModel: upstream, EndpointID: model + "@pearl/prepaid",
		Open: true, Price: 71_500_000,
	})
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	pool, spot := send(grantCtx), send(t.Context())

	// Every value is compared: a second value of either header would be one
	// nobody checked.
	for name, want := range map[string]string{
		"X-TrustedRouter-Pool-Grant": "grant-0000000000000012345-0000001-0123456789abcdef",
		"X-TrustedRouter-Pool-Price": "71500000; unit=microdollars-per-billion-weighted-tokens",
	} {
		if got := pool.header.Values(name); len(got) != 1 || got[0] != want {
			t.Fatalf("%s = %q, want only %q", name, got, want)
		}
	}
	for name := range spot.header {
		if strings.HasPrefix(strings.ToLower(name), "x-trustedrouter-") {
			t.Fatalf("an ordinary request carries %s", name)
		}
	}
	pool.header.Del("X-TrustedRouter-Pool-Grant")
	pool.header.Del("X-TrustedRouter-Pool-Price")
	asText := func(r received) string {
		raw, err := json.Marshal([]any{r.uri, r.header, r.body})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if asText(pool) != asText(spot) {
		t.Fatalf("pool and ordinary requests differ beyond the two headers:\npool %s\nspot %s", asText(pool), asText(spot))
	}
	if strings.Contains(asText(pool), "_secret") {
		t.Fatalf("the provider was told the buyer's workspace or order: %s", asText(pool))
	}
}
