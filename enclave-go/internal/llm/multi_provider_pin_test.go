//go:build llm_multi

package llm

import (
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestProviderPinStopsMultiDispatchBeforeAnyClient(t *testing.T) {
	m := &multiClient{}
	p := &qtypes.ProviderRouting{Only: []string{"tinfoil"}}
	opt := InvokeOptions{Provider: "openai", UsageType: "Credits"}
	// Exercise both a request-local pin and a subcall with only the inherited pin.
	for _, inherited := range []bool{false, true} {
		ctx, routing := t.Context(), p
		if inherited {
			ctx = trustedrouter.WithRequestPrivacy(ctx, "", nil, p)
			routing = nil
		}
		chat := &qtypes.OpenAIChatRequest{Provider: routing}
		embed := &qtypes.EmbeddingRequest{Provider: routing}
		if err := m.InvokeStreaming(ctx, chat, nil, io.Discard, opt); err == nil || !strings.Contains(err.Error(), "dispatch not approved") {
			t.Fatalf("chat (inherited %v): %v", inherited, err)
		}
		if _, err := m.InvokeEmbedding(ctx, embed, opt); err == nil || !strings.Contains(err.Error(), "dispatch not approved") {
			t.Fatalf("embedding (inherited %v): %v", inherited, err)
		}
		rerank := &qtypes.RerankRequest{EmbeddingRequest: *embed}
		if _, err := m.InvokeRerank(ctx, rerank, InvokeOptions{Provider: "cohere"}); !errors.Is(err, ErrRerankUnsupported) {
			t.Fatalf("rerank (inherited %v): %v", inherited, err)
		}
	}
}

func TestOpenAuctionGrantStopsMultiDispatchToOtherProvider(t *testing.T) {
	m := &multiClient{}
	grant := trustedrouter.AuctionGrant{
		GrantID:       "grant_open_dispatch",
		OrderID:       "order_open_dispatch",
		WorkspaceID:   "ws_buyer_1",
		Provider:      "deepinfra",
		Model:         "meta-llama/llama-3.3-70b-instruct",
		UpstreamModel: "meta-llama/Llama-3.3-70B-Instruct-Turbo",
		EndpointID:    "meta-llama/llama-3.3-70b-instruct@deepinfra/prepaid",
		Open:          true,
	}
	ctx, _, err := trustedrouter.WithAuctionGrant(t.Context(), grant)
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	ctx = trustedrouter.WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
		Only: []string{grant.Provider},
	})
	if trustedrouter.ConfidentialOnly(ctx) {
		t.Fatal("open grant context must not carry confidential floor")
	}
	if !trustedrouter.PrivateDispatchAllowed(ctx, grant.Provider, grant.Model, grant.UpstreamModel, "Credits", false) {
		t.Fatal("PrivateDispatchAllowed refused pinned open grant provider")
	}
	chat := &qtypes.OpenAIChatRequest{Model: grant.Model}
	for _, other := range []InvokeOptions{
		{Provider: "openai", Model: grant.Model, UpstreamModel: grant.UpstreamModel, UsageType: "Credits"},
		{Provider: "chutes", Model: "deepseek/deepseek-v3.2", UpstreamModel: "deepseek-ai/DeepSeek-V3.2-TEE", UsageType: "Credits"},
	} {
		if trustedrouter.PrivateDispatchAllowed(ctx, other.Provider, other.Model, other.UpstreamModel, other.UsageType, false) {
			t.Fatalf("PrivateDispatchAllowed allowed unpinned provider %q", other.Provider)
		}
		if err := m.InvokeStreaming(ctx, chat, nil, io.Discard, other); err == nil || !strings.Contains(err.Error(), "dispatch not approved") {
			t.Fatalf("InvokeStreaming(%q) = %v, want dispatch not approved", other.Provider, err)
		}
	}
}
