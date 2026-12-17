package main

import (
	"context"
	"io"
	"net/http"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// poolHeaderLLM notes the headers an adapter would put on its request, given
// the context the gateway invoked it with.
type poolHeaderLLM struct {
	auctionFakeLLM
	headers []http.Header
}

func (f *poolHeaderLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	body *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	header := http.Header{}
	trustedrouter.SetPoolHeaders(ctx, header)
	f.headers = append(f.headers, header)
	return f.auctionFakeLLM.InvokeStreaming(ctx, req, body, out, options...)
}

// The grant and its price reach the provider's adapter from each endpoint, for
// a confidential grant and for an open one.
func TestAuctionGrantReachesTheAdapterWithItsPrice(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	open := trustedrouter.AuctionGrant{
		GrantID:       "grant_open_priced",
		OrderID:       "order_open_priced",
		WorkspaceID:   "ws_buyer_1",
		Provider:      "pearl",
		Model:         "deepseek/deepseek-v4.1-flash-1017",
		UpstreamModel: "deepseek-ai/DeepSeek-V4.1-Flash-1017",
		EndpointID:    "deepseek/deepseek-v4.1-flash-1017@pearl/prepaid",
		Open:          true,
	}
	for _, endpoint := range []struct{ path, body string }{
		{"/v1/chat/completions", `{"model":"grade/frontier","messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
		{"/v1/responses", `{"model":"grade/frontier","input":"hi","max_output_tokens":32}`},
		{"/v1/messages", `{"model":"grade/frontier","messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
	} {
		for _, grant := range []trustedrouter.AuctionGrant{validAuctionGrant(false), open} {
			t.Run(endpoint.path+"/"+grant.Provider, func(t *testing.T) {
				isolateProviderCircuits(t)
				cp := newAuctionControlPlaneSpy(t)
				provider := &poolHeaderLLM{}
				executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
				grant.Price = 71_500_000

				status, _, respBody, _, err := executor.ExecuteGranted(
					context.Background(), lookupHash, endpoint.path, []byte(endpoint.body), "tr-batch:headers:0", grant,
				)
				if err != nil || status != http.StatusOK {
					t.Fatalf("status = %d err = %v body = %s", status, err, respBody)
				}
				if len(provider.headers) != 1 {
					t.Fatalf("adapter invoked %d times, want 1", len(provider.headers))
				}
				header := provider.headers[0]
				if header.Get(trustedrouter.PoolGrantHeader) != grant.GrantID ||
					header.Get(trustedrouter.PoolPriceHeader) != "71500000; unit=microdollars-per-billion-weighted-tokens" {
					t.Fatalf("pool headers = %v", header)
				}
			})
		}
	}
}
