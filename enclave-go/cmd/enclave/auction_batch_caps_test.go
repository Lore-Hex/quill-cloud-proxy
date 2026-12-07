package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type recordedCapCall struct {
	reqMaxTokensSet        bool
	reqMaxTokens           int
	bodyMaxTokens          int
	bodyMaxTokensExplicit  bool
	bodyAnthropicMaxTokens int
}

type auctionCapRecordingLLM struct {
	mu      sync.Mutex
	calls   []recordedCapCall
	success auctionFakeLLM
}

func (f *auctionCapRecordingLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	body *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	var rec recordedCapCall
	if req != nil && req.MaxTokens != nil {
		rec.reqMaxTokensSet = true
		rec.reqMaxTokens = *req.MaxTokens
	}
	if body != nil {
		rec.bodyMaxTokens = body.MaxTokens
		rec.bodyMaxTokensExplicit = body.MaxTokensExplicit
		rec.bodyAnthropicMaxTokens = body.AnthropicDispatchMaxTokens()
	}
	f.mu.Lock()
	f.calls = append(f.calls, rec)
	f.mu.Unlock()
	return f.success.InvokeStreaming(ctx, req, body, out, options...)
}

func (f *auctionCapRecordingLLM) snapshotCalls() []recordedCapCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedCapCall(nil), f.calls...)
}

// TestAuctionOutputCapFieldsReachProviderAdapter proves that every output cap
// field accepted by batchapi.AuctionOutputCapFields(endpoint) is genuinely
// honoured by that endpoint's enclave handler and delivered as the explicit
// output token limit to provider adapters in ExecuteGranted.
func TestAuctionOutputCapFieldsReachProviderAdapter(t *testing.T) {
	const wantCap = 7
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")

	endpoints := []struct {
		endpoint string
		bodyFmt  string
	}{
		{
			endpoint: "/v1/chat/completions",
			bodyFmt:  `{"model":"professional","stream":false,"messages":[{"role":"user","content":"hi"}],%q:%d}`,
		},
		{
			endpoint: "/v1/responses",
			bodyFmt:  `{"model":"professional","stream":false,"input":"hi",%q:%d}`,
		},
		{
			endpoint: "/v1/messages",
			bodyFmt:  `{"model":"professional","stream":false,"messages":[{"role":"user","content":"hi"}],%q:%d}`,
		},
	}

	for _, ep := range endpoints {
		fields := batchapi.AuctionOutputCapFields(ep.endpoint)
		if len(fields) == 0 {
			t.Fatalf("AuctionOutputCapFields(%q) is empty", ep.endpoint)
		}
		def := batchapi.AuctionDefaultOutputCapField(ep.endpoint)
		if !slices.Contains(fields, def) {
			t.Fatalf("AuctionDefaultOutputCapField(%q)=%q not in %v", ep.endpoint, def, fields)
		}
		for _, field := range fields {
			t.Run(ep.endpoint+"/"+field, func(t *testing.T) {
				isolateProviderCircuits(t)
				cp := newAuctionControlPlaneSpy(t)
				provider := &auctionCapRecordingLLM{}
				executor := &batchEnclaveExecutor{
					registry: auth.New(nil),
					backend:  provider,
					gateway:  cp.gateway(true),
				}
				body := []byte(fmt.Sprintf(ep.bodyFmt, field, wantCap))

				status, _, respBody, _, err := executor.ExecuteGranted(
					context.Background(),
					lookupHash,
					ep.endpoint,
					body,
					fmt.Sprintf("tr-batch:caps:%s:%s", ep.endpoint, field),
					validAuctionGrant(false),
				)
				if err != nil {
					t.Fatalf("ExecuteGranted(%s, %s): %v", ep.endpoint, field, err)
				}
				cp.assertZeroCalls(t)
				if status != http.StatusOK {
					t.Fatalf("ExecuteGranted(%s, %s) status = %d body=%s, want 200", ep.endpoint, field, status, respBody)
				}
				calls := provider.snapshotCalls()
				if len(calls) != 1 {
					t.Fatalf("provider calls = %d, want 1", len(calls))
				}
				got := calls[0]
				if !got.reqMaxTokensSet || got.reqMaxTokens != wantCap {
					t.Fatalf("req.MaxTokens = (set=%t, %d), want (true, %d)", got.reqMaxTokensSet, got.reqMaxTokens, wantCap)
				}
				if got.bodyMaxTokens != wantCap || !got.bodyMaxTokensExplicit || got.bodyAnthropicMaxTokens != wantCap {
					t.Fatalf("body cap = (MaxTokens=%d, Explicit=%t, AnthropicDispatch=%d), want (%d, true, %d)",
						got.bodyMaxTokens, got.bodyMaxTokensExplicit, got.bodyAnthropicMaxTokens, wantCap, wantCap)
				}
			})
		}
	}
}
