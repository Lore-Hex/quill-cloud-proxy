package main

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// auctionLingeringLLM answers in full and then, like an adapter that is
// still reading the rest of the provider's response, does not return until
// its context ends. It gives up after a few seconds so that a handler which
// waits for the invocation to return fails the test instead of hanging it.
type auctionLingeringLLM struct {
	success   auctionFakeLLM
	cancelled atomic.Bool
}

func (f *auctionLingeringLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	anthropicReq *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	if err := f.success.InvokeStreaming(ctx, req, anthropicReq, out, options...); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		f.cancelled.Store(true)
		return ctx.Err()
	case <-time.After(3 * time.Second):
		return nil
	}
}

// Once the gateway has the whole answer it cancels the provider's invocation
// without waiting for it to return. That is the gateway's doing while the
// request is still live: the record says neither that the provider failed nor
// that the end of the request cut the invocation short.
func TestAuctionGrantEvidenceWhenTheGatewayEndsTheInvocation(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	for _, tc := range []struct{ name, endpoint, body string }{
		{"chat", "/v1/chat/completions", `{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
		{"chat streamed", "/v1/chat/completions", `{"model":"grade/a","stream":true,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
		{"responses", "/v1/responses", `{"model":"grade/a","stream":false,"input":"hi","max_output_tokens":32}`},
		{"responses streamed", "/v1/responses", `{"model":"grade/a","stream":true,"input":"hi","max_output_tokens":32}`},
		{"messages", "/v1/messages", `{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
		{"messages streamed", "/v1/messages", `{"model":"grade/a","stream":true,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provider := &auctionLingeringLLM{success: auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "Hello auction"}}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}

			status, _, respBody, outcome, err := executor.ExecuteGranted(
				context.Background(), lookupHash, tc.endpoint, []byte(tc.body), "tr-batch:lingering:0", validAuctionGrant(false),
			)
			if err != nil {
				t.Fatalf("ExecuteGranted: %v", err)
			}
			cp.assertZeroCalls(t)
			if !provider.cancelled.Load() {
				t.Fatal("control: the gateway did not cancel the invocation that was still running")
			}
			if status != http.StatusOK || !strings.Contains(string(respBody), "Hello auction") {
				t.Fatalf("status = %d body=%s, want a 200 with the answer", status, respBody)
			}
			if !outcome.Authorized || !outcome.Settled || outcome.Failed || outcome.DuplicateTerminals != 0 ||
				outcome.ProviderAttempts != 1 || outcome.ProviderRawStatus != 0 || !outcome.ProviderAnswered ||
				outcome.ProviderFailed || outcome.ProviderInterrupted {
				t.Fatalf("unexpected outcome: %#v", outcome)
			}
		})
	}
}
