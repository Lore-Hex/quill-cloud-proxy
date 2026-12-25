package main

import (
	"context"
	"errors"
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
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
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
	case <-time.After(hang):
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
			onTestClock(func(t *testing.T) {
				begun := time.Now()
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
				atOnce(t, begun, "the gateway cancelled the invocation")
				if status != http.StatusOK || !strings.Contains(string(respBody), "Hello auction") {
					t.Fatalf("status = %d body=%s, want a 200 with the answer", status, respBody)
				}
				if !outcome.Authorized || !outcome.Settled || outcome.Failed || outcome.DuplicateTerminals != 0 ||
					outcome.ProviderAttempts != 1 || outcome.ProviderRawStatus != 0 || !outcome.ProviderAnswered ||
					outcome.ProviderFailed || outcome.ProviderInterrupted {
					t.Fatalf("unexpected outcome: %#v", outcome)
				}
			})(t)
		})
	}
}

// auctionSilentLLM sends nothing and returns when its context ends. It gives
// up after a few seconds so that a gateway which never ends the try fails
// the test instead of hanging it.
type auctionSilentLLM struct{ calls atomic.Int64 }

func (f *auctionSilentLLM) InvokeStreaming(
	ctx context.Context,
	_ *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	_ io.Writer,
	_ ...llm.InvokeOptions,
) error {
	f.calls.Add(1)
	// It stands for a provider that took the request and sent nothing.
	upstreamtrace.MarkAsked(ctx)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(hang):
		return errors.New("the gateway never ended the try")
	}
}

// A provider that has sent nothing when the gateway's wait for the first
// output runs out has failed. The gateway ends that one try while the
// request, and the invocation as a whole, are still live, so the record says
// the provider failed, without a status, and was not interrupted: the worker
// reports it instead of taking it for a cut of the gateway's own.
func TestAuctionGrantNoOutputWithinTheFirstOutputLimitIsTheProvidersFailure(t *testing.T) {
	oldBudget, oldFinal := firstByteBudget, finalCandidateFirstByteBudget
	firstByteBudget, finalCandidateFirstByteBudget = 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { firstByteBudget, finalCandidateFirstByteBudget = oldBudget, oldFinal })
	isolateProviderCircuits(t)
	cp := newAuctionControlPlaneSpy(t)
	onTestClock(func(t *testing.T) {
		begun := time.Now()
		provider := &auctionSilentLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}

		status, _, respBody, outcome, err := executor.ExecuteGranted(
			context.Background(), trustedrouter.LookupHash("buyer-secret-bearer"), "/v1/chat/completions",
			[]byte(`{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`),
			"tr-batch:silent:0", validAuctionGrant(false),
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if took := time.Since(begun); took != firstByteBudget {
			t.Fatalf("the try ended after %s, want the wait for the first output of %s", took, firstByteBudget)
		}
		cp.assertZeroCalls(t)
		if status < http.StatusInternalServerError || strings.Contains(string(respBody), "never ended the try") {
			t.Fatalf("status = %d body=%s, want a failure the gateway's limit brought about", status, respBody)
		}
		if calls := provider.calls.Load(); calls != 1 {
			t.Fatalf("provider calls = %d, want 1: the one try used the whole wait", calls)
		}
		if !outcome.Authorized || outcome.Settled || !outcome.Failed || outcome.ProviderAttempts != 1 ||
			outcome.ProviderRawStatus != 0 || outcome.ProviderAnswered ||
			!outcome.ProviderFailed || outcome.ProviderInterrupted {
			t.Fatalf("unexpected outcome: %#v", outcome)
		}
	})(t)
}
