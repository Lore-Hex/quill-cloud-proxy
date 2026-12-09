package main

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

// A write of the provider's output that the gateway's own end of the stream
// refused is the gateway's doing, also when the adapter returns the refusal
// reworded as an error of its own, so that nothing in the error says what
// happened. The request is live throughout: the record says the provider was
// called and had answered, and neither that it failed nor that the end of
// the request cut it short.
func TestAuctionGrantWriteTheGatewayRefusedIsNotTheProvidersFailure(t *testing.T) {
	isolateProviderCircuits(t)
	cp := newAuctionControlPlaneSpy(t)
	gateway := cp.gateway(true)
	grant := validAuctionGrant(false)
	ctx, run, err := trustedrouter.WithAuctionGrant(context.Background(), grant)
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	ctx = trustedrouter.WithRequestPrivacy(ctx, grant.Model, nil, &types.ProviderRouting{
		MinPrivacy: "confidential",
		Only:       []string{grant.Provider},
	})
	req := &types.OpenAIChatRequest{Model: grant.Model}
	authorization, err := gateway.AuthorizeWithRoute(ctx, batchInternalBearer, req, "chat.completions")
	if err != nil {
		t.Fatalf("AuthorizeWithRoute: %v", err)
	}
	options, err := invokeOptionsForAuthorization(ctx, nil, authorization)
	if err != nil || len(options) != 1 {
		t.Fatalf("invokeOptionsForAuthorization = (%d options, %v), want the grant's one route", len(options), err)
	}

	closed := make(chan struct{})
	var refused atomic.Bool
	provider := streamingProviderFunc(func(ctx context.Context, w io.Writer, _ llm.InvokeOptions) error {
		upstreamtrace.MarkAsked(ctx) // a provider that answered
		if _, err := io.WriteString(w, "first"); err != nil {
			return err
		}
		select {
		case <-closed:
		case <-time.After(3 * time.Second):
			return errors.New("the gateway's end was never closed")
		}
		if _, err := io.WriteString(w, "second"); err != nil {
			refused.Store(true)
			return errors.New("llm/maple: stream write failed")
		}
		return nil
	})
	invocation := startProviderInvocation(ctx, provider, req, nil, options, true, authorization, "auction-refused-write")
	t.Cleanup(func() {
		invocation.abort(io.ErrClosedPipe)
		invocation.join()
	})
	first := make([]byte, len("first"))
	if _, err := io.ReadFull(invocation.reader, first); err != nil || string(first) != "first" {
		t.Fatalf("read of the first output = (%q, %v)", first, err)
	}
	_ = invocation.reader.Close()
	close(closed)
	select {
	case <-invocation.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the invocation did not return")
	}
	if !refused.Load() {
		t.Fatal("control: the write after the gateway closed its end was not refused")
	}
	if ctx.Err() != nil {
		t.Fatal("control: the request's context ended")
	}
	outcome := run.Outcome()
	if !outcome.Authorized || outcome.ProviderAttempts != 1 || outcome.ProviderRawStatus != 0 || !outcome.ProviderAnswered ||
		outcome.ProviderFailed || outcome.ProviderInterrupted {
		t.Fatalf("unexpected outcome: %#v", outcome)
	}
	cp.assertZeroCalls(t)
}

// A granted item is never run without an idempotency key. A request without
// one may be answered from the memory of recent billing refusals that such
// requests share; a granted item's answer comes from running its grant.
func TestAuctionGrantExecutionRequiresAnIdempotencyKey(t *testing.T) {
	isolateProviderCircuits(t)
	cp := newAuctionControlPlaneSpy(t)
	provider := &auctionScriptedLLM{steps: []auctionStep{{}}}
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	for _, key := range []string{"", " ", "   "} {
		status, requestID, body, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", []byte(auctionEvidenceChatBody), key, validAuctionGrant(false),
		)
		if err == nil || status != 0 || requestID != "" || body != nil {
			t.Fatalf("key %q: ExecuteGranted = (%d, %q, %q, %v), want only an error", key, status, requestID, body, err)
		}
		if outcome.Authorized || outcome.Settled || outcome.Failed || outcome.ProviderAttempts != 0 {
			t.Fatalf("key %q: the grant was used: %#v", key, outcome)
		}
	}
	if calls := provider.callCount(); calls != 0 {
		t.Fatalf("provider calls = %d, want 0", calls)
	}
	cp.assertZeroCalls(t)

	// Control: with a key the same request runs.
	status, _, _, outcome, err := executor.ExecuteGranted(
		context.Background(), lookupHash, "/v1/chat/completions", []byte(auctionEvidenceChatBody), "tr-batch:keyed:0", validAuctionGrant(false),
	)
	if err != nil || status != 200 || !outcome.Settled || provider.callCount() != 1 {
		t.Fatalf("control: ExecuteGranted with a key = (%d, %#v, %v), provider calls %d", status, outcome, err, provider.callCount())
	}
}
