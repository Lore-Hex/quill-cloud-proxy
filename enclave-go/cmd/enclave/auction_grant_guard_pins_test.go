package main

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// A granted request neither consults nor adds to what ordinary requests
// remember about routes: its key for that memory is empty, and the registry
// skips an empty key both when it looks a memory up and when it writes one.
func TestAuctionGrantHasNoRouteMemoryKey(t *testing.T) {
	grant := validAuctionGrant(false)
	req := &types.OpenAIChatRequest{Model: grant.Model}
	ordinary, err := trustedrouter.WithAPIKeyLookupHash(context.Background(), trustedrouter.LookupHash("buyer-secret-bearer"))
	if err != nil {
		t.Fatalf("WithAPIKeyLookupHash: %v", err)
	}
	granted, _, err := trustedrouter.WithAuctionGrant(ordinary, grant)
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	for _, routeType := range []string{"chat.completions", "responses", "messages"} {
		if key := providerRouteMemoryKey(granted, batchInternalBearer, routeType, req); key != "" {
			t.Fatalf("%s: a granted request has the route memory key %q, want none", routeType, key)
		}
		// Control: the same request without a grant has a key, so the empty
		// key above is the grant's doing.
		if key := providerRouteMemoryKey(ordinary, batchInternalBearer, routeType, req); key == "" {
			t.Fatalf("control: %s: an ordinary request has no route memory key", routeType)
		}
	}
}

// Nothing is looked up for a granted request's failure.
func TestAuctionGrantFailureIdentityIsNotLookedUp(t *testing.T) {
	cp := newAuctionControlPlaneSpy(t)
	gateway := cp.gateway(true)
	granted, _, err := trustedrouter.WithAuctionGrant(context.Background(), validAuctionGrant(false))
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}

	identity := &requestAuditIdentity{}
	identity.bindBearer(batchInternalBearer)
	identity.resolveFailure(granted, gateway, batchInternalBearer, "/v1/chat/completions", http.StatusBadGateway)
	if identity.attribution != "fingerprint_only" || identity.workspaceID != "" {
		t.Fatalf("a granted request's failure was looked up: %#v", identity)
	}
	cp.assertZeroCalls(t)

	// Control: the same failure without a grant is looked up, and the lookup
	// the test server refuses is noted as unresolved.
	control := &requestAuditIdentity{}
	control.bindBearer(batchInternalBearer)
	control.resolveFailure(context.Background(), gateway, batchInternalBearer, "/v1/chat/completions", http.StatusBadGateway)
	if control.attribution != "unresolved" || cp.total.Load() == 0 {
		t.Fatalf("control: an ordinary failure was not looked up: %#v after %d calls", control, cp.total.Load())
	}
}

// Web search is refused for a granted request before anything else is tried,
// and the refusal does not lean on the confidential floor: the context here
// carries a grant and nothing the executor would have added to it.
func TestAuctionGrantWebSearchIsRefusedFirst(t *testing.T) {
	searchStub := &stubWebSearchClient{}
	previous := enclaveWebSearchClient
	enclaveWebSearchClient = searchStub
	t.Cleanup(func() { enclaveWebSearchClient = previous })
	grant := validAuctionGrant(false)
	for _, tc := range []struct{ path, body string }{
		{"/v1/responses", `{"model":%q,"stream":false,"input":"search something","tools":[{"type":"web_search"}]}`},
		{"/v1/chat/completions", `{"model":%q,"stream":false,"messages":[{"role":"user","content":"search something"}],"plugins":[{"id":"web"}]}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provider := &auctionScriptedLLM{steps: []auctionStep{{}}}
			ctx, run, err := trustedrouter.WithAuctionGrant(context.Background(), grant)
			if err != nil {
				t.Fatalf("WithAuctionGrant: %v", err)
			}
			body := fmt.Sprintf(tc.body, grant.Model)
			conn := newScriptedConn(fmt.Sprintf(
				"POST %s HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
				tc.path, batchInternalBearer, len(body), body,
			), nil)

			serveOne(ctx, conn, auth.New(nil), provider, nil, nil, cp.gateway(true), nil)

			answer := conn.writes.String()
			if !strings.HasPrefix(answer, "HTTP/1.1 400 ") || !strings.Contains(answer, "web_search is not available for this privacy tier") {
				t.Fatalf("answer = %q, want the 400 that refuses web search", answer)
			}
			if calls := provider.callCount(); calls != 0 {
				t.Fatalf("provider calls = %d, want 0", calls)
			}
			if calls := searchStub.calls.Load(); calls != 0 {
				t.Fatalf("web search calls = %d, want 0", calls)
			}
			cp.assertZeroCalls(t)
			if outcome := run.Outcome(); outcome.Authorized || outcome.Settled || outcome.Failed || outcome.ProviderAttempts != 0 {
				t.Fatalf("the run was touched: %#v", outcome)
			}
		})
	}
}

// A granted request that asks for a stream is run and settled once, like one
// that does not.
func TestAuctionGrantStreamedRequestSettlesOnce(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	for _, tc := range []struct{ endpoint, body string }{
		{"/v1/chat/completions", `{"model":"grade/a","stream":true,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
		{"/v1/responses", `{"model":"grade/a","stream":true,"input":"hi","max_output_tokens":32}`},
		{"/v1/messages", `{"model":"grade/a","stream":true,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
	} {
		t.Run(tc.endpoint, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provider := &auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "Hello auction"}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}

			status, _, respBody, outcome, err := executor.ExecuteGranted(
				context.Background(), lookupHash, tc.endpoint, []byte(tc.body), "tr-batch:stream:0", validAuctionGrant(false),
			)
			if err != nil {
				t.Fatalf("ExecuteGranted: %v", err)
			}
			cp.assertZeroCalls(t)
			if status != http.StatusOK || !strings.Contains(string(respBody), "data:") || !strings.Contains(string(respBody), "Hello auction") {
				t.Fatalf("status = %d body=%s, want a 200 stream with the answer", status, respBody)
			}
			if calls, _, _, _ := provider.snapshot(); calls != 1 {
				t.Fatalf("provider calls = %d, want 1", calls)
			}
			if !outcome.Authorized || !outcome.Settled || outcome.Failed || outcome.DuplicateTerminals != 0 ||
				outcome.ProviderAttempts != 1 || outcome.ProviderRawStatus != 0 || !outcome.ProviderAnswered ||
				outcome.ProviderFailed || outcome.ProviderInterrupted ||
				outcome.Usage.InputTokens != 19 || outcome.Usage.OutputTokens != 23 {
				t.Fatalf("unexpected outcome: %#v", outcome)
			}
		})
	}
}

// An ordinary request's stream error is written under the bare visibility
// flag, as it always was: nothing else of its authorization is carried along.
func TestAuctionGrantStreamErrorOfAnOrdinaryRequestIsWrittenAsBefore(t *testing.T) {
	for _, hide := range []bool{false, true} {
		ordinary := &trustedrouter.Authorization{
			WorkspaceID: "ws_ordinary", Provider: "chutes", Model: "deepseek/deepseek-v3.2", UsageType: "BYOK", HidePublicMetadata: hide,
		}
		got := streamErrorVisibility(ordinary)
		if got == ordinary || !reflect.DeepEqual(got, &trustedrouter.Authorization{HidePublicMetadata: hide}) {
			t.Fatalf("hide=%t: an ordinary request's stream error is written under %#v, want the bare flag alone", hide, got)
		}
	}
	if got := streamErrorVisibility(nil); !reflect.DeepEqual(got, &trustedrouter.Authorization{}) {
		t.Fatalf("no authorization: the stream error is written under %#v, want an empty authorization", got)
	}
}

// A request that asks for an orchestration feature is refused before any
// provider is called and without a call to the control plane. The feature's
// own authorize uses a route type the grant refuses, so the run is not used
// up and is left without a final record.
func TestAuctionGrantOrchestrationRequestsReachNoProvider(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	for _, tc := range []struct{ name, body string }{
		{"advisor tool", `{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"trustedrouter:advisor","parameters":{"worker_model":"deepseek/deepseek-v3.2","advisor_model":"deepseek/deepseek-v3.2"}}]}`},
		{"subagent tool", `{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"trustedrouter:subagent","parameters":{"controller_model":"deepseek/deepseek-v3.2","worker_model":"deepseek/deepseek-v3.2"}}]}`},
		{"synth plugin", `{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"plugins":[{"id":"synth","analysis_models":["deepseek/deepseek-v3.2"],"final_models":["deepseek/deepseek-v3.2"]}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provider := &auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "Hello auction"}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}

			status, _, respBody, outcome, err := executor.ExecuteGranted(
				context.Background(), lookupHash, "/v1/chat/completions", []byte(tc.body), "tr-batch:orchestration:0", validAuctionGrant(false),
			)
			if err != nil {
				t.Fatalf("ExecuteGranted: %v", err)
			}
			cp.assertZeroCalls(t)
			if calls, _, _, _ := provider.snapshot(); calls != 0 {
				t.Fatalf("provider calls = %d, want 0", calls)
			}
			if status != http.StatusBadRequest || !strings.Contains(string(respBody), "pool grants are not supported for this route") {
				t.Fatalf("status = %d body=%s, want the 400 that refuses the route", status, respBody)
			}
			if outcome.Authorized || outcome.Settled || outcome.Failed || outcome.ProviderAttempts != 0 || outcome.DuplicateTerminals != 0 {
				t.Fatalf("the run was touched: %#v", outcome)
			}
		})
	}
}
