package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// auctionStep is one scripted invocation of the provider's adapter: whether
// it first reports the provider's success status line, and what it does then
// (return err, wait for the context to end, or answer in full).
type auctionStep struct {
	open  bool
	err   error
	block bool
}

// auctionScriptedLLM plays its steps in order and repeats the last one.
type auctionScriptedLLM struct {
	mu      sync.Mutex
	calls   int
	steps   []auctionStep
	success auctionFakeLLM
}

func (f *auctionScriptedLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	anthropicReq *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	f.mu.Lock()
	step := f.steps[min(f.calls, len(f.steps)-1)]
	f.calls++
	f.mu.Unlock()
	if step.open {
		upstreamerror.Open(out)
	}
	if step.block {
		<-ctx.Done()
		return ctx.Err()
	}
	if step.err != nil {
		return step.err
	}
	return f.success.InvokeStreaming(ctx, req, anthropicReq, out, options...)
}

func (f *auctionScriptedLLM) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// auctionClientInputError marks its error as a fault in the request's own
// input, the way the image and content checks of the adapters do.
type auctionClientInputError struct{ err error }

func (e *auctionClientInputError) Error() string              { return e.err.Error() }
func (e *auctionClientInputError) Unwrap() error              { return e.err }
func (e *auctionClientInputError) ClientInputMessage() string { return "invalid test input" }

func auctionProviderStatus(status int) error {
	return &upstreamerror.Error{Status: status, Body: fmt.Sprintf(`{"error":{"message":"chutes answered %d"}}`, status)}
}

const auctionEvidenceChatBody = `{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`

func TestAuctionGrantProviderAttemptClassifier(t *testing.T) {
	for _, tc := range []struct {
		name        string
		err         error
		wantCounted bool
		wantStatus  int
	}{
		{"success", nil, true, 0},
		{"provider status", auctionProviderStatus(503), true, 503},
		{"provider status wrapped", fmt.Errorf("attempt: %w", auctionProviderStatus(404)), true, 404},
		{"status in the text only", errors.New("llm/chutes: http 529: overloaded"), true, 529},
		{"no status", errors.New("dial tcp: connection refused"), true, 0},
		{"deadline", context.DeadlineExceeded, true, 0},
		{"marked local with a status", &upstreamerror.Local{Err: auctionProviderStatus(503)}, false, 0},
		{"marked local, wrapped", fmt.Errorf("attempt: %w", &upstreamerror.Local{Err: errors.New("no credential")}), false, 0},
		{"fault in the request with a status", &auctionClientInputError{err: auctionProviderStatus(503)}, false, 0},
		{"fault in the request, status in the text", &auctionClientInputError{err: errors.New("llm/image: http 503: fetch refused")}, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			counted, status := auctionProviderAttempt(tc.err)
			if counted != tc.wantCounted || status != tc.wantStatus {
				t.Fatalf("auctionProviderAttempt = (%t, %d), want (%t, %d)", counted, status, tc.wantCounted, tc.wantStatus)
			}
		})
	}
}

// The record describes the last attempt on the provider: its status when its
// error carried one, and whether the provider had answered it.
func TestAuctionGrantEvidenceDescribesTheLastAttempt(t *testing.T) {
	stubTransientRetrySleep(t)
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	reset := errors.New("read tcp 10.20.30.40:443: connection reset by peer")
	for _, tc := range []struct {
		name         string
		steps        []auctionStep
		wantCalls    int
		wantSettled  bool
		wantStatus   int
		wantAnswered bool
	}{
		{"a status, then connection failures", []auctionStep{{err: auctionProviderStatus(503)}, {err: reset}}, 3, false, 0, false},
		{"a status, then an answer", []auctionStep{{err: auctionProviderStatus(503)}, {}}, 2, true, 0, true},
		{"a connection failure, then statuses", []auctionStep{{err: reset}, {err: auctionProviderStatus(429)}}, 3, false, 429, false},
		{"answered, then the response broke off", []auctionStep{{open: true, err: errors.New("unexpected EOF")}}, 3, false, 0, true},
		{"answered, then a status inside the response", []auctionStep{{open: true, err: auctionProviderStatus(500)}}, 3, false, 500, true},
		{"refused as invalid", []auctionStep{{err: auctionProviderStatus(400)}}, 1, false, 400, false},
		{"not found", []auctionStep{{err: auctionProviderStatus(404)}}, 1, false, 404, false},
		{"one answer", []auctionStep{{}}, 1, true, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provider := &auctionScriptedLLM{steps: tc.steps}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}

			status, _, respBody, outcome, err := executor.ExecuteGranted(
				context.Background(), lookupHash, "/v1/chat/completions", []byte(auctionEvidenceChatBody), "tr-batch:evidence:0", validAuctionGrant(false),
			)
			if err != nil {
				t.Fatalf("ExecuteGranted: %v", err)
			}
			cp.assertZeroCalls(t)
			if calls := provider.callCount(); calls != tc.wantCalls {
				t.Fatalf("provider calls = %d, want %d", calls, tc.wantCalls)
			}
			if (status == http.StatusOK) != tc.wantSettled {
				t.Fatalf("status = %d body=%s, settled want %t", status, respBody, tc.wantSettled)
			}
			if !outcome.Authorized || outcome.Settled != tc.wantSettled || outcome.Failed == tc.wantSettled ||
				outcome.ProviderAttempts != tc.wantCalls || outcome.ProviderRawStatus != tc.wantStatus ||
				outcome.ProviderAnswered != tc.wantAnswered || outcome.DuplicateTerminals != 0 {
				t.Fatalf("unexpected outcome: %#v", outcome)
			}
		})
	}
}

// An invocation that ended in an error the gateway raised itself is not an
// attempt on the provider, whatever status its text or its wrapped error
// carries; and when the provider is hidden, the answer names it under no
// error, a fault in the request's own input included.
func TestAuctionGrantEvidenceGatewayRaisedErrorsAreNotAttempts(t *testing.T) {
	stubTransientRetrySleep(t)
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	for _, tc := range []struct {
		name       string
		err        error
		reveal     bool
		wantStatus int
	}{
		{"marked local, hidden", &upstreamerror.Local{Err: auctionProviderStatus(503)}, false, http.StatusServiceUnavailable},
		{"fault in the request, hidden", &auctionClientInputError{err: auctionProviderStatus(503)}, false, http.StatusBadRequest},
		{"fault in the request, revealed", &auctionClientInputError{err: auctionProviderStatus(503)}, true, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provider := &auctionScriptedLLM{steps: []auctionStep{{err: tc.err}}}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
			grant := validAuctionGrant(tc.reveal)

			status, _, respBody, outcome, err := executor.ExecuteGranted(
				context.Background(), lookupHash, "/v1/chat/completions", []byte(auctionEvidenceChatBody), "tr-batch:evidence:local", grant,
			)
			if err != nil {
				t.Fatalf("ExecuteGranted: %v", err)
			}
			cp.assertZeroCalls(t)
			if provider.callCount() == 0 {
				t.Fatal("control: the adapter must have been invoked")
			}
			if status != tc.wantStatus {
				t.Fatalf("status = %d body=%s, want %d", status, respBody, tc.wantStatus)
			}
			if !outcome.Authorized || outcome.Settled || !outcome.Failed || outcome.ErrorStatus != tc.wantStatus ||
				outcome.ProviderAttempts != 0 || outcome.ProviderRawStatus != 0 || outcome.ProviderAnswered ||
				outcome.DuplicateTerminals != 0 {
				t.Fatalf("unexpected outcome: %#v", outcome)
			}
			var decoded struct {
				Error map[string]any `json:"error"`
			}
			if err := json.Unmarshal(respBody, &decoded); err != nil || decoded.Error == nil {
				t.Fatalf("decode error body: %v body=%s", err, respBody)
			}
			metadata, _ := decoded.Error["metadata"].(map[string]any)
			if tc.reveal {
				if metadata["provider_name"] != grant.Provider {
					t.Fatalf("a revealed provider is named for a fault in the request as for any request: %s", respBody)
				}
				return
			}
			if metadata != nil {
				t.Fatalf("a hidden provider's error carried metadata: %s", respBody)
			}
			for _, secret := range []string{grant.Provider, grant.EndpointID, grant.UpstreamModel, "answered 503"} {
				if bytes.Contains(respBody, []byte(secret)) {
					t.Fatalf("a hidden provider's error leaked %q: %s", secret, respBody)
				}
			}
		})
	}
}

// A cancellation or a deadline after an attempt leaves the record of that
// attempt in place: the status of a refusal survives a cancelled backoff, and
// a deadline tells a provider that had answered from one that had not.
func TestAuctionGrantEvidenceSurvivesCancellation(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	newExecutor := func(t *testing.T, steps ...auctionStep) (*batchEnclaveExecutor, *auctionScriptedLLM, *auctionControlPlaneSpy) {
		t.Helper()
		isolateProviderCircuits(t)
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionScriptedLLM{steps: steps}
		return &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}, provider, cp
	}

	t.Run("cancelled while backing off after a 529", func(t *testing.T) {
		original := sleepBeforeTransientRetry
		sleepBeforeTransientRetry = func(context.Context, time.Duration) error { return context.Canceled }
		t.Cleanup(func() { sleepBeforeTransientRetry = original })
		executor, provider, cp := newExecutor(t, auctionStep{err: auctionProviderStatus(529)})

		status, _, respBody, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", []byte(auctionEvidenceChatBody), "tr-batch:evidence:backoff", validAuctionGrant(false),
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		cp.assertZeroCalls(t)
		if calls := provider.callCount(); calls != 1 {
			t.Fatalf("provider calls = %d, want 1", calls)
		}
		if status == http.StatusOK || !outcome.Authorized || outcome.Settled || !outcome.Failed ||
			outcome.ProviderAttempts != 1 || outcome.ProviderRawStatus != 529 || outcome.ProviderAnswered ||
			outcome.DuplicateTerminals != 0 {
			t.Fatalf("status=%d body=%s outcome=%#v", status, respBody, outcome)
		}
	})

	for _, tc := range []struct {
		name         string
		step         auctionStep
		wantAnswered bool
	}{
		{"deadline before the provider answered", auctionStep{block: true}, false},
		{"deadline after the provider answered", auctionStep{open: true, block: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			executor, provider, cp := newExecutor(t, tc.step)
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()

			status, _, respBody, outcome, err := executor.ExecuteGranted(
				ctx, lookupHash, "/v1/chat/completions", []byte(auctionEvidenceChatBody), "tr-batch:evidence:deadline", validAuctionGrant(false),
			)
			if err != nil {
				t.Fatalf("ExecuteGranted: %v", err)
			}
			cp.assertZeroCalls(t)
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatal("control: the deadline must have passed")
			}
			if calls := provider.callCount(); calls != 1 {
				t.Fatalf("provider calls = %d, want 1", calls)
			}
			if status == http.StatusOK || !outcome.Authorized || outcome.Settled || !outcome.Failed ||
				outcome.ProviderAttempts != 1 || outcome.ProviderRawStatus != 0 ||
				outcome.ProviderAnswered != tc.wantAnswered || outcome.DuplicateTerminals != 0 {
				t.Fatalf("status=%d body=%s outcome=%#v", status, respBody, outcome)
			}
		})
	}
}

// A granted item that asks for de-identification is refused before the
// provider and before any authorization, on every endpoint.
func TestAuctionGrantDeidentifyIsRefusedBeforeTheProvider(t *testing.T) {
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	for _, tc := range []struct{ endpoint, body string }{
		{"/v1/chat/completions", `{"model":"grade/a","stream":false,"deidentify":true,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
		{"/v1/responses", `{"model":"grade/a","stream":false,"deidentify":true,"input":"hi","max_output_tokens":32}`},
		{"/v1/messages", `{"model":"grade/a","stream":false,"deidentify":true,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`},
	} {
		t.Run(tc.endpoint, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provider := &auctionScriptedLLM{steps: []auctionStep{{}}}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}

			status, _, respBody, outcome, err := executor.ExecuteGranted(
				context.Background(), lookupHash, tc.endpoint, []byte(tc.body), "tr-batch:evidence:deidentify", validAuctionGrant(false),
			)
			if err != nil {
				t.Fatalf("ExecuteGranted: %v", err)
			}
			cp.assertZeroCalls(t)
			if status != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s, want 400", status, respBody)
			}
			if calls := provider.callCount(); calls != 0 {
				t.Fatalf("provider calls = %d, want 0", calls)
			}
			if outcome.Authorized || outcome.Settled || outcome.ProviderAttempts != 0 {
				t.Fatalf("unexpected outcome: %#v", outcome)
			}
		})
	}
}

// Replacing the model changes that one member: every other member keeps its
// value as written (long integers, numbers a float cannot hold, nested
// members named model), a body that names the model twice or in another
// letter case still decodes to the grant's model, and nothing is added.
func TestAuctionGrantModelReplacementKeepsEveryOtherMember(t *testing.T) {
	const grantModel = "deepseek/deepseek-v3.2"
	members := map[string]string{
		"long_integer": `123456789012345678901234567890`,
		"temperature":  `0.30000000000000004`,
		"huge":         `1e400`,
		"stream":       `false`,
		"nothing":      `null`,
		"text":         `"a \"quoted\" \u00e9 line\nbreak"`,
		"nested":       `{"model":"inner","list":[1,2.50,{"model":"deep"}]}`,
		"messages":     `[{"role":"user","content":"hi"}]`,
	}
	body := `{"Model":"other-case","model":"grade/a"`
	for name, value := range members {
		body += `,"` + name + `":` + value
	}
	body += `,"model":"named-twice"}`

	out, err := replaceTopLevelModel([]byte(body), grantModel)
	if err != nil {
		t.Fatalf("replaceTopLevelModel: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if string(got["model"]) != `"`+grantModel+`"` {
		t.Fatalf("model = %s, want the grant's", got["model"])
	}
	if string(got["Model"]) != `"other-case"` {
		t.Fatalf("the member named Model was changed: %s", got["Model"])
	}
	for name, value := range members {
		if string(got[name]) != value {
			t.Errorf("member %q = %s, want %s", name, got[name], value)
		}
	}
	if len(got) != len(members)+2 {
		t.Fatalf("output has %d members, want %d: %s", len(got), len(members)+2, out)
	}
	if bytes.Count(out, []byte(`"model":"`+grantModel+`"`)) != 1 || bytes.Contains(out, []byte("named-twice")) || bytes.Contains(out, []byte("grade/a")) {
		t.Fatalf("output names another top-level model: %s", out)
	}
	var request types.OpenAIChatRequest
	if err := json.Unmarshal(out, &request); err != nil {
		t.Fatalf("decode output as a request: %v", err)
	}
	if request.Model != grantModel {
		t.Fatalf("the request decodes to model %q, want the grant's", request.Model)
	}
}

// A fault in the request's own input is answered as the router's own
// invalid-request error, and for a granted item whose provider is hidden the
// answer carries neither the provider's name nor the provider's request id.
func TestAuctionGrantClientInputErrorBodyHidesTheProvider(t *testing.T) {
	cp := newAuctionControlPlaneSpy(t)
	gw := cp.gateway(true)
	inputErr := &auctionClientInputError{err: &providerRequestIDError{
		err:       &upstreamerror.Error{Status: 400, Body: `{"error":{"message":"chutes input detail"}}`},
		requestID: "chutes_req_778",
	}}
	for _, reveal := range []bool{false, true} {
		grant := validAuctionGrant(reveal)
		ctx, _, err := trustedrouter.WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = trustedrouter.WithRequestPrivacy(ctx, grant.Model, nil, &types.ProviderRouting{
			MinPrivacy: "confidential",
			Only:       []string{grant.Provider},
		})
		localAuth, err := gw.AuthorizeWithRoute(ctx, batchInternalBearer, &types.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if err != nil {
			t.Fatalf("AuthorizeWithRoute(reveal=%t): %v", reveal, err)
		}
		status, detail := providerErrorBody(inputErr, localAuth)
		if err := gw.Refund(ctx, localAuth, status, "invalid_request_error", 0, nil); err != nil {
			t.Fatalf("Refund(reveal=%t): %v", reveal, err)
		}
		if status != http.StatusBadRequest || detail["source"] != "router" ||
			detail["type"] != "invalid_request_error" || detail["message"] != "invalid test input" {
			t.Fatalf("reveal=%t: answer = (%d, %#v), want the router's own invalid-request error", reveal, status, detail)
		}
		metadata, present := detail["metadata"].(map[string]any)
		if !reveal {
			if present || detail["metadata"] != nil {
				t.Fatalf("a hidden grant's answer carries metadata: %#v", detail)
			}
			continue
		}
		if metadata["provider_request_id"] != "chutes_req_778" || metadata["provider_name"] != grant.Provider {
			t.Fatalf("a revealed grant's answer lacks the provider's name or request id: %#v", detail)
		}
	}
	cp.assertZeroCalls(t)
}
