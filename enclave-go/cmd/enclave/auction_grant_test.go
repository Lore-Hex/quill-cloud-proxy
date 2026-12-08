package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowcoord"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/websearch"
)

func TestAuctionGrantsMeasuredSwitchIsOn(t *testing.T) {
	if !auctionGrantsEnabled {
		t.Fatal("auctionGrantsEnabled must be true in the measured binary")
	}
}

type auctionControlPlaneSpy struct {
	server *httptest.Server
	mu     sync.Mutex
	paths  []string
	total  atomic.Int64
}

func newAuctionControlPlaneSpy(t *testing.T) *auctionControlPlaneSpy {
	t.Helper()
	spy := &auctionControlPlaneSpy{}
	spy.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		spy.total.Add(1)
		spy.mu.Lock()
		spy.paths = append(spy.paths, r.Method+" "+r.URL.Path)
		spy.mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprint(w, `{"error":{"message":"unexpected control-plane call","type":"unexpected_call"}}`)
	}))
	t.Cleanup(spy.server.Close)
	return spy
}

func (s *auctionControlPlaneSpy) gateway(enabled bool) *trustedrouter.Client {
	c := trustedrouter.New(s.server.URL, "internal-token", s.server.Client())
	c.ConfigureAuctionGrants(enabled)
	return c
}

func (s *auctionControlPlaneSpy) assertZeroCalls(t *testing.T) {
	t.Helper()
	if n := s.total.Load(); n != 0 {
		s.mu.Lock()
		paths := append([]string(nil), s.paths...)
		s.mu.Unlock()
		t.Fatalf("control plane saw %d requests (%v), want 0", n, paths)
	}
}

type auctionFakeLLM struct {
	mu           sync.Mutex
	calls        int
	options      []llm.InvokeOptions
	models       []string
	confidential []bool
	pinAllows    []map[string]bool
	dispatchOK   []bool
	inputTokens  int
	outputTokens int
	text         string
	err          error
}

func (f *auctionFakeLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	_ *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	var opt llm.InvokeOptions
	if len(options) > 0 {
		opt = options[0]
	}
	f.mu.Lock()
	f.calls++
	f.options = append(f.options, opt)
	f.models = append(f.models, req.Model)
	f.confidential = append(f.confidential, trustedrouter.ConfidentialOnly(ctx))
	f.pinAllows = append(f.pinAllows, map[string]bool{
		opt.Provider: trustedrouter.ProviderPinAllows(ctx, opt.Provider),
		"openai":     trustedrouter.ProviderPinAllows(ctx, "openai"),
		"tinfoil":    trustedrouter.ProviderPinAllows(ctx, "tinfoil"),
	})
	f.dispatchOK = append(f.dispatchOK, trustedrouter.PrivateDispatchAllowed(
		ctx, opt.Provider, opt.Model, opt.UpstreamModel, opt.UsageType, opt.ProviderAPIKey != "",
	))
	errToReturn := f.err
	inTok := f.inputTokens
	outTok := f.outputTokens
	text := f.text
	f.mu.Unlock()

	if errToReturn != nil {
		return errToReturn
	}
	if inTok == 0 {
		inTok = 19
	}
	if outTok == 0 {
		outTok = 23
	}
	if text == "" {
		text = "Hello auction"
	}
	_, err := fmt.Fprintf(out,
		"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_upstream_secret\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"upstream-internal\",\"stop_reason\":null,\"usage\":{\"input_tokens\":%d,\"output_tokens\":0}}}\n\n"+
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":%q}}\n\n"+
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":%d}}\n\n"+
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
		inTok, text, outTok,
	)
	return err
}

func (f *auctionFakeLLM) snapshot() (int, []llm.InvokeOptions, []bool, []bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls,
		append([]llm.InvokeOptions(nil), f.options...),
		append([]bool(nil), f.confidential...),
		append([]bool(nil), f.dispatchOK...)
}

func validAuctionGrant(reveal bool) trustedrouter.AuctionGrant {
	return trustedrouter.AuctionGrant{
		GrantID:        "grant_test_1",
		OrderID:        "order_test_1",
		WorkspaceID:    "ws_buyer_1",
		Provider:       "chutes",
		Model:          "deepseek/deepseek-v3.2",
		UpstreamModel:  "deepseek-ai/DeepSeek-V3.2-TEE",
		EndpointID:     "deepseek/deepseek-v3.2@chutes/prepaid",
		RevealProvider: reveal,
	}
}

func isolateProviderCircuits(t *testing.T) *providerCircuitRegistry {
	t.Helper()
	reg := &providerCircuitRegistry{
		enabled:   true,
		threshold: 3,
		openFor:   60 * time.Second,
		maxStates: defaultProviderCircuitMaxStates,
		now:       time.Now,
		states:    map[string]providerCircuitState{},
		routes:    map[string]providerRouteMemory{},
		routeTTL:  30 * time.Second,
	}
	original := providerCircuits
	providerCircuits = reg
	t.Cleanup(func() { providerCircuits = original })
	return reg
}

func stubTransientRetrySleep(t *testing.T) {
	t.Helper()
	original := sleepBeforeTransientRetry
	sleepBeforeTransientRetry = func(ctx context.Context, _ time.Duration) error {
		return ctx.Err()
	}
	t.Cleanup(func() { sleepBeforeTransientRetry = original })
}

// T1: A granted item on each of the three endpoints succeeds with status 200,
// zero control-plane calls, settled outcome with exact provider token counts,
// response model == grant.Model, provider hidden/revealed per RevealProvider,
// and fake provider called once with grant.UpstreamModel.
func TestAuctionGrantT1ExecuteGrantedAllEndpointsAndRevealModes(t *testing.T) {
	isolateProviderCircuits(t)
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	endpoints := []struct {
		name     string
		endpoint string
		body     string
	}{
		{
			name:     "chat_completions",
			endpoint: "/v1/chat/completions",
			body:     `{"model":"grade/frontier","stream":false,"messages":[{"role":"user","content":"private auction prompt"}],"max_tokens":32}`,
		},
		{
			name:     "responses",
			endpoint: "/v1/responses",
			body:     `{"model":"grade/frontier","stream":false,"input":"private auction prompt","max_output_tokens":32}`,
		},
		{
			name:     "messages",
			endpoint: "/v1/messages",
			body:     `{"model":"grade/frontier","stream":false,"messages":[{"role":"user","content":"private auction prompt"}],"max_tokens":32}`,
		},
	}

	for _, ep := range endpoints {
		for _, reveal := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/reveal=%t", ep.name, reveal), func(t *testing.T) {
				cp := newAuctionControlPlaneSpy(t)
				provider := &auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "Hello auction"}
				executor := &batchEnclaveExecutor{
					registry: auth.New(nil),
					backend:  provider,
					gateway:  cp.gateway(true),
				}
				grant := validAuctionGrant(reveal)

				status, _, respBody, outcome, err := executor.ExecuteGranted(
					context.Background(), lookupHash, ep.endpoint, []byte(ep.body), "tr-batch:auction:0", grant,
				)
				if err != nil {
					t.Fatalf("ExecuteGranted: %v", err)
				}
				if status != http.StatusOK {
					t.Fatalf("status = %d body=%s, want 200", status, respBody)
				}
				cp.assertZeroCalls(t)

				if !outcome.Authorized || !outcome.Settled || outcome.Failed ||
					outcome.DuplicateTerminals != 0 || outcome.ProviderRawStatus != 0 ||
					outcome.ProviderAttempts != 1 || !outcome.ProviderAnswered ||
					outcome.ProviderFailed || outcome.ProviderInterrupted {
					t.Fatalf("unexpected outcome: %#v", outcome)
				}
				if outcome.Usage.InputTokens != 19 || outcome.Usage.OutputTokens != 23 {
					t.Fatalf("outcome usage tokens = (%d, %d), want (19, 23)", outcome.Usage.InputTokens, outcome.Usage.OutputTokens)
				}

				calls, opts, confs, dispatchOKs := provider.snapshot()
				if calls != 1 || len(opts) != 1 {
					t.Fatalf("provider calls = %d, want 1", calls)
				}
				if opts[0].Provider != grant.Provider || opts[0].Model != grant.Model ||
					opts[0].UpstreamModel != grant.UpstreamModel || opts[0].EndpointID != grant.EndpointID {
					t.Fatalf("provider options = %#v, want grant route %#v", opts[0], grant)
				}
				if !confs[0] || !dispatchOKs[0] {
					t.Fatalf("provider dispatch checks: confidential=%t dispatchOK=%t", confs[0], dispatchOKs[0])
				}

				var payload map[string]any
				if err := json.Unmarshal(respBody, &payload); err != nil {
					t.Fatalf("decode response JSON: %v body=%s", err, respBody)
				}
				if payload["model"] != grant.Model {
					t.Fatalf("response model = %v, want %q", payload["model"], grant.Model)
				}
				usage, _ := payload["usage"].(map[string]any)
				if usage == nil {
					t.Fatalf("missing usage block in %s", respBody)
				}
				if _, hasCost := usage["cost_microdollars"]; hasCost {
					t.Fatalf("unexpected cost_microdollars in granted response: %s", respBody)
				}
				if _, hasTotalCost := usage["total_cost_microdollars"]; hasTotalCost {
					t.Fatalf("unexpected total_cost_microdollars in granted response: %s", respBody)
				}
				providerUsage, _ := usage["provider_usage"].(map[string]any)
				if providerUsage == nil {
					t.Fatalf("missing usage.provider_usage in %s", respBody)
				}
				if !reveal {
					if providerUsage["selected_provider"] != "trustedrouter" {
						t.Fatalf("selected_provider = %v, want trustedrouter", providerUsage["selected_provider"])
					}
					if _, hasEndpoint := providerUsage["selected_endpoint"]; hasEndpoint {
						t.Fatalf("hidden response exposed selected_endpoint: %s", respBody)
					}
					for _, secret := range []string{grant.Provider, grant.EndpointID, grant.UpstreamModel, "msg_upstream_secret"} {
						if bytes.Contains(respBody, []byte(secret)) {
							t.Fatalf("hidden response leaked %q: %s", secret, respBody)
						}
					}
				} else {
					if providerUsage["selected_provider"] != grant.Provider {
						t.Fatalf("selected_provider = %v, want %q", providerUsage["selected_provider"], grant.Provider)
					}
					if ep.endpoint != "/v1/messages" {
						if providerUsage["selected_endpoint"] != grant.EndpointID {
							t.Fatalf("selected_endpoint = %v, want %q", providerUsage["selected_endpoint"], grant.EndpointID)
						}
						trObj, _ := payload["trustedrouter"].(map[string]any)
						routing, _ := trObj["routing"].(map[string]any)
						if routing["selected_provider"] != grant.Provider || routing["selected_endpoint"] != grant.EndpointID {
							t.Fatalf("trustedrouter.routing = %#v, want provider=%q endpoint=%q", routing, grant.Provider, grant.EndpointID)
						}
					}
				}
			})
		}
	}
}

// T2 & T3 end-to-end through ExecuteGranted and serveOne.
func TestAuctionGrantT2AndT3EndToEnd(t *testing.T) {
	isolateProviderCircuits(t)
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	body := []byte(`{"model":"grade/frontier","stream":false,"messages":[{"role":"user","content":"hello"}],"max_tokens":32}`)

	t.Run("T2 unallowlisted triple refused before provider", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
		grant := validAuctionGrant(false)
		grant.Provider = "openai"
		grant.Model = "openai/gpt-4o-mini"
		grant.UpstreamModel = "gpt-4o-mini"
		grant.EndpointID = "openai/gpt-4o-mini@openai/prepaid"

		status, _, respBody, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", body, "tr-batch:t2:0", grant,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d body=%s, want 503", status, respBody)
		}
		calls, _, _, _ := provider.snapshot()
		if calls != 0 {
			t.Fatalf("provider calls = %d, want 0", calls)
		}
		cp.assertZeroCalls(t)
		if outcome.Authorized || outcome.Settled || !outcome.Failed ||
			outcome.ErrorStatus != http.StatusServiceUnavailable ||
			outcome.ErrorType != "confidential_route_unavailable" ||
			outcome.ProviderRawStatus != 0 || outcome.ProviderAttempts != 0 ||
			outcome.DuplicateTerminals != 0 {
			t.Fatalf("unexpected outcome: %#v", outcome)
		}
		if bytes.Contains(respBody, []byte("openai")) {
			t.Fatalf("hidden refusal leaked provider name: %s", respBody)
		}
	})

	t.Run("T3 switch off refused before provider", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(false)}
		grant := validAuctionGrant(false)

		status, _, respBody, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", body, "tr-batch:t3:0", grant,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d body=%s, want 503", status, respBody)
		}
		calls, _, _, _ := provider.snapshot()
		if calls != 0 {
			t.Fatalf("provider calls = %d, want 0", calls)
		}
		cp.assertZeroCalls(t)
		if outcome.Authorized || outcome.Settled || !outcome.Failed ||
			outcome.ErrorStatus != http.StatusServiceUnavailable ||
			outcome.ErrorType != "pool_grants_disabled" ||
			outcome.ProviderRawStatus != 0 || outcome.DuplicateTerminals != 0 {
			t.Fatalf("unexpected outcome: %#v", outcome)
		}
	})
}

type providerRequestIDError struct {
	err       *upstreamerror.Error
	requestID string
}

func (e *providerRequestIDError) Error() string             { return e.err.Error() }
func (e *providerRequestIDError) Unwrap() error             { return e.err }
func (e *providerRequestIDError) UpstreamRequestID() string { return e.requestID }

// T6: Provider errors 529, 503, 429, 500, funding 402, transport error, and open
// circuit: failed outcome, raw status and attempt count recorded, zero
// control-plane calls, single terminal record, and provider identity/text hidden.
func TestAuctionGrantT6ProviderErrorsOverloadEvidenceAndRedaction(t *testing.T) {
	stubTransientRetrySleep(t)
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")
	chatBody := []byte(`{"model":"grade/frontier","stream":false,"messages":[{"role":"user","content":"sensitive prompt text"}],"max_tokens":32}`)

	httpCases := []struct {
		name           string
		rawStatus      int
		errBody        string
		wantHTTPStatus int
		wantErrStatus  int
		wantErrType    string
		wantAttempts   int
	}{
		{"http_529", 529, `{"error":{"message":"chutes overloaded quoting sensitive prompt text","type":"overloaded_error"}}`, 529, 529, "provider_error", 3},
		{"http_503", 503, `{"error":{"message":"chutes unavailable quoting sensitive prompt text","type":"server_error"}}`, 503, 503, "provider_error", 3},
		{"http_429", 429, `{"error":{"message":"chutes rate limited quoting sensitive prompt text","type":"rate_limit_error"}}`, 429, 429, "provider_error", 3},
		{"http_500", 500, `{"error":{"message":"chutes internal failure quoting sensitive prompt text","type":"server_error"}}`, 500, 500, "provider_error", 3},
		{"funding_402", 402, `{"error":{"code":"insufficient_quota","message":"chutes account out of funds top up now"}}`, 503, 503, "provider_funding", 1},
		// The ordinary lane's classifier reads this 400 as the provider
		// account being out of funds; the run records that verdict beside
		// the provider's own status.
		{"funding_400", 400, `{"error":{"type":"invalid_request_error","message":"Your credit balance is too low to access the API; out of funds"}}`, 503, 503, "provider_funding", 1},
	}

	for _, tc := range httpCases {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newAuctionControlPlaneSpy(t)
			provErr := &providerRequestIDError{
				err:       &upstreamerror.Error{Status: tc.rawStatus, Body: tc.errBody},
				requestID: "chutes_req_secret_42",
			}
			provider := &auctionFakeLLM{err: provErr}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
			grant := validAuctionGrant(false)

			status, _, respBody, outcome, err := executor.ExecuteGranted(
				context.Background(), lookupHash, "/v1/chat/completions", chatBody, "tr-batch:t6:"+tc.name, grant,
			)
			if err != nil {
				t.Fatalf("ExecuteGranted: %v", err)
			}
			if status != tc.wantHTTPStatus {
				t.Fatalf("status = %d body=%s, want %d", status, respBody, tc.wantHTTPStatus)
			}
			cp.assertZeroCalls(t)

			calls, _, _, _ := provider.snapshot()
			if calls != tc.wantAttempts {
				t.Fatalf("provider calls = %d, want %d", calls, tc.wantAttempts)
			}
			if !outcome.Authorized || outcome.Settled || !outcome.Failed ||
				outcome.ErrorStatus != tc.wantErrStatus || outcome.ErrorType != tc.wantErrType ||
				outcome.ProviderRawStatus != tc.rawStatus || outcome.ProviderAttempts != tc.wantAttempts ||
				outcome.ProviderAnswered || !outcome.ProviderFailed || outcome.ProviderInterrupted || outcome.DuplicateTerminals != 0 {
				t.Fatalf("unexpected outcome: %#v", outcome)
			}
			for _, secret := range []string{grant.Provider, grant.EndpointID, "chutes_req_secret_42", "sensitive prompt text", "out of funds"} {
				if bytes.Contains(respBody, []byte(secret)) {
					t.Fatalf("hidden error body leaked %q: %s", secret, respBody)
				}
			}
		})
	}

	t.Run("transport_error", func(t *testing.T) {
		isolateProviderCircuits(t)
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{err: errors.New("dial tcp 10.20.30.40:443: connection refused")}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
		grant := validAuctionGrant(false)

		status, _, respBody, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", chatBody, "tr-batch:t6:transport", grant,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusBadGateway {
			t.Fatalf("status = %d body=%s, want 502", status, respBody)
		}
		cp.assertZeroCalls(t)
		calls, _, _, _ := provider.snapshot()
		if calls != 3 {
			t.Fatalf("provider calls = %d, want 3", calls)
		}
		if !outcome.Authorized || outcome.Settled || !outcome.Failed ||
			outcome.ErrorStatus != http.StatusBadGateway || outcome.ErrorType != "provider_error" ||
			outcome.ProviderRawStatus != 0 || outcome.ProviderAttempts != 3 ||
			outcome.ProviderAnswered || !outcome.ProviderFailed || outcome.ProviderInterrupted || outcome.DuplicateTerminals != 0 {
			t.Fatalf("unexpected outcome: %#v", outcome)
		}
		for _, secret := range []string{grant.Provider, grant.EndpointID, "10.20.30.40", "connection refused"} {
			if bytes.Contains(respBody, []byte(secret)) {
				t.Fatalf("hidden transport error body leaked %q: %s", secret, respBody)
			}
		}
	})

	t.Run("circuit_open_leaves_raw_status_zero", func(t *testing.T) {
		reg := isolateProviderCircuits(t)
		grant := validAuctionGrant(false)
		opt := llm.InvokeOptions{Provider: grant.Provider, Model: grant.Model, UsageType: "Credits"}
		tenant := providerCircuitTenant(&trustedrouter.Authorization{WorkspaceID: grant.WorkspaceID})
		for range reg.threshold {
			ticket, _, admitted := reg.Admit(opt, tenant)
			if !admitted {
				t.Fatal("expected circuit to admit before threshold")
			}
			reg.Fail(ticket)
		}
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}

		status, _, respBody, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", chatBody, "tr-batch:t6:circuit", grant,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d body=%s, want 503", status, respBody)
		}
		cp.assertZeroCalls(t)
		calls, _, _, _ := provider.snapshot()
		if calls != 0 {
			t.Fatalf("provider calls = %d, want 0 when circuit open", calls)
		}
		if !outcome.Authorized || outcome.Settled || !outcome.Failed ||
			outcome.ErrorStatus != http.StatusServiceUnavailable || outcome.ErrorType != "provider_error" ||
			outcome.ProviderRawStatus != 0 || outcome.ProviderAttempts != 0 ||
			outcome.DuplicateTerminals != 0 {
			t.Fatalf("unexpected outcome: %#v", outcome)
		}
		if bytes.Contains(respBody, []byte(grant.Provider)) {
			t.Fatalf("hidden circuit-open body leaked provider: %s", respBody)
		}
	})

	t.Run("redaction_on_responses_and_messages_errors_and_reveal_true", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			endpoint string
			body     string
			reveal   bool
		}{
			{"responses_hidden", "/v1/responses", `{"model":"grade/a","stream":false,"input":"hi","max_output_tokens":32}`, false},
			{"messages_hidden", "/v1/messages", `{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`, false},
			{"chat_revealed", "/v1/chat/completions", `{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`, true},
			{"responses_revealed", "/v1/responses", `{"model":"grade/a","stream":false,"input":"hi","max_output_tokens":32}`, true},
			{"messages_revealed", "/v1/messages", `{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				isolateProviderCircuits(t)
				cp := newAuctionControlPlaneSpy(t)
				provErr := &providerRequestIDError{
					err:       &upstreamerror.Error{Status: 529, Body: `{"error":{"message":"chutes overloaded detail"}}`},
					requestID: "chutes_req_777",
				}
				provider := &auctionFakeLLM{err: provErr}
				executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
				grant := validAuctionGrant(tc.reveal)

				status, _, respBody, outcome, err := executor.ExecuteGranted(
					context.Background(), lookupHash, tc.endpoint, []byte(tc.body), "tr-batch:t6:"+tc.name, grant,
				)
				if err != nil {
					t.Fatalf("ExecuteGranted: %v", err)
				}
				if status != 529 || !outcome.Failed || outcome.ProviderRawStatus != 529 || outcome.ProviderAttempts != 3 || outcome.DuplicateTerminals != 0 {
					t.Fatalf("status=%d outcome=%#v", status, outcome)
				}
				cp.assertZeroCalls(t)
				if !tc.reveal {
					for _, secret := range []string{grant.Provider, grant.EndpointID, "chutes_req_777", "overloaded detail"} {
						if bytes.Contains(respBody, []byte(secret)) {
							t.Fatalf("%s leaked %q: %s", tc.name, secret, respBody)
						}
					}
				} else {
					if !bytes.Contains(respBody, []byte(`"provider_name":"chutes"`)) || !bytes.Contains(respBody, []byte("chutes overloaded detail")) {
						t.Fatalf("revealed error missing provider metadata: %s", respBody)
					}
				}
			})
		}

		t.Run("provider_request_id_respects_HidePublicMetadata_on_grant_auth", func(t *testing.T) {
			cp := newAuctionControlPlaneSpy(t)
			gw := cp.gateway(true)
			provErr := &providerRequestIDError{
				err:       &upstreamerror.Error{Status: 529, Body: `{"error":{"message":"chutes overloaded detail"}}`},
				requestID: "chutes_req_777",
			}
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
					t.Fatalf("AuthorizeWithRoute(reveal=%v): %v", reveal, err)
				}
				_, detail := providerErrorBody(provErr, localAuth)
				gw.Refund(ctx, localAuth, 529, "provider_error", 0, nil)
				meta, _ := detail["metadata"].(map[string]any)
				if reveal {
					if meta["provider_request_id"] != "chutes_req_777" || meta["provider_name"] != grant.Provider {
						t.Fatalf("reveal=true expected provider_request_id and provider_name, got %#v", detail)
					}
				} else if meta != nil {
					t.Fatalf("reveal=false expected redacted metadata, got %#v", detail)
				}
			}
			cp.assertZeroCalls(t)
		})
	})
}

// T7: Unclosed-hold guard — when a handler exits after authorize without
// settling or refunding (via panic, matching hold_terminal_test.go), the grant
// run still gets exactly one failed terminal record and zero control-plane calls.
func TestAuctionGrantT7UnclosedHoldGuardClosesRunWithZeroControlPlaneCalls(t *testing.T) {
	isolateProviderCircuits(t)
	isolateSettlementRetries(t)
	grant := validAuctionGrant(false)

	makeGrantedCtx := func(t *testing.T) (context.Context, *trustedrouter.AuctionGrantRun) {
		t.Helper()
		ctx, run, err := trustedrouter.WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = trustedrouter.WithRequestPrivacy(ctx, grant.Model, nil, &types.ProviderRouting{
			MinPrivacy: "confidential",
			Only:       []string{grant.Provider},
		})
		return ctx, run
	}

	t.Run("chat_serveOne_panic_after_authorize", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		gateway := cp.gateway(true)
		ctx, run := makeGrantedCtx(t)
		reqBody := fmt.Sprintf(`{"model":%q,"stream":true,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`, grant.Model)
		conn := &panickingConn{scriptedConn: newScriptedConn(fmt.Sprintf(
			"POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			batchInternalBearer, len(reqBody), reqBody,
		), nil)}
		if !recoverPanic(func() {
			serveOne(ctx, conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
		}) {
			t.Fatal("expected handler to panic after authorize")
		}
		outcome := run.Outcome()
		if !outcome.Authorized || outcome.Settled || !outcome.Failed ||
			outcome.ErrorStatus != http.StatusInternalServerError ||
			outcome.ErrorType != "gateway_exit_without_terminal" ||
			outcome.DuplicateTerminals != 0 {
			t.Fatalf("unexpected outcome after unclosed-hold exit: %#v", outcome)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("messages_panic_after_authorize", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		gateway := cp.gateway(true)
		ctx, run := makeGrantedCtx(t)
		msgBody := fmt.Sprintf(`{"model":%q,"max_tokens":32,"stream":true,"messages":[{"role":"user","content":"hi"}]}`, grant.Model)
		if !recoverPanic(func() {
			serveMessages(ctx, panickingWriter{}, &fakeStreamingLLM{}, []byte(msgBody), gateway, nil, batchInternalBearer, "", "rlog_panic", requestAttributionHeaders{})
		}) {
			t.Fatal("expected serveMessages to panic after authorize")
		}
		outcome := run.Outcome()
		if !outcome.Authorized || outcome.Settled || !outcome.Failed ||
			outcome.ErrorStatus != http.StatusInternalServerError ||
			outcome.ErrorType != "gateway_exit_without_terminal" ||
			outcome.DuplicateTerminals != 0 {
			t.Fatalf("unexpected outcome after unclosed-hold exit: %#v", outcome)
		}
		cp.assertZeroCalls(t)
	})
}

type stubWebSearchClient struct {
	calls atomic.Int64
}

func (s *stubWebSearchClient) Search(context.Context, string, websearch.SearchOptions) (websearch.Result, error) {
	s.calls.Add(1)
	return websearch.Result{}, errors.New("web search must not run under a grant")
}

// T8: D5's three body cases (provider naming another provider, models fallback
// list, lower privacy level) plus executor input validation and pre-authorize
// observer guards.
func TestAuctionGrantT8BodyOverridesCannotEscapeGrantRoute(t *testing.T) {
	isolateProviderCircuits(t)
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")

	t.Run("provider_only_naming_another_provider_is_refused", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
		grant := validAuctionGrant(false)
		body := []byte(`{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32,"provider":{"only":["openai"]}}`)

		status, _, _, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", body, "tr-batch:t8:pin-other", grant,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", status)
		}
		calls, _, _, _ := provider.snapshot()
		if calls != 0 {
			t.Fatalf("provider calls = %d, want 0", calls)
		}
		if outcome.Authorized || !outcome.Failed || outcome.ErrorType != "pool_grant_provider_pin_mismatch" || outcome.DuplicateTerminals != 0 {
			t.Fatalf("unexpected outcome: %#v", outcome)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("provider_only_attempting_to_widen_pin_stays_pinned_to_grant", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
		grant := validAuctionGrant(false)
		body := []byte(`{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32,"provider":{"only":["chutes","openai"]}}`)

		status, _, _, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", body, "tr-batch:t8:pin-widen", grant,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusOK || !outcome.Settled {
			t.Fatalf("status=%d outcome=%#v, want 200 settled", status, outcome)
		}
		calls, opts, _, _ := provider.snapshot()
		if calls != 1 || opts[0].Provider != grant.Provider || opts[0].UpstreamModel != grant.UpstreamModel {
			t.Fatalf("provider calls=%d opts=%#v", calls, opts)
		}
		provider.mu.Lock()
		allowsOpenAI := provider.pinAllows[0]["openai"]
		allowsGrant := provider.pinAllows[0][grant.Provider]
		provider.mu.Unlock()
		if allowsOpenAI || !allowsGrant {
			t.Fatalf("pin widened at dispatch: allowsOpenAI=%t allowsGrant=%t", allowsOpenAI, allowsGrant)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("models_fallback_list_serves_only_grant_route", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
		grant := validAuctionGrant(false)
		body := []byte(`{"model":"grade/a","models":["openai/gpt-4o","anthropic/claude-opus-4.5"],"stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`)

		status, _, respBody, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", body, "tr-batch:t8:models", grant,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusOK || !outcome.Settled {
			t.Fatalf("status=%d body=%s outcome=%#v", status, respBody, outcome)
		}
		calls, opts, _, _ := provider.snapshot()
		if calls != 1 || opts[0].Provider != grant.Provider || opts[0].Model != grant.Model || opts[0].UpstreamModel != grant.UpstreamModel {
			t.Fatalf("provider calls=%d opts=%#v, want single grant route", calls, opts)
		}
		if !bytes.Contains(respBody, []byte(`"model":"`+grant.Model+`"`)) {
			t.Fatalf("response did not carry grant model: %s", respBody)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("lower_privacy_level_in_body_cannot_lower_confidential_floor", func(t *testing.T) {
		body := []byte(`{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32,"provider":{"min_privacy":"standard","data_collection":"allow"}}`)

		// Subcase A: allowlisted confidential grant is served with confidential floor intact.
		cpOK := newAuctionControlPlaneSpy(t)
		providerOK := &auctionFakeLLM{}
		execOK := &batchEnclaveExecutor{registry: auth.New(nil), backend: providerOK, gateway: cpOK.gateway(true)}
		grantOK := validAuctionGrant(false)
		status, _, _, outcome, err := execOK.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", body, "tr-batch:t8:privacy-ok", grantOK,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusOK || !outcome.Settled {
			t.Fatalf("status=%d outcome=%#v, want 200 settled", status, outcome)
		}
		calls, opts, confs, _ := providerOK.snapshot()
		if calls != 1 || opts[0].Provider != grantOK.Provider || !confs[0] {
			t.Fatalf("calls=%d opts=%#v confidential=%v", calls, opts, confs)
		}
		cpOK.assertZeroCalls(t)

		// Subcase B: non-confidential grant is still refused even when body asks for min_privacy="standard".
		cpDeny := newAuctionControlPlaneSpy(t)
		providerDeny := &auctionFakeLLM{}
		execDeny := &batchEnclaveExecutor{registry: auth.New(nil), backend: providerDeny, gateway: cpDeny.gateway(true)}
		grantBad := validAuctionGrant(false)
		grantBad.Provider = "openai"
		grantBad.Model = "openai/gpt-4o-mini"
		grantBad.UpstreamModel = "gpt-4o-mini"
		grantBad.EndpointID = "openai/gpt-4o-mini@openai/prepaid"
		status, _, _, outcome, err = execDeny.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", body, "tr-batch:t8:privacy-deny", grantBad,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", status)
		}
		callsDeny, _, _, _ := providerDeny.snapshot()
		if callsDeny != 0 || outcome.Authorized || !outcome.Failed || outcome.ErrorType != "confidential_route_unavailable" {
			t.Fatalf("calls=%d outcome=%#v, want refused confidential_route_unavailable", callsDeny, outcome)
		}
		cpDeny.assertZeroCalls(t)
	})

	t.Run("unsupported_endpoints_and_non_object_bodies_rejected_before_serveOne", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
		grant := validAuctionGrant(false)

		for _, ep := range []string{"/v1/embeddings", "/v1/images", "/v1/chat/completions?extra=1", ""} {
			if _, _, _, _, err := executor.ExecuteGranted(context.Background(), lookupHash, ep, []byte(`{"model":"m"}`), "idem", grant); err == nil {
				t.Fatalf("endpoint %q should have been rejected", ep)
			}
		}
		for _, badBody := range []string{"", "null", "[]", `"string"`, "123", "{bad", `{}{}`} {
			if _, _, _, _, err := executor.ExecuteGranted(context.Background(), lookupHash, "/v1/chat/completions", []byte(badBody), "idem", grant); err == nil {
				t.Fatalf("body %q should have been rejected", badBody)
			}
		}
		calls, _, _, _ := provider.snapshot()
		if calls != 0 {
			t.Fatalf("provider calls = %d, want 0", calls)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("predecideSpeculation_and_web_search_do_not_run_under_grant", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		gateway := cp.gateway(true)
		observer := shadowcoord.New(shadowcoord.Shadow, shadowcoord.Config{}, nil)
		gateway.ConfigureSpeculation(t.Context(), observer)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: gateway}
		grant := validAuctionGrant(false)

		body := []byte(`{"model":"grade/a","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":32}`)
		status, _, _, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", body, "tr-batch:t8:spec", grant,
		)
		if err != nil || status != http.StatusOK || !outcome.Settled {
			t.Fatalf("status=%d err=%v outcome=%#v", status, err, outcome)
		}
		select {
		case rec := <-observer.Records():
			t.Fatalf("speculation observer recorded granted request: %#v", rec)
		default:
		}
		cp.assertZeroCalls(t)

		// Web search tool must be refused without calling external search provider.
		searchStub := &stubWebSearchClient{}
		prevSearch := enclaveWebSearchClient
		enclaveWebSearchClient = searchStub
		t.Cleanup(func() { enclaveWebSearchClient = prevSearch })

		wsBody := []byte(`{"model":"grade/a","stream":false,"input":"search something","tools":[{"type":"web_search"}]}`)
		status, _, respBody, _, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/responses", wsBody, "tr-batch:t8:ws", grant,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted web_search: %v", err)
		}
		if status != http.StatusBadRequest || !strings.Contains(string(respBody), "web_search") {
			t.Fatalf("status=%d body=%s, want 400 web_search refusal", status, respBody)
		}
		if searchStub.calls.Load() != 0 {
			t.Fatalf("web search client called %d times, want 0", searchStub.calls.Load())
		}
		cp.assertZeroCalls(t)
	})
}

func TestAuctionGrantOpenExecuteGrantedEndToEnd(t *testing.T) {
	isolateProviderCircuits(t)
	lookupHash := trustedrouter.LookupHash("buyer-secret-bearer")

	openGrant := func(reveal bool) trustedrouter.AuctionGrant {
		return trustedrouter.AuctionGrant{
			GrantID:        "grant_open_e2e",
			OrderID:        "order_open_e2e",
			WorkspaceID:    "ws_buyer_1",
			Provider:       "deepinfra",
			Model:          "meta-llama/llama-3.3-70b-instruct",
			UpstreamModel:  "meta-llama/Llama-3.3-70B-Instruct-Turbo",
			EndpointID:     "meta-llama/llama-3.3-70b-instruct@deepinfra/prepaid",
			RevealProvider: reveal,
			Open:           true,
		}
	}

	endpoints := []struct {
		name     string
		endpoint string
		body     string
	}{
		{
			name:     "chat_completions",
			endpoint: "/v1/chat/completions",
			body:     `{"model":"professional","stream":false,"messages":[{"role":"user","content":"open auction prompt"}],"max_tokens":32}`,
		},
		{
			name:     "responses",
			endpoint: "/v1/responses",
			body:     `{"model":"professional","stream":false,"input":"open auction prompt","max_output_tokens":32}`,
		},
		{
			name:     "messages",
			endpoint: "/v1/messages",
			body:     `{"model":"professional","stream":false,"messages":[{"role":"user","content":"open auction prompt"}],"max_tokens":32}`,
		},
	}

	for _, ep := range endpoints {
		for _, reveal := range []bool{false, true} {
			t.Run(fmt.Sprintf("open_%s/reveal=%t", ep.name, reveal), func(t *testing.T) {
				cp := newAuctionControlPlaneSpy(t)
				provider := &auctionFakeLLM{inputTokens: 17, outputTokens: 29, text: "Hello open auction"}
				executor := &batchEnclaveExecutor{
					registry: auth.New(nil),
					backend:  provider,
					gateway:  cp.gateway(true),
				}
				grant := openGrant(reveal)

				status, _, respBody, outcome, err := executor.ExecuteGranted(
					context.Background(), lookupHash, ep.endpoint, []byte(ep.body), fmt.Sprintf("tr-batch:open:%s:%t", ep.name, reveal), grant,
				)
				if err != nil {
					t.Fatalf("ExecuteGranted: %v", err)
				}
				if status != http.StatusOK {
					t.Fatalf("status = %d body=%s, want 200", status, respBody)
				}
				cp.assertZeroCalls(t)

				if !outcome.Authorized || !outcome.Settled || outcome.Failed ||
					outcome.ProviderAttempts != 1 || outcome.Usage.InputTokens != 17 || outcome.Usage.OutputTokens != 29 {
					t.Fatalf("unexpected outcome: %#v", outcome)
				}
				calls, opts, confs, dispatchOKs := provider.snapshot()
				if calls != 1 || len(opts) != 1 {
					t.Fatalf("provider calls = %d, want 1", calls)
				}
				if opts[0].Provider != grant.Provider || opts[0].Model != grant.Model ||
					opts[0].UpstreamModel != grant.UpstreamModel || opts[0].EndpointID != grant.EndpointID {
					t.Fatalf("provider options = %#v, want grant route %#v", opts[0], grant)
				}
				if confs[0] {
					t.Fatal("open grant must not carry confidential floor")
				}
				if !dispatchOKs[0] {
					t.Fatal("open grant dispatch was not approved")
				}
				provider.mu.Lock()
				allowsPinned := provider.pinAllows[0][grant.Provider]
				allowsOther := provider.pinAllows[0]["tinfoil"]
				provider.mu.Unlock()
				if !allowsPinned || allowsOther {
					t.Fatalf("open grant pin at dispatch: allowsPinned=%t allowsOther=%t", allowsPinned, allowsOther)
				}

				var payload map[string]any
				if err := json.Unmarshal(respBody, &payload); err != nil {
					t.Fatalf("decode response JSON: %v body=%s", err, respBody)
				}
				if payload["model"] != grant.Model {
					t.Fatalf("response model = %v, want %q", payload["model"], grant.Model)
				}
				usage, _ := payload["usage"].(map[string]any)
				if usage == nil {
					t.Fatalf("missing usage block in %s", respBody)
				}
				if _, hasCost := usage["cost_microdollars"]; hasCost {
					t.Fatalf("unexpected cost_microdollars in granted response: %s", respBody)
				}
				if _, hasTotalCost := usage["total_cost_microdollars"]; hasTotalCost {
					t.Fatalf("unexpected total_cost_microdollars in granted response: %s", respBody)
				}
				providerUsage, _ := usage["provider_usage"].(map[string]any)
				if providerUsage == nil {
					t.Fatalf("missing usage.provider_usage in %s", respBody)
				}
				if !reveal {
					if providerUsage["selected_provider"] != "trustedrouter" {
						t.Fatalf("selected_provider = %v, want trustedrouter", providerUsage["selected_provider"])
					}
					if _, hasEndpoint := providerUsage["selected_endpoint"]; hasEndpoint {
						t.Fatalf("hidden response exposed selected_endpoint: %s", respBody)
					}
					for _, secret := range []string{grant.Provider, grant.EndpointID, grant.UpstreamModel, "msg_upstream_secret"} {
						if bytes.Contains(respBody, []byte(secret)) {
							t.Fatalf("hidden response leaked %q: %s", secret, respBody)
						}
					}
				} else {
					if providerUsage["selected_provider"] != grant.Provider {
						t.Fatalf("selected_provider = %v, want %q", providerUsage["selected_provider"], grant.Provider)
					}
					if ep.endpoint != "/v1/messages" {
						if providerUsage["selected_endpoint"] != grant.EndpointID {
							t.Fatalf("selected_endpoint = %v, want %q", providerUsage["selected_endpoint"], grant.EndpointID)
						}
						trObj, _ := payload["trustedrouter"].(map[string]any)
						routing, _ := trObj["routing"].(map[string]any)
						if routing["selected_provider"] != grant.Provider || routing["selected_endpoint"] != grant.EndpointID {
							t.Fatalf("trustedrouter.routing = %#v, want provider=%q endpoint=%q", routing, grant.Provider, grant.EndpointID)
						}
					}
				}
			})
		}
	}

	t.Run("open_grant_dispatch_guard_refuses_other_provider", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		grant := openGrant(false)
		var capturedCtx context.Context
		provider := &dispatchContextCapturingLLM{
			inner: &auctionFakeLLM{inputTokens: 17, outputTokens: 29, text: "Hello open auction"},
			onInvoke: func(ctx context.Context) {
				capturedCtx = ctx
			},
		}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
		chatBody := []byte(`{"model":"professional","stream":false,"messages":[{"role":"user","content":"open prompt"}],"max_tokens":32}`)

		status, _, respBody, outcome, err := executor.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", chatBody, "tr-batch:open:dispatch-guard", grant,
		)
		if err != nil || status != http.StatusOK || !outcome.Settled {
			t.Fatalf("ExecuteGranted = (%d, %s, %#v, %v)", status, respBody, outcome, err)
		}
		if capturedCtx == nil {
			t.Fatal("dispatch context was not captured")
		}
		if !trustedrouter.PrivateDispatchAllowed(capturedCtx, grant.Provider, grant.Model, grant.UpstreamModel, "Credits", false) {
			t.Fatal("PrivateDispatchAllowed refused pinned open grant provider")
		}
		if trustedrouter.PrivateDispatchAllowed(capturedCtx, "openai", grant.Model, grant.UpstreamModel, "Credits", false) {
			t.Fatal("PrivateDispatchAllowed allowed unpinned open provider")
		}
		if trustedrouter.PrivateDispatchAllowed(capturedCtx, "chutes", "deepseek/deepseek-v3.2", "deepseek-ai/DeepSeek-V3.2-TEE", "Credits", false) {
			t.Fatal("PrivateDispatchAllowed allowed unpinned confidential provider")
		}
		cp.assertZeroCalls(t)
	})

	t.Run("confidential_grant_keeps_floor_and_refuses_uncompiled", func(t *testing.T) {
		chatBody := []byte(`{"model":"professional","stream":false,"messages":[{"role":"user","content":"conf prompt"}],"max_tokens":32}`)

		cpOK := newAuctionControlPlaneSpy(t)
		providerOK := &auctionFakeLLM{}
		execOK := &batchEnclaveExecutor{registry: auth.New(nil), backend: providerOK, gateway: cpOK.gateway(true)}
		confGrant := validAuctionGrant(false)

		status, _, respBody, outcome, err := execOK.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", chatBody, "tr-batch:conf:ok", confGrant,
		)
		if err != nil || status != http.StatusOK || !outcome.Settled {
			t.Fatalf("confidential ExecuteGranted = (%d, %s, %#v, %v)", status, respBody, outcome, err)
		}
		calls, opts, confs, dispatchOKs := providerOK.snapshot()
		if calls != 1 || opts[0].UpstreamModel != confGrant.UpstreamModel || !confs[0] || !dispatchOKs[0] {
			t.Fatalf("confidential provider dispatch: calls=%d opts=%#v confs=%v dispatchOKs=%v", calls, opts, confs, dispatchOKs)
		}
		cpOK.assertZeroCalls(t)

		cpDeny := newAuctionControlPlaneSpy(t)
		providerDeny := &auctionFakeLLM{}
		execDeny := &batchEnclaveExecutor{registry: auth.New(nil), backend: providerDeny, gateway: cpDeny.gateway(true)}
		nonOpenUncompiled := openGrant(false)
		nonOpenUncompiled.Open = false

		status, _, respBody, outcome, err = execDeny.ExecuteGranted(
			context.Background(), lookupHash, "/v1/chat/completions", chatBody, "tr-batch:conf:deny", nonOpenUncompiled,
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusServiceUnavailable || outcome.Authorized || !outcome.Failed || outcome.ErrorType != "confidential_route_unavailable" {
			t.Fatalf("status=%d body=%s outcome=%#v, want 503 confidential_route_unavailable", status, respBody, outcome)
		}
		if denyCalls, _, _, _ := providerDeny.snapshot(); denyCalls != 0 {
			t.Fatalf("provider calls = %d, want 0", denyCalls)
		}
		cpDeny.assertZeroCalls(t)
	})

	t.Run("open_grant_under_confidential_only_context_is_refused", func(t *testing.T) {
		cp := newAuctionControlPlaneSpy(t)
		provider := &auctionFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: cp.gateway(true)}
		chatBody := []byte(`{"model":"professional","stream":false,"messages":[{"role":"user","content":"open prompt"}],"max_tokens":32}`)

		ctx := trustedrouter.WithRequestPrivacy(context.Background(), "", nil, &types.ProviderRouting{
			MinPrivacy: "confidential",
		})
		status, _, respBody, outcome, err := executor.ExecuteGranted(
			ctx, lookupHash, "/v1/chat/completions", chatBody, "tr-batch:open:conf-ctx", openGrant(false),
		)
		if err != nil {
			t.Fatalf("ExecuteGranted: %v", err)
		}
		if status != http.StatusServiceUnavailable {
			t.Fatalf("status = %d body=%s, want 503 confidential_route_unavailable", status, respBody)
		}
		if outcome.Authorized || outcome.Settled || !outcome.Failed ||
			outcome.ErrorStatus != http.StatusServiceUnavailable ||
			outcome.ErrorType != "confidential_route_unavailable" {
			t.Fatalf("unexpected outcome under confidential-only context: %#v", outcome)
		}
		if calls, _, _, _ := provider.snapshot(); calls != 0 {
			t.Fatalf("provider calls = %d, want 0", calls)
		}
		cp.assertZeroCalls(t)
	})
}

type dispatchContextCapturingLLM struct {
	inner    llm.Client
	onInvoke func(context.Context)
}

func (c *dispatchContextCapturingLLM) InvokeStreaming(
	ctx context.Context,
	req *types.OpenAIChatRequest,
	body *types.AnthropicMessagesRequest,
	out io.Writer,
	options ...llm.InvokeOptions,
) error {
	if c.onInvoke != nil {
		c.onInvoke(ctx)
	}
	return c.inner.InvokeStreaming(ctx, req, body, out, options...)
}

// An ordinary request authorized for a provider this image cannot dispatch to
// answers 502 "provider error" and is refunded as a provider error. Pool's
// check before an open grant (llm.CanDispatchPrepaid) is a table of its own
// and leaves this answer as it was.
func TestOrdinaryRequestToUnsupportedProviderAnswer(t *testing.T) {
	isolateProviderCircuits(t)

	t.Run("ordinary_request_to_unsupported_provider_answer_unchanged", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			endpoint string
			body     string
			wantType string
		}{
			{
				name:     "chat_completions",
				endpoint: "/v1/chat/completions",
				body:     `{"model":"vendor/future-model","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":16}`,
				wantType: "provider_error",
			},
			{
				name:     "messages",
				endpoint: "/v1/messages",
				body:     `{"model":"vendor/future-model","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":16}`,
				wantType: "api_error",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var refundMu sync.Mutex
				var refunds []map[string]any
				gateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{
					Transport: astraTransport(func(r *http.Request) (*http.Response, error) {
						switch r.URL.Path {
						case "/internal/gateway/authorize":
							return astraResponse(200, `{"data":{"authorization_id":"auth_unsup","workspace_id":"ws_1","model":"vendor/future-model","upstream_model":"future-v1","provider":"future-provider","endpoint_id":"vendor/future-model@future-provider/prepaid","usage_type":"Credits","max_tokens":16}}`), nil
						case "/internal/gateway/refund":
							var payload map[string]any
							_ = json.NewDecoder(r.Body).Decode(&payload)
							refundMu.Lock()
							refunds = append(refunds, payload)
							refundMu.Unlock()
							return astraResponse(200, `{"data":{"refunded":true}}`), nil
						default:
							return astraResponse(500, fmt.Sprintf(`{"error":{"message":"unexpected path %s"}}`, r.URL.Path)), nil
						}
					}),
				})

				conn := newScriptedConn(astraRaw(tc.endpoint, tc.body, "Connection: close\r\n"), nil)
				serveOne(context.Background(), conn, auth.New(nil), llm.New(&types.BootstrapData{}), nil, nil, gateway, nil)
				rawResp := conn.writes.Bytes()

				if status := parseHTTPStatus(rawResp); status != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502; raw=%s", status, rawResp)
				}
				_, respBody, found := bytes.Cut(rawResp, []byte("\r\n\r\n"))
				if !found {
					t.Fatalf("missing HTTP body in %q", rawResp)
				}
				var decoded map[string]any
				if err := json.Unmarshal(respBody, &decoded); err != nil {
					t.Fatalf("decode error JSON: %v body=%s", err, respBody)
				}
				errObj, _ := decoded["error"].(map[string]any)
				if errObj == nil {
					t.Fatalf("missing error object: %s", respBody)
				}
				if errObj["message"] != "provider error" || errObj["type"] != tc.wantType ||
					errObj["source"] != "provider" || errObj["status"] != float64(502) ||
					errObj["code"] != nil || errObj["param"] != nil {
					t.Fatalf("unexpected ordinary error body: %#v", errObj)
				}
				refundMu.Lock()
				defer refundMu.Unlock()
				if len(refunds) != 1 || refunds[0]["error_type"] != "provider_error" || refunds[0]["error_status"] != float64(502) {
					t.Fatalf("refunds = %#v, want 1 with error_status=502 error_type=provider_error", refunds)
				}
			})
		}
	})
}
