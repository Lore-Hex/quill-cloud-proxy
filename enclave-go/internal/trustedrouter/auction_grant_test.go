package trustedrouter

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func validTestAuctionGrant() AuctionGrant {
	return AuctionGrant{
		GrantID:        "grant_1",
		OrderID:        "order_1",
		WorkspaceID:    "ws_buyer_1",
		Provider:       "chutes",
		Model:          "deepseek/deepseek-v3.2",
		UpstreamModel:  "deepseek-ai/DeepSeek-V3.2-TEE",
		EndpointID:     "deepseek/deepseek-v3.2@chutes/prepaid",
		RevealProvider: false,
	}
}

type countingControlPlane struct {
	server *httptest.Server
	mu     sync.Mutex
	paths  []string
	total  atomic.Int64
}

func newZeroCallControlPlane(t *testing.T) *countingControlPlane {
	t.Helper()
	cp := &countingControlPlane{}
	cp.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cp.total.Add(1)
		cp.mu.Lock()
		cp.paths = append(cp.paths, r.Method+" "+r.URL.Path)
		cp.mu.Unlock()
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"message":"control plane must not be called","type":"unexpected_call"}}`))
	}))
	t.Cleanup(cp.server.Close)
	return cp
}

func (cp *countingControlPlane) client(enabled bool) *Client {
	c := New(cp.server.URL, "internal-token", cp.server.Client())
	c.ConfigureAuctionGrants(enabled)
	return c
}

func (cp *countingControlPlane) assertZeroCalls(t *testing.T) {
	t.Helper()
	if n := cp.total.Load(); n != 0 {
		cp.mu.Lock()
		paths := append([]string(nil), cp.paths...)
		cp.mu.Unlock()
		t.Fatalf("control plane saw %d requests (%v), want 0", n, paths)
	}
}

func grantedContext(t *testing.T, grant AuctionGrant) (context.Context, *AuctionGrantRun) {
	t.Helper()
	ctx, run, err := WithAuctionGrant(context.Background(), grant)
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
		MinPrivacy: "confidential",
		Only:       []string{grant.Provider},
	})
	return ctx, run
}

func assertControlPlaneError(t *testing.T, err error, wantStatus int, wantType string) {
	t.Helper()
	if err == nil {
		t.Fatalf("err = nil, want ControlPlaneError(%d, %q)", wantStatus, wantType)
	}
	var cpErr *ControlPlaneError
	if !errors.As(err, &cpErr) {
		t.Fatalf("err = %T (%v), want *ControlPlaneError(%d, %q)", err, err, wantStatus, wantType)
	}
	if cpErr.StatusCode != wantStatus || cpErr.Type != wantType {
		t.Fatalf("ControlPlaneError = (%d, %q, %q), want (%d, %q)", cpErr.StatusCode, cpErr.Type, cpErr.Message, wantStatus, wantType)
	}
}

func TestWithAuctionGrantValidatesFieldsAndRejectsSecondRun(t *testing.T) {
	base := validTestAuctionGrant()

	cases := []struct {
		name   string
		mutate func(*AuctionGrant)
	}{
		{"empty grant id", func(g *AuctionGrant) { g.GrantID = "  " }},
		{"empty order id", func(g *AuctionGrant) { g.OrderID = "" }},
		{"empty workspace id", func(g *AuctionGrant) { g.WorkspaceID = "\t" }},
		{"empty provider", func(g *AuctionGrant) { g.Provider = "" }},
		{"empty model", func(g *AuctionGrant) { g.Model = "" }},
		{"empty upstream model", func(g *AuctionGrant) { g.UpstreamModel = "" }},
		{"empty endpoint id", func(g *AuctionGrant) { g.EndpointID = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := base
			tc.mutate(&g)
			ctx, run, err := WithAuctionGrant(context.Background(), g)
			if err == nil || ctx != nil || run != nil {
				t.Fatalf("WithAuctionGrant(%s) = (%v, %v, %v), want error", tc.name, ctx, run, err)
			}
		})
	}

	ctx, run, err := WithAuctionGrant(context.Background(), base)
	if err != nil || ctx == nil || run == nil {
		t.Fatalf("WithAuctionGrant valid = (%v, %v, %v)", ctx, run, err)
	}
	if !HasAuctionGrant(ctx) || auctionGrantRunFromContext(ctx) != run {
		t.Fatal("context did not retain the grant run")
	}
	if HasAuctionGrant(context.Background()) {
		t.Fatal("background context should not report a pool grant")
	}
	if got := run.Grant(); got != base {
		t.Fatalf("Grant() = %#v, want %#v", got, base)
	}

	openGrant := base
	openGrant.Open = true
	_, openRun, err := WithAuctionGrant(context.Background(), openGrant)
	if err != nil || openRun == nil {
		t.Fatalf("WithAuctionGrant open = (%v, %v)", openRun, err)
	}
	if got := openRun.Grant(); got != openGrant {
		t.Fatalf("open Grant() = %#v, want %#v", got, openGrant)
	}

	// Second WithAuctionGrant on a context that already carries a run must fail.
	ctx2, run2, err := WithAuctionGrant(ctx, base)
	if err == nil || ctx2 != nil || run2 != nil {
		t.Fatalf("second WithAuctionGrant = (%v, %v, %v), want error", ctx2, run2, err)
	}
}

func TestAuctionGrantRunTerminalSemanticsAndConcurrency(t *testing.T) {
	_, run, err := WithAuctionGrant(context.Background(), validTestAuctionGrant())
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}

	const workers = 16
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for i := range workers {
		ready.Add(1)
		done.Add(1)
		go func(i int) {
			defer done.Done()
			ready.Done()
			<-start
			if i%2 == 0 {
				run.recordSettled(Usage{InputTokens: 10 + i, OutputTokens: 20 + i})
			} else {
				run.recordFailed(503, "provider_error")
			}
			_ = run.Outcome()
		}(i)
	}
	ready.Wait()
	close(start)
	done.Wait()

	outcome := run.Outcome()
	if outcome.Settled == outcome.Failed {
		t.Fatalf("expected exactly one of Settled or Failed, got %#v", outcome)
	}
	if outcome.DuplicateTerminals != workers-1 {
		t.Fatalf("DuplicateTerminals = %d, want %d", outcome.DuplicateTerminals, workers-1)
	}
}

func TestAuctionGrantRunProviderFailureAndSwitchDefault(t *testing.T) {
	request, endRequest := context.WithCancel(context.Background())
	defer endRequest()
	_, run, err := WithAuctionGrant(request, validTestAuctionGrant())
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	run.markAuthorized()
	// Every attempt is counted, and the status and the three flags describe
	// the last one only: an attempt without a status clears the status of the
	// attempt before it. No two flags take the same values down the list, so
	// each is seen to be kept in its own place. An attempt is interrupted
	// only when it was cancelled and the request had ended: the second step
	// is cancelled while the request is live, and the fifth is not cancelled
	// after the request has ended.
	for i, step := range []struct {
		attempt         AuctionProviderAttempt
		endRequestFirst bool
		wantStatus      int
		wantInterrupted bool
	}{
		{AuctionProviderAttempt{RawStatus: 529, Failed: true}, false, 529, false},
		{AuctionProviderAttempt{Answered: true, Cancelled: true}, false, 0, false},
		{AuctionProviderAttempt{RawStatus: 503, Failed: true}, false, 503, false},
		{AuctionProviderAttempt{Cancelled: true}, true, 0, true},
		{AuctionProviderAttempt{RawStatus: -7, Answered: true}, false, 0, false},
		{AuctionProviderAttempt{RawStatus: 529, Answered: true, Failed: true}, false, 529, false},
	} {
		if step.endRequestFirst {
			endRequest()
		}
		run.recordProviderAttempt(step.attempt)
		got := run.Outcome()
		if got.ProviderAttempts != i+1 || got.ProviderRawStatus != step.wantStatus || got.ProviderAnswered != step.attempt.Answered ||
			got.ProviderFailed != step.attempt.Failed || got.ProviderInterrupted != step.wantInterrupted {
			t.Fatalf("after attempt %d (%+v): %#v", i+1, step.attempt, got)
		}
	}
	run.recordFailed(529, "provider_error")
	run.recordFailed(500, "second_ignored")

	got := run.Outcome()
	if !got.Authorized || !got.Failed || got.Settled {
		t.Fatalf("unexpected flags: %#v", got)
	}
	if got.ErrorStatus != 529 || got.ErrorType != "provider_error" {
		t.Fatalf("error = (%d, %q), want (529, provider_error)", got.ErrorStatus, got.ErrorType)
	}
	if got.ProviderRawStatus != 529 || !got.ProviderAnswered || !got.ProviderFailed || got.ProviderInterrupted || got.ProviderAttempts != 6 {
		t.Fatalf("a terminal record changed the attempt record: %#v", got)
	}
	if got.DuplicateTerminals != 1 {
		t.Fatalf("DuplicateTerminals = %d, want 1", got.DuplicateTerminals)
	}

	c := New("https://trustedrouter.com", "internal-token", nil)
	if c.auctionGrantsEnabled {
		t.Fatal("Client.auctionGrantsEnabled must default to false")
	}
	c.ConfigureAuctionGrants(true)
	if !c.auctionGrantsEnabled {
		t.Fatal("ConfigureAuctionGrants(true) did not enable the switch")
	}
	c.ConfigureAuctionGrants(false)
	if c.auctionGrantsEnabled {
		t.Fatal("ConfigureAuctionGrants(false) did not disable the switch")
	}
}

func TestAuctionGrantLocalAuthorizeSettleAndRefund(t *testing.T) {
	for _, reveal := range []bool{false, true} {
		t.Run("settle", func(t *testing.T) {
			cp := newZeroCallControlPlane(t)
			client := cp.client(true)
			grant := validTestAuctionGrant()
			grant.RevealProvider = reveal
			ctx, run := grantedContext(t, grant)

			auth, err := client.AuthorizeWithRoute(ctx, "ignored-bearer", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
			if err != nil {
				t.Fatalf("AuthorizeWithRoute: %v", err)
			}
			if auth.Provider != grant.Provider || auth.Model != grant.Model || auth.UpstreamModel != grant.UpstreamModel ||
				auth.EndpointID != grant.EndpointID || auth.UsageType != "Credits" || auth.WorkspaceID != grant.WorkspaceID ||
				auth.RequestedModel != grant.Model || auth.ResponseModel != grant.Model ||
				auth.HidePublicMetadata != !reveal || auth.RouteType != "chat.completions" || len(auth.RouteCandidates) != 0 {
				t.Fatalf("unexpected local authorization: %#v", auth)
			}
			if !auth.HoldUnclosed() {
				t.Fatal("local authorization did not arm unclosed-hold tracking")
			}

			usage := Usage{RequestID: "req_1", InputTokens: 17, OutputTokens: 29, RouteType: "chat.completions"}
			settleRes, err := client.Settle(ctx, auth, usage)
			if err != nil {
				t.Fatalf("Settle: %v", err)
			}
			if settleRes == nil || settleRes.Model != grant.Model || settleRes.Provider != grant.Provider || settleRes.GenerationID != "" || settleRes.HasCost() {
				t.Fatalf("SettleResult = %#v", settleRes)
			}
			if auth.HoldUnclosed() {
				t.Fatal("Settle did not mark hold closed")
			}
			// A subsequent refund is ignored as a duplicate and counted.
			if err := client.Refund(ctx, auth, 500, "late_refund", 0.1, nil); err != nil {
				t.Fatalf("Refund: %v", err)
			}
			outcome := run.Outcome()
			if !outcome.Authorized || !outcome.Settled || outcome.Failed ||
				outcome.Usage.InputTokens != 17 || outcome.Usage.OutputTokens != 29 ||
				outcome.DuplicateTerminals != 1 {
				t.Fatalf("outcome = %#v", outcome)
			}
			cp.assertZeroCalls(t)
		})
	}

	t.Run("refund", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		ctx, run := grantedContext(t, grant)

		auth, err := client.AuthorizeWithRoute(ctx, "ignored-bearer", &qtypes.OpenAIChatRequest{Model: grant.Model}, "responses")
		if err != nil {
			t.Fatalf("AuthorizeWithRoute: %v", err)
		}
		res, err := client.RefundDetailed(ctx, auth, 503, "provider_error", 0.2, nil)
		if err != nil {
			t.Fatalf("RefundDetailed: %v", err)
		}
		if res == nil || *res != (SettleResult{}) {
			t.Fatalf("RefundDetailed result = %#v, want empty *SettleResult", res)
		}
		if auth.HoldUnclosed() {
			t.Fatal("RefundDetailed did not mark hold closed")
		}
		outcome := run.Outcome()
		if !outcome.Authorized || outcome.Settled || !outcome.Failed ||
			outcome.ErrorStatus != 503 || outcome.ErrorType != "provider_error" ||
			outcome.DuplicateTerminals != 0 {
			t.Fatalf("outcome = %#v", outcome)
		}
		cp.assertZeroCalls(t)
	})
}

// T2: A triple that is not in confidentialRoutes is refused locally with zero
// control-plane calls and a failed outcome with raw status zero.
func TestAuctionGrantT2RefusesUnallowlistedConfidentialRoute(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	grant.Provider = "openai"
	grant.Model = "openai/gpt-4o-mini"
	grant.UpstreamModel = "gpt-4o-mini"
	grant.EndpointID = "openai/gpt-4o-mini@openai/prepaid"
	ctx, run := grantedContext(t, grant)

	auth, err := client.AuthorizeWithRoute(ctx, "ignored-bearer", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
	if auth != nil {
		t.Fatalf("expected nil authorization, got %#v", auth)
	}
	assertControlPlaneError(t, err, http.StatusServiceUnavailable, "confidential_route_unavailable")

	outcome := run.Outcome()
	if outcome.Authorized || outcome.Settled || !outcome.Failed ||
		outcome.ErrorStatus != http.StatusServiceUnavailable ||
		outcome.ErrorType != "confidential_route_unavailable" ||
		outcome.ProviderRawStatus != 0 || outcome.ProviderAttempts != 0 ||
		outcome.DuplicateTerminals != 0 {
		t.Fatalf("unexpected outcome: %#v", outcome)
	}
	cp.assertZeroCalls(t)
}

// T3: Switch off fails closed with 503 and never falls through to ordinary authorize.
func TestAuctionGrantT3SwitchOffFailsClosedWithZeroControlPlaneCalls(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(false)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)

	auth, err := client.AuthorizeWithRoute(ctx, "ignored-bearer", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
	if auth != nil {
		t.Fatalf("expected nil authorization, got %#v", auth)
	}
	assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grants_disabled")

	outcome := run.Outcome()
	if outcome.Authorized || outcome.Settled || !outcome.Failed ||
		outcome.ErrorStatus != http.StatusServiceUnavailable ||
		outcome.ErrorType != "pool_grants_disabled" ||
		outcome.ProviderRawStatus != 0 || outcome.DuplicateTerminals != 0 {
		t.Fatalf("unexpected outcome: %#v", outcome)
	}
	cp.assertZeroCalls(t)
}

// T4: Single use — a second AuthorizeWithRoute under one run fails, and a second
// WithAuctionGrant on a context that already carries a run fails.
func TestAuctionGrantT4SingleUseAndDuplicateContextRefusal(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := validTestAuctionGrant()
	ctx, run := grantedContext(t, grant)

	if _, _, err := WithAuctionGrant(ctx, grant); err == nil {
		t.Fatal("WithAuctionGrant accepted a context that already carries a run")
	}

	req := &qtypes.OpenAIChatRequest{Model: grant.Model}
	auth1, err := client.AuthorizeWithRoute(ctx, "ignored-bearer", req, "chat.completions")
	if err != nil || auth1 == nil {
		t.Fatalf("first AuthorizeWithRoute = (%v, %v)", auth1, err)
	}
	auth2, err := client.AuthorizeWithRoute(ctx, "ignored-bearer", req, "chat.completions")
	if auth2 != nil {
		t.Fatalf("second AuthorizeWithRoute returned authorization: %#v", auth2)
	}
	assertControlPlaneError(t, err, http.StatusConflict, "pool_grant_already_used")

	// The rejected second authorize must not have corrupted the first run.
	if _, err := client.Settle(ctx, auth1, Usage{InputTokens: 5, OutputTokens: 7}); err != nil {
		t.Fatalf("Settle after rejected second authorize: %v", err)
	}
	outcome := run.Outcome()
	if !outcome.Authorized || !outcome.Settled || outcome.Failed ||
		outcome.Usage.InputTokens != 5 || outcome.Usage.OutputTokens != 7 ||
		outcome.DuplicateTerminals != 0 {
		t.Fatalf("outcome = %#v", outcome)
	}
	cp.assertZeroCalls(t)
}

// T5: Each D3 client-side requirement tested alone, refusing with zero network.
func TestAuctionGrantT5ClientSideRequirementsEachAlone(t *testing.T) {
	t.Run("wrong model", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		ctx, run := grantedContext(t, grant)

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: "z-ai/glm-5.2"}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_model_mismatch")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_model_mismatch" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("a hosted tool", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		ctx, run := grantedContext(t, grant)

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model, AdditionalCostReservationMicrodollars: 1}, "messages")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_hosted_tool")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_hosted_tool" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	// A grant is sold for text: the order was counted and priced as such.
	for name, tc := range map[string]struct {
		route, block string
		native, open bool
	}{
		"a picture of a chat request":             {"chat.completions", `{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}`, false, false},
		"a picture of a Responses request":        {"responses", `{"type":"input_image","image_url":"data:image/png;base64,AAAA"}`, false, false},
		"a picture of a Messages request":         {"messages", `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}`, true, false},
		"a picture in a tool result":              {"messages", `{"type":"tool_result","tool_use_id":"a","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]}`, true, false},
		"a picture of a request on an open order": {"messages", `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}`, true, true},
	} {
		t.Run(name, func(t *testing.T) {
			cp := newZeroCallControlPlane(t)
			client := cp.client(true)
			grant := validTestAuctionGrant()
			grant.Open = tc.open
			ctx, run := grantedContext(t, grant)
			var block any
			if err := json.Unmarshal([]byte(tc.block), &block); err != nil {
				t.Fatal(err)
			}

			auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model, NativeContent: tc.native, Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: []any{block}}}}, tc.route)
			if auth != nil {
				t.Fatalf("expected nil auth, got %#v", auth)
			}
			assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_text_only")
			if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_text_only" {
				t.Fatalf("outcome = %#v", o)
			}
			cp.assertZeroCalls(t)
		})
	}

	t.Run("no confidential floor", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		ctx, run, err := WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		// Pin is present and exact, but MinPrivacy is absent (no confidential floor).
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{Only: []string{grant.Provider}})

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_confidential_required")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_confidential_required" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("pin missing", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		ctx, run, err := WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		// Confidential floor is present, but no provider pin.
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{MinPrivacy: "confidential"})

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_provider_pin_required")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_provider_pin_required" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("pin naming another provider", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		ctx, run, err := WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
			MinPrivacy: "confidential",
			Only:       []string{"tinfoil"},
		})

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_provider_pin_mismatch")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_provider_pin_mismatch" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("pin allowing grant plus another provider", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		ctx, run, err := WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
			MinPrivacy: "confidential",
			Only:       []string{grant.Provider, "tinfoil"},
		})

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_provider_pin_mismatch")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_provider_pin_mismatch" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("empty upstream model", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		grant.UpstreamModel = ""
		// Construct the run directly in package trustedrouter so D3's own
		// defense-in-depth check is exercised even if WithAuctionGrant is bypassed.
		run := &AuctionGrantRun{grant: grant}
		ctx := context.WithValue(context.Background(), auctionGrantRunContextKey{}, run)
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
			MinPrivacy: "confidential",
			Only:       []string{grant.Provider},
		})

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "invalid_pool_grant")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "invalid_pool_grant" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})
}

// T9: PrepareSpendLeaseAdmission returns nil, nil under a run, every other
// Authorize* entry point fails closed, and every other control-plane Client
// method is inert or refuses for a run / run's authorization.
func TestAuctionGrantT9SpendLeaseOtherAuthorizesAndControlPlaneMethods(t *testing.T) {
	t.Run("PrepareSpendLeaseAdmission returns nil nil explicitly", func(t *testing.T) {
		stageCClient, _, _ := stageCAdmissionClient(t, "admission_accepted_response.json", http.StatusOK, nil)
		stageCClient.ConfigureAuctionGrants(true)
		grant := validTestAuctionGrant()
		// Attach a grant run WITHOUT confidential floor on the Stage-C fixture
		// context (where ordinary PrepareSpendLeaseAdmission would admit a plan).
		ctx, _, err := WithAuctionGrant(fixedStageCContext(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		plan, err := stageCClient.PrepareSpendLeaseAdmission(ctx, "sk-stage-c-fixture", stageCFixtureRequest(), "chat.completions", time.UnixMilli(2_000_000_005_000))
		if plan != nil || err != nil {
			t.Fatalf("PrepareSpendLeaseAdmission under grant = (%v, %v), want (nil, nil)", plan, err)
		}
	})

	t.Run("other Authorize entry points fail closed with zero network", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		ctx, _ := grantedContext(t, grant)

		embReq := &qtypes.EmbeddingRequest{Model: grant.Model}
		if auth, err := client.AuthorizeEmbeddings(ctx, "b", embReq, 10); auth != nil {
			t.Fatalf("AuthorizeEmbeddings returned auth: %#v", auth)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_unsupported_route")
		}
		if auth, err := client.AuthorizeEmbeddingsWithRoute(ctx, "b", embReq, 10, "decide"); auth != nil {
			t.Fatalf("AuthorizeEmbeddingsWithRoute returned auth: %#v", auth)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_unsupported_route")
		}
		if auth, err := client.AuthorizeEmbeddingsWithRouteSync(ctx, "b", embReq, 10, "rerank"); auth != nil {
			t.Fatalf("AuthorizeEmbeddingsWithRouteSync returned auth: %#v", auth)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_unsupported_route")
		}
		if auth, job, err := client.AuthorizeVideo(ctx, "b", grant.Model, "720p", "idem-1", "", nil, 100); auth != nil || job != nil {
			t.Fatalf("AuthorizeVideo returned (%#v, %#v)", auth, job)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_unsupported_route")
		}
		for _, route := range []string{"images", "videos", "audio.speech", "audio.transcriptions", "tools.fetch"} {
			if auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, route); auth != nil {
				t.Fatalf("AuthorizeWithRoute(%q) returned auth: %#v", route, auth)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "pool_grant_unsupported_route")
			}
		}
		cp.assertZeroCalls(t)
	})

	t.Run("other Client control-plane methods inert or refuse for grant run", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		ctx, _ := grantedContext(t, grant)

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if err != nil {
			t.Fatalf("AuthorizeWithRoute: %v", err)
		}
		forbidden := func(name string, err error) {
			t.Helper()
			if err == nil {
				t.Fatalf("%s must fail under a grant", name)
			}
			var cpErr *ControlPlaneError
			if !errors.As(err, &cpErr) || cpErr.StatusCode != http.StatusServiceUnavailable || cpErr.Type != "pool_grant_control_plane_forbidden" {
				t.Fatalf("%s err = %T (%v), want 503 pool_grant_control_plane_forbidden", name, err, err)
			}
		}
		if _, err := client.FreezeSettle(context.Background(), auth, Usage{InputTokens: 1, OutputTokens: 1}); !errors.Is(err, errAuctionGrantNoControlPlane) {
			t.Fatalf("FreezeSettle err = %v, want %v", err, errAuctionGrantNoControlPlane)
		}
		if _, err := client.FreezeRefund(context.Background(), auth, 502, "provider_error", 0.1, nil); !errors.Is(err, errAuctionGrantNoControlPlane) {
			t.Fatalf("FreezeRefund err = %v, want %v", err, errAuctionGrantNoControlPlane)
		}
		if _, err := client.Heartbeat(context.Background(), auth, HeartbeatRequest{Seq: 1}); !errors.Is(err, errAuctionGrantNoControlPlane) {
			t.Fatalf("Heartbeat err = %v, want %v", err, errAuctionGrantNoControlPlane)
		}
		if _, err := client.Disposition(context.Background(), auth); !errors.Is(err, errAuctionGrantNoControlPlane) {
			t.Fatalf("Disposition err = %v, want %v", err, errAuctionGrantNoControlPlane)
		}
		// The primary-key report has no guard of its own. It returns before
		// any call because a local authorization has neither a pinned
		// control-plane endpoint nor an authorization id; both are pinned here
		// so that giving a grant authorization either one fails this test.
		if auth.pinnedControlPlaneEndpoint() != -1 || auth.AuthorizationID != "" {
			t.Fatalf("a grant authorization must have no pinned endpoint and no authorization id: (%d, %q)",
				auth.pinnedControlPlaneEndpoint(), auth.AuthorizationID)
		}
		client.ReportFALPrimary402(ctx, auth, auth.EndpointID, "primary:"+strings.Repeat("a", 64))
		_, err = client.ValidateKeyInfo(ctx, "b", "chat.completions")
		forbidden("ValidateKeyInfo", err)
		forbidden("ValidateKey", client.ValidateKey(ctx, "b", "chat.completions"))
		_, err = client.BindCallerSafety(ctx, "b", "chat.completions", "digest", &qtypes.OpenAIChatRequest{Model: grant.Model})
		forbidden("BindCallerSafety", err)
		_, _, err = client.KeyInfo(ctx, "b")
		forbidden("KeyInfo", err)
		_, _, err = client.FetchImage(ctx, "https://example.com/a.png")
		forbidden("FetchImage", err)
		_, err = client.PublicModels(ctx)
		forbidden("PublicModels", err)
		_, err = client.PublicModelsWithEndpoints(ctx)
		forbidden("PublicModelsWithEndpoints", err)
		_, err = client.PublicModelsCompact(ctx)
		forbidden("PublicModelsCompact", err)
		// The plan is empty on purpose: without the guard this call fails for
		// another reason, which the forbidden check tells apart.
		_, _, err = client.ReserveSpendLeaseAdmission(ctx, &SpendLeaseAdmissionPlan{}, &qtypes.OpenAIChatRequest{Model: grant.Model})
		forbidden("ReserveSpendLeaseAdmission", err)
		cp.assertZeroCalls(t)
	})
}

func TestAuctionGrantOpenAuthorize(t *testing.T) {
	openGrant := func() AuctionGrant {
		return AuctionGrant{
			GrantID:        "grant_open_1",
			OrderID:        "order_open_1",
			WorkspaceID:    "ws_buyer_1",
			Provider:       "openai",
			Model:          "openai/gpt-4o-mini",
			UpstreamModel:  "gpt-4o-mini-2026",
			EndpointID:     "openai/gpt-4o-mini@openai/prepaid",
			RevealProvider: false,
			Open:           true,
		}
	}

	t.Run("open grant without floor authorized with exact pin and upstream model", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := openGrant()
		ctx, run, err := WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
			Only: []string{grant.Provider},
		})
		if ConfidentialOnly(ctx) {
			t.Fatal("open grant context must not carry confidential floor")
		}

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if err != nil {
			t.Fatalf("AuthorizeWithRoute: %v", err)
		}
		if auth.Provider != grant.Provider || auth.Model != grant.Model ||
			auth.UpstreamModel != grant.UpstreamModel || auth.EndpointID != grant.EndpointID ||
			auth.UsageType != "Credits" || !auth.AuctionGranted() {
			t.Fatalf("unexpected open local authorization: %#v", auth)
		}
		if !ProviderPinAllows(ctx, grant.Provider) || ProviderPinAllows(ctx, "chutes") {
			t.Fatal("open grant context did not keep exact provider pin")
		}
		if _, err := client.Settle(ctx, auth, Usage{InputTokens: 11, OutputTokens: 13}); err != nil {
			t.Fatalf("Settle: %v", err)
		}
		if o := run.Outcome(); !o.Authorized || !o.Settled || o.Failed || o.Usage.InputTokens != 11 || o.Usage.OutputTokens != 13 {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("open grant in confidential-only request floor context refused for uncompiled pair", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := openGrant()
		ctx, run := grantedContext(t, grant)

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "confidential_route_unavailable")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "confidential_route_unavailable" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("open grant in confidential-only host context refused for uncompiled pair", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := openGrant()
		ctx, run, err := WithAuctionGrant(WithConfidentialOnly(context.Background()), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
			Only: []string{grant.Provider},
		})
		if ctx.Value(requestFloorKey{}) != nil {
			t.Fatalf("unexpected request floor in host-only test: %v", ctx.Value(requestFloorKey{}))
		}

		// Supply req.Provider.MinPrivacy only to pass ValidateHostRouting and
		// reach authorizeAuctionGrant; AuthorizeWithRoute does not fold
		// req.Provider into ctx for auction grants, so WithConfidentialOnly is
		// the sole reason for refusal.
		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{
			Model:    grant.Model,
			Provider: &qtypes.ProviderRouting{MinPrivacy: "confidential"},
		}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "confidential_route_unavailable")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "confidential_route_unavailable" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("open grant in trusted-only host context refused for uncompiled pair", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := openGrant()
		ctx, run, err := WithAuctionGrant(WithTrustedOnly(context.Background()), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
			Only: []string{grant.Provider},
		})
		if ctx.Value(requestFloorKey{}) != nil {
			t.Fatalf("unexpected request floor in host-only test: %v", ctx.Value(requestFloorKey{}))
		}

		// Supply req.Provider.MinPrivacy only to pass ValidateHostRouting and
		// reach authorizeAuctionGrant; WithTrustedOnly is the sole reason for
		// refusal.
		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{
			Model:    grant.Model,
			Provider: &qtypes.ProviderRouting{MinPrivacy: "trusted"},
		}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "trusted_route_unavailable")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "trusted_route_unavailable" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("non-open grant without floor still refused", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := validTestAuctionGrant()
		grant.Open = false
		ctx, run, err := WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
			Only: []string{grant.Provider},
		})

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_confidential_required")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_confidential_required" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("open grant without pin refused", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := openGrant()
		ctx, run, err := WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_provider_pin_required")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_provider_pin_required" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("open grant pinned to another provider refused", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := openGrant()
		ctx, run, err := WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
			Only: []string{"chutes"},
		})

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_provider_pin_mismatch")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_provider_pin_mismatch" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})

	t.Run("open grant pinned to grant plus another provider refused", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := openGrant()
		ctx, run, err := WithAuctionGrant(context.Background(), grant)
		if err != nil {
			t.Fatalf("WithAuctionGrant: %v", err)
		}
		ctx = WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
			Only: []string{grant.Provider, "chutes"},
		})

		auth, err := client.AuthorizeWithRoute(ctx, "b", &qtypes.OpenAIChatRequest{Model: grant.Model}, "chat.completions")
		if auth != nil {
			t.Fatalf("expected nil auth, got %#v", auth)
		}
		assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_provider_pin_mismatch")
		if o := run.Outcome(); o.Authorized || !o.Failed || o.ErrorType != "pool_grant_provider_pin_mismatch" {
			t.Fatalf("outcome = %#v", o)
		}
		cp.assertZeroCalls(t)
	})
}
