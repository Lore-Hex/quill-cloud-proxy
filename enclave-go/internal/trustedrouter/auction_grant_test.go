package trustedrouter

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
	_, run, err := WithAuctionGrant(context.Background(), validTestAuctionGrant())
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	run.markAuthorized()
	run.recordProviderFailure(529, 3)
	run.recordFailed(529, "provider_error")
	run.recordFailed(500, "second_ignored")

	got := run.Outcome()
	if !got.Authorized || !got.Failed || got.Settled {
		t.Fatalf("unexpected flags: %#v", got)
	}
	if got.ErrorStatus != 529 || got.ErrorType != "provider_error" {
		t.Fatalf("error = (%d, %q), want (529, provider_error)", got.ErrorStatus, got.ErrorType)
	}
	if got.ProviderRawStatus != 529 || got.ProviderAttempts != 3 {
		t.Fatalf("provider failure = (%d, %d), want (529, 3)", got.ProviderRawStatus, got.ProviderAttempts)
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
		if client.AsyncSettlementNegotiated(auth) {
			t.Fatal("AsyncSettlementNegotiated must be false for a grant authorization")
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
		client.ReportFALPrimary402(ctx, auth, auth.EndpointID, "primary:"+string(make([]byte, 64)))
		if _, err := client.ValidateKeyInfo(ctx, "b", "chat.completions"); err == nil {
			t.Fatal("ValidateKeyInfo must fail under a grant")
		}
		if err := client.ValidateKey(ctx, "b", "chat.completions"); err == nil {
			t.Fatal("ValidateKey must fail under a grant")
		}
		if _, err := client.BindCallerSafety(ctx, "b", "chat.completions", "digest", &qtypes.OpenAIChatRequest{Model: grant.Model}); err == nil {
			t.Fatal("BindCallerSafety must fail under a grant")
		}
		if _, _, err := client.KeyInfo(ctx, "b"); err == nil {
			t.Fatal("KeyInfo must fail under a grant")
		}
		if _, _, err := client.FetchImage(ctx, "https://example.com/a.png"); err == nil {
			t.Fatal("FetchImage must fail under a grant")
		}
		if _, err := client.PublicModels(ctx); err == nil {
			t.Fatal("PublicModels must fail under a grant")
		}
		if _, _, err := client.ReserveSpendLeaseAdmission(ctx, &SpendLeaseAdmissionPlan{}, &qtypes.OpenAIChatRequest{Model: grant.Model}); err == nil {
			t.Fatal("ReserveSpendLeaseAdmission must fail under a grant")
		}
		cp.assertZeroCalls(t)
	})
}
