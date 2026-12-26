package trustedrouter

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	sealedPoolTestDigits = "0123456789abcdef0123456789abcdef"
	sealedPoolTestBatch  = "batch_pool_" + sealedPoolTestDigits
	sealedPoolTestOrder  = "pool_" + sealedPoolTestDigits
	sealedPoolTestKey    = "tr-batch:" + sealedPoolTestBatch + ":3"
	sealedPoolTestIndex  = 3
)

func sealedPoolTestGrant() AuctionGrant {
	grant := validTestAuctionGrant()
	grant.OrderID = sealedPoolTestOrder
	return grant
}

// sealedPoolContext is the context of the test item under grant, as the batch
// worker and the executor make it: the item's mark, the grant, and the
// request's privacy and pin.
func sealedPoolContext(t *testing.T, grant AuctionGrant) (context.Context, *AuctionGrantRun) {
	t.Helper()
	marked := WithSealedItem(context.Background(), sealedPoolTestBatch, sealedPoolTestIndex)
	return grantOn(t, marked, grant)
}

func grantOn(t *testing.T, ctx context.Context, grant AuctionGrant) (context.Context, *AuctionGrantRun) {
	t.Helper()
	ctx, run, err := WithAuctionGrant(ctx, grant)
	if err != nil {
		t.Fatalf("WithAuctionGrant: %v", err)
	}
	return WithRequestPrivacy(ctx, grant.Model, nil, &qtypes.ProviderRouting{
		MinPrivacy: "confidential", Only: []string{grant.Provider},
	}), run
}

func sealedPoolRequest(grant AuctionGrant) *qtypes.OpenAIChatRequest {
	return &qtypes.OpenAIChatRequest{Model: grant.Model, IdempotencyKey: sealedPoolTestKey}
}

// assertNothingUnderTheMark: a grant's settlement leaves no billing under the
// item's mark, which says what the control plane charged.
func assertNothingUnderTheMark(t *testing.T, ctx context.Context) {
	t.Helper()
	if settled, ok := SealedItemSettlement(ctx); ok {
		t.Fatalf("the mark holds a settlement: %+v", settled)
	}
	if settled, present, booked := SealedItemPrice(ctx); present || booked {
		t.Fatalf("the mark holds a price: %+v, present %v, booked %v", settled, present, booked)
	}
	if lost, ok := UnansweredSealedSettlement(ctx); ok {
		t.Fatalf("the mark holds an unanswered settlement: %+v", lost)
	}
}

// TestSealedPoolItemIsAuthorizedUnderItsPortion: on each route of a Pool
// batch, an item of a sealed one is authorized without the control plane. Its
// authorization carries the item's mark and the grant's run.
func TestSealedPoolItemIsAuthorizedUnderItsPortion(t *testing.T) {
	for _, route := range []string{"chat.completions", "responses", "messages"} {
		t.Run(route, func(t *testing.T) {
			cp := newZeroCallControlPlane(t)
			grant := sealedPoolTestGrant()
			ctx, run := sealedPoolContext(t, grant)
			auth, err := cp.client(true).AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), route)
			if err != nil {
				t.Fatalf("AuthorizeWithRoute: %v", err)
			}
			mark := ctx.Value(sealedItemKey{}).(sealedItem).settled
			if !auth.ForSealedItem() || auth.sealedMark != mark || auth.auctionRun != run || !auth.AuctionGranted() {
				t.Fatalf("authorization = sealed %v, its own mark %v, its own run %v", auth.sealed, auth.sealedMark == mark, auth.auctionRun == run)
			}
			if auth.Provider != grant.Provider || auth.Model != grant.Model || auth.UpstreamModel != grant.UpstreamModel ||
				auth.EndpointID != grant.EndpointID || auth.WorkspaceID != grant.WorkspaceID || auth.RouteType != route ||
				auth.AuthorizationID != "" || auth.InvocationNonce != "" || len(auth.RouteCandidates) != 0 {
				t.Fatalf("authorization = %+v, want the grant's one route", auth)
			}
			if o := run.Outcome(); !o.Authorized || o.Settled || o.Failed {
				t.Fatalf("outcome = %+v, want authorized alone", o)
			}
			cp.assertZeroCalls(t)
		})
	}

	// The same grant without the mark makes an ordinary Pool authorization.
	cp := newZeroCallControlPlane(t)
	grant := sealedPoolTestGrant()
	ctx, _ := grantOn(t, context.Background(), grant)
	auth, err := cp.client(true).AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), "messages")
	if err != nil || auth.ForSealedItem() || auth.sealedMark != nil || !auth.AuctionGranted() {
		t.Fatalf("an ordinary Pool item: (%+v, %v), want an authorization without a mark", auth, err)
	}
}

// TestSealedPoolItemRefusals: each condition under which an item of a sealed
// Pool batch is authorized, broken alone. A refusal about the key, the grant
// or how the two were put together is noted on the run, so that the batch
// worker leaves the item open. A route that a batch does not have is what the
// request asks for, and is not noted, as for an ordinary Pool item.
func TestSealedPoolItemRefusals(t *testing.T) {
	const refused = "sealed_route_unavailable"
	privacy := func(ctx context.Context, floor string, only ...string) context.Context {
		return WithRequestPrivacy(ctx, validTestAuctionGrant().Model, nil, &qtypes.ProviderRouting{MinPrivacy: floor, Only: only})
	}
	marked := func() context.Context {
		return WithSealedItem(context.Background(), sealedPoolTestBatch, sealedPoolTestIndex)
	}
	for _, tc := range []struct {
		name string
		// grant changes the grant, and ctx makes the context in place of
		// sealedPoolContext, with its own run.
		grant  func(*AuctionGrant)
		ctx    func(*testing.T, AuctionGrant) (context.Context, *AuctionGrantRun)
		req    func(*qtypes.OpenAIChatRequest)
		route  string
		status int
		reason string
		noted  bool
	}{
		{name: "the key of another item", req: func(r *qtypes.OpenAIChatRequest) { r.IdempotencyKey = "tr-batch:" + sealedPoolTestBatch + ":4" },
			status: 400, reason: refused, noted: true},
		{name: "the key of another batch", req: func(r *qtypes.OpenAIChatRequest) {
			r.IdempotencyKey = "tr-batch:batch_pool_" + strings.Repeat("e", 32) + ":3"
		}, status: 400, reason: refused, noted: true},
		{name: "a key derived from the item's", req: func(r *qtypes.OpenAIChatRequest) { r.IdempotencyKey += ":again" },
			status: 400, reason: refused, noted: true},
		{name: "no key", req: func(r *qtypes.OpenAIChatRequest) { r.IdempotencyKey = "" },
			status: 400, reason: refused, noted: true},
		{name: "a route that a sealed item does not have", route: "fusion.panel", status: 400, reason: refused},
		{name: "a route that a Pool batch does not have", route: "embeddings", status: 400, reason: refused},
		{name: "an open grant", grant: func(g *AuctionGrant) { g.Open = true },
			status: 400, reason: refused, noted: true},
		{name: "a grant of another order", grant: func(g *AuctionGrant) { g.OrderID = "pool_" + strings.Repeat("e", 32) },
			status: 400, reason: refused, noted: true},
		{name: "a grant that names the batch and not its order", grant: func(g *AuctionGrant) { g.OrderID = sealedPoolTestBatch },
			status: 400, reason: refused, noted: true},
		{name: "an item of a managed batch",
			ctx: func(t *testing.T, g AuctionGrant) (context.Context, *AuctionGrantRun) {
				return grantOn(t, WithSealedItem(context.Background(), "batch_"+sealedPoolTestDigits, sealedPoolTestIndex), g)
			},
			grant:  func(g *AuctionGrant) { g.OrderID = "pool_batch_" + sealedPoolTestDigits },
			req:    func(r *qtypes.OpenAIChatRequest) { r.IdempotencyKey = "tr-batch:batch_" + sealedPoolTestDigits + ":3" },
			status: 400, reason: refused, noted: true},
		{name: "a grant that names no provider",
			ctx: func(t *testing.T, g AuctionGrant) (context.Context, *AuctionGrantRun) {
				ctx, run := grantOn(t, marked(), g)
				run.grant.Provider = ""
				return ctx, run
			}, status: 400, reason: refused, noted: true},
		{name: "a grant that names no model",
			ctx: func(t *testing.T, g AuctionGrant) (context.Context, *AuctionGrantRun) {
				ctx, run := grantOn(t, marked(), g)
				run.grant.Model = ""
				return ctx, run
			}, status: 400, reason: refused, noted: true},
		{name: "a request for another model", req: func(r *qtypes.OpenAIChatRequest) { r.Model = "z-ai/glm-5.2" },
			status: 400, reason: "pool_grant_model_mismatch", noted: true},
		{name: "a request that does not demand confidential providers",
			ctx: func(t *testing.T, g AuctionGrant) (context.Context, *AuctionGrantRun) {
				ctx, run, err := WithAuctionGrant(marked(), g)
				if err != nil {
					t.Fatal(err)
				}
				return privacy(ctx, "", g.Provider), run
			}, status: 503, reason: "pool_grant_confidential_required", noted: true},
		{name: "a request that is not pinned",
			ctx: func(t *testing.T, g AuctionGrant) (context.Context, *AuctionGrantRun) {
				ctx, run, err := WithAuctionGrant(marked(), g)
				if err != nil {
					t.Fatal(err)
				}
				return privacy(ctx, "confidential"), run
			}, status: 503, reason: "pool_grant_provider_pin_required", noted: true},
		{name: "a request that is pinned to two providers",
			ctx: func(t *testing.T, g AuctionGrant) (context.Context, *AuctionGrantRun) {
				ctx, run, err := WithAuctionGrant(marked(), g)
				if err != nil {
					t.Fatal(err)
				}
				return privacy(ctx, "confidential", g.Provider, "tinfoil"), run
			}, status: 503, reason: "pool_grant_provider_pin_mismatch", noted: true},
		{name: "a request that is pinned to another provider",
			ctx: func(t *testing.T, g AuctionGrant) (context.Context, *AuctionGrantRun) {
				ctx, run, err := WithAuctionGrant(marked(), g)
				if err != nil {
					t.Fatal(err)
				}
				return privacy(ctx, "confidential", "tinfoil"), run
			}, status: 503, reason: "pool_grant_provider_pin_mismatch", noted: true},
		{name: "a provider without a confidential route for the model",
			grant: func(g *AuctionGrant) {
				g.Provider, g.EndpointID = "openai", "deepseek/deepseek-v3.2@openai/prepaid"
			}, status: 400, reason: refused, noted: true},
		{name: "a confidential route that the Pool does not have", grant: outsideGrant(t),
			status: 400, reason: refused, noted: true},
		{name: "another upstream model than the route's", grant: func(g *AuctionGrant) { g.UpstreamModel += "-other" },
			status: 400, reason: refused, noted: true},
		{name: "privatemode, which is reached through a separate process", grant: grantAt("privatemode"),
			status: 400, reason: refused, noted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cp := newZeroCallControlPlane(t)
			grant := sealedPoolTestGrant()
			if tc.grant != nil {
				tc.grant(&grant)
			}
			ctx, run := func() (context.Context, *AuctionGrantRun) {
				if tc.ctx != nil {
					return tc.ctx(t, grant)
				}
				return sealedPoolContext(t, grant)
			}()
			req := sealedPoolRequest(grant)
			if tc.req != nil {
				tc.req(req)
			}
			route := tc.route
			if route == "" {
				route = "chat.completions"
			}
			auth, err := cp.client(true).AuthorizeWithRoute(ctx, "b", req, route)
			if auth != nil {
				t.Fatalf("authorized: %+v", auth)
			}
			assertControlPlaneError(t, err, tc.status, tc.reason)
			o := run.Outcome()
			if o.Authorized || o.Settled || o.ProviderAttempts != 0 || o.DuplicateTerminals != 0 {
				t.Fatalf("outcome = %+v", o)
			}
			if tc.noted && (!o.Failed || o.ErrorStatus != tc.status || o.ErrorType != tc.reason) {
				t.Fatalf("the run noted %v, %d, %q, want the refusal", o.Failed, o.ErrorStatus, o.ErrorType)
			}
			if !tc.noted {
				assertAuctionRunUnused(t, run)
			}
			assertNothingUnderTheMark(t, ctx)
			cp.assertZeroCalls(t)
		})
	}
}

// grantAt makes a grant one of provider, for the first of the models that it has
// a confidential route for.
func grantAt(provider string) func(*AuctionGrant) {
	return func(g *AuctionGrant) {
		var rows [][3]string
		for route := range confidentialRoutes {
			if route[0] == provider {
				rows = append(rows, route)
			}
		}
		slices.SortFunc(rows, func(a, b [3]string) int { return strings.Compare(a[1], b[1]) })
		g.Provider, g.Model, g.UpstreamModel, g.EndpointID = provider, rows[0][1], rows[0][2], rows[0][1]+"@"+provider+"/prepaid"
	}
}

// outsideGrant makes a grant one for a route that is confidential and that the
// Pool does not have. Which of these a build has depends on its tags, so the
// test has one of its own.
func outsideGrant(t *testing.T) func(*AuctionGrant) {
	t.Helper()
	route := [3]string{"outside", "outside/model", "outside-model"}
	confidentialNonAuctionRoutes[route] = false
	t.Cleanup(func() { delete(confidentialNonAuctionRoutes, route) })
	return func(g *AuctionGrant) {
		g.Provider, g.Model, g.UpstreamModel, g.EndpointID = route[0], route[1], route[2], route[1]+"@"+route[0]+"/prepaid"
	}
}

// TestOrdinaryPoolItemOutsideThePoolsRoutes: a confidential route that the Pool
// does not have is closed to the items of a sealed batch alone. An ordinary
// Pool item is let in on it by the privacy that it asks for, as before.
func TestOrdinaryPoolItemOutsideThePoolsRoutes(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	grant := sealedPoolTestGrant()
	outsideGrant(t)(&grant)
	ctx, run := grantOn(t, context.Background(), grant)
	auth, err := cp.client(true).AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), "chat.completions")
	if err != nil || auth.Provider != grant.Provider || auth.ForSealedItem() || !run.Outcome().Authorized {
		t.Fatalf("an ordinary Pool item: (%+v, %v), want an authorization on that route", auth, err)
	}
	cp.assertZeroCalls(t)
}

// TestSealedPoolItemMayGoToMaple: maple is reached through a separate process
// too, but its client asks the batch's check for that process.
func TestSealedPoolItemMayGoToMaple(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	grant := sealedPoolTestGrant()
	grantAt("maple")(&grant)
	ctx, run := sealedPoolContext(t, grant)
	auth, err := cp.client(true).AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), "chat.completions")
	if err != nil || auth.Provider != "maple" || auth.UpstreamModel != grant.UpstreamModel || !auth.ForSealedItem() || !run.Outcome().Authorized {
		t.Fatalf("authorize = (%+v, %v), want an authorization for maple", auth, err)
	}
	cp.assertZeroCalls(t)
}

// TestOrdinaryPoolItemOfAHelperProvider: a provider that is reached through a
// separate process where the check cannot be asked is closed to the items of a
// sealed batch alone.
func TestOrdinaryPoolItemOfAHelperProvider(t *testing.T) {
	for provider := range helperProviders {
		t.Run(provider, func(t *testing.T) {
			cp := newZeroCallControlPlane(t)
			grant := sealedPoolTestGrant()
			grantAt(provider)(&grant)
			ctx, run := grantOn(t, context.Background(), grant)
			auth, err := cp.client(true).AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), "chat.completions")
			if err != nil || auth.Provider != provider || auth.ForSealedItem() || !run.Outcome().Authorized {
				t.Fatalf("an ordinary Pool item: (%+v, %v), want an authorization for %s", auth, err, provider)
			}
			cp.assertZeroCalls(t)
		})
	}
}

// TestSealedPoolItemHasNoOtherAuthorization: an item of a sealed Pool batch
// that has no grant is refused before the control plane is asked, on every
// route, so that it is never charged on its own; and a grant is used once.
func TestSealedPoolItemHasNoOtherAuthorization(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := sealedPoolTestGrant()
	marked := WithSealedItem(context.Background(), sealedPoolTestBatch, sealedPoolTestIndex)
	var auth *Authorization
	var err error
	for _, route := range []string{"chat.completions", "responses", "messages", "embeddings"} {
		confidential := &qtypes.ProviderRouting{MinPrivacy: "confidential"}
		if route == "embeddings" {
			auth, err = client.AuthorizeEmbeddingsWithRoute(marked, "b", &qtypes.EmbeddingRequest{Model: grant.Model, IdempotencyKey: sealedPoolTestKey, Provider: confidential}, 3, route)
		} else {
			request := sealedPoolRequest(grant)
			request.Provider = confidential
			auth, err = client.AuthorizeWithRoute(marked, "b", request, route)
		}
		if auth != nil {
			t.Fatalf("%s: authorized without a grant: %+v", route, auth)
		}
		assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
	}

	ctx, run := sealedPoolContext(t, grant)
	if _, err := client.AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), "chat.completions"); err != nil {
		t.Fatal(err)
	}
	auth, err = client.AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), "chat.completions")
	if auth != nil {
		t.Fatalf("a grant was used twice: %+v", auth)
	}
	assertControlPlaneError(t, err, http.StatusConflict, "pool_grant_already_used")
	if o := run.Outcome(); !o.Authorized || o.Failed {
		t.Fatalf("the second use changed the first one's outcome: %+v", o)
	}
	cp.assertZeroCalls(t)
}

// TestSealedPoolItemSettlesUnderItsMarkAndItsRun: the settlement and the
// refund of an item of a sealed Pool batch are taken with the mark and the run
// that its authorization was made with, and end on that run. Either of the two
// wrong or missing alone refuses them, and nothing is noted anywhere. None of
// it reaches the control plane or leaves a billing under the mark.
func TestSealedPoolItemSettlesUnderItsMarkAndItsRun(t *testing.T) {
	type bound struct {
		ctx  context.Context
		auth *Authorization
		run  *AuctionGrantRun
	}
	authorized := func(t *testing.T, client *Client) bound {
		t.Helper()
		grant := sealedPoolTestGrant()
		ctx, run := sealedPoolContext(t, grant)
		auth, err := client.AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), "chat.completions")
		if err != nil {
			t.Fatal(err)
		}
		return bound{ctx, auth, run}
	}
	withRun := func(ctx context.Context, run *AuctionGrantRun) context.Context {
		return context.WithValue(ctx, auctionGrantRunContextKey{}, run)
	}
	mark := func() context.Context {
		return WithSealedItem(context.Background(), sealedPoolTestBatch, sealedPoolTestIndex)
	}
	for _, tc := range []struct {
		name string
		// with is where the item's terminal is sent, and with what.
		with func(*testing.T, *Client, bound) (context.Context, *Authorization)
		ok   bool
	}{
		{"its own mark and run", func(_ *testing.T, _ *Client, b bound) (context.Context, *Authorization) { return b.ctx, b.auth }, true},
		{"the run without a mark", func(_ *testing.T, _ *Client, b bound) (context.Context, *Authorization) {
			return withRun(context.Background(), b.run), b.auth
		}, false},
		{"the mark without a run", func(_ *testing.T, _ *Client, b bound) (context.Context, *Authorization) {
			return withRun(b.ctx, nil), b.auth
		}, false},
		{"neither", func(_ *testing.T, _ *Client, b bound) (context.Context, *Authorization) {
			return context.Background(), b.auth
		}, false},
		{"another mark of the same item", func(_ *testing.T, _ *Client, b bound) (context.Context, *Authorization) {
			return withRun(mark(), b.run), b.auth
		}, false},
		{"another run of the same grant", func(t *testing.T, _ *Client, b bound) (context.Context, *Authorization) {
			_, other := grantOn(t, mark(), sealedPoolTestGrant())
			return withRun(b.ctx, other), b.auth
		}, false},
		{"an ordinary Pool item's authorization", func(t *testing.T, client *Client, b bound) (context.Context, *Authorization) {
			ordinary, _ := grantOn(t, context.Background(), sealedPoolTestGrant())
			auth, err := client.AuthorizeWithRoute(ordinary, "b", sealedPoolRequest(sealedPoolTestGrant()), "chat.completions")
			if err != nil {
				t.Fatal(err)
			}
			return b.ctx, auth
		}, false},
		{"an authorization of this run without the mark", func(_ *testing.T, _ *Client, b bound) (context.Context, *Authorization) {
			return b.ctx, &Authorization{Model: b.auth.Model, RouteType: b.auth.RouteType, auctionRun: b.run}
		}, false},
		{"an authorization of the control plane", func(_ *testing.T, _ *Client, b bound) (context.Context, *Authorization) {
			return b.ctx, &Authorization{AuthorizationID: "a", RouteType: "chat.completions", sealed: true, sealedMark: b.auth.sealedMark}
		}, false},
	} {
		for _, terminal := range []struct {
			name string
			send func(*Client, context.Context, *Authorization) (*SettleResult, error)
		}{
			{"settle", func(c *Client, ctx context.Context, auth *Authorization) (*SettleResult, error) {
				return c.Settle(ctx, auth, Usage{InputTokens: 11, OutputTokens: 7})
			}},
			{"refund", func(c *Client, ctx context.Context, auth *Authorization) (*SettleResult, error) {
				return &SettleResult{}, c.Refund(ctx, auth, http.StatusBadGateway, "provider_error", 0.5, nil)
			}},
			{"detailed refund", func(c *Client, ctx context.Context, auth *Authorization) (*SettleResult, error) {
				return c.RefundDetailedAttributed(ctx, auth, http.StatusBadGateway, "provider_error", 0.5, map[string]any{"k": "v"}, RefundAttribution{User: "u"})
			}},
		} {
			t.Run(tc.name+"/"+terminal.name, func(t *testing.T) {
				cp := newZeroCallControlPlane(t)
				client := cp.client(true)
				b := authorized(t, client)
				before := b.run.Outcome()
				ctx, auth := tc.with(t, client, b)
				result, err := terminal.send(client, ctx, auth)
				cp.assertZeroCalls(t)
				assertNothingUnderTheMark(t, b.ctx)
				o := b.run.Outcome()
				if !tc.ok {
					assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
					if !reflect.DeepEqual(o, before) {
						t.Fatalf("a refused terminal changed the run from %+v to %+v", before, o)
					}
					return
				}
				if err != nil || result == nil || result.HasCost() {
					t.Fatalf("terminal = (%+v, %v), want taken, without a cost", result, err)
				}
				settles := terminal.name == "settle"
				if o.Settled != settles || o.Failed == settles || o.DuplicateTerminals != 0 {
					t.Fatalf("outcome = %+v", o)
				}
				if settles && (o.Usage.InputTokens != 11 || o.Usage.OutputTokens != 7) {
					t.Fatalf("usage = %+v, want 11 and 7 tokens", o.Usage)
				}
				if !settles && (o.ErrorStatus != http.StatusBadGateway || o.ErrorType != "provider_error") {
					t.Fatalf("refund noted %d, %q", o.ErrorStatus, o.ErrorType)
				}
			})
		}
	}
}

// TestSealedPoolItemIsNeverSentLater: nothing about an item of a sealed Pool
// batch is kept to be sent to the control plane after its request.
func TestSealedPoolItemIsNeverSentLater(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	grant := sealedPoolTestGrant()
	ctx, run := sealedPoolContext(t, grant)
	auth, err := client.AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), "chat.completions")
	if err != nil {
		t.Fatal(err)
	}
	if copied := auth.CopyForRetry(); copied != nil {
		t.Fatalf("copied for a retry: %+v", copied)
	}
	for _, with := range []context.Context{ctx, context.Background()} {
		if terminal, err := client.FreezeSettle(with, auth, Usage{InputTokens: 1}); err == nil || terminal != nil {
			t.Fatalf("a settlement was frozen: (%+v, %v)", terminal, err)
		}
		if terminal, err := client.FreezeRefund(with, auth, 502, "provider_error", 0, nil); err == nil || terminal != nil {
			t.Fatalf("a refund was frozen: (%+v, %v)", terminal, err)
		}
	}
	if auth.SealedItemAgain() {
		t.Fatal("the item reads as a repeated authorization")
	}
	if _, err := client.Heartbeat(ctx, auth, HeartbeatRequest{}); err == nil {
		t.Fatal("a heartbeat was sent")
	}
	if _, err := client.Disposition(ctx, auth); err == nil {
		t.Fatal("a disposition was asked for")
	}
	if o := run.Outcome(); !o.Authorized || o.Settled || o.Failed || o.DuplicateTerminals != 0 {
		t.Fatalf("outcome = %+v", o)
	}
	cp.assertZeroCalls(t)
}

// TestSealedPoolItemRunKeepsCountsAlone: the run of a sealed Pool item keeps
// the token counts of its settlement and none of the labels that came with
// the request, which were sealed with it. An ordinary Pool item's run keeps
// what it did.
func TestSealedPoolItemRunKeepsCountsAlone(t *testing.T) {
	usage := Usage{}
	fillAuctionTestValue(t, reflect.ValueOf(&usage).Elem(), "Usage")
	counts := map[string]bool{
		"InputTokens": true, "OutputTokens": true, "UsageEstimated": true, "ReasoningTokens": true,
		"CacheReadInputTokens": true, "CacheCreationInputTokens": true, "CacheCreation1hInputTokens": true,
		"InputExcludesCache": true,
	}
	for _, sealed := range []bool{true, false} {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		grant := sealedPoolTestGrant()
		ctx, run := grantOn(t, context.Background(), grant)
		if sealed {
			ctx, run = sealedPoolContext(t, grant)
		}
		auth, err := client.AuthorizeWithRoute(ctx, "b", sealedPoolRequest(grant), "chat.completions")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Settle(ctx, auth, usage); err != nil {
			t.Fatal(err)
		}
		if !sealed {
			if kept := run.Outcome().Usage; !reflect.DeepEqual(kept, cloneAuctionUsage(usage)) {
				t.Fatalf("an ordinary Pool item's run kept %+v", kept)
			}
			continue
		}
		kept, sent := reflect.ValueOf(run.Outcome().Usage), reflect.ValueOf(usage)
		for i := range kept.NumField() {
			name := kept.Type().Field(i).Name
			if counts[name] {
				if !reflect.DeepEqual(kept.Field(i).Interface(), sent.Field(i).Interface()) || kept.Field(i).IsZero() {
					t.Errorf("the run kept %s as %v, want %v", name, kept.Field(i), sent.Field(i))
				}
				continue
			}
			if !kept.Field(i).IsZero() {
				t.Errorf("the run kept %s: %v", name, kept.Field(i))
			}
		}
		cp.assertZeroCalls(t)
	}
}

// rememberedRefusalGuard is a credential guard that remembers one key as
// refused.
type rememberedRefusalGuard struct {
	key   string
	asked int
}

func (g *rememberedRefusalGuard) BeforeCredentialCheck(_ context.Context, key string) error {
	g.asked++
	if key == g.key {
		return &ControlPlaneError{StatusCode: http.StatusUnauthorized, Type: "auth_cached_reject", Message: "Invalid API key"}
	}
	return nil
}

func (g *rememberedRefusalGuard) AfterCredentialCheck(context.Context, string, error) {}

// TestSealedPoolItemDoesNotNeedItsKey: a gateway that remembers that the
// control plane refused the key runs a sealed Pool item all the same, since
// its order goes on without the key. A sealed managed item, which is
// authorized with the key, and an ordinary Pool item are answered as before.
func TestSealedPoolItemDoesNotNeedItsKey(t *testing.T) {
	lookup := LookupHash("disabled")
	keyed := func(ctx context.Context) context.Context {
		ctx, err := WithAPIKeyLookupHash(ctx, lookup)
		if err != nil {
			t.Fatal(err)
		}
		return ctx
	}
	pool, _ := sealedPoolContext(t, sealedPoolTestGrant())
	ordinary, _ := grantedContext(t, validTestAuctionGrant())
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		refused bool
	}{
		{"a sealed Pool item", pool, false},
		{"a sealed managed item", WithSealedItem(context.Background(), "batch_"+sealedPoolTestDigits, 0), true},
		{"an ordinary Pool item", ordinary, true},
		{"an ordinary request", context.Background(), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := New("http://127.0.0.1:1", "internal-token", nil)
			guard := &rememberedRefusalGuard{key: lookup}
			client.SetCredentialGuard(guard)
			err := client.CheckCredential(keyed(tc.ctx), "batch-internal")
			var refusal *ControlPlaneError
			if tc.refused != errors.As(err, &refusal) || (tc.refused && guard.asked != 1) || (!tc.refused && guard.asked != 0) {
				t.Fatalf("CheckCredential = %v after %d questions, want refused %v", err, guard.asked, tc.refused)
			}
		})
	}
}

// TestAuctionGrantOutcomeTokens: the tokens of an outcome are the whole
// prompt, whichever way the provider's stream reports its cached part, and the
// output; counts that cannot be right are none.
func TestAuctionGrantOutcomeTokens(t *testing.T) {
	for _, tc := range []struct {
		name           string
		usage          Usage
		prompt, output int
	}{
		{"nothing cached", Usage{InputTokens: 12, OutputTokens: 15}, 12, 15},
		{"a prompt that counts its cached part", Usage{InputTokens: 12, OutputTokens: 15, CacheReadInputTokens: 5}, 12, 15},
		{"a prompt without its cached part", Usage{InputTokens: 12, OutputTokens: 15, CacheReadInputTokens: 5, CacheCreationInputTokens: 3, InputExcludesCache: true}, 20, 15},
		{"a negative count", Usage{InputTokens: 12, OutputTokens: -1}, 0, 0},
		{"no settlement", Usage{}, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if prompt, output := (AuctionGrantOutcome{Usage: tc.usage}).Tokens(); prompt != tc.prompt || output != tc.output {
				t.Fatalf("Tokens() = %d, %d, want %d, %d", prompt, output, tc.prompt, tc.output)
			}
		})
	}
}

// TestSealedPoolProvidersHaveASendTest: an item of a sealed Pool batch may be
// sent to every provider with a confidential route that is not closed to it
// (HelperProvider). Each is reached over a transport of its own, which has to
// ask the batch worker's check before every request
// (docs/design/sealed-pool-orders.md, "Running"). A test in internal/llm
// (sealed_pool_sendcheck_test.go), or for maple in internal/maple
// (guard_test.go), shows that for the providers listed here. A provider that is
// added to the routes needs such a test first, or, if it is reached through a
// separate process where the check cannot be asked, a line in helperProviders
// and a test that its client refuses the item, as privatemode
// (internal/privatemode) has.
func TestSealedPoolProvidersHaveASendTest(t *testing.T) {
	shown := map[string]bool{"chutes": true, "tinfoil": true, "confidential-ai": true, "maple": true}
	routed := map[string]bool{}
	for route := range confidentialRoutes {
		routed[route[0]] = true
		if shown[route[0]] == HelperProvider(route[0]) {
			t.Errorf("%s: a test shows that its requests ask the check: %v, and it is one of helperProviders: %v; want one of the two",
				route[0], shown[route[0]], HelperProvider(route[0]))
		}
	}
	for provider := range helperProviders {
		if !routed[provider] {
			t.Errorf("%s has no confidential route, so no item could be sent there", provider)
		}
	}
}
