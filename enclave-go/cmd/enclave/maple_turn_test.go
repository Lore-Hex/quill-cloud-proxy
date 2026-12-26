package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/maple"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

const (
	mapleTurnWindow    = 65 * time.Second // for tries that share a session
	ownMapleTurnWindow = 85 * time.Second
)

func itemOfABatch(ctx context.Context) context.Context {
	return context.WithValue(ctx, batchExecutionContextKey{}, true)
}

// checked gives ctx a check, as the items of a sealed batch have. Such a try
// opens a session with Maple of its own.
func checked(ctx context.Context) context.Context {
	return sendcheck.With(ctx, func() error { return nil })
}

// leaveNoMapleTurn takes the turns that items have at Maple now, of either kind,
// and returns how many there were for those that share a session.
func leaveNoMapleTurn() (taken int) {
	for mapleSessions.Try(context.Background()) == nil {
	}
	for mapleRequests.Try(context.Background()) == nil {
		taken++
	}
	return taken
}

func leaveNoOwnMapleTurn() (taken int) {
	for mapleSessions.Try(context.Background()) == nil {
		taken++
	}
	return taken
}

// routesAt makes candidates of "provider" for model/a, or of "model@provider".
func routesAt(routes ...string) (options []llm.InvokeOptions) {
	for _, route := range routes {
		model, provider, other := strings.Cut(route, "@")
		if !other {
			model, provider = "model/a", route
		}
		options = append(options, llm.InvokeOptions{Model: model, Provider: provider, EndpointID: model + "@" + provider})
	}
	return options
}

// providerCalls notes which providers were called, with which endpoints, and how
// long after the start.
type providerCalls struct {
	start     time.Time
	called    []string
	endpoints []string
	after     []time.Duration
	fail      func(call int) error
}

func (c *providerCalls) InvokeStreaming(_ context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	c.called, c.endpoints, c.after = append(c.called, options[0].Provider), append(c.endpoints, options[0].EndpointID), append(c.after, time.Since(c.start))
	if c.fail != nil {
		if err := c.fail(len(c.called)); err != nil {
			return err
		}
	}
	_, err := io.WriteString(out, providerStreamTestResponse)
	return err
}

var errBusy = &upstreamerror.Error{Status: http.StatusTooManyRequests, Body: `{"error":{"message":"busy"}}`}

var turnsAccount = &trustedrouter.Authorization{WorkspaceID: "ws_turns"}

func throughTheProviders(ctx context.Context, client llm.Client, options []llm.InvokeOptions) (*selectedRouteTracker, error) {
	invocation := startProviderInvocation(ctx, client, &types.OpenAIChatRequest{Model: "model/a"}, &types.AnthropicMessagesRequest{}, options, true, turnsAccount, "maple-turn-test")
	_, err := io.ReadAll(invocation.reader)
	invocation.join()
	return invocation.selectedRoute, err
}

func openCircuitOf(t *testing.T, circuits *providerCircuitRegistry, provider string) {
	t.Helper()
	option, tenant := routesAt(provider)[0], providerCircuitTenant(turnsAccount)
	for range circuits.threshold {
		failCircuitAttempt(t, circuits, option, tenant)
	}
	if !circuitBlocked(circuits, option, tenant) {
		t.Fatalf("control: the circuit of %s is not open", provider)
	}
}

// TestItemsTakeTurnsAtMaple: an item that has no turn at Maple goes on to
// another provider of its model, or waits if none can take it. Requests that are
// no items of a batch, and providers that are not Maple, know no turns.
func TestItemsTakeTurnsAtMaple(t *testing.T) {
	const quick = time.Duration(0)
	budget := finalCandidateFirstByteBudget
	finalCandidateFirstByteBudget = 10 * time.Second // shorter than the wait, which is no part of it
	t.Cleanup(func() { finalCandidateFirstByteBudget = budget })
	for _, tc := range []struct {
		name     string
		ordinary bool   // no item of a batch
		turn     bool   // there is a turn
		open     string // the provider whose circuit is open
		routes   []string
		want     string
		after    time.Duration
		around   int // candidates that settlement reports as routed around
	}{
		{name: "an item with a turn", turn: true, routes: []string{"maple", "other"}, want: "model/a@maple", after: quick},
		{name: "an item without one goes on", routes: []string{"maple", "other"}, want: "model/a@other", after: quick, around: 1},
		{name: "an item that has nowhere else to go waits", routes: []string{"maple"}, want: "model/a@maple", after: mapleTurnWindow},
		{name: "a provider whose circuit is open is nowhere to go", open: "other", routes: []string{"maple", "other"}, want: "model/a@maple", after: mapleTurnWindow},
		{name: "the one after it is", open: "other", routes: []string{"maple", "other", "third"}, want: "model/a@third", after: quick, around: 2},
		{name: "another model is nowhere to go", routes: []string{"maple", "model/b@other", "other"}, want: "model/a@maple", after: mapleTurnWindow},
		{name: "another model at Maple is nowhere to go", routes: []string{"maple", "model/b@maple", "other"}, want: "model/a@maple", after: mapleTurnWindow},
		{name: "the same model at Maple again is nowhere to go", routes: []string{"maple", "maple", "other"}, want: "model/a@maple", after: mapleTurnWindow},
		{name: "nobody waits for a provider whose circuit is open", open: "maple", turn: true, routes: []string{"maple", "other"}, want: "model/a@other", after: quick, around: 1},
		{name: "an item elsewhere", routes: []string{"other"}, want: "model/a@other", after: quick},
		{name: "a request that is no item", ordinary: true, routes: []string{"maple", "other"}, want: "model/a@maple", after: quick},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				circuits := isolateProviderCircuits(t)
				if tc.open != "" {
					openCircuitOf(t, circuits, tc.open)
				}
				if !tc.turn {
					leaveNoMapleTurn()
				}
				ctx := t.Context()
				if !tc.ordinary {
					ctx = itemOfABatch(ctx)
				}
				client := &providerCalls{start: time.Now()}
				route, err := throughTheProviders(ctx, client, routesAt(tc.routes...))
				if err != nil || !slices.Equal(client.endpoints, []string{tc.want}) || client.after[0] != tc.after {
					t.Fatalf("called %v after %v, err %v, want %s after %s", client.endpoints, client.after, err, tc.want, tc.after)
				}
				if route.RoutedAround() != tc.around {
					t.Fatalf("routed around %d candidates, want %d", route.RoutedAround(), tc.around)
				}
				if tc.open == "maple" {
					if left := leaveNoMapleTurn(); left != 30 {
						t.Fatalf("%d turns are left, want all 30", left)
					}
				}
			})
		})
	}
}

// TestItemThatWaitsForMapleHoldsNoCircuit: while an item waits for its turn,
// another request may be the one that a half-open circuit lets through.
func TestItemThatWaitsForMapleHoldsNoCircuit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		circuits := isolateProviderCircuits(t)
		openCircuitOf(t, circuits, "maple")
		time.Sleep(circuits.openFor)
		leaveNoMapleTurn()

		start := time.Now()
		item, waited := &providerCalls{start: start}, make(chan error)
		go func() {
			_, err := throughTheProviders(itemOfABatch(t.Context()), item, routesAt("maple"))
			waited <- err
		}()
		time.Sleep(time.Second)

		other := &providerCalls{start: start}
		if _, err := throughTheProviders(t.Context(), other, routesAt("maple")); err != nil || len(other.called) != 1 {
			t.Fatalf("the other request: called %v, err %v", other.called, err)
		}
		if err := <-waited; err != nil || len(item.after) != 1 || item.after[0] != mapleTurnWindow {
			t.Fatalf("the item was called after %v, err %v, want after %s", item.after, err, mapleTurnWindow)
		}
	})
}

// TestEveryTryAtMapleCounts: a retry counts like the first try, for an item as
// for any other request. A try counts either among those that open a session of
// their own or among those that share one.
func TestEveryTryAtMapleCounts(t *testing.T) {
	stubTransientRetrySleep(t)
	for _, tc := range []struct {
		name     string
		ordinary bool
		own      bool // opens a session of its own
		provider string
		requests int
		sharing  int // turns that items have afterwards
		owning   int // the same, for items with a session of their own
	}{
		{"items", false, false, "maple", 17, 60 - 51, 12},
		{"requests that are no items", true, false, "maple", 13, 60 - 39, 12},
		{"items with their own session", false, true, "maple", 4, 30, 15 - 12},
		{"requests with their own session", true, true, "maple", 3, 30, 15 - 9},
		{"requests elsewhere", true, false, "other", 3, 30, 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				isolateProviderCircuits(t)
				ctx := t.Context()
				if !tc.ordinary {
					ctx = itemOfABatch(ctx)
				}
				if tc.own {
					ctx = checked(ctx)
				}
				for range tc.requests {
					client := &providerCalls{start: time.Now(), fail: func(call int) error {
						if call < 3 {
							return errBusy
						}
						return nil
					}}
					if _, err := throughTheProviders(ctx, client, routesAt(tc.provider)); err != nil || len(client.called) != 3 {
						t.Fatalf("control: called %v, err %v, want three tries", client.called, err)
					}
				}
				if owning, sharing := leaveNoOwnMapleTurn(), leaveNoMapleTurn(); owning != tc.owning || sharing != tc.sharing {
					t.Fatalf("%d turns with an own session and %d that share are left, want %d and %d", owning, sharing, tc.owning, tc.sharing)
				}
			})
		})
	}
}

// TestRetryAtMapleDoesNotWait: an item may hold the one probe of a half-open
// circuit when its first try fails. It tries again without waiting for a turn, so
// that other requests are not kept out meanwhile.
func TestRetryAtMapleDoesNotWait(t *testing.T) {
	stubTransientRetrySleep(t)
	synctest.Test(t, func(t *testing.T) {
		circuits := isolateProviderCircuits(t)
		openCircuitOf(t, circuits, "maple")
		time.Sleep(circuits.openFor)
		client := &providerCalls{start: time.Now(), fail: func(call int) error {
			if call == 1 {
				leaveNoMapleTurn()
				if !circuitBlocked(circuits, routesAt("maple")[0], providerCircuitTenant(turnsAccount)) {
					t.Error("control: the item does not hold the probe")
				}
				return errBusy
			}
			return nil
		}}
		if _, err := throughTheProviders(itemOfABatch(t.Context()), client, routesAt("maple")); err != nil || !slices.Equal(client.after, []time.Duration{0, 0}) {
			t.Fatalf("tries after %v, err %v, want two at once", client.after, err)
		}
	})
}

// TestItemWithoutATurnIsNotSentToMaple: the circuit may admit an attempt a moment
// after it refused the item, but the item has no turn then.
func TestItemWithoutATurnIsNotSentToMaple(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		circuits := isolateProviderCircuits(t)
		openCircuitOf(t, circuits, "maple")
		start, looks := time.Now(), 0
		circuits.now = func() time.Time {
			if looks++; looks == 1 {
				return start
			}
			return start.Add(circuits.openFor)
		}
		client := &providerCalls{start: start}
		if _, err := throughTheProviders(itemOfABatch(t.Context()), client, routesAt("maple", "other")); err != nil || !slices.Equal(client.called, []string{"other"}) {
			t.Fatalf("called %v, err %v, want the other provider alone", client.called, err)
		}
		if circuitBlocked(circuits, routesAt("maple")[0], providerCircuitTenant(turnsAccount)) {
			t.Fatal("control: the circuit still refuses")
		}
	})
}

// TestItemWhoseTimeEndsBeforeItsTurnAsksNobody: an item of a batch, be it an
// ordinary one, a sealed one or one of a grant, that has no turn at Maple until
// its time ends is sent nowhere. For a grant that is no attempt on the provider.
func TestItemWhoseTimeEndsBeforeItsTurnAsksNobody(t *testing.T) {
	items := map[string]func(t *testing.T, ctx context.Context, client llm.Client) error{
		"an item of a grant": func(t *testing.T, ctx context.Context, client llm.Client) error {
			cp := newAuctionControlPlaneSpy(t)
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: client, gateway: cp.gateway(true)}
			grant := validAuctionGrant(false)
			grant.Provider, grant.Model, grant.UpstreamModel = "maple", "deepseek/deepseek-v4.1-flash-1214", "deepseek-v4-1-flash-1214"
			grant.EndpointID = grant.Model + "@maple/prepaid"
			_, _, _, outcome, err := executor.ExecuteGranted(ctx, trustedrouter.LookupHash("maple-turn-bearer"), "/v1/chat/completions", []byte(auctionEvidenceChatBody), "tr-batch:batch_turns:0", grant)
			if called := client.(*providerCalls).called; outcome.ProviderAttempts != len(called) || outcome.ProviderFailed {
				t.Errorf("the grant notes %+v after the provider was called %d times", outcome, len(called))
			}
			return err
		},
	}
	for name, ctxOf := range map[string]func(context.Context) context.Context{
		"an ordinary item": func(ctx context.Context) context.Context { return ctx },
		"a sealed item":    func(ctx context.Context) context.Context { return trustedrouter.WithSealedItem(ctx, "batch_turns", 0) },
	} {
		items[name] = func(t *testing.T, ctx context.Context, client llm.Client) error {
			cp := newSealedRecordingControlPlane(t, "maple", "test/model", false)
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: client, gateway: cp.gateway()}
			_, _, _, err := executor.Execute(ctxOf(ctx), trustedrouter.LookupHash("maple-turn-bearer"), itemRequests[0].endpoint, []byte(strings.Replace(itemRequests[0].body, "%s", anyProviderMember, 1)), "tr-batch:batch_turns:0")
			return err
		}
	}
	for name, run := range items {
		for _, turn := range []bool{true, false} {
			t.Run(name+map[bool]string{true: " with a turn", false: ""}[turn], func(t *testing.T) {
				isolateProviderCircuits(t)
				want := []string{"maple"}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if !turn {
					want = nil
					leaveNoMapleTurn()
					time.AfterFunc(100*time.Millisecond, cancel)
				}
				client := &providerCalls{start: time.Now()}
				if err := run(t, ctx, client); err != nil && !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if !slices.Equal(client.called, want) {
					t.Fatalf("called %v, want %v", client.called, want)
				}
			})
		}
	}
}

// TestATryWithoutASharedSessionTakesATurnForItsOwn: when there is no shared
// helper, neither items of a batch nor other requests open more sessions than
// they may.
func TestATryWithoutASharedSessionTakesATurnForItsOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		isolateProviderCircuits(t)
		alone := mapleAlone{}
		ask := func(ctx context.Context) error {
			_, err := throughTheProviders(ctx, &alone, routesAt("maple"))
			return err
		}
		if err := ask(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := ask(itemOfABatch(t.Context())); err != nil {
			t.Fatal(err)
		}
		// Of 15 sessions two are taken, and items may have 12.
		if left := leaveNoOwnMapleTurn(); left != 11 {
			t.Fatalf("%d turns left for items, want 11", left)
		}
		for range 5 { // the last ones only if this opens no circuit
			if err := ask(itemOfABatch(t.Context())); !errors.Is(err, maple.ErrCapacityExhausted) || alone.opened != 2 {
				t.Fatalf("err = %v with %d sessions opened, want a refusal and 2", err, alone.opened)
			}
		}
		for range 2 { // of the 15, these are left to other requests
			if err := ask(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		for range 5 {
			if err := ask(t.Context()); !errors.Is(err, maple.ErrCapacityExhausted) || alone.opened != 4 {
				t.Fatalf("err = %v with %d sessions opened, want a refusal and 4", err, alone.opened)
			}
		}
		// A session may take 20 seconds to open, so these turns last longer than
		// the front's minute.
		time.Sleep(ownMapleTurnWindow - 1)
		if err := ask(t.Context()); !errors.Is(err, maple.ErrCapacityExhausted) {
			t.Fatalf("err = %v before the window ended, want a refusal", err)
		}
		time.Sleep(time.Second)
		if err := ask(t.Context()); err != nil || alone.opened != 5 {
			t.Fatalf("err = %v with %d sessions opened a window later, want 5", err, alone.opened)
		}
	})
}

// mapleAlone is Maple without a shared helper.
type mapleAlone struct{ opened int }

func (m *mapleAlone) InvokeStreaming(ctx context.Context, _ *types.OpenAIChatRequest, _ *types.AnthropicMessagesRequest, out io.Writer, _ ...llm.InvokeOptions) error {
	if err := maple.OwnSessionTurn(ctx); err != nil {
		return err
	}
	m.opened++
	_, err := io.WriteString(out, providerStreamTestResponse)
	return err
}
