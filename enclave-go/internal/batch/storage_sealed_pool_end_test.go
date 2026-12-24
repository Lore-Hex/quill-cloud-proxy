package batch

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// deadline is the time on the custody clock at which the job's order ends.
func (w *sealedPoolWork) deadline() int64 { return w.pool.CreatedAt + int64(w.pool.LifetimeSeconds) }

// asked says how often the book was asked what, from a point on.
func (w *sealedPoolWork) asked() func() map[string]int {
	count := func() map[string]int {
		w.orders.mu.Lock()
		defer w.orders.mu.Unlock()
		w.grants.mu.Lock()
		defer w.grants.mu.Unlock()
		return map[string]int{
			"register": len(w.orders.registerReqs), "status": len(w.orders.statusReqs), "cancel": len(w.orders.cancelReqs),
			"claim": len(w.grants.claimReqs), "renew": len(w.grants.renewReqs), "settle": len(w.grants.settleReqs), "overload": len(w.grants.overloadReqs),
		}
	}
	before := count()
	return func() map[string]int {
		now := count()
		for what := range now {
			if now[what] -= before[what]; now[what] == 0 {
				delete(now, what)
			}
		}
		return now
	}
}

// At the deadline the book is asked to cancel the order, what it matched before
// that is run and settled, and then the job is finished. Before the deadline
// nothing of this happens.
func TestSealedPoolOrderAtTheDeadline(t *testing.T) {
	t.Run("nobody filled it", func(t *testing.T) {
		w, b := runningSealedPool(t)
		asked := w.asked()
		w.waitTo(t, w.deadline()-1)
		stored, aj := w.loaded(t, w.service)
		if w.service.sealedPoolJobDue(aj) {
			t.Fatal("due before the deadline")
		}
		if err := w.service.passSealedPoolJob(t.Context(), stored, aj); err != nil {
			t.Fatal(err)
		}
		if got := asked(); !maps.Equal(got, map[string]int{"claim": 1}) {
			t.Fatalf("a second before the deadline the book was asked %v", got)
		}
		asked = w.asked()
		w.wait(t, time.Second)
		if _, aj = w.loaded(t, w.service); !w.service.sealedPoolJobDue(aj) {
			t.Fatal("not due at the deadline")
		}
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		if got := asked(); !maps.Equal(got, map[string]int{"cancel": 1, "claim": 1, "status": 1}) {
			t.Fatalf("at the deadline the book was asked %v", got)
		}
		b.requireEnd(t)
		if b.filled != 0 || b.ended != "expired" {
			t.Fatalf("%d items filled, the order is %q", b.filled, b.ended)
		}
	})
	t.Run("it was filled in part", func(t *testing.T) {
		w, b := runningSealedPool(t, 1)
		w.look(t.Context(), w.service)
		w.waitTo(t, w.deadline())
		w.drive(t, w.service)
		b.requireEnd(t)
		if b.filled != 1 {
			t.Fatalf("%d items filled", b.filled)
		}
	})
	t.Run("the book would keep the order for longer", func(t *testing.T) {
		// The job's deadline is the manifest's bound then, and the order
		// still stands when it comes.
		w := newSealedPoolWork(t, nil)
		b := w.openBook(t)
		place := w.orders.registerFn
		w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			answer, err := place(ctx, req)
			b.expires = b.expires.Add(30 * time.Hour)
			answer.ExpiresAt = b.expires.UTC().Format(time.RFC3339)
			return answer, err
		}
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		w.waitTo(t, w.deadlineBound())
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		b.requireEnd(t)
		if b.ended != "canceled" {
			t.Fatalf("the order is %q", b.ended)
		}
	})
	t.Run("the book has no such order", func(t *testing.T) {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		b := w.openBook(t)
		b.quantity = 0
		w.waitTo(t, w.deadline())
		asked := w.asked()
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		if got := asked(); !maps.Equal(got, map[string]int{"cancel": 1, "claim": 1}) {
			t.Fatalf("the book was asked %v", got)
		}
		w.requireFinished(t, sealedPoolEnd{status: StatusExpired, codes: notRun(3)})
	})
	t.Run("the book matches it while it is asked to cancel", func(t *testing.T) {
		w, b := runningSealedPool(t)
		b.expires = b.expires.Add(time.Hour)
		w.waitTo(t, w.deadline())
		w.orders.cancelFn = func(ctx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
			w.wait(t, time.Minute)
			b.offer(bookProvider, bookModel, 2)
			return b.answerCancel(ctx, req)
		}
		if err := w.pass(t, w.service); err != nil {
			t.Fatal(err)
		}
		b.requireEnd(t)
		if b.filled != 2 || b.ended != "canceled" {
			t.Fatalf("%d items filled, the order is %q", b.filled, b.ended)
		}
	})
	t.Run("a pass is under way", func(t *testing.T) {
		w, b := runningSealedPool(t, 1)
		w.waitTo(t, w.deadline()-5)
		w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			w.wait(t, 5*time.Second)
			return b.run(ctx, owner, endpoint, body, key, grant)
		}
		if _, passed := w.look(t.Context(), w.service); !passed {
			t.Fatal("no pass was made")
		}
		b.requireEnd(t)
		if b.filled != 1 {
			t.Fatalf("%d items filled", b.filled)
		}
	})
	t.Run("work of it is under a claim that no record knows", func(t *testing.T) {
		w, b := runningSealedPool(t)
		w.waitTo(t, w.deadline()-60)
		w.lookUntil(t, w.service, func(name string) bool { return strings.Contains(name, "/grants/") })
		other := w.worker(t, "worker-b")
		w.wait(t, 3*time.Minute)
		if err := w.pass(t, other); err != nil {
			t.Fatal(err)
		}
		line := fmt.Sprintf("batch.auction_deadline_waiting id=%q order_id=%q status=%q reason=%q quantity=3 filled_quantity=0 open_quantity=0",
			w.id, w.pool.OrderID, "canceled", "work_under_grant")
		if lines := w.logged("batch.auction_deadline_waiting"); !slices.Equal(lines, []string{line}) {
			t.Fatalf("logged %q", lines)
		}
		if _, aj := w.loaded(t, other); aj.Ending != nil || aj.NextAttemptAt != w.custody()+30 {
			t.Fatalf("ending %+v, next attempt %d", aj.Ending, aj.NextAttemptAt)
		}
		w.wait(t, 8*time.Minute)
		if err := w.pass(t, other); err != nil {
			t.Fatal(err)
		}
		b.requireEnd(t)
	})
}

// An order that had ended before its job could be registered has no life left:
// the pass that registers the job brings it to its end as well.
func TestSealedPoolOrderThatEndedBeforeItsRecord(t *testing.T) {
	for _, ended := range []string{"canceled", "expired"} {
		t.Run(ended, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			b := w.openBook(t)
			place := w.orders.registerFn
			w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				answer, err := place(ctx, req)
				// It was matched before it ended.
				b.offer(bookProvider, bookModel, 1)
				b.ended, answer.Status = ended, ended
				return answer, err
			}
			if err := w.pass(t, w.service); err != nil {
				t.Fatal(err)
			}
			b.requireEnd(t)
			if b.filled != 1 {
				t.Fatalf("%d items filled", b.filled)
			}
		})
	}
}

// What the book does not answer at the deadline is asked again until the hard
// end, and then the job is finished from what is stored. The order can be
// cancelled and looked at with the owner's key alone, so without it the job
// waits as long; its grants need no key and are worked off all the same.
func TestSealedPoolBookSaysNothingAtTheDeadline(t *testing.T) {
	down := bookRefusal(http.StatusServiceUnavailable, "pool_unavailable")
	for name, c := range map[string]struct {
		refusal error
		claims  bool
		filled  int
	}{
		"the Pool is off":                   {down, false, 1},
		"it does not answer":                {errors.New("no answer"), false, 1},
		"the key was deleted":               {bookRefusal(http.StatusNotFound, "invalid_api_key"), true, 2},
		"the key is not valid":              {bookRefusal(http.StatusUnauthorized, "invalid_api_key"), true, 2},
		"the order's part does not answer":  {down, true, 2},
		"the answer is about another order": {nil, true, 2},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t, 1, 1)
			w.look(t.Context(), w.service)
			b.match()
			other := &trustedrouter.AuctionOrderCancelResult{OrderID: "pool_other", Status: "canceled"}
			w.orders.cancelFn = func(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
				if c.refusal == nil {
					return other, nil
				}
				return nil, c.refusal
			}
			w.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: "pool_other", Status: "canceled", Quantity: 3, OpenQuantity: 3}, c.refusal
			}
			if !c.claims {
				w.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
					return nil, c.refusal
				}
			}
			w.waitTo(t, w.deadline())
			for range 3 {
				now := w.custody()
				if _, passed := w.look(t.Context(), w.service); !passed {
					t.Fatal("no pass was made")
				}
				if _, aj := w.loaded(t, w.service); aj.Ending != nil || aj.NextAttemptAt != now+30 || aj.LeaseOwner != "" {
					t.Fatalf("ending %+v, next attempt in %d s, owner %q", aj.Ending, aj.NextAttemptAt-now, aj.LeaseOwner)
				}
				w.wait(t, time.Minute)
			}
			if got := len(w.logged("batch.sealed_run_failed")); got != 3 || !strings.HasSuffix(w.logged("batch.sealed_run_failed")[0], " reason=pool") {
				t.Fatalf("logged %q", w.logged("batch.sealed_run_failed"))
			}
			w.waitTo(t, w.endBound()+44)
			asked, before := w.asked(), w.generation(w.name)
			w.look(t.Context(), w.service)
			if w.generation(w.name) != before {
				t.Fatal("the record was written in the 45 seconds after the hard end")
			}
			w.wait(t, time.Second)
			w.look(t.Context(), w.service)
			if got := asked(); len(got) != 0 {
				t.Fatalf("after the hard end the book was asked %v", got)
			}
			b.requireEnd(t)
			if b.filled != c.filled {
				t.Fatalf("%d items filled, want %d", b.filled, c.filled)
			}
		})
	}
}

// A settlement that the book does not decide until the hard end stays in the
// finished record with its numbers, and the job's line of level error names its
// grant. The summary has the item's answer and tokens and not its cost.
func TestSealedPoolSettlementUndecidedAtTheHardEnd(t *testing.T) {
	w, b := runningSealedPool(t, 1, 2)
	w.look(t.Context(), w.service)
	w.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		return nil, bookRefusal(http.StatusServiceUnavailable, "pool_unavailable")
	}
	w.look(t.Context(), w.service)
	w.waitTo(t, w.endBound()-30)
	w.look(t.Context(), w.service)
	w.waitTo(t, w.endBound()+45)
	w.look(t.Context(), w.service)
	numbers := bookNumbers(2)
	w.requireFinished(t, sealedPoolEnd{
		status: StatusCompleted, codes: make([]string, 3), prompt: 3 * bookInputTokens, completion: 3 * bookOutputTokens, cost: b.charged,
		unresolved: []auctionJobGrant{{ID: "grant-2", State: auctionGrantStateUnresolved, Settle: &numbers}},
	})
	line := fmt.Sprintf("batch.hard_end id=%q kind=pool what=pool_grant_unsettled grants=%q level=error", w.id,
		"grant-2 delivered=2 input_tokens=14 cached_tokens=6 output_tokens=10")
	if lines := w.logged("batch.hard_end"); !slices.Equal(lines, []string{line}) {
		t.Fatalf("logged %q, want %q", lines, line)
	}
	if want := map[int]int{0: 1, 1: 1, 2: 1}; !maps.Equal(b.runs, want) {
		t.Fatalf("the items ran %v times", b.runs)
	}
}

// A call that waits for its answer when the hard end comes is cut off by it.
// It is cancelled and has not timed out, so that nothing says that who was asked
// took too long, and the numbers stay in the record.
func TestSealedPoolHardEndCutsOffACall(t *testing.T) {
	synctest.Test(t, theHardEndCutsOffACall)
}

func theHardEndCutsOffACall(t *testing.T) {
	w, b := runningSealedPool(t)
	w.lookUntil(t, w.service, func(name string) bool {
		grants := w.grantsNow(t)
		return name == w.name && len(grants) == 1 && grants[0].State == auctionGrantStateClosing
	})
	w.waitTo(t, w.endBound()-1)
	var ended error
	w.grants.settleFn = func(ctx context.Context, _ trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		<-ctx.Done()
		ended = ctx.Err()
		w.wait(t, time.Second)
		return nil, ended
	}
	if err := w.pass(t, w.service); !errors.Is(err, errHardEnd) || !errors.Is(ended, context.Canceled) {
		t.Fatalf("the pass ended with %v, and the call with %v", err, ended)
	}
	numbers := bookNumbers(3)
	_, aj := w.loaded(t, w.service)
	if want := []auctionJobGrant{{ID: "grant-1", State: auctionGrantStateClosing, Settle: &numbers}}; !reflect.DeepEqual(aj.Grants, want) || aj.LeaseOwner != "" || aj.NextAttemptAt != w.endBound()+45 {
		t.Fatalf("the record lists %+v, owner %q, next attempt %d s after the hard end", aj.Grants, aj.LeaseOwner, aj.NextAttemptAt-w.endBound())
	}
	if len(b.settled()) != 0 {
		t.Fatalf("settled for %+v", b.settled())
	}
}

// An item starts while the nine minutes that it can take are left before the
// hard end, and no grant is claimed any more when they are not. An item that
// takes its time keeps the next one from starting, and what ran is settled.
func TestSealedPoolLastStart(t *testing.T) {
	for name, c := range map[string]struct {
		left     time.Duration
		itemTime time.Duration
		claims   int
		filled   int
	}{
		"nine minutes":                      {9 * time.Minute, 0, 1, 3},
		"a second less":                     {9*time.Minute - time.Second, 0, 0, 0},
		"nine minutes for the first item":   {9 * time.Minute, time.Second, 1, 1},
		"nine minutes for the second item":  {9*time.Minute + time.Second, time.Second, 1, 2},
		"a second less for the second item": {9*time.Minute + time.Second, 2 * time.Second, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t)
			b.match()
			w.waitTo(t, w.endBound()-int64(c.left/time.Second))
			w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				defer w.wait(t, c.itemTime)
				return b.run(ctx, owner, endpoint, body, key, grant)
			}
			asked := w.asked()
			w.look(t.Context(), w.service)
			if n := asked()["claim"]; n != c.claims || len(b.runs) != c.filled {
				t.Fatalf("%d claims, runs %v", n, b.runs)
			}
			w.waitTo(t, max(w.custody(), w.endBound()+45))
			w.drive(t, w.service)
			b.requireEnd(t)
			if b.filled != c.filled || len(b.settled()) != c.claims {
				t.Fatalf("%d items filled, settled for %+v", b.filled, b.settled())
			}
		})
	}
}

// What waits to go out when the worker's right to it ends does not go out: not
// the next request to a provider, no signature, no write and no settlement.
func TestSealedPoolNothingGoesOutAfterAnEnd(t *testing.T) {
	// The hook of each wait is the last thing that happens before the send.
	waits := map[string]func(w *sealedPoolWork, b *sealedPoolBook, end func()){
		"a request": func(w *sealedPoolWork, b *sealedPoolBook, end func()) {
			w.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				end()
				if sendcheck.Check(ctx) == nil {
					b.runs[-1]++
				}
				return http.StatusBadGateway, "", nil, trustedrouter.AuctionGrantOutcome{Authorized: true, Failed: true, ProviderAttempts: 1, ProviderFailed: true}, nil
			}
		},
		"a signature": func(w *sealedPoolWork, b *sealedPoolBook, end func()) {
			w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				defer func() {
					end()
					w.signs.setAfterSign(func([]byte) { b.runs[-1]++ })
				}()
				return b.run(ctx, owner, endpoint, body, key, grant)
			}
		},
		"a write": func(w *sealedPoolWork, b *sealedPoolBook, end func()) {
			w.signs.setAfterSign(func([]byte) {
				end()
				w.hooks.setBeforePut(func(name string) error {
					if strings.HasPrefix(name, w.answers()) {
						b.runs[-1]++
					}
					return nil
				})
			})
		},
		"a settlement": func(w *sealedPoolWork, b *sealedPoolBook, end func()) {
			w.hooks.setAfterPut(func(name string) error {
				if grants := w.grantsNow(b.t); name == w.name && len(grants) == 1 && grants[0].State == auctionGrantStateClosing {
					end()
					w.grants.mu.Lock()
					defer w.grants.mu.Unlock()
					w.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
						b.runs[-1]++
						return nil, errors.New("no answer")
					}
				}
				return nil
			})
		},
	}
	ends := map[string]func(t *testing.T, w *sealedPoolWork){
		"the lease is over":     func(_ *testing.T, w *sealedPoolWork) { w.serviceClock.advance(leasePast) },
		"the permission is out": func(_ *testing.T, w *sealedPoolWork) { w.clocks.advance(31 * time.Minute) },
		"the hard end comes":    func(t *testing.T, w *sealedPoolWork) { w.waitTo(t, w.endBound()) },
	}
	for what, wait := range waits {
		for name, end := range ends {
			t.Run(what+", "+name, func(t *testing.T) {
				w, b := runningSealedPool(t)
				// A grant that the book matched before the deadline and that
				// is claimed long after it.
				b.match()
				left := 45 * time.Minute
				if name == "the hard end comes" {
					left = 10 * time.Minute
				}
				w.waitTo(t, w.endBound()-int64(left/time.Second))
				done := false
				wait(w, b, func() {
					if !done {
						done = true
						end(t, w)
					}
				})
				w.look(t.Context(), w.service)
				if !done {
					t.Fatal("the pass did not get there")
				}
				if b.runs[-1] != 0 {
					t.Fatalf("%s went out after %s", what, name)
				}
				if n := len(w.overloads()); n != 0 {
					t.Fatalf("%d overload reports", n)
				}
				w.hooks.clearHooks()
				w.signs.setAfterSign(nil)
				w.executor.fn, w.grants.settleFn = b.run, b.answerSettle
				delete(b.runs, -1)
				w.waitTo(t, max(w.custody(), w.endBound()+45))
				w.serviceClock.advance(leasePast)
				w.drive(t, w.worker(t, "worker-b"))
			})
		}
	}
}

// A gateway that stops at any step of the end of an order, or that another one
// takes over there, leaves a job that the other one finishes: with an answer
// for each item that was charged, and the error answer for the others. A grant
// that was claimed and that the gateway never listed is not run by anybody, and
// the job waits until the book has taken it back.
func TestSealedPoolEndAfterAStop(t *testing.T) {
	stopAtEveryStep(t, 2, func(t *testing.T) *sealedPoolWork {
		w, b := runningSealedPool(t, 1)
		b.match()
		b.expires = b.expires.Add(time.Hour)
		w.waitTo(t, w.deadline())
		return w
	}, func(t *testing.T, w *sealedPoolWork) {
		w.book.requireEnd(t)
		if w.book.ended != "canceled" {
			t.Fatalf("the order is %q", w.book.ended)
		}
	})
}

// The hard end stops a pass at whatever step it is. What was on its way then
// still counts when it lands, the lease is let go, and nothing else is done.
// Later any worker finishes the job from what is stored, without the book: with
// the answers that the record names, the cost that the book had confirmed in
// it, and each other grant with the numbers that it is to be settled for.
func TestSealedPoolHardEndAtEveryStep(t *testing.T) {
	var want sealedPoolEnd
	var asked func() map[string]int
	var before int64
	atEveryStep(t, []string{isCutOff}, 2, func(t *testing.T) *sealedPoolWork {
		w, b := runningSealedPool(t, 1, 2)
		b.match()
		b.match()
		w.waitTo(t, w.endBound()-600)
		before = w.generation(w.name)
		return w
	}, func(t *testing.T, w *sealedPoolWork, after []string) {
		released := 0
		for _, step := range after {
			if step == "put "+w.name {
				released++
			}
			if !strings.HasPrefix(step, "get ") && (step != "put "+w.name || released > 1) {
				t.Errorf("after the hard end: %q", after)
			}
		}
		asked = w.asked()
		want = sealedPoolEnd{status: StatusCompleted, codes: make([]string, 3), prompt: 3 * bookInputTokens, completion: 3 * bookOutputTokens, cost: w.book.charged}
		if _, ok := w.store.object(w.name); !ok {
			return
		}
		_, aj := w.loaded(t, w.service)
		if claimed := w.generation(w.name) != before; aj.LeaseOwner != "" || claimed && aj.NextAttemptAt != w.endBound()+45 {
			t.Errorf("owner %q, next attempt %d s after the hard end", aj.LeaseOwner, aj.NextAttemptAt-w.endBound())
		}
		if aj.Ending != nil {
			// All was settled before the decision.
			return
		}
		want.cost = aj.GrantCostMicrodollars
		named := w.named()
		for index, run := range named {
			if run == "" {
				want.status, want.codes[index] = StatusExpired, sealedNotRunCode
				want.prompt -= bookInputTokens
				want.completion -= bookOutputTokens
			}
		}
		for _, grant := range aj.Grants {
			numbers := grant.Settle
			if numbers == nil {
				of := map[string][]string{"grant-1": named[:1], "grant-2": named[1:]}[grant.ID]
				counted := bookNumbers(len(slices.DeleteFunc(slices.Clone(of), func(run string) bool { return run == "" })))
				numbers = &counted
			}
			want.unresolved = append(want.unresolved, auctionJobGrant{ID: grant.ID, State: auctionGrantStateUnresolved, Settle: numbers})
		}
	}, func(t *testing.T, w *sealedPoolWork) {
		if w.custody() < w.endBound() {
			// The gateway was done before the step came.
			w.book.requireEnd(t)
			return
		}
		if got := asked(); len(got) != 0 {
			t.Fatalf("after the hard end the book was asked %v", got)
		}
		w.requireFinished(t, want)
	})
}

// A sealed Pool job whose key is lost is given up like any other. The search
// for such jobs finds it by its record, and its order is cancelled by the job's
// name for the owner that the marker gives, without the job's lease and also
// after its hard end. Once the marker is there no worker does anything for the
// job.
func TestSealedPoolJobWithoutItsKey(t *testing.T) {
	t.Run("the search gives it up", func(t *testing.T) {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		object, _ := w.store.object(w.name)
		f := newSearchFixture(testEpoch(4))
		f.lose(heldTestEpoch)
		putObject(t, f.store, w.name, object.data)
		f.jobs.run(t.Context())
		look, err := lookForMarker(t.Context(), f.store, w.id)
		if err != nil || look.state != markerClosed || look.marker.Epoch != heldTestEpoch ||
			look.marker.Owner != w.pool.OwnerLookupHash || look.marker.Released != format3.ReleasedAll {
			t.Fatalf("the marker is %+v, %v", look, err)
		}
		if want := []string{w.pool.OrderID + "|" + w.pool.OwnerLookupHash}; !slices.Equal(f.releaser.pool, want) || len(f.releaser.native) != 0 {
			t.Fatalf("released %q and %q, want %q", f.releaser.pool, f.releaser.native, want)
		}
	})
	t.Run("after its hard end", func(t *testing.T) {
		w := newSealedPoolWork(t, sealedPoolRegistered)
		w.waitTo(t, w.endBound()+3600)
		look, _, err := writeMarker(t.Context(), w.store, format3.Marker{
			BatchID: w.id, Epoch: heldTestEpoch, Owner: w.pool.OwnerLookupHash, Phase: format3.PhaseMarked, At: w.custody(),
		})
		if err != nil {
			t.Fatal(err)
		}
		closed, err := w.service.storage.giving.takeUp(t.Context(), look)
		if err != nil || closed.state != markerClosed || closed.marker.Released != format3.ReleasedAll {
			t.Fatalf("the marker is %+v, %v", closed, err)
		}
		if want := []trustedrouter.AuctionOrderCancelRequest{{OrderID: w.pool.OrderID, APIKeyLookupHash: w.pool.OwnerLookupHash}}; !reflect.DeepEqual(w.orders.cancelReqs, want) {
			t.Fatalf("cancelled %+v", w.orders.cancelReqs)
		}
		record, puts := w.generation(w.name), len(w.puts())
		w.look(t.Context(), w.service)
		if after := w.puts(); len(after) != puts || w.generation(w.name) != record {
			t.Fatalf("written for a job with a marker: %q", after[puts:])
		}
	})
}
