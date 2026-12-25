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
	"sync"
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
		// That pass cancels the order, once its grant is settled. Left alone,
		// the book would go on with it.
		w, b := runningSealedPool(t, 1)
		b.expires = b.expires.Add(time.Hour)
		calls := w.calls()
		w.waitTo(t, w.deadline()-5)
		w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			w.wait(t, 5*time.Second)
			return b.run(ctx, owner, endpoint, body, key, grant)
		}
		if _, passed := w.look(t.Context(), w.service); !passed {
			t.Fatal("no pass was made")
		}
		if got, want := calls(), []string{"claim", "renew", "settle", "cancel", "claim", "status"}; !slices.Equal(got, want) {
			t.Fatalf("the book was asked %q, want %q", got, want)
		}
		b.requireEnd(t)
		if b.filled != 1 || b.ended != "canceled" {
			t.Fatalf("%d items filled, the order is %q", b.filled, b.ended)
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

// calls has every call of the book for the job's order and its grants written
// down, in order, from now on. A later test double of one of them is not seen.
func (w *sealedPoolWork) calls() func() []string {
	var mu sync.Mutex
	var calls []string
	note := func(call string) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, call)
	}
	status, cancel, claim, renew, settle := w.orders.statusFn, w.orders.cancelFn, w.grants.claimFn, w.grants.renewFn, w.grants.settleFn
	w.orders.statusFn = func(ctx context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		note("status")
		return status(ctx, req)
	}
	w.orders.cancelFn = func(ctx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
		note("cancel")
		return cancel(ctx, req)
	}
	w.grants.claimFn = func(ctx context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		note("claim")
		return claim(ctx, req)
	}
	w.grants.renewFn = func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		note("renew")
		return renew(ctx, req)
	}
	w.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		note("settle")
		return settle(ctx, req)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := calls
		calls = nil
		return out
	}
}

// While a settlement stays undecided no pass gets any further than that. The
// order is cancelled all the same: a pass that begins at the job's deadline or
// later asks for that before it asks the book for anything else, and once.
// What comes of it holds nothing up.
func TestSealedPoolCancelsBeforeItGoesOn(t *testing.T) {
	for name, c := range map[string]struct {
		grant   int
		refusal error
		// last are the calls of the pass in which the settlement is decided.
		last []string
	}{
		"some items are open":             {1, nil, []string{"cancel", "settle", "claim", "status"}},
		"every item is answered":          {3, nil, []string{"cancel", "settle"}},
		"the cancellation is refused":     {1, bookRefusal(http.StatusNotFound, "invalid_api_key"), []string{"cancel", "settle", "claim"}},
		"it is refused, and all answered": {3, bookRefusal(http.StatusNotFound, "invalid_api_key"), []string{"cancel", "settle", "cancel"}},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t, c.grant)
			// Left alone, the book would go on with the order.
			b.expires = b.expires.Add(2 * time.Hour)
			var undecided error = bookRefusal(http.StatusServiceUnavailable, "pool_unavailable")
			w.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				if undecided != nil {
					return nil, undecided
				}
				return b.answerSettle(ctx, req)
			}
			if c.refusal != nil {
				w.orders.cancelFn = func(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
					return nil, c.refusal
				}
			}
			calls := w.calls()
			b.match()
			w.waitTo(t, w.deadline()-60)
			for _, want := range [][]string{{"claim", "renew", "settle", "renew"}, {"cancel", "settle", "renew"}, {"cancel", "settle", "renew"}, c.last} {
				if want[len(want)-1] != "renew" {
					undecided = nil
				}
				stored, aj := w.loaded(t, w.service)
				if want[0] == "cancel" && !w.service.sealedPoolJobDue(aj) {
					t.Fatal("the job is not due")
				}
				w.service.runSealedPoolJob(t.Context(), stored, aj)
				if got := calls(); !slices.Equal(got, want) {
					t.Fatalf("the book was asked %q, want %q", got, want)
				}
				if b.ended != "" != (c.refusal == nil && want[0] == "cancel") {
					t.Fatalf("the order is %q", b.ended)
				}
				w.wait(t, time.Minute)
			}
			if want := map[string]auctionGrantSettleNumbers{"grant-1": bookNumbers(c.grant)}; !reflect.DeepEqual(b.settled(), want) {
				t.Fatalf("settled for %+v, want %+v", b.settled(), want)
			}
			if _, open := w.store.object(w.name); open {
				// The book never said what became of the order.
				w.waitTo(t, w.endBound()+45)
				w.look(t.Context(), w.service)
			}
			b.requireEnd(t)
		})
	}
}

// The deadline comes while a pass is under way, and then the pass breaks off,
// wherever it is by then. It asks for the cancellation before it lets the job go,
// as long as it holds the job. Why it broke off, and when the next pass comes,
// stays the same whatever the book says to that.
func TestSealedPoolCancelsWhenAPassBreaksOff(t *testing.T) {
	undecided := bookRefusal(http.StatusServiceUnavailable, "pool_unavailable")
	settlement := func(takes time.Duration) func(*testing.T, *sealedPoolWork, context.CancelFunc) {
		return func(t *testing.T, w *sealedPoolWork, _ context.CancelFunc) {
			w.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				w.wait(t, takes)
				return nil, undecided
			}
		}
	}
	claim := func(t *testing.T, w *sealedPoolWork, _ context.CancelFunc) {
		w.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			w.wait(t, 2*time.Second)
			return nil, errors.New("no answer")
		}
	}
	for name, c := range map[string]struct {
		// breakOff has the gateway's pass break off, or stops the gateway.
		breakOff func(*testing.T, *sealedPoolWork, context.CancelFunc)
		refused  bool
		calls    []string
		// at is when the pass is over, in seconds after the deadline, and reason
		// is what the line about a failed pass says.
		at     int64
		reason string
		// taken says that the worker does not hold the job any more by then.
		taken bool
	}{
		"a settlement is not decided": {breakOff: settlement(2 * time.Second), calls: []string{"claim", "renew", "settle", "renew", "cancel"}, at: 1},
		"a claim has no answer":       {breakOff: claim, calls: []string{"claim", "cancel"}, at: 1, reason: "pool"},
		"nor has the cancellation":    {breakOff: claim, refused: true, calls: []string{"claim", "cancel"}, at: 1, reason: "pool"},
		"the summary cannot be read": {breakOff: func(t *testing.T, w *sealedPoolWork, _ context.CancelFunc) {
			w.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if name != w.summaryName() {
					return nil
				}
				w.wait(t, 2*time.Second)
				return errors.New("503")
			})
		}, calls: []string{"cancel"}, at: 1, reason: "storage"},
		"the record is not written": {breakOff: func(t *testing.T, w *sealedPoolWork, _ context.CancelFunc) {
			answered, failed := false, 0
			w.hooks.setBeforePut(func(name string) error {
				switch {
				case strings.HasPrefix(name, w.answers()) && !answered:
					answered = true
					w.wait(t, 2*time.Second)
				case name == w.name && answered && failed <= auctionWriteRepeats:
					failed++
					return errors.New("503")
				}
				return nil
			})
		}, calls: []string{"claim", "renew", "cancel"}, at: 1, reason: "storage"},
		"the deadline comes at its end":    {breakOff: settlement(time.Second), calls: []string{"claim", "renew", "settle", "renew", "cancel"}},
		"the deadline comes only after it": {breakOff: settlement(0), calls: []string{"claim", "renew", "settle", "renew"}, at: -1},
		"the gateway stops": {breakOff: func(t *testing.T, w *sealedPoolWork, stop context.CancelFunc) {
			w.grants.claimFn = func(ctx context.Context, _ trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				w.wait(t, 2*time.Second)
				stop()
				return nil, ctx.Err()
			}
		}, calls: []string{"claim"}, at: 1, taken: true},
		"the job is another worker's": {breakOff: func(t *testing.T, w *sealedPoolWork, _ context.CancelFunc) {
			w.grants.settleFn = func(ctx context.Context, _ trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				w.wait(t, 2*time.Second)
				storageFrom(ctx).publishLoss()
				return nil, undecided
			}
		}, calls: []string{"claim", "renew", "settle"}, at: 1, reason: "lease_lost", taken: true},
	} {
		t.Run(name, func(t *testing.T) {
			w, b := runningSealedPool(t)
			// Left alone, the book would go on with the order.
			b.expires = b.expires.Add(time.Hour)
			b.match()
			w.waitTo(t, w.deadline()-1)
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			c.breakOff(t, w, stop)
			w.orders.cancelFn = func(ctx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
				if err := ctx.Err(); err != nil {
					t.Errorf("the request goes out in a context that has ended: %v", err)
				}
				if c.refused {
					return nil, errors.New("no answer")
				}
				return b.answerCancel(ctx, req)
			}
			calls := w.calls()
			w.look(ctx, w.service)
			if got := calls(); !slices.Equal(got, c.calls) || w.custody() != w.deadline()+c.at {
				t.Fatalf("the book was asked %q, want %q; %d s after the deadline", got, c.calls, w.custody()-w.deadline())
			}
			var failed []string
			if c.reason != "" {
				failed = []string{fmt.Sprintf("batch.sealed_run_failed id=%q reason=%s", w.id, c.reason)}
			}
			if lines := w.logged("batch.sealed_run_failed"); !slices.Equal(lines, failed) {
				t.Fatalf("logged %q, want %q", lines, failed)
			}
			if _, aj := w.loaded(t, w.service); (aj.LeaseOwner == "") == c.taken || !c.taken && aj.NextAttemptAt != w.deadline()+c.at+30 {
				t.Fatalf("owner %q, next attempt %d s after the deadline", aj.LeaseOwner, aj.NextAttemptAt-w.deadline())
			}
			if asked := slices.Contains(c.calls, "cancel"); (b.ended == "canceled") != (asked && !c.refused) {
				t.Fatalf("the order is %q", b.ended)
			}
			w.wait(t, 3*time.Minute)
			w.finishElsewhere(t)
			b.requireEnd(t)
		})
	}
}

// Here the deadline comes while the gateway looks for the job's summary, before
// it has asked the book for anything, and the store does not answer. The book
// would keep the order for 45 seconds more, and match the rest of it before the
// next pass. The cancellation takes five seconds, and the next pass still comes
// half a minute after the read that failed.
func TestSealedPoolCancelsBeforeItComesToItsWork(t *testing.T) {
	w, b := runningSealedPool(t, 1)
	b.expires = b.expires.Add(45 * time.Second)
	b.match()
	w.waitTo(t, w.deadline()-1)
	unread := errors.New("503")
	w.hooks.setBeforeGet(func(_ context.Context, name string) error {
		if name != w.summaryName() {
			return nil
		}
		w.wait(t, 2*time.Second)
		return unread
	})
	w.orders.cancelFn = func(ctx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
		if _, aj := w.loaded(t, w.service); aj.LeaseOwner == "" {
			t.Error("the job was let go before the cancellation")
		}
		w.wait(t, 5*time.Second)
		return b.answerCancel(ctx, req)
	}
	calls := w.calls()
	if err := w.pass(t, w.service); !errors.Is(err, unread) {
		t.Fatalf("the pass ended with %v", err)
	}
	if got := calls(); !slices.Equal(got, []string{"cancel"}) {
		t.Fatalf("the book was asked %q", got)
	}
	if _, aj := w.loaded(t, w.service); aj.LeaseOwner != "" || aj.NextAttemptAt != w.deadline()+31 {
		t.Fatalf("owner %q, next attempt %d s after the deadline", aj.LeaseOwner, aj.NextAttemptAt-w.deadline())
	}
	if id := b.offer(bookProvider, bookModel, 0); id != "" {
		t.Fatalf("the book matched %s after the deadline", id)
	}
	w.waitTo(t, w.deadline()+31)
	w.finishElsewhere(t)
	if want := map[string]auctionGrantSettleNumbers{"grant-1": bookNumbers(1)}; !reflect.DeepEqual(b.settled(), want) {
		t.Fatalf("settled for %+v, want %+v", b.settled(), want)
	}
	b.requireEnd(t)
}

// What counts is the record as it is when the pass breaks off. Here the order was
// registered in the same pass, a second before the deadline.
func TestSealedPoolCancelsAnOrderOfTheSamePass(t *testing.T) {
	w := newSealedPoolWork(t, sealedPoolLasting(60, "60s"))
	b := w.openBook(t)
	w.waitTo(t, w.deadline()-1)
	w.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		w.wait(t, 2*time.Second)
		return nil, errors.New("no answer")
	}
	calls := w.calls()
	if err := w.pass(t, w.service); err == nil {
		t.Fatal("the pass did not break off")
	}
	if got := calls(); !slices.Equal(got, []string{"claim", "cancel"}) || len(w.registerRequests()) != 1 {
		t.Fatalf("the book was asked %q after %d registrations", got, len(w.registerRequests()))
	}
	if _, aj := w.loaded(t, w.service); aj.State != auctionStateRegistered || aj.NextAttemptAt != w.deadline()+31 {
		t.Fatalf("state %q, next attempt %d s after the deadline", aj.State, aj.NextAttemptAt-w.deadline())
	}
	w.wait(t, time.Minute)
	w.finishElsewhere(t)
	b.requireEnd(t)
}

// A pass that breaks off after the deadline asks for no cancellation when the
// record does not say that an order stands, when it has asked already, and when
// it is there only to finish the job.
func TestSealedPoolCancelsNothingElse(t *testing.T) {
	for name, c := range map[string]struct {
		// job is a job after its deadline, with the gateway that takes it.
		job   func(*testing.T) (*sealedPoolWork, *Service)
		calls []string
	}{
		"the job is ending": {job: func(t *testing.T) (*sealedPoolWork, *Service) {
			w, _ := runningSealedPool(t)
			w.lookUntil(t, w.service, func(name string) bool {
				if name != w.name {
					return false
				}
				_, aj := w.loaded(t, w.service)
				return aj.Ending != nil
			})
			w.waitTo(t, w.deadline()+1)
			return w, w.service
		}},
		"its hard end is 45 seconds past": {job: func(t *testing.T) (*sealedPoolWork, *Service) {
			w, _ := runningSealedPool(t)
			w.waitTo(t, w.endBound()+45)
			return w, w.service
		}},
		"the pass asked when it began": {job: func(t *testing.T) (*sealedPoolWork, *Service) {
			w, _ := runningSealedPool(t)
			w.waitTo(t, w.deadline()+1)
			w.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				return nil, errors.New("no answer")
			}
			return w, w.service
		}, calls: []string{"cancel", "claim"}},
		"its registration had no answer": {job: func(t *testing.T) (*sealedPoolWork, *Service) {
			w := newSealedPoolWork(t, nil)
			w.openBook(t)
			place := w.orders.registerFn
			w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				_, _ = place(ctx, req)
				return nil, errors.New("no answer")
			}
			w.look(t.Context(), w.service)
			w.waitTo(t, w.deadline()+1)
			return w, w.service
		}},
		"the gateway has no clients for the Pool": {job: func(t *testing.T) (*sealedPoolWork, *Service) {
			w, _ := runningSealedPool(t)
			w.waitTo(t, w.deadline()+1)
			return w, w.workerOn(t, "worker-b", w.hooks, false)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			w, svc := c.job(t)
			if c.calls == nil {
				w.hooks.setBeforeGet(func(_ context.Context, name string) error {
					if name == w.summaryName() {
						return errors.New("503")
					}
					return nil
				})
			}
			calls, at := w.calls(), w.custody()
			if err := w.pass(t, svc); err == nil {
				t.Fatal("the pass did not break off")
			}
			if got := calls(); !slices.Equal(got, c.calls) {
				t.Fatalf("the book was asked %q, want %q", got, c.calls)
			}
			if _, aj := w.loaded(t, w.service); aj.LeaseOwner != "" || aj.NextAttemptAt != at+30 {
				t.Fatalf("owner %q, next attempt after %d s", aj.LeaseOwner, aj.NextAttemptAt-at)
			}
			w.wait(t, time.Minute)
			w.finishElsewhere(t)
			w.book.requireEnd(t)
		})
	}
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
			// An item that did not start has not ended, and a pass that comes
			// too late for one has not failed.
			if ended, failed := w.logged("batch.item_end"), w.logged("batch.sealed_run_failed"); len(ended) != c.filled || len(failed) != 0 {
				t.Fatalf("logged %q and %q", ended, failed)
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

// The hard end is a time on the custody clock and on the running clock, and a
// send goes out while neither has come to it. Here a send waits until the
// running clock alone is there. The custody clock has time left, and the
// permission, the clearance, the job's lease and the grant's claim are good. A
// second earlier the same send goes out.
func TestSealedPoolHardEndOnTheRunningClock(t *testing.T) {
	for what, left := range map[string]time.Duration{
		"a first renewal": 10 * time.Minute, "a request": 9*time.Minute + 20*time.Second, "a settlement": 10 * time.Minute,
	} {
		for early, sent := range map[time.Duration]bool{0: false, time.Second: true} {
			t.Run(fmt.Sprintf("%s, %s before it", what, early), func(t *testing.T) {
				w, b := runningSealedPool(t)
				w.service.lease = time.Hour
				b.match()
				w.waitTo(t, w.endBound()-int64(left/time.Second))
				waited := false
				wait := func(ctx context.Context) error {
					if waited {
						return sendcheck.Check(ctx)
					}
					waited = true
					op := storageFrom(ctx)
					for rest := left - early; rest > 0; rest -= time.Minute {
						w.clocks.advanceRunning(min(rest, time.Minute))
						if err := op.clear.lookUnder(t.Context(), op.checkLease); err != nil {
							t.Error(err)
						}
					}
					if err := op.checkLease(); err != nil || w.custody() >= w.endBound() {
						t.Errorf("the lease: %v; %d s are left on the custody clock", err, w.endBound()-w.custody())
					}
					// The reason says that the permission and the clearance,
					// which are asked first, were good.
					err := sendcheck.Check(ctx)
					if sent != (err == nil) || err != nil && !errors.Is(err, errHardEnd) {
						t.Errorf("the check says %v", err)
					}
					return err
				}
				switch what {
				case "a first renewal":
					w.grants.renewFn = func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
						if err := wait(ctx); err != nil {
							return nil, err
						}
						return b.answerRenew(ctx, req)
					}
				case "a request":
					w.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
						if err := wait(ctx); err != nil {
							return 0, "", nil, trustedrouter.AuctionGrantOutcome{Authorized: true}, err
						}
						return b.run(ctx, owner, endpoint, body, key, grant)
					}
				case "a settlement":
					w.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
						if err := wait(ctx); err != nil {
							return nil, err
						}
						return b.answerSettle(ctx, req)
					}
				}
				w.look(t.Context(), w.service)
				if !waited {
					t.Fatal("the pass did not get there")
				}
				if ran := len(b.runs) > 0; ran != (sent || what == "a settlement") || len(b.settled()) > 0 != sent {
					t.Fatalf("the items ran %v times; settled for %+v", b.runs, b.settled())
				}
				if !sent {
					w.grants.renewFn, w.executor.fn, w.grants.settleFn = b.answerRenew, b.run, b.answerSettle
					w.waitTo(t, w.endBound()+45)
					w.serviceClock.advance(time.Hour)
					w.drive(t, w.worker(t, "worker-b"))
				}
				if _, ok := w.store.object(w.summaryName()); !ok {
					t.Fatal("the job is not finished")
				}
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
