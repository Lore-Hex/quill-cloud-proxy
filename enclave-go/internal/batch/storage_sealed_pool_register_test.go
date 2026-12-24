package batch

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type orderAnswer = func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error)

func refusedBy(status int, errType string) orderAnswer {
	return func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		return nil, &trustedrouter.ControlPlaneError{StatusCode: status, Type: errType}
	}
}

// registerRequests are the registrations that the book was sent.
func (w *sealedPoolWork) registerRequests() []trustedrouter.AuctionOrderRegisterRequest {
	w.orders.mu.Lock()
	defer w.orders.mu.Unlock()
	return append([]trustedrouter.AuctionOrderRegisterRequest(nil), w.orders.registerReqs...)
}

// The worker registers what the manifest and the input say, and an answer that
// placed the order makes the job a registered one: with the order's deadline,
// its hold and its workspace. An order that has ended has no life left.
func TestSealedPoolRegistersItsOrder(t *testing.T) {
	for status, ended := range map[string]bool{"new": false, "partially_filled": false, "filled": false, "canceled": true, "expired": true} {
		t.Run(status, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			w.orders.registerFn = w.placed(status, nil)
			w.wait(t, time.Minute)
			pass, ctx := w.begin(t, w.service)
			if err := pass.register(ctx); err != nil {
				t.Fatal(err)
			}
			requests := w.registerRequests()
			want := trustedrouter.AuctionOrderRegisterRequest{
				OrderID: w.pool.OrderID, BatchID: w.id, APIKeyLookupHash: trustedrouter.LookupHash("owner"), Grade: "efficient",
				LimitBPS: 5000, LifetimeSeconds: 3 * sealedPoolTestDay, OnDeadline: auctionOnDeadlineCancel, Requests: pass.input.Bounds,
			}
			if len(requests) != 1 || !reflect.DeepEqual(requests[0], want) || len(want.Requests) != 3 || want.Requests[0][1] != 16 {
				t.Fatalf("sent %+v, want %+v", requests, want)
			}
			_, aj := w.loaded(t, w.service)
			deadline := w.pool.CreatedAt + 3*sealedPoolTestDay
			if ended {
				deadline = w.custody()
			}
			if aj.State != auctionStateRegistered || aj.Status != StatusInProgress || aj.ExpiresAt != deadline || aj.HoldMicrodollars != 1234 ||
				aj.CeilingPrice != 40 || aj.WorkspaceID != "workspace-test" || aj.Ending != nil || aj.publicBatch().Status != StatusInProgress {
				t.Fatalf("record = %+v", aj)
			}
			if lines := w.logged("batch.auction_registered"); len(lines) != 1 || !strings.Contains(lines[0], w.id) || !strings.Contains(lines[0], status) {
				t.Fatalf("logged %q", lines)
			}
		})
	}
}

// The book can take an order and still be placing it when it answers. The pass
// then asks for the order until that is over, and what it is told of this order
// makes the job a registered one in the same pass, also when the order has ended
// by then.
func TestSealedPoolRegistersAnOrderThatWasBeingPlaced(t *testing.T) {
	for status, ended := range map[string]bool{"new": false, "expired": true} {
		t.Run(status, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			w.orders.registerFn = w.placed("pending_new", func(r *trustedrouter.AuctionOrderRegisterResult) { r.HoldMicrodollars = 0 })
			w.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				answer := &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "pending_new"}
				if len(w.orders.statusReqs) > 1 {
					answer.Status, answer.HoldMicrodollars = status, 1234
					answer.ExpiresAt = time.Unix(w.deadline()-60, 0).UTC().Format(time.RFC3339)
				}
				return answer, nil
			}
			w.wait(t, time.Minute)
			pass, ctx := w.begin(t, w.service)
			if err := pass.register(ctx); err != nil {
				t.Fatal(err)
			}
			want := trustedrouter.AuctionOrderStatusRequest{OrderID: w.pool.OrderID, APIKeyLookupHash: trustedrouter.LookupHash("owner")}
			if got := w.orders.statusReqs; len(w.registerRequests()) != 1 || !slices.Equal(got, []trustedrouter.AuctionOrderStatusRequest{want, want}) {
				t.Fatalf("%d registrations, and asked for %+v", len(w.registerRequests()), got)
			}
			deadline := w.deadline() - 60
			if ended {
				deadline = w.custody()
			}
			_, aj := w.loaded(t, w.service)
			if aj.State != auctionStateRegistered || aj.Status != StatusInProgress || aj.ExpiresAt != deadline || aj.HoldMicrodollars != 1234 ||
				aj.WorkspaceID != "workspace-test" || aj.Ending != nil {
				t.Fatalf("record = %+v", aj)
			}
		})
	}
}

// An answer that does not place the order and does not refuse it for certain,
// or that cannot be used, changes nothing. The job is tried again after the
// usual delay, with the same request.
func TestSealedPoolRegistersAgain(t *testing.T) {
	statusOf := func(status string, change func(*trustedrouter.AuctionOrderStatusResult)) func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			res := &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: status}
			if change != nil {
				change(res)
			}
			return res, nil
		}
	}
	type result = trustedrouter.AuctionOrderRegisterResult
	refuses := func(status int, errType string) func(*sealedPoolWork) orderAnswer {
		return func(*sealedPoolWork) orderAnswer { return refusedBy(status, errType) }
	}
	placed := func(status string, change func(*result)) func(*sealedPoolWork) orderAnswer {
		return func(w *sealedPoolWork) orderAnswer { return w.placed(status, change) }
	}
	for name, c := range map[string]struct {
		answer func(w *sealedPoolWork) orderAnswer
		status func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error)
	}{
		"no answer": {answer: func(*sealedPoolWork) orderAnswer {
			return func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*result, error) {
				return nil, errors.New("connection reset")
			}
		}},
		"nothing in it": {answer: func(*sealedPoolWork) orderAnswer {
			return func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*result, error) { return nil, nil }
		}},
		"429":                  {answer: refuses(429, "rate_limited")},
		"429 without a type":   {answer: refuses(429, "")},
		"503":                  {answer: refuses(503, "pool_unavailable")},
		"503 without a type":   {answer: refuses(503, "")},
		"500":                  {answer: refuses(500, "")},
		"400 without a type":   {answer: refuses(400, "")},
		"a route not there":    {answer: refuses(404, "")},
		"another order":        {answer: placed("new", func(r *result) { r.OrderID = "other" })},
		"another's rejection":  {answer: placed("rejected", func(r *result) { r.OrderID = "other" })},
		"no expiry":            {answer: placed("new", func(r *result) { r.ExpiresAt = "" })},
		"an expiry of no form": {answer: placed("new", func(r *result) { r.ExpiresAt = "tomorrow" })},
		"no workspace":         {answer: placed("new", func(r *result) { r.WorkspaceID = "" })},
		"a ceiling below zero": {answer: placed("new", func(r *result) { r.CeilingPrice = -1 })},
		"a hold below zero":    {answer: placed("new", func(r *result) { r.HoldMicrodollars = -1 })},
		"a hold above 2^53":    {answer: placed("new", func(r *result) { r.HoldMicrodollars = 1<<53 + 1 })},
		"an unknown status":    {answer: placed("paused", nil)},
		"still being placed":   {answer: placed("pending_new", nil), status: statusOf("pending_new", nil)},
		"placed, then an error": {answer: placed("pending_new", nil), status: func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return nil, errors.New("no answer")
		}},
		"another's status": {answer: placed("pending_new", nil),
			status: statusOf("rejected", func(r *trustedrouter.AuctionOrderStatusResult) { r.OrderID = "other" })},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			w.orders.registerFn, w.orders.statusFn = c.answer(w), c.status
			// The line of such a pass says that it was the book.
			if err := w.pass(t, w.service); err == nil || sealedPoolFailReason(err) != "pool" {
				t.Fatalf("pass = %v", err)
			}
			_, aj := w.loaded(t, w.service)
			if aj.State != auctionStateRegistering || aj.Status != StatusValidating || aj.Ending != nil || aj.LeaseOwner != "" ||
				aj.NextAttemptAt != w.custody()+int64(defaultAuctionRetryDelay/time.Second) {
				t.Fatalf("record = %+v", aj)
			}
			if w.service.sealedPoolJobDue(aj) {
				t.Fatal("due before the delay is over")
			}

			w.wait(t, defaultAuctionRetryDelay)
			other := w.worker(t, "worker-b")
			_, aj = w.loaded(t, other)
			if !other.sealedPoolJobDue(aj) {
				t.Fatal("not due after the delay")
			}
			w.orders.registerFn = w.placed("new", nil)
			pass, ctx := w.begin(t, other)
			if err := pass.register(ctx); err != nil {
				t.Fatal(err)
			}
			if _, aj = w.loaded(t, other); aj.State != auctionStateRegistered {
				t.Fatalf("state = %q", aj.State)
			}
			if requests := w.registerRequests(); len(requests) != 2 || !reflect.DeepEqual(requests[0], requests[1]) {
				t.Fatalf("the two registrations are not the same: %+v", requests)
			}
		})
	}
}

// Fields at their limits are used, and a book that keeps an order for longer
// than the manifest's bound has placed it: the job's deadline is that bound.
func TestSealedPoolRegistersAtTheLimits(t *testing.T) {
	expires := func(at int64) func(*trustedrouter.AuctionOrderRegisterResult) {
		return func(r *trustedrouter.AuctionOrderRegisterResult) {
			r.ExpiresAt, r.HoldMicrodollars = time.Unix(at, 0).UTC().Format(time.RFC3339Nano), 5
		}
	}
	const bound = 1800000000 + 3*sealedPoolTestDay + 3600
	for name, c := range map[string]struct {
		change   func(*trustedrouter.AuctionOrderRegisterResult)
		deadline int64
		hold     int64
	}{
		"a hold of 2^53": {
			change:   func(r *trustedrouter.AuctionOrderRegisterResult) { r.HoldMicrodollars = 1 << 53 },
			deadline: bound - 3600, hold: 1 << 53,
		},
		"no hold, no price, no order id": {
			change: func(r *trustedrouter.AuctionOrderRegisterResult) {
				r.HoldMicrodollars, r.OrderID, r.CeilingPrice = 0, "", 0
			},
			deadline: bound - 3600,
		},
		"an expiry a second before the bound": {change: expires(bound - 1), hold: 5, deadline: bound - 1},
		"an expiry a second after the bound":  {change: expires(bound + 1), hold: 5, deadline: bound},
		"an expiry an hour after the bound":   {change: expires(bound + 3600), hold: 5, deadline: bound},
		"an expiry with half a second": {
			change:   func(r *trustedrouter.AuctionOrderRegisterResult) { r.ExpiresAt = "2099-01-01T00:00:00.5Z" },
			deadline: bound, hold: 1234,
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			if w.deadlineBound() != bound {
				t.Fatalf("the bound is %d", w.deadlineBound())
			}
			w.orders.registerFn = w.placed("new", c.change)
			pass, ctx := w.begin(t, w.service)
			if err := pass.register(ctx); err != nil {
				t.Fatal(err)
			}
			if _, aj := w.loaded(t, w.service); aj.State != auctionStateRegistered || aj.ExpiresAt != c.deadline || aj.HoldMicrodollars != c.hold {
				t.Fatalf("state %q, deadline %d, want %d, hold %d", aj.State, aj.ExpiresAt, c.deadline, aj.HoldMicrodollars)
			}
		})
	}
}

// A certain refusal ends the job with the refusal's code. Nothing else of the
// record changes, and the caller sees that the job is ending.
func TestSealedPoolRefusedOrderEndsTheJob(t *testing.T) {
	long := strings.Repeat("a", 64)
	for name, c := range map[string]struct {
		answer orderAnswer
		// placed is the answer's status when it is not a refusal, and status
		// the order's when it is asked for later.
		placed, status, code string
	}{
		"too little credit":             {placed: "rejected", code: "pool_insufficient_balance"},
		"too little credit, seen later": {placed: "pending_new", status: "rejected", code: "pool_insufficient_balance"},
		"a 404 with a type":             {answer: refusedBy(404, "api_key_not_found"), code: "api_key_not_found"},
		"a 400 with a type":             {answer: refusedBy(400, "invalid_limit"), code: "invalid_limit"},
		"a 403 without a type":          {answer: refusedBy(403, ""), code: "forbidden"},
		"a 409 with a type":             {answer: refusedBy(409, "order_conflict"), code: "order_conflict"},
		"a 422 with a type":             {answer: refusedBy(422, "order_too_large"), code: "order_too_large"},
		"a limit of the key in all":     {answer: refusedBy(403, "key_limit_exceeded"), code: "key_limit_exceeded"},
		"a limit of the key for a day":  {answer: refusedBy(429, "key_window_limit_exceeded"), code: "key_window_limit_exceeded"},
		"a code that is not one":        {answer: refusedBy(400, "See \"the\" docs\n"), code: sealedPoolRefusedCode},
		"a code with a capital":         {answer: refusedBy(400, "Bad_code"), code: sealedPoolRefusedCode},
		"a code of the greatest length": {answer: refusedBy(400, long), code: long},
		"a code that is too long":       {answer: refusedBy(400, long+"a"), code: sealedPoolRefusedCode},
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			w.orders.registerFn = c.answer
			if c.placed != "" {
				w.orders.registerFn = w.placed(c.placed, nil)
			}
			w.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: c.status}, nil
			}
			pass, ctx := w.begin(t, w.service)
			if err := pass.register(ctx); err != nil {
				t.Fatal(err)
			}
			_, aj := w.loaded(t, w.service)
			if want := (sealedPoolEnding{Status: StatusFailed, Code: c.code}); aj.Ending == nil || *aj.Ending != want {
				t.Fatalf("ending = %+v, want %+v", aj.Ending, want)
			}
			if aj.State != auctionStateRegistering || aj.Status != StatusFinalizing || aj.WorkspaceID != "" || aj.publicBatch().Status != StatusFinalizing {
				t.Fatalf("record = %+v", aj)
			}
			if lines := w.logged("batch.auction_refused"); len(lines) != 1 || !strings.Contains(lines[0], c.code) {
				t.Fatalf("logged %q", lines)
			}
		})
	}
}

// sealedPoolLasting gives a record's order another life.
func sealedPoolLasting(life int, window string) func(*auctionJob) {
	return func(aj *auctionJob) {
		aj.LifetimeSeconds, aj.ExpiresAt = life, aj.CreatedAt+int64(life)
		aj.FinishWithin, aj.CompletionWindow, aj.Pool.FinishWithin = window, window, window
		end := aj.CreatedAt + int64(life) + sealedPoolEndMarginSeconds
		aj.EndBound = &end
	}
}

// From R on no registration is sent, and no answer of the book changes the
// record: the job is ending as one that was not run. R is an hour after the
// create, or the end of an order's shorter life.
func TestSealedPoolRegistersOnlyInTime(t *testing.T) {
	notRun := sealedPoolEnding{Status: StatusExpired, Code: sealedNotRunCode}
	for window, c := range map[string]struct{ life, in int64 }{"60s": {60, 60}, "3d": {3 * sealedPoolTestDay, 3600}} {
		change := sealedPoolLasting(int(c.life), window)
		t.Run(window+", the last second", func(t *testing.T) {
			w := newSealedPoolWork(t, change)
			w.waitTo(t, w.pool.CreatedAt+c.in-1)
			pass, ctx := w.begin(t, w.service)
			if err := pass.register(ctx); err != nil {
				t.Fatal(err)
			}
			if _, aj := w.loaded(t, w.service); aj.State != auctionStateRegistered || len(w.registerRequests()) != 1 {
				t.Fatalf("state = %q after %d registrations", aj.State, len(w.registerRequests()))
			}
		})
		for _, clients := range []bool{true, false} {
			t.Run(window+", too late", func(t *testing.T) {
				w := newSealedPoolWork(t, change)
				w.waitTo(t, w.pool.CreatedAt+c.in)
				svc := w.workerOn(t, "worker-b", w.hooks, clients)
				pass, ctx := w.begin(t, svc)
				if err := pass.register(ctx); err != nil {
					t.Fatal(err)
				}
				_, aj := w.loaded(t, svc)
				if len(w.registerRequests()) != 0 || aj.State != auctionStateRegistering || aj.Ending == nil || *aj.Ending != notRun {
					t.Fatalf("%d registrations, state %q, ending %+v", len(w.registerRequests()), aj.State, aj.Ending)
				}
			})
		}
		for name, answer := range map[string]func(w *sealedPoolWork) orderAnswer{
			"a placed order":  func(w *sealedPoolWork) orderAnswer { return w.placed("new", nil) },
			"a rejection":     func(w *sealedPoolWork) orderAnswer { return w.placed("rejected", nil) },
			"a refusal":       func(*sealedPoolWork) orderAnswer { return refusedBy(404, "api_key_not_found") },
			"no answer":       func(*sealedPoolWork) orderAnswer { return refusedBy(500, "") },
			"a pending order": func(w *sealedPoolWork) orderAnswer { return w.placed("pending_new", nil) },
		} {
			t.Run(window+", "+name+" that comes too late", func(t *testing.T) {
				w := newSealedPoolWork(t, change)
				w.waitTo(t, w.pool.CreatedAt+c.in-1)
				w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
					w.clocks.advance(time.Second)
					return answer(w)(ctx, req)
				}
				pass, ctx := w.begin(t, w.service)
				if err := pass.register(ctx); err != nil {
					t.Fatal(err)
				}
				_, aj := w.loaded(t, w.service)
				if aj.State != auctionStateRegistering || aj.Ending == nil || *aj.Ending != notRun || len(w.orders.statusReqs) != 0 {
					t.Fatalf("state %q, ending %+v, %d status calls", aj.State, aj.Ending, len(w.orders.statusReqs))
				}
			})
		}
	}
}

// A gateway without the Pool's clients leaves a job alone whose order can still
// be registered.
func TestSealedPoolRegistrationNeedsClients(t *testing.T) {
	w := newSealedPoolWork(t, nil)
	alone := w.workerOn(t, "worker-b", w.hooks, false)
	if err := w.pass(t, alone); err != nil {
		t.Fatal(err)
	}
	if _, aj := w.loaded(t, alone); aj.State != auctionStateRegistering || aj.Ending != nil || aj.LeaseOwner != "" || aj.NextAttemptAt != 0 {
		t.Fatalf("record = %+v", aj)
	}
}

// A change of the record that was sent before R, and whose answer did not come,
// can land on either side of the decision at R. The store takes the first of
// the two, and nobody acts on the other.
func TestSealedPoolFirstChangeOutOfRegisteringStands(t *testing.T) {
	lost := errors.New("no answer")
	for name, c := range map[string]struct {
		status string
		stands func(aj auctionJob) bool
	}{
		"registered": {status: "new", stands: func(aj auctionJob) bool { return aj.State == auctionStateRegistered && aj.Ending == nil }},
		"refused":    {status: "rejected", stands: func(aj auctionJob) bool { return aj.Ending != nil && aj.Ending.Status == StatusFailed }},
	} {
		t.Run(name+", it had landed", func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			w.waitTo(t, w.registerBefore()-1)
			w.orders.registerFn = w.placed(c.status, nil)
			pass, ctx := w.begin(t, w.service)
			var writes atomic.Int32
			w.hooks.setAfterPut(func(string) error {
				if writes.Add(1) == 1 {
					w.clocks.advance(time.Second)
					return lost
				}
				return nil
			})
			if err := pass.register(ctx); !errors.Is(err, errLeaseLost) || !pass.lease.lost() {
				t.Fatalf("register = %v, lost %v", err, pass.lease.lost())
			}
			if err := pass.op.check(); !errors.Is(err, errLeaseLost) {
				t.Fatalf("the operation of a worker that does not know the record: %v", err)
			}
			if _, aj := w.loaded(t, w.service); !c.stands(aj) || writes.Load() != 1 {
				t.Fatalf("after %d writes: state %q, ending %+v", writes.Load(), aj.State, aj.Ending)
			}
		})
		t.Run(name+", it lands too late", func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			w.waitTo(t, w.registerBefore()-1)
			w.orders.registerFn = w.placed(c.status, nil)
			svc, front, _ := w.frontWorker(t, "worker-b")
			pass, ctx := w.begin(t, svc)
			before := w.generation(w.name)
			var tries atomic.Int32
			front.setAnswer(func(_ context.Context, request string) int {
				if request != "write "+w.name || tries.Add(1) > 1 {
					return 0
				}
				// The write is on its way, and the time comes.
				w.clocks.advance(time.Second)
				return http.StatusServiceUnavailable
			})
			if err := pass.register(ctx); err != nil {
				t.Fatal(err)
			}
			_, aj := w.loaded(t, svc)
			if aj.Ending == nil || *aj.Ending != (sealedPoolEnding{Status: StatusExpired, Code: sealedNotRunCode}) || tries.Load() != 2 {
				t.Fatalf("after %d tries: ending = %+v", tries.Load(), aj.Ending)
			}
			// Now the first one gets there, for the record as it was.
			if _, err := w.store.Put(t.Context(), w.name, []byte("late"), PutCondition{Generation: before}); !errors.Is(err, ErrPrecondition) {
				t.Fatalf("a late write = %v", err)
			}
		})
	}
}

// The write that rests on the book's answer asks the custody clock after every
// wait: here R comes while the store's adapter waits for its token.
func TestSealedPoolRegisterTimeIsReadLast(t *testing.T) {
	for _, status := range []string{"new", "rejected"} {
		t.Run(status, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			w.waitTo(t, w.registerBefore()-1)
			w.orders.registerFn = w.placed(status, nil)
			svc, _, tokens := w.frontWorker(t, "worker-b")
			pass, ctx := w.begin(t, svc)
			var once atomic.Bool
			tokens.set(func() {
				if inTheWritesTokenWait() && once.CompareAndSwap(false, true) {
					w.clocks.advance(time.Second)
				}
			})
			if err := pass.register(ctx); err != nil {
				t.Fatal(err)
			}
			if _, aj := w.loaded(t, svc); !once.Load() || aj.Ending == nil || aj.Ending.Status != StatusExpired {
				t.Fatalf("state %q, ending %+v", aj.State, aj.Ending)
			}
		})
	}
}

// A registration asks the job's operation right before it is sent.
func TestSealedPoolRegistrationAsksTheOperation(t *testing.T) {
	for name, end := range map[string]func(w *sealedPoolWork, pass *sealedPoolPass){
		"the lease is over":     func(w *sealedPoolWork, _ *sealedPoolPass) { w.serviceClock.advance(leasePast) },
		"the job was lost":      func(_ *sealedPoolWork, pass *sealedPoolPass) { pass.op.publishLoss() },
		"its work has ended":    func(_ *sealedPoolWork, pass *sealedPoolPass) { pass.endWork() },
		"the permission is out": func(w *sealedPoolWork, _ *sealedPoolPass) { w.clocks.advance(31 * time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			pass, ctx := w.begin(t, w.service)
			if _, err := pass.openInput(ctx); err != nil {
				t.Fatal(err)
			}
			before := len(w.puts())
			end(w, pass)
			if err := pass.register(ctx); err == nil {
				t.Fatal("the pass went on")
			}
			if n := len(w.registerRequests()); n != 0 || len(w.puts()) != before {
				t.Fatalf("%d registrations, %d writes", n, len(w.puts())-before)
			}
		})
	}
}

// The input that a registration is made from is the manifest's: its owner, its
// number of requests, and a bound for each of them.
func TestSealedPoolRegistersOnlyItsInput(t *testing.T) {
	owner, other := trustedrouter.LookupHash("owner"), trustedrouter.LookupHash("other")
	for name, input := range map[string]string{
		"no JSON":          `{`,
		"another owner":    `{"api_key_lookup_hash":"` + other + `","requests":[{},{},{}],"bounds":[[1,1],[1,1],[1,1]]}`,
		"a request less":   `{"api_key_lookup_hash":"` + owner + `","requests":[{},{}],"bounds":[[1,1],[1,1]]}`,
		"a bound less":     `{"api_key_lookup_hash":"` + owner + `","requests":[{},{},{}],"bounds":[[1,1],[1,1]]}`,
		"no bounds at all": `{"api_key_lookup_hash":"` + owner + `","requests":[{},{},{}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := newSealedPoolWork(t, nil)
			sealed, err := w.writer.seal(w.held, auctionInputObjectName(w.id), []byte(input))
			if err != nil {
				t.Fatal(err)
			}
			w.put(t, auctionInputObjectName(w.id), sealed)
			if err := w.pass(t, w.service); !errors.Is(err, errSealedInput) {
				t.Fatalf("pass = %v", err)
			}
			if n := len(w.registerRequests()); n != 0 {
				t.Fatalf("%d registrations", n)
			}
		})
	}
}
