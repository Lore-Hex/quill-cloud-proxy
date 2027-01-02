package batch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// sealedPoolBook is the control plane's book for the one order of a job, as
// far as a worker sees it. It keeps a claim for as long as it is renewed, names
// the claimed grants and their ends with every claim, without making them last
// longer, gives the work of a claim that has run out back to the order, and
// books each settlement once. An order that has ended is not matched any more,
// and what was matched before goes on.
type sealedPoolBook struct {
	w *sealedPoolWork
	t *testing.T

	mu       sync.Mutex
	quantity int
	// ended is "canceled" or "expired" once the order has ended.
	ended   string
	expires time.Time
	// open is the work that no grant has, and filled the work that was
	// delivered. The rest is under grants.
	open   int
	filled int
	// plan has the sizes of the next grants. After them each one is for all
	// that is open. A new one is matched when a worker looks at the job, and
	// with eager also when it claims and finds none.
	plan   []int
	eager  bool
	nextID int
	grants map[string]*bookGrant
	// charged is what the book has charged in all, and runs says how often the
	// provider was asked for each item.
	charged int64
	runs    map[int]int
}

type bookGrant struct {
	trustedrouter.AuctionClaimedGrant
	claimed bool
	until   time.Time
	settled *trustedrouter.AuctionGrantSettleRequest
	charge  int64
	lapsed  bool
}

// The confidential provider and model of the book's grants, and what an item
// uses there.
const (
	bookProvider = "tinfoil"
	bookModel    = "openai/gpt-oss-120b"

	bookInputTokens  = 10
	bookCachedTokens = 3
	bookOutputTokens = 5
)

// openBook gives the job a book that keeps account, with grants of the given
// sizes, and a provider that answers every request.
func (w *sealedPoolWork) openBook(t *testing.T, plan ...int) *sealedPoolBook {
	t.Helper()
	b := &sealedPoolBook{w: w, t: t, plan: plan, grants: map[string]*bookGrant{}, runs: map[int]int{}}
	w.book = b
	placed := w.placed("new", nil)
	w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		answer, err := placed(ctx, req)
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.quantity == 0 {
			b.place(len(req.Requests))
		}
		answer.Status = b.statusNow()
		return answer, err
	}
	w.orders.statusFn, w.orders.cancelFn = b.answerStatus, b.answerCancel
	w.grants.claimFn, w.grants.renewFn, w.grants.settleFn = b.answerClaim, b.answerRenew, b.answerSettle
	w.executor.fn = b.run
	if w.pool.State == auctionStateRegistered {
		b.place(w.pool.RequestCounts.Total)
	}
	return b
}

func (b *sealedPoolBook) place(quantity int) {
	b.quantity, b.open = quantity, quantity
	b.expires = time.Unix(b.w.pool.CreatedAt+int64(b.w.pool.LifetimeSeconds), 0)
}

// statusNow is the order's status. An order expires once its life is over and
// some of its work is open.
func (b *sealedPoolBook) statusNow() string {
	if b.ended == "" && b.open > 0 && !b.w.clocks.clocks().Custody().Before(b.expires) {
		b.ended = "expired"
	}
	switch {
	case b.ended != "":
		return b.ended
	case b.open == 0:
		return "filled"
	case b.open < b.quantity:
		return "partially_filled"
	default:
		return "new"
	}
}

// lapse ends the claims that nobody has renewed in time.
func (b *sealedPoolBook) lapse() {
	for _, grant := range b.grants {
		if grant.claimed && grant.settled == nil && !grant.lapsed && !b.w.serviceClock.now().Before(grant.until) {
			grant.lapsed = true
			b.open += grant.Quantity
		}
	}
}

// match offers the next grant of the plan, or one for all that is open, if the
// order still takes one.
func (b *sealedPoolBook) match() { b.offer(bookProvider, bookModel, 0) }

// offer offers a grant at a provider for quantity items, 0 for the plan's.
func (b *sealedPoolBook) offer(provider, model string, quantity int) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.offerLocked(provider, model, quantity)
}

func (b *sealedPoolBook) offerLocked(provider, model string, quantity int) string {
	b.lapse()
	if status := b.statusNow(); b.quantity == 0 || status != "new" && status != "partially_filled" {
		return ""
	}
	if quantity == 0 {
		quantity = b.open
		if len(b.plan) > 0 {
			quantity, b.plan = min(b.plan[0], b.open), b.plan[1:]
		}
	}
	b.nextID++
	id := fmt.Sprintf("grant-%d", b.nextID)
	b.open -= quantity
	b.grants[id] = &bookGrant{AuctionClaimedGrant: trustedrouter.AuctionClaimedGrant{
		GrantID: id, OrderID: b.w.pool.OrderID, Quantity: quantity, Price: 40, Model: model, Provider: provider,
	}}
	return id
}

// offers reports whether a grant waits to be claimed.
func (b *sealedPoolBook) offers() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.offersLocked()
}

func (b *sealedPoolBook) offersLocked() bool {
	return slices.ContainsFunc(b.ids(), func(id string) bool { return !b.grants[id].claimed })
}

// endClaims ends every claim now, as if nobody had renewed it in time.
func (b *sealedPoolBook) endClaims() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, grant := range b.grants {
		grant.until = b.w.serviceClock.now()
	}
	b.lapse()
}

func (b *sealedPoolBook) ids() []string {
	ids := make([]string, 0, len(b.grants))
	for id := range b.grants {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (b *sealedPoolBook) answerClaim(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lapse()
	if b.eager && !b.offersLocked() {
		b.offerLocked(bookProvider, bookModel, 0)
	}
	var claimed []trustedrouter.AuctionClaimedGrant
	for _, id := range b.ids() {
		grant := b.grants[id]
		if !grant.claimed {
			grant.claimed, grant.until = true, b.w.serviceClock.now().Add(time.Duration(req.LeaseSeconds)*time.Second)
		}
		if grant.settled == nil && !grant.lapsed {
			grant.LeaseExpiresAt = grant.until.UTC().Format(time.RFC3339Nano)
			claimed = append(claimed, grant.AuctionClaimedGrant)
		}
	}
	return &trustedrouter.AuctionGrantsClaimResult{Grants: claimed}, nil
}

func bookRefusal(status int, code string) error {
	return &trustedrouter.ControlPlaneError{StatusCode: status, Type: code}
}

func (b *sealedPoolBook) answerRenew(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lapse()
	grant := b.grants[req.GrantID]
	if grant == nil || !grant.claimed || grant.settled != nil || grant.lapsed {
		return nil, bookRefusal(http.StatusConflict, "grant_not_claimed")
	}
	grant.until = b.w.serviceClock.now().Add(time.Duration(req.LeaseSeconds) * time.Second)
	return &trustedrouter.AuctionGrantRenewResult{}, nil
}

func bookCharge(req trustedrouter.AuctionGrantSettleRequest) int64 {
	return 1000*int64(req.DeliveredQuantity) + req.InputTokens + req.CachedTokens + 2*req.OutputTokens
}

func (b *sealedPoolBook) answerSettle(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lapse()
	grant := b.grants[req.GrantID]
	switch {
	case grant == nil || !grant.claimed:
		b.t.Errorf("a settlement of a grant that nobody claimed: %+v", req)
		return nil, bookRefusal(http.StatusNotFound, "grant_not_found")
	case grant.settled != nil && *grant.settled != req:
		b.t.Errorf("a settlement with other numbers: %+v after %+v", req, *grant.settled)
		return nil, bookRefusal(http.StatusConflict, "settlement_differs")
	case grant.settled == nil && grant.lapsed:
		return nil, bookRefusal(http.StatusGone, "grant_lapsed")
	case grant.settled == nil:
		if req.DeliveredQuantity > grant.Quantity {
			b.t.Errorf("%d items delivered for a grant of %d", req.DeliveredQuantity, grant.Quantity)
		}
		grant.settled, grant.charge = &req, bookCharge(req)
		b.charged += grant.charge
		b.filled += req.DeliveredQuantity
		b.open += grant.Quantity - req.DeliveredQuantity
	}
	return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: grant.charge}, nil
}

func (b *sealedPoolBook) answerStatus(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lapse()
	if b.quantity == 0 {
		return nil, bookRefusal(http.StatusNotFound, auctionOrderNotFoundType)
	}
	return &trustedrouter.AuctionOrderStatusResult{
		OrderID: req.OrderID, Status: b.statusNow(), Quantity: b.quantity, FilledQuantity: b.filled, OpenQuantity: b.open,
	}, nil
}

func (b *sealedPoolBook) answerCancel(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lapse()
	if b.quantity == 0 {
		return nil, bookRefusal(http.StatusNotFound, auctionOrderNotFoundType)
	}
	if b.statusNow(); b.ended == "" && b.filled < b.quantity {
		b.ended = "canceled"
	}
	return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: b.statusNow()}, nil
}

// bookIndex is the index of the item that an idempotency key names.
func bookIndex(t *testing.T, key string) int {
	index, err := strconv.Atoi(key[strings.LastIndex(key, ":")+1:])
	if err != nil {
		t.Errorf("an idempotency key: %q", key)
	}
	return index
}

// run is the provider: it answers every request that the check before a send
// lets through. No item may get there that the job's record names already.
func (b *sealedPoolBook) run(ctx context.Context, _, _ string, _ []byte, key string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
	if err := sendcheck.Check(ctx); err != nil {
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{Authorized: true}, err
	}
	index := bookIndex(b.t, key)
	if b.w.named()[index] != "" {
		b.t.Errorf("item %d is run again although the record names an answer of it", index)
	}
	b.mu.Lock()
	b.runs[index]++
	b.mu.Unlock()
	return http.StatusOK, "req", []byte(fmt.Sprintf(`{"id":"answer-%d","choices":[{"index":0}]}`, index)), bookOutcome(), nil
}

func bookOutcome() trustedrouter.AuctionGrantOutcome {
	return trustedrouter.AuctionGrantOutcome{
		Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
		Usage: trustedrouter.Usage{InputTokens: bookInputTokens, CacheReadInputTokens: bookCachedTokens, OutputTokens: bookOutputTokens},
	}
}

// named are the runs that the job's stored record names, by item.
func (w *sealedPoolWork) named() []string {
	runs := make([]string, w.pool.RequestCounts.Total)
	stored, err := w.store.Get(context.Background(), w.name)
	if err != nil {
		return runs
	}
	aj, err := w.service.loadAuctionJob(context.Background(), stored, "")
	if err != nil {
		return runs
	}
	kept, err := decodeAuctionKeptResults(aj.KeptResults, aj.RequestCounts.Total)
	if err != nil {
		return runs
	}
	return kept
}

// settled are the numbers that the book has booked, by grant.
func (b *sealedPoolBook) settled() map[string]auctionGrantSettleNumbers {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]auctionGrantSettleNumbers{}
	for id, grant := range b.grants {
		if req := grant.settled; req != nil {
			out[id] = auctionGrantSettleNumbers{
				DeliveredQuantity: req.DeliveredQuantity, InputTokens: req.InputTokens, CachedTokens: req.CachedTokens, OutputTokens: req.OutputTokens,
			}
		}
	}
	return out
}

// bookNumbers is what a grant is settled for with delivered items of the
// book's provider.
func bookNumbers(delivered int) auctionGrantSettleNumbers {
	return auctionGrantSettleNumbers{
		DeliveredQuantity: delivered, InputTokens: int64(delivered) * (bookInputTokens - bookCachedTokens),
		CachedTokens: int64(delivered) * bookCachedTokens, OutputTokens: int64(delivered) * bookOutputTokens,
	}
}

// requireFilled checks a job whose every item ran at the book's provider: it is
// completed, each item was charged once, and what the summary says that the job
// cost is what the book charged.
func (b *sealedPoolBook) requireFilled(t *testing.T) {
	t.Helper()
	n := b.quantity
	b.w.requireFinished(t, sealedPoolEnd{
		status: StatusCompleted, codes: make([]string, n),
		prompt: int64(n) * bookInputTokens, completion: int64(n) * bookOutputTokens, cost: b.charged,
	})
	delivered := 0
	for id, numbers := range b.settled() {
		if delivered += numbers.DeliveredQuantity; numbers != bookNumbers(numbers.DeliveredQuantity) {
			t.Errorf("%s was settled for %+v", id, numbers)
		}
	}
	if delivered != n || b.filled != n {
		t.Fatalf("%d items were charged, of %d", delivered, n)
	}
}

// requireEnd checks a finished job of the book's provider, however much of it
// ran: an item has its answer if the book charged it, and otherwise the error
// answer of one that was not run. The provider was given the items in their
// order, so the charged ones are the first.
func (b *sealedPoolBook) requireEnd(t *testing.T, unresolved ...auctionJobGrant) {
	t.Helper()
	want := sealedPoolEnd{
		status: StatusCompleted, codes: slices.Concat(make([]string, b.filled), notRun(b.quantity-b.filled)),
		prompt: int64(b.filled) * bookInputTokens, completion: int64(b.filled) * bookOutputTokens, cost: b.charged, unresolved: unresolved,
	}
	if b.filled < b.quantity {
		want.status = StatusExpired
	}
	b.w.requireFinished(t, want)
}

// How a step of a gateway is disturbed (atEveryStep).
const (
	stopsBefore = "stops before"
	stopsAfter  = "stops after"
	isOvertaken = "is overtaken at"
	isCutOff    = "reaches the hard end at"
	panicsAt    = "panics at"
)

// stepper disturbs one step of a gateway: something that it asks the store, the
// book or a provider for. A gateway that stops there gets no answer any more,
// and its work's context has ended. The step itself was not done, or it was done
// and its answer is lost. One that panics there has not done the step either, and
// what it does besides goes on. In the other two ways the gateway is held up, once it
// has decided to take the step: another one takes the job over and finishes it,
// or the job's hard end comes. Then the step is done, and the gateway goes on.
type stepper struct {
	mu      sync.Mutex
	at      int
	how     string
	steps   []string
	stopped bool
	stop    context.CancelFunc
	holdUp  func(ctx context.Context)
	// after is how many steps there were when the gateway went on.
	after int
}

var errGatewayStopped = errors.New("the gateway has stopped")

// step notes one step. It reports whether the step is done, and whether its
// answer gets back.
func (s *stepper) step(ctx context.Context, what string) (done, answered bool) {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return false, false
	}
	here := len(s.steps) == s.at
	s.steps = append(s.steps, what)
	stops := here && (s.how == stopsBefore || s.how == stopsAfter)
	if stops {
		s.stopped = true
		s.stop()
	}
	s.mu.Unlock()
	if here && !stops {
		s.holdUp(ctx)
		s.mu.Lock()
		s.after = len(s.steps)
		s.mu.Unlock()
	}
	return !stops || s.how == stopsAfter, !stops
}

// reached reports whether the gateway got as far as the step, and what it did
// after it had been held up there.
func (s *stepper) reached() (after []string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.steps) <= s.at {
		return nil, false
	}
	return slices.Clone(s.steps[s.after:]), true
}

func stepped[T any](ctx context.Context, s *stepper, what string, do func() (T, error)) (T, error) {
	var none T
	done, answered := s.step(ctx, what)
	if !done {
		return none, errGatewayStopped
	}
	value, err := do()
	if !answered {
		return none, errGatewayStopped
	}
	return value, err
}

type steppedStore struct {
	*finishHookStore
	*stepper
}

func (s steppedStore) Get(ctx context.Context, name string) (StoredObject, error) {
	return stepped(ctx, s.stepper, "get "+name, func() (StoredObject, error) { return s.finishHookStore.Get(ctx, name) })
}

// Put does not end with the context of the gateway: the store takes what was on
// its way when the gateway stopped.
func (s steppedStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	return stepped(ctx, s.stepper, "put "+name, func() (StoredObject, error) {
		return s.finishHookStore.Put(context.Background(), name, data, condition)
	})
}

func (s steppedStore) Delete(ctx context.Context, name string, generation int64) error {
	_, err := stepped(ctx, s.stepper, "delete "+name, func() (struct{}, error) { return struct{}{}, s.finishHookStore.Delete(ctx, name, generation) })
	return err
}

type steppedOrders struct {
	AuctionOrderClient
	*stepper
}

func (o steppedOrders) AuctionOrderRegister(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
	return stepped(ctx, o.stepper, "register", func() (*trustedrouter.AuctionOrderRegisterResult, error) {
		return o.AuctionOrderClient.AuctionOrderRegister(ctx, req)
	})
}

func (o steppedOrders) AuctionOrderStatus(ctx context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
	return stepped(ctx, o.stepper, "status", func() (*trustedrouter.AuctionOrderStatusResult, error) {
		return o.AuctionOrderClient.AuctionOrderStatus(ctx, req)
	})
}

func (o steppedOrders) AuctionOrderCancel(ctx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
	return stepped(ctx, o.stepper, "cancel", func() (*trustedrouter.AuctionOrderCancelResult, error) {
		return o.AuctionOrderClient.AuctionOrderCancel(ctx, req)
	})
}

type steppedGrants struct {
	AuctionGrantClient
	*stepper
}

func (g steppedGrants) AuctionGrantsClaim(ctx context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
	return stepped(ctx, g.stepper, "claim", func() (*trustedrouter.AuctionGrantsClaimResult, error) {
		return g.AuctionGrantClient.AuctionGrantsClaim(ctx, req)
	})
}

func (g steppedGrants) AuctionGrantRenew(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
	return stepped(ctx, g.stepper, "renew", func() (*trustedrouter.AuctionGrantRenewResult, error) {
		return g.AuctionGrantClient.AuctionGrantRenew(ctx, req)
	})
}

func (g steppedGrants) AuctionGrantSettle(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
	return stepped(ctx, g.stepper, "settle", func() (*trustedrouter.AuctionGrantSettleResult, error) {
		return g.AuctionGrantClient.AuctionGrantSettle(ctx, req)
	})
}

type steppedExecutor struct {
	AuctionGrantExecutor
	*stepper
}

func (e steppedExecutor) ExecuteGranted(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
	done, answered := e.step(ctx, "run")
	if !done {
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, errGatewayStopped
	}
	status, id, answer, outcome, err := e.AuctionGrantExecutor.ExecuteGranted(ctx, owner, endpoint, body, key, grant)
	if !answered {
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, errGatewayStopped
	}
	return status, id, answer, outcome, err
}

// atEveryStep goes through the work on the job that build builds, once for each
// way in how and every step that a gateway takes in looks looks at it, with that
// step disturbed in that way. between is called with what the gateway did once
// it went on. Then another gateway finishes the job, and check checks it.
func atEveryStep(t *testing.T, hows []string, looks int, build func(t *testing.T) *sealedPoolWork, between func(t *testing.T, w *sealedPoolWork, after []string), check func(t *testing.T, w *sealedPoolWork)) {
	t.Helper()
	for _, how := range hows {
		for at := 0; ; at++ {
			reached := false
			t.Run(fmt.Sprintf("%s step %d", how, at), func(t *testing.T) {
				w := build(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				other := w.worker(t, "worker-after")
				step := &stepper{at: at, how: how, stop: cancel, holdUp: func(ctx context.Context) {
					if how == panicsAt {
						panic("a defect")
					}
					if how == isCutOff {
						// Until then the gateway keeps its lease and looks for
						// a marker of the job, as its heartbeat does: the hard
						// end alone stops it.
						w.waitWorking(ctx, t, time.Duration(w.endBound()-w.custody())*time.Second)
						return
					}
					w.wait(t, 3*time.Minute)
					w.drive(t, other)
				}}
				defer func() {
					if t.Failed() {
						t.Logf("the steps were %q; logged %q", step.steps, w.logged(""))
					}
				}()
				first := w.workerWith(t, "worker-disturbed", steppedStore{w.hooks, step}, &AuctionOptions{
					Orders: steppedOrders{w.orders, step}, Grants: steppedGrants{w.grants, step},
					Executor: steppedExecutor{w.executor, step}, Route: trustedrouter.ConfidentialAuctionRoute,
				})
				// One item after the other, so that the steps come in much the
				// same order every time.
				first.concurrency = 1
				if how == isCutOff {
					first.lease = time.Hour
				}
				if how == panicsAt {
					// To the renewer that is a renewal without an answer, which it
					// makes again after this delay. The fixture's wait has no end.
					wait := first.auctionRenewWait
					first.auctionRenewWait = func(ctx context.Context, d time.Duration) error {
						if d <= first.auction.RetryDelay {
							return ctx.Err()
						}
						return wait(ctx, d)
					}
				}
				var after []string
				for range looks {
					there := true
					// As in startAuctionPass.
					panicguard.Step("auction_job", "", func() { there, _ = w.look(ctx, first) })
					if after, reached = step.reached(); !there || reached {
						break
					}
					w.wait(t, defaultAuctionScanInterval)
				}
				if between != nil && reached {
					between(t, w, after)
				}
				if reached && how != isCutOff {
					w.wait(t, 3*time.Minute)
				}
				w.drive(t, other)
				check(t, w)
			})
			if t.Failed() {
				return
			}
			if !reached {
				if at < 10 {
					t.Fatalf("the gateway took %d steps", at)
				}
				break
			}
		}
	}
}

// stopAtEveryStep is atEveryStep with a gateway that stops at each step, before
// it and after it, with one that another one overtakes there, and with one that panics.
func stopAtEveryStep(t *testing.T, looks int, build func(t *testing.T) *sealedPoolWork, check func(t *testing.T, w *sealedPoolWork)) {
	t.Helper()
	atEveryStep(t, []string{stopsBefore, stopsAfter, isOvertaken, panicsAt}, looks, build, nil, check)
}
