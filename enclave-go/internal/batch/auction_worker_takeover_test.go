package batch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A result that is ready counts only when storage accepts the job write that
// keeps it: there is no clock check on the job lease for a ready result, so
// an instance that still owns the job keeps it even past the lease margin,
// while one whose job was taken by another instance has its write refused and
// keeps nothing.
func TestAuctionWorkerKeepsReadyResultOnlyWhenJobWriteSucceeds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		takeJob  bool
		wantKept bool
	}{
		{"job still owned past lease margin: ready result is kept", false, true},
		{"another instance took the job while request ran: ready result is not kept", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			orderID := created.Pool.OrderID
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_ready_job", orderID, 1), nil)
			var runs atomic.Int32
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				if runs.Add(1) == 1 {
					if tc.takeJob {
						markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
							aj.LeaseOwner = "other-worker"
							aj.LeaseUntil = h.clock.Now().Add(5 * time.Minute).Unix()
						})
					} else {
						// Past the 100 s margin on the 2 m job lease, but no
						// other instance took the job: the job write succeeds.
						h.clock.Advance(100 * time.Second)
					}
				}
				return deliveredOutcome(grant.Model)
			}

			runAuctionTickAndWait(t.Context(), h.service)

			_, kept := keptAuctionItemResult(t, h, created.ID, 0)
			if tc.wantKept {
				if !kept || runs.Load() != 1 || len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
					t.Fatalf("kept=%t runs=%d settle requests=%#v, want the request kept and settled",
						kept, runs.Load(), h.grants.settleReqs)
				}
				return
			}
			if kept || runs.Load() != 1 || len(h.grants.settleReqs) != 0 {
				t.Fatalf("kept=%t runs=%d settle requests=%#v, want nothing kept and no settlement",
					kept, runs.Load(), h.grants.settleReqs)
			}
			aj := readActiveAuctionJob(t, h, created.ID)
			if aj.LeaseOwner != "other-worker" || aj.RequestCounts.Completed != 0 || len(aj.KeptResults) != 0 {
				t.Fatalf("job owner=%q completed=%d kept=%#v, want the other worker's job untouched",
					aj.LeaseOwner, aj.RequestCounts.Completed, aj.KeptResults)
			}
		})
	}
}

// Two instances, one storage. The first runs a request under a grant, its
// heartbeat sleeps and its job lease runs out. The second takes the job,
// resumes the grant and settles it with nothing delivered. Then the first
// instance's request returns. Its result must not be kept: the grant's
// settlement does not count it, so the buyer would hold a result nobody was
// paid for. The request stays open, runs under a later grant, and each
// request is settled exactly once.
func TestAuctionWorkerStaleInstanceKeepsNoResultAfterAnotherInstanceSettledTheGrant(t *testing.T) {
	t.Parallel()
	one := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
	two := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
		opts.Concurrency = 1
		opts.WorkerID = "pool-worker-2"
	})
	// The second instance works on the first one's storage, by its clock.
	two.service.store = one.store
	two.service.now = one.clock.Now

	created := one.createPoolBatch(t, validPoolCreateBody())
	order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
	settle := func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		return &trustedrouter.AuctionGrantSettleResult{
			GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 2500 * int64(req.DeliveredQuantity),
		}, nil
	}
	one.grants.settleFn = settle
	two.grants.settleFn = settle
	one.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_shared", order.OrderID, 2), nil)
	// The second instance's run of the request fails in the gateway before a
	// provider is reached: the request stays open and the grant is closed.
	two.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return http.StatusServiceUnavailable, "", nil, trustedrouter.AuctionGrantOutcome{}, nil
	}
	var firstRuns atomic.Int32
	one.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		if firstRuns.Add(1) == 1 {
			one.clock.Advance(121 * time.Second)
			two.service.processAuctionReadyOrder(t.Context(), order)
		}
		return deliveredOutcome(grant.Model)
	}

	one.service.processAuctionReadyOrder(t.Context(), order)

	if got := two.grants.settleReqs; len(got) != 1 || got[0].GrantID != "grant_shared" || got[0].DeliveredQuantity != 0 || len(two.grants.renewReqs) != 1 {
		t.Fatalf("control: the second instance's settle requests = %#v, renewals = %d, want the resumed grant renewed once and settled with nothing delivered",
			got, len(two.grants.renewReqs))
	}
	if firstRuns.Load() != 1 || len(one.grants.settleReqs) != 0 {
		t.Fatalf("the first instance ran %d requests and sent %d settlements, want one run and no settlement", firstRuns.Load(), len(one.grants.settleReqs))
	}
	for index := range 2 {
		if _, kept := keptAuctionItemResult(t, one, created.ID, index); kept {
			t.Fatalf("a result for request %d is kept under a grant that was settled with nothing delivered", index)
		}
	}

	// A later grant: the request whose result was not kept is still open and
	// runs under it with the other one.
	one.clock.Advance(time.Minute)
	two.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_later", order.OrderID, 2), nil)
	two.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return deliveredOutcome(grant.Model)
	}
	two.service.processAuctionReadyOrder(t.Context(), order)

	settles := two.grants.settleReqs
	if len(settles) != 2 || settles[1].GrantID != "grant_later" || settles[1].DeliveredQuantity != 2 || len(one.grants.settleReqs) != 0 {
		t.Fatalf("settle requests = %#v (first instance: %d), want the later grant settled with both requests and nothing else", settles, len(one.grants.settleReqs))
	}
	for index := range 2 {
		checkpoint, kept := keptAuctionItemResult(t, one, created.ID, index)
		if !kept || checkpoint.GrantID != "grant_later" {
			t.Fatalf("request %d kept=%t under grant %q, want the later grant", index, kept, checkpoint.GrantID)
		}
	}
	// The buyer is charged what the settlements charged: once per request.
	got, apiErr := getBatchForTest(t.Context(), two.service, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 || got.Usage == nil || got.Usage.Cost != 0.005 {
		t.Fatalf("batch = %#v err = %#v, want completed with two results and a cost of 5000 microdollars", got, apiErr)
	}
}

// The spot fallback starts no request once the job's lease is at its end as
// this instance knows it: another instance may have taken the job and may
// run the same requests.
func TestAuctionWorkerSpotFallbackStartsNothingOnceTheJobLeaseIsAtItsEnd(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		delay    time.Duration
		wantRuns int
	}{
		{"control: the job lease was held when the spot requests started", 99 * time.Second, 2},
		{"the job lease was at its end before the first spot request", 100 * time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
			}
			var claims atomic.Int32
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				// The time passes during the last claim before the spot
				// price: after the last write of the job's lease.
				if claims.Add(1) == 1 {
					h.clock.Advance(tc.delay)
				}
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

			if claims.Load() != 1 {
				t.Fatalf("claims = %d, want the one claim at the deadline", claims.Load())
			}
			expired := countLogLines(h, "batch.auction_job_lease_expired ")
			if got := len(h.ordExec.calls); got != tc.wantRuns {
				t.Fatalf("spot requests started = %d, want %d", got, tc.wantRuns)
			}
			if tc.wantRuns > 0 {
				got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
				if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 || expired != 0 {
					t.Fatalf("batch = %#v err = %#v expiry lines = %d, want completed at the spot price", got, apiErr, expired)
				}
				return
			}
			aj := readActiveAuctionJob(t, h, created.ID)
			if expired != 1 || aj.LeaseOwner != "pool-worker-1" || aj.NextAttemptAt != 0 {
				t.Fatalf("expiry lines = %d, job owner = %q, next attempt = %d, want one line and the job left as it was", expired, aj.LeaseOwner, aj.NextAttemptAt)
			}
		})
	}
}

// A scan that is due goes before the ready pass of its tick. Ready orders
// are handed out on every tick; if they went first every time, they could
// take every free worker whenever a scan is due, and what only the scan
// finds (here a registration left unfinished) would never start.
func TestAuctionWorkerADueScanGoesBeforeTheReadyPass(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.JobWorkers = 1 })
	ready := h.createPoolBatch(t, validPoolCreateBody())
	orphan := seedRegisteringAuctionJob(t, h, "batch_pool_88888888888888888888888888888888")
	h.clock.Advance(defaultAuctionSweepGrace + time.Second)
	h.grants.readyFn = readyOrderFn(ready.Pool.OrderID, ready.ID, nil)
	claim, claimed, letGo := blockingClaims()
	h.grants.claimFn = claim
	sweeping := make(chan struct{})
	finishSweep := make(chan struct{})
	var once sync.Once
	h.orders.cancelFn = func(ctx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
		once.Do(func() { close(sweeping) })
		select {
		case <-finishSweep:
		case <-ctx.Done():
		}
		return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
	}
	h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "canceled"}, nil
	}

	// The tick with the scan due: the registration's sweep takes the only
	// worker, and the ready order finds it busy.
	h.service.runAuctionTick(t.Context())
	select {
	case <-sweeping:
	case orderID := <-claimed:
		letGo()
		close(finishSweep)
		h.service.waitAuctionWorkerIdle()
		t.Fatalf("a grant was claimed for %q before the scan that was due had its turn", orderID)
	case <-time.After(30 * time.Second):
		t.Fatal("neither the scan's work nor the ready order started")
	}
	select {
	case orderID := <-claimed:
		letGo()
		close(finishSweep)
		h.service.waitAuctionWorkerIdle()
		t.Fatalf("a grant was claimed for %q while the scan's work held the only worker", orderID)
	default:
	}
	close(finishSweep)
	h.service.waitAuctionWorkerIdle()
	if registeringRecordKept(t, h, orphan) {
		t.Fatal("the registration left unfinished was not swept")
	}

	// The next tick has no scan due: the ready order gets the worker.
	h.clock.Advance(defaultAuctionLivePollInterval)
	h.service.runAuctionTick(t.Context())
	if got := nextClaimedOrder(t, claimed); got != ready.Pool.OrderID {
		t.Fatalf("claimed order = %q, want the ready order %q", got, ready.Pool.OrderID)
	}
	letGo()
	h.service.waitAuctionWorkerIdle()
}

// A scan that could not start because every worker was busy has not used its
// interval: it is due again at the next tick and goes first there.
func TestAuctionWorkerAScanThatCouldNotStartIsDueAgainAtTheNextTick(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, longJobLease, func(opts *Options, _ *AuctionOptions) { opts.JobWorkers = 1 })
	busy := h.createPoolBatch(t, validPoolCreateBody())
	h.grants.readyFn = readyOrderFn(busy.Pool.OrderID, busy.ID, nil)
	claim, claimed, letGo := blockingClaims()
	h.grants.claimFn = claim
	h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "canceled"}, nil
	}

	// Tick 1: the first scan finds nothing to do and counts; the ready order
	// takes the only worker and stays in its claim.
	h.service.runAuctionTick(t.Context())
	if got := nextClaimedOrder(t, claimed); got != busy.Pool.OrderID {
		t.Fatalf("claimed order = %q, want %q", got, busy.Pool.OrderID)
	}
	orphan := seedRegisteringAuctionJob(t, h, "batch_pool_99999999999999999999999999999999")
	h.clock.Advance(defaultAuctionSweepGrace + time.Second)

	// Tick 2: a scan is due, but the only worker is busy.
	h.service.runAuctionTick(t.Context())
	if got := len(h.orders.cancelReqs); got != 0 {
		t.Fatalf("control: cancel calls = %d while the only worker was busy, want none", got)
	}
	letGo()
	h.service.waitAuctionWorkerIdle()

	// Tick 3, one second later: far less than a scan interval after tick 2,
	// but that scan never looked at storage, so it is still due.
	h.clock.Advance(time.Second)
	runAuctionTickAndWait(t.Context(), h.service)
	if got := len(h.orders.cancelReqs); got != 1 || registeringRecordKept(t, h, orphan) {
		t.Fatalf("cancel calls = %d, want the registration swept by the scan that was still due", got)
	}
}

// A tick reads the ready list page by page to its end (past 10,000 orders),
// returns to the head once the end is reached, and on an error enters quiet
// while keeping its place.
func TestAuctionWorkerReadsTheReadyListToItsEnd(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
		o.JobWorkers = auctionReadyLimit + 1
		a.ScanInterval = 24 * time.Hour
	})
	h.service.auctionWorker.lastScan = h.clock.Now()
	var seenMu sync.Mutex
	seen := map[string]struct{}{}
	h.service.store = &recordingActiveReadStore{
		ObjectStore: h.service.store,
		onGet: func(name string) {
			seenMu.Lock()
			seen[name] = struct{}{}
			seenMu.Unlock()
		},
	}
	const totalOrders = 10_001
	orders := readyOrdersForTest(totalOrders)
	var after []string
	fail := false
	list := readyListForTest(orders)
	h.grants.readyFn = func(ctx context.Context, req trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		if req.AfterOrderID != "" {
			h.service.waitAuctionWorkerIdle()
		}
		after = append(after, req.AfterOrderID)
		if fail {
			return nil, errors.New("connection reset")
		}
		return list(ctx, req)
	}
	pages := (totalOrders + auctionReadyLimit - 1) / auctionReadyLimit
	var wantAfter []string
	for page := range pages {
		last := ""
		if page > 0 {
			last = orders[page*auctionReadyLimit-1].OrderID
		}
		wantAfter = append(wantAfter, last)
	}
	for tick := range 2 {
		after = nil
		clear(seen)
		if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
			t.Fatalf("tick %d: wait = %v, want live interval", tick, wait)
		}
		if len(seen) != totalOrders {
			t.Fatalf("tick %d: reached %d orders, want %d", tick, len(seen), totalOrders)
		}
		if !slices.Equal(after, wantAfter) {
			t.Fatalf("tick %d asked after %q, want %q", tick, after, wantAfter)
		}
	}
	fail = true
	if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.QuietPollInterval {
		t.Fatalf("control: the failing tick returned wait %v, want quiet interval", wait)
	}
	fail, after = false, nil
	if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval || !slices.Equal(after, wantAfter) {
		t.Fatalf("the tick after a failed one: wait %v, asked after %q, want %q", wait, after, wantAfter)
	}
}

// recordingActiveReadStore records each active job read and fails it so
// the worker goroutine exits promptly without caching the batch as unknown.
type recordingActiveReadStore struct {
	ObjectStore
	onGet func(name string)
}

func (s *recordingActiveReadStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if strings.HasPrefix(name, auctionActivePrefix) {
		if s.onGet != nil {
			s.onGet(name)
		}
		return StoredObject{}, errors.New("temporary read failure")
	}
	return s.ObjectStore.Get(ctx, name)
}

// With one worker and a long ready list, the orders take turns across ticks
// without starting from the head each time.
func TestAuctionReadyOrdersTakeTurnsWhenTheListIsLongerThanAPoll(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) { o.JobWorkers = 1; a.ScanInterval = 24 * time.Hour })
	st := &blockingActiveReadStore{ObjectStore: h.service.store, started: make(chan string, 1), release: make(chan struct{})}
	h.service.store = st
	h.service.auctionWorker.lastScan = h.clock.Now()
	orders := readyOrdersForTest(10_001)
	h.grants.readyFn = readyListForTest(orders)
	var started, want []string
	for i := range 8 {
		h.service.runAuctionTick(t.Context())
		select {
		case name := <-st.started:
			started = append(started, name)
		case <-time.After(5 * time.Second):
			t.Fatalf("tick %d started no job", i)
		}
		st.release <- struct{}{}
		h.service.waitAuctionWorkerIdle()
		h.clock.Advance(31 * time.Second)
		want = append(want, auctionActiveJobName(orders[i].BatchID))
	}
	if !slices.Equal(started, want) {
		t.Fatalf("jobs started = %q, want %q", started, want)
	}
	if got := len(h.grants.readyReqs); got != 8 {
		t.Fatalf("orders/ready calls = %d, want 8 (one per tick)", got)
	}
}

// blockingActiveReadStore holds every read of a job until it is released and
// then fails it, so that the worker is busy for the rest of the tick.
type blockingActiveReadStore struct {
	ObjectStore
	started chan string
	release chan struct{}
}

func (s *blockingActiveReadStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if strings.HasPrefix(name, auctionActivePrefix) {
		s.started <- name
		select {
		case <-s.release:
		case <-ctx.Done():
		}
		return StoredObject{}, errors.New("temporary read failure")
	}
	return s.ObjectStore.Get(ctx, name)
}

func readyOrdersForTest(n int) []trustedrouter.AuctionReadyOrder {
	orders := make([]trustedrouter.AuctionReadyOrder, n)
	for i := range orders {
		orders[i] = trustedrouter.AuctionReadyOrder{OrderID: fmt.Sprintf("pool_%032x", i+1), BatchID: fmt.Sprintf("batch_pool_%032x", i+1)}
	}
	return orders
}

// readyListForTest answers as the control plane does: ordered by order id,
// the orders after the one asked after, at most a page of them.
func readyListForTest(orders []trustedrouter.AuctionReadyOrder) func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
	return func(_ context.Context, req trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		start := 0
		for req.AfterOrderID != "" && start < len(orders) && orders[start].OrderID <= req.AfterOrderID {
			start++
		}
		return &trustedrouter.AuctionOrdersReadyResult{Orders: orders[start:min(start+req.Limit, len(orders))]}, nil
	}
}

// A grant taken up again whose renewal is refused for good is closed and
// settled only while this instance still owns the job: if another instance
// took the job in between, storage refuses the closing write on the job and
// the grant stays open with no settlement sent.
func TestAuctionResumeLeavesARefusedGrantOpenWhenTheJobIsLost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		deadline   bool
		takeJob    bool
		wantClosed bool
	}{
		{"control: ready order, job still owned", false, false, true},
		{"control: deadline, job still owned", true, false, true},
		{"ready order, job taken during renewal", false, true, false},
		{"deadline, job taken during renewal", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(2))
			h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusServiceUnavailable, "", nil, trustedrouter.AuctionGrantOutcome{}, nil
			}
			const refused = "grant_refused"
			seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant(refused, created.Pool.OrderID, 1), auctionGrantStateOpen, nil)
			if tc.deadline {
				markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			}
			refusals := 0
			h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				if tc.takeJob {
					markAuctionJob(t, h, created.ID, func(job *auctionJob) {
						job.LeaseOwner = "other-worker"
						job.LeaseUntil = h.clock.Now().Add(5 * time.Minute).Unix()
					})
				}
				refusals++
				return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusConflict, Type: "grant_expired"}
			}

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

			if refusals != 1 {
				t.Fatalf("control: refused renewals = %d, want 1", refusals)
			}
			settled := slices.ContainsFunc(h.grants.settleReqs, func(req trustedrouter.AuctionGrantSettleRequest) bool { return req.GrantID == refused })
			state := auctionGrantState(t, h, created.ID, refused)
			if tc.wantClosed {
				if !settled || state != auctionGrantStateDone {
					t.Fatalf("control: grant state = %q, settle requests = %#v, want %q done", state, h.grants.settleReqs, refused)
				}
				return
			}
			if len(h.grants.settleReqs) != 0 || state != auctionGrantStateOpen {
				t.Fatalf("grant state = %q, settle requests = %#v, want %q left open and nothing settled", state, h.grants.settleReqs, refused)
			}
			if len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
				t.Fatalf("requests run = %d granted and %d at the spot price, want none", len(h.grantExec.calls), len(h.ordExec.calls))
			}
		})
	}
}

// Taking the job is what takes up open grants: resuming an open grant writes
// nothing to its sealed object (neither on the ready-order path nor at the
// deadline).
func TestAuctionWorkerResumeWritesNothingToTheSealedGrantObject(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"ready order", "deadline"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			grant := routableClaimedGrant("grant_resumed_immutable", created.Pool.OrderID, 2)
			seedAuctionGrantRecord(t, h, created.ID, grant, auctionGrantStateOpen, nil)
			beforeObj, err := h.store.inner.Get(t.Context(), auctionGrantRecordName(created.ID, grant.GrantID))
			if err != nil {
				t.Fatal(err)
			}
			if path == "deadline" {
				markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
				h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
					return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
				}
			}

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

			afterObj, err := h.store.inner.Get(t.Context(), auctionGrantRecordName(created.ID, grant.GrantID))
			if err != nil {
				t.Fatal(err)
			}
			if afterObj.Generation != beforeObj.Generation || !bytes.Equal(afterObj.Data, beforeObj.Data) {
				t.Fatalf("sealed grant object changed: gen %d -> %d", beforeObj.Generation, afterObj.Generation)
			}
			if len(h.grants.renewReqs) != 1 || len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
				t.Fatalf("renewals=%d settles=%#v, want 1 renewal and 1 settle with 2 delivered", len(h.grants.renewReqs), h.grants.settleReqs)
			}
		})
	}
}

// A request does not run at the spot price while storage cannot say whether
// the active job still belongs to this lease. The job is let go with a retry,
// and the requests run once storage answers.
func TestAuctionSpotFallbackWaitsForStorageToAnswer(t *testing.T) {
	t.Parallel()
	for _, failList := range []bool{false, true} {
		name := "none (control)"
		if failList {
			name = "list"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
			markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
			}
			st := &failingJobListStore{ObjectStore: h.service.store, name: auctionActiveJobName(created.ID), fail: failList}
			h.service.store = st

			h.service.processAuctionReadyOrder(t.Context(), order)

			if !failList {
				if st.failed.Load() != 0 || len(h.ordExec.calls) != 2 {
					t.Fatalf("control: failed lists = %d, requests at the spot price = %d, want 0 and 2", st.failed.Load(), len(h.ordExec.calls))
				}
				return
			}
			if st.failed.Load() != 1 || len(h.ordExec.calls) != 0 {
				t.Fatalf("failed lists = %d, requests at the spot price = %#v, want one and none", st.failed.Load(), h.ordExec.calls)
			}
			if aj := readActiveAuctionJob(t, h, created.ID); aj.LeaseOwner != "" || aj.NextAttemptAt == 0 {
				t.Fatalf("job owner=%q next attempt=%d, want the job let go with a retry", aj.LeaseOwner, aj.NextAttemptAt)
			}
			h.service.store = st.ObjectStore
			h.clock.Advance(defaultAuctionRetryDelay)
			h.service.processAuctionReadyOrder(t.Context(), order)
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted || len(h.ordExec.calls) != 2 {
				t.Fatalf("after storage answered: batch = %#v err = %#v, spot requests = %d, want completed with both run", got, apiErr, len(h.ordExec.calls))
			}
		})
	}
}

// failingJobListStore fails the single-object List of the active job before a
// spot request starts.
type failingJobListStore struct {
	ObjectStore
	name   string
	fail   bool
	failed atomic.Int32
}

func (s *failingJobListStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if s.fail && prefix == s.name {
		s.failed.Add(1)
		return nil, "", errors.New("temporary listing failure")
	}
	return s.ObjectStore.List(ctx, prefix, limit, pageToken)
}

// The charges of a batch's settled grants are added up without wrapping, and a
// negative one counts as zero.
func TestAuctionBatchChargesOfSettledGrantsAreAddedUp(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ a, b, want int64 }{
		"the largest value": {math.MaxInt64, math.MaxInt64, math.MaxInt64},
		"a negative charge": {300, -100, 300},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			var claims atomic.Int32
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if claims.Add(1) > 1 {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				return &trustedrouter.AuctionGrantsClaimResult{Grants: []trustedrouter.AuctionClaimedGrant{
					routableClaimedGrant("grant_cost_a", orderID, 1),
					routableClaimedGrant("grant_cost_b", orderID, 1),
				}}, nil
			}
			h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				charged := tc.a
				if req.GrantID == "grant_cost_b" {
					charged = tc.b
				}
				return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: charged}, nil
			}
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(grant.Model)
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.grants.settleReqs) != 2 {
				t.Fatalf("control: settle requests = %#v, want one for each of the two grants", h.grants.settleReqs)
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			// The stored job keeps the cost in dollars.
			if want := float64(tc.want) / 1_000_000; apiErr != nil || got.Status != StatusCompleted || got.Usage == nil || got.Usage.Cost != want {
				t.Fatalf("batch = %#v err = %#v, want completed with the cost %v", got, apiErr, want)
			}
		})
	}
}

// The same for every kind of result that is a request's last word, not only
// a delivered answer: a refusal the gateway made, a run stopped at its time
// limit after the provider began to answer, a refusal by the provider. Once
// another instance has taken the job, or the grant's lease is at its end, none
// of them is kept or settled.
func TestAuctionWorkerKeepsNoFinalResultOfAnyKindOnceTheJobOrGrantIsLost(t *testing.T) {
	t.Parallel()
	refusal := []byte(`{"error":{"message":"bad request","type":"invalid_request_error"}}`)
	kinds := []struct {
		name    string
		timeout bool
		run     func() (int, string, []byte, trustedrouter.AuctionGrantOutcome, error)
	}{
		{"a refusal by the gateway", false, func() (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return http.StatusBadRequest, "", refusal, trustedrouter.AuctionGrantOutcome{}, nil
		}},
		{"a run stopped at its time limit", true, func() (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return http.StatusBadGateway, "", nil, trustedrouter.AuctionGrantOutcome{
				Authorized: true, Failed: true, ProviderAttempts: 1, ProviderAnswered: true, ProviderInterrupted: true,
			}, nil
		}},
		{"a refusal by the provider", false, func() (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return http.StatusBadRequest, "", refusal, trustedrouter.AuctionGrantOutcome{
				Authorized: true, Failed: true, ProviderAttempts: 1, ProviderAnswered: true, ProviderFailed: true,
				ProviderRawStatus: http.StatusBadRequest,
			}, nil
		}},
	}
	for _, kind := range kinds {
		for _, tc := range []struct {
			name     string
			takeJob  bool
			endGrant bool
			wantKept bool
		}{
			{"control: job still owned", false, false, true},
			{"job taken by another instance", true, false, false},
			{"the grant's lease at its end", false, true, false},
		} {
			t.Run(kind.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
				var itemCtx atomic.Pointer[manualDeadlineContext]
				h.service.auctionItemContext = func(parent context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
					manual := newManualDeadlineContext(parent)
					itemCtx.Store(manual)
					return manual, manual.Cancel
				}
				created := h.createPoolBatch(t, validPoolCreateBody())
				orderID := created.Pool.OrderID
				h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_final_lost", orderID, 2), nil)
				var runs atomic.Int32
				h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					if runs.Add(1) > 1 {
						return deliveredOutcome(grant.Model)
					}
					if tc.takeJob {
						markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
							aj.LeaseOwner = "other-worker"
							aj.LeaseUntil = h.clock.Now().Add(5 * time.Minute).Unix()
						})
					}
					if tc.endGrant {
						h.clock.Advance(defaultAuctionGrantLeaseSeconds*time.Second - auctionGrantLeaseGiveUpMargin)
					}
					if kind.timeout {
						itemCtx.Load().Expire()
					}
					return kind.run()
				}

				h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: orderID, BatchID: created.ID})

				_, kept0 := keptAuctionItemResult(t, h, created.ID, 0)
				_, kept1 := keptAuctionItemResult(t, h, created.ID, 1)
				if kept0 != tc.wantKept {
					t.Fatalf("the first request's result is kept = %t, want %t", kept0, tc.wantKept)
				}
				if tc.wantKept {
					if !kept1 || len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
						t.Fatalf("control: kept1=%t settle requests = %#v, want both requests counted", kept1, h.grants.settleReqs)
					}
					return
				}
				if tc.endGrant {
					if kept1 || len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
						t.Fatalf("kept1=%t settle requests = %#v, want nothing kept and the grant settled with nothing", kept1, h.grants.settleReqs)
					}
					return
				}
				if kept1 || len(h.grants.settleReqs) != 0 {
					t.Fatalf("kept1=%t settle requests = %#v, want nothing kept and no settlement from this instance", kept1, h.grants.settleReqs)
				}
			})
		}
	}
}

// A grant is closed by writing the job under this lease's generation: once
// another instance has taken the job, storage refuses the closing write, the
// grant stays open in the job, and no settlement is sent.
func TestAuctionWorkerClosesNoGrantOnceTheJobIsLost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		path       string
		takeJob    bool
		wantClosed bool
	}{
		{"control: claimed, job still owned", "claim", false, true},
		{"claimed, job taken before grant closes", "claim", true, false},
		{"control: resumed, job still owned", "resume", false, true},
		{"resumed, job taken before grant closes", "resume", true, false},
		{"control: resumed at the deadline, job still owned", "deadline", false, true},
		{"resumed at the deadline, job taken before grant closes", "deadline", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			grant := routableClaimedGrant("grant_close_lost", orderID, 2)
			if tc.path == "claim" {
				h.grants.claimFn = claimOnceFn(grant, nil)
			} else {
				seedAuctionGrantRecord(t, h, created.ID, grant, auctionGrantStateOpen, nil)
			}
			if tc.path == "deadline" {
				markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			}
			var runs atomic.Int32
			// The run fails in the gateway before a provider is reached: the
			// request stays open, nothing is stored, and the grant's run ends.
			h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				runs.Add(1)
				if tc.takeJob {
					markAuctionJob(t, h, created.ID, func(job *auctionJob) {
						job.LeaseOwner = "other-worker"
						job.LeaseUntil = h.clock.Now().Add(5 * time.Minute).Unix()
					})
				}
				return http.StatusServiceUnavailable, "", nil, trustedrouter.AuctionGrantOutcome{}, nil
			}

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: orderID, BatchID: created.ID})

			if runs.Load() != 1 {
				t.Fatalf("control: runs = %d, want the one that ended the grant's run", runs.Load())
			}
			state := auctionGrantState(t, h, created.ID, "grant_close_lost")
			if tc.wantClosed {
				if state != auctionGrantStateDone || len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
					t.Fatalf("control: grant state = %q, settle requests = %#v, want the grant done with nothing delivered",
						state, h.grants.settleReqs)
				}
				return
			}
			if state != auctionGrantStateOpen || len(h.grants.settleReqs) != 0 {
				t.Fatalf("grant state = %q, settle requests = %#v, want the grant left open and no settlement",
					state, h.grants.settleReqs)
			}
			aj := readActiveAuctionJob(t, h, created.ID)
			if aj.LeaseOwner != "other-worker" || aj.NextAttemptAt != 0 {
				t.Fatalf("job owner=%q next attempt=%d: the other worker's job was overwritten", aj.LeaseOwner, aj.NextAttemptAt)
			}
		})
	}
}

// Taking the job bumps its generation, and a grant is closed under that
// generation. So whatever the clocks say, an instance that held the grant
// before cannot close it with what it counted while the instance that took
// the job runs requests under it. Here the second instance's clock is ahead
// of the first one's: the first one still sees its job lease as held and
// tries to close the grant.
func TestAuctionWorkerTakingTheJobFencesItsEarlierHolder(t *testing.T) {
	t.Parallel()
	one := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
	two := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
		opts.Concurrency = 1
		opts.WorkerID = "pool-worker-2"
	})
	two.service.store = one.store
	two.service.now = func() time.Time { return one.clock.Now().Add(121 * time.Second) }

	created := one.createPoolBatch(t, validPoolCreateBody())
	order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
	one.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_shared", order.OrderID, 2), nil)

	secondRunning := make(chan struct{})
	releaseSecond := make(chan struct{})
	secondDone := make(chan struct{})
	two.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		close(secondRunning)
		<-releaseSecond
		return deliveredOutcome(grant.Model)
	}
	var firstRuns atomic.Int32
	one.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		if firstRuns.Add(1) == 1 {
			return deliveredOutcome(grant.Model)
		}
		// The first request's result is counted in the job before anything
		// else happens, so that the first instance's write of the job is
		// not what stops it below.
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if readActiveAuctionJob(t, one, created.ID).RequestCounts.Completed == 1 {
				break
			}
		}
		// While the first instance runs the second request, the second
		// instance takes the job, resumes the grant and starts the same
		// request. Then the first instance's run fails before a provider is
		// reached, which ends its run of the grant.
		go func() {
			defer close(secondDone)
			two.service.processAuctionReadyOrder(t.Context(), order)
		}()
		select {
		case <-secondRunning:
		case <-time.After(30 * time.Second):
		}
		return http.StatusServiceUnavailable, "", nil, trustedrouter.AuctionGrantOutcome{}, nil
	}

	one.service.processAuctionReadyOrder(t.Context(), order)

	select {
	case <-secondRunning:
	default:
		t.Fatal("control: the second instance did not take the grant up")
	}
	if got := countLogLines(one, "batch.auction_job_lease_expired "); got != 0 || firstRuns.Load() != 2 {
		t.Fatalf("control: expiry lines of the first instance = %d, runs = %d, want it to see its job lease as held", got, firstRuns.Load())
	}
	if got := one.grants.settleReqs; len(got) != 0 {
		t.Fatalf("the first instance settled the grant with %#v while the second one was running a request under it", got)
	}
	if state := auctionGrantState(t, one, created.ID, "grant_shared"); state != auctionGrantStateOpen {
		t.Fatalf("grant state = %q while the second instance runs under the grant, want open", state)
	}

	close(releaseSecond)
	select {
	case <-secondDone:
	case <-time.After(30 * time.Second):
		t.Fatal("the second instance did not finish")
	}
	if got := two.grants.settleReqs; len(got) != 1 || got[0].GrantID != "grant_shared" || got[0].DeliveredQuantity != 2 || len(two.grants.renewReqs) != 1 {
		t.Fatalf("the second instance's settle requests = %#v, renewals = %d, want the grant settled once with both requests", got, len(two.grants.renewReqs))
	}
	if got := one.grants.settleReqs; len(got) != 0 {
		t.Fatalf("the first instance sent settlements: %#v", got)
	}
}

// A claimed grant that is not listed in the job but whose sealed object
// already exists is skipped with one log line: it was dealt with before, or
// its listing did not land, and it ends by itself at the control plane.
func TestAuctionWorkerSkipsAClaimedGrantWhoseSealedObjectExistsUnlisted(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID
	grant := routableClaimedGrant("grant_known_unlisted", orderID, 2)
	seedAuctionGrantRecord(t, h, created.ID, grant, auctionGrantStateDone, nil)
	h.grants.claimFn = claimOnceFn(grant, nil)

	h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: orderID, BatchID: created.ID})

	if len(h.grantExec.calls) != 0 || len(h.grants.settleReqs) != 0 {
		t.Fatalf("runs = %d, settles = %#v, want none", len(h.grantExec.calls), h.grants.settleReqs)
	}
	wantLog := fmt.Sprintf("batch.auction_grant_known id=%q order_id=%q grant_id=%q", created.ID, orderID, grant.GrantID)
	if got := countLogLines(h, wantLog); got != 1 {
		t.Fatalf("lines %q = %d, want 1; logs = %v", wantLog, got, h.logLines())
	}
	if state := auctionGrantState(t, h, created.ID, grant.GrantID); state != auctionGrantStateDone {
		t.Fatalf("grant state = %q, want %q", state, auctionGrantStateDone)
	}
}

// listFailingStore refuses to list while fail is set.
type listFailingStore struct {
	ObjectStore
	fail atomic.Bool
}

func (s *listFailingStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if s.fail.Load() {
		return nil, "", errors.New("storage unavailable")
	}
	return s.ObjectStore.List(ctx, prefix, limit, pageToken)
}

// A scan whose page could not be listed starts at the first page next time,
// and the place it remembered inside the later page goes with the page:
// kept, it would hide every job of the first page that sorts before it.
func TestAuctionWorkerScanForgetsItsPlaceWhenAPageCannotBeListed(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	store := &listFailingStore{ObjectStore: h.service.store}
	h.service.store = store
	created := h.createPoolBatch(t, validPoolCreateBody())
	markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.NextAttemptAt = h.clock.Now().Add(-time.Second).Unix() })
	// What a scan that stopped inside a second page leaves behind: the
	// page's token and the name of the last job it dealt with there.
	h.service.auctionWorker.scanPageToken = auctionActiveJobName(created.ID)
	h.service.auctionWorker.scanAfterName = auctionActivePrefix + "~"

	store.fail.Store(true)
	runAuctionTickAndWait(t.Context(), h.service)
	if got := len(h.grants.claimReqs); got != 0 {
		t.Fatalf("control: claims = %d while the page could not be listed, want none", got)
	}

	store.fail.Store(false)
	h.clock.Advance(defaultAuctionScanInterval)
	runAuctionTickAndWait(t.Context(), h.service)
	if got := len(h.grants.claimReqs); got != 1 || h.grants.claimReqs[0].OrderID != created.Pool.OrderID {
		t.Fatalf("claims = %#v, want the due job of the first page taken up by the next scan", h.grants.claimReqs)
	}
}

// newHeartbeatFailureHarness returns a harness and a function that, called
// while a job is held, lets the job's heartbeat run once against a storage
// that refuses its write, and waits until the heartbeat has failed. The
// lease is not lost to anyone by that; its context has ended.
func newHeartbeatFailureHarness(t *testing.T) (*workerHarness, func()) {
	t.Helper()
	wake := make(chan struct{})
	failed := make(chan struct{})
	var failedOnce, failOnce sync.Once
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
		logf := opts.Logf
		opts.Logf = func(format string, args ...any) {
			logf(format, args...)
			if strings.HasPrefix(format, "batch.auction_lease_renewal_failed ") {
				failedOnce.Do(func() { close(failed) })
			}
		}
	})
	h.service.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error {
		select {
		case <-wake:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return h, func() {
		failOnce.Do(func() {
			failNextJobWrite(h, errors.New("storage unavailable"))
			close(wake)
			select {
			case <-failed:
			case <-time.After(30 * time.Second):
				t.Error("control: the heartbeat's write did not fail")
			}
		})
	}
}

// Once the lease's context has ended, the pass over a registration that was
// never confirmed writes nothing more to the job: it does not let it go, and
// above all it does not delete it, although the answers would end the
// record.
func TestAuctionSweepWritesNothingToTheJobOnceItsLeaseContextEnded(t *testing.T) {
	t.Parallel()
	h, failHeartbeat := newHeartbeatFailureHarness(t)
	aj := seedRegisteringAuctionJob(t, h, "batch_pool_55555555555555555555555555555555")
	notFound := &trustedrouter.ControlPlaneError{StatusCode: http.StatusNotFound, Type: "order_not_found", Message: "no such order"}
	h.orders.cancelFn = func(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
		failHeartbeat()
		return nil, notFound
	}
	h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return nil, notFound
	}
	h.clock.Advance(defaultAuctionSweepGrace + time.Second)

	runAuctionTickAndWait(t.Context(), h.service)

	if got := countLogLines(h, `batch.auction_lease_renewal_failed id="`+aj.ID+`"`); got != 1 || len(h.orders.cancelReqs) != 1 {
		t.Fatalf("control: failed heartbeat lines = %d, cancel calls = %d, want 1 and 1", got, len(h.orders.cancelReqs))
	}
	if !registeringRecordKept(t, h, aj) || countLogLines(h, "batch.auction_registering_ended ") != 0 {
		t.Fatal("the record was deleted after the lease's context had ended")
	}
	if got := readActiveAuctionJob(t, h, aj.ID); got.LeaseOwner != "pool-worker-1" || got.NextAttemptAt != 0 {
		t.Fatalf("job owner=%q next attempt=%d: the job was written to after its lease's context ended", got.LeaseOwner, got.NextAttemptAt)
	}
}

// The same at the deadline: the job is not let go once the lease's context
// has ended.
func TestAuctionDeadlineWritesNothingToTheJobOnceItsLeaseContextEnded(t *testing.T) {
	t.Parallel()
	h, failHeartbeat := newHeartbeatFailureHarness(t)
	created := h.createPoolBatch(t, validPoolCreateBody())
	markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
	h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		failHeartbeat()
		return nil, errors.New("connection reset")
	}

	h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

	if got := countLogLines(h, `batch.auction_lease_renewal_failed id="`+created.ID+`"`); got != 1 || len(h.orders.statusReqs) != 1 {
		t.Fatalf("control: failed heartbeat lines = %d, status calls = %d, want 1 and 1", got, len(h.orders.statusReqs))
	}
	if got := readActiveAuctionJob(t, h, created.ID); got.LeaseOwner != "pool-worker-1" || got.NextAttemptAt != 0 {
		t.Fatalf("job owner=%q next attempt=%d: the job was written to after its lease's context ended", got.LeaseOwner, got.NextAttemptAt)
	}
}

// Before a request runs at the spot price, storage is asked for its result.
// The trace: at the deadline the first instance's claim is in flight while
// its job lease runs out; the second instance takes the job, is given the
// grant, delivers request 0 under it and settles, runs request 1 at the spot
// price and finishes the batch; then the first instance's claim returns no
// grant. It must not run request 0 at the spot price: a granted run makes no
// control-plane call under the request's key, so the spot run would be
// charged on top of the grant. The first row is stopped by the clock as
// well; in the second the first instance's clock is behind by more than the
// margin, and only storage stops it.
func TestAuctionWorkerSpotFallbackRunsNoRequestWhoseResultIsStored(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		sharedAdvance time.Duration
		secondAhead   time.Duration
	}{
		{"the first instance's clock shows its job lease as run out", 125 * time.Second, 0},
		{"the first instance's clock is behind by more than the margin", 0, 125 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			one := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			two := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
				opts.Concurrency = 1
				opts.WorkerID = "pool-worker-2"
			})
			two.service.store = one.store
			two.service.now = func() time.Time { return one.clock.Now().Add(tc.secondAhead) }

			created := one.createPoolBatch(t, validPoolCreateBody())
			order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
			markAuctionJob(t, one, created.ID, func(job *auctionJob) { job.ExpiresAt = one.clock.Now().Add(-time.Second).Unix() })
			expired := func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
			}
			one.orders.statusFn = expired
			two.orders.statusFn = expired
			two.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_taken", order.OrderID, 1), nil)
			two.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(grant.Model)
			}
			var firstClaims atomic.Int32
			one.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if firstClaims.Add(1) == 1 {
					one.clock.Advance(tc.sharedAdvance)
					two.service.processAuctionReadyOrder(t.Context(), order)
				}
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}

			one.service.processAuctionReadyOrder(t.Context(), order)

			// Control: the second instance did all of it.
			if got := two.grants.settleReqs; len(got) != 1 || got[0].GrantID != "grant_taken" || got[0].DeliveredQuantity != 1 {
				t.Fatalf("control: the second instance's settle requests = %#v, want the grant settled with one request", got)
			}
			if got := len(two.ordExec.calls); got != 1 {
				t.Fatalf("control: the second instance's spot requests = %d, want the one for request 1", got)
			}
			checkpoint, kept := keptAuctionItemResult(t, one, created.ID, 0)
			if !kept || checkpoint.GrantID != "grant_taken" {
				t.Fatalf("control: request 0 kept=%t under grant %q, want the second instance's grant", kept, checkpoint.GrantID)
			}
			if firstClaims.Load() != 1 {
				t.Fatalf("control: the first instance's claims = %d, want the one that was in flight", firstClaims.Load())
			}
			// The first instance charged nothing: no request at the spot
			// price, no settlement.
			if got := len(one.ordExec.calls); got != 0 {
				t.Fatalf("the first instance ran %d requests at the spot price; request 0 was delivered and settled under a grant", got)
			}
			if got := one.grants.settleReqs; len(got) != 0 {
				t.Fatalf("the first instance sent settlements: %#v", got)
			}
			got, apiErr := getBatchForTest(t.Context(), two.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
				t.Fatalf("batch = %#v err = %#v, want completed with two results", got, apiErr)
			}
		})
	}
}

// The other direction: when another writer keeps a spot result for request 0
// in the job while a granted run is executing request 0, the granted run's job
// write is refused by storage, so request 0 is neither counted nor settled
// under the grant and the kept spot result stands.
func TestAuctionWorkerGrantedResultRefusedByJobIsNotSettledUnderTheGrant(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID
	h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_refused_write", orderID, 2), nil)
	var runs atomic.Int32
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		if runs.Add(1) == 1 {
			// While request 0 runs under the grant, another writer keeps a
			// spot result for request 0 in the active job.
			spot := Result{
				ID:       resultID(created.ID, "secret-custom-0"),
				CustomID: "secret-custom-0",
				Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-spot", Body: map[string]any{"id": "chatcmpl-spot"}},
			}
			seedAuctionKeptItem(t, h, created.ID, 0, "99-1", spot, "", auctionCappedTokens{})
		}
		return deliveredOutcome(grant.Model)
	}

	h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: orderID, BatchID: created.ID})

	if len(h.grants.settleReqs) != 0 {
		t.Fatalf("settle requests = %#v, want none after job was lost", h.grants.settleReqs)
	}
	checkpoint, kept := keptAuctionItemResult(t, h, created.ID, 0)
	if !kept || checkpoint.GrantID != "" || checkpoint.Result.Response == nil || checkpoint.Result.Response.RequestID != "req-spot" {
		t.Fatalf("request 0's kept result = (%#v, kept=%t), want the spot run's, naming no grant", checkpoint, kept)
	}
	if _, kept1 := keptAuctionItemResult(t, h, created.ID, 1); kept1 {
		t.Fatal("request 1 was kept after job was lost")
	}
}

// At the deadline the status word alone does not end an order. An order that
// expired or was canceled can still have a grant on offer or claimed, and
// such a grant is settled with a charge. So after the claims at the
// deadline, with requests still open, the status is asked again, and no
// request runs at the spot price and the batch does not end until the order
// is ended and `quantity - filled_quantity - open_quantity`, the work that is
// out under a grant, is zero.
func TestAuctionDeadlineWaitsWhileWorkOfTheOrderIsUnderAGrant(t *testing.T) {
	t.Parallel()
	type answer = trustedrouter.AuctionOrderStatusResult
	for _, tc := range []struct {
		name       string
		onDeadline string
		status     answer
		wantSpot   int
		wantEnd    string // "" when the batch must still be waiting
		wantReason string // the reason the waiting pass logs
		wantCalls  [2]int // status calls and claims of a waiting pass
	}{
		{"control: expired, nothing under a grant", "spot",
			answer{Status: "expired", Quantity: 2, OpenQuantity: 2}, 2, StatusCompleted, "", [2]int{}},
		{"control: canceled, nothing under a grant", "spot",
			answer{Status: "canceled", Quantity: 2, FilledQuantity: 1, OpenQuantity: 1}, 0, StatusExpired, "", [2]int{}},
		{"control: rejected, an order that never rested", "spot",
			answer{Status: "rejected"}, 0, StatusExpired, "", [2]int{}},
		{"expired, one request's work under a grant", "spot",
			answer{Status: "expired", Quantity: 2, OpenQuantity: 1}, 0, "", "work_under_grant", [2]int{2, 1}},
		{"expired, to end without the spot price, work under a grant", "cancel",
			answer{Status: "expired", Quantity: 2, OpenQuantity: 1}, 0, "", "work_under_grant", [2]int{2, 1}},
		{"canceled, work under a grant", "spot",
			answer{Status: "canceled", Quantity: 2, FilledQuantity: 1}, 0, "", "work_under_grant", [2]int{2, 1}},
		{"expired, an answer without numbers", "spot",
			answer{Status: "expired"}, 0, "", "status_numbers", [2]int{2, 1}},
		{"expired, a negative number", "spot",
			answer{Status: "expired", Quantity: 2, FilledQuantity: -1, OpenQuantity: 3}, 0, "", "status_numbers", [2]int{2, 1}},
		{"expired, more filled and open than there is", "spot",
			answer{Status: "expired", Quantity: 2, FilledQuantity: 1, OpenQuantity: 2}, 0, "", "status_numbers", [2]int{2, 1}},
		// No order is larger than a batch can be.
		{"control: expired, as large as a batch can be", "spot",
			answer{Status: "expired", Quantity: maxBatchRequests, OpenQuantity: maxBatchRequests}, 2, StatusCompleted, "", [2]int{}},
		{"expired, larger than a batch can be", "spot",
			answer{Status: "expired", Quantity: maxBatchRequests + 1, FilledQuantity: 1, OpenQuantity: maxBatchRequests}, 0, "", "status_numbers", [2]int{2, 1}},
		{"expired, numbers whose difference does not fit", "spot",
			answer{Status: "expired", Quantity: 1, FilledQuantity: math.MaxInt, OpenQuantity: math.MaxInt}, 0, "", "status_numbers", [2]int{2, 1}},
		{"filled, with requests still open here", "spot",
			answer{Status: "filled", Quantity: 2, FilledQuantity: 2}, 0, "", "order_filled", [2]int{2, 1}},
		{"still open in the book: no claim, no second answer", "spot",
			answer{Status: "partially_filled", Quantity: 2, FilledQuantity: 1, OpenQuantity: 1}, 0, "", "order_open", [2]int{1, 0}},
		{"a status word the gateway does not know", "spot",
			answer{Status: "held", Quantity: 2, OpenQuantity: 2}, 0, "", "status_unknown", [2]int{1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			h.orders.statusNumbersAsGiven = true
			body := bytes.Replace(validPoolCreateBody(), []byte(`"on_deadline": "spot"`), []byte(`"on_deadline": "`+tc.onDeadline+`"`), 1)
			created := h.createPoolBatch(t, body)
			if created.Pool.OnDeadline != tc.onDeadline {
				t.Fatalf("control: the batch's on_deadline = %q, want %q", created.Pool.OnDeadline, tc.onDeadline)
			}
			order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
			markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			var lapsed atomic.Bool
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				res := tc.status
				res.OrderID = req.OrderID
				if lapsed.Load() {
					// The grant lapsed: its work is back with the order.
					res = answer{OrderID: req.OrderID, Status: "expired", Quantity: 2, OpenQuantity: 2}
				}
				return &res, nil
			}

			h.service.processAuctionReadyOrder(t.Context(), order)

			if got := len(h.ordExec.calls); got != tc.wantSpot {
				t.Fatalf("requests at the spot price = %d, want %d", got, tc.wantSpot)
			}
			waiting := countLogLines(h, "batch.auction_deadline_waiting ")
			if tc.wantEnd != "" {
				got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
				if apiErr != nil || got.Status != tc.wantEnd || waiting != 0 {
					t.Fatalf("batch = %#v err = %#v, waiting lines = %d, want status %q and no waiting line", got, apiErr, waiting, tc.wantEnd)
				}
				return
			}
			// The batch waits: the job is still there, let go with a retry,
			// and the pass logged its one line with the reason.
			aj := readActiveAuctionJob(t, h, created.ID)
			if aj.LeaseOwner != "" || aj.NextAttemptAt == 0 || len(h.orders.statusReqs) != tc.wantCalls[0] || len(h.grants.claimReqs) != tc.wantCalls[1] {
				t.Fatalf("job owner=%q next attempt=%d, status calls=%d, claims=%d, want the job let go with a retry after %d status calls and %d claims",
					aj.LeaseOwner, aj.NextAttemptAt, len(h.orders.statusReqs), len(h.grants.claimReqs), tc.wantCalls[0], tc.wantCalls[1])
			}
			line := fmt.Sprintf("batch.auction_deadline_waiting id=%q order_id=%q status=%q reason=%q quantity=%d filled_quantity=%d open_quantity=%d",
				created.ID, created.Pool.OrderID, tc.status.Status, tc.wantReason, tc.status.Quantity, tc.status.FilledQuantity, tc.status.OpenQuantity)
			if waiting != 1 || countLogLines(h, line) != 1 {
				t.Fatalf("waiting lines = %d, of which %q: %d; want that one line", waiting, line, countLogLines(h, line))
			}
			if tc.onDeadline != "spot" {
				return
			}
			// Once the order is ended with nothing under a grant, the next
			// pass runs the open requests at the spot price.
			lapsed.Store(true)
			h.clock.Advance(defaultAuctionRetryDelay)
			h.service.processAuctionReadyOrder(t.Context(), order)
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted || len(h.ordExec.calls) != 2 {
				t.Fatalf("after the grant lapsed: batch = %#v err = %#v, spot requests = %d, want completed with both requests run", got, apiErr, len(h.ordExec.calls))
			}
		})
	}
}

// An unkept result object in storage does not count for the spot fallback:
// while the job still belongs to this lease, spot runs every pending request
// and serves its own results, and once another writer owns the job, spot runs
// nothing.
func TestAuctionWorkerSpotFallbackIgnoresUnkeptResultAndChecksJobOwnership(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		takeJob     bool
		wantSpotRun int
	}{
		{"unkept object on disk while job still owned: spot runs both and serves its own", false, 2},
		{"job taken before spot starts: spot runs nothing", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
			}
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				other := Result{
					ID:       resultID(created.ID, "secret-custom-0"),
					CustomID: "secret-custom-0",
					Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-unkept", Body: map[string]any{"id": "chatcmpl-unkept"}},
				}
				if _, err := h.service.storeAuctionItemCheckpoint(t.Context(), created.ID, 0, "99-1", other, "grant_other", auctionCappedTokens{Input: 7, Output: 3}); err != nil {
					t.Errorf("control: unkept result: %v", err)
				}
				if tc.takeJob {
					markAuctionJob(t, h, created.ID, func(job *auctionJob) {
						job.LeaseOwner = "other-worker"
						job.LeaseUntil = h.clock.Now().Add(5 * time.Minute).Unix()
					})
				}
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

			if got := len(h.ordExec.calls); got != tc.wantSpotRun {
				t.Fatalf("requests at the spot price = %d, want %d", got, tc.wantSpotRun)
			}
			if tc.takeJob {
				if _, kept := keptAuctionItemResult(t, h, created.ID, 0); kept {
					t.Fatal("request 0 was kept after job ownership was lost")
				}
				return
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 || got.RequestCounts.Completed != 2 || got.RequestCounts.Failed != 0 {
				t.Fatalf("batch = %#v err = %#v, want completed with both requests", got, apiErr)
			}
			if got.Results[0].Response == nil || got.Results[0].Response.RequestID != "req-spot" {
				t.Fatalf("request 0's result = %#v, want the spot run's result (not the unkept object)", got.Results[0])
			}
		})
	}
}
