package batch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// fakeReadyControlPlane holds ready orders sorted by order id and answers
// Limit and AfterOrderID as the control plane does.
type fakeReadyControlPlane struct {
	mu     sync.Mutex
	orders []trustedrouter.AuctionReadyOrder
	calls  []trustedrouter.AuctionOrdersReadyRequest
	// beforeAnswer runs before each answer; when handled is true its result
	// is returned directly instead of slicing orders.
	beforeAnswer func(req trustedrouter.AuctionOrdersReadyRequest, callNum int) (res *trustedrouter.AuctionOrdersReadyResult, err error, handled bool)
}

func newFakeReadyControlPlane(orders []trustedrouter.AuctionReadyOrder) *fakeReadyControlPlane {
	cp := append([]trustedrouter.AuctionReadyOrder(nil), orders...)
	slices.SortFunc(cp, func(a, b trustedrouter.AuctionReadyOrder) int {
		return cmp.Compare(a.OrderID, b.OrderID)
	})
	return &fakeReadyControlPlane{orders: cp}
}

func (f *fakeReadyControlPlane) add(order trustedrouter.AuctionReadyOrder) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, existing := range f.orders {
		if existing.OrderID == order.OrderID {
			f.orders[i] = order
			return
		}
	}
	f.orders = append(f.orders, order)
	slices.SortFunc(f.orders, func(a, b trustedrouter.AuctionReadyOrder) int {
		return cmp.Compare(a.OrderID, b.OrderID)
	})
}

func (f *fakeReadyControlPlane) remove(orderID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.orders = slices.DeleteFunc(f.orders, func(o trustedrouter.AuctionReadyOrder) bool {
		return o.OrderID == orderID
	})
}

func (f *fakeReadyControlPlane) resetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func (f *fakeReadyControlPlane) snapshotCalls() []trustedrouter.AuctionOrdersReadyRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]trustedrouter.AuctionOrdersReadyRequest(nil), f.calls...)
}

func (f *fakeReadyControlPlane) afterIDs() []string {
	calls := f.snapshotCalls()
	out := make([]string, len(calls))
	for i, c := range calls {
		out[i] = c.AfterOrderID
	}
	return out
}

func (f *fakeReadyControlPlane) ready(
	_ context.Context,
	req trustedrouter.AuctionOrdersReadyRequest,
) (*trustedrouter.AuctionOrdersReadyResult, error) {
	f.mu.Lock()
	callNum := len(f.calls)
	f.calls = append(f.calls, req)
	hook := f.beforeAnswer
	f.mu.Unlock()

	if hook != nil {
		if res, err, handled := hook(req, callNum); handled {
			return res, err
		}
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	start := 0
	if req.AfterOrderID != "" {
		start, _ = slices.BinarySearchFunc(f.orders, req.AfterOrderID, func(o trustedrouter.AuctionReadyOrder, target string) int {
			return cmp.Compare(o.OrderID, target)
		})
		for start < len(f.orders) && f.orders[start].OrderID <= req.AfterOrderID {
			start++
		}
	}
	limit := req.Limit
	if limit <= 0 {
		return &trustedrouter.AuctionOrdersReadyResult{}, nil
	}
	end := min(start+limit, len(f.orders))
	page := append([]trustedrouter.AuctionReadyOrder(nil), f.orders[start:end]...)
	return &trustedrouter.AuctionOrdersReadyResult{Orders: page}, nil
}

func readyOrderAt(n int) trustedrouter.AuctionReadyOrder {
	return trustedrouter.AuctionReadyOrder{
		OrderID: fmt.Sprintf("pool_%032x", n),
		BatchID: fmt.Sprintf("batch_pool_%032x", n),
	}
}

func activeOrderTracker(h *workerHarness) (startedCount func() map[string]int, reset func()) {
	var mu sync.Mutex
	counts := map[string]int{}
	h.service.store = &recordingActiveReadStore{
		ObjectStore: h.service.store,
		onGet: func(name string) {
			batchID, ok := auctionBatchIDFromActiveObject(name)
			if !ok {
				return
			}
			mu.Lock()
			counts[auctionOrderIDForBatch(batchID)]++
			mu.Unlock()
		},
	}
	startedCount = func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		out := make(map[string]int, len(counts))
		for k, v := range counts {
			out[k] = v
		}
		return out
	}
	reset = func() {
		mu.Lock()
		clear(counts)
		mu.Unlock()
	}
	return startedCount, reset
}

func TestAuctionReadyReadsAll12345OrdersInOneTick(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
		o.JobWorkers = auctionReadyLimit + 1
		a.ScanInterval = 24 * time.Hour
	})
	h.service.auctionWorker.lastScan = h.clock.Now()
	counts, resetCounts := activeOrderTracker(h)

	const total = 12_345
	orders := readyOrdersForTest(total)
	cp := newFakeReadyControlPlane(orders)
	cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, callNum int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
		if callNum > 0 {
			h.service.waitAuctionWorkerIdle()
		}
		return nil, nil, false
	}
	h.grants.readyFn = cp.ready

	if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
		t.Fatalf("wait = %v, want live interval %v", wait, h.service.auction.LivePollInterval)
	}

	got := counts()
	if len(got) != total {
		t.Fatalf("reached %d distinct orders in one tick, want %d", len(got), total)
	}
	for _, o := range orders {
		if got[o.OrderID] != 1 {
			t.Fatalf("order %q started %d times, want 1", o.OrderID, got[o.OrderID])
		}
	}
	calls := cp.snapshotCalls()
	wantPages := (total + auctionReadyLimit - 1) / auctionReadyLimit
	if len(calls) != wantPages {
		t.Fatalf("orders/ready calls = %d, want %d", len(calls), wantPages)
	}
	for i, call := range calls {
		if call.Limit != auctionReadyLimit {
			t.Fatalf("call %d limit = %d, want %d", i, call.Limit, auctionReadyLimit)
		}
		wantAfter := ""
		if i > 0 {
			wantAfter = orders[i*auctionReadyLimit-1].OrderID
		}
		if call.AfterOrderID != wantAfter {
			t.Fatalf("call %d after_order_id = %q, want %q", i, call.AfterOrderID, wantAfter)
		}
	}
	if h.service.auctionWorker.readyAfterOrder != "" {
		t.Fatalf("readyAfterOrder after full pass = %q, want empty", h.service.auctionWorker.readyAfterOrder)
	}

	// Next tick starts from the head again.
	cp.resetCalls()
	resetCounts()
	runAuctionTickAndWait(t.Context(), h.service)
	if after := cp.afterIDs(); len(after) != wantPages || after[0] != "" {
		t.Fatalf("second tick after_order_ids len=%d first=%q, want len=%d first empty", len(after), after[0], wantPages)
	}
	if len(counts()) != total {
		t.Fatalf("second tick reached %d orders, want %d", len(counts()), total)
	}
}

func TestAuctionReadyOneBusyWorkerReachesEveryOrderAcrossTicks(t *testing.T) {
	t.Parallel()

	t.Run("goes_on_across_ticks_without_restarting_from_head", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		st := &blockingActiveReadStore{
			ObjectStore: h.service.store,
			started:     make(chan string, 1),
			release:     make(chan struct{}),
		}
		h.service.store = st

		orders := readyOrdersForTest(5)
		cp := newFakeReadyControlPlane(orders)
		h.grants.readyFn = cp.ready

		var started []string
		for tick := range 7 {
			wait := h.service.runAuctionTick(t.Context())
			if wait != h.service.auction.LivePollInterval {
				t.Fatalf("tick %d wait = %v, want live interval", tick, wait)
			}
			name := <-st.started
			started = append(started, name)
			st.release <- struct{}{}
			h.service.waitAuctionWorkerIdle()
		}

		wantStarted := []string{
			auctionActiveJobName(orders[0].BatchID),
			auctionActiveJobName(orders[1].BatchID),
			auctionActiveJobName(orders[2].BatchID),
			auctionActiveJobName(orders[3].BatchID),
			auctionActiveJobName(orders[4].BatchID),
			auctionActiveJobName(orders[0].BatchID),
			auctionActiveJobName(orders[1].BatchID),
		}
		if !slices.Equal(started, wantStarted) {
			t.Fatalf("started = %q, want %q", started, wantStarted)
		}
		wantAfter := []string{
			"",
			orders[0].OrderID,
			orders[1].OrderID,
			orders[2].OrderID,
			orders[3].OrderID,
			"",
			orders[0].OrderID,
		}
		if gotAfter := cp.afterIDs(); !slices.Equal(gotAfter, wantAfter) {
			t.Fatalf("after_order_ids = %q, want %q", gotAfter, wantAfter)
		}
	})

	t.Run("busy_before_first_page_still_reads_one_page_and_starts_nothing", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		st := &blockingActiveReadStore{
			ObjectStore: h.service.store,
			started:     make(chan string, 2),
			release:     make(chan struct{}),
		}
		h.service.store = st

		orders := readyOrdersForTest(3)
		cp := newFakeReadyControlPlane(orders)
		var nextErr error
		cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, _ int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
			if nextErr != nil {
				return nil, nextErr, true
			}
			return nil, nil, false
		}
		h.grants.readyFn = cp.ready

		// Tick 1 fills the only worker with orders[0].
		h.service.runAuctionTick(t.Context())
		if got := <-st.started; got != auctionActiveJobName(orders[0].BatchID) {
			t.Fatalf("tick 1 started %q, want %q", got, orders[0].BatchID)
		}

		// Tick 2 while worker is busy: still reads one page and starts nothing.
		cp.resetCalls()
		if wait := h.service.runAuctionTick(t.Context()); wait != h.service.auction.LivePollInterval {
			t.Fatalf("tick 2 wait = %v, want live interval", wait)
		}
		if got := cp.afterIDs(); !slices.Equal(got, []string{orders[0].OrderID}) {
			t.Fatalf("tick 2 after_order_ids = %q, want [%q]", got, orders[0].OrderID)
		}
		if h.service.auctionWorker.readyAfterOrder != orders[0].OrderID {
			t.Fatalf("readyAfterOrder after busy tick = %q, want %q", h.service.auctionWorker.readyAfterOrder, orders[0].OrderID)
		}

		// Tick 3 while worker is still busy and control plane errors: enters quiet.
		cp.resetCalls()
		nextErr = errors.New("connection refused")
		if wait := h.service.runAuctionTick(t.Context()); wait != h.service.auction.QuietPollInterval {
			t.Fatalf("tick 3 wait = %v, want quiet interval", wait)
		}
		if !h.service.auctionWorker.quiet {
			t.Fatal("worker did not enter quiet on error while pool was full")
		}
		if got := cp.afterIDs(); !slices.Equal(got, []string{orders[0].OrderID}) {
			t.Fatalf("tick 3 after_order_ids = %q, want [%q]", got, orders[0].OrderID)
		}
		select {
		case unexpected := <-st.started:
			t.Fatalf("started %q while the only worker was busy", unexpected)
		default:
		}

		// Release worker; tick 4 recovers live and starts orders[1].
		st.release <- struct{}{}
		h.service.waitAuctionWorkerIdle()
		nextErr = nil
		cp.resetCalls()
		if wait := h.service.runAuctionTick(t.Context()); wait != h.service.auction.LivePollInterval {
			t.Fatalf("tick 4 wait = %v, want live interval", wait)
		}
		if h.service.auctionWorker.quiet {
			t.Fatal("worker stayed quiet after tick 4 succeeded")
		}
		if got := <-st.started; got != auctionActiveJobName(orders[1].BatchID) {
			t.Fatalf("tick 4 started %q, want %q", got, orders[1].BatchID)
		}
		st.release <- struct{}{}
		h.service.waitAuctionWorkerIdle()
	})
}

func TestAuctionReadyOrdersLeavingAndJoiningBetweenTicks(t *testing.T) {
	t.Parallel()

	t.Run("kept_place_order_leaves_between_ticks", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		st := &blockingActiveReadStore{
			ObjectStore: h.service.store,
			started:     make(chan string, 1),
			release:     make(chan struct{}),
		}
		h.service.store = st

		o2, o4, o6, o8 := readyOrderAt(2), readyOrderAt(4), readyOrderAt(6), readyOrderAt(8)
		cp := newFakeReadyControlPlane([]trustedrouter.AuctionReadyOrder{o2, o4, o6, o8})
		h.grants.readyFn = cp.ready

		// Tick 1 starts o2; tick 2 starts o4 (kept place becomes o4).
		for _, want := range []trustedrouter.AuctionReadyOrder{o2, o4} {
			h.service.runAuctionTick(t.Context())
			if got := <-st.started; got != auctionActiveJobName(want.BatchID) {
				t.Fatalf("started %q, want %q", got, want.BatchID)
			}
			st.release <- struct{}{}
			h.service.waitAuctionWorkerIdle()
		}

		// Remove o4 (the kept place) before tick 3.
		cp.remove(o4.OrderID)
		cp.resetCalls()
		h.service.runAuctionTick(t.Context())
		if got := <-st.started; got != auctionActiveJobName(o6.BatchID) {
			t.Fatalf("tick 3 started %q after kept place left, want %q", got, o6.BatchID)
		}
		if got := cp.afterIDs(); !slices.Equal(got, []string{o4.OrderID}) {
			t.Fatalf("tick 3 after_order_ids = %q, want [%q]", got, o4.OrderID)
		}
		st.release <- struct{}{}
		h.service.waitAuctionWorkerIdle()
	})

	t.Run("kept_place_order_leaves_and_wrap_stops_at_first_order_not_below_it", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = auctionReadyLimit + 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		counts, resetCounts := activeOrderTracker(h)

		// 600 orders; tick 1 stops after page 1 (time limit) at order 500.
		orders := readyOrdersForTest(600)
		cp := newFakeReadyControlPlane(orders)
		advanceClock := true
		cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, callNum int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
			if callNum > 0 {
				h.service.waitAuctionWorkerIdle()
			}
			if advanceClock {
				h.clock.Advance(auctionReadyTimeLimit)
			}
			return nil, nil, false
		}
		h.grants.readyFn = cp.ready

		runAuctionTickAndWait(t.Context(), h.service)
		kept := orders[499].OrderID
		if h.service.auctionWorker.readyAfterOrder != kept {
			t.Fatalf("control: readyAfterOrder = %q, want %q", h.service.auctionWorker.readyAfterOrder, kept)
		}

		// Remove the kept place (order 500) and add order 0 (before the head)
		// before tick 2.
		cp.remove(kept)
		newBefore := readyOrderAt(0)
		cp.add(newBefore)
		advanceClock = false
		cp.resetCalls()
		resetCounts()

		runAuctionTickAndWait(t.Context(), h.service)

		got := counts()
		// Tick 2 should start orders 501..600 (100), wrap to head and start
		// newBefore + orders 1..499 (500), and stop when it sees order 501
		// (>= kept) without starting order 501 a second time.
		if len(got) != 600 {
			t.Fatalf("tick 2 reached %d distinct orders, want 600", len(got))
		}
		if got[newBefore.OrderID] != 1 {
			t.Fatalf("new order before kept place started %d times, want 1", got[newBefore.OrderID])
		}
		if got[kept] != 0 {
			t.Fatalf("removed order %q started %d times, want 0", kept, got[kept])
		}
		for i, o := range orders {
			if i == 499 {
				continue
			}
			if got[o.OrderID] != 1 {
				t.Fatalf("order %d (%q) started %d times, want 1", i+1, o.OrderID, got[o.OrderID])
			}
		}
		if h.service.auctionWorker.readyAfterOrder != "" {
			t.Fatalf("readyAfterOrder after wrap = %q, want empty", h.service.auctionWorker.readyAfterOrder)
		}
	})

	t.Run("new_order_joins_before_kept_place_with_one_worker", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		st := &blockingActiveReadStore{
			ObjectStore: h.service.store,
			started:     make(chan string, 1),
			release:     make(chan struct{}),
		}
		h.service.store = st

		o2, o4, o6 := readyOrderAt(2), readyOrderAt(4), readyOrderAt(6)
		cp := newFakeReadyControlPlane([]trustedrouter.AuctionReadyOrder{o2, o4, o6})
		h.grants.readyFn = cp.ready

		// Tick 1 starts o2 (kept place = o2).
		h.service.runAuctionTick(t.Context())
		if got := <-st.started; got != auctionActiveJobName(o2.BatchID) {
			t.Fatalf("tick 1 started %q, want %q", got, o2.BatchID)
		}
		st.release <- struct{}{}
		h.service.waitAuctionWorkerIdle()

		// A new order o1 joins before o2.
		o1 := readyOrderAt(1)
		cp.add(o1)

		var started []string
		for range 3 {
			h.service.runAuctionTick(t.Context())
			started = append(started, <-st.started)
			st.release <- struct{}{}
			h.service.waitAuctionWorkerIdle()
		}
		want := []string{
			auctionActiveJobName(o4.BatchID),
			auctionActiveJobName(o6.BatchID),
			auctionActiveJobName(o1.BatchID),
		}
		if !slices.Equal(started, want) {
			t.Fatalf("started = %q, want %q", started, want)
		}
	})
}

func TestAuctionReadyWrapReadsHeadOnlyUpToStartPlace(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
		o.JobWorkers = auctionReadyLimit + 1
		a.ScanInterval = 24 * time.Hour
	})
	h.service.auctionWorker.lastScan = h.clock.Now()
	counts, resetCounts := activeOrderTracker(h)

	// 1,250 orders. Tick 1 reads 2 pages (orders 1..1000) and stops on the time
	// limit so readyAfterOrder = orders[999].OrderID (order 1000).
	orders := readyOrdersForTest(1_250)
	cp := newFakeReadyControlPlane(orders)
	stepClock := 5 * time.Second
	cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, callNum int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
		if callNum > 0 {
			h.service.waitAuctionWorkerIdle()
		}
		if stepClock > 0 {
			h.clock.Advance(stepClock)
		}
		return nil, nil, false
	}
	h.grants.readyFn = cp.ready

	runAuctionTickAndWait(t.Context(), h.service)
	startPlace := orders[999].OrderID
	if h.service.auctionWorker.readyAfterOrder != startPlace {
		t.Fatalf("control: readyAfterOrder = %q, want %q", h.service.auctionWorker.readyAfterOrder, startPlace)
	}

	// Tick 2 has no time advance: reads after order 1000 (orders 1001..1250),
	// wraps to head (orders 1..500, then orders 501..999) and stops when it
	// reaches order 1000 without fetching a 4th page or re-starting order 1000.
	stepClock = 0
	cp.resetCalls()
	resetCounts()
	runAuctionTickAndWait(t.Context(), h.service)

	wantAfter := []string{
		startPlace,
		"",
		orders[499].OrderID,
	}
	if gotAfter := cp.afterIDs(); !slices.Equal(gotAfter, wantAfter) {
		t.Fatalf("tick 2 after_order_ids = %q, want %q", gotAfter, wantAfter)
	}
	got := counts()
	if got[startPlace] != 0 {
		t.Fatalf("startPlace order %q started %d times during wrap, want 0", startPlace, got[startPlace])
	}
	if len(got) != len(orders)-1 {
		t.Fatalf("tick 2 reached %d distinct orders, want %d", len(got), len(orders)-1)
	}
	for i, o := range orders {
		want := 1
		if i == 999 {
			want = 0
		}
		if got[o.OrderID] != want {
			t.Fatalf("order %d (%q) started %d times, want %d", i+1, o.OrderID, got[o.OrderID], want)
		}
	}
	if h.service.auctionWorker.readyAfterOrder != "" {
		t.Fatalf("readyAfterOrder after wrap = %q, want empty", h.service.auctionWorker.readyAfterOrder)
	}
}

func TestAuctionReadyTimeLimitEndsPassBetweenPages(t *testing.T) {
	t.Parallel()

	t.Run("stops_between_pages_and_next_tick_goes_on", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = auctionReadyLimit + 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		counts, resetCounts := activeOrderTracker(h)

		orders := readyOrdersForTest(2_300)
		cp := newFakeReadyControlPlane(orders)
		cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, callNum int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
			if callNum > 0 {
				h.service.waitAuctionWorkerIdle()
			}
			// 4s per page: page 0 (4s < 10s), page 1 (8s < 10s), page 2 (12s >= 10s -> stop).
			h.clock.Advance(4 * time.Second)
			return nil, nil, false
		}
		h.grants.readyFn = cp.ready

		// Tick 1: reads 3 pages (orders 1..1500) and stops at order 1500.
		if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
			t.Fatalf("tick 1 wait = %v, want live interval", wait)
		}
		wantTick1After := []string{"", orders[499].OrderID, orders[999].OrderID}
		if got := cp.afterIDs(); !slices.Equal(got, wantTick1After) {
			t.Fatalf("tick 1 after_order_ids = %q, want %q", got, wantTick1After)
		}
		if got := counts(); len(got) != 1_500 {
			t.Fatalf("tick 1 reached %d orders, want 1500", len(got))
		}
		if h.service.auctionWorker.readyAfterOrder != orders[1499].OrderID {
			t.Fatalf("tick 1 readyAfterOrder = %q, want %q", h.service.auctionWorker.readyAfterOrder, orders[1499].OrderID)
		}

		// Tick 2: goes on from order 1500 -> orders 1501..2000 (4s),
		// orders 2001..2300 (8s, short page -> wraps to ""),
		// orders 1..500 (12s >= 10s -> stops at order 500).
		cp.resetCalls()
		resetCounts()
		if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
			t.Fatalf("tick 2 wait = %v, want live interval", wait)
		}
		wantTick2After := []string{orders[1499].OrderID, orders[1999].OrderID, ""}
		if got := cp.afterIDs(); !slices.Equal(got, wantTick2After) {
			t.Fatalf("tick 2 after_order_ids = %q, want %q", got, wantTick2After)
		}
		got2 := counts()
		if len(got2) != 800+500 {
			t.Fatalf("tick 2 reached %d orders, want 1300 (800 tail + 500 head)", len(got2))
		}
		for i := 1500; i < 2300; i++ {
			if got2[orders[i].OrderID] != 1 {
				t.Fatalf("tick 2 missed tail order %d", i+1)
			}
		}
		for i := range 500 {
			if got2[orders[i].OrderID] != 1 {
				t.Fatalf("tick 2 missed wrapped head order %d", i+1)
			}
		}
		if h.service.auctionWorker.readyAfterOrder != orders[499].OrderID {
			t.Fatalf("tick 2 readyAfterOrder = %q, want %q", h.service.auctionWorker.readyAfterOrder, orders[499].OrderID)
		}
	})

	t.Run("first_page_is_always_read_even_if_it_exceeds_time_limit", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = auctionReadyLimit + 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		counts, _ := activeOrderTracker(h)

		orders := readyOrdersForTest(800)
		cp := newFakeReadyControlPlane(orders)
		cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, _ int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
			h.clock.Advance(auctionReadyTimeLimit)
			return nil, nil, false
		}
		h.grants.readyFn = cp.ready

		runAuctionTickAndWait(t.Context(), h.service)
		if got := cp.afterIDs(); !slices.Equal(got, []string{""}) {
			t.Fatalf("after_order_ids = %q, want single head page", got)
		}
		if len(counts()) != 500 {
			t.Fatalf("reached %d orders on first page, want 500", len(counts()))
		}
		if h.service.auctionWorker.readyAfterOrder != orders[499].OrderID {
			t.Fatalf("readyAfterOrder = %q, want %q", h.service.auctionWorker.readyAfterOrder, orders[499].OrderID)
		}
	})
}

func TestAuctionReadyErrorOnSecondPageQuietsAndKeepsPlace(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
		o.JobWorkers = auctionReadyLimit + 1
		a.ScanInterval = 24 * time.Hour
	})
	h.service.auctionWorker.lastScan = h.clock.Now()
	counts, resetCounts := activeOrderTracker(h)

	orders := readyOrdersForTest(1_200)
	cp := newFakeReadyControlPlane(orders)
	failSecondCall := true
	cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, callNum int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
		if callNum > 0 {
			h.service.waitAuctionWorkerIdle()
		}
		if failSecondCall && callNum == 1 {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable", Message: "off"}, true
		}
		return nil, nil, false
	}
	h.grants.readyFn = cp.ready

	// Tick 1: page 0 succeeds and starts orders 1..500; page 1 fails and quiets.
	if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.QuietPollInterval {
		t.Fatalf("tick 1 wait = %v, want quiet interval %v", wait, h.service.auction.QuietPollInterval)
	}
	if !h.service.auctionWorker.quiet {
		t.Fatal("worker did not enter quiet on second page error")
	}
	if got := counts(); len(got) != 500 {
		t.Fatalf("tick 1 started %d orders before second page failed, want 500", len(got))
	}
	kept := orders[499].OrderID
	if h.service.auctionWorker.readyAfterOrder != kept {
		t.Fatalf("readyAfterOrder after second page error = %q, want %q", h.service.auctionWorker.readyAfterOrder, kept)
	}
	foundQuiet := false
	for _, line := range h.logLines() {
		if strings.Contains(line, "batch.auction_quiet") && strings.Contains(line, `reason="switched_off"`) {
			foundQuiet = true
		}
	}
	if !foundQuiet {
		t.Fatalf("missing batch.auction_quiet log: %v", h.logLines())
	}

	// Tick 2: control plane answers again; resumes at kept place (order 500),
	// reads orders 501..1200, wraps to head for orders 1..499, and goes live.
	failSecondCall = false
	cp.resetCalls()
	resetCounts()
	if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
		t.Fatalf("tick 2 wait = %v, want live interval", wait)
	}
	if h.service.auctionWorker.quiet {
		t.Fatal("worker stayed quiet after tick 2 succeeded")
	}
	wantTick2After := []string{kept, orders[999].OrderID, ""}
	if got := cp.afterIDs(); !slices.Equal(got, wantTick2After) {
		t.Fatalf("tick 2 after_order_ids = %q, want %q", got, wantTick2After)
	}
	got2 := counts()
	if len(got2) != 1_199 {
		t.Fatalf("tick 2 reached %d orders, want 1199 (all except order 500)", len(got2))
	}
	if got2[kept] != 0 {
		t.Fatalf("kept order %q started %d times in tick 2, want 0", kept, got2[kept])
	}
	if h.service.auctionWorker.readyAfterOrder != "" {
		t.Fatalf("readyAfterOrder after tick 2 = %q, want empty", h.service.auctionWorker.readyAfterOrder)
	}
	foundLive := false
	for _, line := range h.logLines() {
		if line == "batch.auction_live" {
			foundLive = true
		}
	}
	if !foundLive {
		t.Fatalf("missing batch.auction_live log: %v", h.logLines())
	}
}

func TestAuctionReadyPageNotLeadingOnEndsPassAndResetsPlace(t *testing.T) {
	t.Parallel()

	t.Run("empty_last_order_id", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = auctionReadyLimit + 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		counts, _ := activeOrderTracker(h)

		calls := 0
		h.grants.readyFn = func(_ context.Context, _ trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			calls++
			if calls > 5 {
				t.Error("ready loop did not stop on empty last order id")
				return nil, errors.New("loop guard")
			}
			page := readyOrdersForTest(auctionReadyLimit)
			page[len(page)-1] = trustedrouter.AuctionReadyOrder{OrderID: "", BatchID: ""}
			return &trustedrouter.AuctionOrdersReadyResult{Orders: page}, nil
		}

		if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
			t.Fatalf("wait = %v, want live interval", wait)
		}
		if calls != 1 {
			t.Fatalf("orders/ready calls = %d, want 1", calls)
		}
		if len(counts()) != 0 {
			t.Fatalf("started %d orders from a page with empty last id, want 0", len(counts()))
		}
		if h.service.auctionWorker.readyAfterOrder != "" {
			t.Fatalf("readyAfterOrder = %q, want empty", h.service.auctionWorker.readyAfterOrder)
		}
	})

	t.Run("last_order_id_equal_to_after", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = auctionReadyLimit + 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		counts, _ := activeOrderTracker(h)

		page1 := readyOrdersForTest(auctionReadyLimit)
		calls := 0
		h.grants.readyFn = func(_ context.Context, _ trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			calls++
			if calls > 1 {
				h.service.waitAuctionWorkerIdle()
			}
			if calls > 5 {
				t.Error("ready loop did not stop when page repeated the same last order id")
				return nil, errors.New("loop guard")
			}
			// Always returns the same 500 orders, ignoring AfterOrderID.
			return &trustedrouter.AuctionOrdersReadyResult{Orders: page1}, nil
		}

		if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
			t.Fatalf("wait = %v, want live interval", wait)
		}
		if calls != 2 {
			t.Fatalf("orders/ready calls = %d, want 2", calls)
		}
		got := counts()
		if len(got) != auctionReadyLimit {
			t.Fatalf("reached %d distinct orders, want %d", len(got), auctionReadyLimit)
		}
		for _, o := range page1 {
			if got[o.OrderID] != 1 {
				t.Fatalf("order %q started %d times, want 1 (repeated page must not be processed again)", o.OrderID, got[o.OrderID])
			}
		}
		if h.service.auctionWorker.readyAfterOrder != "" {
			t.Fatalf("readyAfterOrder = %q, want empty", h.service.auctionWorker.readyAfterOrder)
		}
	})

	t.Run("last_order_id_below_after", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = auctionReadyLimit + 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		counts, _ := activeOrderTracker(h)

		page1 := readyOrdersForTest(auctionReadyLimit)
		calls := 0
		h.grants.readyFn = func(_ context.Context, req trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			calls++
			if calls > 1 {
				h.service.waitAuctionWorkerIdle()
			}
			if calls > 5 {
				t.Error("ready loop did not stop when page went backwards")
				return nil, errors.New("loop guard")
			}
			if req.AfterOrderID == "" {
				return &trustedrouter.AuctionOrdersReadyResult{Orders: page1}, nil
			}
			// Short page whose last order id is strictly below AfterOrderID.
			return &trustedrouter.AuctionOrdersReadyResult{Orders: page1[:10]}, nil
		}

		if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
			t.Fatalf("wait = %v, want live interval", wait)
		}
		if calls != 2 {
			t.Fatalf("orders/ready calls = %d, want 2 (must not wrap after non-advancing page)", calls)
		}
		got := counts()
		for _, o := range page1[:10] {
			if got[o.OrderID] != 1 {
				t.Fatalf("order %q started %d times, want 1", o.OrderID, got[o.OrderID])
			}
		}
		if h.service.auctionWorker.readyAfterOrder != "" {
			t.Fatalf("readyAfterOrder = %q, want empty", h.service.auctionWorker.readyAfterOrder)
		}
	})
}

func TestAuctionReadyExactPageMultiples(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		total     int
		wantCalls int
	}{
		{"exact_500", 500, 2},
		{"exact_1000", 1_000, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
				o.JobWorkers = auctionReadyLimit + 1
				a.ScanInterval = 24 * time.Hour
			})
			h.service.auctionWorker.lastScan = h.clock.Now()
			counts, resetCounts := activeOrderTracker(h)

			orders := readyOrdersForTest(tc.total)
			cp := newFakeReadyControlPlane(orders)
			cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, callNum int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
				if callNum > 0 {
					h.service.waitAuctionWorkerIdle()
				}
				return nil, nil, false
			}
			h.grants.readyFn = cp.ready

			for tick := range 2 {
				cp.resetCalls()
				resetCounts()
				if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
					t.Fatalf("tick %d wait = %v, want live interval", tick, wait)
				}
				if got := len(cp.snapshotCalls()); got != tc.wantCalls {
					t.Fatalf("tick %d orders/ready calls = %d, want %d", tick, got, tc.wantCalls)
				}
				if got := counts(); len(got) != tc.total {
					t.Fatalf("tick %d reached %d orders, want %d", tick, len(got), tc.total)
				}
				if h.service.auctionWorker.readyAfterOrder != "" {
					t.Fatalf("tick %d readyAfterOrder = %q, want empty", tick, h.service.auctionWorker.readyAfterOrder)
				}
			}
		})
	}
}

func TestAuctionReadyShortListMakesOneCallPerTick(t *testing.T) {
	t.Parallel()

	t.Run("empty_list", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(_ *Options, a *AuctionOptions) { a.ScanInterval = 24 * time.Hour })
		h.service.auctionWorker.lastScan = h.clock.Now()
		cp := newFakeReadyControlPlane(nil)
		h.grants.readyFn = cp.ready

		for tick := range 3 {
			cp.resetCalls()
			runAuctionTickAndWait(t.Context(), h.service)
			if got := cp.afterIDs(); !slices.Equal(got, []string{""}) {
				t.Fatalf("tick %d after_order_ids = %q, want 1 call from head", tick, got)
			}
		}
	})

	t.Run("short_list_with_enough_workers", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = 10
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		counts, resetCounts := activeOrderTracker(h)

		orders := readyOrdersForTest(5)
		cp := newFakeReadyControlPlane(orders)
		h.grants.readyFn = cp.ready

		for tick := range 3 {
			cp.resetCalls()
			resetCounts()
			runAuctionTickAndWait(t.Context(), h.service)
			if got := cp.afterIDs(); !slices.Equal(got, []string{""}) {
				t.Fatalf("tick %d after_order_ids = %q, want 1 call from head", tick, got)
			}
			if len(counts()) != 5 {
				t.Fatalf("tick %d reached %d orders, want 5", tick, len(counts()))
			}
		}
	})

	t.Run("short_list_with_one_worker", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
			o.JobWorkers = 1
			a.ScanInterval = 24 * time.Hour
		})
		h.service.auctionWorker.lastScan = h.clock.Now()
		st := &blockingActiveReadStore{
			ObjectStore: h.service.store,
			started:     make(chan string, 1),
			release:     make(chan struct{}),
		}
		h.service.store = st

		orders := readyOrdersForTest(3)
		cp := newFakeReadyControlPlane(orders)
		h.grants.readyFn = cp.ready

		for tick := range 6 {
			cp.resetCalls()
			h.service.runAuctionTick(t.Context())
			<-st.started
			st.release <- struct{}{}
			h.service.waitAuctionWorkerIdle()
			if got := len(cp.snapshotCalls()); got != 1 {
				t.Fatalf("tick %d orders/ready calls = %d, want 1", tick, got)
			}
		}
	})
}

func TestAuctionReadyFirstPageLiveAndScanOnceBeforeReadyOrders(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
		o.JobWorkers = auctionReadyLimit + 2
		a.ScanInterval = time.Minute
	})
	orphan := seedRegisteringAuctionJob(t, h, "batch_pool_77777777777777777777777777777777")
	h.clock.Advance(defaultAuctionSweepGrace + time.Second)

	// Start in quiet state so we verify enterAuctionLive runs on page 0.
	h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return nil, errors.New("temporary outage")
	}
	if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.QuietPollInterval {
		t.Fatalf("control: quiet wait = %v, want quiet interval", wait)
	}

	var mu sync.Mutex
	var events []string
	listCalls := 0
	record := func(e string) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}

	h.service.store = &readyOrderTimelineStore{
		ObjectStore: h.service.store,
		onList: func(prefix string) {
			if prefix == auctionActivePrefix {
				mu.Lock()
				listCalls++
				mu.Unlock()
				record("scan.list")
			}
		},
		onActiveGet: func(name string) {
			if name != auctionActiveJobName(orphan.ID) {
				record("ready.get")
			}
		},
		failNonOrphan: orphan.ID,
	}
	h.orders.cancelFn = func(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
		return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
	}
	h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "canceled"}, nil
	}

	orders := readyOrdersForTest(600)
	cp := newFakeReadyControlPlane(orders)
	cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, callNum int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
		if callNum > 0 {
			h.service.waitAuctionWorkerIdle()
		}
		record(fmt.Sprintf("ready.page.%d", callNum))
		return nil, nil, false
	}
	h.grants.readyFn = cp.ready

	if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.LivePollInterval {
		t.Fatalf("wait = %v, want live interval", wait)
	}
	if h.service.auctionWorker.quiet {
		t.Fatal("worker did not return to live after first page succeeded")
	}
	if listCalls != 1 {
		t.Fatalf("active scan list calls = %d, want 1 (scan runs once after first page)", listCalls)
	}
	if registeringRecordKept(t, h, orphan) {
		t.Fatal("orphan registering job was not swept by the due scan")
	}

	// Verify ordering: ready.page.0 -> scan.list -> first ready.get -> ready.page.1.
	page0Idx := slices.Index(events, "ready.page.0")
	scanIdx := slices.Index(events, "scan.list")
	firstGetIdx := slices.Index(events, "ready.get")
	page1Idx := slices.Index(events, "ready.page.1")
	if !(page0Idx >= 0 && page0Idx < scanIdx && scanIdx < firstGetIdx && firstGetIdx < page1Idx) {
		t.Fatalf("unexpected event order: page0=%d scan=%d firstReadyGet=%d page1=%d", page0Idx, scanIdx, firstGetIdx, page1Idx)
	}
}

type readyOrderTimelineStore struct {
	ObjectStore
	onList        func(prefix string)
	onActiveGet   func(name string)
	failNonOrphan string
}

func (s *readyOrderTimelineStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if s.onList != nil {
		s.onList(prefix)
	}
	return s.ObjectStore.List(ctx, prefix, limit, pageToken)
}

func (s *readyOrderTimelineStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if strings.HasPrefix(name, auctionActivePrefix) {
		if s.onActiveGet != nil {
			s.onActiveGet(name)
		}
		if name != auctionActiveJobName(s.failNonOrphan) {
			return StoredObject{}, errors.New("temporary read failure")
		}
	}
	return s.ObjectStore.Get(ctx, name)
}

func TestAuctionReadySkipsInvalidAndUnknownOrdersAndAdvancesPlace(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(o *Options, a *AuctionOptions) {
		o.JobWorkers = 4
		a.ScanInterval = 24 * time.Hour
	})
	h.service.auctionWorker.lastScan = h.clock.Now()
	counts, _ := activeOrderTracker(h)

	// Page 0: 500 orders, all already known as unknown or invalid ids.
	// Page 1: 2 valid orders that are not unknown.
	page0 := make([]trustedrouter.AuctionReadyOrder, auctionReadyLimit)
	now := h.clock.Now()
	for i := range page0 {
		o := readyOrderAt(i + 1)
		if i%2 == 0 {
			// Invalid batch id for this order id.
			o.BatchID = "not_a_pool_batch"
		} else {
			h.service.auctionWorker.rememberUnknownBatch(o.BatchID, now)
		}
		page0[i] = o
	}
	valid1 := readyOrderAt(auctionReadyLimit + 1)
	valid2 := readyOrderAt(auctionReadyLimit + 2)
	all := append(page0, valid1, valid2)
	cp := newFakeReadyControlPlane(all)
	// Trigger time limit after page 0 so tick 1 must carry the place past page 0
	// even though no worker was started on page 0.
	advance := true
	cp.beforeAnswer = func(_ trustedrouter.AuctionOrdersReadyRequest, _ int) (*trustedrouter.AuctionOrdersReadyResult, error, bool) {
		if advance {
			h.clock.Advance(auctionReadyTimeLimit)
		}
		return nil, nil, false
	}
	h.grants.readyFn = cp.ready

	runAuctionTickAndWait(t.Context(), h.service)
	if len(counts()) != 0 {
		t.Fatalf("tick 1 started %d orders from invalid/unknown page, want 0", len(counts()))
	}
	wantKept := page0[len(page0)-1].OrderID
	if h.service.auctionWorker.readyAfterOrder != wantKept {
		t.Fatalf("readyAfterOrder after invalid/unknown page = %q, want %q", h.service.auctionWorker.readyAfterOrder, wantKept)
	}

	// Tick 2 resumes after page 0 and starts valid1 and valid2 without reading
	// page 0's orders again before them.
	advance = false
	cp.resetCalls()
	runAuctionTickAndWait(t.Context(), h.service)
	got := counts()
	if len(got) != 2 || got[valid1.OrderID] != 1 || got[valid2.OrderID] != 1 {
		t.Fatalf("tick 2 started = %#v, want valid1 and valid2 once each", got)
	}
	if after := cp.afterIDs(); len(after) < 1 || after[0] != wantKept {
		t.Fatalf("tick 2 first after_order_id = %q, want %q", after, wantKept)
	}
}
