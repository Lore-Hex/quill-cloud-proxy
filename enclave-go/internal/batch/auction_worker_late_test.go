package batch

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func expiredOrderStatus(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
	return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
}

// A request at the spot price is charged when it runs. When its result could
// not be kept, the batch is not given up a day after its deadline: the request
// is asked for again under the same key, which charges nothing more, until it
// has a result. (The provider here answers it again. The gateway would refuse
// it, and the refusal would be the result: service_draining.go.)
func TestAuctionBatchBegunAtTheSpotPriceIsNotGivenUp(t *testing.T) {
	t.Parallel()
	for _, pause := range []time.Duration{time.Minute + time.Second, 3 * auctionGiveUpAfter} {
		t.Run(pause.String(), func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
			// The first pass starts a second before the day is over.
			markAuctionJob(t, h, created.ID, func(job *auctionJob) {
				job.ExpiresAt = h.clock.Now().Add(time.Second - auctionGiveUpAfter).Unix()
			})
			h.orders.statusFn = expiredOrderStatus
			base := h.service.store
			var failing atomic.Bool
			h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if failing.Load() && name == auctionActiveJobName(created.ID) {
					return StoredObject{}, errors.New("storage did not answer")
				}
				return base.Put(ctx, name, data, cond)
			}}
			var keys []string
			h.ordExec.fn = func(_ context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
				if aj := readActiveAuctionJob(t, h, created.ID); !aj.SpotStarted {
					t.Error("a request ran at the spot price before the job said so")
				}
				keys = append(keys, key)
				if len(keys) == 1 {
					h.clock.Advance(2 * time.Second)
					failing.Store(true)
				}
				return http.StatusOK, "req-spot", []byte(`{"id":"chatcmpl","usage":{"prompt_tokens":9,"completion_tokens":3,"cost_microdollars":3000}}`), nil
			}

			h.service.processAuctionReadyOrder(t.Context(), order)

			if len(keys) != 1 || len(storedAuctionItemResults(h.store.snapshotObjects(), created.ID, 0)) != 1 {
				t.Fatalf("control: spot requests = %v, want one, with a stored result", keys)
			}
			if aj := readActiveAuctionJob(t, h, created.ID); len(aj.KeptResults) != 0 {
				t.Fatalf("control: the job keeps %#v, want nothing", aj.KeptResults)
			}
			statuses, claims := len(h.orders.statusReqs), len(h.grants.claimReqs)
			if statuses != 2 || claims != 1 {
				t.Fatalf("control: status calls = %d claims = %d, want 2 and 1", statuses, claims)
			}

			failing.Store(false)
			h.clock.Advance(pause + h.service.lease)
			runAuctionTickAndWait(t.Context(), h.service)

			if len(keys) != 2 || keys[1] != keys[0] {
				t.Fatalf("keys = %v, want the request run again under its key", keys)
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 || got.Usage == nil || got.Usage.Cost != 0.003 {
				t.Fatalf("batch = %#v err = %#v, want completed with the result", got, apiErr)
			}
			if countLogLines(h, "batch.auction_given_up ") != 0 {
				t.Fatalf("the batch was given up: %v", h.logLines())
			}
			// Its order is known to be ended: nothing more is asked or claimed.
			if len(h.orders.statusReqs) != statuses || len(h.grants.claimReqs) != claims || len(h.orders.cancelReqs) != 1 {
				t.Fatalf("status calls = %d claims = %d cancels = %d, want %d, %d and 1",
					len(h.orders.statusReqs), len(h.grants.claimReqs), len(h.orders.cancelReqs), statuses, claims)
			}
		})
	}
}

// Without its input a batch that began at the spot price cannot go on. It is
// given up, but only a day after its deadline, and only when storage says
// that the input is gone.
func TestAuctionBatchBegunAtTheSpotPriceWithoutItsInput(t *testing.T) {
	t.Parallel()
	gone := func(*testing.T, *workerHarness, string) (StoredObject, error) { return StoredObject{}, ErrNotFound }
	notAnswered := func(*testing.T, *workerHarness, string) (StoredObject, error) {
		return StoredObject{}, errors.New("storage did not answer")
	}
	notThisBatchs := func(t *testing.T, h *workerHarness, id string) (StoredObject, error) {
		sealed, err := h.service.protector.Seal(t.Context(), id, "input", []byte(`{}`))
		if err != nil {
			t.Error(err)
		}
		return StoredObject{Data: sealed, Generation: 1}, nil
	}
	for _, tc := range []struct {
		name    string
		late    time.Duration
		input   func(*testing.T, *workerHarness, string) (StoredObject, error)
		givenUp bool
	}{
		{"gone, a day after the deadline", auctionGiveUpAfter, gone, true},
		{"gone, a second before the day is over", auctionGiveUpAfter - time.Second, gone, false},
		{"not this batch's, a day after the deadline", auctionGiveUpAfter, notThisBatchs, true},
		{"not this batch's, a second before the day is over", auctionGiveUpAfter - time.Second, notThisBatchs, false},
		{"not answered, a day after the deadline", auctionGiveUpAfter, notAnswered, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(2))
			seedAuctionKeptItem(t, h, created.ID, 0, "1-1",
				Result{ID: resultID(created.ID, "item-0"), CustomID: "item-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": true}}},
				"", auctionCappedTokens{})
			markAuctionJob(t, h, created.ID, func(job *auctionJob) {
				job.ExpiresAt = h.clock.Now().Add(-tc.late).Unix()
				job.SpotStarted = true
			})
			base := h.service.store
			h.service.store = &getHookObjectStore{ObjectStore: base, onGet: func(ctx context.Context, name string) (StoredObject, error) {
				if name == auctionInputObjectName(created.ID) {
					return tc.input(t, h, created.ID)
				}
				return base.Get(ctx, name)
			}}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.ordExec.calls) != 0 || len(h.orders.statusReqs) != 0 {
				t.Fatalf("requests run = %d status calls = %d, want none", len(h.ordExec.calls), len(h.orders.statusReqs))
			}
			if !tc.givenUp {
				aj := readActiveAuctionJob(t, h, created.ID)
				if aj.terminal() || aj.LeaseOwner != "" || aj.NextAttemptAt <= h.clock.Now().Unix() || countLogLines(h, "batch.auction_given_up ") != 0 {
					t.Fatalf("job = %#v, want it open and let go with a later attempt", aj)
				}
				return
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusExpired || len(got.Results) != 1 || countLogLines(h, "batch.auction_given_up level=error ") != 1 {
				t.Fatalf("batch = %#v err = %#v logs = %v, want given up with the kept result", got, apiErr, h.logLines())
			}
		})
	}
}

// The short summary of a kept result only saves reading the result. A pass
// that finds none and cannot store it anew goes on.
func TestAuctionPassGoesOnWhenASummaryCannotBeStored(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(1))
	seedAuctionKeptItem(t, h, created.ID, 0, "1-1",
		Result{ID: resultID(created.ID, "item-0"), CustomID: "item-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": true}}},
		"grant_paid", auctionCappedTokens{Input: 10, Output: 5})
	seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_paid", created.Pool.OrderID, 1), auctionGrantStateClosing, &auctionGrantSettleNumbers{DeliveredQuantity: 1, InputTokens: 10, OutputTokens: 5})
	summary := auctionItemStateName(created.ID, 0, "1-1")
	if err := h.store.inner.Delete(t.Context(), summary, 0); err != nil {
		t.Fatal(err)
	}
	base := h.service.store
	refused := 0
	h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
		if name == summary {
			refused++
			return StoredObject{}, errors.New("storage did not answer")
		}
		return base.Put(ctx, name, data, cond)
	}}
	h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 700}, nil
	}

	h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

	if refused == 0 {
		t.Fatal("control: the summary was not stored anew")
	}
	if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
		t.Fatalf("settle requests = %#v, want the grant settled with one delivered request", h.grants.settleReqs)
	}
	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 || got.Usage == nil || got.Usage.Cost != 0.0007 {
		t.Fatalf("batch = %#v err = %#v, want completed with its result", got, apiErr)
	}
}

// slowScanStore lists the active jobs in pages of pageSize, and time passes
// with every listing of them and every reading of one.
type slowScanStore struct {
	ObjectStore
	clock    interface{ Advance(time.Duration) }
	pageSize int
	listTime time.Duration
	readTime time.Duration
	read     []string
}

func (s *slowScanStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if prefix == auctionActivePrefix {
		s.clock.Advance(s.listTime)
		limit = min(limit, s.pageSize)
	}
	return s.ObjectStore.List(ctx, prefix, limit, pageToken)
}

func (s *slowScanStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if _, ok := auctionBatchIDFromActiveObject(name); ok {
		s.clock.Advance(s.readTime)
		s.read = append(s.read, name)
	}
	return s.ObjectStore.Get(ctx, name)
}

// The ready orders of a tick wait for the scan, so the scan has a time limit.
// A scan that reaches it goes on, at the next tick, where it stopped, and
// gets on however slow storage is.
func TestAuctionScanStopsAtItsTimeLimitAndGoesOn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name               string
		pageSize           int
		listTime, readTime time.Duration
		// The number of jobs each tick's scan reads.
		want []int
	}{
		{"within the limit", 10, 0, time.Second - time.Millisecond, []int{5}},
		{"inside a page", 10, 0, 2 * time.Second, []int{3, 2}},
		{"at the limit", 10, 0, 2500 * time.Millisecond, []int{2, 2, 1}},
		{"between pages", 2, 0, 2500 * time.Millisecond, []int{2, 2, 1}},
		{"inside a later page", 2, 0, 2 * time.Second, []int{3, 2}},
		{"listing takes it all", 10, 6 * time.Second, 0, []int{1, 1, 1, 1, 1}},
		{"listing a page of one takes it all", 1, 6 * time.Second, 0, []int{1, 1, 1, 1, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			const jobs = 5
			for range jobs {
				h.createPoolBatch(t, makeNItemPoolBody(1))
			}
			store := &slowScanStore{ObjectStore: h.service.store, clock: h.clock, pageSize: tc.pageSize, listTime: tc.listTime, readTime: tc.readTime}
			h.service.store = store
			seen := map[string]int{}
			for tick, want := range tc.want {
				store.read = nil
				runAuctionTickAndWait(t.Context(), h.service)
				if len(store.read) != want {
					t.Fatalf("tick %d: jobs read = %d, want %d", tick, len(store.read), want)
				}
				for _, name := range store.read {
					seen[name]++
				}
				last := tick == len(tc.want)-1
				if done := !h.service.auctionWorker.lastScan.IsZero(); done != last {
					t.Fatalf("tick %d: scan done = %t, want %t", tick, done, last)
				}
			}
			if len(seen) != jobs || h.service.auctionWorker.scanAfterName != "" || h.service.auctionWorker.scanPageToken != "" {
				t.Fatalf("jobs read = %v, place kept = %q %q, want every job once and no place", seen, h.service.auctionWorker.scanAfterName, h.service.auctionWorker.scanPageToken)
			}
			for name, times := range seen {
				if times != 1 {
					t.Fatalf("%s read %d times, want once", name, times)
				}
			}
			// The scan is done: it is due again after its interval.
			store.read = nil
			runAuctionTickAndWait(t.Context(), h.service)
			if len(store.read) != 0 {
				t.Fatalf("jobs read before the interval was over = %d, want none", len(store.read))
			}
		})
	}
}

// The ready orders of a tick are started although its scan ran out of time.
func TestAuctionReadyOrdersAreStartedInATickWhoseScanRanOutOfTime(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(1))
	for range 3 {
		h.createPoolBatch(t, makeNItemPoolBody(1))
	}
	h.service.store = &slowScanStore{ObjectStore: h.service.store, clock: h.clock, pageSize: 1, listTime: time.Minute}
	h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{Orders: []trustedrouter.AuctionReadyOrder{{OrderID: created.Pool.OrderID, BatchID: created.ID}}}, nil
	}
	runAuctionTickAndWait(t.Context(), h.service)
	if !h.service.auctionWorker.lastScan.IsZero() {
		t.Fatal("control: the scan was done")
	}
	if len(h.grants.claimReqs) != 1 || h.grants.claimReqs[0].OrderID != created.Pool.OrderID {
		t.Fatalf("claims = %#v, want the ready order's", h.grants.claimReqs)
	}
}

// An error ends the spot run at once: no request starts while the results of
// the others wait to be kept.
func TestAuctionSpotErrorStopsTheRunBeforeResultsAreKept(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// Which of the two requests started first gets an error, and where.
		error    string
		wantRuns int32
	}{
		{"asking for the job while another request runs", "ask", 1},
		{"asking for the job while another worker does", "ask both", 0},
		{"storing a summary while another request runs", "store", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 2 })
			created := h.createPoolBatch(t, makeNItemPoolBody(4))
			order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
			markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			h.orders.statusFn = expiredOrderStatus

			var asked, runs, summaries, waits atomic.Int32
			firstRuns := make(chan struct{}) // the first request runs
			waiting := make(chan struct{})   // the error has come to the collector
			tooMany := make(chan struct{})   // a request started that should not have
			base := h.service.store
			h.service.store = &failedListStore{
				ObjectStore: &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
					if tc.error == "store" && strings.Contains(name, "/states/") && summaries.Add(1) == 1 {
						return StoredObject{}, errors.New("storage did not answer")
					}
					return base.Put(ctx, name, data, cond)
				}},
				fail: func(prefix string) bool {
					if prefix != auctionActiveJobName(created.ID) {
						return false
					}
					switch n := asked.Add(1); {
					case tc.error == "ask" && n == 2:
						awaitForTest(t, firstRuns)
						return true
					case tc.error == "ask both" && n == 1:
						awaitForTest(t, waiting)
					case tc.error == "ask both" && n == 2:
						return true
					}
					return false
				},
			}
			h.service.auctionSleep = func(ctx context.Context, _ time.Duration) error {
				if waits.Add(1) == 1 {
					// The wait before the job write that keeps results.
					close(waiting)
					select {
					case <-tooMany:
					case <-time.After(200 * time.Millisecond):
					}
				}
				return ctx.Err()
			}
			h.ordExec.fn = func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
				switch n := runs.Add(1); {
				case n == tc.wantRuns+1:
					close(tooMany)
				case n == 1:
					close(firstRuns)
					awaitForTest(t, waiting)
				}
				return http.StatusOK, "req-spot", []byte(`{"id":"chatcmpl"}`), nil
			}

			h.service.processAuctionReadyOrder(t.Context(), order)

			if waits.Load() == 0 {
				t.Fatal("control: the error did not come to the collector")
			}
			if runs.Load() != tc.wantRuns {
				t.Fatalf("spot requests run = %d, want %d", runs.Load(), tc.wantRuns)
			}
			if aj := readActiveAuctionJob(t, h, created.ID); aj.RequestCounts.Completed != int(tc.wantRuns) {
				t.Fatalf("kept results = %d, want %d", aj.RequestCounts.Completed, tc.wantRuns)
			}
		})
	}
}

// awaitForTest waits for ch to be closed, and not for ever.
func awaitForTest(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Minute):
		t.Error("what the test waits for did not happen")
	}
}

type failedListStore struct {
	ObjectStore
	fail func(prefix string) bool
}

func (s *failedListStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if s.fail(prefix) {
		return nil, "", errors.New("storage did not answer")
	}
	return s.ObjectStore.List(ctx, prefix, limit, pageToken)
}

// A job write that hangs does not keep the instance from stopping when the
// job's lease is at its end: stopping is what ends the write.
func TestAuctionJobLeaseEndsAWriteThatHangs(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(1))
	base := h.service.store
	stored, err := base.Get(t.Context(), auctionActiveJobName(created.ID))
	if err != nil {
		t.Fatal(err)
	}
	aj, err := decodeAuctionJob(stored.Data)
	if err != nil {
		t.Fatal(err)
	}
	lease, ok, err := h.service.claimAuctionJob(t.Context(), stored, aj)
	if err != nil || !ok {
		t.Fatalf("claimAuctionJob = (%t, %v)", ok, err)
	}
	leaseCtx, cancelLease := context.WithCancel(t.Context())
	defer cancelLease()
	writing := make(chan struct{})
	giveUp := make(chan struct{})
	h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, _ string, _ []byte, _ PutCondition) (StoredObject, error) {
		close(writing)
		select {
		case <-ctx.Done():
			return StoredObject{}, ctx.Err()
		case <-giveUp:
			return StoredObject{}, ErrPrecondition
		}
	}}
	wrote := make(chan error, 1)
	go func() { wrote <- lease.update(leaseCtx, nil) }()
	<-writing
	h.clock.Advance(h.service.lease)
	held := make(chan bool, 1)
	go func() { held <- lease.stillHeld(h.clock.Now(), cancelLease) }()
	select {
	case got := <-held:
		if got {
			t.Fatal("the lease is held past its end")
		}
	case <-time.After(2 * time.Minute):
		close(giveUp)
		t.Fatal("the hanging write kept the instance from stopping")
	}
	if err := <-wrote; !errors.Is(err, context.Canceled) {
		t.Fatalf("write error = %v, want the ended context's", err)
	}
	if countLogLines(h, "batch.auction_job_lease_expired ") != 1 {
		t.Fatalf("logs = %v, want one line about the lease's end", h.logLines())
	}
}

// When a repeated job write is refused and the job is gone, another instance
// ended the batch. When the job cannot be read, nothing is known.
func TestAuctionJobWriteRefusedWhenRepeatedLooksForTheJob(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		getErr error
		lost   bool
	}{
		{"the job is gone", ErrNotFound, true},
		{"the job cannot be read", errors.New("storage did not answer"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			base := h.service.store
			stored, err := base.Get(t.Context(), auctionActiveJobName(created.ID))
			if err != nil {
				t.Fatal(err)
			}
			aj, err := decodeAuctionJob(stored.Data)
			if err != nil {
				t.Fatal(err)
			}
			lease, ok, err := h.service.claimAuctionJob(t.Context(), stored, aj)
			if err != nil || !ok {
				t.Fatalf("claimAuctionJob = (%t, %v)", ok, err)
			}
			puts := 0
			h.service.store = &hookPutObjectStore{
				ObjectStore: &getHookObjectStore{ObjectStore: base, onGet: func(context.Context, string) (StoredObject, error) {
					return StoredObject{}, tc.getErr
				}},
				onPut: func(context.Context, string, []byte, PutCondition) (StoredObject, error) {
					if puts++; puts == 1 {
						return StoredObject{}, errors.New("storage did not answer")
					}
					return StoredObject{}, ErrPrecondition
				},
			}
			err = lease.update(t.Context(), func(job *auctionJob) { job.SpotStarted = true })
			want := tc.getErr
			if tc.lost {
				want = errLeaseLost
			}
			if puts != 2 || !errors.Is(err, want) || lease.lost() != tc.lost {
				t.Fatalf("writes = %d, error = %v, lost = %t, want 2, %v and %t", puts, err, lease.lost(), want, tc.lost)
			}
			if job, _ := lease.snapshot(); job.SpotStarted {
				t.Fatal("the lease holds what storage did not take")
			}
		})
	}
}

// A request that fails at the spot price has its error as its result. It is
// not run again.
func TestAuctionSpotRequestThatFailsHasItsErrorAsResult(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		body   string
		err    error
		code   string
	}{
		{"not run", 0, "", errors.New("connection reset"), "batch_request_failed"},
		{"refused", http.StatusPaymentRequired, `{"error":{"message":"no credit","code":"no_credit"}}`, nil, "no_credit"},
		{"answer is not JSON", http.StatusOK, `<html>`, nil, "invalid_upstream_response"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			h.orders.statusFn = expiredOrderStatus
			runs := 0
			h.ordExec.fn = func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
				runs++
				return tc.status, "req-spot", []byte(tc.body), tc.err
			}

			runAuctionTickAndWait(t.Context(), h.service)

			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted || got.RequestCounts.Failed != 1 || len(got.Results) != 1 || got.Results[0].Response != nil || runs != 1 {
				t.Fatalf("batch = %#v err = %#v runs = %d, want completed with one failed request, run once", got, apiErr, runs)
			}
			detail, _ := got.Results[0].Error.(map[string]any)
			if detail["code"] != tc.code {
				t.Fatalf("error = %#v, want the code %q", got.Results[0].Error, tc.code)
			}
		})
	}
}

// The last attempt at a settlement ends with a panic, maybe after the book has settled.
// The grant is not given up for that: the next pass asks again, and hears what it cost.
func TestAuctionGiveUpKeepsAGrantWhoseSettlementPanicked(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(1))
	seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_a", created.Pool.OrderID, 1), auctionGrantStateClosing, &auctionGrantSettleNumbers{})
	markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-auctionGiveUpAfter).Unix() })
	settlements := 0
	h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		if settlements++; settlements == 1 {
			panic("a defect")
		}
		return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 4500}, nil
	}
	runAuctionTickAndWait(t.Context(), h.service)
	if aj := readActiveAuctionJob(t, h, created.ID); aj.terminal() || auctionGrantState(t, h, created.ID, "grant_a") != auctionGrantStateClosing {
		t.Fatalf("job = %#v, want it open with the grant still to be settled", aj)
	}
	h.clock.Advance(defaultAuctionScanInterval)
	runAuctionTickAndWait(t.Context(), h.service)
	if fin := readAuctionJob(t, h, created.ID); fin.Status != StatusExpired || len(fin.Grants) != 0 || fin.GrantCostMicrodollars != 4500 || settlements != 2 {
		t.Fatalf("job = %#v after %d settlements, want it expired with what the grant cost", fin, settlements)
	}
}

// The list of ready orders is asked for again after a while also when that panics.
func TestAuctionReadyOrdersThatPanicAreAskedForAgain(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		panic("a defect")
	}
	if wait := runAuctionTickAndWait(t.Context(), h.service); wait != h.service.auction.QuietPollInterval {
		t.Errorf("asked again after %v, want %v", wait, h.service.auction.QuietPollInterval)
	}
}

// Giving a batch up is taken up again where it was interrupted: a grant that
// is marked unresolved is not settled again.
func TestAuctionGiveUpIsTakenUpAgainWhereItStopped(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(1))
	for _, id := range []string{"grant_a", "grant_b"} {
		seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant(id, created.Pool.OrderID, 1), auctionGrantStateClosing, &auctionGrantSettleNumbers{})
	}
	markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-auctionGiveUpAfter).Unix() })
	settled := map[string]int{}
	var failing atomic.Bool
	failing.Store(true)
	h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		settled[req.GrantID]++
		if failing.Load() {
			return nil, errors.New("connection reset")
		}
		return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled"}, nil
	}
	base := h.service.store
	h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
		if aj, err := decodeAuctionJob(data); failing.Load() && err == nil && name == auctionActiveJobName(created.ID) {
			if g, ok := findAuctionJobGrant(aj.Grants, "grant_b"); ok && g.State == auctionGrantStateUnresolved {
				return StoredObject{}, errors.New("storage did not answer")
			}
		}
		return base.Put(ctx, name, data, cond)
	}}

	runAuctionTickAndWait(t.Context(), h.service)

	aj := readActiveAuctionJob(t, h, created.ID)
	if aj.terminal() || aj.LeaseOwner != "" || aj.NextAttemptAt == 0 || len(h.orders.cancelReqs) != 0 ||
		auctionGrantState(t, h, created.ID, "grant_a") != auctionGrantStateUnresolved || auctionGrantState(t, h, created.ID, "grant_b") != auctionGrantStateClosing {
		t.Fatalf("job = %#v, cancels = %d, want it open with one grant unresolved", aj, len(h.orders.cancelReqs))
	}

	failing.Store(false)
	h.clock.Advance(defaultAuctionScanInterval)
	runAuctionTickAndWait(t.Context(), h.service)

	fin := readAuctionJob(t, h, created.ID)
	if fin.Status != StatusExpired || len(fin.Grants) != 1 || fin.Grants[0].ID != "grant_a" || fin.Grants[0].State != auctionGrantStateUnresolved {
		t.Fatalf("job status = %q grants = %#v, want expired with the first grant unresolved", fin.Status, fin.Grants)
	}
	if settled["grant_a"] != 1 || settled["grant_b"] != 2 || len(h.orders.cancelReqs) != 1 || countLogLines(h, "batch.auction_given_up ") != 1 {
		t.Fatalf("settle calls = %v, cancels = %d, logs = %v", settled, len(h.orders.cancelReqs), h.logLines())
	}
}

// Before each request at the spot price the job's lease is checked against the
// clock, and storage is asked whether the job is still this instance's. In a
// batch that has begun there nothing else says so: the pass has made no write
// since it took the job.
func TestAuctionSpotRequestDoesNotStartForAJobThatIsNotHeld(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		change   func(*testing.T, *workerHarness, string)
		wantRuns int
	}{
		{"control: it is held", func(*testing.T, *workerHarness, string) {}, 2},
		{"control: its lease is not yet at its end", func(_ *testing.T, h *workerHarness, _ string) { h.clock.Advance(99 * time.Second) }, 2},
		{"its lease is at its end", func(_ *testing.T, h *workerHarness, _ string) { h.clock.Advance(100 * time.Second) }, 0},
		{"another instance took it", func(t *testing.T, h *workerHarness, id string) {
			markAuctionJob(t, h, id, func(job *auctionJob) {
				job.LeaseOwner = "other-worker"
				job.LeaseUntil = h.clock.Now().Add(5 * time.Minute).Unix()
			})
		}, 0},
		{"another instance ended it", func(t *testing.T, h *workerHarness, id string) {
			if err := h.store.inner.Delete(t.Context(), auctionActiveJobName(id), 0); err != nil {
				t.Error(err)
			}
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, makeNItemPoolBody(2))
			markAuctionJob(t, h, created.ID, func(job *auctionJob) {
				job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix()
				job.SpotStarted = true
			})
			base := h.service.store
			h.service.store = &getHookObjectStore{ObjectStore: base, onGet: func(ctx context.Context, name string) (StoredObject, error) {
				if name == auctionInputObjectName(created.ID) {
					tc.change(t, h, created.ID)
				}
				return base.Get(ctx, name)
			}}

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

			if got := len(h.ordExec.calls); got != tc.wantRuns {
				t.Fatalf("requests at the spot price = %d, want %d", got, tc.wantRuns)
			}
		})
	}
}
