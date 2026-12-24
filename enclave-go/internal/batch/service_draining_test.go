package batch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// oneUse is a provider with the control plane's rule for an ordinary request
// in front of it: a request's key is good for one invocation. The first one
// is answered once goOn is closed, and any other is refused, as the gateway
// refuses a key that the control plane has seen from another invocation.
type oneUse struct {
	mu    sync.Mutex
	keys  []string
	began chan struct{} // gets a value from each request that waits
	goOn  chan struct{}
}

func newOneUse() *oneUse {
	return &oneUse{began: make(chan struct{}, 64), goOn: make(chan struct{})}
}

func (u *oneUse) run(ctx context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
	u.mu.Lock()
	again := slices.Contains(u.keys, key)
	u.keys = append(u.keys, key)
	u.mu.Unlock()
	if again {
		return http.StatusConflict, "", []byte(`{"error":{"message":"The idempotency key has already been used by another invocation.","type":"idempotency_replay"}}`), nil
	}
	u.began <- struct{}{}
	select {
	case <-u.goOn:
		return http.StatusOK, "req-once", []byte(`{"id":"chatcmpl-once","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500}}`), nil
	case <-ctx.Done():
		return 0, "", nil, ctx.Err()
	}
}

// asked are the keys so far, in the order in which they came.
func (u *oneUse) asked() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.keys)
}

// requireOnce checks that count requests have been made, each of them once.
func (u *oneUse) requireOnce(t *testing.T, count int) {
	t.Helper()
	asked := u.asked()
	slices.Sort(asked)
	if len(asked) != count || len(slices.Compact(slices.Clone(asked))) != count {
		t.Fatalf("requests made = %q, want %d, each once", asked, count)
	}
}

// managedByTwo is a managed job on a store that two gateways share: marked is
// the one that a release will mark, and other another one. Each has two
// requests in work at a time.
type managedByTwo struct {
	marked, other *Service
	// record reads the job's active record.
	record func(t *testing.T) (job, int64)
	// ended reads how the finished job ended.
	ended func(t *testing.T) (string, RequestCounts)
}

// managedKinds are the two kinds of managed job, each with count requests to
// the provider that answer is.
var managedKinds = []struct {
	name string
	make func(t *testing.T, count int, answer func(context.Context, string, string, []byte, string) (int, string, []byte, error)) managedByTwo
}{
	{"ordinary", func(t *testing.T, count int, answer func(context.Context, string, string, []byte, string) (int, string, []byte, error)) managedByTwo {
		t.Helper()
		store, executor := newMemoryObjectStore(), &sealedRunExecutor{fn: answer}
		gateway := func(id string) *Service {
			svc := newTestService(t, store, copyProtector{}, nil, time.Now, id)
			svc.executor, svc.concurrency = executor, 2
			return svc
		}
		j := managedByTwo{marked: gateway("gateway-1"), other: gateway("gateway-2")}
		var requests []string
		for i := range count {
			requests = append(requests, fmt.Sprintf(`{"custom_id":"item-%d","body":{"messages":[{"role":"user","content":"item %d"}]}}`, i, i))
		}
		created, apiErr := j.marked.Create(t.Context(), "sk-tr-owner", []byte(`{"endpoint":"/v1/chat/completions","model":"test/model","requests":[`+strings.Join(requests, ",")+`]}`))
		if apiErr != nil {
			t.Fatalf("Create: %#v", apiErr)
		}
		j.record = func(t *testing.T) (job, int64) {
			t.Helper()
			stored, err := store.Get(t.Context(), activeJobName(created.ID))
			if err != nil {
				t.Fatal(err)
			}
			var record job
			if err := json.Unmarshal(stored.Data, &record); err != nil {
				t.Fatal(err)
			}
			return record, stored.Generation
		}
		j.ended = func(t *testing.T) (string, RequestCounts) {
			t.Helper()
			got, apiErr := getBatchForTest(t.Context(), j.other, "sk-tr-owner", created.ID)
			if apiErr != nil {
				t.Fatalf("the batch: %#v", apiErr)
			}
			return got.Status, got.RequestCounts
		}
		return j
	}},
	{"sealed", func(t *testing.T, count int, answer func(context.Context, string, string, []byte, string) (int, string, []byte, error)) managedByTwo {
		t.Helper()
		f := newSealedFinishFixture(t, count)
		f.executor.fn = answer
		j := managedByTwo{marked: f.service, other: f.newWorker(t, "batch_worker_sealed_2")}
		j.marked.concurrency, j.other.concurrency = 2, 2
		j.record = func(t *testing.T) (job, int64) {
			t.Helper()
			_, generation := f.data(t, f.name)
			return f.record(t), generation
		}
		j.ended = func(t *testing.T) (string, RequestCounts) {
			t.Helper()
			stored, err := f.store.Get(t.Context(), terminalJobName(f.id))
			if err != nil {
				t.Fatalf("the finished record: %v", err)
			}
			finished, err := f.service.loadSealedJob(t.Context(), stored)
			if err != nil {
				t.Fatal(err)
			}
			return finished.Status, finished.RequestCounts
		}
		return j
	}},
}

// A release marks a gateway some minutes before it replaces it. The gateway
// begins no more of its job's requests then. Those in work end and are stored,
// and the job is let go at once, for the next look of another gateway. So no
// request is broken off when the gateway stops, and none is made twice.
func TestMarkedGatewayHandsItsManagedJobOver(t *testing.T) {
	t.Parallel()
	for _, kind := range managedKinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			provider := newOneUse()
			j := kind.make(t, 5, provider.run)
			looked := make(chan error, 1)
			go func() { looked <- j.marked.runAvailable(t.Context()) }()
			awaitForTest(t, provider.began)
			awaitForTest(t, provider.began)
			j.marked.SetDraining(true)
			close(provider.goOn)
			if err := <-looked; err != nil {
				t.Fatal(err)
			}

			provider.requireOnce(t, 2)
			record, generation := j.record(t)
			if record.Status != StatusInProgress || record.RequestCounts != (RequestCounts{Total: 5, Completed: 2}) {
				t.Fatalf("the record says %s, %+v, want the two requests that were in work", record.Status, record.RequestCounts)
			}
			if record.LeaseOwner != "" || record.LeaseUntil != 0 || record.NextAttemptAt != 0 {
				t.Fatalf("the job is kept by %q until %d, next attempt at %d; want it let go", record.LeaseOwner, record.LeaseUntil, record.NextAttemptAt)
			}

			// The marked gateway does not take it back.
			if err := j.marked.runAvailable(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, now := j.record(t); now != generation {
				t.Fatal("the marked gateway wrote the job's record again")
			}

			if err := j.other.runAvailable(t.Context()); err != nil {
				t.Fatal(err)
			}
			provider.requireOnce(t, 5)
			if status, counts := j.ended(t); status != StatusCompleted || counts != (RequestCounts{Total: 5, Completed: 5}) {
				t.Fatalf("the job ended %s with %+v, want five answers", status, counts)
			}
		})
	}
}

// A marked gateway that has a job's last requests in work finishes the job.
func TestMarkedGatewayFinishesAJobWhoseLastRequestsItHas(t *testing.T) {
	t.Parallel()
	for _, kind := range managedKinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			provider := newOneUse()
			j := kind.make(t, 2, provider.run)
			looked := make(chan error, 1)
			go func() { looked <- j.marked.runAvailable(t.Context()) }()
			awaitForTest(t, provider.began)
			awaitForTest(t, provider.began)
			j.marked.SetDraining(true)
			close(provider.goOn)
			if err := <-looked; err != nil {
				t.Fatal(err)
			}
			if status, counts := j.ended(t); status != StatusCompleted || counts != (RequestCounts{Total: 2, Completed: 2}) {
				t.Fatalf("the job ended %s with %+v, want two answers", status, counts)
			}
		})
	}
}

// A marked gateway takes no managed job. Once the mark is gone, for whatever
// reason, it does again.
func TestMarkedGatewayTakesNoManagedJob(t *testing.T) {
	t.Parallel()
	for _, kind := range managedKinds {
		t.Run(kind.name, func(t *testing.T) {
			t.Parallel()
			provider := newOneUse()
			close(provider.goOn)
			j := kind.make(t, 3, provider.run)
			_, created := j.record(t)
			j.marked.SetDraining(true)
			if err := j.marked.runAvailable(t.Context()); err != nil {
				t.Fatal(err)
			}
			provider.requireOnce(t, 0)
			if _, now := j.record(t); now != created {
				t.Fatal("the marked gateway wrote the job's record")
			}

			j.marked.SetDraining(false)
			if err := j.marked.runAvailable(t.Context()); err != nil {
				t.Fatal(err)
			}
			provider.requireOnce(t, 3)
			if status, counts := j.ended(t); status != StatusCompleted || counts != (RequestCounts{Total: 3, Completed: 3}) {
				t.Fatalf("the job ended %s with %+v, want three answers", status, counts)
			}
		})
	}
}

// A mark that a release left behind does not keep a gateway from the jobs for
// good: it counts for drainingLimit from its first reading, however often it
// is read, and a new one counts afresh once the old one is gone.
func TestMarkCountsFromItsFirstReading(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &Service{}
		if s.draining() {
			t.Fatal("a gateway without a mark is draining")
		}
		for read := time.Duration(0); read < drainingLimit; read += time.Minute {
			s.SetDraining(true)
			if !s.draining() {
				t.Fatalf("the mark does not count after %s", read)
			}
			time.Sleep(time.Minute)
		}
		for range 3 {
			s.SetDraining(true)
			if s.draining() {
				t.Fatalf("a mark that is still there counts after %s", drainingLimit)
			}
			time.Sleep(time.Hour)
		}
		s.SetDraining(false)
		if s.draining() {
			t.Fatal("a mark that was taken away counts")
		}
		s.SetDraining(true)
		if !s.draining() {
			t.Fatal("a new mark does not count")
		}
		s.SetDraining(false)
		if s.draining() {
			t.Fatal("a mark counts on after it was taken away")
		}
	})
}

// besides is another gateway's worker over the harness's store, with the same
// book and the same providers.
func (h *workerHarness) besides(t *testing.T) *Service {
	t.Helper()
	return newWorkerHarness(t, func(opts *Options, auction *AuctionOptions) {
		opts.Store, opts.WorkerID, opts.Executor, opts.Now = h.store, "pool-worker-2", h.ordExec, h.clock.Now
		auction.Orders, auction.Grants, auction.Executor = h.orders, h.grants, h.grantExec
	}).service
}

// requirePoolJobLetGo checks that the job has done results and nobody's lease,
// and may be taken at once.
func (h *workerHarness) requirePoolJobLetGo(t *testing.T, id string, done int) {
	t.Helper()
	aj := readActiveAuctionJob(t, h, id)
	if aj.RequestCounts.Completed != done || aj.LeaseOwner != "" || aj.LeaseUntil != 0 || aj.NextAttemptAt != 0 {
		t.Fatalf("the job has %d results, is kept by %q until %d, next attempt at %d; want %d results and the job let go",
			aj.RequestCounts.Completed, aj.LeaseOwner, aj.LeaseUntil, aj.NextAttemptAt, done)
	}
}

func (h *workerHarness) requirePoolJobCompleted(t *testing.T, svc *Service, id string, total int) {
	t.Helper()
	got, apiErr := getBatchForTest(t.Context(), svc, "sk-tr-owner", id)
	if apiErr != nil || got.Status != StatusCompleted || got.RequestCounts != (RequestCounts{Total: total, Completed: total}) {
		t.Fatalf("batch = %#v err = %#v, want %d answers", got, apiErr, total)
	}
}

// A marked gateway starts no pass over a Pool job, whether the book lists the
// job's order or the look through the stored jobs finds it due.
func TestMarkedGatewayStartsNoPassOverAPoolJob(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		due  func(t *testing.T, h *workerHarness, created *Batch)
	}{
		{"a ready order", func(_ *testing.T, h *workerHarness, created *Batch) {
			h.grants.readyFn = readyOrderFn(created.Pool.OrderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant-1", created.Pool.OrderID, 1), nil)
		}},
		{"a job past its deadline", func(t *testing.T, h *workerHarness, created *Batch) {
			markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			h.orders.statusFn = expiredOrderStatus
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			tc.due(t, h, created)
			before := h.store.writes()
			h.service.SetDraining(true)
			for range 2 {
				runAuctionTickAndWait(t.Context(), h.service)
				h.clock.Advance(2 * defaultAuctionScanInterval)
			}
			// A pass begins with a write: it takes the job's lease.
			if n := h.store.writes() - before; n != 0 {
				t.Fatalf("the marked gateway wrote %d objects, want it to leave the job alone", n)
			}
			if len(h.grants.claimReqs) != 0 || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
				t.Fatalf("claims = %d, requests under a grant = %d, at the ordinary price = %d, want none",
					len(h.grants.claimReqs), len(h.grantExec.calls), len(h.ordExec.calls))
			}

			h.service.SetDraining(false)
			runAuctionTickAndWait(t.Context(), h.service)
			h.requirePoolJobCompleted(t, h.service, created.ID, 1)
		})
	}
}

func (s *recordingObjectStore) writes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.putCount
}

// markAtFirstRequest marks the harness's gateway when its first request under
// a grant begins.
func (h *workerHarness) markAtFirstRequest() {
	var first sync.Once
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		first.Do(func() { h.service.SetDraining(true) })
		return deliveredOutcome(grant.Model)
	}
}

// twoGrants has the book hand out a grant for quantity requests with the first
// claim, one for a single request with the second, and none after that.
func (h *workerHarness) twoGrants(orderID string, quantity int) {
	first := claimOnceFn(routableClaimedGrant("grant-1", orderID, quantity), nil)
	second := claimOnceFn(routableClaimedGrant("grant-2", orderID, 1), nil)
	h.grants.claimFn = func(ctx context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if res, err := first(ctx, req); err != nil || len(res.Grants) != 0 {
			return res, err
		}
		return second(ctx, req)
	}
}

// A marked gateway works the grant off that it has, its requests that have not
// begun included: they are charged with the grant. While the order is open it
// claims no other, and lets the job go at once.
func TestMarkedGatewayWorksOffTheGrantItHas(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(5))
	h.grants.readyFn = readyOrderFn(created.Pool.OrderID, created.ID, nil)
	h.twoGrants(created.Pool.OrderID, 4)
	h.markAtFirstRequest()
	runAuctionTickAndWait(t.Context(), h.service)

	if len(h.grants.claimReqs) != 1 || len(h.grantExec.calls) != 4 {
		t.Fatalf("claims = %d, requests = %d, want the one grant with its four requests", len(h.grants.claimReqs), len(h.grantExec.calls))
	}
	if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 4 {
		t.Fatalf("settlements = %#v, want the grant's with four requests", h.grants.settleReqs)
	}
	h.requirePoolJobLetGo(t, created.ID, 4)

	other := h.besides(t)
	runAuctionTickAndWait(t.Context(), other)
	if len(h.grantExec.calls) != 5 || len(h.grants.settleReqs) != 2 {
		t.Fatalf("requests = %d, settlements = %d, want five and two", len(h.grantExec.calls), len(h.grants.settleReqs))
	}
	h.requirePoolJobCompleted(t, other, created.ID, 5)
}

// The same holds for a sealed Pool job.
func TestMarkedGatewayWorksOffTheGrantOfASealedPoolJob(t *testing.T) {
	t.Parallel()
	w := newSealedPoolWork(t, nil)
	book := w.openBook(t, 2)
	book.eager = true
	w.executor.fn = func(ctx context.Context, lookupHash, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		w.service.SetDraining(true)
		return book.run(ctx, lookupHash, endpoint, body, key, grant)
	}
	if _, passed := w.look(t.Context(), w.service); !passed {
		t.Fatal("control: the look made no pass")
	}
	if len(w.grants.claimReqs) != 1 || len(book.runs) != 2 {
		t.Fatalf("claims = %d, items run = %v, want the one grant with its two items", len(w.grants.claimReqs), book.runs)
	}
	if _, aj := w.loaded(t, w.service); aj.RequestCounts.Completed != 2 || aj.LeaseOwner != "" || aj.LeaseUntil != 0 || aj.NextAttemptAt != 0 {
		t.Fatalf("the job has %d results, is kept by %q until %d, next attempt at %d; want two results and the job let go",
			aj.RequestCounts.Completed, aj.LeaseOwner, aj.LeaseUntil, aj.NextAttemptAt)
	}

	if passes := w.drive(t, w.worker(t, "worker-b")); passes != 1 {
		t.Fatalf("the other gateway made %d passes, want one", passes)
	}
	if len(book.runs) != 3 || book.runs[0] != 1 || book.runs[1] != 1 || book.runs[2] != 1 {
		t.Fatalf("items run = %v, want each of the three once", book.runs)
	}
}

// At the job's deadline a marked gateway goes on with the pass that is under
// way: what is on offer then could lapse before another gateway takes the job.
func TestMarkedGatewayAtTheDeadlineTakesWhatIsOnOffer(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(3))
	markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
	h.orders.statusFn = expiredOrderStatus
	h.twoGrants(created.Pool.OrderID, 2)
	h.markAtFirstRequest()
	runAuctionTickAndWait(t.Context(), h.service)

	if len(h.grantExec.calls) != 3 || len(h.ordExec.calls) != 0 {
		t.Fatalf("requests under a grant = %d, at the ordinary price = %d, want three and none", len(h.grantExec.calls), len(h.ordExec.calls))
	}
	h.requirePoolJobCompleted(t, h.service, created.ID, 3)
}

// A Pool job's requests at the ordinary price are ordinary requests, each with
// a key that is good once. A marked gateway begins no more of them, and hands
// the job over like a managed one, without the wait after a pass that failed.
func TestMarkedGatewayHandsRequestsAtTheOrdinaryPriceOver(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(5))
	markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
	h.orders.statusFn = expiredOrderStatus
	provider := newOneUse()
	h.ordExec.fn = provider.run
	ticked := make(chan struct{})
	go func() {
		defer close(ticked)
		runAuctionTickAndWait(t.Context(), h.service)
	}()
	awaitForTest(t, provider.began)
	awaitForTest(t, provider.began)
	h.service.SetDraining(true)
	close(provider.goOn)
	awaitForTest(t, ticked)

	provider.requireOnce(t, 2)
	h.requirePoolJobLetGo(t, created.ID, 2)

	other := h.besides(t)
	runAuctionTickAndWait(t.Context(), other)
	provider.requireOnce(t, 5)
	h.requirePoolJobCompleted(t, other, created.ID, 5)
}
