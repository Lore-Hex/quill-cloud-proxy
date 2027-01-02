package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A gateway works on every caller's batches, and answers every caller's requests. These
// tests run whole jobs through the worker's own loops, over and over, and let one call
// that a worker makes panic: the first, then the second, and so on. A panic that no one
// recovers ends the test program, as it ends a gateway.

// oneCallPanics counts the calls that pass it, each kind for itself, and panics in the
// nth of one kind.
type oneCallPanics struct {
	kind string
	nth  int

	mu    sync.Mutex
	armed bool
	calls map[string]int
	// ran is how often each item was run, by its key.
	ran     map[string]int
	planted bool
	// cleared: a request was cleared while it was still being run.
	cleared bool
}

var eachBatch = regexp.MustCompile(`[0-9a-f]{32}`)

func (p *oneCallPanics) pass(what string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.armed {
		return
	}
	kind := eachBatch.ReplaceAllString(what, "id")
	p.calls[kind]++
	if kind == p.kind && p.calls[kind] == p.nth {
		p.planted = true
		panic("a defect at " + what)
	}
}

// runs is the call that runs the item with this key.
func (p *oneCallPanics) runs(what, key string) {
	p.mu.Lock()
	p.ran[key]++
	p.mu.Unlock()
	p.pass(what)
}

func (p *oneCallPanics) arm(armed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armed = armed
}

type panickingStore struct {
	ObjectStore
	panics *oneCallPanics
}

// theTestReads is the context of the test's own reads, which do not count.
type theTestReads struct{}

func (s panickingStore) pass(ctx context.Context, what string) {
	if ctx.Value(theTestReads{}) == nil {
		s.panics.pass(what)
	}
}

func (s panickingStore) Get(ctx context.Context, name string) (StoredObject, error) {
	s.pass(ctx, "get "+name)
	return s.ObjectStore.Get(ctx, name)
}

func (s panickingStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	s.pass(ctx, "put "+name)
	return s.ObjectStore.Put(ctx, name, data, condition)
}

func (s panickingStore) Delete(ctx context.Context, name string, generation int64) error {
	s.pass(ctx, "delete "+name)
	return s.ObjectStore.Delete(ctx, name, generation)
}

func (s panickingStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	s.pass(ctx, "list "+prefix)
	return s.ObjectStore.List(ctx, prefix, limit, pageToken)
}

// takes runs an item for d and a little, long enough for a heartbeat in between. The
// first of a batch ends right after a heartbeat, so that the write that counts it has to
// wait, and the others are still under way then. It does not heed a context, as a
// provider's answer that is being read may not.
func (p *oneCallPanics) takes(key string, body []byte, d time.Duration) {
	if strings.HasSuffix(key, ":0") {
		time.Sleep(d + 200*time.Millisecond)
	} else {
		time.Sleep(d + 5*time.Second)
	}
	if len(bytes.Trim(body, "\x00")) == 0 {
		p.mu.Lock()
		p.cleared = true
		p.mu.Unlock()
	}
}

// logf is the log of a service: its lines come from everywhere in the worker's own code.
func (p *oneCallPanics) logf(format string, _ ...any) { p.pass("log " + format) }

// wait is a wait of the worker's own code. The short ones are between two writes of a job.
func (p *oneCallPanics) wait(ctx context.Context, d time.Duration) error {
	if d > 0 && d <= time.Second {
		p.pass("wait")
	}
	return auctionSleepDefault(ctx, d)
}

type panickingExecutor struct {
	panics *oneCallPanics
	takes  time.Duration
}

func (e panickingExecutor) Execute(_ context.Context, _, _ string, body []byte, key string) (int, string, []byte, error) {
	e.panics.runs("execute", key)
	e.panics.takes(key, body, e.takes)
	return http.StatusOK, "request", []byte(`{"id":"chatcmpl","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"cost_microdollars":1}}`), nil
}

// wherever runs the job that scenario makes again and again, with a panic at another call
// each time: the first three of every kind. scenario returns once the job is over, and
// fails the test when it does not end as it should.
func wherever(t *testing.T, scenario func(*testing.T, *oneCallPanics)) {
	t.Helper()
	run := func(t *testing.T, kind string, nth int) *oneCallPanics {
		panics := &oneCallPanics{kind: kind, nth: nth, calls: map[string]int{}, ran: map[string]int{}}
		synctest.Test(t, func(t *testing.T) { scenario(t, panics) })
		for key, times := range panics.ran {
			// An item that failed while it ran can have been charged for, and is not run
			// again. For any other it is as when the gateway stops there: what has no
			// stored end is run once more.
			if times > 2 || times > 1 && kind == "execute" {
				t.Errorf("%s ran %d times", key, times)
			}
		}
		if panics.cleared {
			t.Error("a request was cleared while it was being run")
		}
		return panics
	}
	calls := run(t, "", 0).calls
	if len(calls) < 8 {
		t.Fatalf("only these calls were counted: %v", calls)
	}
	tried, planted := 0, 0
	for kind, times := range calls {
		for nth := 1; nth <= min(times, 3); nth++ {
			t.Run(fmt.Sprintf("%s_%d", kind, nth), func(t *testing.T) {
				tried++
				if run(t, kind, nth).planted {
					planted++
				}
			})
		}
	}
	t.Logf("%d panics at %v", planted, slices.Sorted(maps.Keys(calls)))
	// The order in which workers get on can take a call away here and there.
	if planted*10 < tried*9 {
		t.Errorf("only %d of %d panics happened", planted, tried)
	}
}

// startUntil runs the service's own loops until every batch is over, for six hours at
// the most.
func startUntil(t *testing.T, service *Service, panics *oneCallPanics, over func(context.Context) bool) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	panics.arm(true)
	service.Start(ctx)
	reads := context.WithValue(t.Context(), theTestReads{}, true)
	for began := time.Now(); !over(reads); time.Sleep(time.Second) {
		if time.Since(began) > 6*time.Hour {
			t.Error("the batches are not over")
			break
		}
	}
	panics.arm(false)
	stop()
	synctest.Wait()
}

func allOver(service *Service, ids ...string) func(context.Context) bool {
	return func(ctx context.Context) bool {
		for _, id := range ids {
			result, apiErr := getBatchForTest(ctx, service, "sk-tr-owner", id)
			if apiErr != nil || result.FinalizedAt == nil {
				return false
			}
		}
		return true
	}
}

// everyItemEnded says whether each item has the executor's answer or the plain error of
// one that this code failed on, of which there is one at the most.
func everyItemEnded(t *testing.T, service *Service, panics *oneCallPanics, ids []string, items int) {
	t.Helper()
	failed := 0
	for _, id := range ids {
		result, apiErr := getBatchForTest(t.Context(), service, "sk-tr-owner", id)
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		if result.Status != StatusCompleted || len(result.Results) != items {
			t.Fatalf("status=%s results=%d, want %d of a completed batch", result.Status, len(result.Results), items)
		}
		for _, item := range result.Results {
			if item.Response != nil {
				continue
			}
			failed++
			if said, _ := json.Marshal(item.Error); string(said) != `{"code":"batch_request_failed","message":"internal error","type":"server_error"}` {
				t.Errorf("error=%s", said)
			}
		}
	}
	if failed > 1 || panics.kind == "execute" && failed == 0 {
		t.Errorf("%d items failed with one panic", failed)
	}
}

func TestABatchOutlivesAPanicAnywhere(t *testing.T) {
	wherever(t, func(t *testing.T, panics *oneCallPanics) {
		service, err := New(Options{
			Store: panickingStore{newMemoryObjectStore(), panics}, Protector: copyProtector{}, Keys: allowKeys{"sk-tr-owner": true},
			Executor: panickingExecutor{panics, 80 * time.Second}, WorkerID: "worker", Concurrency: 2, PollInterval: 5 * time.Second, LeaseDuration: time.Minute, Logf: panics.logf,
		})
		if err != nil {
			t.Fatal(err)
		}
		service.managedWait = panics.wait
		ids := createdBatches(t, service, twoRequestBatch())
		startUntil(t, service, panics, allOver(service, ids...))
		everyItemEnded(t, service, panics, ids, 2)
	})
}

func createdBatches(t *testing.T, service *Service, body []byte) (ids []string) {
	t.Helper()
	for range 2 {
		created, apiErr := service.Create(t.Context(), "sk-tr-owner", body)
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		ids = append(ids, created.ID)
	}
	return ids
}

type panickingAuthorizer struct {
	*fakeNativeAuthorizer
	panics *oneCallPanics
	mu     *sync.Mutex
	// keys are the keys under which each item's hold was asked for.
	keys map[string]bool
}

func (a panickingAuthorizer) Authorize(ctx context.Context, owner, endpoint string, body []byte, key string) (NativeAuthorization, error) {
	a.mu.Lock()
	a.keys[key] = true
	a.mu.Unlock()
	a.panics.pass("authorize")
	authorization, err := a.fakeNativeAuthorizer.Authorize(ctx, owner, endpoint, body, key)
	a.panics.pass("authorized")
	return authorization, err
}

func (a panickingAuthorizer) Settle(ctx context.Context, authorization NativeAuthorization, usage NativeUsage) (Usage, error) {
	a.panics.pass("settle")
	return a.fakeNativeAuthorizer.Settle(ctx, authorization, usage)
}

type panickingProvider struct {
	*fakeNativeProvider
	panics *oneCallPanics
}

func (p panickingProvider) Submit(ctx context.Context, a, b, c string, requests []NativeProviderRequest, d bool) (NativeProviderJob, error) {
	p.panics.pass("submit")
	return p.fakeNativeProvider.Submit(ctx, a, b, c, requests, d)
}

func (p panickingProvider) Poll(ctx context.Context, job NativeProviderJob) (NativeProviderPoll, error) {
	p.panics.pass("poll")
	return p.fakeNativeProvider.Poll(ctx, job)
}

func (p panickingProvider) Results(ctx context.Context, job NativeProviderJob, take func(NativeProviderResult) error) error {
	p.panics.pass("results")
	return p.fakeNativeProvider.Results(ctx, job, func(result NativeProviderResult) error {
		err := take(result)
		p.panics.pass("result taken")
		return err
	})
}

func TestAProvidersBatchOutlivesAPanicAnywhere(t *testing.T) {
	answer := func(index int) NativeProviderResult {
		return NativeProviderResult{Index: index, StatusCode: 200, RequestID: fmt.Sprint("native-", index), Body: json.RawMessage(
			`{"id":"result","model":"upstream/model","choices":[{"message":{"content":"one"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":2}}`)}
	}
	wherever(t, func(t *testing.T, panics *oneCallPanics) {
		authorizer, keys := &fakeNativeAuthorizer{provider: "parasail"}, map[string]bool{}
		provider := &fakeNativeProvider{name: "parasail", results: []NativeProviderResult{answer(1), answer(0)}}
		// Longer than the heartbeat waits.
		provider.afterSubmit = func() { time.Sleep(90 * time.Second) }
		service, err := New(Options{
			Store: panickingStore{newMemoryObjectStore(), panics}, Protector: copyProtector{}, Keys: allowKeys{"sk-tr-owner": true},
			Executor: panickingExecutor{panics, time.Second}, WorkerID: "worker", Concurrency: 2, PollInterval: 5 * time.Second, LeaseDuration: time.Minute, Logf: panics.logf,
			NativeAuthorizer:      panickingAuthorizer{authorizer, panics, &sync.Mutex{}, keys},
			NativeProviders:       []NativeProvider{panickingProvider{provider, panics}},
			NativeSubmitProviders: []string{"parasail"},
		})
		if err != nil {
			t.Fatal(err)
		}
		created, apiErr := service.Create(t.Context(), "sk-tr-owner", twoRequestBatch())
		if apiErr != nil {
			t.Fatal(apiErr)
		}
		startUntil(t, service, panics, allOver(service, created.ID))
		everyItemEnded(t, service, panics, []string{created.ID}, 2)
		held := map[int]bool{}
		for _, index := range authorizer.authorized {
			held[index] = true
		}
		// The same key finds the same hold.
		if len(keys) != 2 {
			t.Errorf("holds were asked for under %d keys, want one for each item: %v", len(keys), keys)
		}
		for index := range held {
			if _, settled := authorizer.settledUsage[index]; !settled && !authorizer.refundedIndexes[index] {
				t.Errorf("the hold of item %d is open", index)
			}
		}
	})
}

// poolBook is a book with one order, one grant for it, and no more.
type poolBook struct {
	*fakeAuctionGrants
	panics *oneCallPanics

	mu      sync.Mutex
	claimed bool
	settled []trustedrouter.AuctionGrantSettleRequest
}

func newPoolBook(panics *oneCallPanics, order func() (orderID, batchID string), grants bool) *poolBook {
	b := &poolBook{fakeAuctionGrants: &fakeAuctionGrants{}, panics: panics}
	b.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		panics.pass("ready")
		b.mu.Lock()
		defer b.mu.Unlock()
		orderID, batchID := order()
		if !grants || len(b.settled) > 0 || batchID == "" {
			return &trustedrouter.AuctionOrdersReadyResult{}, nil
		}
		return &trustedrouter.AuctionOrdersReadyResult{Orders: []trustedrouter.AuctionReadyOrder{
			{OrderID: orderID, BatchID: batchID, Grade: "professional", OfferedGrants: 1, OfferedQuantity: 2},
		}}, nil
	}
	b.claimFn = func(_ context.Context, request trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		panics.pass("claim")
		b.mu.Lock()
		defer b.mu.Unlock()
		if !grants || b.claimed {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		b.claimed = true
		return &trustedrouter.AuctionGrantsClaimResult{Grants: []trustedrouter.AuctionClaimedGrant{{
			GrantID: "grant_1", OrderID: request.OrderID, Quantity: 2, Price: 987654, Model: "moonshotai/kimi-k3", Provider: "chutes",
			LeaseExpiresAt: "2026-08-04T12:10:00Z",
		}}}, nil
	}
	b.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		panics.pass("renew")
		return &trustedrouter.AuctionGrantRenewResult{LeaseExpiresAt: "2026-08-04T15:00:00Z"}, nil
	}
	b.settleFn = func(_ context.Context, request trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		panics.pass("settle")
		b.mu.Lock()
		defer b.mu.Unlock()
		b.settled = append(b.settled, request)
		return &trustedrouter.AuctionGrantSettleResult{GrantID: request.GrantID, Status: "settled", ChargedMicrodollars: 5000}, nil
	}
	return b
}

func TestAPoolJobOutlivesAPanicAnywhere(t *testing.T) {
	for name, grants := range map[string]bool{"under_a_grant": true, "at_spot": false} {
		t.Run(name, func(t *testing.T) {
			wherever(t, func(t *testing.T, panics *oneCallPanics) {
				offset := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC).Sub(time.Now())
				var created *Batch
				book := newPoolBook(panics, func() (string, string) {
					if created == nil {
						return "", ""
					}
					return created.Pool.OrderID, created.ID
				}, grants)
				var grantMu sync.Mutex
				granted := map[string]int{}
				executor := &fakeAuctionGrantExecutor{}
				executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					grantMu.Lock()
					granted[key]++
					grantMu.Unlock()
					// Both requests are on their way by then.
					time.Sleep(time.Second)
					panics.pass("execute granted")
					panics.takes(key, body, 6*time.Minute-time.Second)
					plain := &fakeAuctionGrantExecutor{}
					return plain.ExecuteGranted(ctx, owner, endpoint, body, key, grant)
				}
				h := newWorkerHarness(t, func(options *Options, auction *AuctionOptions) {
					options.Store = panickingStore{newMemoryObjectStore(), panics}
					options.Executor = panickingExecutor{panics, 80 * time.Second}
					options.PollInterval, options.Logf = 5*time.Second, panics.logf
					options.Now = func() time.Time { return time.Now().Add(offset) }
					auction.Grants, auction.Executor = book, executor
				})
				h.service.auctionSleep, h.service.auctionLeaseWait, h.service.auctionRenewWait = panics.wait, auctionSleepDefault, auctionSleepDefault
				h.orders.statusFn = func(_ context.Context, request trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
					panics.pass("status")
					status := "new"
					if h.service.now().After(time.Date(2026, 8, 4, 16, 0, 0, 0, time.UTC)) {
						status = "expired"
					}
					return &trustedrouter.AuctionOrderStatusResult{OrderID: request.OrderID, Status: status, OnDeadline: "spot", WorkspaceID: "ws_buyer_1", ExpiresAt: "2026-08-04T16:00:00Z"}, nil
				}
				created = h.createPoolBatch(t, validPoolCreateBody())
				startUntil(t, h.service, panics, allOver(h.service, created.ID))
				everyItemEnded(t, h.service, panics, []string{created.ID}, 2)
				delivered, quantity := map[string]bool{}, 0
				for _, settle := range book.settled {
					said, _ := json.Marshal(settle)
					delivered[string(said)], quantity = true, settle.DeliveredQuantity
				}
				// A grant whose claim was not recorded lapses at the book: nothing ran under it.
				if want := min(len(granted), 1); len(delivered) != want {
					t.Errorf("the grant was settled as %d different things, want %d: %v", len(delivered), want, delivered)
				}
				// A renewal that fails is made again, long before the grant ends.
				if panics.kind == "renew" && quantity != 2 {
					t.Errorf("one failed renewal ended the grant at %d items", quantity)
				}
				// What the grant did not deliver ran at the spot price, and nothing else did.
				if quantity+len(panics.ran) != 2 {
					t.Errorf("the grant was settled for %d items, and %v ran at the spot price", quantity, panics.ran)
				}
				// A request that failed under the grant is not sent to its provider again.
				for key, times := range granted {
					if times > 2 || times > 1 && panics.kind == "execute granted" {
						t.Errorf("%s was sent under the grant %d times", key, times)
					}
				}
			})
		})
	}
}

func TestASealedJobOutlivesAPanicAnywhere(t *testing.T) {
	wherever(t, func(t *testing.T, panics *oneCallPanics) {
		f := newSealedFinishFixture(t, 3)
		// The fixture has a clock of its own, which its wait moves.
		wait, logf := f.service.managedWait, f.service.logf
		f.service.managedWait = func(ctx context.Context, d time.Duration) error {
			panics.pass("wait")
			return wait(ctx, d)
		}
		f.service.logf = func(format string, args ...any) {
			panics.pass("log " + format)
			logf(format, args...)
		}
		at := func(what, name string) error {
			if !strings.HasPrefix(name, holdersPrefix) {
				panics.pass(what + " " + name)
			}
			return nil
		}
		f.hooks.setBeforeGet(func(_ context.Context, name string) error { return at("get", name) })
		f.hooks.setBeforePut(func(name string) error { return at("put", name) })
		f.hooks.setBeforeDelete(func(name string) error { return at("delete", name) })
		answers := executorFailing()
		f.executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string) (int, string, []byte, error) {
			panics.runs("execute", key)
			panics.takes(key, body, 80*time.Second)
			return answers(ctx, owner, endpoint, body, key)
		}
		panics.arm(true)
		for range 10 {
			if !f.has(f.name) {
				break
			}
			// As in runAvailable.
			panicguard.Step("batch_job", "", func() { _ = f.work(t, f.service) })
			f.passTo(t, f.now()+180)
		}
		panics.arm(false)
		if f.has(f.name) || !f.has(f.summaryAt) {
			t.Fatal("the job is not finished")
		}
		f.hooks.clearHooks()
		stored, _ := f.data(t, f.summaryAt)
		summary, err := sealedfmt.ParseSummary(stored)
		if err != nil {
			t.Fatal(err)
		}
		want := sealedFinishWant{status: StatusCompleted, completed: 3, finalizedAt: summary.FinalizedAt, endedAt: summary.EndedAt}
		if panics.kind == "execute" {
			want.completed, want.failed = 2, 1
		}
		want.usage = sealedfmt.Usage{PromptTokens: 10 * want.completed, CompletionTokens: 5 * want.completed, CostMicrodollars: 1500 * want.completed}
		f.requireFinished(t, want)
	})
}

// brokenObjectStore panics at each read of one object, and notes the others that are read.
type brokenObjectStore struct {
	ObjectStore
	broken string

	mu   sync.Mutex
	read map[string]bool
}

func (s *brokenObjectStore) Get(ctx context.Context, name string) (StoredObject, error) {
	s.mu.Lock()
	broken := name == s.broken
	s.read[name] = true
	s.mu.Unlock()
	if broken {
		panic("a defect at " + name)
	}
	return s.ObjectStore.Get(ctx, name)
}

func TestAPoolJobThatAlwaysPanicsHoldsUpNoOther(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) {
		store := &brokenObjectStore{ObjectStore: newMemoryObjectStore(), read: map[string]bool{}}
		h := newWorkerHarness(t, func(options *Options, _ *AuctionOptions) { options.Store = store })
		for range 2 {
			h.createPoolBatch(t, validPoolCreateBody())
		}
		jobs, _, err := store.List(t.Context(), auctionActivePrefix, 10, "")
		if err != nil || len(jobs) != 2 {
			t.Fatalf("%d jobs, %v", len(jobs), err)
		}
		store.broken, store.read = jobs[0].Name, map[string]bool{}
		done, _ := h.service.scanAuctionObjects(t.Context(), jobs, h.service.now().Add(time.Hour))
		h.service.waitAuctionWorkerIdle()
		if !done || !store.read[jobs[0].Name] || !store.read[jobs[1].Name] {
			t.Errorf("the scan reached the end: %t, and read %v", done, store.read)
		}
	})
	t.Run("sealed", func(t *testing.T) {
		w := newSealedPoolWork(t, nil)
		plantSealed(t, w, "2", nil)
		w.silentBook()
		w.hooks.setBeforeGet(func(_ context.Context, name string) error {
			if digit, ok := poolDigitOf(name); ok && digit == "1" {
				panic("a defect at " + name)
			}
			return nil
		})
		if seen := w.tick(t, w.service); seen.started != "2" {
			t.Errorf("the tick = %+v, want the second job started", seen)
		}
	})
}

// The one that keeps the results fails while one of them waits to be taken and the next
// request runs. Nobody takes them any more, and the worker must not wait for that.
func TestAPanicWhileResultsWaitLeavesNoWorkerBehind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		offset := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC).Sub(time.Now())
		quiet := &oneCallPanics{calls: map[string]int{}, ran: map[string]int{}}
		h := newWorkerHarness(t, func(options *Options, _ *AuctionOptions) {
			options.Concurrency, options.PollInterval = 1, 5*time.Second
			options.Now = func() time.Time { return time.Now().Add(offset) }
		})
		h.orders.statusFn = func(_ context.Context, request trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{OrderID: request.OrderID, Status: "expired", OnDeadline: "spot", WorkspaceID: "ws_buyer_1", ExpiresAt: "2026-08-04T12:00:01Z"}, nil
		}
		failed := false
		h.service.auctionLeaseWait, h.service.auctionRenewWait = auctionSleepDefault, auctionSleepDefault
		h.service.auctionSleep = func(ctx context.Context, d time.Duration) error {
			if d > 0 && d <= auctionJobWriteGap && !failed {
				failed = true
				time.Sleep(time.Millisecond)
				panic("a defect")
			}
			return auctionSleepDefault(ctx, d)
		}
		var body map[string]any
		if err := json.Unmarshal(validPoolCreateBody(), &body); err != nil {
			t.Fatal(err)
		}
		requests := body["requests"].([]any)
		for i := range 4 {
			more := maps.Clone(requests[0].(map[string]any))
			more["custom_id"] = fmt.Sprint("more-", i)
			requests = append(requests, more)
		}
		body["requests"] = requests
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		created := h.createPoolBatch(t, encoded)
		startUntil(t, h.service, quiet, allOver(h.service, created.ID))
		if !failed {
			t.Error("nothing failed")
		}
	})
}

// A pass whose kept answers cannot be read ends with an error, and is made again.
func TestAPanicWhileAnswersAreReadIsAnError(t *testing.T) {
	store := &brokenObjectStore{ObjectStore: newMemoryObjectStore(), read: map[string]bool{}}
	h := newWorkerHarness(t, func(options *Options, _ *AuctionOptions) { options.Store = store })
	runs := []string{"run", "run", "run"}
	store.broken = auctionItemStateName("batch", 1, "run")
	if _, err := h.service.loadKeptAuctionItemStates(t.Context(), "batch", runs); err == nil {
		t.Error("the answers were read")
	}
}

func TestTheCustodyTasksOutliveAPanic(t *testing.T) {
	t.Run("marks", func(t *testing.T) {
		for _, broken := range []string{holderMarkName(heldTestEpoch, marksTestWorker), clockMarkName(marksTestWorker)} {
			synctest.Test(t, func(t *testing.T) {
				f := newMarksFixture(heldTestEpoch)
				writes := 0
				f.store.afterPut = func(name string) error {
					if name == broken {
						if writes++; writes == 1 {
							panic("a defect at " + name)
						}
					}
					return nil
				}
				ctx, stop := context.WithTimeout(t.Context(), heldMarkEvery+time.Second)
				defer stop()
				f.marks.run(ctx)
				if writes != 2 || !f.permissions.has(heldTestEpoch) {
					t.Errorf("%s was written %d times, permission %t", broken, writes, f.permissions.has(heldTestEpoch))
				}
			})
		}
	})
	t.Run("judgement", func(t *testing.T) {
		f := newJudgeFixture()
		f.store.plant(holderMarkName(heldTestEpoch, judgeOtherWorker), 9*time.Hour)
		f.store.beforeList = func(context.Context, string) error { panic("a defect") }
		if got, _ := f.judge.verdict(t.Context(), heldTestEpoch); got != heldNothing {
			t.Errorf("a judgement that failed: %v, want none", got)
		}
		f.store.beforeList = nil
		if got, _ := f.judge.verdict(t.Context(), heldTestEpoch); got != heldLost {
			t.Errorf("the one after it: %v, want lost", got)
		}
	})
	t.Run("search", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), heldSearchEvery+time.Second)
			defer stop()
			runs := 0
			heldRunEvery(ctx, func(context.Context) {
				if runs++; runs == 1 {
					panic("a defect")
				}
			})
			if runs != 2 {
				t.Errorf("%d runs", runs)
			}
		})
	})
}
