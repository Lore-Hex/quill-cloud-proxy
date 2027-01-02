package batch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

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
	ran   map[string]int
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

type panickingExecutor struct {
	panics *oneCallPanics
	takes  time.Duration
}

func (e panickingExecutor) Execute(_ context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
	e.panics.runs("execute", key)
	time.Sleep(e.takes)
	return http.StatusOK, "request", []byte(`{"id":"chatcmpl","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"cost_microdollars":1}}`), nil
}

// wherever runs the job that scenario makes again and again, with a panic at another call
// each time: the first three of every kind. scenario returns once the job is over, and
// fails the test when it does not end as it should.
func wherever(t *testing.T, scenario func(*testing.T, *oneCallPanics)) {
	t.Helper()
	run := func(t *testing.T, kind string, nth int) map[string]int {
		panics := &oneCallPanics{kind: kind, nth: nth, calls: map[string]int{}, ran: map[string]int{}}
		synctest.Test(t, func(t *testing.T) { scenario(t, panics) })
		return panics.calls
	}
	calls := run(t, "", 0)
	if len(calls) < 8 {
		t.Fatalf("only these calls were counted: %v", calls)
	}
	for kind, times := range calls {
		for nth := 1; nth <= min(times, 3); nth++ {
			t.Run(fmt.Sprintf("%s_%d", kind, nth), func(t *testing.T) { run(t, kind, nth) })
		}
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
// one that this code failed on, of which there is one at the most. An item that failed
// while it ran can have been charged for, and is not run again.
func everyItemEnded(t *testing.T, service *Service, panics *oneCallPanics, ids []string, items int) {
	t.Helper()
	failed := 0
	for key, times := range panics.ran {
		if panics.kind == "execute" && times != 1 {
			t.Errorf("%s ran %d times", key, times)
		}
	}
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
			Executor: panickingExecutor{panics, 90 * time.Second}, WorkerID: "worker", Concurrency: 2, PollInterval: 5 * time.Second, LeaseDuration: time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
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
}

func (a panickingAuthorizer) Authorize(ctx context.Context, owner, endpoint string, body []byte, key string) (NativeAuthorization, error) {
	a.panics.pass("authorize")
	return a.fakeNativeAuthorizer.Authorize(ctx, owner, endpoint, body, key)
}

func TestAProvidersBatchOutlivesAPanicAnywhere(t *testing.T) {
	answer := func(index int) NativeProviderResult {
		return NativeProviderResult{Index: index, StatusCode: 200, RequestID: fmt.Sprint("native-", index), Body: json.RawMessage(
			`{"id":"result","model":"upstream/model","choices":[{"message":{"content":"one"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":2}}`)}
	}
	wherever(t, func(t *testing.T, panics *oneCallPanics) {
		authorizer := &fakeNativeAuthorizer{provider: "parasail"}
		provider := &fakeNativeProvider{name: "parasail", results: []NativeProviderResult{answer(1), answer(0)}}
		// Longer than the heartbeat waits.
		provider.afterSubmit = func() { time.Sleep(90 * time.Second) }
		service, err := New(Options{
			Store: panickingStore{newMemoryObjectStore(), panics}, Protector: copyProtector{}, Keys: allowKeys{"sk-tr-owner": true},
			Executor: panickingExecutor{panics, time.Second}, WorkerID: "worker", Concurrency: 2, PollInterval: 5 * time.Second, LeaseDuration: time.Minute,
			NativeAuthorizer:      panickingAuthorizer{authorizer, panics},
			NativeProviders:       []NativeProvider{provider},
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
				executor := &fakeAuctionGrantExecutor{}
				executor.fn = func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					panics.pass("execute granted")
					time.Sleep(6 * time.Minute)
					plain := &fakeAuctionGrantExecutor{}
					return plain.ExecuteGranted(ctx, owner, endpoint, body, key, grant)
				}
				h := newWorkerHarness(t, func(options *Options, auction *AuctionOptions) {
					options.Store = panickingStore{newMemoryObjectStore(), panics}
					options.Executor = panickingExecutor{panics, 90 * time.Second}
					options.PollInterval = 5 * time.Second
					options.Now = func() time.Time { return time.Now().Add(offset) }
					auction.Grants, auction.Executor = book, executor
				})
				h.service.auctionSleep, h.service.auctionLeaseWait, h.service.auctionRenewWait = auctionSleepDefault, auctionSleepDefault, auctionSleepDefault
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
				delivered := map[string]bool{}
				for _, settle := range book.settled {
					said, _ := json.Marshal(settle)
					delivered[string(said)] = true
				}
				// A request that failed under the grant is not sent to its provider again.
				if panics.kind == "execute granted" && len(executor.calls) != 2 {
					t.Errorf("%d requests were sent under the grant, want 2", len(executor.calls))
				}
				// A grant whose claim was not recorded lapses at the book: nothing ran under it.
				if want := min(len(executor.calls), 1); len(delivered) != want {
					t.Errorf("the grant was settled as %d different things, want %d: %v", len(delivered), want, delivered)
				}
			})
		})
	}
}

func TestASealedJobOutlivesAPanicAnywhere(t *testing.T) {
	wherever(t, func(t *testing.T, panics *oneCallPanics) {
		f := newSealedFinishFixture(t, 3)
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
			panics.pass("execute")
			// Longer than the heartbeat waits.
			time.Sleep(90 * time.Second)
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
			t.Error("the job is not finished")
		}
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
