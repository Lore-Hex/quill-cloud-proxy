package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// requireLetGo checks that the job has done results, that nobody has it, and
// that any gateway may take it at once.
func (j managedByTwo) requireLetGo(t *testing.T, done int) {
	t.Helper()
	record, _ := j.record(t)
	if record.Status != StatusInProgress || record.RequestCounts != (RequestCounts{Total: record.RequestCounts.Total, Completed: done}) {
		t.Fatalf("the record says %s, %+v, want %d results", record.Status, record.RequestCounts, done)
	}
	if record.LeaseOwner != "" || record.LeaseUntil != 0 || record.NextAttemptAt != 0 {
		t.Fatalf("the job is kept by %q until %d, next attempt at %d; want it let go", record.LeaseOwner, record.LeaseUntil, record.NextAttemptAt)
	}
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
		created, apiErr := j.marked.Create(t.Context(), "sk-tr-owner", ordinaryBatchOf(count))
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

			// It has the two requests that were in work.
			provider.requireOnce(t, 2)
			j.requireLetGo(t, 2)

			// The marked gateway does not take it back.
			_, generation := j.record(t)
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

// A pass that has left an item lets the job go, also when the mark is gone
// before the pass ends: it goes on then with the items that come after, and
// must not finish the job without the one that it left.
func TestJobIsLetGoAlsoWhenTheMarkIsGone(t *testing.T) {
	t.Parallel()
	type passes struct {
		// made is how many of the five requests the first pass makes. A
		// managed or a Pool worker ends at the item that it leaves, and the
		// other one goes on. The answers of a provider's batch are read on.
		made  int
		svc   *Service
		look  func(t *testing.T) error
		letGo func(t *testing.T, done int)
		ended func(t *testing.T) (string, RequestCounts)
	}
	kinds := map[string]func(t *testing.T, provider *oneUse) passes{
		"requests at the ordinary price of a Pool job": func(t *testing.T, provider *oneUse) passes {
			t.Helper()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(5))
			markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			h.orders.statusFn, h.ordExec.fn = expiredOrderStatus, provider.run
			return passes{
				made: 4,
				svc:  h.service,
				look: func(t *testing.T) error {
					t.Helper()
					h.clock.Advance(2 * defaultAuctionScanInterval)
					runAuctionTickAndWait(t.Context(), h.service)
					return nil
				},
				letGo: func(t *testing.T, done int) { t.Helper(); h.requirePoolJobLetGo(t, created.ID, done) },
				ended: func(t *testing.T) (string, RequestCounts) {
					t.Helper()
					got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
					if apiErr != nil {
						t.Fatalf("the batch: %#v", apiErr)
					}
					return got.Status, got.RequestCounts
				},
			}
		},
	}
	kinds["items that a provider's batch did not answer"] = func(t *testing.T, provider *oneUse) passes {
		t.Helper()
		const total = 5
		failed := make([]NativeProviderResult, total)
		for index := range failed {
			failed[index] = NativeProviderResult{Index: index, StatusCode: http.StatusTooManyRequests, Error: json.RawMessage(`{"message":"busy"}`)}
		}
		store := newMemoryObjectStore()
		svc := newNativeService(t, store, &fakeNativeAuthorizer{provider: "openai"}, &fakeNativeProvider{name: "openai", results: failed}, &sealedRunExecutor{fn: provider.run}, time.Now)
		created, apiErr := svc.Create(t.Context(), "sk-tr-owner", ordinaryBatchOf(total))
		if apiErr != nil {
			t.Fatalf("Create: %#v", apiErr)
		}
		return passes{
			made: 2,
			svc:  svc,
			look: func(t *testing.T) error { t.Helper(); return svc.runAvailable(t.Context()) },
			letGo: func(t *testing.T, done int) {
				t.Helper()
				requireLetGo(t, store, created.ID)
				present, err := svc.listItemResultPresence(t.Context(), created.ID, total)
				if err != nil || len(slices.DeleteFunc(present, func(found bool) bool { return !found })) != done {
					t.Fatalf("items with a result: %v, %v, want %d", present, err, done)
				}
			},
			ended: func(t *testing.T) (string, RequestCounts) {
				t.Helper()
				got, apiErr := getBatchForTest(t.Context(), svc, "sk-tr-owner", created.ID)
				if apiErr != nil {
					t.Fatalf("the batch: %#v", apiErr)
				}
				return got.Status, got.RequestCounts
			},
		}
	}
	for _, kind := range managedKinds {
		kinds[kind.name+" managed job"] = func(t *testing.T, provider *oneUse) passes {
			t.Helper()
			j := kind.make(t, 5, provider.run)
			return passes{
				made:  4,
				svc:   j.marked,
				look:  func(t *testing.T) error { t.Helper(); return j.marked.runAvailable(t.Context()) },
				letGo: j.requireLetGo,
				ended: j.ended,
			}
		}
	}
	for name, make := range kinds {
		for how, gone := range map[string]func(*Service){
			"it is taken away": func(s *Service) { s.SetDraining(false) },
			"its time is over": func(s *Service) {
				since := time.Now().Add(-2 * time.Hour)
				s.drainingSince.Store(&since)
			},
		} {
			t.Run(name+"/"+how, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					provider := newOneUse()
					p := make(t, provider)
					looked := pass(func() error { return p.look(t) })
					synctest.Wait()
					p.svc.SetDraining(true)
					provider.goOn <- struct{}{}
					synctest.Wait()
					provider.requireOnce(t, 2) // One of them is still in work.
					gone(p.svc)
					close(provider.goOn)
					if err := <-looked; err != nil {
						t.Fatal(err)
					}
					provider.requireOnce(t, p.made)
					p.letGo(t, p.made)

					if err := p.look(t); err != nil {
						t.Fatal(err)
					}
					provider.requireOnce(t, 5)
					if status, counts := p.ended(t); status != StatusCompleted || counts != (RequestCounts{Total: 5, Completed: 5}) {
						t.Fatalf("the job ended %s with %+v, want five answers", status, counts)
					}
				})
			})
		}
	}
}

// pass makes a pass in the background and says how it ended.
func pass(look func() error) <-chan error {
	looked := make(chan error, 1)
	go func() { looked <- look() }()
	return looked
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

// markAfter has the gateway marked once holds authorizations were made.
type markAfter struct {
	*fakeNativeAuthorizer
	holds  int
	marked *Service
}

func (a *markAfter) Authorize(ctx context.Context, owner, endpoint string, body []byte, key string) (NativeAuthorization, error) {
	authorization, err := a.fakeNativeAuthorizer.Authorize(ctx, owner, endpoint, body, key)
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.authorized) == a.holds {
		a.marked.SetDraining(true)
	}
	return authorization, err
}

// nativeAnswer is a provider's answer to an item of its own batch.
func nativeAnswer(index int) NativeProviderResult {
	return NativeProviderResult{Index: index, StatusCode: http.StatusOK, Body: json.RawMessage(`{"id":"native","usage":{"prompt_tokens":1,"completion_tokens":1}}`)}
}

// requireLetGo checks that nobody has the managed job and any gateway may take
// it at once.
func requireLetGo(t *testing.T, store ObjectStore, id string) {
	t.Helper()
	active, err := store.Get(t.Context(), activeJobName(id))
	if err != nil {
		t.Fatal(err)
	}
	record, err := decodeJob(active.Data)
	if err != nil {
		t.Fatal(err)
	}
	if record.LeaseOwner != "" || record.LeaseUntil != 0 || record.NextAttemptAt != 0 {
		t.Fatalf("the job is kept by %q until %d, next attempt at %d; want it let go", record.LeaseOwner, record.LeaseUntil, record.NextAttemptAt)
	}
}

// oneASecond is a store that takes one write of a job's record in a second and
// throttles the others, as storage can.
type oneASecond struct {
	ObjectStore
	name string
	mu   sync.Mutex
	last time.Time
}

func (s *oneASecond) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	if name != s.name {
		return s.ObjectStore.Put(ctx, name, data, condition)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.last) < time.Second {
		return StoredObject{}, ErrThrottled
	}
	stored, err := s.ObjectStore.Put(ctx, name, data, condition)
	if err == nil {
		s.last = time.Now()
	}
	return stored, err
}

// A marked gateway hands no job to a provider's own batch service, wherever
// the mark finds it on the way there, and lets the job go, also when its claim
// was a moment ago. The next gateway uses the authorizations that there are.
// One that gives no job to the provider gives them back and runs the items
// itself, in the same pass.
func TestMarkedGatewayHandsNoJobToAProvider(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		holds int // authorizations when the mark comes
	}{{"after the claim", 0}, {"between two authorizations", 1}, {"before the submission", 3}} {
		for next, submits := range map[string]bool{"the next one submits": true, "the next one submits nothing": false} {
			t.Run(tc.name+"/"+next, func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					store, executor := newMemoryObjectStore(), &fakeManagedExecutor{}
					provider := &fakeNativeProvider{name: "openai", results: []NativeProviderResult{nativeAnswer(0), nativeAnswer(1), nativeAnswer(2)}}
					authorizer := &markAfter{fakeNativeAuthorizer: &fakeNativeAuthorizer{provider: "openai"}, holds: tc.holds}
					marked := newNativeService(t, store, authorizer, provider, executor, time.Now)
					other := newNativeService(t, store, authorizer.fakeNativeAuthorizer, provider, executor, time.Now)
					authorizer.marked, other.workerID = marked, "gateway-2"
					marked.concurrency = 1
					if !submits {
						other.nativeSubmitProviders = nil
					}
					created, apiErr := marked.Create(t.Context(), "sk-tr-owner", ordinaryBatchOf(3))
					if apiErr != nil {
						t.Fatalf("Create: %#v", apiErr)
					}
					slow := &oneASecond{ObjectStore: store, name: activeJobName(created.ID)}
					marked.store = slow
					if !submits {
						other.store = slow
					}
					claimed, generation, ok, err := marked.claim(t.Context(), activeJobName(created.ID))
					if err != nil || !ok {
						t.Fatalf("claim: %t, %v", ok, err)
					}
					marked.SetDraining(tc.holds == 0)
					if err := marked.process(t.Context(), claimed, generation); err != nil {
						t.Fatal(err)
					}
					if len(authorizer.authorized) != tc.holds || provider.submitCalls != 0 || executor.calls != 0 {
						t.Fatalf("authorized %v, submitted %d times, %d ordinary requests, want %d authorizations and no more",
							authorizer.authorized, provider.submitCalls, executor.calls, tc.holds)
					}
					requireLetGo(t, store, created.ID)

					time.Sleep(time.Second)
					if err := other.runAvailable(t.Context()); err != nil {
						t.Fatal(err)
					}
					got, apiErr := getBatchForTest(t.Context(), other, "sk-tr-owner", created.ID)
					if apiErr != nil || got.Status != StatusCompleted || got.RequestCounts != (RequestCounts{Total: 3, Completed: 3}) {
						t.Fatalf("batch = %#v err = %#v, want three answers", got, apiErr)
					}
					all := []int{0, 1, 2}
					held, settled, refunded, submitted, ordinary := all, all, []int(nil), 1, 0
					if !submits {
						held = all[:tc.holds]
						settled, refunded, submitted, ordinary = nil, held, 0, 3
					}
					slices.Sort(authorizer.authorized)
					slices.Sort(authorizer.settleCalls)
					slices.Sort(authorizer.refundCalls)
					if !slices.Equal(authorizer.authorized, held) || !slices.Equal(authorizer.settleCalls, settled) ||
						!slices.Equal(authorizer.refundCalls, refunded) || provider.submitCalls != submitted || executor.calls != ordinary {
						t.Fatalf("authorized %v, settled %v, refunded %v, submitted %d times, %d ordinary requests; want %v, %v, %v, %d, %d",
							authorizer.authorized, authorizer.settleCalls, authorizer.refundCalls, provider.submitCalls, executor.calls,
							held, settled, refunded, submitted, ordinary)
					}
				})
			})
		}
	}
}

// slowRefund is a control plane that takes its time to give a hold back.
type slowRefund struct {
	*fakeNativeAuthorizer
	takes time.Duration
}

func (a *slowRefund) Refund(ctx context.Context, authorization NativeAuthorization, status int, reason string, elapsed time.Duration) (NativeRefund, error) {
	time.Sleep(a.takes)
	return a.fakeNativeAuthorizer.Refund(ctx, authorization, status, reason, elapsed)
}

// A gateway that gives a job back to the managed path instead of a provider's
// batch asks whether the job is still its own before it runs an item. If its
// lease has ended meanwhile, another gateway has the job and makes the request.
func TestPreparedJobIsRunByItsHolderAlone(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		store, requests := newMemoryObjectStore(), newOneUse()
		provider, executor := &fakeNativeProvider{name: "openai"}, &sealedRunExecutor{fn: requests.run}
		holds := &fakeNativeAuthorizer{provider: "openai"}
		marked := newNativeService(t, store, nil, provider, executor, time.Now)
		marked.nativeAuthorizer = &markAfter{fakeNativeAuthorizer: holds, holds: 1, marked: marked}
		slow := newNativeService(t, store, &slowRefund{holds, 200 * time.Millisecond}, provider, executor, time.Now)
		other := newNativeService(t, store, holds, provider, executor, time.Now)
		slow.workerID, slow.nativeSubmitProviders = "gateway-2", nil
		other.workerID, other.nativeSubmitProviders = "gateway-3", nil
		created, apiErr := marked.Create(t.Context(), "sk-tr-owner", ordinaryBatchOf(1))
		if apiErr != nil {
			t.Fatalf("Create: %#v", apiErr)
		}
		if err := marked.runAvailable(t.Context()); err != nil {
			t.Fatal(err)
		}
		requireLetGo(t, store, created.ID)

		claimed, generation, ok, err := slow.claim(t.Context(), activeJobName(created.ID))
		if err != nil || !ok {
			t.Fatalf("claim: %t, %v", ok, err)
		}
		// Most of the lease is over when the claim's answer comes, and its end
		// comes while the hold is given back.
		time.Sleep(slow.lease - 100*time.Millisecond)
		late := make(chan error, 1)
		go func() { late <- slow.process(t.Context(), claimed, generation) }()
		time.Sleep(150 * time.Millisecond)
		taken := make(chan error, 1)
		go func() { taken <- other.runAvailable(t.Context()) }()
		if err := <-late; !errors.Is(err, errLeaseLost) {
			t.Fatalf("the gateway that lost the job ended with %v, want %v", err, errLeaseLost)
		}
		<-requests.began
		close(requests.goOn)
		if err := <-taken; err != nil {
			t.Fatal(err)
		}
		requests.requireOnce(t, 1)
		got, apiErr := getBatchForTest(t.Context(), other, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || got.RequestCounts != (RequestCounts{Total: 1, Completed: 1}) {
			t.Fatalf("batch = %#v err = %#v, want one answer", got, apiErr)
		}
	})
}

// A job that a gateway has begun on the managed path stays there when it has
// changed hands, although a provider's batch would take what is left of it.
func TestManagedJobStaysManagedWhenItIsHandedOver(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		total  int
		native bool // whether the first gateway gives jobs to providers' batches
	}{
		{"it was too large for a provider's batch", nativeMaxProviderItems + 1, true},
		{"the first gateway gave no job to a provider's batch", 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				store, ordinary := newMemoryObjectStore(), newOneUse()
				ordinary.began = make(chan struct{}, tc.total)
				authorizer, provider := &fakeNativeAuthorizer{provider: "openai"}, &fakeNativeProvider{name: "openai"}
				first := newNativeService(t, store, authorizer, provider, &sealedRunExecutor{fn: ordinary.run}, time.Now)
				other := newNativeService(t, store, authorizer, provider, &sealedRunExecutor{fn: ordinary.run}, time.Now)
				other.workerID = "gateway-2"
				if !tc.native {
					first.nativeSubmitProviders = nil
				}
				created, apiErr := first.Create(t.Context(), "sk-tr-owner", ordinaryBatchOf(tc.total))
				if apiErr != nil {
					t.Fatalf("Create: %#v", apiErr)
				}
				looked := pass(func() error { return first.runAvailable(t.Context()) })
				synctest.Wait()
				first.SetDraining(true)
				close(ordinary.goOn)
				if err := <-looked; err != nil {
					t.Fatal(err)
				}
				requireLetGo(t, store, created.ID)
				ordinary.requireOnce(t, 2)

				if err := other.runAvailable(t.Context()); err != nil {
					t.Fatal(err)
				}
				ordinary.requireOnce(t, tc.total)
				if len(authorizer.authorized) != 0 || provider.submitCalls != 0 {
					t.Fatalf("%d authorizations for a provider's batch, submitted %d times, want none", len(authorizer.authorized), provider.submitCalls)
				}
			})
		})
	}
}

// An item that a provider's own batch did not answer runs as an ordinary
// request. A marked gateway takes in the provider's answers, ends the ordinary
// requests that it has in work, and leaves the other items to another gateway.
func TestMarkedGatewayLeavesWhatAProvidersBatchDidNotAnswer(t *testing.T) {
	t.Parallel()
	failed := func(index int) NativeProviderResult {
		return NativeProviderResult{Index: index, StatusCode: http.StatusTooManyRequests, Error: json.RawMessage(`{"message":"busy"}`)}
	}
	for _, tc := range []struct {
		name      string
		results   []NativeProviderResult
		givenBack []int // items whose hold had been given back before
		answered  []int // by the provider's batch
		inWork    int   // ordinary requests when the mark comes
		stored    []int // items with a result when the job is let go
	}{
		{"failed items", []NativeProviderResult{failed(0), failed(1), failed(2), nativeAnswer(3), nativeAnswer(4)}, nil, []int{3, 4}, 2, []int{0, 1, 3, 4}},
		{"missing items", []NativeProviderResult{nativeAnswer(0)}, nil, []int{0}, 1, []int{0, 1}},
		{
			"items without a hold",
			[]NativeProviderResult{nativeAnswer(0), nativeAnswer(1), nativeAnswer(2), nativeAnswer(3), nativeAnswer(4)},
			[]int{0, 1, 2},
			[]int{3, 4}, 2, []int{0, 1, 3, 4},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				store, ordinary := newMemoryObjectStore(), newOneUse()
				authorizer := &fakeNativeAuthorizer{provider: "openai"}
				provider := &fakeNativeProvider{name: "openai", results: tc.results}
				gateway := func(id string) *Service {
					svc := newNativeService(t, store, authorizer, provider, &sealedRunExecutor{fn: ordinary.run}, time.Now)
					svc.workerID = id
					return svc
				}
				marked, other := gateway("gateway-1"), gateway("gateway-2")
				const total = 5
				created, apiErr := marked.Create(t.Context(), "sk-tr-owner", ordinaryBatchOf(total))
				if apiErr != nil {
					t.Fatalf("Create: %#v", apiErr)
				}
				for _, index := range tc.givenBack {
					if _, err := marked.storeNativeLedgerCheckpoint(t.Context(), created.ID, index, nativeLedgerCheckpoint{Version: nativeLedgerVersion, Action: nativeLedgerRefunded}); err != nil {
						t.Fatal(err)
					}
				}
				looked := make(chan error, 1)
				go func() { looked <- marked.runAvailable(t.Context()) }()
				synctest.Wait()
				marked.SetDraining(true)
				for range tc.inWork {
					// One request ends, and the pass goes on as far as it can.
					select {
					case ordinary.goOn <- struct{}{}:
					default:
						t.Fatal("a request that was in work has been broken off")
					}
					synctest.Wait()
				}
				if err := <-looked; err != nil {
					t.Fatal(err)
				}

				ordinary.requireOnce(t, tc.inWork)
				present, err := marked.listItemResultPresence(t.Context(), created.ID, total)
				if err != nil {
					t.Fatal(err)
				}
				var stored []int
				for index, found := range present {
					if found {
						stored = append(stored, index)
					}
				}
				if !slices.Equal(stored, tc.stored) {
					t.Fatalf("items with a result = %v, want %v", stored, tc.stored)
				}
				requireLetGo(t, store, created.ID)
				// The provider's batch is still what the next gateway reads.
				state, _, found, err := marked.loadNativeState(t.Context(), created.ID)
				if err != nil || !found || state.Stage != nativeStageSubmitted || state.ResultsHarvested ||
					provider.cancelCalls != 0 || provider.cleanupCalls != 0 {
					t.Fatalf("the provider's batch: %+v (%t, %v), canceled %d times, cleaned up %d times", state, found, err, provider.cancelCalls, provider.cleanupCalls)
				}

				close(ordinary.goOn)
				if err := other.runAvailable(t.Context()); err != nil {
					t.Fatal(err)
				}
				ordinary.requireOnce(t, total-len(tc.answered))
				got, apiErr := getBatchForTest(t.Context(), other, "sk-tr-owner", created.ID)
				if apiErr != nil || got.Status != StatusCompleted || got.RequestCounts != (RequestCounts{Total: total, Completed: total}) {
					t.Fatalf("batch = %#v err = %#v, want %d answers", got, apiErr, total)
				}
				var holdsBack []int
				for index := range total {
					if !slices.Contains(tc.answered, index) && !slices.Contains(tc.givenBack, index) {
						holdsBack = append(holdsBack, index)
					}
				}
				slices.Sort(authorizer.refundCalls)
				slices.Sort(authorizer.settleCalls)
				if !slices.Equal(authorizer.settleCalls, tc.answered) || !slices.Equal(authorizer.refundCalls, holdsBack) {
					t.Fatalf("holds settled = %v, given back = %v, want %v and %v, each once",
						authorizer.settleCalls, authorizer.refundCalls, tc.answered, holdsBack)
				}
			})
		})
	}
}

// ordinaryBatchOf is the create of an ordinary managed batch of count items.
func ordinaryBatchOf(count int) []byte {
	requests := make([]string, 0, count)
	for i := range count {
		requests = append(requests, fmt.Sprintf(`{"custom_id":"item-%d","body":{"messages":[{"role":"user","content":"item %d"}]}}`, i, i))
	}
	return []byte(`{"endpoint":"/v1/chat/completions","model":"test/model","requests":[` + strings.Join(requests, ",") + `]}`)
}

// A mark that a release left behind does not keep a gateway from the jobs for
// good: it counts for two hours from its first reading, however often it is
// read, and a new one counts afresh once the old one is gone.
func TestMarkCountsFromItsFirstReading(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		s := &Service{}
		if s.draining() {
			t.Fatal("a gateway without a mark is draining")
		}
		const limit = 2 * time.Hour
		for read := time.Duration(0); read < limit; read += time.Minute {
			s.SetDraining(true)
			if !s.draining() {
				t.Fatalf("the mark does not count after %s", read)
			}
			time.Sleep(time.Minute - time.Nanosecond)
			if !s.draining() {
				t.Fatalf("the mark does not count right before %s", read+time.Minute)
			}
			time.Sleep(time.Nanosecond)
		}
		for range 3 {
			s.SetDraining(true)
			if s.draining() {
				t.Fatalf("a mark that is still there counts after %s", limit)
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

// A marked gateway starts no pass over a stored sealed Pool job either: not
// when its scan finds the job, and not when it has just accepted the job and
// another gateway has begun it by then.
func TestMarkedGatewayStartsNoPassOverASealedPoolJob(t *testing.T) {
	t.Parallel()
	byItsCreate := func(_ context.Context, w *sealedPoolWork, stored StoredObject, aj auctionJob) {
		w.service.startSealedPoolJob(stored, aj)
	}
	for name, tc := range map[string]struct {
		change func(*auctionJob)
		start  func(ctx context.Context, w *sealedPoolWork, stored StoredObject, aj auctionJob)
	}{
		"that its scan finds": {nil, func(ctx context.Context, w *sealedPoolWork, stored StoredObject, _ auctionJob) {
			w.service.scanAuctionObject(ctx, ObjectMeta{Name: w.name, Generation: stored.Generation})
		}},
		"whose order is placed by now": {sealedPoolRegistered, byItsCreate},
		"that another one has begun":   {func(aj *auctionJob) { aj.LeaseOwner, aj.LeaseUntil = "gateway-2", aj.CreatedAt-1 }, byItsCreate},
		"that waits for its next try":  {func(aj *auctionJob) { aj.NextAttemptAt = aj.CreatedAt - 1 }, byItsCreate},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newSealedPoolWork(t, nil)
			w.service.auctionWorker.setContext(t.Context())
			// The create knows the record as it wrote it.
			stored, aj := w.loaded(t, w.service)
			if tc.change != nil {
				now := w.pool
				tc.change(&now)
				data, err := json.Marshal(now)
				if err != nil {
					t.Fatal(err)
				}
				w.writeRecord(t, data)
			}
			generation := w.generation(w.name)
			for _, marked := range []bool{true, false} {
				w.service.SetDraining(marked)
				tc.start(t.Context(), w, stored, aj)
				w.service.waitAuctionWorkerIdle()
				// A pass begins with a write: it takes the job's lease.
				if passed := w.generation(w.name) != generation; passed == marked {
					t.Fatalf("marked = %t: a pass was made = %t", marked, passed)
				}
			}
		})
	}
}

// The create of an Instant batch can know from reading the record alone that
// the batch is stored as registered. Another gateway can have worked on it by
// then. So the create starts no pass before the deadline over an order that is
// handled as an ordinary one by now, and a marked gateway starts none at all. A
// registration that storage takes at the second try is not one of these.
func TestInstantBatchThatItsCreateReadBack(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		marked, refused, fallenBack, passed bool
	}{
		"nobody has begun it":                     {passed: true},
		"its order is handled as an ordinary one": {fallenBack: true},
		"the gateway is marked":                   {marked: true},
		"the first write was refused":             {marked: true, refused: true, passed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			recording := newRecordingObjectStore(nil)
			var lost atomic.Bool
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
				opts.Store = &hookPutObjectStore{ObjectStore: recording, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
					if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) || !lost.CompareAndSwap(false, true) {
						return recording.Put(ctx, name, data, cond)
					}
					if tc.refused {
						return StoredObject{}, ErrThrottled
					}
					// The write lands, and its answer is lost.
					registered, err := decodeAuctionJob(data)
					if err != nil {
						t.Error(err)
					}
					registered.InstantFallback = tc.fallenBack
					if data, err = json.Marshal(registered); err != nil {
						t.Error(err)
					}
					if _, err := recording.Put(ctx, name, data, cond); err != nil {
						t.Error(err)
					}
					return StoredObject{}, errors.New("connection reset after write")
				}}
			})
			h.store = recording
			startParkedAuctionWorker(t, h)
			h.service.SetDraining(tc.marked)
			h.orders.statusFn = expiredOrderStatus
			created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
			h.service.waitAuctionWorkerIdle()
			if passed := len(h.orders.statusReqs)+len(h.grants.claimReqs)+len(h.ordExec.calls) != 0; !lost.Load() || passed != tc.passed {
				t.Fatalf("a write failed = %t, the create started a pass = %t, want %t", lost.Load(), passed, tc.passed)
			}
			if tc.fallenBack {
				markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = h.clock.Now().Unix() })
			}
			other := h.besides(t)
			runAuctionTickAndWait(t.Context(), other)
			h.requirePoolJobCompleted(t, other, created.ID, 1)
			if len(h.ordExec.calls) != 1 {
				t.Fatalf("%d requests, want one", len(h.ordExec.calls))
			}
		})
	}
}

// A marked gateway starts the first pass over an Instant batch that it has
// accepted, as any gateway does.
func TestMarkedGatewayStartsTheInstantBatchItAccepts(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	startParkedAuctionWorker(t, h)
	h.service.SetDraining(true)
	h.orders.statusFn = expiredOrderStatus
	h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if len(h.grants.claimReqs) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{Grants: []trustedrouter.AuctionClaimedGrant{routableClaimedGrant("grant-1", req.OrderID, 2)}}, nil
	}
	created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 2))
	h.service.waitAuctionWorkerIdle()
	if len(h.grantExec.calls) != 2 || len(h.ordExec.calls) != 0 {
		t.Fatalf("requests under a grant = %d, at the ordinary price = %d, want two and none", len(h.grantExec.calls), len(h.ordExec.calls))
	}
	h.requirePoolJobCompleted(t, h.service, created.ID, 2)
}

// The first pass over a sealed Pool job places its order. Before that the book
// lists nothing by which another gateway could find the job, and for an order
// of a minute the look through the stored jobs can come too late. So a marked
// gateway places the order of a job that it has accepted. The work it leaves
// to another one.
func TestMarkedGatewayPlacesTheOrderItAccepts(t *testing.T) {
	w := newPoolWayOf(t, 2, `{"max_price":"85%","finish_within":"60s","on_deadline":"cancel"}`)
	b := w.open(t)
	place := w.orders.registerFn
	w.orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		answer, err := place(ctx, req)
		b.match()
		return answer, err
	}
	marked, other := w.start(t, "gateway-1", true), w.start(t, "gateway-2", true)
	marked.SetDraining(true)
	if status, _ := w.create(t, marked); status != http.StatusAccepted {
		t.Fatalf("the create is answered %d", status)
	}
	w.requireOneOrder(t)
	if _, aj := w.loaded(t, w.service); len(b.runs) != 0 || aj.State != auctionStateRegistered || aj.LeaseOwner != "" || aj.LeaseUntil != 0 || aj.NextAttemptAt != 0 {
		t.Fatalf("items run = %v, the job is %q, kept by %q until %d, next attempt at %d; want its order placed, no item run and the job let go",
			b.runs, aj.State, aj.LeaseOwner, aj.LeaseUntil, aj.NextAttemptAt)
	}

	other.goRound(t)
	w.requireRead(t, other, sealedPoolEnd{
		status: StatusCompleted, codes: []string{"", ""}, prompt: 2 * bookInputTokens, completion: 2 * bookOutputTokens, cost: b.charged,
	})
	w.requireCleanedUp(t)
	w.requireOneOrder(t)
	if len(b.runs) != 2 || b.runs[0] != 1 || b.runs[1] != 1 {
		t.Fatalf("items run = %v, want each of the two once", b.runs)
	}
}

// lastQuestion is a store that tells when a worker asks whether a Pool job is
// still its own (stillOwned).
type lastQuestion struct {
	ObjectStore
	name  string
	asked func() error
}

func (s *lastQuestion) List(ctx context.Context, prefix string, limit int, page string) ([]ObjectMeta, string, error) {
	if prefix == s.name {
		if err := s.asked(); err != nil {
			return nil, "", err
		}
	}
	return s.ObjectStore.List(ctx, prefix, limit, page)
}

// The last thing before a request at the ordinary price is the question
// whether the job is still the worker's own. A mark that comes before its
// answer counts. With a mark that is there already storage is not asked: an
// error of its would put the job off.
func TestMarkBeforeARequestAtTheOrdinaryPrice(t *testing.T) {
	t.Parallel()
	for _, before := range []bool{true, false} {
		t.Run(fmt.Sprintf("before the last question=%t", before), func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
			h.orders.statusFn = func(ctx context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				h.service.SetDraining(before)
				return expiredOrderStatus(ctx, req)
			}
			provider := newOneUse()
			close(provider.goOn)
			h.ordExec.fn = provider.run
			h.service.store = &lastQuestion{ObjectStore: h.service.store, name: auctionActiveJobName(created.ID), asked: func() error {
				if before {
					return errors.New("no answer")
				}
				h.service.SetDraining(true)
				return nil
			}}
			runAuctionTickAndWait(t.Context(), h.service)
			if !h.service.draining() {
				t.Fatal("the worker did not get to the request")
			}
			provider.requireOnce(t, 0)
			h.requirePoolJobLetGo(t, created.ID, 0)

			other := h.besides(t)
			runAuctionTickAndWait(t.Context(), other)
			provider.requireOnce(t, 1)
			h.requirePoolJobCompleted(t, other, created.ID, 1)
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
// begun included: they are charged with the grant. Before the job's deadline it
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

// So it is with a sealed job at its deadline, whether the book ends the order
// or leaves it open because the cancellation did not get there.
func TestMarkedGatewayAtTheDeadlineOfASealedPoolJob(t *testing.T) {
	t.Parallel()
	for name, unanswered := range map[string]error{"the order is ended": nil, "the order stays open": errors.New("no answer")} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newSealedPoolWork(t, nil)
			book := w.openBook(t, 2)
			if err := w.pass(t, w.service); err != nil {
				t.Fatal(err)
			}
			book.match()
			asked := 0
			w.orders.cancelFn = func(ctx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
				w.service.SetDraining(true)
				if asked++; asked == 1 && unanswered != nil {
					return nil, unanswered
				}
				return book.answerCancel(ctx, req)
			}
			w.waitTo(t, w.deadline())
			if len(book.runs) != 0 || w.service.draining() {
				t.Fatalf("control: items run before the deadline = %v", book.runs)
			}
			if err := w.pass(t, w.service); (err != nil) != (unanswered != nil) {
				t.Fatalf("the pass at the deadline: %v", err)
			}
			if len(book.runs) != 2 || asked != 1 {
				t.Fatalf("items run = %v, want the two on offer; the cancellation was asked for %d times", book.runs, asked)
			}
			w.drive(t, w.worker(t, "worker-b"))
			book.requireEnd(t)
			if len(book.runs) != 2 || book.runs[0] != 1 || book.runs[1] != 1 {
				t.Fatalf("items run = %v, want the two on offer once", book.runs)
			}
		})
	}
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
