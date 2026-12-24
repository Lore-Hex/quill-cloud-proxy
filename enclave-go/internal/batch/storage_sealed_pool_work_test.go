package batch

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// sealedPoolWork is a sealed Pool job with the gateways that work on it. They
// share the store, the keys, the book and the executor, and each has its own
// worker id. Their service clock reads ahead of the custody clock
// (sealedServiceAhead), so that a step that reads the one where it has to read
// the other is seen.
type sealedPoolWork struct {
	*sealedPoolFixture
	hooks        *finishHookStore
	signs        *signHookKeyring
	serviceClock *fakeServiceClock
	workers      []*Service

	logMu sync.Mutex
	lines []string
}

func newSealedPoolWork(t *testing.T, change func(*auctionJob)) *sealedPoolWork {
	t.Helper()
	f := newSealedPoolFixture(t, change)
	w := &sealedPoolWork{
		sealedPoolFixture: f,
		hooks:             &finishHookStore{fakeTimedStore: f.store},
		signs:             &signHookKeyring{fakeSealedKeyring: f.sealed},
		serviceClock:      &fakeServiceClock{at: f.clocks.clocks().Custody().Add(sealedServiceAhead)},
	}
	w.orders.registerFn = w.placed("new", nil)
	w.service = w.worker(t, "worker-a")
	return w
}

// worker is another gateway over the same store.
func (w *sealedPoolWork) worker(t *testing.T, id string) *Service {
	t.Helper()
	return w.workerOn(t, id, w.hooks, true)
}

// workerOn is a gateway that reaches the store through store, with the Pool's
// clients or without them.
func (w *sealedPoolWork) workerOn(t *testing.T, id string, store ObjectStore, clients bool) *Service {
	t.Helper()
	opts := Options{
		Store: store, Protector: noCloudProtector{t}, Keys: allowKeys{"owner": true, "other": true},
		Executor: &fakeOrdinaryExecutor{}, WorkerID: id, LeaseDuration: 2 * time.Minute, Now: w.serviceClock.now, Logf: w.logf,
	}
	if clients {
		opts.Auction = &AuctionOptions{Orders: w.orders, Grants: w.grants, Executor: w.executor, Route: trustedrouter.ConfidentialAuctionRoute}
	}
	svc, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	untilDone := func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	svc.auctionSleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	svc.auctionLeaseWait, svc.auctionRenewWait = untilDone, untilDone
	if err := svc.ConfigureHeldStorage(HeldRuntime{Keys: w.keys, Sealed: w.signs, Signer: w.signs, Clocks: w.clocks.clocks()}); err != nil {
		t.Fatal(err)
	}
	svc.storage.marks.writeAll(t.Context())
	w.workers = append(w.workers, svc)
	return svc
}

// frontWorker is a gateway that reaches the store through the Cloud Storage
// adapter and a front, with a hook in the adapter's wait for its token.
func (w *sealedPoolWork) frontWorker(t *testing.T, id string) (*Service, *storeFront, *frontTokens) {
	t.Helper()
	front, tokens := &storeFront{store: w.hooks}, &frontTokens{}
	return w.workerOn(t, id, NewGCSStoreForTest(storeFrontBucket, &http.Client{Transport: front}, tokens), true), front, tokens
}

// wait moves every clock by d and renews every gateway's permission.
func (w *sealedPoolWork) wait(t *testing.T, d time.Duration) {
	t.Helper()
	w.clocks.advance(d)
	w.serviceClock.advance(d)
	w.store.advance(d)
	for _, svc := range w.workers {
		svc.storage.marks.writeAll(t.Context())
	}
}

// waitTo is wait up to a time of the custody clock.
func (w *sealedPoolWork) waitTo(t *testing.T, at int64) {
	t.Helper()
	w.wait(t, time.Unix(at, 0).Sub(w.clocks.clocks().Custody()))
}

// The times of the job, on the custody clock.
func (w *sealedPoolWork) registerBefore() int64 {
	return sealedPoolRegisterBefore(w.pool.CreatedAt, int64(w.pool.LifetimeSeconds))
}
func (w *sealedPoolWork) deadlineBound() int64 { return w.held.manifest.DeadlineBound }
func (w *sealedPoolWork) endBound() int64      { return *w.pool.EndBound }
func (w *sealedPoolWork) custody() int64       { return w.clocks.clocks().Custody().Unix() }

// placed is the book's answer to a registration, with the order's status and
// what change does to the answer.
func (w *sealedPoolWork) placed(status string, change func(*trustedrouter.AuctionOrderRegisterResult)) func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
	return func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		result := &trustedrouter.AuctionOrderRegisterResult{
			OrderID: req.OrderID, Status: status, WorkspaceID: "workspace-test",
			ExpiresAt:    time.Unix(w.pool.CreatedAt+int64(w.pool.LifetimeSeconds), 0).UTC().Format(time.RFC3339),
			CeilingPrice: 40, HoldMicrodollars: 1234,
		}
		if change != nil {
			change(result)
		}
		return result, nil
	}
}

// loaded is the job's record as svc loads it, with the stored object.
func (w *sealedPoolWork) loaded(t *testing.T, svc *Service) (StoredObject, auctionJob) {
	t.Helper()
	stored, err := w.store.Get(t.Context(), w.name)
	if err != nil {
		t.Fatal(err)
	}
	aj, err := svc.loadAuctionJob(t.Context(), stored, "")
	if err != nil {
		t.Fatal(err)
	}
	return stored, aj
}

// pass is one pass of svc over the job, from the record as it is stored.
func (w *sealedPoolWork) pass(t *testing.T, svc *Service) error {
	t.Helper()
	stored, aj := w.loaded(t, svc)
	return svc.passSealedPoolJob(t.Context(), stored, aj)
}

// lease has svc take the job, with the operation holding the lease in a
// context that the returned function ends.
func (w *sealedPoolWork) lease(t *testing.T, svc *Service) (*auctionJobLease, context.Context, context.CancelFunc) {
	t.Helper()
	stored, aj := w.loaded(t, svc)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	lease, ok, err := svc.claimAuctionJob(t.Context(), stored, aj)
	if err != nil || !ok {
		t.Fatalf("the claim: %v, %v", ok, err)
	}
	lease.holdOperation(ctx)
	return lease, ctx, cancel
}

// begin has svc take the job and returns the pass that it would make, and the
// context of its work, with nothing done yet.
func (w *sealedPoolWork) begin(t *testing.T, svc *Service) (*sealedPoolPass, context.Context) {
	t.Helper()
	lease, ctx, cancel := w.lease(t, svc)
	_, late := svc.sealedFinishWindow(lease.held)
	return &sealedPoolPass{service: svc, op: lease.held, lease: lease, cancelLease: cancel, stopHeartbeat: func() {}, late: late},
		storageContext(ctx, lease.held)
}

func (w *sealedPoolWork) logf(format string, args ...any) {
	w.logMu.Lock()
	defer w.logMu.Unlock()
	w.lines = append(w.lines, fmt.Sprintf(format, args...))
}

// logged returns the lines so far that begin with prefix.
func (w *sealedPoolWork) logged(prefix string) []string {
	w.logMu.Lock()
	defer w.logMu.Unlock()
	return slices.DeleteFunc(slices.Clone(w.lines), func(line string) bool { return !strings.HasPrefix(line, prefix) })
}

// puts are the names written so far.
func (w *sealedPoolWork) puts() []string {
	w.store.mu.Lock()
	defer w.store.mu.Unlock()
	return slices.Clone(w.store.puts)
}

// generation is the generation of the object with this name, 0 for none.
func (w *sealedPoolWork) generation(name string) int64 {
	object, _ := w.store.object(name)
	return object.generation
}
