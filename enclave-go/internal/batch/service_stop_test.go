package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowfacts"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The tests of Stop (service_stop.go): the orderly end of a service's batch
// work, after which a boot's facts can be closed.

// stopGuard counts the observations made after it was told that Stop
// returned. There must never be one.
type stopGuard struct {
	stopped atomic.Bool
	seen    atomic.Int64
	late    atomic.Int64
}

func (g *stopGuard) ObserveShadow(ShadowObservation) {
	g.seen.Add(1)
	if g.stopped.Load() {
		g.late.Add(1)
	}
}

// newStopFixture is an instance in shadow whose observations keep facts and
// are guarded. A started service polls for Pool orders every millisecond.
func newStopFixture(t *testing.T) (*shadowFixture, *shadowfacts.Facts, *stopGuard) {
	t.Helper()
	f := newShadowInstance(t, shadowUnconfigured, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, nil, nil)
	facts, guard := configureStopInstance(t, f)
	return f, facts, guard
}

// configureStopInstance puts an instance whose storage was never configured
// in shadow, as newStopFixture does.
func configureStopInstance(t *testing.T, f *shadowFixture) (*shadowfacts.Facts, *stopGuard) {
	t.Helper()
	facts, guard := &shadowfacts.Facts{}, &stopGuard{}
	if err := f.service.ConfigureHeldStorage(HeldRuntime{
		Mode: StorageModeShadow, Keys: f.keys, Clocks: f.clocks.clocks(),
		Shadow: shadowTee{f.seen, guard, ShadowFactsObserver(facts)},
	}); err != nil {
		t.Fatal(err)
	}
	f.service.storage.marks.writeAll(t.Context())
	f.service.auctionSleep = func(ctx context.Context, _ time.Duration) error {
		timer := time.NewTimer(time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	return facts, guard
}

// grantsFor answers the Pool worker's control plane for one job: its order is
// ready, one grant for both items is claimed once, and each item runs through
// execute.
func (f *shadowFixture) grantsFor(created *Batch, execute func(ctx context.Context) error) {
	orderID := created.Pool.OrderID
	f.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{Orders: []trustedrouter.AuctionReadyOrder{
			{OrderID: orderID, BatchID: created.ID, Grade: "professional", OfferedGrants: 1, OfferedQuantity: 2},
		}}, nil
	}
	var claimed atomic.Int32
	f.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claimed.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{Grants: []trustedrouter.AuctionClaimedGrant{{
			GrantID: "grant_stop_1", OrderID: orderID, Quantity: 2, Price: 987654,
			Model: "moonshotai/kimi-k3", Provider: "chutes", LeaseExpiresAt: "2026-08-04T12:10:00Z",
		}}}, nil
	}
	f.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, idempotencyKey string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		if err := execute(ctx); err != nil {
			return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, err
		}
		index := 0
		if strings.HasSuffix(idempotencyKey, ":1") {
			index = 1
		}
		body := fmt.Sprintf(`{"id":"chatcmpl-%d","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"answer-%d"}}],"usage":{"prompt_tokens":20,"completion_tokens":10}}`, index, grant.Model, index)
		return http.StatusOK, fmt.Sprintf("req-%d", index), []byte(body), trustedrouter.AuctionGrantOutcome{
			Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
			Usage: trustedrouter.Usage{InputTokens: 20, OutputTokens: 10},
		}, nil
	}
	f.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 7500}, nil
	}
}

// executeThrough makes every provider call of a managed or Pool job run
// execute first.
func (f *shadowFixture) executeThrough(t *testing.T, created *Batch, pool bool, execute func(ctx context.Context) error) {
	t.Helper()
	if pool {
		f.grantsFor(created, execute)
		return
	}
	f.ordExec.fn = func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
		if err := execute(ctx); err != nil {
			return 0, "", nil, err
		}
		return http.StatusOK, "req-spot", []byte(`{"id":"chatcmpl-spot","usage":{"prompt_tokens":8,"completion_tokens":4,"cost_microdollars":2500}}`), nil
	}
}

// storeCallCount is how many calls the instance's store has had.
func (f *shadowFixture) storeCallCount() int {
	f.timed.mu.Lock()
	defer f.timed.mu.Unlock()
	return len(f.timed.puts) + len(f.timed.gets) + len(f.timed.lists) + len(f.timed.deletes)
}

// stopWithin stops the service and gives its work 30 seconds to join, so
// that work which never joins fails the test instead of hanging it.
func stopWithin(t *testing.T, s *Service) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	return s.Stop(ctx)
}

// afterStop checks what holds once Stop has returned true: nothing admitted
// runs, nothing can be admitted, no observation follows, and the facts, once
// closed, do not change.
func afterStop(t *testing.T, f *shadowFixture, facts *shadowfacts.Facts, guard *stopGuard, created *Batch) {
	t.Helper()
	guard.stopped.Store(true)
	if state := f.service.work.state.Load(); state != serviceWorkStopped {
		t.Fatalf("work state %#x after Stop", state)
	}
	before := facts.Snapshot()
	facts.SetClosed()
	calls := f.storeCallCount()
	if _, apiErr := f.service.Create(t.Context(), "sk-tr-owner", twoRequestBatch()); apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("a create after Stop: %#v", apiErr)
	}
	if _, apiErr := f.service.PrepareGet(t.Context(), "sk-tr-owner", created.ID); apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("a read after Stop: %#v", apiErr)
	}
	f.service.Start(t.Context())
	f.service.signalWorker()
	time.Sleep(20 * time.Millisecond)
	if got := f.storeCallCount(); got != calls {
		t.Fatalf("the store had %d calls after Stop", got-calls)
	}
	if late := guard.late.Load(); late != 0 {
		t.Fatalf("%d observations after Stop returned", late)
	}
	if got := facts.Snapshot(); got != before|shadowfacts.Closed {
		t.Fatalf("facts %#08x after closing %#08x", got, before)
	}
}

// A job in the middle of its work, its provider call held: Stop cancels it,
// waits for every worker, and leaves the job stored and unfinished. Every
// observation of the work came before Stop returned, and none after.
func TestStopEndsAJobMidWorkAndJoinsEveryObservation(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f, facts, guard := newStopFixture(t)
			created := f.create(t, pool)
			held := make(chan struct{})
			var once sync.Once
			var canceled atomic.Bool
			f.executeThrough(t, created, pool, func(ctx context.Context) error {
				once.Do(func() { close(held) })
				<-ctx.Done()
				canceled.Store(true)
				return ctx.Err()
			})
			startCtx, exit := context.WithCancel(t.Context())
			defer exit()
			f.service.Start(startCtx)
			select {
			case <-held:
			case <-time.After(2 * time.Minute):
				t.Fatal("the job's provider call was not reached")
			}
			// An orderly exit: the signal ends the tasks' context, then the
			// service is stopped.
			exit()
			stopCtx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			if !f.service.Stop(stopCtx) {
				t.Fatal("Stop did not join the work")
			}
			if !canceled.Load() {
				t.Fatal("the held provider call was not canceled")
			}
			// The job stays stored and unfinished, for another instance.
			got, err := decodeStoredStatus(f.object(t, activeName(created.ID)), pool)
			if err != nil {
				t.Fatal(err)
			}
			if got.status == StatusCompleted || got.completed >= 2 {
				t.Fatalf("the job finished: %+v", got)
			}
			i, _ := shadowFactsCellOf(ShadowClaim, shadowTestKind(pool))
			if facts.Snapshot()&(1<<i) == 0 || guard.seen.Load() == 0 {
				t.Fatalf("the work was not observed: %#08x", facts.Snapshot())
			}
			afterStop(t, f, facts, guard, created)
		})
	}
}

// Stop cancels nothing itself: while the context Start was given lives, a
// held provider call goes on and Stop cannot join; once that context ends,
// it joins.
func TestStopCancelsNothingItself(t *testing.T) {
	f, facts, guard := newStopFixture(t)
	created := f.create(t, false)
	held := make(chan struct{})
	var once sync.Once
	var canceled atomic.Bool
	f.executeThrough(t, created, false, func(ctx context.Context) error {
		once.Do(func() { close(held) })
		<-ctx.Done()
		canceled.Store(true)
		return ctx.Err()
	})
	startCtx, exit := context.WithCancel(t.Context())
	defer exit()
	f.service.Start(startCtx)
	<-held
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if joined := f.service.Stop(short); joined || canceled.Load() {
		t.Fatalf("while the tasks' context lived Stop joined %v and the call was canceled %v", joined, canceled.Load())
	}
	exit()
	if !stopWithin(t, f.service) || !canceled.Load() {
		t.Fatal("Stop did not join once the tasks' context ended")
	}
	afterStop(t, f, facts, guard, created)
}

// storedStatus is what a stored record says of a job's progress.
type storedStatus struct {
	status    string
	completed int
}

func decodeStoredStatus(stored []byte, pool bool) (storedStatus, error) {
	if pool {
		aj, err := decodeAuctionJob(stored)
		return storedStatus{status: aj.Status, completed: aj.RequestCounts.Completed}, err
	}
	j, err := decodeJob(stored)
	return storedStatus{status: j.Status, completed: j.RequestCounts.Completed}, err
}

// A checkpoint write is on its way when Stop is called: Stop waits for it,
// and for whatever the worker observes after it, before it returns.
func TestStopWaitsForACheckpointWriteInFlight(t *testing.T) {
	for _, pool := range []bool{false, true} {
		t.Run(shadowTestKindName(pool), func(t *testing.T) {
			f, facts, guard := newStopFixture(t)
			created := f.create(t, pool)
			f.executeThrough(t, created, pool, func(context.Context) error { return nil })
			writing, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			f.timed.beforePut = func(name string) error {
				if strings.Contains(name, "/items/") {
					once.Do(func() {
						close(writing)
						<-release
					})
				}
				return nil
			}
			startCtx, exit := context.WithCancel(t.Context())
			defer exit()
			f.service.Start(startCtx)
			select {
			case <-writing:
			case <-time.After(2 * time.Minute):
				t.Fatal("no checkpoint was written")
			}
			exit()
			stopped := make(chan bool, 1)
			go func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
				defer cancel()
				stopped <- f.service.Stop(stopCtx)
			}()
			select {
			case <-stopped:
				t.Fatal("Stop returned while a checkpoint write was on its way")
			case <-time.After(100 * time.Millisecond):
			}
			if guard.late.Load() != 0 {
				t.Fatal("an observation was counted late before Stop returned")
			}
			close(release)
			if !<-stopped {
				t.Fatal("Stop did not join the work")
			}
			afterStop(t, f, facts, guard, created)
		})
	}
}

// Stop that cannot join before its context ends says so; the work is still
// stopped, and a later Stop joins it.
func TestStopReportsWorkThatDidNotJoinInTime(t *testing.T) {
	f, facts, guard := newStopFixture(t)
	created := f.create(t, false)
	writing, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.timed.beforePut = func(name string) error {
		if strings.Contains(name, "/items/") {
			once.Do(func() {
				close(writing)
				<-release
			})
		}
		return nil
	}
	startCtx, exit := context.WithCancel(t.Context())
	defer exit()
	f.service.Start(startCtx)
	<-writing
	exit()
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if f.service.Stop(short) {
		t.Fatal("Stop joined while a write was held")
	}
	if _, apiErr := f.service.Create(t.Context(), "sk-tr-owner", twoRequestBatch()); apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("a create after a Stop that did not join: %#v", apiErr)
	}
	close(release)
	if !stopWithin(t, f.service) {
		t.Fatal("the second Stop did not join")
	}
	afterStop(t, f, facts, guard, created)
}

// readAll reads a prepared read to its end and releases it.
func readAll(t *testing.T, prepared *PreparedBatch) []Result {
	t.Helper()
	defer prepared.Release()
	var results []Result
	for {
		result, more, err := prepared.Next(t.Context())
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !more {
			return results
		}
		results = append(results, result)
	}
}

// A read prepared before Stop goes on to its end: the result on its way when
// Stop is called comes, and every result after it, all as a read that
// nothing interrupted gets them; Stop waits until the read is released. A
// new read and a new create are refused meanwhile.
func TestStopLetsAReadInProgressFinish(t *testing.T) {
	f, facts, guard := newStopFixture(t)
	created := f.create(t, false)
	if err := f.service.runAvailable(t.Context()); err != nil {
		t.Fatal(err)
	}
	whole, apiErr := f.service.PrepareGet(t.Context(), "sk-tr-owner", created.ID)
	if apiErr != nil || !whole.ResultSet {
		t.Fatalf("prepare: %#v", apiErr)
	}
	want, err := json.Marshal(readAll(t, whole))
	if err != nil {
		t.Fatal(err)
	}
	prepared, apiErr := f.service.PrepareGet(t.Context(), "sk-tr-owner", created.ID)
	if apiErr != nil || !prepared.ResultSet {
		t.Fatalf("prepare: %#v", apiErr)
	}
	hold, entered, release := holdOnce()
	f.timed.mu.Lock()
	f.timed.beforeGet = func(_ context.Context, name string) error {
		if strings.Contains(name, "/items/") {
			hold()
		}
		return nil
	}
	f.timed.mu.Unlock()
	type next struct {
		result Result
		more   bool
		err    error
	}
	first := make(chan next, 1)
	go func() {
		result, more, err := prepared.Next(context.Background())
		first <- next{result, more, err}
	}()
	<-entered
	stopped := make(chan bool, 1)
	stopCtx, cancelStop := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancelStop()
	go func() { stopped <- f.service.Stop(stopCtx) }()
	select {
	case <-stopped:
		t.Fatal("Stop returned while a read was in progress")
	case <-time.After(100 * time.Millisecond):
	}
	if _, apiErr := f.service.PrepareGet(t.Context(), "sk-tr-owner", created.ID); apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("a new read while Stop waits: %#v", apiErr)
	}
	if _, apiErr := f.service.Create(t.Context(), "sk-tr-owner", twoRequestBatch()); apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("a create while Stop waits: %#v", apiErr)
	}
	close(release)
	on := <-first
	if on.err != nil || !on.more {
		t.Fatalf("the result on its way: %v, more %v", on.err, on.more)
	}
	got, err := json.Marshal(append([]Result{on.result}, readAll(t, prepared)...))
	if err != nil {
		t.Fatal(err)
	}
	if !<-stopped {
		t.Fatal("Stop did not join the read")
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the read finished as\n%s\nwant\n%s", got, want)
	}
	if _, _, err := prepared.Next(t.Context()); err != errReadReleased {
		t.Fatalf("a result after the read was released: %v", err)
	}
	afterStop(t, f, facts, guard, created)
}

// A caller that stops reading early releases its read: Stop waits for every
// read that is not released, and releasing a read twice ends nothing else.
func TestStopWaitsForEveryUnreleasedRead(t *testing.T) {
	f, facts, guard := newStopFixture(t)
	created := f.create(t, false)
	if err := f.service.runAvailable(t.Context()); err != nil {
		t.Fatal(err)
	}
	a, apiErr := f.service.PrepareGet(t.Context(), "sk-tr-owner", created.ID)
	if apiErr != nil {
		t.Fatalf("prepare: %#v", apiErr)
	}
	b, apiErr := f.service.PrepareGet(t.Context(), "sk-tr-owner", created.ID)
	if apiErr != nil {
		t.Fatalf("prepare: %#v", apiErr)
	}
	if _, more, err := a.Next(t.Context()); err != nil || !more {
		t.Fatalf("the first result: %v, more %v", err, more)
	}
	a.Release()
	a.Release()
	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if f.service.Stop(short) {
		t.Fatal("Stop joined while a read was not released")
	}
	b.Release()
	if !stopWithin(t, f.service) {
		t.Fatal("Stop did not join once every read was released")
	}
	afterStop(t, f, facts, guard, created)
}

// A held judgement's pass is not tied to the caller who started it: a caller
// that goes away at the exit leaves the pass going on, and Stop ends it and
// waits for it, here for a store write that was in flight. Once the service
// has stopped no pass starts, and the judge asks the store nothing more.
func TestStopWaitsForAJudgementPass(t *testing.T) {
	f, facts, guard := newStopFixture(t)
	created := f.create(t, false)
	judge := f.service.storage.judge
	epoch := format3.EpochID{0x5a, 0x5a, 0x5a}
	if f.keys.Has(epoch) {
		t.Fatal("the keyring holds the epoch to judge")
	}
	writing, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.timed.mu.Lock()
	f.timed.beforePut = func(name string) error {
		if strings.HasPrefix(name, clockMarksPrefix) {
			once.Do(func() {
				close(writing)
				<-release
			})
		}
		return nil
	}
	f.timed.mu.Unlock()
	caller, leave := context.WithCancel(t.Context())
	answered := make(chan heldVerdict, 1)
	go func() {
		verdict, _ := judge.verdict(caller, epoch)
		answered <- verdict
	}()
	<-writing
	leave()
	if verdict := <-answered; verdict != heldNothing {
		t.Fatalf("the caller that went away got %s", verdict)
	}
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if f.service.Stop(short) {
		t.Fatal("Stop joined while a judgement's pass was writing its clock mark")
	}
	close(release)
	if !stopWithin(t, f.service) {
		t.Fatal("Stop did not join the pass")
	}
	// Stop ended the pass, which concluded nothing; no new pass starts, for
	// this epoch or another, or for this one once more.
	calls := f.storeCallCount()
	if verdict, made := judge.verdict(t.Context(), epoch); verdict != heldNothing || made {
		t.Fatalf("the ended pass's epoch after Stop: %s, made %v", verdict, made)
	}
	if verdict, made := judge.verdict(t.Context(), format3.EpochID{0x6b, 0x6b, 0x6b}); verdict != heldNothing || made {
		t.Fatalf("another epoch after Stop: %s, made %v", verdict, made)
	}
	if verdict := judge.again(t.Context(), epoch); verdict != heldNothing {
		t.Fatalf("again after Stop: %s", verdict)
	}
	if got := f.storeCallCount(); got != calls {
		t.Fatalf("the judge made %d store calls after Stop", got-calls)
	}
	afterStop(t, f, facts, guard, created)
}

// heldTaskStop checks Stop against one held task whose store call is held:
// once the exit's signal has ended the tasks' context, Stop cannot join while
// the call is held, and joins once it is let go.
func heldTaskStop(t *testing.T, f *shadowFixture, entered, release chan struct{}, task string) {
	t.Helper()
	startCtx, exit := context.WithCancel(t.Context())
	defer exit()
	f.service.Start(startCtx)
	select {
	case <-entered:
	case <-time.After(2 * time.Minute):
		t.Fatalf("the %s made no store call", task)
	}
	exit()
	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if f.service.Stop(short) {
		t.Fatalf("Stop joined while a store call of the %s was held", task)
	}
	close(release)
	if !stopWithin(t, f.service) {
		t.Fatalf("Stop did not join the %s", task)
	}
}

// holdOnce returns a hook that holds the first call it is given until
// release is closed, after closing entered.
func holdOnce() (hold func(), entered, release chan struct{}) {
	entered, release = make(chan struct{}), make(chan struct{})
	var once sync.Once
	return func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}, entered, release
}

// A judgement pass whose store does not answer is ended by Stop, since
// nobody waits for its verdict once the service stops: Stop joins it within
// its own deadline instead of waiting out the store's time limits, and the
// pass concludes nothing.
func TestStopEndsASlowJudgementPass(t *testing.T) {
	f, facts, guard := newStopFixture(t)
	created := f.create(t, false)
	judge := f.service.storage.judge
	epoch := format3.EpochID{0x5a, 0x5a, 0x5a}
	listing := make(chan struct{})
	var ended atomic.Value // what ended the listing
	var once sync.Once
	f.timed.mu.Lock()
	f.timed.beforeList = func(ctx context.Context, prefix string) error {
		if prefix == epochMarksPrefix(epoch) {
			once.Do(func() { close(listing) })
			// A store that answers only once its caller gives up.
			<-ctx.Done()
			ended.Store(ctx.Err())
			return ctx.Err()
		}
		return nil
	}
	f.timed.mu.Unlock()
	caller, leave := context.WithCancel(t.Context())
	answered := make(chan heldVerdict, 1)
	go func() {
		verdict, _ := judge.verdict(caller, epoch)
		answered <- verdict
	}()
	<-listing
	leave()
	if verdict := <-answered; verdict != heldNothing {
		t.Fatalf("the caller that went away got %s", verdict)
	}
	stopCtx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	if !f.service.Stop(stopCtx) {
		t.Fatal("a judgement pass whose store does not answer held Stop past its deadline")
	}
	if err, _ := ended.Load().(error); !errors.Is(err, context.Canceled) {
		t.Fatalf("the listing ended with %v, want it cancelled by Stop and not at its own limit", err)
	}
	if verdict, _ := judge.keptVerdict(epoch); verdict != heldNothing {
		t.Fatalf("the ended pass was kept as %s", verdict)
	}
	afterStop(t, f, facts, guard, created)
}

// The task that writes this instance's holder marks is joined: its write in
// flight when Stop is called is waited for.
func TestStopWaitsForTheMarksTask(t *testing.T) {
	f, facts, guard := newStopFixture(t)
	created := f.create(t, false)
	hold, entered, release := holdOnce()
	f.timed.mu.Lock()
	f.timed.beforePut = func(name string) error {
		if strings.HasPrefix(name, holdersPrefix) && !strings.HasPrefix(name, clockMarksPrefix) {
			hold()
		}
		return nil
	}
	f.timed.mu.Unlock()
	heldTaskStop(t, f, entered, release, "marks task")
	afterStop(t, f, facts, guard, created)
}

// The task that looks for given-up markers is joined: its listing in flight
// when Stop is called is waited for.
func TestStopWaitsForTheMarkerSearch(t *testing.T) {
	f, facts, guard := newStopFixture(t)
	created := f.create(t, false)
	hold, entered, release := holdOnce()
	f.timed.mu.Lock()
	f.timed.beforeList = func(_ context.Context, prefix string) error {
		if prefix == lostPrefix {
			hold()
		}
		return nil
	}
	f.timed.mu.Unlock()
	heldTaskStop(t, f, entered, release, "marker search")
	afterStop(t, f, facts, guard, created)
}

// heldJobSearchStore is the job search's store, whose read of one record is
// held: no other task reads through it.
type heldJobSearchStore struct {
	TimedStore
	name string
	hold func()
}

func (s heldJobSearchStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if name == s.name {
		s.hold()
	}
	return s.TimedStore.Get(ctx, name)
}

// The task that looks for jobs is joined: an instance without a shadow job's
// epoch, which a kept judgement calls lost, reads the job's record when Stop
// is called; the read is waited for, and would_give_up, which follows it, is
// observed before Stop returns.
func TestStopWaitsForTheJobSearch(t *testing.T) {
	f := newShadowFixture(t, StorageModeShadow)
	created := f.create(t, false)
	g := newShadowInstance(t, shadowUnconfigured, "shadow-worker-2", f.timed, f.kms, newShadowKeyring(f.clock.Now(), heldOtherEpoch), nil)
	facts, guard := configureStopInstance(t, g)
	// The instance's own workers may take the job; they never finish it.
	g.executeThrough(t, created, false, func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	judge := g.service.storage.judge
	judge.mu.Lock()
	judge.keepLocked(heldTestEpoch, heldLost)
	judge.mu.Unlock()
	hold, entered, release := holdOnce()
	g.service.storage.jobs.store = heldJobSearchStore{TimedStore: g.timed, name: activeName(created.ID), hold: hold}
	heldTaskStop(t, g, entered, release, "job search")
	if got := g.count(ShadowWouldGiveUp, ShadowSearch, ShadowManaged); got != 1 {
		t.Fatalf("would_give_up %d before Stop returned", got)
	}
	afterStop(t, g, facts, guard, created)
}

// Work that has all returned is reported joined even when Stop's context
// has ended too.
func TestStopPrefersJoinedWork(t *testing.T) {
	f, _, _ := newStopFixture(t)
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for range 200 {
		if !f.service.Stop(ended) {
			t.Fatal("Stop of an idle service with an ended context reported work unjoined")
		}
	}
}

// A service that does no work stops at once, and nothing it is asked to do
// afterwards runs: no task starts, no request is answered but with 503.
func TestStopOfAnIdleServiceRefusesEverythingAfter(t *testing.T) {
	for _, mode := range []string{StorageModeShadow, StorageModeOff, shadowUnconfigured} {
		t.Run(mode, func(t *testing.T) {
			f := newShadowFixture(t, mode)
			created := f.create(t, false)
			if !stopWithin(t, f.service) {
				t.Fatal("Stop of an idle service did not join")
			}
			calls := f.storeCallCount()
			f.service.Start(t.Context())
			f.service.signalWorker()
			if _, apiErr := f.service.Create(t.Context(), "sk-tr-owner", twoRequestBatch()); apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
				t.Fatalf("create: %#v", apiErr)
			}
			if _, apiErr := f.service.PrepareGet(t.Context(), "sk-tr-owner", created.ID); apiErr == nil || apiErr.Code != "batch_unavailable" {
				t.Fatalf("read: %#v", apiErr)
			}
			time.Sleep(20 * time.Millisecond)
			if got := f.storeCallCount(); got != calls {
				t.Fatalf("%d store calls after Stop", got-calls)
			}
			if !stopWithin(t, f.service) {
				t.Fatal("a second Stop did not return at once")
			}
		})
	}
}

// Many requests and both workers at once, with Stop at a moment of the
// race's choosing: whatever ran was observed before Stop returned, and
// nothing after it.
func TestStopUnderConcurrentWork(t *testing.T) {
	for round := range 6 {
		f, facts, guard := newStopFixture(t)
		jobs := []*Batch{f.create(t, false), f.create(t, true), f.create(t, false)}
		for _, created := range jobs {
			if created.Pool != nil {
				f.grantsFor(created, func(context.Context) error { return nil })
			}
		}
		startCtx, exit := context.WithCancel(t.Context())
		f.service.Start(startCtx)
		var requests sync.WaitGroup
		for i := range 8 {
			requests.Add(1)
			go func() {
				defer requests.Done()
				for j := range 6 {
					if (i+j)%2 == 0 {
						_, _ = f.service.Create(context.Background(), "sk-tr-owner", twoRequestBatch())
						continue
					}
					if prepared, apiErr := f.service.PrepareGet(context.Background(), "sk-tr-owner", jobs[j%len(jobs)].ID); apiErr == nil {
						for {
							_, more, err := prepared.Next(context.Background())
							if err != nil || !more {
								break
							}
						}
						prepared.Release()
					}
				}
			}()
		}
		time.Sleep(time.Duration(round) * 3 * time.Millisecond)
		exit()
		if !stopWithin(t, f.service) {
			t.Fatal("Stop did not join")
		}
		guard.stopped.Store(true)
		requests.Wait()
		if late := guard.late.Load(); late != 0 {
			t.Fatalf("round %d: %d observations after Stop returned", round, late)
		}
		before := facts.Snapshot()
		facts.SetClosed()
		if facts.Snapshot() != before|shadowfacts.Closed {
			t.Fatal("the facts changed after closing")
		}
	}
}

// The facts a service keeps exist only in shadow, and only when it was handed
// the facts observer itself.
func TestServiceShadowFacts(t *testing.T) {
	facts := &shadowfacts.Facts{}
	configure := func(mode string, observer ShadowObserver) *Service {
		f := newShadowInstance(t, shadowUnconfigured, "shadow-worker-1", newFakeTimedStore(), &fakeKMS{}, nil, nil)
		if mode != shadowUnconfigured {
			if err := f.service.ConfigureHeldStorage(HeldRuntime{Mode: mode, Keys: f.keys, Clocks: f.clocks.clocks(), Shadow: observer}); err != nil {
				t.Fatal(err)
			}
		}
		return f.service
	}
	if configure(StorageModeShadow, ShadowFactsObserver(facts)).ShadowFacts() != facts {
		t.Fatal("shadow did not give its facts")
	}
	for _, mode := range []string{StorageModeOff, "", shadowUnconfigured} {
		if configure(mode, ShadowFactsObserver(facts)).ShadowFacts() != nil {
			t.Fatalf("mode %q gave facts", mode)
		}
	}
	if configure(StorageModeShadow, &shadowRecorder{}).ShadowFacts() != nil {
		t.Fatal("an observer of no facts gave facts")
	}
}
