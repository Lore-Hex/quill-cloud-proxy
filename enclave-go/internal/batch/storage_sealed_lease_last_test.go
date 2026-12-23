package batch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// The tests of the lease's part in the last decision of each act
// (docs/design/sealed-batches.md, "A holder stops itself"): the decision
// reads the lease's bounds as values, after the lookups that can wait, and
// then the events that end a lease without a clock, without a lock: the
// loss of the job, which is published as soon as it is known and stays, and
// the end of the work. A renewal is in force only as the store holds it,
// and a look of the heartbeat gives clearance only under the lease. An act
// is a request to the store, a signature, or the acceptance of what was
// read from the store.

// goroutineID is the number of the calling goroutine, as its stack names
// it.
func goroutineID() string {
	buf := make([]byte, 64)
	buf = buf[:runtime.Stack(buf, false)]
	fields := strings.Fields(string(buf))
	if len(fields) < 2 {
		return ""
	}
	return fields[1]
}

// waitInFunction waits until goroutine id is in a function whose name
// contains part, and reports whether it was within the time.
func waitInFunction(id, part string, within time.Duration) bool {
	header := "goroutine " + id + " ["
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		buf := make([]byte, 1<<16)
		for {
			n := runtime.Stack(buf, true)
			if n < len(buf) {
				buf = buf[:n]
				break
			}
			buf = make([]byte, 2*len(buf))
		}
		if at := bytes.Index(buf, []byte(header)); id != "" && at >= 0 {
			stack := buf[at:]
			if end := bytes.Index(stack, []byte("\n\n")); end >= 0 {
				stack = stack[:end]
			}
			if bytes.Contains(stack, []byte(part)) {
				return true
			}
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

// A refusal of the heartbeat's renewal that comes while the summary's last
// check before its send waits in the epoch's permission lookup is seen by
// that check: the heartbeat publishes the loss before it takes any lock,
// and the check reads it after the lookup and the clocks. The worker
// reaches the store through the adapter and a front. Once the summary is
// signed, another write of the record lands and the heartbeat's renewal
// reaches the store, which holds its answer until the summary's send check
// is in the lookup; the store then refuses the renewal, and the lookup ends
// once the heartbeat is recording the loss. The heartbeat then waits in its
// next read of the service clock, so that it does not end the work. The
// summary does not reach the store, and the worker writes no batch.final.
func TestSealedFinishSendCheckSeesARefusalDuringItsLookup(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	keys := &lookupHookKeyring{fakeKeyring: f.keys}
	front := &storeFront{store: f.hooks}
	w := f.newWorkerOn(t, "batch_worker_sealed_2", NewGCSStoreForTest(storeFrontBucket, &http.Client{Transport: front}, &frontTokens{}), keys)
	f.runItems(t, w)
	wake := make(chan struct{}, 1)
	// heartbeat is the heartbeat's own context, written and read on the
	// heartbeat's goroutine alone.
	var heartbeat context.Context
	w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
		heartbeat = ctx
		select {
		case <-wake:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	// The heartbeat waits in its read of the service clock right after the
	// store refused its write, until it is stopped or a request reaches the
	// store after the refusal (sent), so that a worker that sends then is
	// seen to, and does not wait for the record's lock behind the heartbeat.
	sent := make(chan struct{})
	var sentOnce sync.Once
	var renewing, refused, paused atomic.Bool
	w.now = func() time.Time {
		if renewing.Load() && onStack(".(*jobLease).writeManaged") && paused.CompareAndSwap(false, true) {
			select {
			case <-heartbeat.Done():
			case <-sent:
			}
		}
		return f.serviceClock.now()
	}
	var armed atomic.Bool
	renewal := make(chan struct{})
	inLookup := make(chan struct{})
	var heartbeatID atomic.Value
	var lookupOnce sync.Once
	keys.setLookup(func() {
		if !armed.Load() || !onStack("sendcheck.Transport.RoundTrip") || !onStack(".(*Service).writeSealedSummary") {
			return
		}
		lookupOnce.Do(func() {
			close(inLookup)
			id, _ := heartbeatID.Load().(string)
			if !waitInFunction(id, ".(*storageOperation).loseLease", 10*time.Second) {
				t.Error("the heartbeat did not record the loss")
			}
		})
	})
	var mark atomic.Int64
	front.setAnswer(func(_ context.Context, request string) int {
		if refused.Load() {
			sentOnce.Do(func() { close(sent) })
		}
		if request == "write "+f.name && armed.Load() && renewing.CompareAndSwap(false, true) {
			heartbeatID.Store(goroutineID())
			close(renewal)
			select {
			case <-inLookup:
			case <-time.After(10 * time.Second):
				t.Error("the summary's send check did not look the epoch up")
			}
			mark.Store(int64(front.count()))
			refused.Store(true)
			return http.StatusPreconditionFailed
		}
		return 0
	})
	// Once the summary is signed, another write of the record lands and the
	// heartbeat renews.
	var landed int64
	var once atomic.Bool
	f.signs.setAfterSign(func(message []byte) {
		if !bytes.HasPrefix(message, []byte("trustedrouter-sealed-v1/batch-final\x00")) || !once.CompareAndSwap(false, true) {
			return
		}
		data, _ := f.data(t, f.name)
		landed = putUnseen(f.store, f.name, data)
		armed.Store(true)
		wake <- struct{}{}
		select {
		case <-renewal:
		case <-time.After(10 * time.Second):
			t.Error("the heartbeat's renewal did not reach the store")
		}
	})
	clearStoreActivity(f.store)
	f.clearLogs()
	err := f.work(t, w)
	f.signs.setAfterSign(nil)
	keys.setLookup(nil)
	front.setAnswer(nil)
	if !refused.Load() {
		t.Fatal("the store did not refuse the heartbeat's renewal")
	}
	if !errors.Is(err, errLeaseLost) {
		t.Fatalf("the worker: %v, want the lease lost", err)
	}
	if sent := front.sent(int(mark.Load())); len(sent) != 0 {
		t.Fatalf("sent once the renewal was refused: %q", sent)
	}
	if f.has(f.summaryAt) || f.has(terminalJobName(f.id)) {
		t.Fatal("the summary or the finished record was written")
	}
	if _, at := f.data(t, f.name); at != landed {
		t.Fatal("the record was written after the other write")
	}
	if lines := f.linesWith("batch.final "); len(lines) != 0 {
		t.Fatalf("batch.final lines %q", lines)
	}
}

// A loss of the lease that comes while the signer's last check reads the
// service clock is seen by that check: it reads the store's refusal and the
// end of the work after the clocks. The check before the summary's
// signature reads the service clock, which reads as it was, and in that
// read the worker's turn is ended, or the store refuses the heartbeat's
// renewal, which another write of the record came before. No signature is
// made, nothing is written after it, and the worker writes no batch.final.
func TestSealedSignsNothingOnceTheLeaseEndsDuringItsLastCheck(t *testing.T) {
	// summarySigner reports whether the summary's signer is on the stack.
	summarySigner := func() bool {
		return onStack(".(*permittedSealedSigner).sign") && onStack(".(*Service).makeSealedSummary")
	}
	requireNothingSigned := func(t *testing.T, f *sealedFinishFixture, marked *markSends) {
		t.Helper()
		f.requireNothingSentSince(t, marked.get(t))
		if f.has(f.summaryAt) || f.has(terminalJobName(f.id)) {
			t.Fatal("the summary or the finished record was written")
		}
		if lines := f.linesWith("batch.final "); len(lines) != 0 {
			t.Fatalf("batch.final lines %q", lines)
		}
	}

	t.Run("the work ends", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newWorker(t, "batch_worker_sealed_2")
		f.runItems(t, w)
		clearStoreActivity(f.store)
		f.clearLogs()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var marked markSends
		var ended atomic.Bool
		w.now = func() time.Time {
			at := f.serviceClock.now()
			if summarySigner() && onStack(".(*storageOperation).check") && ended.CompareAndSwap(false, true) {
				marked.take(f)
				cancel()
			}
			return at
		}
		j, op, generation, claimed, err := f.claim(t, w)
		if err != nil || !claimed {
			t.Fatalf("the claim: %v %v", claimed, err)
		}
		err = w.processAndFinishSealed(ctx, j, op, generation)
		if !ended.Load() {
			t.Fatal("the signer's check did not read the service clock")
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the worker: %v, want the work ended", err)
		}
		requireNothingSigned(t, f, &marked)
	})

	t.Run("the store refuses the heartbeat's renewal", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		keys := &lookupHookKeyring{fakeKeyring: f.keys}
		w := f.newWorkerOn(t, "batch_worker_sealed_2", f.hooks, keys)
		f.runItems(t, w)
		clearStoreActivity(f.store)
		f.clearLogs()
		wake := make(chan struct{}, 1)
		var heartbeatID atomic.Value
		w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			heartbeatID.Store(goroutineID())
			select {
			case <-wake:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		// When the summary's signer looks the epoch up, before its check,
		// another write of the record lands and the heartbeat's renewal
		// reaches the store, which holds its answer until the check reads
		// the service clock, and then refuses it.
		renewal := make(chan struct{})
		inRead := make(chan struct{})
		var armed, renewing, looked atomic.Bool
		var landed atomic.Int64
		keys.setLookup(func() {
			if summarySigner() && !onStack(".(*storageOperation).check") && looked.CompareAndSwap(false, true) {
				data, _ := f.data(t, f.name)
				landed.Store(putUnseen(f.store, f.name, data))
				armed.Store(true)
				wake <- struct{}{}
				select {
				case <-renewal:
				case <-time.After(10 * time.Second):
					t.Error("the heartbeat's renewal did not reach the store")
				}
			}
		})
		f.hooks.setBeforePut(func(name string) error {
			if name == f.name && armed.Load() && renewing.CompareAndSwap(false, true) {
				close(renewal)
				select {
				case <-inRead:
				case <-time.After(10 * time.Second):
					t.Error("the signer's check did not read the service clock")
				}
				return ErrPrecondition
			}
			return nil
		})
		// The check's read of the service clock ends once the heartbeat is
		// recording the loss.
		var marked markSends
		var read atomic.Bool
		w.now = func() time.Time {
			at := f.serviceClock.now()
			if summarySigner() && onStack(".(*storageOperation).check") && renewing.Load() && read.CompareAndSwap(false, true) {
				marked.take(f)
				close(inRead)
				id, _ := heartbeatID.Load().(string)
				if !waitInFunction(id, ".(*storageOperation).loseLease", 10*time.Second) {
					t.Error("the heartbeat did not record the loss")
				}
			}
			return at
		}
		err := f.work(t, w)
		keys.setLookup(nil)
		f.hooks.clearHooks()
		if !read.Load() {
			t.Fatal("the signer's check did not read the service clock once the renewal reached the store")
		}
		if !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		requireNothingSigned(t, f, &marked)
		if _, at := f.data(t, f.name); at != landed.Load() {
			t.Fatal("the record was written after the other write")
		}
	})
}

// A loss of the lease that a decision found is the operation's for good: a
// later decision refuses as well, whatever the clocks say by then. The
// service clock passes the lease, one decision finds it lost, and the clock
// steps back.
func TestSealedLeaseLossFoundStays(t *testing.T) {
	for _, first := range []string{"check", "checkLease"} {
		t.Run("found by "+first, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			w := f.newWorker(t, "batch_worker_sealed_2")
			_, op, _, claimed, err := f.claim(t, w)
			if err != nil || !claimed {
				t.Fatalf("the claim: %v %v", claimed, err)
			}
			decisions := map[string]func() error{"check": op.check, "checkLease": op.checkLease}
			f.serviceClock.advance(leasePast)
			if err := decisions[first](); !errors.Is(err, errLeaseLost) {
				t.Fatalf("%s once the lease is past: %v, want the lease lost", first, err)
			}
			f.serviceClock.advance(-leasePast)
			for name, decide := range decisions {
				if err := decide(); !errors.Is(err, errLeaseLost) {
					t.Fatalf("%s once the clock stepped back: %v, want the lease lost", name, err)
				}
			}
		})
	}
	// The operation recorded the hard end first, a refusal that a release's
	// view does not keep; then a decision found the lease past, and the
	// clock stepped back. The loss stays for the operation and for the
	// release's view, whatever the operation recorded first.
	t.Run("found once the hard end was recorded", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w := f.newWorker(t, "batch_worker_sealed_2")
		_, op, _, claimed, err := f.claim(t, w)
		if err != nil || !claimed {
			t.Fatalf("the claim: %v %v", claimed, err)
		}
		// The hard end comes a minute from now, while the permission lasts.
		end := f.now() + 60
		op.setHardEnd(end, func() time.Time { return time.Unix(end, 0) })
		if err := op.check(); !errors.Is(err, errHardEnd) {
			t.Fatalf("check at the hard end: %v, want the hard end", err)
		}
		f.serviceClock.advance(leasePast)
		if err := op.checkLease(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("checkLease once the lease is past: %v, want the lease lost", err)
		}
		f.serviceClock.advance(-leasePast)
		if err := op.checkLease(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("checkLease once the clock stepped back: %v, want the lease lost", err)
		}
		if err := op.releasing().check(); !errors.Is(err, errLeaseLost) {
			t.Fatalf("the release's check once the clock stepped back: %v, want the lease lost", err)
		}
	})
}

// A release that follows a loss of the lease is not sent, also when the
// operation had stopped at the hard end before the loss was recorded, a
// refusal that a release's view does not keep: the view reads the loss
// itself. A renewal of the record is on its way to the store when an act of
// the work reaches the hard end, and the store refuses the renewal, since
// another write of the record came first; then the worker gives its lease
// back.
func TestSealedReleaseSendsNothingAfterALossAtTheHardEnd(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	w := f.newWorker(t, "batch_worker_sealed_2")
	w.managedWait = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	j, op, generation, claimed, err := f.claim(t, w)
	if err != nil || !claimed {
		t.Fatalf("the claim: %v %v", claimed, err)
	}
	lease := w.newJobLease(j, generation, true)
	lease.holdOperation(t.Context())
	// The work's hard end, which the run sets as it starts, a minute from
	// now, while the permission lasts, on a custody clock that reads the
	// hard end once ended is set.
	var ended atomic.Bool
	custody := f.clocks.clocks().Custody
	end := f.now() + 60
	op.setHardEnd(end, func() time.Time {
		if ended.Load() {
			return time.Unix(end, 0)
		}
		return custody()
	})
	var marked markSends
	var renewing atomic.Bool
	var landed atomic.Int64
	f.hooks.setBeforePut(func(name string) error {
		if name != f.name || !renewing.CompareAndSwap(false, true) {
			return nil
		}
		ended.Store(true)
		if err := op.check(); !errors.Is(err, errHardEnd) {
			t.Errorf("an act at the hard end: %v, want the hard end", err)
		}
		data, _ := f.data(t, f.name)
		landed.Store(putUnseen(f.store, f.name, data))
		marked.take(f)
		return ErrPrecondition
	})
	err = lease.update(t.Context(), nil)
	if !renewing.Load() {
		t.Fatal("the renewal did not reach the store")
	}
	if !errors.Is(err, errLeaseLost) {
		t.Fatalf("the renewal: %v, want the lease lost", err)
	}
	err = lease.releaseAt(t.Context(), 0)
	f.hooks.clearHooks()
	if !errors.Is(err, errLeaseLost) {
		t.Fatalf("the release: %v, want the lease lost", err)
	}
	f.requireNothingSentSince(t, marked.get(t))
	if _, at := f.data(t, f.name); at != landed.Load() {
		t.Fatal("the record was written after the other write")
	}
}

// A worker accepts what it read from the store only while it holds the job:
// once a read, and whatever opened or checked what it read, are done, the
// lease is decided right before what it read is accepted. In each case the
// worker's operation holds the lease of its claim, and the service clock
// passes the lease at the last wait before the acceptance: in the read, in
// the open's lookup of the epoch, in the write of a rebuilt state, or in the
// signature that checks a summary. The worker accepts nothing, and the
// helper returns the lease lost.
func TestSealedAcceptsWhatItReadOnlyUnderTheLease(t *testing.T) {
	answerOf := func(f *sealedFinishFixture, index int) Result {
		customID := fmt.Sprintf("item-%d", index)
		return Result{
			ID:       resultID(f.id, customID),
			CustomID: customID,
			Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req-sealed", Body: map[string]any{"id": "chatcmpl-sealed"}},
			Usage:    Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15, CostMicrodollars: 1500, Cost: 0.0015},
		}
	}
	summaryAt := func(f *sealedFinishFixture, at int64) sealedfmt.Summary {
		return f.summaryOf(sealedFinishWant{
			status: sealedfmt.StatusCompleted, completed: 2,
			usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
			finalizedAt: at, endedAt: at,
		})
	}
	// leased is the worker's operation, which holds the lease of its claim,
	// and the work's lease on it.
	type leased struct {
		j     job
		op    *storageOperation
		lease *jobLease
		ctx   context.Context
	}
	cases := []struct {
		name string
		// ready readies the job before the worker's claim.
		ready func(t *testing.T, f *sealedFinishFixture)
		// pass has the service clock pass the lease at the last wait before
		// the acceptance, through step, which steps it once.
		pass func(t *testing.T, f *sealedFinishFixture, keys *lookupHookKeyring, step func())
		// accept is the act, which returns whether it accepted what it read.
		accept func(t *testing.T, f *sealedFinishFixture, w *Service, l leased) (bool, error)
	}{
		{
			"an answer that another write stored first, read once the lease is past",
			func(t *testing.T, f *sealedFinishFixture) { f.storeAnswer(t, f.service, 0) },
			func(_ *testing.T, f *sealedFinishFixture, _ *lookupHookKeyring, step func()) {
				f.hooks.setBeforeGet(func(_ context.Context, name string) error {
					if name == f.answerAt[0] {
						step()
					}
					return nil
				})
			},
			func(_ *testing.T, f *sealedFinishFixture, w *Service, l leased) (bool, error) {
				state, err := w.storeSealedAnswer(l.ctx, l.op, 0, answerOf(f, 0))
				return state.finished, err
			},
		},
		{
			"a stored state, opened as the lease passes",
			func(t *testing.T, f *sealedFinishFixture) { f.storeAnswer(t, f.service, 0) },
			func(_ *testing.T, _ *sealedFinishFixture, keys *lookupHookKeyring, step func()) {
				keys.setLookup(func() {
					if onStack(".(*Service).openStoredSealedItemState") && !onStack(".(*storageOperation).check") {
						step()
					}
				})
			},
			func(_ *testing.T, f *sealedFinishFixture, w *Service, l leased) (bool, error) {
				state, _, err := w.loadOneSealedItemState(l.ctx, l.op, f.id, 0)
				return state.finished, err
			},
		},
		{
			"a state rebuilt from its answer, whose copy is written as the lease passes",
			func(t *testing.T, f *sealedFinishFixture) {
				f.storeAnswer(t, f.service, 0)
				if err := f.store.Delete(t.Context(), f.stateAt[0], 0); err != nil {
					t.Fatal(err)
				}
			},
			func(_ *testing.T, f *sealedFinishFixture, _ *lookupHookKeyring, step func()) {
				f.hooks.setBeforePut(func(name string) error {
					if name == f.stateAt[0] {
						step()
					}
					return nil
				})
			},
			func(t *testing.T, f *sealedFinishFixture, w *Service, l leased) (bool, error) {
				states, err := w.loadSealedItemStates(l.ctx, l.op, []bool{true, false})
				if !f.has(f.stateAt[0]) {
					t.Error("the state's copy was not written")
				}
				return len(states) != 0 && states[0].finished, err
			},
		},
		{
			"the input, opened as the lease passes",
			func(*testing.T, *sealedFinishFixture) {},
			func(_ *testing.T, _ *sealedFinishFixture, keys *lookupHookKeyring, step func()) {
				keys.setLookup(func() {
					if onStack(".(*Service).openSealedInput") && !onStack(".(*storageOperation).check") {
						step()
					}
				})
			},
			func(_ *testing.T, _ *sealedFinishFixture, w *Service, l leased) (bool, error) {
				payload, err := w.openSealedInput(l.ctx, l.op)
				accepted := len(payload.Requests) != 0
				clearRequests(payload.Requests)
				return accepted, err
			},
		},
		{
			"the answers' listing, answered once the lease is past",
			func(t *testing.T, f *sealedFinishFixture) { f.storeAnswer(t, f.service, 0) },
			func(_ *testing.T, f *sealedFinishFixture, _ *lookupHookKeyring, step func()) {
				f.store.mu.Lock()
				defer f.store.mu.Unlock()
				f.store.beforeList = func(_ context.Context, prefix string) error {
					if prefix == sealedAnswerPrefix(f.id) {
						step()
					}
					return nil
				}
			},
			func(_ *testing.T, _ *sealedFinishFixture, w *Service, l leased) (bool, error) {
				present, err := w.listSealedAnswerPresence(l.ctx, l.op)
				return present != nil, err
			},
		},
		{
			"no summary, read once the lease is past",
			func(*testing.T, *sealedFinishFixture) {},
			func(_ *testing.T, f *sealedFinishFixture, _ *lookupHookKeyring, step func()) {
				f.hooks.setBeforeGet(func(_ context.Context, name string) error {
					if name == f.summaryAt {
						step()
					}
					return nil
				})
			},
			func(_ *testing.T, _ *sealedFinishFixture, w *Service, l leased) (bool, error) {
				finished, replace, err := w.finishIfSummarized(l.ctx, l.lease, func() {})
				return finished || replace != 0, err
			},
		},
		{
			"another object at the summary's name, read once the lease is past",
			func(t *testing.T, f *sealedFinishFixture) { f.putRaw(t, f.summaryAt, []byte(`{"other":true}`)) },
			func(_ *testing.T, f *sealedFinishFixture, _ *lookupHookKeyring, step func()) {
				f.hooks.setBeforeGet(func(_ context.Context, name string) error {
					if name == f.summaryAt {
						step()
					}
					return nil
				})
			},
			func(_ *testing.T, _ *sealedFinishFixture, w *Service, l leased) (bool, error) {
				finished, replace, err := w.finishIfSummarized(l.ctx, l.lease, func() {})
				return finished || replace != 0, err
			},
		},
		{
			"the job's summary, checked as the lease passes",
			func(t *testing.T, f *sealedFinishFixture) {
				f.putRaw(t, f.summaryAt, mustSummary(t, summaryAt(f, f.now()), f.sign))
			},
			func(_ *testing.T, f *sealedFinishFixture, _ *lookupHookKeyring, step func()) {
				f.signs.setAfterSign(func(message []byte) {
					if bytes.HasPrefix(message, []byte("trustedrouter-sealed-v1/batch-final\x00")) {
						step()
					}
				})
			},
			func(_ *testing.T, _ *sealedFinishFixture, w *Service, l leased) (bool, error) {
				finished, _, err := w.finishIfSummarized(l.ctx, l.lease, func() {})
				return finished, err
			},
		},
		{
			"the summary that landed first, checked as the lease passes",
			func(*testing.T, *sealedFinishFixture) {},
			func(t *testing.T, f *sealedFinishFixture, _ *lookupHookKeyring, step func()) {
				theirs := mustSummary(t, summaryAt(f, f.now()), f.sign)
				var landed atomic.Bool
				f.hooks.setBeforePut(func(name string) error {
					if name == f.summaryAt && landed.CompareAndSwap(false, true) {
						putUnseen(f.store, f.summaryAt, theirs)
					}
					return nil
				})
				// The worker signs its own summary first, then the one that
				// landed, to check it.
				var signed atomic.Int32
				f.signs.setAfterSign(func(message []byte) {
					if bytes.HasPrefix(message, []byte("trustedrouter-sealed-v1/batch-final\x00")) && signed.Add(1) == 2 {
						step()
					}
				})
			},
			func(_ *testing.T, f *sealedFinishFixture, w *Service, l leased) (bool, error) {
				theirs, _, err := w.writeSealedSummary(l.ctx, l.op, summaryAt(f, f.now()+10), 0)
				return theirs.BatchID != "", err
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			c.ready(t, f)
			keys := &lookupHookKeyring{fakeKeyring: f.keys}
			w := f.newWorkerOn(t, "batch_worker_sealed_2", f.hooks, keys)
			j, op, generation, claimed, err := f.claim(t, w)
			if err != nil || !claimed {
				t.Fatalf("the claim: %v %v", claimed, err)
			}
			ctx := storageContext(t.Context(), op)
			lease := w.newJobLease(j, generation, true)
			lease.holdOperation(t.Context())
			var stepped atomic.Bool
			c.pass(t, f, keys, func() {
				if stepped.CompareAndSwap(false, true) {
					f.serviceClock.advance(leasePast)
				}
			})
			accepted, err := c.accept(t, f, w, leased{j: j, op: op, lease: lease, ctx: ctx})
			keys.setLookup(nil)
			f.signs.setAfterSign(nil)
			f.hooks.clearHooks()
			f.store.mu.Lock()
			f.store.beforeList = nil
			f.store.mu.Unlock()
			if !stepped.Load() {
				t.Fatal("the service clock did not pass the lease at the wait")
			}
			if !errors.Is(err, errLeaseLost) {
				t.Fatalf("the worker: %v, want the lease lost", err)
			}
			if accepted {
				t.Fatal("the worker accepted what it read once the lease had ended")
			}
		})
	}
}

// A refusal of a write of the record under the lease is published as soon
// as the store's adapter knows of it, before the adapter closes the store's
// answer, which can wait. A refusal of another write, such as the
// create-only write of the summary, is not a loss of the lease.
func TestSealedRefusalIsPublishedBeforeItsAnswerIsClosed(t *testing.T) {
	summarySigner := func() bool {
		return onStack(".(*permittedSealedSigner).sign") && onStack(".(*Service).makeSealedSummary")
	}

	// When the summary's signer looks the epoch up, before its check,
	// another write of the record lands and the heartbeat renews. The store
	// refuses the renewal, and the adapter's close of that answer waits until
	// the signer's check has decided: until the summary was signed or the
	// operation refused. The check sees the loss: nothing is signed, and
	// nothing reaches the store after the refusal.
	t.Run("the store refuses the heartbeat's renewal", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		keys := &lookupHookKeyring{fakeKeyring: f.keys}
		front := &storeFront{store: f.hooks}
		w := f.newWorkerOn(t, "batch_worker_sealed_2", NewGCSStoreForTest(storeFrontBucket, &http.Client{Transport: front}, &frontTokens{}), keys)
		f.runItems(t, w)
		clearStoreActivity(f.store)
		f.clearLogs()
		wake := make(chan struct{}, 1)
		w.managedRenewWait = func(ctx context.Context, _ time.Duration) error {
			select {
			case <-wake:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		var signed atomic.Bool
		f.signs.setAfterSign(func(message []byte) {
			if bytes.HasPrefix(message, []byte("trustedrouter-sealed-v1/batch-final\x00")) {
				signed.Store(true)
			}
		})
		closing := make(chan struct{})
		var armed, looked, closed atomic.Bool
		var landed, mark atomic.Int64
		keys.setLookup(func() {
			if summarySigner() && !onStack(".(*storageOperation).check") && looked.CompareAndSwap(false, true) {
				data, _ := f.data(t, f.name)
				landed.Store(putUnseen(f.store, f.name, data))
				armed.Store(true)
				wake <- struct{}{}
				select {
				case <-closing:
				case <-time.After(10 * time.Second):
					t.Error("the adapter did not close the store's refusal of the renewal")
				}
			}
		})
		var op atomic.Pointer[storageOperation]
		front.setAnswer(func(ctx context.Context, request string) int {
			if request == "write "+f.name && armed.Load() {
				op.CompareAndSwap(nil, storageFrom(ctx))
			}
			return 0
		})
		front.setClosing(func(request string, status int) {
			if request != "write "+f.name || status != http.StatusPreconditionFailed || !armed.Load() || !closed.CompareAndSwap(false, true) {
				return
			}
			mark.Store(int64(front.count()))
			close(closing)
			refused := func() bool {
				o := op.Load()
				return o != nil && errors.Is(o.stoppedError(), errLeaseLost)
			}
			deadline := time.Now().Add(10 * time.Second)
			for !signed.Load() && !refused() {
				if time.Now().After(deadline) {
					t.Error("the signer's check did not decide")
					return
				}
				time.Sleep(time.Millisecond)
			}
		})
		err := f.work(t, w)
		keys.setLookup(nil)
		front.setAnswer(nil)
		front.setClosing(nil)
		f.signs.setAfterSign(nil)
		if !closed.Load() {
			t.Fatal("the store did not refuse the heartbeat's renewal")
		}
		if !errors.Is(err, errLeaseLost) {
			t.Fatalf("the worker: %v, want the lease lost", err)
		}
		if signed.Load() {
			t.Fatal("the summary was signed once the store had refused the renewal")
		}
		if sent := front.sent(int(mark.Load())); len(sent) != 0 {
			t.Fatalf("sent once the renewal was refused: %q", sent)
		}
		if f.has(f.summaryAt) || f.has(terminalJobName(f.id)) {
			t.Fatal("the summary or the finished record was written")
		}
		if _, at := f.data(t, f.name); at != landed.Load() {
			t.Fatal("the record was written after the other write")
		}
		if lines := f.linesWith("batch.final "); len(lines) != 0 {
			t.Fatalf("batch.final lines %q", lines)
		}
	})

	// Something that is not the job's summary lands at the summary's name
	// before the worker's create-only write of the summary, which the store
	// refuses. The worker reads what is there, as finishing says, and still
	// holds the job: that refusal is the summary's, not the lease's.
	t.Run("the store refuses the summary's write", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w, front, _ := f.newFrontWorker(t, "batch_worker_sealed_2")
		j, op, generation, claimed, err := f.claim(t, w)
		if err != nil || !claimed {
			t.Fatalf("the claim: %v %v", claimed, err)
		}
		lease := w.newJobLease(j, generation, true)
		lease.holdOperation(t.Context())
		var landed atomic.Bool
		front.setAnswer(func(_ context.Context, request string) int {
			if request == "write "+f.summaryAt && landed.CompareAndSwap(false, true) {
				putUnseen(f.store, f.summaryAt, []byte(`{"other":true}`))
			}
			return 0
		})
		summary := f.summaryOf(sealedFinishWant{
			status: sealedfmt.StatusCompleted, completed: 2,
			usage:       sealedfmt.Usage{PromptTokens: 20, CompletionTokens: 10, CostMicrodollars: 3000},
			finalizedAt: f.now(), endedAt: f.now(),
		})
		_, wrote, err := w.writeSealedSummary(storageContext(t.Context(), op), op, summary, 0)
		front.setAnswer(nil)
		if !landed.Load() {
			t.Fatal("the summary's write did not reach the store")
		}
		if wrote || !errors.Is(err, errSealedSummaryOther) {
			t.Fatalf("the summary's write: %v %v, want the other object found", wrote, err)
		}
		if err := op.checkLease(); err != nil {
			t.Fatalf("the lease once the summary's write was refused: %v", err)
		}
	})
}

// A renewal of the lease is in force only as the store holds it: one that
// ends earlier than the lease in force is in force from before it is sent,
// since the store can write it at any moment from then on, and one that
// ends later only once the store has written it. The worker claims the job
// and the service clock moves: back by a minute, so that the heartbeat's
// renewal ends a minute before the claim's lease, or on by half a minute,
// so that it ends half a minute after it. While the renewal is at the
// store, the service clock passes the earlier of the two ends by a second,
// and a read of the job's summary is made under the operation: it does not
// reach the store.
func TestSealedRenewalIsInForceOnlyAsTheStoreHoldsIt(t *testing.T) {
	for _, c := range []struct {
		name string
		// step moves the service clock before the renewal, and past moves
		// it, while the renewal is at the store, a second past the earlier
		// of the claim's end and the renewal's.
		step, past time.Duration
	}{
		{"a renewal that ends earlier", -time.Minute, 2*time.Minute + time.Second},
		{"a renewal that ends later", 30 * time.Second, 90*time.Second + time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			w, front, _ := f.newFrontWorker(t, "batch_worker_sealed_2")
			j, op, generation, claimed, err := f.claim(t, w)
			if err != nil || !claimed {
				t.Fatalf("the claim: %v %v", claimed, err)
			}
			lease := w.newJobLease(j, generation, true)
			lease.holdOperation(t.Context())
			f.serviceClock.advance(c.step)
			var renewing atomic.Bool
			var mark int
			var read error
			front.setAnswer(func(_ context.Context, request string) int {
				if request != "write "+f.name || !renewing.CompareAndSwap(false, true) {
					return 0
				}
				f.serviceClock.advance(c.past)
				mark = front.count()
				_, _, read = lookForSummary(storageContext(t.Context(), op), w.store, f.id)
				return 0
			})
			err = lease.update(t.Context(), nil)
			front.setAnswer(nil)
			if !renewing.Load() {
				t.Fatalf("the renewal did not reach the store: %v", err)
			}
			if !errors.Is(read, errLeaseLost) {
				t.Fatalf("the read while the renewal was at the store: %v, want the lease lost", read)
			}
			if sent := front.sent(mark); len(sent) != 0 {
				t.Fatalf("sent with a longer lease in force than the store held: %q", sent)
			}
		})
	}
	// The same on the clock of elapsed time, with the service clock still:
	// the worker's lease is four seconds, and the heartbeat renews it two
	// seconds before the claim's lease ends on that clock. While the renewal
	// is at the store, the claim's lease ends, and a read of the job's
	// summary is made under the operation: it does not reach the store.
	t.Run("a renewal that ends later on the clock of elapsed time", func(t *testing.T) {
		f := newSealedFinishFixture(t, 2)
		w, front, _ := f.newFrontWorker(t, "batch_worker_sealed_2")
		w.lease = 4 * time.Second
		j, op, generation, claimed, err := f.claim(t, w)
		if err != nil || !claimed {
			t.Fatalf("the claim: %v %v", claimed, err)
		}
		lease := w.newJobLease(j, generation, true)
		lease.holdOperation(t.Context())
		limit := lease.elapsedUntil
		time.Sleep(time.Until(limit.Add(-2 * time.Second)))
		var renewing atomic.Bool
		var mark int
		var read error
		front.setAnswer(func(_ context.Context, request string) int {
			if request != "write "+f.name || !renewing.CompareAndSwap(false, true) {
				return 0
			}
			time.Sleep(time.Until(limit.Add(300 * time.Millisecond)))
			mark = front.count()
			_, _, read = lookForSummary(storageContext(t.Context(), op), w.store, f.id)
			return 0
		})
		err = lease.update(t.Context(), nil)
		front.setAnswer(nil)
		if !renewing.Load() {
			t.Fatalf("the renewal did not reach the store: %v", err)
		}
		if !errors.Is(read, errLeaseLost) {
			t.Fatalf("the read while the renewal was at the store: %v, want the lease lost", read)
		}
		if sent := front.sent(mark); len(sent) != 0 {
			t.Fatalf("sent with a longer lease in force than the store held: %q", sent)
		}
	})
}

// A look for the job's marker that the heartbeat makes gives the worker
// clearance only while the worker holds the job: once the look's answer is
// there, the lease is decided before the answer counts. A look that finds
// something at the marker's name that does not read as a marker counts
// whatever the lease says, since it makes the job clear for no one. The
// worker's claim looks, which makes the job clear for 90 seconds; a minute
// later the heartbeat looks, and while its read is at the store the service
// clock passes the lease. Then the job is not clear: past the claim's 90
// seconds when the heartbeat's look found nothing, and at once when it
// found something else.
func TestSealedHeartbeatLookClearsOnlyUnderTheLease(t *testing.T) {
	for _, c := range []struct {
		name string
		// at is what the heartbeat's look finds at the marker's name, nil
		// for nothing, and after how far the running clock moves after the
		// look before the job's clearance is asked.
		at    []byte
		after time.Duration
	}{
		{"nothing at the marker's name", nil, 45 * time.Second},
		{"something that does not read as a marker", []byte(`{"other":true}`), 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSealedFinishFixture(t, 2)
			w := f.newWorker(t, "batch_worker_sealed_2")
			_, op, _, claimed, err := f.claim(t, w)
			if err != nil || !claimed {
				t.Fatalf("the claim: %v %v", claimed, err)
			}
			f.clocks.advanceRunning(time.Minute)
			if c.at != nil {
				f.putRaw(t, lostMarkerName(f.id), c.at)
			}
			var stepped atomic.Bool
			f.hooks.setBeforeGet(func(_ context.Context, name string) error {
				if name == lostMarkerName(f.id) && stepped.CompareAndSwap(false, true) {
					f.serviceClock.advance(leasePast)
				}
				return nil
			})
			err = op.renew(t.Context())
			f.hooks.clearHooks()
			if !stepped.Load() {
				t.Fatal("the heartbeat did not look for the marker")
			}
			if err == nil {
				t.Fatal("the heartbeat's renewal went on once the lease was past")
			}
			f.clocks.advanceRunning(c.after)
			if err := op.clear.maySend(); !errors.Is(err, errHeldNotClear) {
				t.Fatalf("the job's clearance after the heartbeat's look: %v, want not clear", err)
			}
		})
	}
}

// doneWaits is a work context whose Done, once bound is set, waits until
// release is closed: a context whose channel is not at hand.
type doneWaits struct {
	context.Context
	bound   atomic.Bool
	release chan struct{}
}

func (c *doneWaits) Done() <-chan struct{} {
	if c.bound.Load() {
		<-c.release
	}
	return c.Context.Done()
}

// The lease's decision waits for nothing of the work's context: it selects
// on the channel that the context gave when the lease was bound. The work's
// context waits in each later call of its Done.
func TestSealedLeaseDecisionWaitsForNoContext(t *testing.T) {
	f := newSealedFinishFixture(t, 2)
	w := f.newWorker(t, "batch_worker_sealed_2")
	j, op, generation, claimed, err := f.claim(t, w)
	if err != nil || !claimed {
		t.Fatalf("the claim: %v %v", claimed, err)
	}
	lease := w.newJobLease(j, generation, true)
	work := &doneWaits{Context: t.Context(), release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(work.release) })
	defer release()
	lease.holdOperation(work)
	work.bound.Store(true)
	decided := make(chan error, 1)
	go func() { decided <- op.checkLease() }()
	select {
	case err := <-decided:
		if err != nil {
			t.Fatalf("the decision: %v", err)
		}
	case <-time.After(5 * time.Second):
		release()
		<-decided
		t.Fatal("the lease's decision waited in the work context's Done")
	}
}
