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
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// moveCustodyTo moves both of f's clocks, and the store's, until the custody
// clock reads at, writes the marks then, so the permission runs from at, and
// gives op, when there is one, a fresh look.
func moveCustodyTo(t *testing.T, f *sealedRunFixture, op *storageOperation, at time.Time) {
	t.Helper()
	step := at.Sub(f.clocks.clocks().Custody())
	if step < 0 {
		t.Fatalf("the custody clock is already past %v", at)
	}
	f.clocks.advance(step)
	f.store.advance(step)
	f.service.storage.marks.writeAll(t.Context())
	if op != nil {
		if err := op.clear.look(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// serviceClockLeavesAnHour sets the service's own clock an hour before j
// expires. The job expires on that clock a day after it was made, before its
// hard end on the custody clock; near the hard end the clocks disagree.
func serviceClockLeavesAnHour(f *sealedRunFixture, j job) {
	expires := time.Unix(j.ExpiresAt, 0)
	f.service.now = func() time.Time { return expires.Add(-time.Hour) }
}

// TestSealedSignerRefusesAtTheHardEndItReads: the signature act decides at
// its own one reading of the custody clock. The operation's check just
// before it reads one second before the hard end; the signer then reads the
// hard end, with the permission still current, and signs nothing.
func TestSealedSignerRefusesAtTheHardEndItReads(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	hardEnd := time.Unix(op.job.endBound, 0)
	moveCustodyTo(t, f, op, hardEnd.Add(-time.Second))
	custody := f.clocks.clocks().Custody
	var once sync.Once
	op.setHardEnd(op.job.endBound, func() time.Time {
		now := custody()
		// The operation's check reads first; the clock reaches the hard end
		// right after it.
		once.Do(func() { f.clocks.advanceCustody(time.Second) })
		return now
	})
	_, _, _, before := f.sealed.counts()
	sig, err := f.service.sealedSigner(op)([]byte("answer signature input"))
	if !errors.Is(err, errHardEnd) || sig != nil {
		t.Fatalf("sealedSigner at the hard end = (%x, %v), want errHardEnd", sig, err)
	}
	if _, _, _, after := f.sealed.counts(); after != before {
		t.Fatalf("signatures made = %d, want none", after-before)
	}
	if !f.service.storage.sealed.keys.permissions.has(op.job.epoch) {
		t.Fatal("the permission ended; the case needs it current at the hard end")
	}
	if !op.pastHardEnd() {
		t.Fatal("the custody clock did not reach the hard end")
	}
}

// TestSealedHardEndIsSetOnce: a second end for the same operation, as the
// finisher that follows a run gives it, moves neither of the ends that the run
// set, a later one or an earlier one.
func TestSealedHardEndIsSetOnce(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	hardEnd := time.Unix(op.job.endBound, 0)
	moveCustodyTo(t, f, op, hardEnd.Add(-time.Second))
	custody := f.clocks.clocks().Custody
	op.setHardEnd(op.job.endBound, custody)
	set := *op.hardEnd
	for _, other := range []int64{op.job.endBound + 3600, op.job.endBound - 3600} {
		op.setHardEnd(other, custody)
		if !op.hardEnd.Custody.Equal(set.Custody) || op.hardEnd.Running != set.Running {
			t.Fatalf("the hard end moved from %v, %v to %v, %v", set.Custody, set.Running, op.hardEnd.Custody, op.hardEnd.Running)
		}
	}
	if err := op.check(); err != nil {
		t.Fatalf("a second before the hard end: %v", err)
	}
	f.clocks.advanceCustody(time.Second)
	if err := op.check(); !errors.Is(err, errHardEnd) {
		t.Fatalf("at the hard end: %v, want errHardEnd", err)
	}
}

// TestSealedSignerRefusesWhenThePermissionEndsAtItsReading: the signature
// act asks the permission at its own reading too. The operation's check finds
// the permission current; the permission ends right after that check, before
// the signer's reading, which signs nothing.
func TestSealedSignerRefusesWhenThePermissionEndsAtItsReading(t *testing.T) {
	f := newSealedRunFixture(t)
	_, op, _ := f.openWorkerOp(t, f.service)
	custody := f.clocks.clocks().Custody
	var once sync.Once
	op.setHardEnd(op.job.endBound, func() time.Time {
		now := custody()
		// The operation's check asks the permission first and reads this
		// clock last; the permission ends right after.
		once.Do(func() { f.clocks.advanceRunning(heldPermissionFor) })
		return now
	})
	_, _, _, before := f.sealed.counts()
	sig, err := f.service.sealedSigner(op)([]byte("answer signature input"))
	if !errors.Is(err, errHeldKeyUnavailable) || sig != nil {
		t.Fatalf("sealedSigner after the permission ended = (%x, %v), want errHeldKeyUnavailable", sig, err)
	}
	if _, _, _, after := f.sealed.counts(); after != before {
		t.Fatalf("signatures made = %d, want none", after-before)
	}
	if op.pastHardEnd() {
		t.Fatal("the custody clock reached the hard end; the case needs it ahead")
	}
}

// TestSealedRunStartsNoItemTooCloseToTheHardEnd: an item is handed to the
// executor only before the job's managed deadline, an hour before its hard
// end on the custody clock, compared to the part of a second, whatever time
// the service's own clock leaves before the job expires. An item with exactly
// an hour left starts. A run that finds less sends nothing, stores nothing for
// the item, and stops at the hard end.
func TestSealedRunStartsNoItemTooCloseToTheHardEnd(t *testing.T) {
	for _, tc := range []struct {
		name string
		left time.Duration
		sent bool
	}{
		{"one second before the hard end", time.Second, false},
		{"one second after the managed deadline", time.Hour - time.Second, false},
		{"half a second after the managed deadline", time.Hour - 500*time.Millisecond, false},
		{"at the managed deadline", time.Hour, true},
		{"one second before the managed deadline", time.Hour + time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
			moveCustodyTo(t, f, nil, time.Unix(f.held.endBound, 0).Add(-tc.left))
			j, op, gen := f.claimForRun(t, f.service)
			expires := time.Unix(j.ExpiresAt, 0)
			f.service.now = func() time.Time { return expires.Add(-20 * time.Second) }
			f.clearLogs()
			err := f.service.processSealed(t.Context(), j, op, gen)
			calls := len(f.executor.snapshotCalls())
			if tc.sent {
				if err != nil || calls != 1 {
					t.Fatalf("processSealed = %v with %d calls, want the item sent and the job finished", err, calls)
				}
				return
			}
			requireNotStarted(t, f, err, calls)
		})
	}
}

// requireNotStarted: the run stopped at the hard end before it handed item 0
// to the executor: no call, nothing stored for the item, no end logged for
// it, and the run's failure logged with the reason hard_end.
func requireNotStarted(t *testing.T, f *sealedRunFixture, err error, calls int) {
	t.Helper()
	if !errors.Is(err, errSealedTooLateToStart) {
		t.Fatalf("processSealed = %v, want errSealedTooLateToStart", err)
	}
	if calls != 0 {
		t.Fatalf("executor calls = %d, want none", calls)
	}
	answerName, err := sealedfmt.AnswerName(f.id, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Get(context.Background(), answerName); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%s: %v, want nothing stored for the item", answerName, err)
	}
	for _, line := range f.logLines() {
		if strings.HasPrefix(line, "batch.item_end ") {
			t.Fatalf("an item that did not start logged an end: %q", line)
		}
	}
	want := fmt.Sprintf("batch.sealed_run_failed id=%q reason=hard_end", f.id)
	if lines := f.logLines(); !slices.Contains(lines, want) {
		t.Fatalf("logs = %q, want the run's failure at the hard end, %q", lines, want)
	}
}

// slowCheckKeyring is a keyring whose Has, once armed, runs the armed
// function before it answers, once: a check of the operation that takes time.
type slowCheckKeyring struct {
	HeldKeyring
	mu    sync.Mutex
	armed func()
	ran   bool
}

func (k *slowCheckKeyring) arm(fn func()) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.armed = fn
}

func (k *slowCheckKeyring) Has(epoch format3.EpochID) bool {
	k.mu.Lock()
	fn := k.armed
	k.armed = nil
	if fn != nil {
		k.ran = true
	}
	k.mu.Unlock()
	if fn != nil {
		fn()
	}
	return k.HeldKeyring.Has(epoch)
}

func (k *slowCheckKeyring) slowed() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.ran
}

// TestSealedRunDecidesTheStartAtTheHandoff: whether an item starts is decided
// last, at the handoff to the executor, after the executor's wrapper has
// checked the operation, on the custody clock as it reads then. The clock
// leaves an hour and a second before the hard end until the wrapper's check,
// the first after the listing of the job's answers, which takes two seconds:
// the item is not sent, nothing is stored for it, and the run stops at the
// hard end.
func TestSealedRunDecidesTheStartAtTheHandoff(t *testing.T) {
	f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
	moveCustodyTo(t, f, nil, time.Unix(f.held.endBound, 0).Add(-(time.Hour + time.Second)))
	j, op, gen := f.claimForRun(t, f.service)
	expires := time.Unix(j.ExpiresAt, 0)
	f.service.now = func() time.Time { return expires.Add(-20 * time.Second) }
	keys, ok := f.service.storage.protector.keys.(*permittedKeys)
	if !ok {
		t.Fatalf("the protector's keys are %T, want *permittedKeys", f.service.storage.protector.keys)
	}
	keyring := &slowCheckKeyring{HeldKeyring: keys.keyring}
	keys.keyring = keyring
	f.store.beforeList = func(_ context.Context, prefix string) error {
		if prefix == sealedAnswerPrefix(f.id) {
			keyring.arm(func() { f.clocks.advanceCustody(2 * time.Second) })
		}
		return nil
	}
	f.clearLogs()
	err := f.service.processSealed(t.Context(), j, op, gen)
	if !keyring.slowed() {
		t.Fatal("no check of the operation followed the listing")
	}
	requireNotStarted(t, f, err, len(f.executor.snapshotCalls()))
}

// TestSealedItemRunsUnderOneDeadline: a sealed item's whole execution runs
// under one deadline, asked of the service for fifty minutes from the item's
// start, which no attempt and no fallback outlasts. The executor makes the
// first item wait for a first answer and then keep a stream going, as a
// candidate that sends nothing followed by a fallback whose stream keeps
// making progress does; it ends only when its context does, with the failure
// the executor gives for a request ended that way. That failure is the
// item's answer, stored as any other, and the run goes on with the next
// item, under a deadline of its own. (The service gives the test a short
// deadline.)
func TestSealedItemRunsUnderOneDeadline(t *testing.T) {
	f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:2], 1)
	var mu sync.Mutex
	var asked []time.Duration
	f.service.sealedItemDeadline = func(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
		mu.Lock()
		asked = append(asked, limit)
		mu.Unlock()
		return context.WithTimeout(ctx, 300*time.Millisecond)
	}
	cut := make(map[int64]bool)
	f.executor.fn = func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
		_, index, _ := trustedrouter.SealedItem(ctx)
		if _, ok := ctx.Deadline(); !ok {
			t.Errorf("item %d was sent without a deadline", index)
		}
		if index != 0 {
			return http.StatusOK, "req-sealed", []byte(`{"id":"chatcmpl-sealed","usage":{"prompt_tokens":10,"completion_tokens":5,"cost_microdollars":1500}}`), nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
		guard := time.NewTimer(5 * time.Second)
		defer guard.Stop()
		progress := time.NewTicker(5 * time.Millisecond)
		defer progress.Stop()
		for {
			select {
			case <-ctx.Done():
				mu.Lock()
				cut[index] = true
				mu.Unlock()
				return 0, "", nil, fmt.Errorf("batch internal response: %w", ctx.Err())
			case <-guard.C:
				return http.StatusOK, "req-uncut", []byte(`{"id":"uncut","usage":{"prompt_tokens":1,"completion_tokens":1,"cost_microdollars":1}}`), nil
			case <-progress.C:
			}
		}
	}
	j, op, gen := f.claimForRun(t, f.service)
	if err := f.service.processSealed(t.Context(), j, op, gen); err != nil {
		t.Fatalf("processSealed = %v, want the job finished", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []time.Duration{50 * time.Minute, 50 * time.Minute}; !slices.Equal(asked, want) {
		t.Fatalf("deadlines asked = %v, want %v, one for each item", asked, want)
	}
	if !cut[0] {
		t.Fatal("the first item was not cut by its deadline")
	}
	for index, wantFailed := range []bool{true, false} {
		state := f.storedItemState(t, index)
		if !state.finished || state.failed != wantFailed {
			t.Fatalf("item %d state = %+v, want finished with failed = %v", index, state, wantFailed)
		}
	}
}

// TestSealedRunLogsTheDropWhicheverErrorStoppedIt: when an item's answer is
// not stored and the custody clock has reached the hard end, the drop is
// logged, though another error stopped the write first; the run still ends
// with that first error.
func TestSealedRunLogsTheDropWhicheverErrorStoppedIt(t *testing.T) {
	t.Run("the permission ends during a successful call that reaches the hard end", func(t *testing.T) {
		f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
		// The item starts at the last start, an hour before the hard end,
		// with the permission the marks written then give, which ends
		// during the call; the call ends at the hard end.
		moveCustodyTo(t, f, nil, time.Unix(f.held.endBound, 0).Add(-time.Hour))
		j, op, gen := f.claimForRun(t, f.service)
		serviceClockLeavesAnHour(f, j)
		record, err := json.Marshal(j)
		if err != nil {
			t.Fatal(err)
		}
		f.executor.fn = func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
			f.clocks.advanceCustody(time.Hour)
			// A write of the job's record made meanwhile, as its heartbeat
			// writes it, is refused for the permission, which stops the
			// operation with that refusal.
			if _, err := f.service.putObject(storageContext(context.Background(), op), f.name, record, PutCondition{Generation: gen}); !errors.Is(err, errHeldKeyUnavailable) {
				t.Errorf("record write at the hard end = %v, want errHeldKeyUnavailable", err)
			}
			return http.StatusOK, "req-late", []byte(`{"id":"late","usage":{"prompt_tokens":1,"completion_tokens":1}}`), nil
		}
		f.clearLogs()
		err = f.service.processSealed(t.Context(), j, op, gen)
		if !errors.Is(err, errHeldKeyUnavailable) {
			t.Fatalf("processSealed = %v, want the permission's refusal", err)
		}
		lines := f.logLines()
		for _, want := range []string{
			fmt.Sprintf("batch.hard_end id=%q kind=managed index=0 what=answer_dropped level=error", f.id),
			fmt.Sprintf("batch.sealed_run_failed id=%q reason=permission", f.id),
		} {
			if !slices.Contains(lines, want) {
				t.Fatalf("logs = %q, want %q", lines, want)
			}
		}
	})

	t.Run("the answer's write is throttled at the hard end", func(t *testing.T) {
		f := newSealedRunFixtureWith(t, defaultSealedRunRequests()[:1], 1)
		moveCustodyTo(t, f, nil, time.Unix(f.held.endBound, 0).Add(-time.Hour))
		j, op, gen := f.claimForRun(t, f.service)
		serviceClockLeavesAnHour(f, j)
		answerName, err := sealedfmt.AnswerName(f.id, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		f.store.beforePut = func(name string) error {
			if name != answerName {
				return nil
			}
			f.clocks.advanceCustody(time.Hour)
			return ErrThrottled
		}
		f.clearLogs()
		err = f.service.processSealed(t.Context(), j, op, gen)
		if !errors.Is(err, ErrThrottled) {
			t.Fatalf("processSealed = %v, want the write's ErrThrottled", err)
		}
		lines := f.logLines()
		for _, want := range []string{
			fmt.Sprintf("batch.hard_end id=%q kind=managed index=0 what=answer_dropped level=error", f.id),
			fmt.Sprintf("batch.sealed_run_failed id=%q reason=storage", f.id),
		} {
			if !slices.Contains(lines, want) {
				t.Fatalf("logs = %q, want %q", lines, want)
			}
		}
	})
}

// scriptedListStore answers listings of one prefix from a script of pages:
// the page for a token holds no names and names the next token. A listing
// past the script's length fails.
type scriptedListStore struct {
	*fakeTimedStore
	prefix string
	next   func(page int, token string) string
	limit  int
	pages  int
}

func (s *scriptedListStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if prefix != s.prefix {
		return s.fakeTimedStore.List(ctx, prefix, limit, pageToken)
	}
	s.pages++
	if s.pages > s.limit {
		return nil, "", errors.New("the listing went on past its script")
	}
	return nil, s.next(s.pages, pageToken), nil
}

// TestListSealedAnswerPresenceEndsAListingThatDoesNotAdvance: a page token
// seen before ends the listing with a storage error, as do more than
// sealedAnswerEmptyPages pages in a row without a name; as many empty pages
// before the last are read through.
func TestListSealedAnswerPresenceEndsAListingThatDoesNotAdvance(t *testing.T) {
	for _, tc := range []struct {
		name      string
		next      func(page int, token string) string
		wantErr   bool
		wantPages int
	}{
		{"tokens alternating between two", func(_ int, token string) string {
			if token == "token-a" {
				return "token-b"
			}
			return "token-a"
		}, true, 3},
		{"one empty page more than the bound", func(page int, _ string) string {
			return fmt.Sprintf("token-%d", page)
		}, true, sealedAnswerEmptyPages + 1},
		{"as many empty pages as the bound, then the last", func(page int, _ string) string {
			if page > sealedAnswerEmptyPages {
				return ""
			}
			return fmt.Sprintf("token-%d", page)
		}, false, sealedAnswerEmptyPages + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSealedRunFixture(t)
			store := &scriptedListStore{fakeTimedStore: f.store, prefix: sealedAnswerPrefix(f.id), next: tc.next, limit: 64}
			f.service.store = store
			_, err := f.service.listSealedAnswerPresence(t.Context(), listingOperation(f.id, 3))
			if tc.wantErr != errors.Is(err, errSealedAnswerListing) || (!tc.wantErr && err != nil) {
				t.Fatalf("listSealedAnswerPresence = %v, want the listing refused: %v", err, tc.wantErr)
			}
			if store.pages != tc.wantPages {
				t.Fatalf("listed %d pages, want %d", store.pages, tc.wantPages)
			}
			if tc.wantErr && sealedRunFailReason(err) != "storage" {
				t.Fatalf("reason = %s, want storage", sealedRunFailReason(err))
			}
		})
	}
}
