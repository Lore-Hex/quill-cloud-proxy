package manager

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// firstWaitLimit is how long a test lets a loop run that it stops at the
// loop's first wait. A loop reaches that wait in well under a millisecond;
// the limit only ends a loop that never waits, and is long so that a host
// that stalls for a moment does not end a healthy one before it gets there.
const firstWaitLimit = 10 * time.Second

// advancingClock moves even when no goroutine blocks, unlike synctest time.
type advancingClock struct {
	base  time.Time
	reads atomic.Int64
}

func (c *advancingClock) Now() time.Time {
	return c.base.Add(time.Duration(c.reads.Add(1)) * time.Nanosecond)
}

func schedulingManager(t *testing.T, now func() time.Time) (*Manager, *memStore, *testListPublisher) {
	t.Helper()
	store := newMemStore()
	launcher := newTestLauncher()
	lists := newTestListPublisher()
	digest := testDigest("advancing")
	lists.publish(digest)
	m, err := New(Options{
		Store: store, Mint: launcher.mintFor(digest, "us-central1-a", "vm-advancing"),
		SelfClaims: launcher.SelfClaims, Tokens: launcher, Lists: lists,
		FetchLists: lists.FetchLists, Now: now, Rand: newTestRand(t.Name()), Logf: func(string, ...any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	if outcome := m.runStartAttempt(context.Background()); outcome != startDone {
		t.Fatalf("startup: %v", outcome)
	}
	m.fetchAndOfferLists(context.Background())
	// Startup acceptance is already reflected in the core.
	<-m.listAcceptedCh
	<-m.docWakeCh
	return m, store, lists
}

func TestRequestsOutAdvancingClock(t *testing.T) {
	clock := &advancingClock{base: time.Now()}
	m, store, _ := schedulingManager(t, clock.Now)
	ctx, cancel := context.WithTimeout(context.Background(), firstWaitLimit)
	defer cancel()
	waits := 0
	m.testLoopWait = func(_ string, delay time.Duration) {
		waits++
		if delay < responsePollInterval {
			t.Errorf("first response wait = %v, want at least %v", delay, responsePollInterval)
		}
		cancel()
	}
	before := clock.reads.Load()
	m.requestsOutLoop(ctx)
	if waits != 1 {
		t.Fatalf("observed %d waits, want one", waits)
	}
	if got := store.countPrefix(prefixRequests); got != 1 {
		t.Errorf("first pass wrote %d requests, want 1", got)
	}
	if got := clock.reads.Load() - before; got > 100 {
		t.Errorf("idle loop did not wait: %d clock readings before first wait", got)
	}
}

// Every scheduling test runs outside synctest. The wait observer inspects the
// actual timer duration and cancels only after the first pass has done its work.
func TestLoopsAdvancingClockFirstPass(t *testing.T) {
	for _, name := range []string{"requests_out", "requests_in", "lists", "tokens", "cleanup", "summary"} {
		t.Run(name, func(t *testing.T) {
			clock := &advancingClock{base: time.Now()}
			m, store, lists := schedulingManager(t, clock.Now)
			ctx, cancel := context.WithTimeout(context.Background(), firstWaitLimit)
			defer cancel()
			passes, waits := 0, 0
			var waited time.Duration
			m.testLoopPass = func(string) { passes++ }
			m.testLoopWait = func(_ string, delay time.Duration) {
				waits++
				waited = delay
				if delay < loopWaitFloor {
					t.Errorf("wait = %v, below floor", delay)
				}
				cancel()
			}
			beforeFetch := lists.fetchCount
			switch name {
			case "requests_out":
				m.requestsOutLoop(ctx)
				if store.countPrefix(prefixRequests) != 1 {
					t.Error("due request was not written on first pass")
				}
			case "requests_in":
				store.plant(prefixRequests+"bad.json", []byte("bad"), time.Now(), 0)
				m.requestsInLoop(ctx)
				if len(store.readCalls) != 1 {
					t.Error("due incoming poll did not read its object")
				}
			case "lists":
				m.listsLoop(ctx)
				if lists.fetchCount != beforeFetch+1 {
					t.Error("due list fetch did not run")
				}
			case "tokens":
				m.tokensState.peerNextDue = clock.base.Add(-time.Second)
				minted := make(chan struct{}, 1)
				m.opts.Mint = func(context.Context, string, [32]byte) ([]byte, error) {
					minted <- struct{}{}
					return []byte("peer"), nil
				}
				m.tokensLoop(ctx)
				if len(minted) != 1 {
					t.Error("due mint was not launched on first pass")
				}
				// A pass that starts a mint has no other wake of its own here.
				// It still waits for its next document check, not the floor.
				if waited != docCheckInterval-time.Nanosecond {
					t.Errorf("the pass that started a mint waited %v, want %v", waited, docCheckInterval-time.Nanosecond)
				}
			case "cleanup":
				gen := store.plant(prefixRequests+"retired.json", nil, time.Now(), 0)
				m.enqueueDeletes([]pendingDelete{{name: prefixRequests + "retired.json", generation: gen}})
				<-m.deleteWakeCh
				m.cleanupLoop(ctx)
				if len(store.deleteCalls) != 1 {
					t.Error("queued deletion did not run on first pass")
				}
			case "summary":
				// Nothing is due before the first minute. The summary waits a
				// whole interval whatever the clock says: here every reading
				// is a minute later than the one before, and it still waits.
				var reads int
				m.now = func() time.Time { reads++; return clock.base.Add(time.Duration(reads) * summaryLogInterval) }
				logs := &testLog{}
				m.opts.Logf = logs.Logf
				m.counts.addRequestPublished()
				m.summaryLoop(ctx)
				if logs.countPrefix("custody.request_published") != 0 {
					t.Error("the summary ran before its first interval had passed")
				}
				if waited != summaryLogInterval {
					t.Errorf("the summary waited %v, want %v", waited, summaryLogInterval)
				}
				if reads != 0 {
					t.Errorf("the summary read the clock %d times, want none", reads)
				}
			}
			wantPasses := 1
			if name == "cleanup" {
				wantPasses = 2
			} // productive delete, then idle wait
			if passes != wantPasses || waits != 1 {
				t.Fatalf("passes=%d waits=%d, want %d passes and one wait", passes, waits, wantPasses)
			}
		})
	}
}

func TestLoopsAdvancingClockIdleWait(t *testing.T) {
	for _, name := range []string{"requests_out", "requests_in", "lists", "tokens", "cleanup", "summary"} {
		t.Run(name, func(t *testing.T) {
			clock := &advancingClock{base: time.Now()}
			m, _, _ := schedulingManager(t, clock.Now)
			// No request is due, no objects are queued, no token is due, and lists
			// are already at the fetch budget. Periodic polling itself remains due.
			m.reqOutState.lastPublishedAt = clock.base
			m.listFetchTimes = []time.Time{clock.base, clock.base}
			ctx, cancel := context.WithTimeout(context.Background(), firstWaitLimit)
			defer cancel()
			passes, waits := 0, 0
			m.testLoopPass = func(string) { passes++ }
			want := map[string]time.Duration{
				"requests_out": requestIntervalNeedsEpoch,
				"requests_in":  requestPollInterval, "lists": listFetchInterval,
				"tokens":  docCheckInterval - time.Nanosecond,
				"cleanup": sweepInterval - time.Nanosecond, "summary": summaryLogInterval,
			}[name]
			m.testLoopWait = func(_ string, delay time.Duration) {
				waits++
				if delay > want || want-delay > time.Microsecond {
					t.Errorf("idle wait = %v, want %v", delay, want)
				}
				cancel()
			}
			loopByName(m, name)(ctx)
			if passes != 1 || waits != 1 {
				t.Fatalf("idle passes=%d waits=%d, want one each", passes, waits)
			}
		})
	}
}

func loopByName(m *Manager, name string) func(context.Context) {
	switch name {
	case "requests_out":
		return m.requestsOutLoop
	case "requests_in":
		return m.requestsInLoop
	case "lists":
		return m.listsLoop
	case "tokens":
		return m.tokensLoop
	case "cleanup":
		return m.cleanupLoop
	case "summary":
		return m.summaryLoop
	default:
		panic("unknown loop")
	}
}

// TestLoopWaitFloor measures the wait itself, in virtual time: there the time
// that passes is exactly the timer's. On the real clock a host that paused
// the test before or after the wait would make a shorter timer look long
// enough.
func TestLoopWaitFloor(t *testing.T) {
	for _, delay := range []time.Duration{-time.Hour, 0, time.Nanosecond, loopWaitFloor - 1} {
		synctest.Test(t, func(t *testing.T) {
			m := &Manager{}
			start := time.Now()
			if !m.waitLoop(context.Background(), "test", delay) {
				t.Fatal("wait canceled")
			}
			if got := time.Since(start); got != loopWaitFloor {
				t.Fatalf("a wait of %v took %v, want the floor of %v", delay, got, loopWaitFloor)
			}
		})
	}
	// A wait longer than the floor is not cut down to it.
	synctest.Test(t, func(t *testing.T) {
		m := &Manager{}
		start := time.Now()
		if !m.waitLoop(context.Background(), "test", 3*loopWaitFloor) {
			t.Fatal("wait canceled")
		}
		if got := time.Since(start); got != 3*loopWaitFloor {
			t.Fatalf("a wait of %v took %v", 3*loopWaitFloor, got)
		}
	})
}

// TestSchedulingJudgesEpochsAsTheKeyringDoes: the outgoing loop judges from
// its pass's one reading whether an epoch is needed and whether rotation is
// due. Those are the keyring's rules (NeedsEpoch, NeedsRotation), which read
// the clock themselves, restated for a given time. At every boundary both
// have to give the same answer.
func TestSchedulingJudgesEpochsAsTheKeyringDoes(t *testing.T) {
	var at atomic.Int64
	at.Store(time.Now().UnixNano())
	now := func() time.Time { return time.Unix(0, at.Load()) }
	m, _, _ := schedulingManager(t, now)
	if !m.needsEpochAt(now()) || !m.keyringRef.NeedsEpoch() {
		t.Fatal("an empty keyring needs an epoch, by both")
	}
	rec, err := m.keyringRef.Create()
	if err != nil {
		t.Fatal(err)
	}
	seal := time.Unix(rec.SealNotAfter, 0)
	for _, step := range []struct {
		name                      string
		at                        time.Time
		needsEpoch, needsRotation bool
	}{
		{"just created", now(), false, false},
		{"a second before the rotation margin", seal.Add(-rotationMargin - time.Second), false, false},
		{"at the rotation margin", seal.Add(-rotationMargin), false, true},
		{"a second before seal_not_after", seal.Add(-time.Second), false, true},
		{"at seal_not_after", seal, true, true},
		{"a second after seal_not_after", seal.Add(time.Second), true, true},
	} {
		at.Store(step.at.UnixNano())
		if got := m.needsEpochAt(step.at); got != step.needsEpoch {
			t.Errorf("%s: the loop says an epoch is needed: %t, want %t", step.name, got, step.needsEpoch)
		}
		if got := m.keyringRef.NeedsEpoch(); got != step.needsEpoch {
			t.Errorf("%s: the keyring says an epoch is needed: %t, want %t", step.name, got, step.needsEpoch)
		}
		if got := !m.nextRotationWakeAt().After(step.at); got != step.needsRotation {
			t.Errorf("%s: the loop says rotation is due: %t, want %t", step.name, got, step.needsRotation)
		}
		if got := m.keyringRef.NeedsRotation(); got != step.needsRotation {
			t.Errorf("%s: the keyring says rotation is due: %t, want %t", step.name, got, step.needsRotation)
		}
	}
}

// TestManagerRealClock runs the whole manager on the real clock. The first
// request has to be written (on a clock that advances with every reading, as
// the clock of a Linux host does, the loop that this file was written for
// never wrote one), and from then on no loop may come round more than a few
// times in three seconds.
func TestManagerRealClock(t *testing.T) {
	store := newMemStore()
	launcher := newTestLauncher()
	lists := newTestListPublisher()
	digest := testDigest("real")
	lists.publish(digest)
	counts := newLoopCounts()
	waiting := make(chan string, 32)
	node := startNode(t, context.Background(), store, launcher, lists, "real", digest, "us-central1-a", func(m *Manager) {
		m.testLoopPass = counts.add
		m.testLoopWait = func(name string, _ time.Duration) {
			select {
			case waiting <- name:
			default:
			}
		}
	})
	defer node.stop()
	// The request is written in the first milliseconds. The limit is long
	// only so that a host that stalls for a moment does not fail the test.
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	observed := map[string]bool{}
	for store.countPrefix(prefixRequests) == 0 || len(observed) < len(counts.snapshot()) {
		select {
		case <-deadline.C:
			t.Fatal("the first request was not written within ten seconds")
		case name := <-waiting:
			observed[name] = true
		case <-poll.C:
		}
	}
	measuring := time.Now()
	before := counts.snapshot()
	time.Sleep(3 * time.Second)
	node.stop()
	elapsed := time.Since(measuring)
	for name, total := range counts.snapshot() {
		if total < 1 {
			t.Errorf("loop %s never ran", name)
		}
		// Allow eight passes per started three-second window, including
		// boundaries and notifications. Use actual elapsed time if the host pauses.
		bound := 8 * int((elapsed+3*time.Second-1)/(3*time.Second))
		if made := total - before[name]; made > bound {
			t.Errorf("loop %s made %d passes in %v, bound %d", name, made, elapsed, bound)
		}
	}
}

type loopCounts struct {
	mu     sync.Mutex
	counts map[string]int
}

func newLoopCounts() *loopCounts {
	return &loopCounts{counts: map[string]int{"requests_out": 0, "requests_in": 0, "lists": 0, "tokens": 0, "cleanup": 0, "summary": 0}}
}
func (c *loopCounts) add(name string) { c.mu.Lock(); c.counts[name]++; c.mu.Unlock() }
func (c *loopCounts) snapshot() map[string]int {
	counts, _ := c.snapshotAt()
	return counts
}

// Counter values and their measurement time share the lock: neither ticker
// delivery nor a pause before/after the snapshot changes the sampled interval.
func (c *loopCounts) snapshotAt() (map[string]int, time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.counts))
	for name, count := range c.counts {
		out[name] = count
	}
	return out, time.Now()
}

func TestSchedulingReadsOnce(t *testing.T) {
	for _, name := range []string{"requests_out", "requests_in", "lists", "tokens", "cleanup", "summary"} {
		t.Run(name, func(t *testing.T) {
			clock := &advancingClock{base: time.Now()}
			m, _, _ := schedulingManager(t, clock.Now)
			m.reqOutState.lastPublishedAt = clock.base
			m.listFetchTimes = []time.Time{clock.base, clock.base}
			ctx, cancel := context.WithTimeout(context.Background(), firstWaitLimit)
			defer cancel()
			m.testLoopWait = func(string, time.Duration) { cancel() }
			before := clock.reads.Load()
			loopByName(m, name)(ctx)
			want := int64(1)
			switch name {
			case "tokens":
				want = 2 // pass decisions/snapshot, then withdrawal and wait conversion
			case "cleanup":
				want = 2 // the first sweep's deadline, then the pass
			case "summary":
				want = 0 // a fixed wait, no clock
			}
			if got := clock.reads.Load() - before; got != want {
				t.Fatalf("%s read the clock %d times, want %d", name, got, want)
			}
		})
	}
}

func TestRequestsOutOverdueWait(t *testing.T) {
	clock := &advancingClock{base: time.Now()}
	m, _, _ := schedulingManager(t, clock.Now)
	// A due publication cannot make progress without a token. Its next wake
	// remains due; it must yield instead of immediately taking another pass.
	m.setPeerToken(nil)
	ctx, cancel := context.WithTimeout(context.Background(), firstWaitLimit)
	defer cancel()
	passes := 0
	m.testLoopPass = func(string) { passes++ }
	m.testLoopWait = func(_ string, delay time.Duration) {
		if delay != loopWaitFloor {
			t.Errorf("overdue wait = %v, want %v", delay, loopWaitFloor)
		}
		cancel()
	}
	m.requestsOutLoop(ctx)
	if passes != 1 {
		t.Fatalf("overdue loop ran %d passes before waiting", passes)
	}
}

func TestIncomingSeenUsesPassTime(t *testing.T) {
	clock := &advancingClock{base: time.Now()}
	m, store, _ := schedulingManager(t, clock.Now)
	name := prefixRequests + "malformed.json"
	gen := store.plant(name, []byte("bad"), time.Now(), 0)
	before := clock.reads.Load()
	m.pollIncomingRequests(context.Background())
	entry := m.reqInState.seen.index[seenKey{name: name, generation: gen}]
	if entry == nil {
		t.Fatal("incoming object was not remembered")
	}
	want := clock.base.Add(time.Duration(before+1) * time.Nanosecond)
	if got := entry.Value.(seenEntry).seenAt; !got.Equal(want) {
		t.Fatalf("seen at %v, want pass time %v", got, want)
	}
}

func TestStartupAndSupervisorWait(t *testing.T) {
	t.Run("startup", func(t *testing.T) {
		clock := &advancingClock{base: time.Now()}
		m, _, _ := schedulingManager(t, clock.Now)
		calls := 0
		m.opts.Mint = func(context.Context, string, [32]byte) ([]byte, error) { calls++; return nil, context.DeadlineExceeded }
		ctx, cancel := context.WithTimeout(context.Background(), firstWaitLimit)
		defer cancel()
		waits := 0
		m.testLoopWait = func(name string, delay time.Duration) {
			waits++
			if name != "startup" || delay != mintBackoffInitial {
				t.Errorf("startup wait %s %v", name, delay)
			}
			cancel()
		}
		m.Run(ctx)
		if waits != 1 {
			t.Fatalf("startup waits=%d, want one", waits)
		}
		if calls != 1 {
			t.Fatalf("startup made %d attempts instead of waiting", calls)
		}
	})
	t.Run("supervisor", func(t *testing.T) {
		clock := &advancingClock{base: time.Now()}
		m, _, _ := schedulingManager(t, clock.Now)
		ctx, cancel := context.WithTimeout(context.Background(), firstWaitLimit)
		defer cancel()
		calls, waits := 0, 0
		m.testLoopWait = func(name string, delay time.Duration) {
			waits++
			if name != "supervisor" || delay != panicRestartDelay {
				t.Errorf("supervisor wait %s %v", name, delay)
			}
			cancel()
		}
		m.wg.Add(1)
		m.runLoop(ctx, "test", func(context.Context) { calls++; panic("test") })
		m.wg.Wait()
		if waits != 1 {
			t.Fatalf("supervisor waits=%d, want one", waits)
		}
		if calls != 1 {
			t.Fatalf("supervisor made %d attempts instead of waiting", calls)
		}
	})
}

type watchDeadlineStore struct {
	Store
	remaining time.Duration
}

func (s *watchDeadlineStore) List(ctx context.Context, prefix, after string, limit int) ([]ObjectInfo, error) {
	deadline, ok := ctx.Deadline()
	if ok {
		s.remaining = time.Until(deadline)
	}
	return nil, nil
}

func TestResponseWatchUsesOperationTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := &advancingClock{base: time.Now()}
		m, store, _ := schedulingManager(t, clock.Now)
		// Earlier I/O in the scheduling pass consumed almost the entire watch.
		// The poll's context must cover only the remaining second, not a duration
		// computed from the old top-of-pass time.
		base := time.Now()
		var reads atomic.Int64
		m.now = func() time.Time { return base.Add(118*time.Second + time.Duration(reads.Add(1))*time.Second) }
		watched := &watchDeadlineStore{Store: store}
		m.store = timeoutStore{inner: watched}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		m.pollResponses(ctx, &outRequest{expiresAt: base.Add(ownRequestWatchDuration)})
		if watched.remaining <= 0 || watched.remaining > 1500*time.Millisecond {
			t.Fatalf("poll context had %v left, want at most the remaining watch second", watched.remaining)
		}
	})
}
