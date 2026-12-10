package manager

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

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
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	before := clock.reads.Load()
	m.requestsOutLoop(ctx)
	if got := store.countPrefix(prefixRequests); got != 1 {
		t.Errorf("first pass wrote %d requests, want 1", got)
	}
	if got := clock.reads.Load() - before; got > 100 {
		t.Errorf("idle loop did not wait: %d clock readings in 100ms", got)
	}
}

// Every scheduling test runs outside synctest. The wait observer inspects the
// actual timer duration and cancels only after the first pass has done its work.
func TestLoopsAdvancingClockFirstPass(t *testing.T) {
	for _, name := range []string{"requests_out", "requests_in", "lists", "tokens", "cleanup", "summary"} {
		t.Run(name, func(t *testing.T) {
			clock := &advancingClock{base: time.Now()}
			m, store, lists := schedulingManager(t, clock.Now)
			ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			defer cancel()
			passes, waits := 0, 0
			m.testLoopPass = func(string) { passes++ }
			m.testLoopWait = func(_ string, delay time.Duration) {
				waits++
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
			case "cleanup":
				gen := store.plant(prefixRequests+"retired.json", nil, time.Now(), 0)
				m.enqueueDeletes([]pendingDelete{{name: prefixRequests + "retired.json", generation: gen}})
				<-m.deleteWakeCh
				m.cleanupLoop(ctx)
				if len(store.deleteCalls) != 1 {
					t.Error("queued deletion did not run on first pass")
				}
			case "summary":
				// The initial minute is elapsed at the first scheduling reading.
				var reads int
				m.now = func() time.Time { reads++; return clock.base.Add(time.Duration(reads) * summaryLogInterval) }
				logs := &testLog{}
				m.opts.Logf = logs.Logf
				m.counts.addRequestPublished()
				m.summaryLoop(ctx)
				if logs.countPrefix("custody.request_published") != 1 {
					t.Error("due summary did not run on first pass")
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
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			passes := 0
			m.testLoopPass = func(string) { passes++ }
			start := time.Now()
			loopByName(m, name)(ctx)
			if passes != 1 {
				t.Fatalf("idle pass repeated %d times before cancellation", passes)
			}
			if time.Since(start) < 40*time.Millisecond {
				t.Fatal("idle loop did not block")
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

func TestLoopWaitFloor(t *testing.T) {
	for _, delay := range []time.Duration{-time.Hour, 0, time.Nanosecond} {
		m := &Manager{}
		start := time.Now()
		if !m.waitLoop(context.Background(), "test", delay) {
			t.Fatal("wait canceled")
		}
		if time.Since(start) < loopWaitFloor {
			t.Fatalf("delay %v did not wait for floor", delay)
		}
	}
}

func TestManagerRealClock(t *testing.T) {
	store := newMemStore()
	launcher := newTestLauncher()
	lists := newTestListPublisher()
	digest := testDigest("real")
	lists.publish(digest)
	counts := newLoopCounts()
	start := time.Now()
	node := startNode(t, context.Background(), store, launcher, lists, "real", digest, "us-central1-a", func(m *Manager) { m.testLoopPass = counts.add })
	defer node.stop()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for store.countPrefix(prefixRequests) == 0 {
		select {
		case <-deadline.C:
			t.Fatal("first request was not written within two seconds")
		case <-poll.C:
		}
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("first request took %v", elapsed)
	}
	// Keep every loop running for three seconds in total; CI stays under 10s.
	time.Sleep(time.Until(start.Add(3 * time.Second)))
	node.stop()
	for name, count := range counts.snapshot() {
		if count < 1 || count > 8 {
			t.Errorf("loop %s made %d passes in three seconds, want 1..8", name, count)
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
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int, len(c.counts))
	for name, count := range c.counts {
		out[name] = count
	}
	return out
}

func TestSchedulingReadsOnce(t *testing.T) {
	for _, name := range []string{"requests_out", "requests_in", "lists", "tokens", "cleanup", "summary"} {
		t.Run(name, func(t *testing.T) {
			clock := &advancingClock{base: time.Now()}
			m, _, _ := schedulingManager(t, clock.Now)
			m.reqOutState.lastPublishedAt = clock.base
			m.listFetchTimes = []time.Time{clock.base, clock.base}
			ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			defer cancel()
			m.testLoopWait = func(string, time.Duration) { cancel() }
			before := clock.reads.Load()
			loopByName(m, name)(ctx)
			want := int64(1)
			if name == "cleanup" || name == "summary" {
				want++
			} // initial deadline, then first pass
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
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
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
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		m.Run(ctx)
		if calls != 1 {
			t.Fatalf("startup made %d attempts instead of waiting", calls)
		}
	})
	t.Run("supervisor", func(t *testing.T) {
		clock := &advancingClock{base: time.Now()}
		m, _, _ := schedulingManager(t, clock.Now)
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		calls := 0
		m.wg.Add(1)
		m.runLoop(ctx, "test", func(context.Context) { calls++; panic("test") })
		m.wg.Wait()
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
}
