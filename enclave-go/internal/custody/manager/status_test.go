package manager

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func requireStatus(t *testing.T, m *Manager, state, op string) {
	t.Helper()
	gotState, gotOp := m.Status()
	if gotState != state || gotOp != op {
		t.Fatalf("Status = (%q, %q), want (%q, %q)", gotState, gotOp, state, op)
	}
}

func TestStatusProgressAndHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("status")
		m, err := New(Options{
			Store: store, Mint: launcher.mintFor(digest, "us-central1-a", "status"),
			SelfClaims: launcher.SelfClaims, Tokens: launcher, Lists: lists,
			FetchLists: lists.FetchLists, Now: time.Now, Rand: newTestRand("status"), Logf: func(string, ...any) {},
		})
		if err != nil {
			t.Fatal(err)
		}
		requireStatus(t, m, "starting", "")
		mint := m.opts.Mint
		m.opts.Mint = func(context.Context, string, [32]byte) ([]byte, error) { return nil, errors.New("private detail") }
		if m.runStartAttempt(context.Background()) != startRetry {
			t.Fatal("wanted startup failure")
		}
		requireStatus(t, m, "starting", "mint_peer")
		m.opts.Mint = mint
		if m.runStartAttempt(context.Background()) != startDone {
			t.Fatal("startup failed")
		}
		requireStatus(t, m, "no_list", "mint_peer")
		lists.setPairs(ListPair{Document: []byte("bad")})
		m.fetchAndOfferLists(context.Background())
		requireStatus(t, m, "no_list", "mint_peer")
		lists.publish(digest)
		m.fetchAndOfferLists(context.Background())
		requireStatus(t, m, "no_request", "mint_peer")
		store.failCreateReq = true
		if ok, _ := m.publishRequest(context.Background(), &m.reqOutState, false); ok {
			t.Fatal("write succeeded")
		}
		requireStatus(t, m, "no_request", "mint_peer")
		store.failCreateReq = false
		if ok, _ := m.publishRequest(context.Background(), &m.reqOutState, false); !ok {
			t.Fatal("write failed")
		}
		requireStatus(t, m, "no_epoch", "mint_peer")
		// Summaries drain counters; success and unrelated hand-off refusals must
		// not erase start error history.
		m.counts.addHandoffRefusal(custody.ReasonBindingMismatch)
		ctx, cancel := context.WithCancel(context.Background())
		go m.summaryLoop(ctx)
		time.Sleep(time.Minute)
		cancel()
		synctest.Wait()
		requireStatus(t, m, "no_epoch", "mint_peer")
	})
}

func TestStatusTokenRestartShutdownAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clock := &virtualClock{}
		m, _, _ := schedulingManager(t, clock.Now)
		if _, err := m.keyringRef.Create(); err != nil {
			t.Fatal(err)
		}
		// Hold the document mint so no_document is observable before publication.
		originalMint := m.opts.Mint
		gate := make(chan struct{})
		m.opts.Mint = func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
			if audience == custody.AudienceSealingKey {
				select {
				case <-gate:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			return originalMint(ctx, audience, binding)
		}
		panicNext := false
		m.testLoopPass = func(name string) {
			if name == "tokens" && panicNext {
				panicNext = false
				panic("private panic")
			}
		}
		ctx, cancel := context.WithCancel(context.Background())
		m.wg.Add(1)
		go m.runLoop(ctx, "tokens", m.tokensLoop)
		defer func() { cancel(); m.wg.Wait() }()
		synctest.Wait()
		requireStatus(t, m, "no_document", "")
		close(gate)
		synctest.Wait()
		requireStatus(t, m, "ready", "")
		m.counts.recordStartError("mint_peer")
		panicNext = true
		m.wakeDoc()
		synctest.Wait()
		requireStatus(t, m, "no_document", "mint_peer")
		if got := m.counts.drain().opErrors["loop_panic"]; got != 1 {
			t.Fatalf("private loop_panic count = %d, want 1", got)
		}
		time.Sleep(panicRestartDelay + docChangeMinInterval)
		synctest.Wait()
		requireStatus(t, m, "ready", "mint_peer")
		cancel()
		m.wg.Wait()
		requireStatus(t, m, "no_document", "mint_peer")
		// After stopping, even an advancing clock cannot alter the sampled facts.
		clock.Jump(50 * 24 * time.Hour)
		requireStatus(t, m, "no_document", "mint_peer")
		ctx, cancel = context.WithCancel(context.Background())
		m.wg.Add(1)
		go m.runLoop(ctx, "tokens", m.tokensLoop)
		synctest.Wait()
		requireStatus(t, m, "no_request", "mint_peer")
		cancel()
		m.wg.Wait()
	})
}

func TestStatusRunShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, launcher, lists := newMemStore(), newTestLauncher(), newTestListPublisher()
		digest := testDigest("stop-status")
		lists.publish(digest)
		node := startNode(t, context.Background(), store, launcher, lists, "status", digest, "us-central1-a", nil)
		defer node.stop()
		synctest.Wait()
		requireStatus(t, node.mgr, "no_epoch", "")
		node.stop()
		requireStatus(t, node.mgr, "no_epoch", "")
	})
}

func TestStatusLoadsOnlyAndDoesNotAllocate(t *testing.T) {
	m, _, _ := schedulingManager(t, time.Now)
	m.now = func() time.Time { panic("Status read the clock") }
	m.opts.Now = m.now
	seedDiagnosticHistory(m)
	m.counts.mu.Lock()
	defer m.counts.mu.Unlock()
	if allocations := testing.AllocsPerRun(100, func() { m.Status() }); allocations != 0 {
		t.Fatalf("Status allocated %v times", allocations)
	}
}

// S24 exercises Run itself: the panic must be recorded before the retry, and
// neither successful startup, loop activity, summary draining nor shutdown may
// change it. No test-only call seeds history in this regression.
func TestStatusStartupPanicRetryShutdownHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, launcher, lists := newMemStore(), newTestLauncher(), newTestListPublisher()
		digest := testDigest("panic-history")
		lists.publish(digest)
		var attempts atomic.Int32
		var passes sync.Map
		loopGate := make(chan struct{})
		var releaseOnce sync.Once
		releaseLoops := func() { releaseOnce.Do(func() { close(loopGate) }) }
		node := startNode(t, context.Background(), store, launcher, lists, "panic-history", digest, "us-central1-a", func(m *Manager) {
			requireStatus(t, m, "starting", "")
			mint := m.opts.Mint
			m.opts.Mint = func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
				if attempts.Add(1) == 1 {
					panic("private startup panic")
				}
				return mint(ctx, audience, binding)
			}
			m.testLoopPass = func(name string) {
				<-loopGate
				passes.Store(name, true)
			}
		})
		defer func() { releaseLoops(); node.stop() }()
		synctest.Wait() // first panic recovered; startup is waiting for its retry
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts before retry = %d, want 1", got)
		}
		// Continue after a mismatch so the same run also checks the delayed writer
		// after loop launch and after cancellation releases it.
		check := func(point, wantState, wantHistory string) {
			t.Helper()
			state, history := node.mgr.Status()
			if state != wantState || history != wantHistory {
				t.Errorf("%s: Status = (%q, %q), want (%q, %q)", point, state, history, wantState, wantHistory)
			}
		}
		check("after panic", "starting", "start_panic")
		passes.Range(func(name, _ any) bool { t.Errorf("loop %s ran before retry", name); return true })
		time.Sleep(mintBackoffInitial)
		synctest.Wait()
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts after retry = %d, want 2", got)
		}
		check("successful retry before loop work", "no_list", "start_panic")
		releaseLoops()
		synctest.Wait()
		check("loops ran", "no_epoch", "start_panic")
		time.Sleep(summaryLogInterval)
		synctest.Wait()
		for _, name := range []string{"tokens", "lists", "requests_out", "requests_in", "cleanup", "summary"} {
			if _, ok := passes.Load(name); !ok {
				t.Errorf("loop %s never ran", name)
			}
		}
		check("loops and summary ran", "no_epoch", "start_panic")
		_, beforeShutdown := node.mgr.Status()
		node.stop()
		synctest.Wait() // also release/join any erroneous cancellation-delayed writer
		check("shutdown", "no_epoch", "start_panic")
		if _, afterShutdown := node.mgr.Status(); afterShutdown != beforeShutdown {
			t.Errorf("shutdown changed history from %q to %q", beforeShutdown, afterShutdown)
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		check("after shutdown", "no_epoch", "start_panic")
	})
}
