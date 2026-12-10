package manager

import (
	"context"
	"errors"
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
