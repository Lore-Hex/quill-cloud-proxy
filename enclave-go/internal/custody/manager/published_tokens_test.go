package manager

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

// Test 9: The published answer:
// - never served before its token exists;
// - replaced after a change no sooner than five minutes after the last mint;
// - replaced after 30 minutes without a change;
// - withdrawn after 55 minutes when minting keeps failing;
// - cleared when the last epoch expires;
// - bytes served always verify against their own token's binding.
func TestPublishedAnswerLifecycle(t *testing.T) {
	t.Run("never before token, 5m change cooldown, 30m refresh, 55m withdrawal", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			docGate := make(chan struct{})
			docMintStarted := make(chan struct{}, 1)
			gatedMint := func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
				if audience == custody.AudienceSealingKey {
					select {
					case docMintStarted <- struct{}{}:
					default:
					}
					select {
					case <-docGate:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return launcher.mintFor(digest, "us-central1-a", "vm-pub")(ctx, audience, binding)
			}

			logs := &testLog{}
			mgr, err := New(Options{
				Store:      store,
				Mint:       gatedMint,
				SelfClaims: launcher.SelfClaims,
				Tokens:     launcher,
				Lists:      lists,
				FetchLists: lists.FetchLists,
				Now:        time.Now,
				Rand:       newTestRand("pub"),
				Logf:       logs.Logf,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				mgr.Run(ctx)
			}()
			defer func() {
				cancel()
				<-done
			}()
			synctest.Wait()

			// Before any epoch: no SealingKey.
			if _, ok := mgr.SealingKey(); ok {
				t.Fatal("SealingKey served before any epoch exists")
			}

			// Create E1; document mint starts and blocks on docGate.
			e1, err := mgr.Keyring().Create()
			if err != nil {
				t.Fatalf("Create E1: %v", err)
			}
			mgr.wakeDoc()
			<-docMintStarted
			synctest.Wait()

			// Still gated: MUST NOT serve document before its token exists.
			if _, ok := mgr.SealingKey(); ok {
				t.Fatal("SealingKey served while document token mint was still in progress")
			}

			// Release gate -> first SealingKey appears and verifies against its binding.
			close(docGate)
			synctest.Wait()

			body1, ok := mgr.SealingKey()
			if !ok {
				t.Fatal("SealingKey missing after doc token mint succeeded")
			}
			env1 := verifySealingKeyEnvelope(t, launcher, []byte(body1))
			_, pend1, _ := documentEpochIDs(t, env1.Document)
			if !slices.Equal(pend1, []string{e1.EpochID.String()}) {
				t.Fatalf("first document pending = %v, want [%s]", pend1, e1.EpochID)
			}

			// 1 minute later, add E2 (content changes!). Must NOT replace before 5m from last mint.
			time.Sleep(1 * time.Minute)
			synctest.Wait()
			e2, err := mgr.Keyring().Create()
			if err != nil {
				t.Fatalf("Create E2: %v", err)
			}
			mgr.wakeDoc()

			// At +4m50s from first mint: still body1!
			time.Sleep(3*time.Minute + 50*time.Second)
			synctest.Wait()
			bodyBefore5m, ok := mgr.SealingKey()
			if !ok || bodyBefore5m != body1 {
				t.Fatal("SealingKey was replaced sooner than 5 minutes after the last mint")
			}

			// At +5m05s from first mint: replaced with E1+E2!
			time.Sleep(15 * time.Second)
			synctest.Wait()
			body2, ok := mgr.SealingKey()
			if !ok || body2 == body1 {
				t.Fatal("SealingKey was not replaced after 5 minutes when content changed")
			}
			env2 := verifySealingKeyEnvelope(t, launcher, []byte(body2))
			_, pend2, _ := documentEpochIDs(t, env2.Document)
			if !slices.Contains(pend2, e1.EpochID.String()) || !slices.Contains(pend2, e2.EpochID.String()) {
				t.Fatalf("second document pending = %v, want both %s and %s", pend2, e1.EpochID, e2.EpochID)
			}

			// Let epochs advertise at +30m so no further content changes happen during the
			// steady 30m refresh test. Advance 35m and capture a steady baseline.
			time.Sleep(35 * time.Minute)
			synctest.Wait()
			steadyBody, ok := mgr.SealingKey()
			if !ok {
				t.Fatal("steady SealingKey missing")
			}
			steadyEnv := verifySealingKeyEnvelope(t, launcher, []byte(steadyBody))
			// Pin exact 30-minute refresh boundary: at +29m59s (past 29m45s) it
			// must NOT have refreshed yet; at +30m00s it MUST refresh.
			before30 := time.Until(steadyEnv.Evidence.IssuedAt.Add(29*time.Minute + 59*time.Second))
			if before30 > 0 {
				time.Sleep(before30)
				synctest.Wait()
			}
			bodyBefore30, ok := mgr.SealingKey()
			if !ok || bodyBefore30 != steadyBody {
				t.Fatal("SealingKey was refreshed before the 30-minute mark")
			}

			time.Sleep(time.Second)
			synctest.Wait()
			body3, ok := mgr.SealingKey()
			if !ok || body3 == steadyBody {
				t.Fatal("SealingKey was not refreshed at exactly 30 minutes without a change")
			}
			env3 := verifySealingKeyEnvelope(t, launcher, []byte(body3))
			if got := env3.Evidence.IssuedAt.Sub(steadyEnv.Evidence.IssuedAt); got != 30*time.Minute {
				t.Fatalf("refresh interval = %v, want 30m", got)
			}

			// Now fail all document mints: must remain served until 55m, then be withdrawn!
			launcher.mu.Lock()
			launcher.failDocMint = true
			launcher.mu.Unlock()

			// Wait until 54m50s after env3 was minted: still served.
			remain54 := time.Until(env3.Evidence.IssuedAt.Add(54*time.Minute + 50*time.Second))
			if remain54 > 0 {
				time.Sleep(remain54)
				synctest.Wait()
			}
			if bodyStill, ok := mgr.SealingKey(); !ok || bodyStill != body3 {
				t.Fatal("SealingKey withdrawn before 55 minutes")
			}

			// Advance 20s past 55m: MUST be withdrawn!
			time.Sleep(20 * time.Second)
			synctest.Wait()
			if _, ok := mgr.SealingKey(); ok {
				t.Fatal("SealingKey was NOT withdrawn after 55 minutes of mint failure")
			}

			// Re-enable document minting -> SealingKey returns within 1m (max backoff).
			launcher.mu.Lock()
			launcher.failDocMint = false
			launcher.mu.Unlock()
			time.Sleep(70 * time.Second)
			synctest.Wait()
			bodyRecovered, ok := mgr.SealingKey()
			if !ok {
				t.Fatal("SealingKey did not recover after minting succeeded again")
			}
			verifySealingKeyEnvelope(t, launcher, []byte(bodyRecovered))
		})
	})

	t.Run("cleared when last epoch expires", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			vclock := &virtualClock{}
			store := newMemStore()
			store.nowFn = vclock.Now
			launcher := newTestLauncher()
			launcher.nowFn = vclock.Now
			lists := newTestListPublisher()
			lists.nowFn = vclock.Now
			digest := testDigest("v1")
			lists.publish(digest)

			// Set draining so the node does not create a replacement epoch at 6d/42d.
			node := startNodeWithClock(t, context.Background(), store, launcher, lists, vclock.Now, "exp", digest, "us-central1-a", nil)
			defer node.stop()
			synctest.Wait()

			e1, err := node.mgr.Keyring().Create()
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			node.mgr.SetDraining(true)
			node.mgr.wakeDoc()
			synctest.Wait()

			if _, ok := node.mgr.SealingKey(); !ok {
				t.Fatal("SealingKey missing right after creating epoch")
			}

			// Jump to 41d23h58m (2 minutes before open_not_after = 42d).
			vclock.Jump(41*24*time.Hour + 23*time.Hour + 58*time.Minute)
			node.mgr.wakeDoc()
			time.Sleep(30 * time.Second)
			synctest.Wait()

			// Now at 41d23h58m30s: fresh token minted, E1 in open_only, SealingKey served.
			bodyBefore, ok := node.mgr.SealingKey()
			if !ok {
				t.Fatal("SealingKey should still be served 90s before open_not_after")
			}
			envBefore := verifySealingKeyEnvelope(t, launcher, []byte(bodyBefore))
			_, _, openOnly := documentEpochIDs(t, envBefore.Document)
			if !slices.Equal(openOnly, []string{e1.EpochID.String()}) {
				t.Fatalf("expected E1 in open_only before expiry, got %v", openOnly)
			}

			// Advance 2 minutes past open_not_after (token is only ~2m old, nowhere near 55m):
			// SealingKey MUST be cleared and epoch_destroyed logged.
			time.Sleep(2 * time.Minute)
			synctest.Wait()

			if _, ok := node.mgr.SealingKey(); ok {
				t.Fatal("SealingKey was not cleared after last epoch expired")
			}
			if !node.logs.contains("custody.epoch_destroyed epoch_id=" + e1.EpochID.String()) {
				t.Fatalf("expected custody.epoch_destroyed for %s; logs=%v", e1.EpochID, node.logs.snapshot())
			}
		})
	})
}

// What an instance hears from the other holders in its first seconds often
// changes its first document while that is minted. Such a document is dropped,
// and the next one is made at once instead of after five minutes: once per
// start, and only before anything was published.
func TestTheFirstDroppedDocumentIsMintedAgainAtOnce(t *testing.T) {
	const justBefore = docChangeMinInterval - time.Second
	for _, c := range []struct {
		name    string
		dropped []int32 // the document mints during which the content changes
		run     func(f *droppedDocuments)
	}{
		{"once", []int32{1}, func(f *droppedDocuments) {
			f.after(droppedMintTime, 2, false)
			f.after(droppedMintTime, 2, true)
			body, _ := f.m.SealingKey()
			_, pending, _ := documentEpochIDs(f.t, verifySealingKeyEnvelope(f.t, f.launcher, []byte(body)).Document)
			slices.Sort(pending)
			if held := epochIDSet(f.m.Keyring()); len(held) != 2 || !slices.Equal(pending, held) {
				f.t.Fatalf("the published document names %v, want the two epochs held, %v", pending, held)
			}
		}},
		{"not a second time in a row", []int32{1, 2}, func(f *droppedDocuments) {
			f.after(2*droppedMintTime, 2, false)
			f.after(justBefore, 2, false)
			f.after(time.Second, 3, false)
			f.after(droppedMintTime, 3, true)
		}},
		{"not after a document was published, though it was withdrawn", []int32{2}, func(f *droppedDocuments) {
			f.after(droppedMintTime, 1, true)
			f.failing.Store(true)
			time.Sleep(docTokenWithdrawAge)
			synctest.Wait()
			// Read before the two stores, which order it before the loop's next write.
			retry := time.Until(f.m.tokensState.docRetryAfter)
			f.failing.Store(false)
			f.calls.Store(1) // the failed ones are not of interest here
			f.after(retry+droppedMintTime, 2, false)
			f.after(justBefore, 2, false)
			f.after(time.Second, 3, false)
		}},
		{"not a second time after failed mints", []int32{1, 4}, func(f *droppedDocuments) {
			f.after(4*time.Second, 1, false)
			f.failing.Store(true)
			f.after(6*time.Second, 3, false) // dropped at 5 s, failed at 5 s and 10 s
			f.failing.Store(false)
			f.after(15*time.Second, 4, false) // begun at 20 s, dropped at 25 s
			f.after(justBefore, 4, false)
			f.after(time.Second, 5, false)
		}},
		{"not again after the loop has started anew", []int32{1, 2}, func(f *droppedDocuments) {
			f.after(droppedMintTime, 2, false)
			f.panicNext.Store(true)
			f.m.wakeDoc()
			// The new loop takes the second result.
			f.after(panicRestartDelay, 2, false)
			f.after(justBefore, 2, false)
			f.after(time.Second, 3, false)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { c.run(newDroppedDocuments(t, c.dropped)) })
		})
	}
}

// droppedDocuments is an instance that holds one epoch and mints its first
// document. The content changes during the mints that are to be dropped.
type droppedDocuments struct {
	t         *testing.T
	m         *Manager
	launcher  *testLauncher
	calls     atomic.Int32 // document mints begun, the failing ones too
	failing   atomic.Bool  // they fail at once
	panicNext atomic.Bool
}

// droppedMintTime is how long each of its document mints takes. The content
// changes after two seconds of it.
const droppedMintTime = 5 * time.Second

func newDroppedDocuments(t *testing.T, dropped []int32) *droppedDocuments {
	launcher, lists := newTestLauncher(), newTestListPublisher()
	lists.publish(testDigest("v1"))
	f := &droppedDocuments{t: t, launcher: launcher, m: newFix3Manager(t, newMemStore(), launcher, lists, "dropped")}
	mint := f.m.opts.Mint
	f.m.opts.Mint = func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
		if audience != custody.AudienceSealingKey {
			return mint(ctx, audience, binding)
		}
		n := f.calls.Add(1)
		if f.failing.Load() {
			return nil, errors.New("no document token")
		}
		if !waitTimer(ctx, 2*time.Second) {
			return nil, ctx.Err()
		}
		if slices.Contains(dropped, n) {
			if _, err := f.m.Keyring().Create(); err != nil {
				return nil, err
			}
		}
		if !waitTimer(ctx, droppedMintTime-2*time.Second) {
			return nil, ctx.Err()
		}
		return mint(ctx, audience, binding)
	}
	f.m.testLoopPass = func(loop string) {
		if loop == "tokens" && f.panicNext.Swap(false) {
			panic("the loop ends here")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.m.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	synctest.Wait()
	if _, err := f.m.Keyring().Create(); err != nil {
		t.Fatal(err)
	}
	f.m.wakeDoc()
	return f
}

// after lets d pass and checks how many document mints have begun by then, and
// whether a document is published.
func (f *droppedDocuments) after(d time.Duration, calls int32, published bool) {
	f.t.Helper()
	time.Sleep(d)
	synctest.Wait()
	if _, ok := f.m.SealingKey(); f.calls.Load() != calls || ok != published {
		f.t.Fatalf("%d document mints and published: %v, want %d and %v", f.calls.Load(), ok, calls, published)
	}
}

// Test 10: Token schedule:
// - peer token every 30 minutes;
// - peer before document when both are due;
// - backoff 5 seconds to one minute per token;
// - no two mints at once.
func TestTokenSchedule(t *testing.T) {
	t.Run("peer every 30m, peer before doc when both due, no two mints at once", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			launcher.mintDelay = 2 * time.Second // slow mint to exercise concurrency exclusion
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
			defer node.stop()

			// Startup mint takes 2s (peer mint #1 starts at t=0, ends at t=2s, next peer due at t=30m).
			time.Sleep(3 * time.Second)
			synctest.Wait()

			// Create epoch at t=3s so doc mint #1 starts at t=3s (next doc refresh due at t=30m03s).
			if _, err := node.mgr.Keyring().Create(); err != nil {
				t.Fatalf("Create E1: %v", err)
			}
			node.mgr.wakeDoc()
			time.Sleep(3 * time.Second)
			synctest.Wait()

			// At t=29m55s, create E2 so document content changes (5m cooldown long elapsed!).
			// Actually wait until t=25m03s? Better: add E2 while doc mint is at t=25m, wait:
			// Even simpler: at t=29m50s, pause mintGate until t=30m10s so BOTH peer (due 30m00s)
			// and doc refresh (due 30m03s) are simultaneously overdue when mintGate opens!
			// Or: fail both for 1s? Wait: if we just trigger a doc content change at t=30m00s
			// exact, wait: pausing mintGate doesn't start a mint until 30m00s; let's just check
			// t=30m00s: at t=30m00s peer is due -> takes 2s (30m00s..30m02s); at t=30m03s doc is due.
			// To guarantee BOTH are due at the EXACT SAME instant in tokensLoop:
			// At t=25m00s, create E2 -> doc mints at t=25m00s..25m02s (lastMintEnd = 25m02s,
			// so 5m cooldown expires at 30m02s). Wait — if we create E2 at t=24m55s, doc mints
			// at 24m55s..24m57s (lastMintEnd = 24m57s, 5m cooldown expires at 29m57s).
			// Then if we create E3 at t=29m59s (1s before 30m00s) without waking doc, at t=30m00s
			// BOTH peer (30m00s) AND doc change (29m57s <= 30m00s) are due at the exact same tick!
			time.Sleep(24*time.Minute + 49*time.Second) // now at t=24m55s
			synctest.Wait()
			if _, err := node.mgr.Keyring().Create(); err != nil {
				t.Fatalf("Create E2: %v", err)
			}
			node.mgr.wakeDoc()
			time.Sleep(5 * time.Second) // now at t=25m00s (doc finished at 24m57s, cooldown ends 29m57s)
			synctest.Wait()

			// Advance to t=29m59s and create E3 WITHOUT calling wakeDoc; next wake is peerNextDue at t=30m00s!
			time.Sleep(4*time.Minute + 59*time.Second) // now at t=29m59s
			synctest.Wait()
			if _, err := node.mgr.Keyring().Create(); err != nil {
				t.Fatalf("Create E3: %v", err)
			}

			// Advance to t=62m (covers both t=30m and t=60m peer refreshes).
			time.Sleep(32 * time.Minute)
			synctest.Wait()

			launcher.mu.Lock()
			mints := append([]mintRecord(nil), launcher.mints...)
			maxConc := launcher.maxConcurrentMint
			launcher.mu.Unlock()

			if maxConc != 1 {
				t.Fatalf("maxConcurrentMint = %d, want 1", maxConc)
			}

			// Find the pair of mints around t=30m: peer MUST precede document.
			var peerMints []mintRecord
			var around30 []mintRecord
			t0 := mints[0].at.Add(-2 * time.Second) // startup began 2s before mint[0] finished
			for _, m := range mints {
				if m.audience == custody.AudiencePeer {
					peerMints = append(peerMints, m)
				}
				if d := m.at.Sub(t0); d >= 29*time.Minute+58*time.Second && d <= 30*time.Minute+15*time.Second {
					around30 = append(around30, m)
				}
			}
			if len(peerMints) < 3 {
				t.Fatalf("expected at least 3 peer mints in 62m (0m, 30m, 60m), got %d", len(peerMints))
			}
			for i := 1; i < 3; i++ {
				delta := peerMints[i].at.Sub(peerMints[i-1].at)
				if delta < 29*time.Minute+55*time.Second || delta > 30*time.Minute+5*time.Second {
					t.Fatalf("peer mint interval %d = %v, want ~30m", i, delta)
				}
			}
			if len(around30) < 2 {
				t.Fatalf("expected both peer and doc mint around t=30m, got %+v", around30)
			}
			if around30[0].audience != custody.AudiencePeer || around30[1].audience != custody.AudienceSealingKey {
				t.Fatalf("when both due at 30m: got order [%s, %s], want [peer, sealing-key]",
					around30[0].audience, around30[1].audience)
			}
		})
	})

	t.Run("independent backoff 5s doubling to 1m per token", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
			defer node.stop()
			synctest.Wait()

			// Fail ONLY document mints first, create an epoch, and observe doc backoff:
			// attempts at 0s, +5s, +15s (+10s), +35s (+20s), +75s (+40s), +135s (+60s), +195s (+60s).
			launcher.mu.Lock()
			launcher.failDocMint = true
			launcher.mu.Unlock()

			if _, err := node.mgr.Keyring().Create(); err != nil {
				t.Fatalf("Create: %v", err)
			}
			node.mgr.wakeDoc()
			time.Sleep(200 * time.Second)
			synctest.Wait()

			launcher.mu.Lock()
			var docFails []time.Time
			for _, m := range launcher.mints {
				if m.audience == custody.AudienceSealingKey && m.err != nil {
					docFails = append(docFails, m.at)
				}
			}
			launcher.failDocMint = false
			launcher.mu.Unlock()

			wantDeltas := []time.Duration{
				5 * time.Second,
				10 * time.Second,
				20 * time.Second,
				40 * time.Second,
				60 * time.Second,
				60 * time.Second,
			}
			if len(docFails) < len(wantDeltas)+1 {
				t.Fatalf("expected at least %d doc mint failure attempts, got %d", len(wantDeltas)+1, len(docFails))
			}
			for i, want := range wantDeltas {
				got := docFails[i+1].Sub(docFails[i])
				if got != want {
					t.Fatalf("doc backoff step %d = %v, want %v", i, got, want)
				}
			}

			// Now recover doc mint, advance to 29m55s, and fail ONLY peer mints to check peer backoff independently!
			time.Sleep(26*time.Minute + 35*time.Second)
			synctest.Wait()
			launcher.mu.Lock()
			launcher.failPeerMint = true
			launcher.mu.Unlock()

			time.Sleep(205 * time.Second)
			synctest.Wait()

			launcher.mu.Lock()
			var peerFails []time.Time
			for _, m := range launcher.mints {
				if m.audience == custody.AudiencePeer && m.err != nil {
					peerFails = append(peerFails, m.at)
				}
			}
			launcher.mu.Unlock()

			if len(peerFails) < len(wantDeltas)+1 {
				t.Fatalf("expected at least %d peer mint failure attempts, got %d", len(wantDeltas)+1, len(peerFails))
			}
			for i, want := range wantDeltas {
				got := peerFails[i+1].Sub(peerFails[i])
				if got != want {
					t.Fatalf("peer backoff step %d = %v, want %v", i, got, want)
				}
			}
		})
	})

	t.Run("startup retries Mint and SelfClaims with backoff", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			launcher.selfClaimsFailRemain = 2 // fail SelfClaims twice -> 5s then 10s backoff
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "n1", digest, "us-central1-a", nil)
			defer node.stop()

			// After 10s (only 5s elapsed since 1st fail, 2nd fail at 5s waits 10s until 15s): not started yet.
			time.Sleep(10 * time.Second)
			synctest.Wait()
			if node.mgr.Keyring() != nil {
				t.Fatal("manager started before SelfClaims backoff completed")
			}

			// At 16s: 3rd attempt succeeds and custody.started is logged.
			time.Sleep(6 * time.Second)
			synctest.Wait()
			if node.mgr.Keyring() == nil {
				t.Fatalf("manager did not start after SelfClaims recovered; logs=%v", node.logs.snapshot())
			}
			if !node.logs.contains("custody.started ") {
				t.Fatalf("expected custody.started log; logs=%v", node.logs.snapshot())
			}
		})
	})

	t.Run("startup logs custody.NewListState failure as op=new_list_state", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			// Return an ill-formed digest on the first SelfClaims call so
			// custody.NewListState fails while SelfClaims itself succeeds.
			badOnce := atomic.Bool{}
			badOnce.Store(true)
			selfClaims := func(token []byte) (string, string, string, error) {
				d, z, id, err := launcher.SelfClaims(token)
				if err != nil {
					return "", "", "", err
				}
				if badOnce.Swap(false) {
					return "not-a-valid-digest", z, id, nil
				}
				return d, z, id, nil
			}

			logs := &testLog{}
			mgr, err := New(Options{
				Store:      store,
				Mint:       launcher.mintFor(digest, "us-central1-a", "vm-bad-liststate"),
				SelfClaims: selfClaims,
				Tokens:     launcher,
				Lists:      lists,
				FetchLists: lists.FetchLists,
				Now:        time.Now,
				Rand:       newTestRand("bad-liststate"),
				Logf:       logs.Logf,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				mgr.Run(ctx)
			}()
			defer func() {
				cancel()
				<-done
			}()

			// First attempt fails NewListState and sleeps 5s backoff; at 6s it starts cleanly.
			time.Sleep(6 * time.Second)
			synctest.Wait()

			if mgr.Keyring() == nil {
				t.Fatalf("manager did not start after NewListState retry; logs=%v", logs.snapshot())
			}
			if !logs.contains("custody.error op=new_list_state") {
				t.Fatalf("expected custody.error op=new_list_state; logs=%v", logs.snapshot())
			}
			if logs.contains("custody.error op=self_claims") {
				t.Fatalf("unexpected op=self_claims for NewListState failure; logs=%v", logs.snapshot())
			}
		})
	})
}

// Test 11: Shutdown: Run returns promptly after ctx ends, with every goroutine
// gone (synctest checks this automatically), from every waiting state; nothing
// is written after ctx ended.
func TestShutdownFromEveryWaitingStateAndNoWritesAfterCancel(t *testing.T) {
	t.Run("during startup mint failure backoff", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			var forbid atomic.Bool
			store.forbidWritesAt = &forbid
			launcher := newTestLauncher()
			launcher.failPeerMint = true
			lists := newTestListPublisher()

			node := startNode(t, context.Background(), store, launcher, lists, "s1", testDigest("v1"), "us-central1-a", nil)
			time.Sleep(2 * time.Second)
			synctest.Wait()

			forbid.Store(true)
			start := time.Now()
			node.stop()
			if time.Since(start) != 0 {
				t.Fatalf("shutdown during startup backoff took %v, want 0", time.Since(start))
			}
			if store.writeAfterStop != 0 {
				t.Fatalf("writes after cancel = %d, want 0", store.writeAfterStop)
			}
		})
	})

	t.Run("during blocked startup Mint call", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			launcher.mintGate = make(chan struct{})
			lists := newTestListPublisher()

			node := startNode(t, context.Background(), store, launcher, lists, "s2", testDigest("v1"), "us-central1-a", nil)
			synctest.Wait()

			start := time.Now()
			node.stop()
			if time.Since(start) != 0 {
				t.Fatalf("shutdown during blocked Mint took %v, want 0", time.Since(start))
			}
		})
	})

	t.Run("during active steady and cold loops with pending requests", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			var forbid atomic.Bool
			store.forbidWritesAt = &forbid
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "s3", digest, "us-central1-a", nil)
			// Advance 95s so 3 requests are active, response polling is running, all 6 loops active.
			time.Sleep(95 * time.Second)
			synctest.Wait()

			forbid.Store(true)
			start := time.Now()
			node.stop()
			if time.Since(start) != 0 {
				t.Fatalf("shutdown during active loops took %v, want 0", time.Since(start))
			}
			if store.writeAfterStop != 0 {
				t.Fatalf("writes after cancel = %d, want 0", store.writeAfterStop)
			}
		})
	})

	t.Run("during panic restart delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			store.panicOnceOnOp = "list"
			var forbid atomic.Bool
			store.forbidWritesAt = &forbid
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("v1")
			lists.publish(digest)

			node := startNode(t, context.Background(), store, launcher, lists, "s4", digest, "us-central1-a", nil)
			// Advance 5s so the panicked loop is sleeping in its 1-minute restart timer.
			time.Sleep(5 * time.Second)
			synctest.Wait()

			forbid.Store(true)
			start := time.Now()
			node.stop()
			if time.Since(start) != 0 {
				t.Fatalf("shutdown during panic restart delay took %v, want 0", time.Since(start))
			}
			if store.writeAfterStop != 0 {
				t.Fatalf("writes after cancel = %d, want 0", store.writeAfterStop)
			}
		})
	})
}

// Test 12: A panic in a loop (test store panics once) is logged and the loop
// restarts after a minute and keeps working.
func TestLoopPanicIsLoggedAndLoopContinues(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		store.panicOnceOnOp = "list"
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("v1")
		lists.publish(digest)

		donor := startNode(t, context.Background(), store, launcher, lists, "donor", digest, "us-central1-a", nil)
		defer donor.stop()
		synctest.Wait()

		rec, err := donor.mgr.Keyring().Create()
		if err != nil {
			t.Fatalf("donor Create: %v", err)
		}

		// Panic occurred on the first Store.List call; verify it was logged safely
		// without leaking the panic text.
		if !donor.logs.contains("custody.error op=loop_panic ") {
			t.Fatalf("expected loop_panic error log; logs=%v", donor.logs.snapshot())
		}
		for _, line := range donor.logs.snapshot() {
			if strings.Contains(line, "test store panic") {
				t.Fatalf("panic payload leaked into log line: %s", line)
			}
		}

		// Start a joiner and advance 90s (past the 1-minute panic restart delay):
		// donor's restarted requests_in loop answers joiner and joiner gets the epoch.
		joiner := startNode(t, context.Background(), store, launcher, lists, "joiner", digest, "us-east1-a", nil)
		defer joiner.stop()

		time.Sleep(90 * time.Second)
		synctest.Wait()

		if !joiner.mgr.Keyring().Has(rec.EpochID) {
			t.Fatalf("joiner did not receive epoch %s after donor loop restarted from panic", rec.EpochID)
		}
	})
}
