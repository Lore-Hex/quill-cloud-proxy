package manager

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func buildPeerAnswerForRequest(t *testing.T, launcher *testLauncher, lists *testListPublisher, request []byte) (custody.EpochRecord, []byte) {
	t.Helper()
	r := newTestRand("peer-answer")
	id, err := custody.NewIdentity(r)
	if err != nil {
		t.Fatal(err)
	}
	ls, err := custody.NewListState(testDigest("v1"), lists, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	pair := lists.buildPair(time.Now().Unix(), testDigest("v1"))
	if _, err := ls.Offer(context.Background(), pair.Document, pair.Bundle); err != nil {
		t.Fatal(err)
	}
	kr, err := custody.NewKeyring(custody.KeyringOptions{
		Now:        time.Now,
		Rand:       r,
		SelfDigest: testDigest("v1"),
		SelfZone:   "us-east1-a",
		Lists:      ls,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := kr.Create()
	if err != nil {
		t.Fatal(err)
	}
	ho, err := custody.NewHandoff(custody.HandoffOptions{
		Identity: id,
		Keyring:  kr,
		Lists:    ls,
		Tokens:   launcher,
		Now:      time.Now,
		Rand:     r,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := launcher.mintFor(testDigest("v1"), "us-east1-a", "peer")(context.Background(), custody.AudiencePeer, id.Binding())
	if err != nil {
		t.Fatal(err)
	}
	ans, _, err := ho.Answer(context.Background(), request, tok)
	if err != nil {
		t.Fatal(err)
	}
	return rec, ans
}

// F01: Failed request writes do not retain unbounded entries in ownReqs.
func TestFailedCreateOwnRequestMemoryBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		s.failCreateReq = true
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "failed", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()

		time.Sleep(70 * time.Minute)
		synctest.Wait()

		n.mgr.ownReqMu.RLock()
		count := len(n.mgr.ownReqs)
		old := 0
		for _, at := range n.mgr.ownReqs {
			if time.Since(at) > 10*time.Minute {
				old++
			}
		}
		n.mgr.ownReqMu.RUnlock()
		if count > 0 || old > 0 {
			t.Errorf("retained %d names (%d older than 10 minutes) with no successful request writes", count, old)
		}
	})
}

// F01: ownReqs caps at 64 entries (evicting oldest first) and prunes by 10-minute age on every pass.
func TestOwnRequestMapCap64AndLoopAgePrune(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "owncap", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}

		base := time.Now()
		for i := 0; i < 80; i++ {
			n.mgr.recordOwnRequest(fmt.Sprintf("%sown-%03d.json", prefixRequests, i), base.Add(time.Duration(i)*time.Millisecond))
		}
		n.mgr.ownReqMu.RLock()
		gotLen := len(n.mgr.ownReqs)
		_, hasOldest := n.mgr.ownReqs[prefixRequests+"own-000.json"]
		_, hasNewest := n.mgr.ownReqs[prefixRequests+"own-079.json"]
		n.mgr.ownReqMu.RUnlock()
		if gotLen != 64 {
			t.Fatalf("ownReqs size = %d, want 64", gotLen)
		}
		if hasOldest {
			t.Fatal("oldest entry own-000 was not evicted when ownReqs exceeded 64")
		}
		if !hasNewest {
			t.Fatal("newest entry own-079 missing from ownReqs")
		}

		// Advance 11 minutes (past 10m age cutoff) and wake requestsOutLoop with
		// AskPeers while store fails creates so no retirement runs; loop pass must prune ownReqs.
		s.mu.Lock()
		s.failCreateReq = true
		s.mu.Unlock()
		time.Sleep(11 * time.Minute)
		n.mgr.AskPeers()
		synctest.Wait()

		n.mgr.ownReqMu.RLock()
		afterLen := len(n.mgr.ownReqs)
		n.mgr.ownReqMu.RUnlock()
		if afterLen != 0 {
			t.Fatalf("ownReqs retained %d entries older than 10 minutes after loop pass", afterLen)
		}
	})
}

// F02: A panic during startup never escapes Run; it is logged safely and retried.
func TestStartupPanicRecovered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		logs := &testLog{}
		var attempts atomic.Int32
		mintFn := l.mintFor(testDigest("v1"), "us-central1-a", "vm-startup-panic")
		m, err := New(Options{
			Store: newMemStore(),
			Mint: func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
				if attempts.Add(1) <= 2 {
					panic("sensitive-startup-panic-text")
				}
				return mintFn(ctx, audience, binding)
			},
			SelfClaims: l.SelfClaims,
			Tokens:     l,
			Lists:      ls,
			FetchLists: ls.FetchLists,
			Now:        time.Now,
			Rand:       newTestRand("startup-panic"),
			Logf:       logs.Logf,
		})
		if err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		var escaped any
		go func() {
			defer close(done)
			defer func() {
				escaped = recover()
			}()
			m.Run(ctx)
		}()

		// First panic at t=0s (backoff 5s), second panic at t=5s (backoff 10s),
		// third attempt succeeds at t=15s.
		time.Sleep(16 * time.Second)
		synctest.Wait()

		cancel()
		<-done

		if escaped != nil {
			t.Fatalf("startup panic escaped Run: %v", escaped)
		}
		if m.Keyring() == nil {
			t.Fatalf("manager did not recover and start after startup panics; logs=%v", logs.snapshot())
		}
		if got := logs.countPrefix("custody.error op=start_panic"); got != 2 {
			t.Fatalf("start_panic count = %d, want 2; logs=%v", got, logs.snapshot())
		}
		for _, line := range logs.snapshot() {
			if strings.Contains(line, "sensitive-startup-panic-text") {
				t.Fatalf("panic value leaked into log line: %s", line)
			}
		}
	})
}

type panicOnceTokenVerifier struct {
	inner    custody.TokenVerifier
	panicked atomic.Bool
}

func (v *panicOnceTokenVerifier) VerifyToken(ctx context.Context, token []byte, audience string) (custody.PeerEvidence, error) {
	if !v.panicked.Swap(true) {
		panic("warmup-verify-panic")
	}
	return v.inner.VerifyToken(ctx, token, audience)
}

// F02: Warm-up verification panic is recovered without exposing Keyring early,
// and a panicking Logf never takes down startup or any loop.
func TestStartupWarmupPanicAndPanickingLogger(t *testing.T) {
	t.Run("warm-up verification panic retries cleanly", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			logs := &testLog{}
			m, err := New(Options{
				Store:      newMemStore(),
				Mint:       l.mintFor(testDigest("v1"), "us-central1-a", "vm-warmup"),
				SelfClaims: l.SelfClaims,
				Tokens:     &panicOnceTokenVerifier{inner: l},
				Lists:      ls,
				FetchLists: ls.FetchLists,
				Now:        time.Now,
				Rand:       newTestRand("warmup-panic"),
				Logf:       logs.Logf,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			var escaped any
			go func() {
				defer close(done)
				defer func() { escaped = recover() }()
				m.Run(ctx)
			}()

			// At 2s (during 5s backoff after warm-up panic): keyring must still be nil.
			time.Sleep(2 * time.Second)
			synctest.Wait()
			if m.Keyring() != nil {
				t.Fatal("Keyring exposed despite warm-up verification panic")
			}

			// At 6s (past 5s backoff): second attempt succeeds cleanly.
			time.Sleep(4 * time.Second)
			synctest.Wait()
			if m.Keyring() == nil {
				t.Fatalf("manager did not start after warm-up retry; logs=%v", logs.snapshot())
			}

			cancel()
			<-done
			if escaped != nil {
				t.Fatalf("warm-up panic escaped Run: %v", escaped)
			}
			if !logs.contains("custody.error op=start_panic") {
				t.Fatalf("expected start_panic log; logs=%v", logs.snapshot())
			}
			for _, line := range logs.snapshot() {
				if strings.Contains(line, "warmup-verify-panic") {
					t.Fatalf("panic value leaked into log: %s", line)
				}
			}
		})
	})

	t.Run("panicking Logf cannot crash startup or loops", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newMemStore()
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			var logCalls atomic.Int32
			m, err := New(Options{
				Store:      s,
				Mint:       l.mintFor(testDigest("v1"), "us-central1-a", "vm-badlog"),
				SelfClaims: l.SelfClaims,
				Tokens:     l,
				Lists:      ls,
				FetchLists: ls.FetchLists,
				Now:        time.Now,
				Rand:       newTestRand("badlog"),
				Logf: func(format string, args ...any) {
					logCalls.Add(1)
					panic("logger broke")
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			var escaped any
			go func() {
				defer close(done)
				defer func() { escaped = recover() }()
				m.Run(ctx)
			}()

			time.Sleep(2 * time.Minute)
			synctest.Wait()
			if m.Keyring() == nil {
				t.Fatal("manager failed to start when Logf panicked")
			}
			if _, err := m.Keyring().Create(); err != nil {
				t.Fatalf("Create: %v", err)
			}
			m.wakeDoc()
			synctest.Wait()
			if _, ok := m.SealingKey(); !ok {
				t.Fatal("SealingKey not published when Logf panicked")
			}
			if logCalls.Load() == 0 {
				t.Fatal("expected Logf to have been invoked")
			}

			cancel()
			<-done
			if escaped != nil {
				t.Fatalf("panicking Logf escaped Run: %v", escaped)
			}
		})
	})
}

// F04: Token and list verifications are bounded by the 30-second attempt deadline.
func TestVerificationAttemptDeadline(t *testing.T) {
	for _, kind := range []string{"token", "list"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				done := make(chan error, 1)
				l := newTestLauncher()
				ls := newTestListPublisher()
				start := time.Now()
				var elapsed time.Duration
				if kind == "token" {
					l.verifyGate = make(chan struct{})
					go func() {
						_, err := newSerializedTokens(l).VerifyToken(ctx, nil, custody.AudiencePeer)
						elapsed = time.Since(start)
						done <- err
					}()
				} else {
					ls.verifyGate = make(chan struct{})
					go func() {
						_, err := newSerializedLists(ls).VerifyCustodyList(ctx, nil, nil)
						elapsed = time.Since(start)
						done <- err
					}()
				}
				time.Sleep(10 * time.Minute)
				synctest.Wait()
				select {
				case err := <-done:
					if err == nil {
						t.Fatal("verification returned nil error, want deadline error")
					}
					if elapsed != 30*time.Second {
						t.Fatalf("verification deadline elapsed = %v, want 30s", elapsed)
					}
				default:
					t.Error("verification still blocked after 10 minutes")
					cancel()
					<-done
				}
			})
		})
	}
}

// F04: The 30-second verification attempt deadline covers both semaphore wait and call.
func TestVerificationDeadlineCoversWaitPlusCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newTestLauncher()
		l.verifyDelay = 20 * time.Second
		l.verifyEnteredCh = make(chan struct{}, 4)
		wrapped := newSerializedTokens(l)
		tok, err := l.mintFor(testDigest("v1"), "us-central1-a", "vm-1")(context.Background(), custody.AudiencePeer, [32]byte{1})
		if err != nil {
			t.Fatal(err)
		}

		// Caller 1 enters the lane first and holds it for 20s before succeeding.
		done1 := make(chan error, 1)
		go func() {
			_, err := wrapped.VerifyToken(context.Background(), tok, custody.AudiencePeer)
			done1 <- err
		}()
		<-l.verifyEnteredCh

		// Caller 2 starts immediately after caller 1 entered, waits 20s for the
		// lane, then only has 10s left of its 30s total attempt budget, so its
		// 20s inner call times out at 30s.
		start2 := time.Now()
		var elapsed2 time.Duration
		done2 := make(chan error, 1)
		go func() {
			_, err := wrapped.VerifyToken(context.Background(), tok, custody.AudiencePeer)
			elapsed2 = time.Since(start2)
			done2 <- err
		}()

		time.Sleep(35 * time.Second)
		synctest.Wait()

		if err := <-done1; err != nil {
			t.Fatalf("first verify failed: %v", err)
		}
		if err := <-done2; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("second verify err = %v, want DeadlineExceeded", err)
		}
		if elapsed2 != 30*time.Second {
			t.Fatalf("second verify total wait+call elapsed = %v, want 30s", elapsed2)
		}
	})
}

// F03: Published answer is withdrawn at 55 minutes even while a slow mint is in flight.
func TestWithdrawalDuringSlowMint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "withdraw", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		n.mgr.wakeDoc()
		synctest.Wait()
		body, ok := n.mgr.SealingKey()
		if !ok {
			t.Fatal("setup: SealingKey not published")
		}
		env := verifySealingKeyEnvelope(t, l, []byte(body))

		l.mu.Lock()
		l.failDocMint = true
		l.mu.Unlock()
		time.Sleep(time.Until(env.Evidence.IssuedAt.Add(54*time.Minute + 10*time.Second)))
		synctest.Wait()

		l.mu.Lock()
		l.mintDelay = 80 * time.Second
		l.mu.Unlock()
		time.Sleep(time.Until(env.Evidence.IssuedAt.Add(55*time.Minute + time.Second)))
		synctest.Wait()

		if _, ok := n.mgr.SealingKey(); ok {
			t.Error("answer remains served at token age 55m01s while mint is in flight")
		}
	})
}

// F03: Published answer is cleared as soon as Run returns.
func TestWithdrawalOnShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "stop", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		n.mgr.wakeDoc()
		synctest.Wait()
		if _, ok := n.mgr.SealingKey(); !ok {
			t.Fatal("setup: SealingKey not published")
		}

		n.stop()
		if _, ok := n.mgr.SealingKey(); ok {
			t.Error("answer still served immediately after Run returned")
		}
		time.Sleep(time.Hour)
		if _, ok := n.mgr.SealingKey(); ok {
			t.Error("answer still served one hour after Run returned")
		}
	})
}

// F03/R01: A completed document mint whose content changed while in flight is
// dropped without installing, keeps the previous published answer (or none) at
// the exact instant of completion, and, with the repeat already used, waits out
// the five-minute launcher budget before starting the next document mint.
func TestCompletedMintRecheckedAndDroppedWhenStale(t *testing.T) {
	t.Run("no prior published answer", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newMemStore()
			l := newTestLauncher()
			ls := newTestListPublisher()
			digest := testDigest("v1")
			ls.publish(digest)

			firstMintStarted := make(chan struct{}, 1)
			firstMintGate := make(chan struct{})
			var docCalls atomic.Int32
			mintBase := l.mintFor(digest, "us-central1-a", "vm-recheck")

			logs := &testLog{}
			mgr, err := New(Options{
				Store: s,
				Mint: func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
					if audience == custody.AudienceSealingKey && docCalls.Add(1) == 1 {
						select {
						case firstMintStarted <- struct{}{}:
						default:
						}
						select {
						case <-firstMintGate:
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					}
					return mintBase(ctx, audience, binding)
				},
				SelfClaims: l.SelfClaims,
				Tokens:     l,
				Lists:      ls,
				FetchLists: ls.FetchLists,
				Now:        time.Now,
				Rand:       newTestRand("recheck"),
				Logf:       logs.Logf,
			})
			if err != nil {
				t.Fatal(err)
			}
			mgr.tokensState.docRepeated = true // the repeat that does not count was used before
			// Compile-time check for F10: SealingKey returns (string, bool).
			var _ func() (string, bool) = mgr.SealingKey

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

			e1, err := mgr.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}
			mgr.wakeDoc()
			<-firstMintStarted
			synctest.Wait()

			// While mint #1 (for E1 alone) is in flight, create E2 so document content changes.
			e2, err := mgr.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}

			// Release mint #1: its stale result must be dropped immediately without
			// storing it even briefly, and no second mint may start yet.
			close(firstMintGate)
			synctest.Wait()

			if _, ok := mgr.SealingKey(); ok {
				t.Fatal("stale document answer was installed at mint completion")
			}
			if got := docCalls.Load(); got != 1 {
				t.Fatalf("docCalls at completion = %d, want 1 (no immediate re-mint)", got)
			}

			// One second before the 5-minute budget elapses: still no second mint.
			time.Sleep(4*time.Minute + 59*time.Second)
			synctest.Wait()
			if got := docCalls.Load(); got != 1 {
				t.Fatalf("docCalls at 4m59s = %d, want 1", got)
			}
			if _, ok := mgr.SealingKey(); ok {
				t.Fatal("SealingKey appeared before 5-minute budget elapsed")
			}

			// At exactly 5 minutes after mint #1 ended: second mint runs and publishes E1+E2.
			time.Sleep(time.Second)
			synctest.Wait()
			if got := docCalls.Load(); got != 2 {
				t.Fatalf("docCalls at 5m00s = %d, want 2", got)
			}
			body, ok := mgr.SealingKey()
			if !ok {
				t.Fatal("SealingKey missing after 5-minute budget elapsed")
			}
			env := verifySealingKeyEnvelope(t, l, []byte(body))
			_, pending, _ := documentEpochIDs(t, env.Document)
			if !slices.Contains(pending, e1.EpochID.String()) || !slices.Contains(pending, e2.EpochID.String()) {
				t.Fatalf("served document pending = %v, want both %s and %s", pending, e1.EpochID, e2.EpochID)
			}
		})
	})

	t.Run("preserves prior published answer while waiting out five minutes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := newMemStore()
			l := newTestLauncher()
			ls := newTestListPublisher()
			digest := testDigest("v1")
			ls.publish(digest)

			secondMintStarted := make(chan struct{}, 1)
			secondMintGate := make(chan struct{})
			var docCalls atomic.Int32
			mintBase := l.mintFor(digest, "us-central1-a", "vm-recheck-prior")

			logs := &testLog{}
			mgr, err := New(Options{
				Store: s,
				Mint: func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
					if audience == custody.AudienceSealingKey && docCalls.Add(1) == 2 {
						select {
						case secondMintStarted <- struct{}{}:
						default:
						}
						select {
						case <-secondMintGate:
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					}
					return mintBase(ctx, audience, binding)
				},
				SelfClaims: l.SelfClaims,
				Tokens:     l,
				Lists:      ls,
				FetchLists: ls.FetchLists,
				Now:        time.Now,
				Rand:       newTestRand("recheck-prior"),
				Logf:       logs.Logf,
			})
			if err != nil {
				t.Fatal(err)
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

			e1, err := mgr.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}
			mgr.wakeDoc()
			synctest.Wait()
			priorBody, ok := mgr.SealingKey()
			if !ok {
				t.Fatal("setup: prior SealingKey not published")
			}

			// Wait 5 minutes so a change mint is allowed, then create E2 to start mint #2.
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			e2, err := mgr.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}
			mgr.wakeDoc()
			<-secondMintStarted
			synctest.Wait()

			// While mint #2 (for E1+E2) is in flight, create E3 so mint #2 becomes stale.
			e3, err := mgr.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}
			close(secondMintGate)
			synctest.Wait()

			// At completion instant: prior answer stays published untouched, no mint #3 yet.
			gotBody, ok := mgr.SealingKey()
			if !ok || gotBody != priorBody {
				t.Fatal("published answer changed when stale mint completed; want exact prior answer")
			}
			if got := docCalls.Load(); got != 2 {
				t.Fatalf("docCalls at stale completion = %d, want 2", got)
			}

			time.Sleep(4*time.Minute + 59*time.Second)
			synctest.Wait()
			if got := docCalls.Load(); got != 2 {
				t.Fatalf("docCalls at 4m59s = %d, want 2", got)
			}
			if gotBody, ok := mgr.SealingKey(); !ok || gotBody != priorBody {
				t.Fatal("published answer changed before 5-minute budget elapsed")
			}

			time.Sleep(time.Second)
			synctest.Wait()
			if got := docCalls.Load(); got != 3 {
				t.Fatalf("docCalls at 5m00s = %d, want 3", got)
			}
			finalBody, ok := mgr.SealingKey()
			if !ok || finalBody == priorBody {
				t.Fatal("SealingKey was not updated at 5m00s after dropped mint")
			}
			env := verifySealingKeyEnvelope(t, l, []byte(finalBody))
			_, pending, _ := documentEpochIDs(t, env.Document)
			for _, id := range []custody.EpochID{e1.EpochID, e2.EpochID, e3.EpochID} {
				if !slices.Contains(pending, id.String()) {
					t.Fatalf("final document pending = %v, missing %s", pending, id)
				}
			}
		})
	})
}

// F03: A completed document mint straddling expiry of the last epoch is dropped
// rather than installed, leaving SealingKey empty.
func TestCompletedMintDroppedAfterLastEpochExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &virtualClock{}
		s := newMemStore()
		s.nowFn = v.Now
		l := newTestLauncher()
		l.nowFn = v.Now
		ls := newTestListPublisher()
		ls.nowFn = v.Now
		digest := testDigest("v1")
		ls.publish(digest)

		mintStarted := make(chan struct{}, 1)
		mintGate := make(chan struct{})
		var gateNextDoc atomic.Bool
		mintBase := l.mintFor(digest, "us-central1-a", "vm-straddle")
		logs := &testLog{}
		mgr, err := New(Options{
			Store: s,
			Mint: func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
				if audience == custody.AudienceSealingKey && gateNextDoc.Swap(false) {
					select {
					case mintStarted <- struct{}{}:
					default:
					}
					select {
					case <-mintGate:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				return mintBase(ctx, audience, binding)
			},
			SelfClaims: l.SelfClaims,
			Tokens:     l,
			Lists:      ls,
			FetchLists: ls.FetchLists,
			Now:        v.Now,
			Rand:       newTestRand("straddle"),
			Logf:       logs.Logf,
		})
		if err != nil {
			t.Fatal(err)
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

		rec, err := mgr.Keyring().Create()
		if err != nil {
			t.Fatal(err)
		}
		mgr.SetDraining(true)
		mgr.wakeDoc()
		synctest.Wait()

		// Jump to 5 seconds before open_not_after, gate the next doc mint, and wake.
		gateNextDoc.Store(true)
		v.Jump(time.Unix(rec.OpenNotAfter, 0).Sub(v.Now()) - 5*time.Second)
		mgr.wakeDoc()
		<-mintStarted
		synctest.Wait()

		// Cross open_not_after while the doc mint is in flight: pointer clears immediately.
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if _, ok := mgr.SealingKey(); ok {
			t.Fatal("SealingKey still served after last epoch expired during in-flight mint")
		}

		// Now let the pre-expiry mint finish: it MUST be dropped and SealingKey must stay empty.
		close(mintGate)
		synctest.Wait()
		if _, ok := mgr.SealingKey(); ok {
			t.Fatal("pre-expiry completed mint was installed after last epoch expired")
		}
	})
}

type swapOnReadStore struct {
	*memStore
}

func (s swapOnReadStore) Read(ctx context.Context, name string, gen int64, limit int64) ([]byte, error) {
	if strings.Contains(name, "/a-block-") {
		s.plant(name, []byte("{}"), time.Now(), 0)
	}
	return s.memStore.Read(ctx, name, gen, limit)
}

// F05: Failed response reads advance the response cursor instead of starving later answers.
func TestResponseReadFailureProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		inner := newMemStore()
		s := swapOnReadStore{inner}
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "progress", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		names := inner.namesWithPrefix(prefixRequests)
		obj, _ := inner.get(names[0])
		rec, ans := buildPeerAnswerForRequest(t, l, ls, obj.data)
		reqID := strings.TrimSuffix(strings.TrimPrefix(names[0], prefixRequests), ".json")
		prefix := prefixResponses + reqID + "/"
		for i := 0; i < 8; i++ {
			inner.plant(fmt.Sprintf("%sa-block-%02d", prefix, i), []byte("{}"), time.Now(), 0)
		}
		inner.plant(prefix+"z-valid", ans, time.Now(), 0)

		time.Sleep(119 * time.Second)
		synctest.Wait()
		if !n.mgr.Keyring().Has(rec.EpochID) {
			t.Error("valid ninth answer starved behind eight failing reads")
		}
	})
}

// F06: A genuine answer for a retired request placed under another active request's prefix is refused.
func TestResponseForRetiredRequestRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "late", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		names := s.namesWithPrefix(prefixRequests)
		obj, _ := s.get(names[0])
		rec, ans := buildPeerAnswerForRequest(t, l, ls, obj.data)

		time.Sleep(121 * time.Second)
		synctest.Wait()
		n.mgr.AskPeers()
		synctest.Wait()
		activeNames := s.namesWithPrefix(prefixRequests)
		if len(activeNames) == 0 {
			t.Fatal("setup: second request not published")
		}
		reqID := strings.TrimSuffix(strings.TrimPrefix(activeNames[0], prefixRequests), ".json")
		s.plant(prefixResponses+reqID+"/old-answer", ans, time.Now(), 0)

		time.Sleep(3 * time.Second)
		synctest.Wait()
		if n.mgr.Keyring().Has(rec.EpochID) {
			t.Error("accepted answer for retired request from different active request prefix")
		}

		// Summary line at the next minute must count wrong_request=1.
		time.Sleep(time.Minute)
		synctest.Wait()
		if !n.logs.contains("wrong_request=1") {
			t.Fatalf("expected wrong_request=1 refusal count; logs=%v", n.logs.snapshot())
		}
	})
}

// F06: Strict response request_id decoder rejects oversized, duplicate keys, unknown fields,
// trailing data, missing request_id, and non-objects.
func TestDecodeResponseRequestIDStrictness(t *testing.T) {
	valid := []byte(`{"v":1,"request_id":"00112233445566778899aabbccddeeff","created_at":1,"card":{},"enc":"","ciphertext":"","sig":""}`)
	id, err := decodeResponseRequestID(valid)
	if err != nil || id.String() != "00112233445566778899aabbccddeeff" {
		t.Fatalf("valid response decode failed: id=%s err=%v", id, err)
	}

	cases := []struct {
		name string
		data []byte
	}{
		{"oversized", bytes.Repeat([]byte(" "), int(maxResponseObjectBytes)+1)},
		{"duplicate key", []byte(`{"v":1,"request_id":"00112233445566778899aabbccddeeff","request_id":"00112233445566778899aabbccddeeff","created_at":1,"card":{},"enc":"","ciphertext":"","sig":""}`)},
		{"unknown field", []byte(`{"v":1,"request_id":"00112233445566778899aabbccddeeff","extra":1,"created_at":1,"card":{},"enc":"","ciphertext":"","sig":""}`)},
		{"trailing data", append(bytes.Clone(valid), []byte(" {}")...)},
		{"missing request_id", []byte(`{"v":1,"created_at":1,"card":{},"enc":"","ciphertext":"","sig":""}`)},
		{"non-object", []byte(`[]`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeResponseRequestID(tc.data); err == nil {
				t.Fatalf("decodeResponseRequestID(%s) succeeded, want error", tc.name)
			}
		})
	}
}

// F06: No response poll List is started at or after the 2-minute watch deadline.
func TestNoResponsePollAtOrAfterTwoMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "nowatch", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		names := s.namesWithPrefix(prefixRequests)
		if len(names) == 0 {
			t.Fatal("setup: no request published")
		}
		reqObj, _ := s.get(names[0])
		reqID := strings.TrimSuffix(strings.TrimPrefix(names[0], prefixRequests), ".json")
		respPrefix := prefixResponses + reqID + "/"
		expiresAt := reqObj.created.Add(2 * time.Minute)

		time.Sleep(125 * time.Second)
		synctest.Wait()

		s.mu.Lock()
		lists := append([]storeListEvent(nil), s.listCalls...)
		s.mu.Unlock()
		respPolls := 0
		for _, lc := range lists {
			if lc.prefix == respPrefix {
				respPolls++
				if !lc.at.Before(expiresAt) {
					t.Fatalf("polled responses at %v >= expiresAt %v", lc.at, expiresAt)
				}
			}
		}
		if respPolls == 0 {
			t.Fatal("expected response polls before 2-minute mark")
		}
	})
}

// F07: Retiring requests share the manager-wide 100/minute deletion cap.
func TestRetirementDeletesWithin100PerMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "deletes", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		plant := func() {
			for _, reqName := range s.namesWithPrefix(prefixRequests) {
				reqID := strings.TrimSuffix(strings.TrimPrefix(reqName, prefixRequests), ".json")
				for i := 0; i < 63; i++ {
					name := fmt.Sprintf("%s%s/%03d", prefixResponses, reqID, i)
					if _, exists := s.get(name); !exists {
						s.plant(name, []byte("{}"), time.Now(), 0)
					}
				}
			}
		}
		plant()
		time.Sleep(31 * time.Second)
		n.mgr.AskPeers()
		synctest.Wait()
		plant()

		time.Sleep(88 * time.Second)
		synctest.Wait()
		s.mu.Lock()
		s.deleteCalls = nil
		s.mu.Unlock()

		time.Sleep(34 * time.Second)
		synctest.Wait()
		s.mu.Lock()
		count := len(s.deleteCalls)
		s.mu.Unlock()
		if count > 100 {
			t.Errorf("%d deletes in 34 seconds, want <= 100", count)
		}
	})
}

type slowDeleteStore struct {
	*memStore
	delay time.Duration
}

func (s slowDeleteStore) Delete(ctx context.Context, name string, gen int64) error {
	if !waitTimer(ctx, s.delay) {
		return ctx.Err()
	}
	return s.memStore.Delete(ctx, name, gen)
}

// F07: Pending delete queue caps at 256 entries, and slow deletes never stall requestsOutLoop.
func TestDeleteQueueCap256AndSlowDeletesDoNotBlockOutgoingLoop(t *testing.T) {
	t.Run("queue caps at 256 entries", func(t *testing.T) {
		m, err := New(Options{
			Store:      newMemStore(),
			Mint:       newTestLauncher().mintFor(testDigest("v1"), "us-central1-a", "vm"),
			SelfClaims: newTestLauncher().SelfClaims,
			Tokens:     newTestLauncher(),
			Lists:      newTestListPublisher(),
			FetchLists: newTestListPublisher().FetchLists,
			Now:        time.Now,
			Rand:       newTestRand("qcap"),
			Logf:       (&testLog{}).Logf,
		})
		if err != nil {
			t.Fatal(err)
		}
		batch := make([]pendingDelete, 300)
		for i := range batch {
			batch[i] = pendingDelete{name: fmt.Sprintf("obj-%03d", i), generation: int64(i + 1), op: "delete_response"}
		}
		m.enqueueDeletes(batch)
		m.deleteMu.Lock()
		got := len(m.pendingDeletes)
		m.deleteMu.Unlock()
		if got != 256 {
			t.Fatalf("pendingDeletes length = %d, want 256", got)
		}
	})

	t.Run("slow deletes do not hold up outgoing loop", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inner := newMemStore()
			s := slowDeleteStore{memStore: inner, delay: 15 * time.Second}
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			n := startNode(t, context.Background(), s, l, ls, "slowdel", testDigest("v1"), "us-central1-a", nil)
			defer n.stop()
			synctest.Wait()

			if _, err := n.mgr.Keyring().Create(); err != nil {
				t.Fatal(err)
			}
			reqNames := inner.namesWithPrefix(prefixRequests)
			reqID := strings.TrimSuffix(strings.TrimPrefix(reqNames[0], prefixRequests), ".json")
			for i := 0; i < 20; i++ {
				inner.plant(fmt.Sprintf("%s%s/%03d", prefixResponses, reqID, i), []byte("{}"), time.Now(), 0)
			}

			// Retire at 2m00s: 21 deletes at 15s each would block requestsOutLoop for >5m
			// if done inline; AskPeers at 2m01s must publish immediately!
			time.Sleep(121 * time.Second)
			synctest.Wait()
			before := len(inner.namesWithPrefix(prefixRequests))
			n.mgr.AskPeers()
			time.Sleep(time.Second)
			synctest.Wait()
			after := len(inner.namesWithPrefix(prefixRequests))
			if after <= before {
				t.Fatalf("outgoing loop was blocked by slow retirement deletes: before=%d after=%d", before, after)
			}
		})
	})
}

// F05: 449 dense readable invalid responses followed by a valid answer are reached within 2 minutes.
func TestResponseDenseReadBudgetProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "fits", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		if _, err := n.mgr.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		names := s.namesWithPrefix(prefixRequests)
		obj, _ := s.get(names[0])
		rec, ans := buildPeerAnswerForRequest(t, l, ls, obj.data)
		reqID := strings.TrimSuffix(strings.TrimPrefix(names[0], prefixRequests), ".json")
		prefix := prefixResponses + reqID + "/"
		for i := 0; i < 449; i++ {
			s.plant(fmt.Sprintf("%sa-%03d", prefix, i), []byte("{}"), time.Now(), 0)
		}
		s.plant(prefix+"z-valid", ans, time.Now(), 0)

		time.Sleep(121 * time.Second)
		synctest.Wait()
		if !n.mgr.Keyring().Has(rec.EpochID) {
			t.Error("450 readable answers fit within 2-minute window but valid last answer was missed")
		}
	})
}

// F03: Published answer is withdrawn at the exact open_not_after deadline of the last epoch.
func TestLastEpochExpiryImmediateWithdrawal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := &virtualClock{}
		s := newMemStore()
		s.nowFn = v.Now
		l := newTestLauncher()
		l.nowFn = v.Now
		ls := newTestListPublisher()
		ls.nowFn = v.Now
		ls.publish(testDigest("v1"))
		n := startNodeWithClock(t, context.Background(), s, l, ls, v.Now, "expiry", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		rec, err := n.mgr.Keyring().Create()
		if err != nil {
			t.Fatal(err)
		}
		n.mgr.SetDraining(true)
		n.mgr.wakeDoc()
		synctest.Wait()

		v.Jump(time.Unix(rec.OpenNotAfter, 0).Sub(v.Now()) - 32*time.Second)
		n.mgr.wakeDoc()
		synctest.Wait()

		time.Sleep(33 * time.Second)
		synctest.Wait()
		if n.mgr.Keyring().Has(rec.EpochID) {
			t.Fatal("setup: epoch is still live")
		}
		if _, ok := n.mgr.SealingKey(); ok {
			t.Error("answer served one second after last epoch expired")
		}
	})
}

type cancelOnLockStore struct {
	*memStore
	mu     sync.Mutex
	cancel context.CancelFunc
}

func (s *cancelOnLockStore) Create(ctx context.Context, name string, b []byte) (int64, error) {
	gen, err := s.memStore.Create(ctx, name, b)
	if name == lockCreateObject && err == nil {
		s.mu.Lock()
		c := s.cancel
		s.mu.Unlock()
		if c != nil {
			c()
		}
	}
	return gen, err
}

// F08: Canceling Run's context during a successful lock Create prevents epoch creation.
func TestCancellationDuringLockSuccessCreatesNoEpoch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		s := &cancelOnLockStore{memStore: newMemStore(), cancel: cancel}
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, ctx, s, l, ls, "cancel-lock", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()

		time.Sleep(6 * time.Minute)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("setup: context was not canceled")
		}
		if len(n.mgr.Keyring().Public()) != 0 {
			t.Error("created epoch after lock store call canceled Run context")
		}
	})
}

// F09: Merge capacity refusals are aggregated once a minute instead of logged per response.
func TestMergeCapacityRefusalRateLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "capacity-rate", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		for i := 0; i < 256; i++ {
			if _, err := n.mgr.Keyring().Create(); err != nil {
				t.Fatal(err)
			}
		}
		names := s.namesWithPrefix(prefixRequests)
		obj, _ := s.get(names[0])
		_, ans := buildPeerAnswerForRequest(t, l, ls, obj.data)
		reqID := strings.TrimSuffix(strings.TrimPrefix(names[0], prefixRequests), ".json")
		prefix := prefixResponses + reqID + "/"
		for i := 0; i < 10; i++ {
			s.plant(fmt.Sprintf("%sa-%02d", prefix, i), ans, time.Now(), 0)
		}

		time.Sleep(5 * time.Second)
		synctest.Wait()
		if count := n.logs.countPrefix("custody.capacity op=merge"); count > 1 {
			t.Errorf("%d capacity refusal lines in five seconds for copies of one response", count)
		}

		time.Sleep(60 * time.Second)
		synctest.Wait()
		if count := n.logs.countPrefix("custody.capacity op=merge"); count != 1 {
			t.Fatalf("expected 1 aggregated capacity line at 1m, got %d; logs=%v", count, n.logs.snapshot())
		}
		if !n.logs.contains("custody.capacity op=merge count=10") {
			t.Fatalf("expected count=10 on aggregated capacity line; logs=%v", n.logs.snapshot())
		}
	})
}

// F09: Epoch conflicts across replayed responses produce one custody.epoch_conflict
// summary line per minute with total count and at most 3 sample epoch ids.
func TestEpochConflictSummaryAndSampleCap3(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		digest := testDigest("v1")
		pair := ls.publish(digest)

		n := startNode(t, context.Background(), s, l, ls, "conflicts", digest, "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		var heldIDs []custody.EpochID
		for i := 0; i < 5; i++ {
			rec, err := n.mgr.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}
			heldIDs = append(heldIDs, rec.EpochID)
		}

		beforeReqs := s.namesWithPrefix(prefixRequests)
		n.mgr.AskPeers()
		synctest.Wait()
		var reqName string
		for _, name := range s.namesWithPrefix(prefixRequests) {
			if !slices.Contains(beforeReqs, name) {
				reqName = name
				break
			}
		}
		reqObj, _ := s.get(reqName)
		reqID := strings.TrimSuffix(strings.TrimPrefix(reqName, prefixRequests), ".json")

		// Build a peer holding conflicting seeds for all 5 held epoch IDs plus 1 fresh epoch.
		peerIDRand := newTestRand("conflict-5-id")
		peerID, err := custody.NewIdentity(peerIDRand)
		if err != nil {
			t.Fatal(err)
		}
		peerLS, err := custody.NewListState(digest, ls, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peerLS.Offer(context.Background(), pair.Document, pair.Bundle); err != nil {
			t.Fatal(err)
		}
		var prefixBytes []byte
		for i, id := range heldIDs {
			prefixBytes = append(prefixBytes, id[:]...)
			prefixBytes = append(prefixBytes, bytes.Repeat([]byte{byte(0x40 + i)}, 32)...)
		}
		peerKRRand := io.MultiReader(bytes.NewReader(prefixBytes), newTestRand("conflict-5-extra"))
		peerKR, err := custody.NewKeyring(custody.KeyringOptions{
			Now: time.Now, Rand: peerKRRand, SelfDigest: digest, SelfZone: "us-east1-a", Lists: peerLS,
		})
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 6; i++ {
			if _, err := peerKR.Create(); err != nil {
				t.Fatal(err)
			}
		}
		peerHO, err := custody.NewHandoff(custody.HandoffOptions{
			Identity: peerID, Keyring: peerKR, Lists: peerLS, Tokens: l, Now: time.Now, Rand: peerIDRand,
		})
		if err != nil {
			t.Fatal(err)
		}
		peerTok, err := l.mintFor(digest, "us-east1-a", "vm-c5")(context.Background(), custody.AudiencePeer, peerID.Binding())
		if err != nil {
			t.Fatal(err)
		}
		respBytes, _, err := peerHO.Answer(context.Background(), reqObj.data, peerTok)
		if err != nil {
			t.Fatal(err)
		}

		// Plant 2 copies of the 5-conflict response (10 total conflicts across 5 distinct IDs).
		s.plant(prefixResponses+reqID+"/c1.json", respBytes, time.Now(), 0)
		s.plant(prefixResponses+reqID+"/c2.json", respBytes, time.Now(), 0)

		time.Sleep(5 * time.Second)
		synctest.Wait()
		if got := n.logs.countPrefix("custody.epoch_conflict"); got != 0 {
			t.Fatalf("expected 0 epoch_conflict lines before 1m summary, got %d", got)
		}

		time.Sleep(60 * time.Second)
		synctest.Wait()
		var conflictLines []string
		for _, line := range n.logs.snapshot() {
			if strings.HasPrefix(line, "custody.epoch_conflict ") {
				conflictLines = append(conflictLines, line)
			}
		}
		if len(conflictLines) != 1 {
			t.Fatalf("expected 1 aggregated epoch_conflict line at 1m, got %d (%v)", len(conflictLines), conflictLines)
		}
		if !strings.Contains(conflictLines[0], "count=10 ") {
			t.Fatalf("expected count=10 on conflict summary line, got %q", conflictLines[0])
		}
		idx := strings.Index(conflictLines[0], "samples=")
		if idx < 0 {
			t.Fatalf("missing samples= on conflict summary line: %q", conflictLines[0])
		}
		samples := strings.Split(conflictLines[0][idx+len("samples="):], ",")
		if len(samples) != 3 {
			t.Fatalf("expected exactly 3 sample epoch ids, got %d (%v)", len(samples), samples)
		}
	})
}

type countingFailReadStore struct {
	*memStore
	mu           sync.Mutex
	failPrefix   string
	readAttempts map[int64]int
}

func (s *countingFailReadStore) Read(ctx context.Context, name string, gen int64, limit int64) ([]byte, error) {
	s.mu.Lock()
	if s.readAttempts == nil {
		s.readAttempts = map[int64]int{}
	}
	s.readAttempts[time.Now().UnixNano()]++
	shouldFail := s.failPrefix != "" && strings.Contains(name, s.failPrefix)
	s.mu.Unlock()
	if shouldFail {
		return nil, errors.New("read failed")
	}
	return s.memStore.Read(ctx, name, gen, limit)
}

// Sensitivity pin: a read that fails counts as one of the 8 (response poll) or
// 20 (request poll) reads of its poll.
func TestFailedReadsCountTowardPollExamineBudgets(t *testing.T) {
	t.Run("response poll counts failed reads toward 8", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inner := newMemStore()
			s := &countingFailReadStore{memStore: inner, failPrefix: "/fail-"}
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			n := startNode(t, context.Background(), s, l, ls, "failread-resp", testDigest("v1"), "us-central1-a", nil)
			defer n.stop()
			synctest.Wait()

			if _, err := n.mgr.Keyring().Create(); err != nil {
				t.Fatal(err)
			}
			reqNames := inner.namesWithPrefix(prefixRequests)
			reqID := strings.TrimSuffix(strings.TrimPrefix(reqNames[0], prefixRequests), ".json")
			prefix := prefixResponses + reqID + "/"
			for i := 0; i < 8; i++ {
				inner.plant(fmt.Sprintf("%sfail-%02d.json", prefix, i), []byte("{}"), time.Now(), 0)
			}
			for i := 0; i < 4; i++ {
				inner.plant(fmt.Sprintf("%sgood-%02d.json", prefix, i), []byte("{}"), time.Now(), 0)
			}

			// First response poll at t=2s: must attempt exactly 8 reads (all 8 fail), NOT 12.
			time.Sleep(2 * time.Second)
			synctest.Wait()
			s.mu.Lock()
			total1 := 0
			for _, c := range s.readAttempts {
				if c > 8 {
					s.mu.Unlock()
					t.Fatalf("response poll attempted %d reads when 8 failed, want <= 8", c)
				}
				total1 += c
			}
			s.mu.Unlock()
			if total1 != 8 {
				t.Fatalf("first response poll total attempts = %d, want 8", total1)
			}
		})
	})

	t.Run("request poll counts failed reads toward 20", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			inner := newMemStore()
			now := time.Now()
			for i := 0; i < 20; i++ {
				inner.plant(fmt.Sprintf("%sfail-%02d.json", prefixRequests, i), []byte("{}"), now, 0)
			}
			for i := 0; i < 5; i++ {
				inner.plant(fmt.Sprintf("%sgood-%02d.json", prefixRequests, i), []byte("{}"), now, 0)
			}
			s := &countingFailReadStore{memStore: inner, failPrefix: "/fail-"}
			l := newTestLauncher()
			ls := newTestListPublisher()
			ls.publish(testDigest("v1"))
			n := startNode(t, context.Background(), s, l, ls, "failread-req", testDigest("v1"), "us-central1-a", nil)
			defer n.stop()
			synctest.Wait()

			s.mu.Lock()
			total := 0
			for _, c := range s.readAttempts {
				if c > 20 {
					s.mu.Unlock()
					t.Fatalf("request poll attempted %d reads when 20 failed, want <= 20", c)
				}
				total += c
			}
			s.mu.Unlock()
			if total != 20 {
				t.Fatalf("first request poll total attempts = %d, want 20", total)
			}
		})
	})
}

// Sensitivity pin: cold start waits exactly 5 minutes (at 4m59s zero epochs, at 5m00s one epoch).
func TestColdStartExactFiveMinuteBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newMemStore()
		l := newTestLauncher()
		ls := newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), s, l, ls, "cold5m", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()

		time.Sleep(4*time.Minute + 59*time.Second)
		synctest.Wait()
		if got := len(n.mgr.Keyring().Public()); got != 0 {
			t.Fatalf("created %d epoch(s) at 4m59s, want 0", got)
		}
		if _, exists := s.get(lockCreateObject); exists {
			t.Fatal("claimed create lock at 4m59s before 5-minute cold-start wait elapsed")
		}

		time.Sleep(time.Second)
		synctest.Wait()
		if got := len(n.mgr.Keyring().Public()); got != 1 {
			t.Fatalf("expected 1 epoch at 5m00s, got %d", got)
		}
	})
}

type switchableReader struct {
	mu    sync.Mutex
	inner io.Reader
}

func (r *switchableReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	inner := r.inner
	r.mu.Unlock()
	return inner.Read(p)
}

func (r *switchableReader) set(inner io.Reader) {
	r.mu.Lock()
	r.inner = inner
	r.mu.Unlock()
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type recordFirstReqAfterStore struct {
	*memStore
	mu      sync.Mutex
	after   time.Time
	firstAt time.Time
}

func (s *recordFirstReqAfterStore) Create(ctx context.Context, name string, data []byte) (int64, error) {
	gen, err := s.memStore.Create(ctx, name, data)
	if err == nil && strings.HasPrefix(name, prefixRequests) {
		now := s.memStore.now()
		s.mu.Lock()
		if !s.after.IsZero() && !now.Before(s.after) && s.firstAt.IsZero() {
			s.firstAt = now
		}
		s.mu.Unlock()
	}
	return gen, err
}

// Sensitivity pin: rotation delay comes from Options.Rand and covers the range:
// a source of zeros gives no delay (0), and two different random sources give
// two distinct delays strictly below the 10-minute maximum.
func TestRotationDelayUsesRandomSourceAcrossRange(t *testing.T) {
	measureRotationDelay := func(t *testing.T, label string, rotRand io.Reader) time.Duration {
		t.Helper()
		var delay time.Duration
		synctest.Test(t, func(t *testing.T) {
			vclock := &virtualClock{}
			inner := newMemStore()
			inner.nowFn = vclock.Now
			s := &recordFirstReqAfterStore{memStore: inner}
			l := newTestLauncher()
			l.nowFn = vclock.Now
			ls := newTestListPublisher()
			ls.nowFn = vclock.Now
			digest := testDigest("v1")
			ls.publish(digest)

			sw := &switchableReader{inner: newTestRand("init-" + label)}
			logs := &testLog{}
			mgr, err := New(Options{
				Store:      s,
				Mint:       l.mintFor(digest, "us-central1-a", "vm-"+label),
				SelfClaims: l.SelfClaims,
				Tokens:     l,
				Lists:      ls,
				FetchLists: ls.FetchLists,
				Now:        vclock.Now,
				Rand:       sw,
				Logf:       logs.Logf,
			})
			if err != nil {
				t.Fatal(err)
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

			e1, err := mgr.Keyring().Create()
			if err != nil {
				t.Fatal(err)
			}
			rotStart := time.Unix(e1.SealNotAfter, 0).Add(-rotationMargin)

			// Jump to 2 minutes before rotation window and settle on the new clock.
			vclock.Jump(rotStart.Sub(vclock.Now()) - 2*time.Minute)
			ls.publish(digest)
			time.Sleep(time.Minute)
			synctest.Wait()

			// Switch randomness source and arm the recorder right before 6d00m00s.
			sw.set(rotRand)
			s.mu.Lock()
			s.after = rotStart
			s.mu.Unlock()

			// Advance to rotStart and then past the 10-minute max rotation delay.
			time.Sleep(11*time.Minute + time.Second)
			synctest.Wait()

			s.mu.Lock()
			pubAt := s.firstAt
			s.mu.Unlock()
			if pubAt.IsZero() {
				t.Fatalf("%s: no rotation request published at or after %v", label, rotStart)
			}
			delay = pubAt.Sub(rotStart)
		})
		return delay
	}

	dZero := measureRotationDelay(t, "zeros", zeroReader{})
	if dZero != 0 {
		t.Fatalf("all-zeros randomness source gave rotation delay %v, want 0", dZero)
	}

	dA := measureRotationDelay(t, "src-a", newTestRand("rotation-source-alpha"))
	dB := measureRotationDelay(t, "src-b", newTestRand("rotation-source-beta"))
	if dA <= 0 || dA >= 10*time.Minute {
		t.Fatalf("rotation delay A = %v, want strictly in (0, 10m)", dA)
	}
	if dB <= 0 || dB >= 10*time.Minute {
		t.Fatalf("rotation delay B = %v, want strictly in (0, 10m)", dB)
	}
	if dA == dB {
		t.Fatalf("two different random sources gave identical rotation delay %v", dA)
	}
}
