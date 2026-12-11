package manager

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func TestProofVerificationRunLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, ls := newTestLauncher(), newTestListPublisher()
		ls.publish(testDigest("v1"))
		n := startNode(t, context.Background(), newMemStore(), l, ls, "proof-lifetime", testDigest("v1"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()
		m := n.mgr
		original := m.proofToken.Load()
		time.Sleep(time.Second)
		synctest.Wait()
		entered := make(chan context.Context, 1)
		release := make(chan struct{})
		defer close(release)
		m.wrappedTokens.inner = stubTokenVerifier{fn: func(ctx context.Context, _ []byte, _ string) (custody.PeerEvidence, error) {
			entered <- ctx
			<-release
			return original.evidence, nil
		}}
		m.tokensState.peerNextDue = time.Now()
		m.wakeDoc()
		synctest.Wait()
		verifyCtx := <-entered
		if bytes.Equal(m.getPeerToken(), original.token) {
			t.Fatal("peer token installation waited for verification")
		}
		if !m.tokensState.peerNextDue.Equal(time.Now().Add(peerTokenRefreshInterval)) {
			t.Fatal("peer mint schedule changed")
		}
		n.cancel()
		synctest.Wait()
		if verifyCtx.Err() != context.Canceled {
			t.Fatal("verification did not receive Run cancellation")
		}
		select {
		case <-n.done:
			t.Fatal("Run returned before verification finished")
		default:
		}
		release <- struct{}{}
		<-n.done
		if m.proofToken.Load() != nil {
			t.Fatal("canceled verification supplied evidence")
		}
	})
}

func TestProofVerificationDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFix3Manager(t, newMemStore(), newTestLauncher(), newTestListPublisher(), "proof-deadline")
		if m.runStartAttempt(context.Background()) != startDone {
			t.Fatal("startup")
		}
		original := m.proofToken.Load()
		m.setPeerToken(original.token)
		var deadlineErr error
		m.wrappedTokens.inner = stubTokenVerifier{fn: func(ctx context.Context, _ []byte, _ string) (custody.PeerEvidence, error) {
			<-ctx.Done()
			deadlineErr = ctx.Err()
			return original.evidence, nil
		}}
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); m.wg.Wait() }()
		m.wakeProofVerification(ctx)
		synctest.Wait()
		time.Sleep(verifyAttemptTimeout)
		synctest.Wait()
		if deadlineErr != context.DeadlineExceeded || m.proofToken.Load() != nil {
			t.Fatal("verification exceeded its deadline or installed late evidence")
		}
	})
}

func TestProofVerificationCurrentTokenAndBoundedQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newFix3Manager(t, newMemStore(), newTestLauncher(), newTestListPublisher(), "proof-replacement")
		if m.runStartAttempt(context.Background()) != startDone {
			t.Fatal("startup")
		}
		evidence := m.proofToken.Load().evidence
		first, second := []byte("first.peer.token"), []byte("second.peer.token")
		release := make(chan struct{})
		var calls int
		m.wrappedTokens.inner = stubTokenVerifier{fn: func(_ context.Context, _ []byte, _ string) (custody.PeerEvidence, error) {
			calls++
			<-release
			return evidence, nil
		}}
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { close(release); cancel(); m.wg.Wait() }()
		m.setPeerToken(first)
		m.wakeProofVerification(ctx)
		synctest.Wait()
		m.setPeerToken(second)
		for range 100 {
			m.wakeProofVerification(ctx)
		}
		release <- struct{}{}
		synctest.Wait()
		if calls != 2 || m.proofToken.Load() != nil {
			t.Fatal("obsolete evidence installed or pending work did not coalesce")
		}
		release <- struct{}{}
		synctest.Wait()
		if got := m.proofToken.Load(); got == nil || !bytes.Equal(got.token, second) {
			t.Fatal("current token evidence missing")
		}
		// The 100 wakes sent while the first verification waited coalesce into
		// one pending wake: no third verification starts once the second ends.
		if calls != 2 {
			t.Fatalf("verifications = %d, want 2: pending wakes did not coalesce", calls)
		}
	})
}

// A peer refresh completing immediately before an existing document expires
// must not suspend the token loop's independent withdrawal timer.
func TestReviewSlowPeerVerificationDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, ls := newTestLauncher(), newTestListPublisher()
		ls.publish(testDigest("v1"))
		m := newFix3Manager(t, newMemStore(), l, ls, "review")
		if m.runStartAttempt(context.Background()) != startDone {
			t.Fatal("startup")
		}
		m.fetchAndOfferLists(context.Background())
		started := time.Now()
		ctx, cancel := context.WithCancel(context.Background())
		m.wg.Add(1)
		go m.runLoop(ctx, "tokens", m.tokensLoop)
		defer func() { cancel(); m.wg.Wait() }()
		synctest.Wait()
		// First epoch arrives just after five minutes. Its document's 55-minute
		// deadline then falls during the scheduled peer renewal at 60 minutes.
		time.Sleep(5*time.Minute + time.Second)
		if _, err := m.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		m.wakeDoc()
		synctest.Wait()
		if _, ok := m.SealingKey(); !ok {
			t.Fatal("initial publication")
		}
		l.mu.Lock()
		l.failDocMint = true
		l.mu.Unlock()
		time.Sleep(time.Until(started.Add(59*time.Minute + 59*time.Second)))
		synctest.Wait()
		l.mu.Lock()
		l.verifyDelay = 20 * time.Second
		l.mu.Unlock()
		time.Sleep(time.Until(started.Add(60*time.Minute + 2*time.Second)))
		synctest.Wait()
		if _, ok := m.SealingKey(); ok {
			t.Error("document still published after withdrawal deadline during peer verification")
		}
	})
}

func TestReviewPeerVerificationPanicPreservesDocument(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l, ls := newTestLauncher(), newTestListPublisher()
		ls.publish(testDigest("v1"))
		m := newFix3Manager(t, newMemStore(), l, ls, "review-panic")
		if m.runStartAttempt(context.Background()) != startDone {
			t.Fatal("startup")
		}
		m.fetchAndOfferLists(context.Background())
		if _, err := m.Keyring().Create(); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		m.wg.Add(1)
		go m.runLoop(ctx, "tokens", m.tokensLoop)
		defer func() { cancel(); m.wg.Wait() }()
		synctest.Wait()
		if _, ok := m.SealingKey(); !ok {
			t.Fatal("initial publication")
		}
		m.wrappedTokens.inner = stubTokenVerifier{fn: func(context.Context, []byte, string) (custody.PeerEvidence, error) { panic("verification failure") }}
		m.tokensState.peerNextDue = time.Now()
		m.wakeDoc()
		synctest.Wait()
		if _, ok := m.SealingKey(); !ok {
			t.Error("healthy document withdrawn due solely to proof-token verification panic")
		}
	})
}
