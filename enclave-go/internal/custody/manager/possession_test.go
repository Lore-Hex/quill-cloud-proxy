package manager

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func TestPossessionAnswerReadinessAndCurrentToken(t *testing.T) {
	if _, err := (&Manager{}).PossessionAnswer([32]byte{}); !errors.Is(err, ErrPossessionStarting) {
		t.Fatal(err)
	}
	noIdentity := &Manager{}
	noIdentity.keyring.Store(&custody.Keyring{})
	if _, err := noIdentity.PossessionAnswer([32]byte{}); !errors.Is(err, ErrPossessionStarting) {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("proof")
		lists.publish(digest)
		n := startNode(t, context.Background(), newMemStore(), launcher, lists, "proof", digest, "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()
		nonce := [32]byte{9}
		want, err := custody.BuildPossessionAnswer(n.mgr.identity, n.mgr.Keyring(), nonce, n.mgr.getPeerToken())
		if err != nil {
			t.Fatal(err)
		}
		// Long-running work and all loop coordination locks are independent of proof.
		n.mgr.listFetchMu.Lock()
		n.mgr.peerTokenMu.Lock()
		n.mgr.wrappedTokens.sem <- struct{}{}
		got, err := n.mgr.PossessionAnswer(nonce)
		<-n.mgr.wrappedTokens.sem
		n.mgr.peerTokenMu.Unlock()
		n.mgr.listFetchMu.Unlock()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("proof differs from core answer", err)
		}
		original := n.mgr.proofToken.Load()
		n.mgr.setPeerToken([]byte("new.token.text"))
		if _, err := n.mgr.PossessionAnswer(nonce); !errors.Is(err, ErrPossessionToken) {
			t.Fatal(err)
		}
		n.mgr.rememberProofToken(original.token, original.evidence)
		if n.mgr.proofToken.Load() != nil {
			t.Fatal("old token restored")
		}
		n.mgr.setPeerToken(original.token)
		wrong := original.evidence
		wrong.Nonce[0] ^= 1
		n.mgr.rememberProofToken(original.token, wrong)
		if n.mgr.proofToken.Load() != nil {
			t.Fatal("wrong binding accepted")
		}
		expired := original.evidence
		expired.ExpiresAt = time.Now()
		n.mgr.rememberProofToken(original.token, expired)
		if _, err := n.mgr.PossessionAnswer(nonce); !errors.Is(err, ErrPossessionToken) {
			t.Fatal(err)
		}
		n.mgr.rememberProofToken(original.token, original.evidence)
		// Scheduled renewal must also provide usable proof evidence.
		time.Sleep(31 * time.Minute)
		synctest.Wait()
		renewed := n.mgr.proofToken.Load()
		if renewed == nil || bytes.Equal(renewed.token, original.token) {
			t.Fatal("peer renewal not retained")
		}
		got, err = n.mgr.PossessionAnswer(nonce)
		if err != nil || !bytes.Contains(got, renewed.token) {
			t.Fatal("renewed proof missing", err)
		}
		n.stop()
		clock := n.mgr.now
		calls := 0
		n.mgr.now = func() time.Time {
			calls++
			if calls > 1 {
				return renewed.evidence.ExpiresAt
			}
			return clock()
		}
		_, err = n.mgr.PossessionAnswer(nonce)
		n.mgr.now = clock
		if !errors.Is(err, ErrPossessionToken) {
			t.Fatal("token expired during signing", err)
		}

	})
}

func TestPossessionRunningManagerDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("drain")
		lists.publish(digest)
		n := startNode(t, context.Background(), newMemStore(), launcher, lists, "drain", digest, "us-central1-a", func(m *Manager) { m.SetDraining(true) })
		defer n.stop()
		synctest.Wait()
		time.Sleep(8 * time.Minute)
		synctest.Wait()
		ring := n.mgr.Keyring()
		if !ring.Draining() || len(ring.Public()) != 0 {
			t.Fatal("drained startup created an epoch")
		}
		if _, err := ring.Create(); err == nil {
			t.Fatal("created while draining")
		}
		n.mgr.SetDraining(false)
		first, err := ring.Create()
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(31 * time.Minute)
		synctest.Wait()
		if len(ring.Public()) != 1 || !ring.Public()[0].Advertised {
			t.Fatal("control not advertised")
		}
		second, err := ring.Create()
		if err != nil {
			t.Fatal(err)
		}
		n.mgr.SetDraining(true)
		time.Sleep(31 * time.Minute)
		synctest.Wait()
		for _, ep := range ring.Public() {
			if ep.Record.EpochID == first.EpochID && !ep.Advertised {
				t.Fatal("old advertisement lost")
			}
			if ep.Record.EpochID == second.EpochID && ep.Advertised {
				t.Fatal("new advertisement while draining")
			}
		}
		answer, err := n.mgr.PossessionAnswer([32]byte{1})
		if err != nil || !bytes.Contains(answer, []byte(`"draining":1`)) {
			t.Fatal("applied drain not proved", err)
		}
		if _, err := ring.Create(); err == nil {
			t.Fatal("created while draining")
		}
		n.mgr.SetDraining(false)
		public := ring.Public()
		if len(public) != 2 || !public[0].Advertised || !public[1].Advertised {
			t.Fatal("clear did not allow advertisement")
		}
	})
}

func TestPossessionWithoutVerifiedPeerToken(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		launcher := newTestLauncher()
		launcher.failVerify = true
		lists := newTestListPublisher()
		n := startNode(t, context.Background(), newMemStore(), launcher, lists, "unverified", testDigest("proof"), "us-central1-a", nil)
		defer n.stop()
		synctest.Wait()
		if n.mgr.Keyring() == nil {
			t.Fatal("manager did not start")
		}
		if _, err := n.mgr.PossessionAnswer([32]byte{}); !errors.Is(err, ErrPossessionToken) {
			t.Fatal(err)
		}
	})
}
