package manager

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody"
)

func testBootHoldAuthority(t *testing.T, seedByte byte) (ed25519.PrivateKey, custody.BootHoldAuthority) {
	t.Helper()
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, ed25519.SeedSize))
	auth, err := custody.NewBootHoldAuthority(priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatalf("NewBootHoldAuthority: %v", err)
	}
	return priv, auth
}

func testBootHoldContext(t *testing.T, gen int64, resByte, priorByte byte) custody.BootHoldContext {
	t.Helper()
	var res, prior [sha256.Size]byte
	for i := range sha256.Size {
		res[i] = resByte
		prior[i] = priorByte
	}
	ctx, err := custody.NewBootHoldContext(gen, res, prior)
	if err != nil {
		t.Fatalf("NewBootHoldContext: %v", err)
	}
	return ctx
}

func signBootHoldPermit(
	t *testing.T,
	priv ed25519.PrivateKey,
	ctx custody.BootHoldContext,
	instanceID, zone, digest string,
	bootID custody.BootID,
	challenge [32]byte,
	epochs []custody.EpochID,
	notBefore, expiresAt int64,
) []byte {
	t.Helper()
	sorted := slices.Clone(epochs)
	slices.SortFunc(sorted, func(a, b custody.EpochID) int { return bytes.Compare(a[:], b[:]) })
	permit := custody.BootHoldPermit{
		Generation:         ctx.Generation(),
		ReservationDigest:  ctx.ReservationDigest(),
		PriorActionsDigest: ctx.PriorActionsDigest(),
		InstanceID:         instanceID,
		Zone:               zone,
		ImageDigest:        digest,
		BootID:             bootID,
		Challenge:          challenge,
		RequiredEpochs:     sorted,
		NotBefore:          notBefore,
		ExpiresAt:          expiresAt,
	}
	input, err := custody.BootHoldPermitSigningInput(permit)
	if err != nil {
		t.Fatalf("BootHoldPermitSigningInput: %v", err)
	}
	wire, err := custody.EncodeBootHoldPermit(permit, ed25519.Sign(priv, input))
	if err != nil {
		t.Fatalf("EncodeBootHoldPermit: %v", err)
	}
	return wire
}

func startProtectedNode(
	t *testing.T,
	parentCtx context.Context,
	store Store,
	launcher *testLauncher,
	lists *testListPublisher,
	name, instanceID, digest, zone string,
	cfg BootHoldConfig,
	beforeRun func(*Manager),
) *testNode {
	t.Helper()
	logs := &testLog{}
	mgr, err := NewWithBootHold(Options{
		Store:      store,
		Mint:       launcher.mintFor(digest, zone, instanceID),
		SelfClaims: launcher.SelfClaims,
		Tokens:     launcher,
		Lists:      lists,
		FetchLists: lists.FetchLists,
		Now:        time.Now,
		Rand:       newTestRand("protected-" + name),
		Logf:       logs.Logf,
	}, cfg)
	if err != nil {
		t.Fatalf("NewWithBootHold(%s): %v", name, err)
	}
	if beforeRun != nil {
		beforeRun(mgr)
	}
	ctx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		mgr.Run(ctx)
	}()
	return &testNode{
		name:   name,
		digest: digest,
		zone:   zone,
		mgr:    mgr,
		logs:   logs,
		cancel: cancel,
		done:   done,
	}
}

func TestNewWithBootHoldValidationAndLegacyIsolation(t *testing.T) {
	store := newMemStore()
	launcher := newTestLauncher()
	lists := newTestListPublisher()
	logs := &testLog{}
	_, auth := testBootHoldAuthority(t, 0x15)
	ctx := testBootHoldContext(t, 1, 0x11, 0x22)
	digest := testDigest("validate")

	opts := Options{
		Store:      store,
		Mint:       launcher.mintFor(digest, "us-central1-a", "1000000000000000001"),
		SelfClaims: launcher.SelfClaims,
		Tokens:     launcher,
		Lists:      lists,
		FetchLists: lists.FetchLists,
		Now:        time.Now,
		Rand:       newTestRand("val"),
		Logf:       logs.Logf,
	}

	if _, err := NewWithBootHold(opts, BootHoldConfig{Context: ctx}); err == nil {
		t.Fatal("accepted missing authority")
	}
	if _, err := NewWithBootHold(opts, BootHoldConfig{Authority: auth}); err == nil {
		t.Fatal("accepted missing context")
	}
	noStore := opts
	noStore.Store = nil
	if _, err := NewWithBootHold(noStore, BootHoldConfig{Authority: auth, Context: ctx}); err == nil {
		t.Fatal("accepted missing store")
	}

	// Pre-start protected manager reports starting for challenge/permit and
	// allows advancing context while refusing regression.
	prot, err := NewWithBootHold(opts, BootHoldConfig{Authority: auth, Context: ctx})
	if err != nil {
		t.Fatalf("NewWithBootHold: %v", err)
	}
	if _, err := prot.IssueBootHoldChallenge(); !errors.Is(err, ErrBootHoldStarting) {
		t.Fatalf("pre-start IssueBootHoldChallenge: %v", err)
	}
	if _, err := prot.ApplyBootHoldPermit(nil); !errors.Is(err, ErrBootHoldStarting) {
		t.Fatalf("pre-start ApplyBootHoldPermit: %v", err)
	}
	if err := prot.UpdateBootHoldContext(testBootHoldContext(t, 1, 0x33, 0x44)); !errors.Is(err, custody.ErrBootHoldContextRegression) {
		t.Fatalf("pre-start context regression: %v", err)
	}
	ctx2 := testBootHoldContext(t, 2, 0x33, 0x44)
	if err := prot.UpdateBootHoldContext(ctx2); err != nil {
		t.Fatalf("pre-start UpdateBootHoldContext: %v", err)
	}
	gotCtx, ok := prot.BootHoldContext()
	if !ok || gotCtx.Generation() != 2 {
		t.Fatalf("BootHoldContext = %+v, %v", gotCtx, ok)
	}
	if err := prot.RevokeBootHold(); err != nil {
		t.Fatalf("pre-start RevokeBootHold: %v", err)
	}

	// Legacy manager returns ErrBootHoldNotConfigured on every boot-hold call.
	legacy, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, ok := legacy.BootHoldContext(); ok {
		t.Fatal("legacy manager reported boot hold context")
	}
	if _, err := legacy.IssueBootHoldChallenge(); !errors.Is(err, ErrBootHoldNotConfigured) {
		t.Errorf("legacy IssueBootHoldChallenge: %v", err)
	}
	if _, err := legacy.ApplyBootHoldPermit(nil); !errors.Is(err, ErrBootHoldNotConfigured) {
		t.Errorf("legacy ApplyBootHoldPermit: %v", err)
	}
	if err := legacy.UpdateBootHoldContext(ctx2); !errors.Is(err, ErrBootHoldNotConfigured) {
		t.Errorf("legacy UpdateBootHoldContext: %v", err)
	}
	if err := legacy.RevokeBootHold(); !errors.Is(err, ErrBootHoldNotConfigured) {
		t.Errorf("legacy RevokeBootHold: %v", err)
	}
}

func TestBootHoldStartupRequiresVerifiedMatchingSelfClaims(t *testing.T) {
	t.Run("retries until self token verifies and never publishes unprotected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			launcher.failVerify = true
			lists := newTestListPublisher()
			digest := testDigest("verify-req")
			lists.publish(digest)
			_, auth := testBootHoldAuthority(t, 0x21)
			ctx := testBootHoldContext(t, 1, 0x11, 0x22)

			n := startProtectedNode(t, context.Background(), store, launcher, lists, "vreq", "1000000000000000010", digest, "us-central1-a",
				BootHoldConfig{Authority: auth, Context: ctx}, nil)
			defer n.stop()

			synctest.Wait()
			if n.mgr.Keyring() != nil {
				t.Fatal("protected manager published keyring without verified self token")
			}
			state, lastErr := n.mgr.Status()
			if state != "starting" || lastErr != "verify_self_token" {
				t.Fatalf("Status = (%q, %q), want (starting, verify_self_token)", state, lastErr)
			}

			launcher.mu.Lock()
			launcher.failVerify = false
			launcher.mu.Unlock()
			time.Sleep(10 * time.Second)
			synctest.Wait()

			ring := n.mgr.Keyring()
			if ring == nil || !ring.HasBootHold() || !ring.Draining() {
				t.Fatalf("expected published protected keyring after verify recovery, got %v", ring)
			}
		})
	})

	t.Run("refuses mismatched self claims and retries cleanly", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("claims-match")
			lists.publish(digest)
			_, auth := testBootHoldAuthority(t, 0x22)
			bhCtx := testBootHoldContext(t, 1, 0x11, 0x22)
			logs := &testLog{}

			var mismatchMode atomic.Int32
			var selfClaimsCalls atomic.Int32
			mismatchMode.Store(1) // 1: wrong instance, 2: wrong zone, 3: wrong digest, 0: match
			mgr, err := NewWithBootHold(Options{
				Store: store,
				Mint:  launcher.mintFor(digest, "us-central1-a", "1000000000000000011"),
				SelfClaims: func(token []byte) (string, string, string, error) {
					selfClaimsCalls.Add(1)
					d, z, id, err := launcher.SelfClaims(token)
					if err != nil {
						return "", "", "", err
					}
					switch mismatchMode.Load() {
					case 1:
						return d, z, "1000000000000000099", nil
					case 2:
						return d, "europe-west4-b", id, nil
					case 3:
						return testDigest("other"), z, id, nil
					default:
						return d, z, id, nil
					}
				},
				Tokens:     launcher,
				Lists:      lists,
				FetchLists: lists.FetchLists,
				Now:        time.Now,
				Rand:       newTestRand("cm"),
				Logf:       logs.Logf,
			}, BootHoldConfig{Authority: auth, Context: bhCtx})
			if err != nil {
				t.Fatal(err)
			}
			runCtx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				mgr.Run(runCtx)
			}()
			defer func() {
				cancel()
				<-done
			}()

			for _, mode := range []int32{1, 2, 3} {
				before := selfClaimsCalls.Load()
				mismatchMode.Store(mode)
				time.Sleep(65 * time.Second)
				synctest.Wait()
				if selfClaimsCalls.Load() <= before {
					t.Fatalf("mode %d: startup attempt did not run", mode)
				}
				if mgr.Keyring() != nil {
					t.Fatalf("mode %d: published keyring despite mismatched self claims", mode)
				}
				state, lastErr := mgr.Status()
				if state != "starting" || lastErr != "self_claims" {
					t.Fatalf("mode %d: Status = (%q, %q), want (starting, self_claims)", mode, state, lastErr)
				}
			}

			mismatchMode.Store(0)
			time.Sleep(65 * time.Second)
			synctest.Wait()
			if ring := mgr.Keyring(); ring == nil || !ring.HasBootHold() {
				t.Fatal("protected keyring did not start once self claims matched")
			}
		})
	})

	t.Run("refuses wrong token binding and never publishes unprotected ring", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("binding-req")
			lists.publish(digest)
			_, auth := testBootHoldAuthority(t, 0x23)
			bhCtx := testBootHoldContext(t, 1, 0x11, 0x22)
			logs := &testLog{}

			var wrongBinding atomic.Bool
			wrongBinding.Store(true)
			realMint := launcher.mintFor(digest, "us-central1-a", "1000000000000000012")
			mgr, err := NewWithBootHold(Options{
				Store: store,
				Mint: func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
					if wrongBinding.Load() {
						binding[0] ^= 0xff
					}
					return realMint(ctx, audience, binding)
				},
				SelfClaims: launcher.SelfClaims,
				Tokens:     launcher,
				Lists:      lists,
				FetchLists: lists.FetchLists,
				Now:        time.Now,
				Rand:       newTestRand("bind"),
				Logf:       logs.Logf,
			}, BootHoldConfig{Authority: auth, Context: bhCtx})
			if err != nil {
				t.Fatal(err)
			}
			// Also confirm a misconfigured seam returning an unprotected keyring
			// is never published.
			var returnUnprotected atomic.Bool
			returnUnprotected.Store(true)
			mgr.newProtectedKeyring = func(o custody.KeyringOptions, h custody.BootHoldOptions) (*custody.Keyring, error) {
				if returnUnprotected.Load() {
					return custody.NewKeyring(o)
				}
				return custody.NewKeyringWithBootHold(o, h)
			}

			runCtx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				mgr.Run(runCtx)
			}()
			defer func() {
				cancel()
				<-done
			}()

			synctest.Wait()
			if mgr.Keyring() != nil {
				t.Fatal("published keyring with mismatched token binding")
			}
			if state, lastErr := mgr.Status(); state != "starting" || lastErr != "self_claims" {
				t.Fatalf("after binding mismatch: Status = (%q, %q), want (starting, self_claims)", state, lastErr)
			}

			wrongBinding.Store(false)
			time.Sleep(65 * time.Second)
			synctest.Wait()
			if mgr.Keyring() != nil {
				t.Fatal("published unprotected keyring returned by constructor seam")
			}
			if state, lastErr := mgr.Status(); state != "starting" || lastErr != "new_keyring" {
				t.Fatalf("after unprotected seam: Status = (%q, %q), want (starting, new_keyring)", state, lastErr)
			}

			returnUnprotected.Store(false)
			time.Sleep(65 * time.Second)
			synctest.Wait()
			if ring := mgr.Keyring(); ring == nil || !ring.HasBootHold() {
				t.Fatal("protected keyring did not publish after recovery")
			}
		})
	})

	t.Run("refuses non-canonical GCP VM instance id and accepts largest uint64", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("vm-id-req")
			lists.publish(digest)
			_, auth := testBootHoldAuthority(t, 0x26)
			bhCtx := testBootHoldContext(t, 1, 0x11, 0x22)
			logs := &testLog{}

			var instanceID atomic.Value
			instanceID.Store("vm-non-gcp")
			mgr, err := NewWithBootHold(Options{
				Store: store,
				Mint: func(ctx context.Context, audience string, binding [32]byte) ([]byte, error) {
					id := instanceID.Load().(string)
					return launcher.mintFor(digest, "us-central1-a", id)(ctx, audience, binding)
				},
				SelfClaims: launcher.SelfClaims,
				Tokens:     launcher,
				Lists:      lists,
				FetchLists: lists.FetchLists,
				Now:        time.Now,
				Rand:       newTestRand("vm-id"),
				Logf:       logs.Logf,
			}, BootHoldConfig{Authority: auth, Context: bhCtx})
			if err != nil {
				t.Fatal(err)
			}
			runCtx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				mgr.Run(runCtx)
			}()
			defer func() {
				cancel()
				<-done
			}()

			for _, badID := range []string{"vm-non-gcp", "0", "0123", "18446744073709551616"} {
				instanceID.Store(badID)
				time.Sleep(65 * time.Second)
				synctest.Wait()
				if mgr.Keyring() != nil {
					t.Fatalf("bad instance id %q published keyring", badID)
				}
				if state, lastErr := mgr.Status(); state != "starting" || lastErr != "new_keyring" {
					t.Fatalf("bad instance id %q: Status = (%q, %q), want (starting, new_keyring)", badID, state, lastErr)
				}
			}

			instanceID.Store("18446744073709551615")
			time.Sleep(65 * time.Second)
			synctest.Wait()
			if ring := mgr.Keyring(); ring == nil || !ring.HasBootHold() {
				t.Fatal("largest valid uint64 instance id did not publish protected keyring")
			}
		})
	})
}

func TestBootHoldManagerHoldsColdStartAndReportsTruthfulProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("cold-hold")
		lists.publish(digest)
		_, auth := testBootHoldAuthority(t, 0x24)
		bhCtx := testBootHoldContext(t, 1, 0x11, 0x22)

		n := startProtectedNode(t, context.Background(), store, launcher, lists, "solo", "1000000000000000020", digest, "us-central1-a",
			BootHoldConfig{Authority: auth, Context: bhCtx}, nil)
		defer n.stop()

		synctest.Wait()
		time.Sleep(8 * time.Minute)
		synctest.Wait()

		ring := n.mgr.Keyring()
		if ring == nil || !ring.HasBootHold() || !ring.Draining() {
			t.Fatal("protected manager must start held")
		}
		if len(ring.Public()) != 0 {
			t.Fatalf("held manager created %d cold-start epochs", len(ring.Public()))
		}
		if _, exists := store.get(lockCreateObject); exists {
			t.Fatal("held manager claimed the shared create lock")
		}
		answer, err := n.mgr.PossessionAnswer([32]byte{0x07})
		if err != nil || !bytes.Contains(answer, []byte(`"draining":1`)) {
			t.Fatalf("truthful proof before drain read: err=%v body=%s", err, answer)
		}
		if _, err := n.mgr.IssueBootHoldChallenge(); custody.RefusalReason(err) != custody.ReasonDraining {
			t.Fatalf("challenge before first drain read: %v", err)
		}

		// Even after operator drain is known false, boot hold still stops cold start.
		n.mgr.SetDraining(false)
		time.Sleep(8 * time.Minute)
		synctest.Wait()
		if len(ring.Public()) != 0 {
			t.Fatalf("boot hold failed to hold cold-start creation after SetDraining(false)")
		}
	})
}

func TestBootHoldManagerClusterClearanceExpiryRevocationAndContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("cluster")
		lists.publish(digest)

		priv, auth := testBootHoldAuthority(t, 0x25)
		ctx1 := testBootHoldContext(t, 1, 0x11, 0x22)
		ctx2 := testBootHoldContext(t, 2, 0x33, 0x44)
		ctx3 := testBootHoldContext(t, 3, 0x55, 0x66)

		// Node A is an existing legacy manager; it must stay unaffected.
		donor := startNode(t, context.Background(), store, launcher, lists, "donor", digest, "europe-west4-b", nil)
		defer donor.stop()

		// Let donor cold-start and create an epoch.
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		donorEpochs := donor.mgr.Keyring().Public()
		if len(donorEpochs) != 1 {
			t.Fatalf("donor created %d epochs, want 1", len(donorEpochs))
		}
		e1 := donorEpochs[0].Record.EpochID

		// Node B is a protected successor using the largest valid GCP VM id
		// with a pre-start context advance to gen 2.
		const succInstanceID = "18446744073709551615"
		succ := startProtectedNode(t, context.Background(), store, launcher, lists, "succ", succInstanceID, digest, "us-central1-a",
			BootHoldConfig{Authority: auth, Context: ctx1},
			func(m *Manager) {
				if err := m.UpdateBootHoldContext(ctx2); err != nil {
					t.Fatalf("pre-start UpdateBootHoldContext: %v", err)
				}
			})
		defer succ.stop()

		// Allow successor to import e1 via hand-off and pass 30m spread time while held.
		time.Sleep(32 * time.Minute)
		synctest.Wait()

		succRing := succ.mgr.Keyring()
		if succRing == nil || !succRing.Has(e1) {
			t.Fatal("protected successor did not import epoch from donor while held")
		}
		if !succRing.Draining() {
			t.Fatal("protected successor should remain held")
		}
		// Sealing-key document is published with e1 in pending, NOT advertised.
		body, ok := succ.mgr.SealingKey()
		if !ok {
			t.Fatal("protected successor did not publish pending sealing-key document")
		}
		env := verifySealingKeyEnvelope(t, launcher, []byte(body))
		adv, pend, _ := documentEpochIDs(t, env.Document)
		if len(adv) != 0 || !slices.Equal(pend, []string{e1.String()}) {
			t.Fatalf("while held: advertised=%v pending=%v, want [] and [%s]", adv, pend, e1)
		}

		// Operator drain first read succeeds (not drained), still held by boot hold.
		succ.mgr.SetDraining(false)
		ch, err := succ.mgr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatalf("IssueBootHoldChallenge: %v", err)
		}
		if ch.Generation != 2 {
			t.Fatalf("challenge generation = %d, want 2 from pre-start update", ch.Generation)
		}
		// Reuse challenge nonce directly with existing PossessionAnswer.
		proofBytes, err := succ.mgr.PossessionAnswer(ch.Nonce)
		if err != nil {
			t.Fatalf("PossessionAnswer with challenge nonce: %v", err)
		}
		var proofWire struct {
			Nonce    string `json:"nonce"`
			Draining int    `json:"draining"`
			Proofs   []struct {
				EpochID string `json:"epoch_id"`
			} `json:"proofs"`
		}
		if err := json.Unmarshal(proofBytes, &proofWire); err != nil {
			t.Fatal(err)
		}
		if proofWire.Nonce != hex.EncodeToString(ch.Nonce[:]) || proofWire.Draining != 1 ||
			len(proofWire.Proofs) != 1 || proofWire.Proofs[0].EpochID != e1.String() {
			t.Fatalf("unexpected pre-clearance proof: %+v", proofWire)
		}

		// Sign and apply a 120s boot-hold clearance permit.
		now := succRing.CurrentTime().Unix()
		permit := signBootHoldPermit(t, priv, ctx2, succInstanceID, "us-central1-a", digest, ch.BootID, ch.Nonce,
			[]custody.EpochID{e1}, now, now+120)
		if _, err := succ.mgr.ApplyBootHoldPermit(permit); err != nil {
			t.Fatalf("ApplyBootHoldPermit: %v", err)
		}
		if succRing.Draining() {
			t.Fatal("successor still draining after valid permit")
		}
		proofCleared, err := succ.mgr.PossessionAnswer([32]byte{0xaa})
		if err != nil || !bytes.Contains(proofCleared, []byte(`"draining":0`)) {
			t.Fatalf("proof after clearance: err=%v body=%s", err, proofCleared)
		}
		// e1 now advertises and successor can create a new epoch e2 after clearance.
		if got := succRing.Sealable(); len(got) != 1 || got[0].Record.EpochID != e1 {
			t.Fatalf("e1 did not advertise after clearance: %+v", got)
		}
		e2Rec, err := succRing.Create()
		if err != nil {
			t.Fatalf("Create during clearance: %v", err)
		}
		e2 := e2Rec.EpochID
		if succRing.Draining() {
			t.Fatal("creating e2 after clearance invalidated active lease")
		}

		// After 120s, clearance expires automatically; already-advertised e1 stays advertised.
		time.Sleep(120 * time.Second)
		synctest.Wait()
		if !succRing.Draining() {
			t.Fatal("clearance did not expire after 120s")
		}
		if _, err := succRing.Create(); custody.RefusalReason(err) != custody.ReasonBootHold {
			t.Fatalf("Create after expiry: %v", err)
		}
		if got := succRing.Sealable(); len(got) != 1 || got[0].Record.EpochID != e1 {
			t.Fatalf("already-advertised e1 lost after expiry: %+v", got)
		}

		// Revalidation omitting live e2 is refused with boot_hold_epoch_mismatch.
		chOmit, err := succ.mgr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		now = succRing.CurrentTime().Unix()
		if _, err := succ.mgr.ApplyBootHoldPermit(signBootHoldPermit(t, priv, ctx2, succInstanceID, "us-central1-a", digest,
			chOmit.BootID, chOmit.Nonce, []custody.EpochID{e1}, now, now+120)); custody.RefusalReason(err) != custody.ReasonBootHoldEpochMismatch {
			t.Fatalf("omitting live e2 at apply: %v", err)
		}

		// Operator drain immediately consumes active clearance and pending challenge,
		// and can be cleared again under the SAME generation with a fresh challenge.
		ch2, err := succ.mgr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		now = succRing.CurrentTime().Unix()
		if _, err := succ.mgr.ApplyBootHoldPermit(signBootHoldPermit(t, priv, ctx2, succInstanceID, "us-central1-a", digest,
			ch2.BootID, ch2.Nonce, []custody.EpochID{e1, e2}, now, now+120)); err != nil {
			t.Fatal(err)
		}
		chBeforeDrain, err := succ.mgr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		permitBeforeDrain := signBootHoldPermit(t, priv, ctx2, succInstanceID, "us-central1-a", digest,
			chBeforeDrain.BootID, chBeforeDrain.Nonce, []custody.EpochID{e1, e2}, now, now+120)
		succ.mgr.SetDraining(true)
		if !succRing.Draining() {
			t.Fatal("SetDraining(true) did not hold")
		}
		succ.mgr.SetDraining(false)
		if !succRing.Draining() {
			t.Fatal("SetDraining(false) restored old clearance")
		}
		if _, err := succ.mgr.ApplyBootHoldPermit(permitBeforeDrain); custody.RefusalReason(err) != custody.ReasonBootHoldChallengeInvalid {
			t.Fatalf("pre-drain challenge cleared after withdrawal: %v", err)
		}

		// Fresh challenge + permit clears again under the SAME generation (ctx2).
		ch3, err := succ.mgr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		now = succRing.CurrentTime().Unix()
		if _, err := succ.mgr.ApplyBootHoldPermit(signBootHoldPermit(t, priv, ctx2, succInstanceID, "us-central1-a", digest,
			ch3.BootID, ch3.Nonce, []custody.EpochID{e1, e2}, now, now+120)); err != nil {
			t.Fatal(err)
		}

		// Explicit RevokeBootHold immediately returns to hold AND prevents
		// clearance on gen 2 until UpdateBootHoldContext advances to gen 3.
		if err := succ.mgr.RevokeBootHold(); err != nil {
			t.Fatal(err)
		}
		if !succRing.Draining() {
			t.Fatal("RevokeBootHold did not return to hold")
		}
		if _, err := succ.mgr.IssueBootHoldChallenge(); custody.RefusalReason(err) != custody.ReasonBootHoldRevoked {
			t.Fatalf("challenge after RevokeBootHold on same gen: %v", err)
		}

		if err := succ.mgr.UpdateBootHoldContext(ctx2); !errors.Is(err, custody.ErrBootHoldContextRegression) {
			t.Fatalf("same-gen UpdateBootHoldContext: %v", err)
		}
		if err := succ.mgr.UpdateBootHoldContext(ctx3); err != nil {
			t.Fatalf("UpdateBootHoldContext(ctx3): %v", err)
		}
		ch4, err := succ.mgr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		if ch4.Generation != 3 {
			t.Fatalf("challenge gen = %d, want 3", ch4.Generation)
		}
		now = succRing.CurrentTime().Unix()
		if _, err := succ.mgr.ApplyBootHoldPermit(signBootHoldPermit(t, priv, ctx3, succInstanceID, "us-central1-a", digest,
			ch4.BootID, ch4.Nonce, []custody.EpochID{e1, e2}, now, now+120)); err != nil {
			t.Fatalf("ApplyBootHoldPermit under ctx3: %v", err)
		}
		if succRing.Draining() {
			t.Fatal("clearance under ctx3 did not take effect")
		}

		// Concurrency smoke check at manager boundary.
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			for range 20 {
				_, _ = succ.mgr.IssueBootHoldChallenge()
			}
		}()
		go func() {
			defer wg.Done()
			for i := range 20 {
				_, _ = succ.mgr.PossessionAnswer([32]byte{byte(i)})
			}
		}()
		go func() {
			defer wg.Done()
			for i := range 10 {
				succ.mgr.SetDraining(i%2 == 0)
				_ = succ.mgr.RevokeBootHold()
			}
		}()
		wg.Wait()

		// Legacy donor manager remained unaffected throughout.
		if donor.mgr.Keyring().Draining() || donor.mgr.Keyring().HasBootHold() {
			t.Fatal("legacy donor manager was affected by protected sibling")
		}
	})
}

func TestBootHoldManagerRevokeBeforeAndDuringStartup(t *testing.T) {
	t.Run("revoke before Run prevents clearance until higher generation", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			launcher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("rev-pre")
			lists.publish(digest)

			priv, auth := testBootHoldAuthority(t, 0x27)
			ctx1 := testBootHoldContext(t, 1, 0x11, 0x22)
			ctx2 := testBootHoldContext(t, 2, 0x33, 0x44)

			donor := startNode(t, context.Background(), store, launcher, lists, "donor", digest, "europe-west4-b", nil)
			defer donor.stop()
			time.Sleep(6 * time.Minute)
			synctest.Wait()
			e1 := donor.mgr.Keyring().Public()[0].Record.EpochID

			const instID = "1000000000000000031"
			succ := startProtectedNode(t, context.Background(), store, launcher, lists, "pre-rev", instID, digest, "us-central1-a",
				BootHoldConfig{Authority: auth, Context: ctx1},
				func(m *Manager) {
					if err := m.RevokeBootHold(); err != nil {
						t.Fatalf("pre-start RevokeBootHold: %v", err)
					}
					m.SetDraining(false)
				})
			defer succ.stop()

			time.Sleep(2 * time.Minute)
			synctest.Wait()
			succRing := succ.mgr.Keyring()
			if succRing == nil || !succRing.Has(e1) {
				t.Fatal("successor did not start and import e1")
			}
			// Pre-start revocation blocks clearance on gen 1 even with operator drain false.
			if _, err := succ.mgr.IssueBootHoldChallenge(); custody.RefusalReason(err) != custody.ReasonBootHoldRevoked {
				t.Fatalf("challenge on pre-start revoked gen 1: %v", err)
			}
			// Advancing to gen 2 lifts revocation and permits clearance.
			if err := succ.mgr.UpdateBootHoldContext(ctx2); err != nil {
				t.Fatal(err)
			}
			ch, err := succ.mgr.IssueBootHoldChallenge()
			if err != nil {
				t.Fatalf("challenge after gen 2 advance: %v", err)
			}
			now := succRing.CurrentTime().Unix()
			if _, err := succ.mgr.ApplyBootHoldPermit(signBootHoldPermit(t, priv, ctx2, instID, "us-central1-a", digest,
				ch.BootID, ch.Nonce, []custody.EpochID{e1}, now, now+120)); err != nil {
				t.Fatalf("permit after gen 2 advance: %v", err)
			}
			if succRing.Draining() {
				t.Fatal("gen 2 permit did not clear hold")
			}
		})
	})

	t.Run("revoke and context advance during startup apply atomically on publish", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			store := newMemStore()
			donorLauncher := newTestLauncher()
			lists := newTestListPublisher()
			digest := testDigest("rev-mid")
			lists.publish(digest)

			priv, auth := testBootHoldAuthority(t, 0x28)
			ctx1 := testBootHoldContext(t, 1, 0x11, 0x22)
			ctx2 := testBootHoldContext(t, 2, 0x33, 0x44)
			ctx3 := testBootHoldContext(t, 3, 0x55, 0x66)

			donor := startNode(t, context.Background(), store, donorLauncher, lists, "donor", digest, "europe-west4-b", nil)
			defer donor.stop()
			time.Sleep(6 * time.Minute)
			synctest.Wait()
			e1 := donor.mgr.Keyring().Public()[0].Record.EpochID

			// Pause protected startup after buildStartKeyring reads initialCtx (gen 1)
			// and before publishStartKeyring, while invoking UpdateBootHoldContext(ctx2)
			// and RevokeBootHold().
			entered := make(chan struct{}, 1)
			gate := make(chan struct{})

			const instID = "1000000000000000032"
			succ := startProtectedNode(t, context.Background(), store, donorLauncher, lists, "mid-rev", instID, digest, "us-central1-a",
				BootHoldConfig{Authority: auth, Context: ctx1},
				func(m *Manager) {
					orig := m.newHandoff
					m.newHandoff = func(opts custody.HandoffOptions) (*custody.Handoff, error) {
						entered <- struct{}{}
						<-gate
						return orig(opts)
					}
				})
			defer succ.stop()

			<-entered
			if err := succ.mgr.UpdateBootHoldContext(ctx2); err != nil {
				t.Fatalf("mid-start UpdateBootHoldContext(ctx2): %v", err)
			}
			if err := succ.mgr.RevokeBootHold(); err != nil {
				t.Fatalf("mid-start RevokeBootHold: %v", err)
			}
			close(gate)

			time.Sleep(2 * time.Minute)
			synctest.Wait()
			succRing := succ.mgr.Keyring()
			if succRing == nil || !succRing.Has(e1) {
				t.Fatal("successor did not publish and import e1")
			}
			gotCtx, ok := succ.mgr.BootHoldContext()
			if !ok || gotCtx.Generation() != 2 {
				t.Fatalf("BootHoldContext = %+v, %v, want gen 2", gotCtx, ok)
			}
			succ.mgr.SetDraining(false)
			if _, err := succ.mgr.IssueBootHoldChallenge(); custody.RefusalReason(err) != custody.ReasonBootHoldRevoked {
				t.Fatalf("mid-start revoked gen 2 allowed challenge: %v", err)
			}
			if err := succ.mgr.UpdateBootHoldContext(ctx3); err != nil {
				t.Fatal(err)
			}
			ch, err := succ.mgr.IssueBootHoldChallenge()
			if err != nil {
				t.Fatalf("gen 3 challenge: %v", err)
			}
			now := succRing.CurrentTime().Unix()
			if _, err := succ.mgr.ApplyBootHoldPermit(signBootHoldPermit(t, priv, ctx3, instID, "us-central1-a", digest,
				ch.BootID, ch.Nonce, []custody.EpochID{e1}, now, now+120)); err != nil {
				t.Fatalf("gen 3 permit: %v", err)
			}
			if succRing.Draining() {
				t.Fatal("gen 3 permit did not clear hold")
			}
		})
	})
}

func TestBootHoldManagerSteadyFallbackWithFrozenWallClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := newMemStore()
		launcher := newTestLauncher()
		lists := newTestListPublisher()
		digest := testDigest("frozen-wall")
		lists.publish(digest)

		priv, auth := testBootHoldAuthority(t, 0x29)
		ctx1 := testBootHoldContext(t, 1, 0x11, 0x22)

		donor := startNode(t, context.Background(), store, launcher, lists, "donor", digest, "europe-west4-b", nil)
		defer donor.stop()
		time.Sleep(6 * time.Minute)
		synctest.Wait()
		e1 := donor.mgr.Keyring().Public()[0].Record.EpochID

		var wallFrozen atomic.Bool
		var frozenUnixNano atomic.Int64
		wallClock := func() time.Time {
			if wallFrozen.Load() {
				return time.Unix(0, frozenUnixNano.Load())
			}
			return time.Now()
		}

		const instID = "1000000000000000033"
		logs := &testLog{}
		mgr, err := NewWithBootHold(Options{
			Store:      store,
			Mint:       launcher.mintFor(digest, "us-central1-a", instID),
			SelfClaims: launcher.SelfClaims,
			Tokens:     launcher,
			Lists:      lists,
			FetchLists: lists.FetchLists,
			Now:        wallClock,
			Rand:       newTestRand("frozen-wall-mgr"),
			Logf:       logs.Logf,
		}, BootHoldConfig{Authority: auth, Context: ctx1})
		if err != nil {
			t.Fatal(err)
		}
		runCtx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			mgr.Run(runCtx)
		}()
		defer func() {
			cancel()
			<-done
		}()

		time.Sleep(2 * time.Minute)
		synctest.Wait()
		ring := mgr.Keyring()
		if ring == nil || !ring.Has(e1) {
			t.Fatal("protected manager did not import e1")
		}

		// Freeze Options.Now completely; only time.Now() advances from here on.
		frozenUnixNano.Store(time.Now().UnixNano())
		wallFrozen.Store(true)

		mgr.SetDraining(false)
		ch, err := mgr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		permit := signBootHoldPermit(t, priv, ctx1, instID, "us-central1-a", digest,
			ch.BootID, ch.Nonce, []custody.EpochID{e1}, ch.IssuedAt, ch.IssuedAt+60)
		if _, err := mgr.ApplyBootHoldPermit(permit); err != nil {
			t.Fatalf("ApplyBootHoldPermit: %v", err)
		}
		if ring.Draining() {
			t.Fatal("permit did not clear hold")
		}

		// Advance monotonic time.Now() while Options.Now remains frozen.
		time.Sleep(59 * time.Second)
		synctest.Wait()
		if ring.Draining() {
			t.Fatal("steady lease expired 1s early")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if !ring.Draining() {
			t.Fatal("steady fallback did not expire lease while Options.Now stayed frozen")
		}
		if _, err := ring.Create(); custody.RefusalReason(err) != custody.ReasonBootHold {
			t.Fatalf("Create after steady expiry on frozen wall: %v", err)
		}
		proof, err := mgr.PossessionAnswer([32]byte{0x55})
		if err != nil || !bytes.Contains(proof, []byte(`"draining":1`)) {
			t.Fatalf("proof after steady expiry: err=%v body=%s", err, proof)
		}

		// Delayed permit receipt on frozen wall is refused when steady budget is spent.
		ch2, err := mgr.IssueBootHoldChallenge()
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(60 * time.Second)
		synctest.Wait()
		delayed := signBootHoldPermit(t, priv, ctx1, instID, "us-central1-a", digest,
			ch2.BootID, ch2.Nonce, []custody.EpochID{e1}, ch2.IssuedAt, ch2.IssuedAt+60)
		if _, err := mgr.ApplyBootHoldPermit(delayed); custody.RefusalReason(err) != custody.ReasonBootHoldExpired {
			t.Fatalf("delayed permit with spent steady budget on frozen wall: %v", err)
		}
	})
}
