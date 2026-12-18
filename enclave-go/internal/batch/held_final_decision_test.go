package batch

import (
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// staggerPermissions gives heldTestEpoch and heldOtherEpoch permissions
// whose ends are five minutes apart, first's first: first's ends 25 minutes
// after this returns, and second's 30 minutes after.
func staggerPermissions(f *sealedFixture, first, second format3.EpochID) {
	permissions := f.service.storage.marks.permissions
	f.keys.setUsable(heldOtherEpoch, true)
	permissions.acknowledged(heldLasting(first), permissions.sending())
	f.clocks.advance(5 * time.Minute)
	permissions.acknowledged(heldLasting(second), permissions.sending())
}

// storeRecordUnderOtherEpoch stores, under the create's batch id, a sealed
// job whose manifest and record name heldOtherEpoch: the create opens it
// with that epoch's key, for itself, under heldTestEpoch.
func storeRecordUnderOtherEpoch(t *testing.T, f *sealedFixture, batchInfo sealedfmt.Batch) *heldJob {
	t.Helper()
	m := sealedCreateManifest(batchInfo, f.clocks.clocks().Custody().Unix())
	m.Epoch = heldOtherEpoch
	manifestBytes, h := sealManifestFor(t, f, m)
	putUnseen(f.store, manifestObjectName(batchInfo.ID), manifestBytes)
	putUnseen(f.store, activeJobName(batchInfo.ID), sealedJobRecord(t, f, h, m, activeJobName(batchInfo.ID), nil))
	forgetOpenedManifests(f)
	clearStoreActivity(f.store)
	return h
}

// The key acts of a create on a record stored under another epoch decide
// for both epochs, the create's and the record's, after the last wait: here
// the act's own question waits for the permission table while one of the
// two permissions ends. Neither the unwrap of the record's manifest key nor
// the MAC of the record is asked of the keyring, whichever permission ended,
// and the answer is the key's.
func TestCreateKeyActOnAnotherEpochsRecordDecidesForBothAfterTheTable(t *testing.T) {
	for _, act := range []string{"UnwrapDEK", "MAC"} {
		for _, ending := range []format3.EpochID{heldTestEpoch, heldOtherEpoch} {
			lasting := heldOtherEpoch
			if ending == heldOtherEpoch {
				lasting = heldTestEpoch
			}
			t.Run(fmt.Sprintf("%s, %x ends", act, ending[:1]), func(t *testing.T) {
				f := newSealedFixture(t)
				body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				staggerPermissions(f, ending, lasting)
				storeRecordUnderOtherEpoch(t, f, batchInfo)
				permissions := f.service.storage.marks.permissions
				keys := f.service.storage.protector.keys.(*permittedKeys)
				holding := make(chan struct{})
				keys.keyring = &lockingKeyring{
					HeldKeyring: keys.keyring, permissions: permissions,
					asks:    func(asker string) bool { return strings.HasSuffix(asker, ".(*permittedKeys)."+act) },
					nth:     1,
					holding: holding,
				}
				answered := sealedCreateAnswered(t.Context(), f, body)
				select {
				case <-holding:
				case got := <-answered:
					t.Fatalf("CreateSealed = %v before the act's question waited", got)
				}
				_, _, unwraps, macs := f.keys.counts()
				f.clocks.advance(25 * time.Minute)
				permissions.mu.Unlock()
				got := <-answered
				if permissions.has(ending) || !permissions.has(lasting) {
					t.Fatal("the fixture's permissions are not as the case says")
				}
				if !isKeyUnavailable(got.status, got.apiErr) {
					t.Errorf("CreateSealed = %v, want the key's answer", got)
				}
				_, _, unwrapsAfter, macsAfter := f.keys.counts()
				if unwrapsAfter != unwraps || macsAfter != macs {
					t.Errorf("once a permission of the act had ended the keyring was asked for %d unwraps and %d MACs, want none",
						unwrapsAfter-unwraps, macsAfter-macs)
				}
			})
		}
	}
}

// The same acts, paused inside the keyring before it uses the key: the end
// the keyring is given covers both epochs, so a permission of either that
// ends during the pause leaves the key unused.
func TestCreateKeyActOnAnotherEpochsRecordDecidesForBothInsideTheKeyring(t *testing.T) {
	for _, act := range []string{"UnwrapDEK", "MAC"} {
		for _, ending := range []format3.EpochID{heldTestEpoch, heldOtherEpoch} {
			lasting := heldOtherEpoch
			if ending == heldOtherEpoch {
				lasting = heldTestEpoch
			}
			t.Run(fmt.Sprintf("%s, %x ends", act, ending[:1]), func(t *testing.T) {
				f := newSealedFixture(t)
				body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
				staggerPermissions(f, ending, lasting)
				storeRecordUnderOtherEpoch(t, f, batchInfo)
				entered, resume := make(chan struct{}), make(chan struct{})
				var once sync.Once
				pause := func() {
					once.Do(func() {
						close(entered)
						<-resume
					})
				}
				f.keys.mu.Lock()
				if act == "UnwrapDEK" {
					f.keys.onUnwrap = pause
				} else {
					f.keys.onMAC = pause
				}
				f.keys.mu.Unlock()
				answered := sealedCreateAnswered(t.Context(), f, body)
				select {
				case <-entered:
				case got := <-answered:
					t.Fatalf("CreateSealed = %v before the keyring was asked", got)
				}
				used := f.keys.usedKeys()
				f.clocks.advance(25 * time.Minute)
				close(resume)
				got := <-answered
				if !isKeyUnavailable(got.status, got.apiErr) {
					t.Errorf("CreateSealed = %v, want the key's answer", got)
				}
				if after := f.keys.usedKeys(); after != used {
					t.Errorf("the keyring used a key %d times once a permission of the act had ended, want none", after-used)
				}
			})
		}
	}
}

// A decryption for a caller decides for the artifact's epoch and the
// caller's together, after the caller's check: here the check waits, and
// one of the two permissions ends during the wait. With both lasting, the
// artifact opens.
func TestDecryptForACallerDecidesForBothEpochsAfterItsCheck(t *testing.T) {
	for _, ending := range []string{"none", "the artifact's", "the caller's"} {
		t.Run(ending, func(t *testing.T) {
			f := newSealedFixture(t)
			permissions := f.service.storage.marks.permissions
			first, second := heldOtherEpoch, heldTestEpoch
			if ending == "the caller's" {
				first, second = heldTestEpoch, heldOtherEpoch
			}
			staggerPermissions(f, first, second)
			p := f.service.storage.protector
			var nonce [format3.NonceSize]byte
			dek := make([]byte, format3.DEKSize)
			name := manifestObjectName(heldTestID)
			ciphertext, err := format3.EncryptContent(dek, nonce, heldTestID, name, []byte("content"))
			if err != nil {
				t.Fatal(err)
			}
			artifact := format3.Artifact{Epoch: heldOtherEpoch, Nonce: nonce, Ciphertext: ciphertext}
			waiting, resume := make(chan struct{}), make(chan struct{})
			// The caller's check waits, and lets the act go on: it decides
			// nothing itself.
			ctx := heldFor(sendcheck.With(t.Context(), func() error {
				close(waiting)
				<-resume
				return nil
			}), heldTestEpoch)
			type opened struct {
				plaintext []byte
				err       error
			}
			result := make(chan opened, 1)
			go func() {
				plaintext, err := p.decrypt(ctx, heldOtherEpoch, dek, artifact, heldTestID, name)
				result <- opened{plaintext, err}
			}()
			<-waiting
			if ending != "none" {
				f.clocks.advance(25 * time.Minute)
			}
			close(resume)
			got := <-result
			if ending == "none" {
				if got.err != nil || string(got.plaintext) != "content" {
					t.Fatalf("decrypt = %q, %v with both permissions lasting", got.plaintext, got.err)
				}
				return
			}
			if permissions.has(first) || !permissions.has(second) {
				t.Fatal("the fixture's permissions are not as the case says")
			}
			if !errors.Is(got.err, errHeldKeyUnavailable) || got.plaintext != nil {
				t.Errorf("decrypt = %q, %v once %s permission had ended, want errHeldKeyUnavailable", got.plaintext, got.err, ending)
			}
		})
	}
}

// askedBySendCheck reports whether the caller runs under a send check: the
// check that a context carries, as sendcheck.Check asks it.
func askedBySendCheck() bool {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	for {
		frame, more := frames.Next()
		if strings.HasSuffix(frame.Function, "/sendcheck.Check") {
			return true
		}
		if !more {
			return false
		}
	}
}

// lockAtCheckAfterUnwrap is a keyring that, once the held key has unwrapped
// something, takes the permission table's lock at the next question for
// heldTestEpoch that a context's send check asks, and closes holding: that
// check then waits for the table until the test lets it go.
type lockAtCheckAfterUnwrap struct {
	HeldKeyring
	keys        *fakeKeyring
	permissions *heldPermissions
	unwraps     int
	holding     chan struct{}
}

func (k *lockAtCheckAfterUnwrap) Has(epoch format3.EpochID) bool {
	held := k.HeldKeyring.Has(epoch)
	if epoch != heldTestEpoch || k.holding == nil || !askedBySendCheck() {
		return held
	}
	if _, _, unwraps, _ := k.keys.counts(); unwraps > k.unwraps {
		k.permissions.mu.Lock()
		close(k.holding)
		k.holding = nil
	}
	return held
}

// A create that opens a manifest stored under another epoch decides, after
// the unwrap and after its own check, for both epochs before it decrypts;
// a manifest it did not decrypt is not kept. Here the create's own check
// waits for the table after the unwrap while the record's permission ends.
func TestCreateKeepsNoManifestOfAnotherEpochOnceItsPermissionEnded(t *testing.T) {
	f := newSealedFixture(t)
	body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
	staggerPermissions(f, heldOtherEpoch, heldTestEpoch)
	h := storeRecordUnderOtherEpoch(t, f, batchInfo)
	permissions := f.service.storage.marks.permissions
	keys := f.service.storage.protector.keys.(*permittedKeys)
	_, _, unwraps, _ := f.keys.counts()
	holding := make(chan struct{})
	keys.keyring = &lockAtCheckAfterUnwrap{HeldKeyring: keys.keyring, keys: f.keys, permissions: permissions, unwraps: unwraps, holding: holding}
	answered := sealedCreateAnswered(t.Context(), f, body)
	select {
	case <-holding:
	case got := <-answered:
		t.Fatalf("CreateSealed = %v before the create's check waited after the unwrap", got)
	}
	f.clocks.advance(25 * time.Minute)
	permissions.mu.Unlock()
	got := <-answered
	if permissions.has(heldOtherEpoch) || !permissions.has(heldTestEpoch) {
		t.Fatal("the fixture's permissions are not as the case says")
	}
	if !isKeyUnavailable(got.status, got.apiErr) {
		t.Errorf("CreateSealed = %v, want the key's answer", got)
	}
	p := f.service.storage.protector
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.manifests[heldManifestName{batchID: batchInfo.ID, epoch: heldOtherEpoch, hash: h.manifestHash}] != nil {
		t.Error("the manifest was kept once the permission of its epoch had ended")
	}
}

// An answer of the create that is not signed is the job's only while the
// permission lasts, and the permission ends at the epoch's open_not_after
// whatever the marks say: here the epoch reaches its open_not_after while
// the question of the answer waits for the table, with the mark's
// permission lasting, and the answer is the key's.
func TestUnsignedCreateAnswerIsRefusedAtTheEpochsOwnEnd(t *testing.T) {
	for _, reaches := range []bool{true, false} {
		t.Run(fmt.Sprintf("open_not_after passes in the wait: %v", reaches), func(t *testing.T) {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			putUnseen(f.store, activeJobName(batchInfo.ID), []byte("{"))
			permissions := f.service.storage.marks.permissions
			deadline := f.sealed.epoch.OpenNotAfter
			f.clocks.advance(time.Unix(deadline-1, 0).Sub(f.clocks.clocks().Custody()))
			f.service.storage.marks.writeAll(t.Context())
			holding := make(chan struct{})
			keys := f.service.storage.sealed.keys
			keys.keyring = &lockingKeyring{
				HeldKeyring: keys.keyring, permissions: permissions,
				asks:    func(asker string) bool { return strings.HasSuffix(asker, ".SealedAnswer.Held") },
				nth:     1,
				holding: holding,
			}
			answered := sealedCreateAnswered(t.Context(), f, body)
			select {
			case <-holding:
			case got := <-answered:
				t.Fatalf("CreateSealed = %v before the answer's question waited", got)
			}
			if reaches {
				f.clocks.advance(time.Second)
			}
			permissions.mu.Unlock()
			got := <-answered
			if !reaches {
				if got.apiErr == nil || got.apiErr.Code != "batch_state_invalid" {
					t.Fatalf("CreateSealed = %v before open_not_after, want batch_state_invalid", got)
				}
				return
			}
			if !keys.keyring.Has(heldTestEpoch) {
				t.Fatal("the fake keyring stopped holding the epoch: only its open_not_after may end the permission here")
			}
			if !isKeyUnavailable(got.status, got.apiErr) {
				t.Errorf("CreateSealed = %v at open_not_after, want the key's answer", got)
			}
		})
	}
}

// The answer of a create that is not signed asks for the permission when
// it is sent, not when the create returns: an answer whose permission ends
// after the create returned is not held, and its place is taken by the
// key's answer. A signed answer and an answer found before the permission
// carry no such question.
func TestCreateAnswerAsksForThePermissionWhenItIsSent(t *testing.T) {
	t.Run("not signed", func(t *testing.T) {
		for _, ends := range []bool{true, false} {
			f := newSealedFixture(t)
			body, batchInfo, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			putUnseen(f.store, activeJobName(batchInfo.ID), []byte("{"))
			answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
			if answer.Err == nil || answer.Err.Code != "batch_state_invalid" || !isKeyUnavailable(0, answer.Unheld) {
				t.Fatalf("answer %#v, want batch_state_invalid with the key's answer in its place", answer)
			}
			if ends {
				f.clocks.advance(heldPermissionFor)
			}
			if held := answer.Held(); held == ends {
				t.Errorf("Held = %v with the permission ended after the create returned: %v", held, ends)
			}
		}
	})
	t.Run("signed", func(t *testing.T) {
		f := newSealedFixture(t)
		body, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
		answer := f.service.CreateSealedAnswer(t.Context(), "owner", body)
		if answer.Err != nil || answer.Status != http.StatusAccepted || answer.Unheld != nil {
			t.Fatalf("answer %#v, want a signed 202 with nothing in its place", answer)
		}
		f.clocks.advance(heldPermissionFor)
		if !answer.Held() {
			t.Error("a signed answer was not held once the permission had ended")
		}
	})
	t.Run("before the permission", func(t *testing.T) {
		f := newSealedFixture(t)
		answer := f.service.CreateSealedAnswer(t.Context(), "owner", []byte(`{"seal":{}}`))
		if answer.Err == nil || answer.Unheld != nil || !answer.Held() {
			t.Fatalf("answer %#v, want a refusal with nothing in its place", answer)
		}
	})
}

// A send check asks the clearance first and the permission last: a
// permission that ends while the check waits for the clearance's lock
// refuses the send. One that lasts through the same wait lets it go.
func TestSendCheckAsksThePermissionAfterTheClearance(t *testing.T) {
	for _, ends := range []bool{true, false} {
		t.Run(fmt.Sprintf("the permission ends in the wait: %v", ends), func(t *testing.T) {
			f := newSealedFixture(t)
			f.clocks.advance(heldPermissionFor - time.Second)
			clearance := f.service.looks.clearance(heldTestID)
			if err := clearance.look(t.Context()); err != nil {
				t.Fatal(err)
			}
			op := &storageOperation{job: &heldJob{epoch: heldTestEpoch, batchID: heldTestID}, protector: f.service.storage.protector, clear: clearance}
			ctx := storageContext(t.Context(), op)
			clearance.mu.Lock()
			result := make(chan error, 1)
			go func() { result <- sendcheck.Check(ctx) }()
			select {
			case err := <-result:
				clearance.mu.Unlock()
				t.Fatalf("the check answered %v while the clearance's lock was held", err)
			case <-time.After(100 * time.Millisecond):
			}
			if ends {
				f.clocks.advance(time.Second)
			}
			clearance.mu.Unlock()
			err := <-result
			if ends && !errors.Is(err, errHeldKeyUnavailable) {
				t.Errorf("check = %v, want errHeldKeyUnavailable: the permission ended while the check waited for the clearance", err)
			}
			if !ends && err != nil {
				t.Errorf("check = %v with the permission lasting", err)
			}
		})
	}
}

// A question for the permission reads the custody clock, which can wait,
// first, and the running clock last: a running clock that reaches the end
// while the custody clock is read ends the permission.
func TestPermissionReadsTheRunningClockLast(t *testing.T) {
	f := newSealedFixture(t)
	permissions := f.service.storage.marks.permissions
	f.clocks.advance(heldPermissionFor - time.Second)
	entered, resume := make(chan struct{}), make(chan struct{})
	var once sync.Once
	custody := permissions.clocks.Custody
	permissions.clocks.Custody = func() time.Time {
		once.Do(func() {
			close(entered)
			<-resume
		})
		return custody()
	}
	result := make(chan bool, 1)
	go func() { result <- permissions.has(heldTestEpoch) }()
	<-entered
	f.clocks.advanceRunning(time.Second)
	close(resume)
	if <-result {
		t.Error("the permission lasted although the running clock reached its end while the custody clock was read")
	}
}

// A take from the cache asks the permission table and the keyring before it
// waits for the cache's lock, and decides with the lock held by the clocks
// alone: while a take waits for the table, the cache's lock is free.
func TestCacheTakeHoldsNoCacheLockWhileItWaitsForTheTable(t *testing.T) {
	f := newSealedFixture(t)
	permissions := f.service.storage.marks.permissions
	p := f.service.storage.protector
	aad := []byte("aad")
	dek, wrapped, err := p.sealingKey(heldTestEpoch, aad)
	if err != nil {
		t.Fatal(err)
	}
	permissions.mu.Lock()
	result := make(chan error, 1)
	go func() {
		_, err := p.openingKey(t.Context(), heldTestEpoch, aad, wrapped)
		result <- err
	}()
	select {
	case err := <-result:
		permissions.mu.Unlock()
		t.Fatalf("openingKey answered %v while the table's lock was held", err)
	case <-time.After(100 * time.Millisecond):
	}
	if !p.mu.TryLock() {
		permissions.mu.Unlock()
		<-result
		t.Fatal("the cache's lock was held while a take waited for the permission table")
	}
	p.mu.Unlock()
	permissions.mu.Unlock()
	if err := <-result; err != nil {
		t.Fatalf("openingKey: %v", err)
	}
	clear(dek)
}

// A take from the cache reads the clock that prunes the cache, which can
// wait, before it decides: a permission that ends while that clock is read
// lets nothing be taken. With the permission lasting the same take finds
// the kept key.
func TestCacheTakeDecidesAfterReadingItsClock(t *testing.T) {
	for _, take := range []string{"sealingKey", "openingKey"} {
		for _, ends := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, the permission ends in the wait: %v", take, ends), func(t *testing.T) {
				f := newSealedFixture(t)
				f.clocks.advance(heldPermissionFor - time.Second)
				p := f.service.storage.protector
				aad := []byte("aad")
				dek, wrapped, err := p.sealingKey(heldTestEpoch, aad)
				if err != nil {
					t.Fatal(err)
				}
				_, wraps, _, _ := f.keys.counts()
				entered, resume := make(chan struct{}), make(chan struct{})
				var once sync.Once
				now := p.now
				p.now = func() time.Time {
					once.Do(func() {
						close(entered)
						<-resume
					})
					return now()
				}
				type taken struct {
					dek []byte
					err error
				}
				result := make(chan taken, 1)
				go func() {
					var got taken
					if take == "sealingKey" {
						got.dek, _, got.err = p.sealingKey(heldTestEpoch, aad)
					} else {
						got.dek, got.err = p.openingKey(t.Context(), heldTestEpoch, aad, wrapped)
					}
					result <- got
				}()
				<-entered
				if ends {
					f.clocks.advance(time.Second)
				}
				close(resume)
				got := <-result
				if ends && (!errors.Is(got.err, errHeldKeyUnavailable) || got.dek != nil) {
					t.Errorf("%s = %x, %v once the permission had ended while the cache's clock was read, want errHeldKeyUnavailable", take, got.dek, got.err)
				}
				if !ends && (got.err != nil || string(got.dek) != string(dek)) {
					t.Errorf("%s = %x, %v with the permission lasting, want the kept key", take, got.dek, got.err)
				}
				if _, wrapsAfter, _, _ := f.keys.counts(); wrapsAfter != wraps {
					t.Errorf("the take wrapped %d keys, want none", wrapsAfter-wraps)
				}
			})
		}
	}
}

// pausingSigner is a sealed keyring whose Sign pauses once, before it asks
// the keyring under it, until the test lets it go.
type pausingSigner struct {
	SealedKeyring
	entered, resume chan struct{}
	once            sync.Once
}

func (k *pausingSigner) Sign(epoch format3.EpochID, until HeldUntil, message []byte) ([]byte, error) {
	k.once.Do(func() {
		close(k.entered)
		<-k.resume
	})
	return k.SealedKeyring.Sign(epoch, until, message)
}

// The create's signature is decided inside the keyring, with the ends of
// the permission the create was given: a permission that ends while the
// signature waits to be made leaves the answer unsigned, and the answer is
// the key's. With the permission lasting through the same wait, the answer
// is signed.
func TestCreateSignatureIsDecidedInsideTheKeyringAfterItsWait(t *testing.T) {
	for _, ends := range []bool{true, false} {
		t.Run(fmt.Sprintf("the permission ends in the wait: %v", ends), func(t *testing.T) {
			f := newSealedFixture(t)
			body, _, _ := makeDefaultSealedCreate(t, f.sealed, defaultSealedRequests())
			sealed := f.service.storage.sealed
			signer := &pausingSigner{SealedKeyring: sealed.keyring, entered: make(chan struct{}), resume: make(chan struct{})}
			sealed.keyring = signer
			f.clocks.advance(heldPermissionFor - time.Second)
			answered := sealedCreateAnswered(t.Context(), f, body)
			select {
			case <-signer.entered:
			case got := <-answered:
				t.Fatalf("CreateSealed = %v before a signature was asked for", got)
			}
			if ends {
				f.clocks.advance(time.Second)
			}
			close(signer.resume)
			got := <-answered
			_, _, _, signatures := f.sealed.counts()
			if ends && (!isKeyUnavailable(got.status, got.apiErr) || signatures != 0) {
				t.Errorf("CreateSealed = %v with %d signatures once the permission had ended, want the key's answer and none", got, signatures)
			}
			if !ends && (got.apiErr != nil || got.status != http.StatusAccepted || signatures != 1) {
				t.Errorf("CreateSealed = %v with %d signatures with the permission lasting, want 202 and one", got, signatures)
			}
		})
	}
}

// A send check judges the clearance's own end once more after the
// permission has answered: a clearance that ends while the permission's
// question waits for the table refuses the send, though the permission
// lasts. One that lasts through the same wait lets it go.
func TestSendCheckJudgesTheClearancesEndAfterThePermission(t *testing.T) {
	for _, ends := range []bool{true, false} {
		t.Run(fmt.Sprintf("the clearance ends in the wait: %v", ends), func(t *testing.T) {
			f := newSealedFixture(t)
			clearance := f.service.looks.clearance(heldTestID)
			if err := clearance.look(t.Context()); err != nil {
				t.Fatal(err)
			}
			p := f.service.storage.protector
			op := &storageOperation{job: &heldJob{epoch: heldTestEpoch, batchID: heldTestID}, protector: p, clear: clearance}
			ctx := storageContext(t.Context(), op)
			permissions := f.service.storage.marks.permissions
			keys := p.keys.(*permittedKeys)
			holding := make(chan struct{})
			keys.keyring = &lockingKeyring{
				HeldKeyring: keys.keyring, permissions: permissions,
				asks:    func(asker string) bool { return strings.HasSuffix(asker, ".(*storageOperation).check") },
				nth:     1,
				holding: holding,
			}
			result := make(chan error, 1)
			go func() { result <- sendcheck.Check(ctx) }()
			select {
			case <-holding:
			case err := <-result:
				t.Fatalf("the check answered %v before the permission's question waited", err)
			}
			if ends {
				f.clocks.advanceRunning(heldClearFor)
			}
			permissions.mu.Unlock()
			err := <-result
			if !permissions.has(heldTestEpoch) {
				t.Fatal("the permission ended: only the clearance may end here")
			}
			if ends && !errors.Is(err, errHeldNotClear) {
				t.Errorf("check = %v, want errHeldNotClear: the clearance ended while the permission was asked", err)
			}
			if !ends && err != nil {
				t.Errorf("check = %v with the clearance and the permission lasting", err)
			}
		})
	}
}
