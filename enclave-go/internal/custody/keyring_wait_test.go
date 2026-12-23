package custody

import (
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"sync"
	"testing"
	"time"
)

// waitingKeyring is one instance's keyring whose epoch is held up to its
// open_not_after, with what each key operation needs: a wrapped data key
// and a recipient context opened in time, with a ciphertext for it.
type waitingKeyring struct {
	fleet      *testFleet
	a          *testInstance
	record     EpochRecord
	key        PublicKeyInfo
	dek        []byte
	wrapped    []byte
	enc        []byte
	ciphertext []byte
	recipient  *Recipient
}

func newWaitingKeyring(t *testing.T) *waitingKeyring {
	t.Helper()
	fleet, a := soloInstance(t)
	w := &waitingKeyring{fleet: fleet, a: a, record: a.mustCreate(), dek: make([]byte, dekSize)}
	w.key = a.keyring.Public()[0].Keys[0]
	var err error
	if w.wrapped, err = a.keyring.WrapDEK(w.record.EpochID, lastingPermit, w.dek, nil); err != nil {
		t.Fatal(err)
	}
	w.enc, w.ciphertext = sealTo(t, hpke.DHKEM(ecdh.X25519()), w.key.PublicKey, nil, nil, []byte("item"))
	if w.recipient, err = a.keyring.NewRecipient(w.record.EpochID, w.key.KeyID, lastingPermit, w.enc, nil); err != nil {
		t.Fatal(err)
	}
	// A list that is still valid at the epoch's deadline.
	fleet.clock.Set(w.record.OpenNotAfter - 3600)
	document, bundle := fleet.publish(testDigest("a"))
	a.mustAccept(document, bundle)
	fleet.clock.Set(w.record.OpenNotAfter - 1)
	if !a.keyring.Has(w.record.EpochID) {
		t.Fatal("the epoch is not held one second before open_not_after")
	}
	return w
}

// A key operation that has to wait for the keyring is judged by the time it
// has the keyring, not by the time it asked: each operation here waits for
// the keyring while its epoch reaches open_not_after, and each refuses as at
// the deadline. So do the lookups of what is held, which read the clock once
// they have let the keyring go.
func TestAKeyOperationThatWaitedIsJudgedByTheTimeItHasTheKeyring(t *testing.T) {
	operations := []struct {
		name    string
		refuses func(w *waitingKeyring) bool
	}{
		{"Has", func(w *waitingKeyring) bool { return !w.a.keyring.Has(w.record.EpochID) }},
		{"WrapDEK", func(w *waitingKeyring) bool {
			_, err := w.a.keyring.WrapDEK(w.record.EpochID, lastingPermit, w.dek, nil)
			return errors.Is(err, ErrEpochNotHeld)
		}},
		{"UnwrapDEK", func(w *waitingKeyring) bool {
			_, err := w.a.keyring.UnwrapDEK(w.record.EpochID, lastingPermit, w.wrapped, nil)
			return errors.Is(err, ErrEpochNotHeld)
		}},
		{"ResultSigningPublicKey", func(w *waitingKeyring) bool {
			key, err := w.a.keyring.ResultSigningPublicKey(w.record.EpochID, lastingPermit)
			return key == nil && errors.Is(err, ErrEpochNotHeld)
		}},
		{"Sign", func(w *waitingKeyring) bool {
			_, err := w.a.keyring.Sign(w.record.EpochID, lastingPermit, []byte("m"))
			return errors.Is(err, ErrEpochNotHeld)
		}},
		{"MAC", func(w *waitingKeyring) bool {
			_, err := w.a.keyring.MAC(w.record.EpochID, lastingPermit, []byte("m"))
			return errors.Is(err, ErrEpochNotHeld)
		}},
		{"ProvePossession", func(w *waitingKeyring) bool {
			_, err := w.a.keyring.ProvePossession(w.record.EpochID, [32]byte{}, BootID{}, 1)
			return errors.Is(err, ErrEpochNotHeld)
		}},
		{"possessionProofs", func(w *waitingKeyring) bool {
			_, _, proofs, err := w.a.keyring.possessionProofs([32]byte{}, BootID{})
			return err == nil && len(proofs) == 0
		}},
		{"NewRecipient", func(w *waitingKeyring) bool {
			_, err := w.a.keyring.NewRecipient(w.record.EpochID, w.key.KeyID, lastingPermit, w.enc, nil)
			return errors.Is(err, ErrEpochNotHeld)
		}},
		{"Recipient.Open", func(w *waitingKeyring) bool {
			_, err := w.recipient.Open(lastingPermit, nil, w.ciphertext)
			return errors.Is(err, ErrEpochNotHeld)
		}},
		{"EpochOfKey", func(w *waitingKeyring) bool {
			_, found := w.a.keyring.EpochOfKey(w.key.Suite, w.key.KeyID)
			return !found
		}},
		{"HeldSnapshot", func(w *waitingKeyring) bool { return len(w.a.keyring.HeldSnapshot()) == 0 }},
	}
	for _, operation := range operations {
		t.Run(operation.name, func(t *testing.T) {
			w := newWaitingKeyring(t)
			keyring := w.a.keyring
			// read is closed the first time the operation reads the clock.
			// An operation that reads it before it waits for the keyring
			// lets the test know at once; one that reads it with the
			// keyring in hand, or once it has let it go, cannot before the
			// keyring is free, and the test goes on after a short wait.
			asking := make(chan struct{})
			read := make(chan struct{})
			var once sync.Once
			now := keyring.now
			keyring.now = func() time.Time {
				at := now()
				select {
				case <-asking:
					once.Do(func() { close(read) })
				default:
				}
				return at
			}
			keyring.mu.Lock()
			close(asking)
			refused := make(chan bool, 1)
			go func() { refused <- operation.refuses(w) }()
			select {
			case <-read:
			case <-time.After(200 * time.Millisecond):
			}
			w.fleet.clock.Set(w.record.OpenNotAfter)
			keyring.mu.Unlock()
			if !<-refused {
				t.Errorf("%s waited for the keyring while its epoch reached open_not_after, and was answered as before the deadline", operation.name)
			}
		})
	}
}
