package batch

import (
	"errors"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

var (
	// ErrSealedKeyUnknown: the epoch has no sealing key with the requested id.
	ErrSealedKeyUnknown = errors.New("batch: the epoch has no sealing key with this id")

	// ErrSealedWindowClosed: the epoch's seal window closed more than two
	// minutes ago.
	ErrSealedWindowClosed = errors.New("batch: the epoch's seal window has closed")

	// ErrSealedEncapsulation: the encapsulation is not valid for the sealing
	// key.
	ErrSealedEncapsulation = errors.New("batch: the encapsulation is not valid for the sealing key")

	// errSealedManifest: a manifest that is not a sealed managed manifest was
	// given to sealSealedManifest.
	errSealedManifest = errors.New("batch: the manifest is not a sealed managed manifest")
)

// SealedKeyring is what the sealed create asks of the held keys, beside
// HeldKeyring. An epoch that is not held is ErrHeldEpochNotHeld from
// OpenCreate, from the function it returns, from ResultSigningPublicKey
// and from Sign. Each act also refuses an expired HeldUntil with that
// error, judging the deadline after every wait of its own, right before
// it uses a key.
type SealedKeyring interface {
	// EpochOfKey returns the held epoch whose sealing key of the suite
	// has the id, from memory. Advertised and Preferred are not set.
	EpochOfKey(suite, keyID string) (HeldEpoch, bool)
	// OpenCreate opens the recipient context of a create with the key of
	// the epoch that has the id: the encapsulation and the encoded header.
	// The function it returns opens the requests in order, each within the
	// HeldUntil it is given. Errors: ErrSealedKeyUnknown,
	// ErrSealedWindowClosed, ErrSealedEncapsulation, ErrHeldEpochNotHeld.
	OpenCreate(epoch format3.EpochID, until HeldUntil, keyID string, enc, header []byte) (func(until HeldUntil, aad, ciphertext []byte) ([]byte, error), error)
	// ResultSigningPublicKey returns a copy of the epoch's Ed25519
	// public key for checking a final summary.
	ResultSigningPublicKey(epoch format3.EpochID, until HeldUntil) ([]byte, error)
	// Sign returns the epoch's signature over the message, 64 bytes.
	Sign(epoch format3.EpochID, until HeldUntil, message []byte) ([]byte, error)
	// ResultSigningKey returns the epoch's result-signing public key, the
	// key that Sign's signatures verify under, from memory.
	ResultSigningKey(epoch format3.EpochID) ([]byte, error)
}

// permittedSealedKeys puts the permission table of the storage keys in front
// of every act of a SealedKeyring. A permission is asked at each act and
// never remembered across calls: each act takes the end of the epoch's
// permission when it begins, refuses when that has passed, and hands it to
// the keyring, which judges it again right before it uses the key.
type permittedSealedKeys struct {
	keyring SealedKeyring
	keys    *permittedKeys
}

func (k *permittedSealedKeys) epochOfKey(suite, keyID string) (HeldEpoch, bool) {
	return k.keyring.EpochOfKey(suite, keyID)
}

func (k *permittedSealedKeys) mayUse(epoch format3.EpochID) bool {
	return k.keys.MayUse(epoch)
}

func (k *permittedSealedKeys) openCreate(epoch format3.EpochID, keyID string, enc, header []byte) (sealedfmt.Opener, error) {
	until, ok := k.keys.until(epoch)
	if !ok || !until.lasts() {
		return nil, errHeldKeyUnavailable
	}
	open, err := k.keyring.OpenCreate(epoch, until, keyID, enc, header)
	if err != nil {
		return nil, keyringError(err)
	}
	return &permittedOpener{keys: k.keys, epoch: epoch, open: open}, nil
}

func (k *permittedSealedKeys) resultSigningPublicKey(epoch format3.EpochID) ([]byte, error) {
	until, ok := k.keys.until(epoch)
	if !ok || !until.lasts() {
		return nil, errHeldKeyUnavailable
	}
	key, err := k.keyring.ResultSigningPublicKey(epoch, until)
	if err != nil {
		return nil, keyringError(err)
	}
	if !k.mayUse(epoch) || !until.lasts() {
		return nil, errHeldKeyUnavailable
	}
	return key, nil
}

func (k *permittedSealedKeys) signer(epoch format3.EpochID) sealedfmt.SignFunc {
	return func(message []byte) ([]byte, error) {
		until, ok := k.keys.until(epoch)
		if !ok || !until.lasts() {
			return nil, errHeldKeyUnavailable
		}
		sig, err := k.keyring.Sign(epoch, until, message)
		return sig, keyringError(err)
	}
}

// signBefore gives the keyring the earlier deadline on each clock. The
// keyring judges both after its own waits, immediately before signing.
func (k *permittedSealedKeys) signBefore(epoch format3.EpochID, end heldInstant, message []byte) ([]byte, error) {
	until, ok := k.keys.until(epoch)
	if !ok {
		return nil, errHeldKeyUnavailable
	}
	until.Running = min(until.Running, end.running)
	if end.custody.Before(until.Custody) {
		until.Custody = end.custody
	}
	if !until.lasts() {
		return nil, errHeldKeyUnavailable
	}
	sig, err := k.keyring.Sign(epoch, until, message)
	return sig, keyringError(err)
}

// resultSigningKey returns the epoch's result-signing public key. Reading a
// public key is no act of the key, so no permission is asked.
func (k *permittedSealedKeys) resultSigningKey(epoch format3.EpochID) ([]byte, error) {
	key, err := k.keyring.ResultSigningKey(epoch)
	return key, keyringError(err)
}

type permittedOpener struct {
	keys  *permittedKeys
	epoch format3.EpochID
	open  func(until HeldUntil, aad, ciphertext []byte) ([]byte, error)
}

func (o *permittedOpener) Open(aad, ciphertext []byte) ([]byte, error) {
	until, ok := o.keys.until(o.epoch)
	if !ok || !until.lasts() {
		return nil, errHeldKeyUnavailable
	}
	plaintext, err := o.open(until, aad, ciphertext)
	return plaintext, keyringError(err)
}
