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
// OpenCreate, from the function it returns and from Sign.
type SealedKeyring interface {
	// EpochOfKey returns the held epoch whose sealing key of the suite
	// has the id, from memory. Advertised and Preferred are not set.
	EpochOfKey(suite, keyID string) (HeldEpoch, bool)
	// OpenCreate opens the recipient context of a create: the key by its
	// id, the encapsulation and the encoded header. The function it
	// returns opens the requests in order. Errors: ErrSealedKeyUnknown,
	// ErrSealedWindowClosed, ErrSealedEncapsulation, ErrHeldEpochNotHeld.
	OpenCreate(epoch format3.EpochID, keyID string, enc, header []byte) (func(aad, ciphertext []byte) ([]byte, error), error)
	// Sign returns the epoch's signature over the message, 64 bytes.
	Sign(epoch format3.EpochID, message []byte) ([]byte, error)
}

// permittedSealedKeys puts the permission table of the storage keys in front
// of every act of a SealedKeyring. A permission is asked at each act and
// never remembered across calls.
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
	if !k.keys.MayUse(epoch) {
		return nil, errHeldKeyUnavailable
	}
	open, err := k.keyring.OpenCreate(epoch, keyID, enc, header)
	if err != nil {
		return nil, keyringError(err)
	}
	return &permittedOpener{keys: k.keys, epoch: epoch, open: open}, nil
}

func (k *permittedSealedKeys) signer(epoch format3.EpochID) sealedfmt.SignFunc {
	return func(message []byte) ([]byte, error) {
		if !k.keys.MayUse(epoch) {
			return nil, errHeldKeyUnavailable
		}
		sig, err := k.keyring.Sign(epoch, message)
		return sig, keyringError(err)
	}
}

type permittedOpener struct {
	keys  *permittedKeys
	epoch format3.EpochID
	open  func(aad, ciphertext []byte) ([]byte, error)
}

func (o *permittedOpener) Open(aad, ciphertext []byte) ([]byte, error) {
	if !o.keys.MayUse(o.epoch) {
		return nil, errHeldKeyUnavailable
	}
	plaintext, err := o.open(aad, ciphertext)
	return plaintext, keyringError(err)
}
