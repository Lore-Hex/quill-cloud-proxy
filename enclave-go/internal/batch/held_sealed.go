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

	// errSealedManifest: a manifest that is not the manifest of a sealed job
	// was given to sealSealedManifest.
	errSealedManifest = errors.New("batch: the manifest is not a sealed job's manifest")
)

// SealedKeyring is what only the sealed create asks of the held keys, beside
// HeldKeyring and SealedSigner. An epoch that is not held is
// ErrHeldEpochNotHeld from OpenCreate and from the function it returns. Each
// act also refuses an expired HeldUntil with that error, judging the deadline
// after every wait of its own, right before it uses a key.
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
}

// SealedSigner is the epoch's result-signing key, which every signed part of
// a sealed job needs: each stored answer and the summary, which workers make
// and check, the receipt that a read of a running job carries, and the
// receipt, refusal and rejection of the create. Workers and reads go on
// whatever the create switch says, so the signer is handed over wherever
// custody runs, and SealedKeyring only where the create is on. An epoch that
// is not held is ErrHeldEpochNotHeld, and so is an expired HeldUntil, which
// each act judges after every wait of its own.
type SealedSigner interface {
	// ResultSigningPublicKey returns a copy of the epoch's Ed25519
	// public key for checking a stored answer or a final summary.
	ResultSigningPublicKey(epoch format3.EpochID, until HeldUntil) ([]byte, error)
	// Sign returns the epoch's signature over the message, 64 bytes.
	Sign(epoch format3.EpochID, until HeldUntil, message []byte) ([]byte, error)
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

// permittedSealedSigner puts the permission table of the storage keys in
// front of every act of a SealedSigner, as permittedSealedKeys does for a
// SealedKeyring. Without a signer every act is refused as one that the
// epoch's permission refuses.
type permittedSealedSigner struct {
	signer SealedSigner
	keys   *permittedKeys
}

// until returns the end of the epoch's permission for an act of the signer
// that begins now.
func (k *permittedSealedSigner) until(epoch format3.EpochID) (HeldUntil, bool) {
	if k == nil || k.signer == nil || k.keys == nil {
		return HeldUntil{}, false
	}
	until, ok := k.keys.until(epoch)
	return until, ok && until.lasts()
}

// resultSigningPublicKey returns the key that the epoch's signatures verify
// under.
func (k *permittedSealedSigner) resultSigningPublicKey(epoch format3.EpochID) ([]byte, error) {
	until, ok := k.until(epoch)
	if !ok {
		return nil, errHeldKeyUnavailable
	}
	key, err := k.signer.ResultSigningPublicKey(epoch, until)
	if err != nil {
		return nil, keyringError(err)
	}
	if len(key) != sealedfmt.SigningKeySize || !k.keys.MayUse(epoch) || !until.lasts() {
		return nil, errHeldKeyUnavailable
	}
	return key, nil
}

// forEpoch returns the function that signs with the epoch under its
// permission alone, as the create and a read do.
func (k *permittedSealedSigner) forEpoch(epoch format3.EpochID) sealedfmt.SignFunc {
	return func(message []byte) ([]byte, error) { return k.sign(epoch, message, nil) }
}

// sign has the epoch sign the message. The end of the permission is taken
// first, which can wait. Then decide, when it is given, decides whether the
// signature may be made and returns the earliest end on each clock of the
// permission and of its own limits. The keyring judges that end once more
// with its own lock held, right before it signs.
func (k *permittedSealedSigner) sign(epoch format3.EpochID, message []byte, decide func(HeldUntil) (HeldUntil, error)) ([]byte, error) {
	until, ok := k.until(epoch)
	if !ok {
		return nil, errHeldKeyUnavailable
	}
	if decide != nil {
		var err error
		if until, err = decide(until); err != nil {
			return nil, err
		}
	}
	sig, err := k.signer.Sign(epoch, until, message)
	return sig, keyringError(err)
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
