package sealedfmt

import (
	"crypto/ed25519"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// SignFunc signs a message with the epoch's Ed25519 result-signing key and
// returns the 64-byte signature. In the gateway it is the keyring's Sign for
// the job's epoch. This package builds every message it hands a SignFunc;
// none is bytes that came from outside as they are.
type SignFunc func(message []byte) ([]byte, error)

// sign calls the signer and requires a signature of its size.
func (sign SignFunc) sign(message []byte) ([SignatureSize]byte, error) {
	var out [SignatureSize]byte
	if sign == nil {
		return out, ErrSign
	}
	sig, err := sign(message)
	if err != nil || len(sig) != SignatureSize {
		return out, ErrSign
	}
	copy(out[:], sig)
	return out, nil
}

// SigningKeySize is the size of the Ed25519 public key that an epoch's
// signatures verify under.
const SigningKeySize = ed25519.PublicKeySize

// verify reports whether sig is the Ed25519 signature of message by key.
func verify(key ed25519.PublicKey, sig, message []byte) bool {
	return len(key) == SigningKeySize && len(sig) == SignatureSize && ed25519.Verify(key, message, sig)
}

// SignReceipt signs the receipt of a batch: the epoch's signature over the
// batch id and the header hash. An instance signs one only for a job it has
// just written, or has just checked with the epoch.
func SignReceipt(sign SignFunc, batchID string, headerHash [HashSize]byte) ([SignatureSize]byte, error) {
	message, err := ReceiptMessage(batchID, headerHash)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	return sign.sign(message)
}

// VerifyReceipt checks a receipt with the epoch's result-signing key for the
// batch id and the header hash. A reply without a receipt that verifies is
// not an acceptance, whatever its status code says.
func VerifyReceipt(key ed25519.PublicKey, receipt []byte, batchID string, headerHash [HashSize]byte) error {
	message, err := ReceiptMessage(batchID, headerHash)
	if err != nil {
		return err
	}
	if !verify(key, receipt, message) {
		return ErrSignature
	}
	return nil
}

// SignRefusal returns a signed refusal in its one spelling: the epoch's
// signature over the batch id, the header hash and the reason. It is one
// instance's word that it refused this body, and why; it is no statement that
// the batch does not exist.
func SignRefusal(sign SignFunc, batchID string, headerHash [HashSize]byte, epoch format3.EpochID, reason string) ([]byte, error) {
	message, err := RefusalMessage(batchID, headerHash, reason)
	if err != nil {
		return nil, err
	}
	sig, err := sign.sign(message)
	if err != nil {
		return nil, err
	}
	return Refusal{BatchID: batchID, Epoch: epoch, Reason: reason, Sig: sig}.Encode()
}

// VerifyRefusal checks a signed refusal's signature with the epoch's
// result-signing key, for the batch whose header hash the caller holds.
func VerifyRefusal(key ed25519.PublicKey, r Refusal, headerHash [HashSize]byte) error {
	message, err := RefusalMessage(r.BatchID, headerHash, r.Reason)
	if err != nil {
		return err
	}
	if !verify(key, r.Sig[:], message) {
		return ErrSignature
	}
	return nil
}

// VerifyAnswer checks an answer's signature with the epoch's result-signing
// key, for the batch, its header hash, its count and the run that counts for
// the answer's index.
func VerifyAnswer(key ed25519.PublicKey, a Answer, batchID string, headerHash [HashSize]byte, count int64, run string) error {
	message, err := AnswerSignatureInput(batchID, headerHash, a.Index, count, run, a.Enc, a.Ciphertext)
	if err != nil {
		return err
	}
	if !verify(key, a.Sig[:], message) {
		return ErrSignature
	}
	return nil
}

// VerifyDetail checks a validation error's detail's signature with the
// epoch's result-signing key, for the batch and its header hash.
func VerifyDetail(key ed25519.PublicKey, d Detail, batchID string, headerHash [HashSize]byte) error {
	message, err := DetailSignatureInput(batchID, headerHash, d.Enc, d.Ciphertext)
	if err != nil {
		return err
	}
	if !verify(key, d.Sig[:], message) {
		return ErrSignature
	}
	return nil
}

// VerifySummary checks a final summary's signature with the epoch's
// result-signing key: the signature in its sig field over the summary's
// stored bytes without that field, for the batch id.
func VerifySummary(key ed25519.PublicKey, stored []byte, batchID string) error {
	summary, err := ParseSummary(stored)
	if err != nil {
		return err
	}
	message, err := SummarySignatureInput(batchID, stored)
	if err != nil {
		return err
	}
	if !verify(key, summary.Sig[:], message) {
		return ErrSignature
	}
	return nil
}
