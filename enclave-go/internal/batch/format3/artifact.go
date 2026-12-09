package format3

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
)

// A format 3 artifact as stored:
//
//	{"version":3,"epoch":"<32 hex>","wrapped_dek":"<80 base64>","nonce":"<16 base64>","ciphertext":"<base64>"}
//
// These fields in this order and nothing else. There is no field of the cloud
// key, and a reader here has no way to accept one.
const (
	artifactOpen       = `{"version":3,"epoch":"`
	artifactWrapped    = `","wrapped_dek":"`
	artifactNonce      = `","nonce":"`
	artifactCiphertext = `","ciphertext":"`
	artifactClose      = `"}`

	// The base64 lengths of a wrapped data key, a nonce and a MAC.
	wrappedDEKText = 80
	nonceText      = 16
	macText        = 44

	// artifactFixedBytes is the length of a stored artifact without the
	// base64 of its ciphertext.
	artifactFixedBytes = len(artifactOpen) + 2*EpochIDSize + len(artifactWrapped) + wrappedDEKText +
		len(artifactNonce) + nonceText + len(artifactCiphertext) + len(artifactClose)

	// maxNameBytes bounds an object's full name.
	maxNameBytes = 1024
)

// Artifact is one encrypted object of a format 3 job.
type Artifact struct {
	// Epoch is the job's epoch. Every artifact of a job names the same one.
	Epoch EpochID
	// WrappedDEK is the data key wrapped under that epoch (step 1's wrap).
	WrappedDEK [WrappedDEKSize]byte
	// Nonce is the nonce of the content's encryption.
	Nonce [NonceSize]byte
	// Ciphertext is the AES-256-GCM output: the encrypted content followed
	// by its 16-byte tag.
	Ciphertext []byte
}

// Encode returns the artifact's stored bytes.
func (a Artifact) Encode() ([]byte, error) {
	return a.encode(MaxObjectBytes)
}

// encode is Encode with the size limit as a parameter, so that the limit can
// be tested without an object of its size.
func (a Artifact) encode(limit int) ([]byte, error) {
	if len(a.Ciphertext) < TagSize {
		return nil, ErrValue
	}
	if len(a.Ciphertext) > limit {
		return nil, ErrTooLarge
	}
	size := artifactFixedBytes + base64.StdEncoding.EncodedLen(len(a.Ciphertext))
	if size > limit {
		return nil, ErrTooLarge
	}
	out := make([]byte, 0, size)
	out = append(out, artifactOpen...)
	out = appendHex(out, a.Epoch[:])
	out = append(out, artifactWrapped...)
	out = appendBase64(out, a.WrappedDEK[:])
	out = append(out, artifactNonce...)
	out = appendBase64(out, a.Nonce[:])
	out = append(out, artifactCiphertext...)
	out = appendBase64(out, a.Ciphertext)
	out = append(out, artifactClose...)
	return out, nil
}

// ParseArtifact reads a stored artifact. It accepts the bytes Encode writes
// and nothing else: an artifact of an older version, one with another field,
// in another order or with white space is refused with ErrSpelling. The
// returned Ciphertext is a new slice.
func ParseArtifact(stored []byte) (Artifact, error) {
	return parseArtifact(stored, MaxObjectBytes)
}

// parseArtifact is ParseArtifact with the size limit as a parameter. The
// size is checked before a byte is looked at.
func parseArtifact(stored []byte, limit int) (Artifact, error) {
	if len(stored) > limit {
		return Artifact{}, ErrTooLarge
	}
	var a Artifact
	r := newReader(stored)
	r.literal(artifactOpen)
	r.hex(a.Epoch[:])
	r.literal(artifactWrapped)
	r.base64(a.WrappedDEK[:])
	r.literal(artifactNonce)
	r.base64(a.Nonce[:])
	r.literal(artifactCiphertext)
	text := r.tail(len(artifactClose))
	r.literal(artifactClose)
	if !r.end() {
		return Artifact{}, ErrSpelling
	}
	ciphertext, ok := decodeBase64Any(text)
	if !ok || len(ciphertext) < TagSize {
		return Artifact{}, ErrSpelling
	}
	a.Ciphertext = ciphertext
	return a, nil
}

// EncryptContent encrypts the content of one object of a format 3 job with
// AES-256-GCM under a data key, bound to the batch id and to the object's
// full name in the bucket. It returns the ciphertext with its tag, for
// Artifact.Ciphertext.
//
// The caller supplies the nonce. It must be 12 fresh random bytes for every
// call under one data key.
func EncryptContent(dek []byte, nonce [NonceSize]byte, batchID, name string, plaintext []byte) ([]byte, error) {
	aead, aad, err := contentAEAD(dek, batchID, name)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce[:], plaintext, aad), nil
}

// DecryptContent opens what EncryptContent made under the same data key, the
// same nonce, the same batch id and the same object name. Under any other,
// and for a ciphertext that was changed, it returns ErrOpen.
func DecryptContent(dek []byte, nonce [NonceSize]byte, batchID, name string, ciphertext []byte) ([]byte, error) {
	aead, aad, err := contentAEAD(dek, batchID, name)
	if err != nil {
		return nil, err
	}
	plaintext, err := aead.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

func contentAEAD(dek []byte, batchID, name string) (cipher.AEAD, []byte, error) {
	if len(dek) != DEKSize {
		return nil, nil, ErrKey
	}
	aad, err := ArtifactAAD(batchID, name)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, nil, ErrKey
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, ErrKey
	}
	return aead, aad, nil
}
