package sealedfmt

import (
	"crypto/ecdh"
	"crypto/hpke"
)

// The two suites of Appendix A, by their names. A suite names the KEM; both
// use HKDF-SHA256 and AES-256-GCM, in RFC 9180's base mode with an empty psk.
const (
	// SuiteX25519 is HPKE with DHKEM(X25519, HKDF-SHA256).
	SuiteX25519 = "x25519-hkdf-sha256-aes-256-gcm"
	// SuiteXWing is HPKE with X-Wing (ML-KEM-768 with X25519, KEM 0x647a) as
	// Go's crypto/hpke implements it.
	SuiteXWing = "xwing-hkdf-sha256-aes-256-gcm"
)

// suite is what this package knows of a suite: its KEM and the sizes of its
// encapsulation and of its public key.
type suite struct {
	kem        hpke.KEM
	encSize    int
	publicSize int
}

// suiteNamed returns the suite of a name, and false for any other name.
func suiteNamed(name string) (suite, bool) {
	switch name {
	case SuiteX25519:
		return suite{kem: hpke.DHKEM(ecdh.X25519()), encSize: 32, publicSize: 32}, true
	case SuiteXWing:
		return suite{kem: hpke.MLKEM768X25519(), encSize: 1120, publicSize: 1216}, true
	default:
		return suite{}, false
	}
}

// validSuite reports whether name is one of the two suites.
func validSuite(name string) bool {
	_, ok := suiteNamed(name)
	return ok
}

// EncSize returns the size of an encapsulation of the suite: 32 bytes for
// X25519 and 1120 for X-Wing.
func EncSize(suiteName string) (int, bool) {
	s, ok := suiteNamed(suiteName)
	return s.encSize, ok
}

// PublicKeySize returns the size of a public key of the suite: 32 bytes for
// X25519 and 1216 for X-Wing.
func PublicKeySize(suiteName string) (int, bool) {
	s, ok := suiteNamed(suiteName)
	return s.publicSize, ok
}

// validEnc reports whether enc has the size of some suite's encapsulation:
// what a reader can check of an object that does not name its suite.
func validEnc(enc []byte) bool {
	return len(enc) == 32 || len(enc) == 1120
}

// publicKey reads a public key of the suite with crypto/hpke. For X-Wing that
// is FIPS 203's check of the ML-KEM-768 part.
func (s suite) publicKey(raw []byte) (hpke.PublicKey, error) {
	if len(raw) != s.publicSize {
		return nil, ErrResultKeyUnusable
	}
	key, err := s.kem.NewPublicKey(raw)
	if err != nil {
		return nil, ErrResultKeyUnusable
	}
	return key, nil
}

// sameKEM reports whether a private key is of the suite's KEM.
func (s suite) sameKEM(key hpke.PrivateKey) bool {
	return key != nil && key.KEM().ID() == s.kem.ID()
}

// CheckResultKey refuses a result key that its suite cannot seal to, with
// ErrResultKeyUnusable. It makes a trial encapsulation to the key, which
// fails for an X25519 key of small order (the all-zero key among them), for
// an X-Wing key whose ML-KEM-768 part fails FIPS 203's modulus check, and for
// an X-Wing key whose X25519 half is of small order. A create with such a key
// is refused before anything is opened: no answer of its job could be sealed.
func CheckResultKey(suiteName string, publicKey []byte) error {
	s, ok := suiteNamed(suiteName)
	if !ok {
		return ErrResultKeyUnusable
	}
	key, err := s.publicKey(publicKey)
	if err != nil {
		return err
	}
	if _, _, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), nil); err != nil {
		return ErrResultKeyUnusable
	}
	return nil
}

// sealSingle seals plaintext as one single-shot HPKE message to a public key
// of the suite, with info and empty additional data. crypto/hpke draws the
// sender's randomness.
func sealSingle(suiteName string, publicKey, info, plaintext []byte) (enc, ciphertext []byte, err error) {
	s, ok := suiteNamed(suiteName)
	if !ok {
		return nil, nil, ErrValue
	}
	key, err := s.publicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, nil, ErrResultKeyUnusable
	}
	ciphertext, err = sender.Seal(nil, plaintext)
	if err != nil {
		return nil, nil, ErrValue
	}
	return enc, ciphertext, nil
}

// openSingle opens one single-shot HPKE message with a private key of the
// suite, info and empty additional data.
func openSingle(suiteName string, privateKey hpke.PrivateKey, enc, info, ciphertext []byte) ([]byte, error) {
	s, ok := suiteNamed(suiteName)
	if !ok || !s.sameKEM(privateKey) || len(enc) != s.encSize {
		return nil, ErrOpen
	}
	recipient, err := hpke.NewRecipient(enc, privateKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, ErrOpen
	}
	plaintext, err := recipient.Open(nil, ciphertext)
	if err != nil {
		return nil, ErrOpen
	}
	return plaintext, nil
}

// Opener is the receiving side of a create's HPKE context: custody's
// Keyring.NewRecipient gives one for an epoch's key, and crypto/hpke's
// Recipient is one. Open opens the context's next message; it opens only in
// the order the messages were sealed.
type Opener interface {
	Open(aad, ciphertext []byte) ([]byte, error)
}

// NewCreateRecipient opens the receiving side of a create's HPKE context with
// crypto/hpke: base mode, the create's suite, its enc, and the header as
// info. The key is a private key of the create's suite.
func NewCreateRecipient(suiteName string, privateKey hpke.PrivateKey, enc, header []byte) (*hpke.Recipient, error) {
	s, ok := suiteNamed(suiteName)
	if !ok || !s.sameKEM(privateKey) || len(enc) != s.encSize {
		return nil, ErrOpen
	}
	recipient, err := hpke.NewRecipient(enc, privateKey, hpke.HKDFSHA256(), hpke.AES256GCM(), header)
	if err != nil {
		return nil, ErrOpen
	}
	return recipient, nil
}

// RequestError is the refusal of a create whose request at Index does not
// open: 400 sealed_request_invalid with that index. Opener is what the
// opener said, so that a caller can tell a ciphertext that does not open from
// a keyring whose epoch has just reached its end; its text is never part of
// this error's.
type RequestError struct {
	Index  int
	Opener error
}

func (e *RequestError) Error() string {
	return "sealedfmt: a sealed request does not open"
}

// Unwrap gives ErrOpen, and what the opener said.
func (e *RequestError) Unwrap() []error {
	if e.Opener == nil {
		return []error{ErrOpen}
	}
	return []error{ErrOpen, e.Opener}
}

// OpenRequests opens a create's requests in order: request i is the
// context's i-th message, with ItemAAD(i) as its additional data. The
// context counts the messages, so a request left out, repeated or moved
// fails the next open. A request that does not open ends the opening with a
// *RequestError naming its index, and what had been opened is cleared. The
// caller drops the opener and the opened requests when the create returns.
func OpenRequests(opener Opener, requests [][]byte) ([][]byte, error) {
	if opener == nil || len(requests) == 0 || len(requests) > MaxRequests {
		return nil, ErrRequest
	}
	opened := make([][]byte, 0, len(requests))
	for i, ciphertext := range requests {
		aad, err := ItemAAD(int64(i))
		if err != nil {
			return nil, err
		}
		plaintext, err := opener.Open(aad, ciphertext)
		if err != nil {
			for _, done := range opened {
				clear(done)
			}
			return nil, &RequestError{Index: i, Opener: err}
		}
		opened = append(opened, plaintext)
	}
	return opened, nil
}

// SealCreate seals a create's requests, the client's side: one HPKE sender
// context to the sealing key, with the header as info, request i sealed as
// its i-th message with ItemAAD(i). crypto/hpke draws the randomness, so the
// same requests sealed twice are two batches. It returns the context's enc
// and the ciphertexts; the header names the sealing key's suite and the
// number of requests.
func SealCreate(header Header, sealingKey []byte, requests [][]byte) (enc []byte, ciphertexts [][]byte, err error) {
	headerBytes, err := header.Encode()
	if err != nil {
		return nil, nil, err
	}
	if int64(len(requests)) != header.Count {
		return nil, nil, ErrCount
	}
	s, _ := suiteNamed(header.Suite)
	if len(sealingKey) != s.publicSize {
		return nil, nil, ErrValue
	}
	key, err := s.kem.NewPublicKey(sealingKey)
	if err != nil {
		return nil, nil, ErrValue
	}
	enc, sender, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), headerBytes)
	if err != nil {
		return nil, nil, ErrValue
	}
	ciphertexts = make([][]byte, 0, len(requests))
	for i, request := range requests {
		aad, err := ItemAAD(int64(i))
		if err != nil {
			return nil, nil, err
		}
		ciphertext, err := sender.Seal(aad, request)
		if err != nil {
			return nil, nil, ErrValue
		}
		ciphertexts = append(ciphertexts, ciphertext)
	}
	return enc, ciphertexts, nil
}
