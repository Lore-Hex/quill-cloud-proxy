package custody

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
)

// The canonical encoding, whole (design, Appendix A). Everything this package
// hashes, signs or derives a key from is built in this file and nowhere else,
// so that the bytes can be compared with the appendix in one place.
//
//	canonical(label, f1, f2, ...) = ASCII(label) || 0x00 || F(f1) || F(f2) || ...
//	F(x)     = u32be(len(x)) || x
//	list(xs) = u32be(count) || F(x1) || F(x2) || ...   (not wrapped in an outer F)
//
// Field types:
//
//	id16   the 16 raw bytes of an epoch, boot or request id, never hex
//	hash   the 32 raw bytes of a SHA-256 value
//	u64    8 bytes, big-endian, unsigned; a negative value is an error
//	text   the ASCII bytes of a suite name, rule id, image digest or token
//	bytes  the raw bytes of a public key, an encapsulation, a ciphertext, a
//	       nonce, or the exact bytes of a document
//
// Nothing is hashed or signed as JSON. The one place JSON bytes are hashed is
// as an opaque bytes field: the published document in its binding, and a
// custody list and its bundle in the request hash.

var (
	errCanonicalNegative = errors.New("custody: a negative integer has no canonical form")
	errCanonicalText     = errors.New("custody: text in a canonical structure must be ASCII")
	errCanonicalLength   = errors.New("custody: a canonical field or list is too long")
	errCanonicalProof    = errors.New("custody: a possession proof must hold a 64-byte signature")
)

// canonical builds one structure. The first error sticks, and encoded and
// digest report it, so a structure with a field that has no canonical form is
// never hashed or signed.
type canonical struct {
	buf []byte
	err error
}

func newCanonical(label string) *canonical {
	buf := make([]byte, 0, len(label)+1+256)
	buf = append(buf, label...)
	buf = append(buf, 0)
	return &canonical{buf: buf}
}

// u32 appends a 4-byte big-endian length or count.
func (c *canonical) u32(n int) {
	if n < 0 || n > math.MaxUint32 {
		if c.err == nil {
			c.err = errCanonicalLength
		}
		return
	}
	c.buf = binary.BigEndian.AppendUint32(c.buf, uint32(n)) // #nosec G115 -- bounded by the check above.
}

// bytes appends F(b).
func (c *canonical) bytes(b []byte) *canonical {
	c.u32(len(b))
	c.buf = append(c.buf, b...)
	return c
}

// id16 appends the 16 raw bytes of an id as a field.
func (c *canonical) id16(id [idSize]byte) *canonical {
	return c.bytes(id[:])
}

// hash appends the 32 raw bytes of a SHA-256 value as a field.
func (c *canonical) hash(sum [sha256.Size]byte) *canonical {
	return c.bytes(sum[:])
}

// u64 appends an integer as a field of exactly 8 big-endian bytes. A negative
// value is refused here, the one place integers are encoded.
func (c *canonical) u64(v int64) *canonical {
	if v < 0 {
		if c.err == nil {
			c.err = errCanonicalNegative
		}
		return c
	}
	c.u32(8)
	c.buf = binary.BigEndian.AppendUint64(c.buf, uint64(v)) // #nosec G115 -- v is not negative.
	return c
}

// text appends ASCII text as a field.
func (c *canonical) text(s string) *canonical {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			if c.err == nil {
				c.err = errCanonicalText
			}
			return c
		}
	}
	c.u32(len(s))
	c.buf = append(c.buf, s...)
	return c
}

// list appends a count and then each element as a field, with no outer field
// around the list.
func (c *canonical) list(elements [][]byte) *canonical {
	c.u32(len(elements))
	for _, element := range elements {
		c.bytes(element)
	}
	return c
}

// encoded returns the canonical bytes.
func (c *canonical) encoded() ([]byte, error) {
	if c.err != nil {
		return nil, c.err
	}
	return c.buf, nil
}

// digest returns the SHA-256 of the canonical bytes.
func (c *canonical) digest() ([sha256.Size]byte, error) {
	if c.err != nil {
		return [sha256.Size]byte{}, c.err
	}
	return sha256.Sum256(c.buf), nil
}

// epochRecordBytes is the canonical epoch record: version u64, epoch_id id16,
// created_at u64, seal_not_after u64, open_not_after u64, rule text,
// genesis_digest text, genesis_list_issued_at u64.
func epochRecordBytes(r EpochRecord) ([]byte, error) {
	return newCanonical(labelEpoch).
		u64(int64(r.Version)).
		id16(r.EpochID).
		u64(r.CreatedAt).
		u64(r.SealNotAfter).
		u64(r.OpenNotAfter).
		text(r.Rule).
		text(r.GenesisDigest).
		u64(r.GenesisListIssuedAt).
		encoded()
}

// epochSalt is the HKDF salt of an epoch: the SHA-256 of its canonical
// record.
func epochSalt(r EpochRecord) ([sha256.Size]byte, error) {
	encoded, err := epochRecordBytes(r)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// keyIDBytes is the canonical structure behind a key id: suite text, public
// key bytes.
func keyIDBytes(suite string, publicKey []byte) ([]byte, error) {
	return newCanonical(labelKeyID).text(suite).bytes(publicKey).encoded()
}

// keyIDOf is the key id of a public key: the first 16 bytes of the SHA-256
// of its canonical structure.
func keyIDOf(suite string, publicKey []byte) ([idSize]byte, error) {
	encoded, err := keyIDBytes(suite, publicKey)
	if err != nil {
		return [idSize]byte{}, err
	}
	sum := sha256.Sum256(encoded)
	var id [idSize]byte
	copy(id[:], sum[:idSize])
	return id, nil
}

// cardBindingBytes is the canonical peer card: boot_id id16, sign_pub bytes,
// kem_pub bytes.
func cardBindingBytes(boot BootID, signPub, kemPub []byte) ([]byte, error) {
	return newCanonical(labelPeerCard).id16(boot).bytes(signPub).bytes(kemPub).encoded()
}

// cardBinding is what the single nonce of a peer token must be: the SHA-256
// of the canonical peer card.
func cardBinding(boot BootID, signPub, kemPub []byte) ([sha256.Size]byte, error) {
	encoded, err := cardBindingBytes(boot, signPub, kemPub)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// requestHashBytes is the canonical hand-off request: request_id id16,
// created_at u64, boot_id id16, sign_pub bytes, kem_pub bytes, token text,
// have as a list of id16, the SHA-256 of the list document as a hash, the
// SHA-256 of the list bundle as a hash.
func requestHashBytes(id RequestID, createdAt int64, card PeerCard, have []EpochID, listDocument, listBundle []byte) ([]byte, error) {
	held := make([][]byte, 0, len(have))
	for i := range have {
		held = append(held, have[i][:])
	}
	return newCanonical(labelHandoffRequest).
		id16(id).
		u64(createdAt).
		id16(card.BootID).
		bytes(card.SignPub).
		bytes(card.KEMPub).
		text(string(card.Token)).
		list(held).
		hash(sha256.Sum256(listDocument)).
		hash(sha256.Sum256(listBundle)).
		encoded()
}

// requestHash is the SHA-256 of the canonical request. The requester signs
// these 32 bytes, and a response is bound to them.
func requestHash(id RequestID, createdAt int64, card PeerCard, have []EpochID, listDocument, listBundle []byte) ([sha256.Size]byte, error) {
	encoded, err := requestHashBytes(id, createdAt, card, have, listDocument, listBundle)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// responseInfo is the HPKE info of a response: the request hash as a hash,
// the responder's card binding as a hash. The hand-off uses empty additional
// data; everything is bound here.
func responseInfo(request, responderBinding [sha256.Size]byte) ([]byte, error) {
	return newCanonical(labelHandoffResponse).hash(request).hash(responderBinding).encoded()
}

// responseSignatureInput is what a responder signs, as is: the request hash
// as a hash, created_at u64, enc bytes, ciphertext bytes.
func responseSignatureInput(request [sha256.Size]byte, createdAt int64, enc, ciphertext []byte) ([]byte, error) {
	return newCanonical(labelHandoffResponseSig).
		hash(request).
		u64(createdAt).
		bytes(enc).
		bytes(ciphertext).
		encoded()
}

// documentBindingBytes is the canonical binding of the sealing-key document:
// its exact bytes as one field.
func documentBindingBytes(document []byte) ([]byte, error) {
	return newCanonical(labelDocument).bytes(document).encoded()
}

// possessionMessage is what an epoch's possession key signs, as is: the nonce
// as 32 raw bytes, boot_id id16, epoch_id id16, time u64.
func possessionMessage(nonce [possessionNonceSize]byte, boot BootID, epoch EpochID, at int64) ([]byte, error) {
	return newCanonical(labelPossession).
		bytes(nonce[:]).
		id16(boot).
		id16(epoch).
		u64(at).
		encoded()
}

// possessionProof is one epoch's part of a possession answer.
type possessionProof struct {
	epoch     EpochID
	signature []byte
}

// possessionAnswerInput is what the identity key signs in a possession
// answer, as is: the nonce as 32 raw bytes, boot_id id16, time u64, draining
// u64 (0 or 1), then a list whose elements are each the 80 bytes of an epoch
// id followed by that epoch's 64-byte signature.
func possessionAnswerInput(nonce [possessionNonceSize]byte, boot BootID, at int64, draining bool, proofs []possessionProof) ([]byte, error) {
	var drainingFlag int64
	if draining {
		drainingFlag = 1
	}
	elements := make([][]byte, 0, len(proofs))
	for _, proof := range proofs {
		if len(proof.signature) != ed25519.SignatureSize {
			return nil, errCanonicalProof
		}
		element := make([]byte, 0, idSize+ed25519.SignatureSize)
		element = append(element, proof.epoch[:]...)
		element = append(element, proof.signature...)
		elements = append(elements, element)
	}
	return newCanonical(labelPossessionAnswer).
		bytes(nonce[:]).
		id16(boot).
		u64(at).
		u64(drainingFlag).
		list(elements).
		encoded()
}

// shadowFactsInput is what the identity key signs in a shadow fact snapshot,
// as is (Appendix B): v u64 (1), the card binding as a hash, the SHA-256 of
// the card's exact token text as a hash, sample_minute u64, and the facts as
// 4 raw bytes, the 32-bit word big-endian.
func shadowFactsInput(binding [sha256.Size]byte, token []byte, minute int64, facts uint32) ([]byte, error) {
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], facts)
	return newCanonical(labelShadowFacts).
		u64(shadowSnapshotVersion).
		hash(binding).
		hash(sha256.Sum256(token)).
		u64(minute).
		bytes(word[:]).
		encoded()
}

// bootHoldPermitInput is what the pinned independent Ed25519 authority signs
// in a boot-hold clearance permit, as is: v u64 (1), generation u64,
// reservation_sha256 hash, prior_actions_sha256 hash, instance_id text, zone
// text, image_digest text, boot_id id16, challenge as 32 raw bytes,
// required_epochs as a list of id16, not_before u64, expires_at u64.
func bootHoldPermitInput(p BootHoldPermit) ([]byte, error) {
	required := make([][]byte, 0, len(p.RequiredEpochs))
	for i := range p.RequiredEpochs {
		required = append(required, p.RequiredEpochs[i][:])
	}
	return newCanonical(labelBootHoldPermit).
		u64(bootHoldPermitVersion).
		u64(p.Generation).
		hash(p.ReservationDigest).
		hash(p.PriorActionsDigest).
		text(p.InstanceID).
		text(p.Zone).
		text(p.ImageDigest).
		id16(p.BootID).
		bytes(p.Challenge[:]).
		list(required).
		u64(p.NotBefore).
		u64(p.ExpiresAt).
		encoded()
}

// bootHoldChallengeNonce derives a 32-byte single-use challenge nonce from
// this instance's boot id, a strictly increasing per-keyring sequence counter,
// the trusted context generation and 32 fresh random bytes.
func bootHoldChallengeNonce(boot BootID, seq, generation int64, entropy [possessionNonceSize]byte) ([sha256.Size]byte, error) {
	return newCanonical(labelBootHoldChallenge).
		id16(boot).
		u64(seq).
		u64(generation).
		bytes(entropy[:]).
		digest()
}
