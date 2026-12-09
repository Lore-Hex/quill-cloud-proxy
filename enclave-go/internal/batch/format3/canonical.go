package format3

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
)

// The canonical structures of step 2, whole (design, Appendix B). Everything
// that a wrap, an encryption or a MAC of format 3 is bound to is built in
// this file and nowhere else, so that the bytes can be compared with the
// appendix in one place. The encoding is step 1's (Appendix A):
//
//	canonical(label, f1, f2, ...) = ASCII(label) || 0x00 || F(f1) || F(f2) || ...
//	F(x) = u32be(len(x)) || x
//
// Field types:
//
//	text   the ASCII bytes of a batch id, an object's full name in the bucket
//	       or an owner's key hash, as stored
//	id16   the 16 raw bytes of an epoch id, never hex
//	hash   the 32 raw bytes of a SHA-256 value
//	u64    8 bytes, big-endian, unsigned; a negative value is an error
//	bytes  raw bytes, as they are
//
// Every field carries its length, so no two different lists of fields give
// the same bytes, whatever the fields hold.

// The labels. Each is used for exactly one structure.
const (
	labelManifestKey = "trustedrouter-sealed-v1/batch-manifest-key"
	labelContentKey  = "trustedrouter-sealed-v1/batch-key"
	labelArtifact    = "trustedrouter-sealed-v1/batch-artifact"
	labelRecord      = "trustedrouter-sealed-v1/batch-record"
	labelRecordSide  = "trustedrouter-sealed-v1/batch-record-side"
)

var (
	errCanonicalNegative = errors.New("format3: a negative integer has no canonical form")
	errCanonicalText     = errors.New("format3: text in a canonical structure must be ASCII")
	errCanonicalLength   = errors.New("format3: a canonical field is too long")
)

// canonical builds one structure. The first error sticks and encoded reports
// it, so a structure with a field that has no canonical form is never used.
type canonical struct {
	buf []byte
	err error
}

func newCanonical(label string, room int) *canonical {
	buf := make([]byte, 0, len(label)+1+room)
	buf = append(buf, label...)
	buf = append(buf, 0)
	return &canonical{buf: buf}
}

// length appends a field's 4-byte big-endian length.
func (c *canonical) length(n int) {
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
	c.length(len(b))
	c.buf = append(c.buf, b...)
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
	c.length(len(s))
	c.buf = append(c.buf, s...)
	return c
}

// id16 appends the 16 raw bytes of an epoch id as a field.
func (c *canonical) id16(id EpochID) *canonical {
	return c.bytes(id[:])
}

// hash appends the 32 raw bytes of a SHA-256 value as a field.
func (c *canonical) hash(sum [HashSize]byte) *canonical {
	return c.bytes(sum[:])
}

// u64 appends an integer as a field of exactly 8 big-endian bytes.
func (c *canonical) u64(v int64) *canonical {
	if v < 0 {
		if c.err == nil {
			c.err = errCanonicalNegative
		}
		return c
	}
	c.length(8)
	c.buf = binary.BigEndian.AppendUint64(c.buf, uint64(v)) // #nosec G115 -- v is not negative.
	return c
}

// encoded returns the canonical bytes.
func (c *canonical) encoded() ([]byte, error) {
	if c.err != nil {
		return nil, c.err
	}
	return c.buf, nil
}

// validAnyBatchID reports whether id is a batch id of either kind.
func validAnyBatchID(id string) bool {
	_, ok := KindOfBatchID(id)
	return ok
}

// validName reports whether name can be an object's full name: 1 to 1024
// bytes of text.
func validName(name string) bool {
	return validText(name, maxNameBytes)
}

// ManifestKeyAAD is the additional data of the wrap of a manifest's data
// key: the batch id.
func ManifestKeyAAD(batchID string) ([]byte, error) {
	if !validAnyBatchID(batchID) {
		return nil, ErrValue
	}
	return newCanonical(labelManifestKey, 4+len(batchID)).
		text(batchID).
		encoded()
}

// ContentKeyAAD is the additional data of the wrap of a content data key:
// the batch id, the owner's key hash and the SHA-256 of the manifest's
// plaintext. A reader supplies all three itself, so beside another manifest
// or for another caller the unwrap fails.
func ContentKeyAAD(batchID, owner string, manifestHash [HashSize]byte) ([]byte, error) {
	if !validAnyBatchID(batchID) || !ValidOwner(owner) {
		return nil, ErrValue
	}
	return newCanonical(labelContentKey, 12+len(batchID)+len(owner)+HashSize).
		text(batchID).
		text(owner).
		hash(manifestHash).
		encoded()
}

// ArtifactAAD is the additional data of a format 3 artifact's encryption:
// the batch id and the object's full name in the bucket. An artifact opens
// under its own name only.
func ArtifactAAD(batchID, name string) ([]byte, error) {
	if !validAnyBatchID(batchID) || !validName(name) {
		return nil, ErrValue
	}
	return newCanonical(labelArtifact, 8+len(batchID)+len(name)).
		text(batchID).
		text(name).
		encoded()
}

// RecordMACInput is what the MAC of a format 3 record envelope is computed
// over, used as it is: the object's full name and every field of the
// envelope but the MAC, the exact bytes of the record among them.
func RecordMACInput(name string, schema int64, epoch EpochID, manifestHash [HashSize]byte, record []byte) ([]byte, error) {
	if !validName(name) || !validInteger(schema) {
		return nil, ErrValue
	}
	return newCanonical(labelRecord, 48+len(name)+EpochIDSize+HashSize+len(record)).
		text(name).
		u64(RecordFormat).
		u64(schema).
		id16(epoch).
		hash(manifestHash).
		bytes(record).
		encoded()
}

// RecordSideMACInput is what the MAC in a record's side field is computed
// over in shadow, used as it is: the object's full name, the schema, the
// epoch, the manifest hash, and the SHA-256 of the record's stored bytes
// without the side field.
func RecordSideMACInput(name string, schema int64, epoch EpochID, manifestHash [HashSize]byte, recordWithoutSide []byte) ([]byte, error) {
	if !validName(name) || !validInteger(schema) {
		return nil, ErrValue
	}
	return newCanonical(labelRecordSide, 40+len(name)+EpochIDSize+2*HashSize).
		text(name).
		u64(schema).
		id16(epoch).
		hash(manifestHash).
		hash(sha256.Sum256(recordWithoutSide)).
		encoded()
}
