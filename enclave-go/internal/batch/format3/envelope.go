package format3

import "encoding/base64"

// A format 3 job record as stored, an envelope around the record's JSON:
//
//	{"format":3,"schema":<n>,"epoch":"<32 hex>","manifest":"<64 hex>","record":"<base64>","mac":"<44 base64>"}
//
// An object is a format 3 record only if it is exactly these bytes for some
// values. Anything else is for today's decoder to accept or refuse: a record
// of today's shape with a "format" field added is not this, and neither is an
// envelope with one field more.
const (
	envelopeOpen     = `{"format":3,"schema":`
	envelopeEpoch    = `,"epoch":"`
	envelopeManifest = `","manifest":"`
	envelopeRecord   = `","record":"`
	envelopeMAC      = `","mac":"`
	envelopeClose    = `"}`

	// envelopeTailBytes is the length of what follows the record's base64.
	envelopeTailBytes = len(envelopeMAC) + macText + len(envelopeClose)

	// envelopeFixedBytes is the length of a stored envelope without its
	// schema's digits and its record's base64.
	envelopeFixedBytes = len(envelopeOpen) + len(envelopeEpoch) + 2*EpochIDSize +
		len(envelopeManifest) + 2*HashSize + len(envelopeRecord) + envelopeTailBytes
)

// Envelope is a format 3 job record.
type Envelope struct {
	// Schema numbers the layout of the record inside. This code writes and
	// knows RecordSchema. An envelope with another number is still an
	// envelope: its reader passes the job over.
	Schema int64
	// Epoch is the job's epoch.
	Epoch EpochID
	// Manifest is the SHA-256 of the manifest's plaintext.
	Manifest [HashSize]byte
	// Record is the record's JSON, byte for byte as it was written.
	Record []byte
	// MAC is HMAC-SHA-256 under the epoch's record key over MACInput.
	MAC [MACSize]byte
}

// MACInput returns what the envelope's MAC is computed over for the object
// stored under name: that name and every field but the MAC. The same record
// under another name, or beside another manifest, has another input.
func (e Envelope) MACInput(name string) ([]byte, error) {
	return RecordMACInput(name, e.Schema, e.Epoch, e.Manifest, e.Record)
}

// Encode returns the envelope's stored bytes.
func (e Envelope) Encode() ([]byte, error) {
	return e.encode(MaxObjectBytes)
}

// encode is Encode with the size limit as a parameter, so that the limit can
// be tested without an object of its size. It is a seam for tests, called
// with limits that are at least zero.
func (e Envelope) encode(limit int) ([]byte, error) {
	if !validInteger(e.Schema) || len(e.Record) == 0 {
		return nil, ErrValue
	}
	// The size is known before the envelope is built: the record's base64
	// and what stands around it. A record that does not fit is refused here.
	if len(e.Record) > limit {
		return nil, ErrTooLarge
	}
	schema := appendInteger(nil, e.Schema)
	size := envelopeFixedBytes + len(schema) + base64.StdEncoding.EncodedLen(len(e.Record))
	if size > limit {
		return nil, ErrTooLarge
	}
	out := make([]byte, 0, size)
	out = append(out, envelopeOpen...)
	out = append(out, schema...)
	out = append(out, envelopeEpoch...)
	out = appendHex(out, e.Epoch[:])
	out = append(out, envelopeManifest...)
	out = appendHex(out, e.Manifest[:])
	out = append(out, envelopeRecord...)
	out = appendBase64(out, e.Record)
	out = append(out, envelopeMAC...)
	out = appendBase64(out, e.MAC[:])
	out = append(out, envelopeClose...)
	return out, nil
}

// MaxRecordBytes is the largest record that fits an envelope beside the
// given schema: the store's limit for one object, less what stands around
// the record, at three bytes for every four of base64. For a schema of one
// to four digits it is 201,326,433, and three bytes fewer for each further
// group of up to four digits: 201,326,424 for one of sixteen. It is zero for
// a schema that no envelope can carry (a negative one, or one over 2^53): no
// record fits beside it.
func MaxRecordBytes(schema int64) int {
	return maxRecordBytes(schema, MaxObjectBytes)
}

// maxRecordBytes is MaxRecordBytes for any limit. Zero means that no record
// fits: the schema has no form, or the limit does not cover what stands
// around a record and the four characters that the base64 of the smallest
// record takes.
func maxRecordBytes(schema int64, limit int) int {
	if !validInteger(schema) {
		return 0
	}
	around := envelopeFixedBytes + len(appendInteger(nil, schema))
	if limit < around {
		return 0
	}
	return (limit - around) / 4 * 3
}

// ParseEnvelope reads a stored record as a format 3 envelope. It reports
// false for everything that is not exactly what Encode writes, an object
// over the size limit included; such an object is not a format 3 record. The
// returned Record is a new slice. Nothing is verified here: the MAC is the
// caller's to check, against MACInput for the name the object was read
// under.
func ParseEnvelope(stored []byte) (Envelope, bool) {
	return parseEnvelope(stored, MaxObjectBytes)
}

// parseEnvelope is ParseEnvelope with the size limit as a parameter. The
// size is checked before a byte is looked at.
func parseEnvelope(stored []byte, limit int) (Envelope, bool) {
	if len(stored) > limit {
		return Envelope{}, false
	}
	var e Envelope
	r := newReader(stored)
	r.literal(envelopeOpen)
	e.Schema = r.integer()
	r.literal(envelopeEpoch)
	r.hex(e.Epoch[:])
	r.literal(envelopeManifest)
	r.hex(e.Manifest[:])
	r.literal(envelopeRecord)
	text := r.tail(envelopeTailBytes)
	r.literal(envelopeMAC)
	r.base64(e.MAC[:])
	r.literal(envelopeClose)
	if !r.end() {
		return Envelope{}, false
	}
	record, ok := decodeBase64Any(text)
	if !ok || len(record) == 0 {
		return Envelope{}, false
	}
	e.Record = record
	return e, true
}
