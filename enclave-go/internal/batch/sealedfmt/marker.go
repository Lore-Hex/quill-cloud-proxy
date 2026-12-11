package sealedfmt

import "strings"

// The deletion marker at deleted/<batch id>.json:
//
//	{"v":1,"batch_id":"..","owner":"<64 hex>","by":"owner","at":<unix>}
//
// It holds no content. owner is the key hash of the job's owner, there to
// know the owner once the job's objects are gone; it is 64 zeros, which no
// caller's key hashes to, when nothing stated one. A marker authorizes
// nothing but the removal of the objects of the job it names, by name.
const (
	markerOpen  = `{"v":1,"batch_id":"`
	markerOwner = `","owner":"`
	markerBy    = `","by":"`
	markerAt    = `","at":`
	markerClose = `}`

	// The two writers of a marker: the job's owner, and the deletion task
	// once the job's 7 days are over.
	ByOwner = "owner"
	ByAge   = "age"

	// ZeroOwner is the owner of a marker when nothing states one.
	ZeroOwner = "0000000000000000000000000000000000000000000000000000000000000000"

	maxByBytes  = len(ByOwner)
	ownerDigits = 2 * HashSize
)

// DeletionMarker is a job's deletion marker.
type DeletionMarker struct {
	BatchID string
	Owner   string
	By      string
	At      int64
}

func (m DeletionMarker) valid() bool {
	return validBatchID(m.BatchID) && validHex(m.Owner, ownerDigits) &&
		(m.By == ByOwner || m.By == ByAge) && m.At >= 1 && validInteger(m.At)
}

// Encode returns the marker in its one spelling.
func (m DeletionMarker) Encode() ([]byte, error) {
	if !m.valid() {
		return nil, ErrValue
	}
	out := make([]byte, 0, 192)
	out = append(out, markerOpen...)
	out = append(out, m.BatchID...)
	out = append(out, markerOwner...)
	out = append(out, m.Owner...)
	out = append(out, markerBy...)
	out = append(out, m.By...)
	out = append(out, markerAt...)
	out = appendInteger(out, m.At)
	return append(out, markerClose...), nil
}

// ParseDeletionMarker reads a deletion marker. It accepts the bytes Encode
// writes and nothing else.
func ParseDeletionMarker(stored []byte) (DeletionMarker, error) {
	if len(stored) > MaxDeletionMarkerBytes {
		return DeletionMarker{}, ErrTooLarge
	}
	var m DeletionMarker
	r := newReader(stored)
	r.literal(markerOpen)
	m.BatchID = r.text(maxBatchIDBytes)
	r.literal(markerOwner)
	m.Owner = r.text(ownerDigits)
	r.literal(markerBy)
	m.By = r.text(maxByBytes)
	r.literal(markerAt)
	m.At = r.integer()
	r.literal(markerClose)
	if !r.end() {
		return DeletionMarker{}, ErrSpelling
	}
	if !m.valid() {
		return DeletionMarker{}, ErrValue
	}
	return m, nil
}

// DeletionMarkerCounts reports whether the object stored under name (under
// trustedrouter-batches/v1/) is a deletion marker that counts: it is read in
// its one spelling, and name is deleted/<batch id>.json of its own batch_id.
// A marker under another name names nothing.
func DeletionMarkerCounts(name string, stored []byte) (DeletionMarker, bool) {
	if !strings.HasPrefix(name, "deleted/") {
		return DeletionMarker{}, false
	}
	m, err := ParseDeletionMarker(stored)
	if err != nil {
		return DeletionMarker{}, false
	}
	want, err := DeletionMarkerName(m.BatchID)
	if err != nil || name != want {
		return DeletionMarker{}, false
	}
	return m, true
}
