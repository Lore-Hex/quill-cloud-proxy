package format3

// The marker of a job given up, lost/<batch id>.json:
//
//	{"v":1,"batch_id":"..","epoch":"<32 hex>","owner":"<64 hex>","phase":"marked","at":<unix>}
//
// and once it is closed:
//
//	{"v":1,"batch_id":"..","epoch":"<32 hex>","owner":"<64 hex>","phase":"closed","at":<unix>,"released":"all"}
//
// A marker is not authenticated. Whoever takes one up takes the batch id from
// the object's name and nothing from the marker but the owner's key hash.
const (
	markerOpen     = `{"v":1,"batch_id":"`
	markerEpoch    = `","epoch":"`
	markerOwner    = `","owner":"`
	markerPhase    = `","phase":"`
	markerAt       = `","at":`
	markerReleased = `,"released":"`
	markerClosed   = `"}`
	markerMarked   = `}`

	// The two phases of a marker.
	PhaseMarked = "marked"
	PhaseClosed = "closed"

	// What a closed marker says was released: everything, a part, or
	// nothing. It says all when there was nothing to release.
	ReleasedAll  = "all"
	ReleasedPart = "part"
	ReleasedNone = "none"

	// maxPhaseBytes and maxReleasedBytes bound those texts while they are
	// read; their values are checked afterwards.
	maxPhaseBytes    = len(PhaseMarked)
	maxReleasedBytes = len(ReleasedNone)
)

// Marker is the marker of a job given up.
type Marker struct {
	// BatchID is the job's id, of either kind.
	BatchID string
	// Epoch is the epoch the job's record named.
	Epoch EpochID
	// Owner is the owner's key hash as the job's record gave it.
	Owner string
	// Phase is PhaseMarked or PhaseClosed.
	Phase string
	// At is the time of this write in Unix seconds.
	At int64
	// Released is set exactly when the marker is closed: ReleasedAll,
	// ReleasedPart or ReleasedNone.
	Released string
}

// valid reports whether the marker can be stored.
func (m Marker) valid() bool {
	if !validAnyBatchID(m.BatchID) || !ValidOwner(m.Owner) || m.At < 1 || !validInteger(m.At) {
		return false
	}
	switch m.Phase {
	case PhaseMarked:
		return m.Released == ""
	case PhaseClosed:
		return m.Released == ReleasedAll || m.Released == ReleasedPart || m.Released == ReleasedNone
	default:
		return false
	}
}

// Encode returns the marker's stored bytes, or ErrValue for a marker that
// cannot be stored. Every marker it writes is far inside MaxMarkerBytes.
func (m Marker) Encode() ([]byte, error) {
	if !m.valid() {
		return nil, ErrValue
	}
	out := make([]byte, 0, 256)
	out = append(out, markerOpen...)
	out = append(out, m.BatchID...)
	out = append(out, markerEpoch...)
	out = appendHex(out, m.Epoch[:])
	out = append(out, markerOwner...)
	out = append(out, m.Owner...)
	out = append(out, markerPhase...)
	out = append(out, m.Phase...)
	out = append(out, markerAt...)
	out = appendInteger(out, m.At)
	if m.Phase == PhaseClosed {
		out = append(out, markerReleased...)
		out = append(out, m.Released...)
		out = append(out, markerClosed...)
	} else {
		out = append(out, markerMarked...)
	}
	return out, nil
}

// ParseMarker reads a stored marker. It accepts the bytes Encode writes and
// nothing else: bytes in another spelling are refused with ErrSpelling, and
// a marker that Encode would not have written with ErrValue.
func ParseMarker(stored []byte) (Marker, error) {
	if len(stored) > MaxMarkerBytes {
		return Marker{}, ErrTooLarge
	}
	var m Marker
	r := newReader(stored)
	r.literal(markerOpen)
	m.BatchID = r.text(maxBatchIDBytes)
	r.literal(markerEpoch)
	r.hex(m.Epoch[:])
	r.literal(markerOwner)
	m.Owner = r.text(ownerHexSize)
	r.literal(markerPhase)
	m.Phase = r.text(maxPhaseBytes)
	r.literal(markerAt)
	m.At = r.integer()
	if m.Phase == PhaseClosed {
		r.literal(markerReleased)
		m.Released = r.text(maxReleasedBytes)
		r.literal(markerClosed)
	} else {
		r.literal(markerMarked)
	}
	if !r.end() {
		return Marker{}, ErrSpelling
	}
	if !m.valid() {
		return Marker{}, ErrValue
	}
	return m, nil
}

// holderMark is the content of a holder mark and of a clock mark. A mark has
// no content that matters: what counts is the time the store records for it.
const holderMark = `{"v":1}`

// HolderMark returns the bytes of a holder mark or a clock mark.
func HolderMark() []byte {
	return []byte(holderMark)
}
