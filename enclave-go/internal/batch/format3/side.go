package format3

import "bytes"

// The side fields of shadow (design, "Shadow" and Appendix B). A job created
// while the storage switch is at shadow is stored in today's format, and
// beside it what format 3 would have had. Each of its objects carries one
// more field, added as the object's last field. Today's readers ignore it.
//
// In an artifact:
//
//	,"side":{"epoch":"<32 hex>","wrapped_dek":"<80 base64>"}
//
// In a record:
//
//	,"side":{"epoch":"<32 hex>","schema":<n>,"manifest":"<64 hex>","mac":"<44 base64>"}
//
// In place of either, a note that says why the instance that wrote the object
// could not make the field:
//
//	,"side":{"none":"no_epoch"}
//
// with no_epoch, no_manifest or not_usable.
//
// Nothing decides on these fields: the checks beside a job count what they
// find. The writers here still write one spelling, and the reader takes that
// spelling and reports anything else as unreadable, so that a count is never
// made from bytes this package would not have written.
const (
	sideKey      = `,"side":`
	sideEpoch    = `{"epoch":"`
	sideWrapped  = `","wrapped_dek":"`
	sideSchema   = `","schema":`
	sideManifest = `,"manifest":"`
	sideMAC      = `","mac":"`
	sideNone     = `{"none":"`
	sideClose    = `"}`

	// maxNoteBytes bounds a note's reason while it is read; its value is
	// checked afterwards.
	maxNoteBytes = len(NoteNoManifest)
)

// The reasons of a note.
const (
	// NoteNoEpoch: the instance that created the job found no usable epoch.
	NoteNoEpoch = "no_epoch"
	// NoteNoManifest: the job's manifest could not be written at its
	// create, or this instance has no manifest of the job that it can use.
	NoteNoManifest = "no_manifest"
	// NoteNotUsable: the job has an epoch, and the instance that wrote the
	// object could not use it then.
	NoteNotUsable = "not_usable"
)

// validNote reports whether reason is one of the three reasons of a note.
func validNote(reason string) bool {
	return reason == NoteNoEpoch || reason == NoteNoManifest || reason == NoteNotUsable
}

// SideKind says what a reader found where a side field would be.
type SideKind int

const (
	// SideAbsent: the object has no side field: it holds no `,"side":` at
	// all.
	SideAbsent SideKind = iota
	// SideUnreadable: the last `,"side":` of the object is not followed by a
	// side field of the kind asked for and the object's closing brace. Either
	// the object has a field in another spelling, or those bytes are not a
	// field of the object at all (a value inside another field). This package
	// does not tell the two apart.
	SideUnreadable
	// SideNote: a note.
	SideNote
	// SideArtifact: an artifact's field: an epoch and a wrapped data key.
	SideArtifact
	// SideRecord: a record's field of the schema this code knows.
	SideRecord
	// SideOtherSchema: a record's field that names its epoch and a schema
	// this code does not know. Nothing after the schema is read.
	SideOtherSchema
)

// Side is a side field as a reader found it.
type Side struct {
	Kind SideKind
	// Note is the reason, for SideNote.
	Note string
	// Epoch is the epoch the field names, for SideArtifact, SideRecord and
	// SideOtherSchema.
	Epoch EpochID
	// WrappedDEK is the artifact's data key wrapped under the epoch, for
	// SideArtifact.
	WrappedDEK [WrappedDEKSize]byte
	// Schema is the record field's schema, for SideRecord and
	// SideOtherSchema.
	Schema int64
	// Manifest and MAC are the record field's manifest hash and MAC, for
	// SideRecord.
	Manifest [HashSize]byte
	MAC      [MACSize]byte
}

// ArtifactSideField returns an artifact's side field: the epoch and the data
// key wrapped under it.
func ArtifactSideField(epoch EpochID, wrapped [WrappedDEKSize]byte) []byte {
	out := make([]byte, 0, len(sideEpoch)+2*EpochIDSize+len(sideWrapped)+wrappedDEKText+len(sideClose))
	out = append(out, sideEpoch...)
	out = appendHex(out, epoch[:])
	out = append(out, sideWrapped...)
	out = appendBase64(out, wrapped[:])
	out = append(out, sideClose...)
	return out
}

// RecordSideField returns a record's side field, or ErrValue for a schema
// that has no form.
func RecordSideField(epoch EpochID, schema int64, manifest [HashSize]byte, mac [MACSize]byte) ([]byte, error) {
	if !validInteger(schema) {
		return nil, ErrValue
	}
	out := make([]byte, 0, len(sideEpoch)+2*EpochIDSize+len(sideSchema)+maxIntegerDigits+
		len(sideManifest)+2*HashSize+len(sideMAC)+macText+len(sideClose))
	out = append(out, sideEpoch...)
	out = appendHex(out, epoch[:])
	out = append(out, sideSchema...)
	out = appendInteger(out, schema)
	out = append(out, sideManifest...)
	out = appendHex(out, manifest[:])
	out = append(out, sideMAC...)
	out = appendBase64(out, mac[:])
	out = append(out, sideClose...)
	return out, nil
}

// NoteSideField returns a note, or ErrValue for a reason that is not one of
// the three.
func NoteSideField(reason string) ([]byte, error) {
	if !validNote(reason) {
		return nil, ErrValue
	}
	out := make([]byte, 0, len(sideNone)+len(reason)+len(sideClose))
	out = append(out, sideNone...)
	out = append(out, reason...)
	out = append(out, sideClose...)
	return out, nil
}

// WithSide returns the bytes of a JSON object with a side field added as its
// last field: the object without its closing brace, `,"side":`, the field,
// and the brace. The object is taken as it is, never encoded again: it has to
// end with the closing brace of an object that holds at least one field.
// Its bytes are a prefix of the result, so the bytes "without the field" of
// the result are the object.
func WithSide(object, field []byte) ([]byte, error) {
	n := len(object)
	if n < 3 || object[0] != '{' || object[n-1] != '}' || object[n-2] == '{' {
		return nil, ErrValue
	}
	out := make([]byte, 0, n+len(sideKey)+len(field))
	out = append(out, object[:n-1]...)
	out = append(out, sideKey...)
	out = append(out, field...)
	out = append(out, '}')
	return out, nil
}

// CutSide finds the side field of a stored object, a record when record is
// true and an artifact otherwise, as SideOf does. It also returns the
// object's bytes without the field, which are the bytes before `,"side":`
// followed by the closing brace: a copy, which never shares memory with
// stored. When the object has no readable field (SideAbsent, SideUnreadable),
// the bytes returned are the stored ones.
func CutSide(stored []byte, record bool) ([]byte, Side) {
	at, side := findSide(stored, record)
	if side.Kind == SideAbsent || side.Kind == SideUnreadable {
		return stored, side
	}
	without := make([]byte, 0, at+1)
	without = append(without, stored[:at]...)
	without = append(without, '}')
	return without, side
}

// SideOf finds the side field of a stored object, a record when record is
// true and an artifact otherwise, and copies nothing. The field is the
// object's last field: the last `,"side":` of the bytes, followed by the
// field and the object's closing brace.
func SideOf(stored []byte, record bool) Side {
	_, side := findSide(stored, record)
	return side
}

// findSide returns where the last `,"side":` of the bytes begins and what
// follows it.
func findSide(stored []byte, record bool) (int, Side) {
	at := bytes.LastIndex(stored, []byte(sideKey))
	if at < 0 {
		return at, Side{Kind: SideAbsent}
	}
	n := len(stored)
	if stored[n-1] != '}' || at+len(sideKey) > n-1 {
		return at, Side{Kind: SideUnreadable}
	}
	return at, parseSide(stored[at+len(sideKey):n-1], record)
}

// parseSide reads one side field: exactly the bytes its writer writes, but
// for a record field of another schema, of which only the epoch and the
// schema are read.
func parseSide(field []byte, record bool) Side {
	unreadable := Side{Kind: SideUnreadable}
	if bytes.HasPrefix(field, []byte(sideNone)) {
		r := newReader(field)
		r.literal(sideNone)
		reason := r.text(maxNoteBytes)
		r.literal(sideClose)
		if !r.end() || !validNote(reason) {
			return unreadable
		}
		return Side{Kind: SideNote, Note: reason}
	}
	var side Side
	r := newReader(field)
	r.literal(sideEpoch)
	r.hex(side.Epoch[:])
	if !record {
		r.literal(sideWrapped)
		r.base64(side.WrappedDEK[:])
		r.literal(sideClose)
		if !r.end() {
			return unreadable
		}
		side.Kind = SideArtifact
		return side
	}
	r.literal(sideSchema)
	side.Schema = r.integer()
	if r.bad {
		return unreadable
	}
	if side.Schema != RecordSchema {
		// A schema this code does not know: what follows is that schema's,
		// and is not read here.
		return Side{Kind: SideOtherSchema, Epoch: side.Epoch, Schema: side.Schema}
	}
	r.literal(sideManifest)
	r.hex(side.Manifest[:])
	r.literal(sideMAC)
	r.base64(side.MAC[:])
	r.literal(sideClose)
	if !r.end() {
		return unreadable
	}
	side.Kind = SideRecord
	return side
}
