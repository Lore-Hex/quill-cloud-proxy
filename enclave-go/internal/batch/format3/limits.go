package format3

import "errors"

// Sizes and limits. They are compiled constants: no option and no stored
// value changes one.
const (
	// EpochIDSize: an epoch id is 16 bytes (step 1).
	EpochIDSize = 16

	// HashSize: the size of a SHA-256 value.
	HashSize = 32

	// DEKSize: a data key is 32 bytes, for AES-256-GCM.
	DEKSize = 32

	// NonceSize and TagSize are those of AES-256-GCM as used here.
	NonceSize = 12
	TagSize   = 16

	// WrappedDEKSize: step 1's wrap of a data key is its 12-byte nonce, the
	// 32 encrypted bytes and the 16-byte tag.
	WrappedDEKSize = NonceSize + DEKSize + TagSize

	// MACSize: the record MAC is HMAC-SHA-256.
	MACSize = 32

	// MaxObjectBytes bounds an artifact and a record envelope as stored. It
	// is the store's limit for one object.
	MaxObjectBytes = 256 << 20

	// MaxManifestBytes bounds a manifest's plaintext.
	MaxManifestBytes = 16 << 10

	// MaxMarkerBytes bounds the marker of a job given up.
	MaxMarkerBytes = 4 << 10

	// MaxMarkBytes bounds a holder mark and a clock mark.
	MaxMarkBytes = 64

	// MaxModelBytes and MaxEndpointBytes bound those two texts of a
	// manifest.
	MaxModelBytes    = 1024
	MaxEndpointBytes = 256

	// maxTermBytes bounds each text among a Pool order's terms.
	maxTermBytes = 128

	// maxInteger: an integer in an object is a whole number from 0 to 2^53,
	// the range every JSON reader keeps exact (step 1's rule).
	maxInteger int64 = 1 << 53

	// maxIntegerDigits is the number of digits of 2^53.
	maxIntegerDigits = 16

	// RecordFormat is the value of a record envelope's format field.
	RecordFormat = 3

	// RecordSchema is the one layout of the record inside an envelope that
	// this code writes and knows.
	RecordSchema = 1

	// managedDeadlineSeconds: a managed job's deadline is 24 hours after its
	// create.
	managedDeadlineSeconds int64 = 24 * 60 * 60

	// poolDeadlineMarginSeconds: a Pool job's deadline is at most its create
	// time plus the lifetime asked for plus one hour.
	poolDeadlineMarginSeconds int64 = 60 * 60
)

// The errors of this package. Their text is fixed: nothing from an object is
// ever copied into an error.
var (
	// ErrTooLarge: the object is over its size limit. It is checked before
	// anything else.
	ErrTooLarge = errors.New("format3: the object is over its size limit")

	// ErrSpelling: the bytes are not the one spelling of the object asked
	// for.
	ErrSpelling = errors.New("format3: the bytes are not the one spelling of this object")

	// ErrValue: a value has no place in the object: a text with a character
	// that cannot be stored, a number outside its range, an id of the wrong
	// form, or fields that contradict each other.
	ErrValue = errors.New("format3: a value has no place in this object")

	// ErrKey: the data key is not 32 bytes.
	ErrKey = errors.New("format3: a data key must be 32 bytes")

	// ErrOpen: the content does not open under this key, this batch id and
	// this object name.
	ErrOpen = errors.New("format3: the content does not open")
)
