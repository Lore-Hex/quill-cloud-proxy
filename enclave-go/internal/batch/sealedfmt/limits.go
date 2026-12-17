package sealedfmt

import (
	"crypto/ed25519"
	"errors"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// Sizes and limits (Appendix C and "Limits, answers and log lines"). They are
// compiled constants: no option and no stored value changes one.
const (
	// HashSize is the size of a SHA-256 value.
	HashSize = format3.HashSize

	// SignatureSize is the size of an Ed25519 signature: a receipt, a
	// refusal's, an answer's, a detail's and a summary's.
	SignatureSize = ed25519.SignatureSize

	// SealIDSize: a seal id is 16 random bytes that the client chose.
	SealIDSize = 16

	// MaxHeaderBytes bounds the header.
	MaxHeaderBytes = 4 << 10

	// MaxReadHeadersBytes bounds the values of TR-Sealed-Header and
	// TR-Sealed-Enc together, as a read carries them.
	MaxReadHeadersBytes = 8 << 10

	// MaxRequests bounds the requests of a batch, as today.
	MaxRequests = 50_000

	// MaxCreateBytes bounds a create's serialized HTTP body.
	MaxCreateBytes = 10 << 20

	// MaxSealBlockBytes bounds the seal block of a create, wherever it sits.
	MaxSealBlockBytes = 4 << 10

	// MaxSealObjectBytes bounds the seal object in the API's answers.
	MaxSealObjectBytes = 4 << 10

	// MaxStoredReceiptBytes bounds the stored receipt.
	MaxStoredReceiptBytes = 4 << 10

	// MaxRefusalBytes bounds a signed refusal.
	MaxRefusalBytes = 4 << 10

	// MaxDetailBytes bounds the sealed detail of a validation error.
	MaxDetailBytes = 16 << 10

	// MaxDetailPlaintextBytes bounds the plaintext of that detail, and
	// MaxDetailMessageBytes its message.
	MaxDetailPlaintextBytes = 8 << 10
	MaxDetailMessageBytes   = 4096

	// MaxManifestBytes bounds a manifest's plaintext, as in step 2.
	MaxManifestBytes = format3.MaxManifestBytes

	// MaxStoredAnswerBytes bounds a stored answer, the store's limit for one
	// object, and MaxReturnedAnswerBytes an answer as the API returns it.
	MaxStoredAnswerBytes   = format3.MaxObjectBytes
	MaxReturnedAnswerBytes = MaxStoredAnswerBytes

	// MaxAnswerPlaintextBytes bounds an answer before it is sealed, as today.
	MaxAnswerPlaintextBytes = 64 << 20

	// MaxSummaryBytes bounds the final summary.
	MaxSummaryBytes = 4 << 20

	// MaxDeletionMarkerBytes bounds the deletion marker.
	MaxDeletionMarkerBytes = 4 << 10

	// MaxHandedOnBytes bounds an answer that hands a stored receipt on, and
	// MaxRefusalAnswerBytes the body of 409 sealing_key_expired. A client
	// checks the size before it parses either.
	MaxHandedOnBytes      = 4 << 10
	MaxRefusalAnswerBytes = 4 << 10

	// MaxRejectedAnswerBytes bounds the body of 400 sealed_request_rejected:
	// the detail's limit and the bytes the gateway writes around it.
	MaxRejectedAnswerBytes = MaxDetailBytes + len(rejectedOpen) + len(rejectedClose)

	// MinSealedCiphertextBytes: a sealed request, an answer's and a detail's
	// ciphertext hold at least one byte and the 16-byte tag.
	MinSealedCiphertextBytes = 17

	// RecordSchema is the schema of a record envelope whose manifest is this
	// package's ("v":2).
	RecordSchema = 2

	// maxTermBytes bounds each Pool term of the header, as the manifest
	// bounds the texts of an order's terms.
	maxTermBytes = 128

	// maxInteger: an integer of an object is a whole number from 0 to 2^53,
	// the range every JSON reader keeps exact (Appendix B).
	maxInteger int64 = 1 << 53

	// maxIntegerDigits is the number of digits of 2^53.
	maxIntegerDigits = 16

	// headerVersion is the header's v.
	headerVersion = 1

	// managedDeadlineSeconds and poolDeadlineMarginSeconds are step 2's: a
	// manifest's deadline_bound is created_at plus 86400 for a managed job,
	// and created_at plus the lifetime plus 3600 for a Pool job.
	managedDeadlineSeconds    int64 = 24 * 60 * 60
	poolDeadlineMarginSeconds int64 = 60 * 60
)

// The errors of this package. Their text is fixed: nothing from an object or
// a request is ever copied into an error.
var (
	// ErrTooLarge: the bytes are over their limit. It is checked before
	// anything else.
	ErrTooLarge = errors.New("sealedfmt: the bytes are over their size limit")

	// ErrSpelling: the bytes are not the one spelling of the object.
	ErrSpelling = errors.New("sealedfmt: the bytes are not the one spelling of this object")

	// ErrValue: a value has no place in the object: a text with a character
	// that cannot be stored, a number that is not whole or outside its range,
	// an id of the wrong form, an unknown suite, or fields that contradict
	// each other.
	ErrValue = errors.New("sealedfmt: a value has no place in this object")

	// ErrFields: an object does not have exactly its members: one is
	// missing, one is unknown, or (in a create) they are out of order.
	ErrFields = errors.New("sealedfmt: the object does not have exactly its members")

	// ErrDuplicate: a create gives a member twice.
	ErrDuplicate = errors.New("sealedfmt: a member is given twice")

	// ErrNotJSON: the bytes are not one JSON value.
	ErrNotJSON = errors.New("sealedfmt: the bytes are not JSON")

	// ErrNotUTF8: the bytes are not valid UTF-8.
	ErrNotUTF8 = errors.New("sealedfmt: the bytes are not valid UTF-8")

	// ErrByteOrderMark: the bytes begin with a byte order mark, which is not
	// JSON's white space.
	ErrByteOrderMark = errors.New("sealedfmt: the bytes begin with a byte order mark")

	// ErrRequest: an element of a sealed create's requests is not the base64
	// of a ciphertext in a JSON string without escapes, or there are none.
	ErrRequest = errors.New("sealedfmt: a sealed request is not in its form")

	// ErrCount: a count is not the batch's: a create's count is not its
	// number of requests, or a summary's is not its header's.
	ErrCount = errors.New("sealedfmt: a count is not the batch's")

	// ErrResultKeyUnusable: the result key's suite cannot seal to it (a trial
	// encapsulation fails).
	ErrResultKeyUnusable = errors.New("sealedfmt: the suite cannot seal to the result key")

	// ErrOpen: a ciphertext does not open under this key and this context.
	ErrOpen = errors.New("sealedfmt: the ciphertext does not open")

	// ErrSignature: a signature does not verify, or does not have its size.
	ErrSignature = errors.New("sealedfmt: the signature does not verify")

	// ErrSign: the signer failed or gave a value that is not a signature.
	ErrSign = errors.New("sealedfmt: the signer gave no signature")

	// ErrAnswer: an answer of the API is not the answer asked about: another
	// code, or without the object it carries.
	ErrAnswer = errors.New("sealedfmt: the answer is not the one expected")

	// ErrNotSealed: an answer about a sealed batch does not say that sealed
	// is true: a handed-on receipt, or a read of the finished job.
	ErrNotSealed = errors.New("sealedfmt: the answer does not say the batch is sealed")

	// ErrEncLength: an answer's or a detail's enc is not of the length of
	// the result key's suite. It is refused before its signature is checked
	// and before anything is opened.
	ErrEncLength = errors.New("sealedfmt: an enc is not of the result key's suite's length")

	// ErrBatchID: an object names another batch than the client's.
	ErrBatchID = errors.New("sealedfmt: the object names another batch")

	// ErrHeaderHash: an object names another header than the client's.
	ErrHeaderHash = errors.New("sealedfmt: the object names another header")

	// ErrEpoch: a summary names another epoch than the client's.
	ErrEpoch = errors.New("sealedfmt: the object names another epoch")

	// ErrKept: a summary's kept does not name every index of the batch
	// exactly once.
	ErrKept = errors.New("sealedfmt: kept does not name every index exactly once")

	// ErrAnswerSet: the answers are not exactly one for every index.
	ErrAnswerSet = errors.New("sealedfmt: the answers are not one for every index")

	// ErrRun: an answer is of another run than the one that counts.
	ErrRun = errors.New("sealedfmt: the answer is of another run")

	// ErrDetailPlaintext: a validation error's detail opened, and its
	// plaintext breaks a rule of its own.
	ErrDetailPlaintext = errors.New("sealedfmt: the detail's plaintext breaks a rule")
)
