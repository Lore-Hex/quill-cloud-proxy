package sealedfmt

import (
	"crypto/hpke"
	"encoding/base64"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// The stored answer of item i:
//
//	{"v":1,"index":<i>,"run":"<run, or empty>","enc":"<base64>","ciphertext":"<base64>",
//	 "sig":"<base64 of 64 bytes>","state":{<a format 3 artifact>}}
//
// and the answer as the API returns it, which is the stored answer without v
// and state:
//
//	{"index":<i>,"run":"..","enc":"..","ciphertext":"..","sig":".."}
//
// An answer is one single-shot HPKE message to the result key with the info
// AnswerInfo and empty additional data, signed by the epoch over
// AnswerSignatureInput. Beside it, in the same object, goes the item's state
// under the held key, which this package does not open.
const (
	storedAnswerOpen     = `{"v":1,"index":`
	returnedAnswerOpen   = `{"index":`
	answerRun            = `,"run":"`
	answerEnc            = `","enc":"`
	answerCiphertext     = `","ciphertext":"`
	answerSig            = `","sig":"`
	storedAnswerState    = `","state":`
	storedAnswerClose    = `}`
	returnedAnswerClose  = `"}`
	maxRunBytes          = 2*19 + 1
	storedAnswerTailSize = len(storedAnswerClose)
)

// Answer is one sealed answer: where it stands, its encapsulation, its
// ciphertext and the epoch's signature.
type Answer struct {
	// Index is the item's index.
	Index int64
	// Run is empty for a managed job, and the run that wrote the answer for
	// a Pool job.
	Run string
	// Enc is the encapsulation, of the result key's suite.
	Enc []byte
	// Ciphertext is the sealed result, with its tag.
	Ciphertext []byte
	// Sig is the epoch's signature over AnswerSignatureInput.
	Sig [SignatureSize]byte
}

func (a Answer) valid() bool {
	return validInteger(a.Index) && (a.Run == "" || ValidRun(a.Run)) && validEnc(a.Enc) &&
		len(a.Ciphertext) >= MinSealedCiphertextBytes
}

// appendFields appends the answer's fields from index to sig, without the
// closing quotation mark of sig.
func (a Answer) appendFields(out []byte) []byte {
	out = appendInteger(out, a.Index)
	out = append(out, answerRun...)
	out = append(out, a.Run...)
	out = append(out, answerEnc...)
	out = appendBase64(out, a.Enc)
	out = append(out, answerCiphertext...)
	out = appendBase64(out, a.Ciphertext)
	out = append(out, answerSig...)
	return appendBase64(out, a.Sig[:])
}

func (a Answer) size() int {
	return 64 + len(a.Run) + base64.StdEncoding.EncodedLen(len(a.Enc)) +
		base64.StdEncoding.EncodedLen(len(a.Ciphertext)) + base64.StdEncoding.EncodedLen(SignatureSize)
}

// EncodeStored returns the stored answer with the item's state beside it, in
// its one spelling.
func (a Answer) EncodeStored(state format3.Artifact) ([]byte, error) {
	if !a.valid() {
		return nil, ErrValue
	}
	stateBytes, err := state.Encode()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, a.size()+len(stateBytes)+len(storedAnswerOpen)+len(storedAnswerState))
	out = append(out, storedAnswerOpen...)
	out = a.appendFields(out)
	out = append(out, storedAnswerState...)
	out = append(out, stateBytes...)
	out = append(out, storedAnswerClose...)
	if len(out) > MaxStoredAnswerBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// EncodeReturned returns the answer as the API returns it, in its one
// spelling.
func (a Answer) EncodeReturned() ([]byte, error) {
	if !a.valid() {
		return nil, ErrValue
	}
	out := make([]byte, 0, a.size()+len(returnedAnswerOpen))
	out = append(out, returnedAnswerOpen...)
	out = a.appendFields(out)
	out = append(out, returnedAnswerClose...)
	if len(out) > MaxReturnedAnswerBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// answerFields reads an answer's fields from index to sig, without the
// closing quotation mark of sig. limit bounds each base64 value.
func (r *reader) answerFields(limit int) Answer {
	var a Answer
	a.Index = r.integer()
	r.literal(answerRun)
	a.Run = r.textOrEmpty(maxRunBytes)
	r.literal(answerEnc)
	a.Enc = r.base64(limit)
	r.literal(answerCiphertext)
	a.Ciphertext = r.base64(limit)
	r.literal(answerSig)
	r.fixedBase64(a.Sig[:])
	return a
}

// ParseStoredAnswer reads a stored answer, and the item's state beside it as
// a format 3 artifact in its one spelling. It accepts the bytes EncodeStored
// writes and nothing else.
func ParseStoredAnswer(stored []byte) (Answer, format3.Artifact, error) {
	if len(stored) > MaxStoredAnswerBytes {
		return Answer{}, format3.Artifact{}, ErrTooLarge
	}
	r := newReader(stored)
	r.literal(storedAnswerOpen)
	a := r.answerFields(MaxStoredAnswerBytes)
	r.literal(storedAnswerState)
	stateBytes := r.tail(storedAnswerTailSize)
	r.literal(storedAnswerClose)
	if !r.end() {
		return Answer{}, format3.Artifact{}, ErrSpelling
	}
	state, err := format3.ParseArtifact(stateBytes)
	if err != nil {
		return Answer{}, format3.Artifact{}, ErrSpelling
	}
	if !a.valid() {
		return Answer{}, format3.Artifact{}, ErrValue
	}
	return a, state, nil
}

// ParseReturnedAnswer reads an answer as the API returns it. It accepts the
// bytes EncodeReturned writes and nothing else.
func ParseReturnedAnswer(raw []byte) (Answer, error) {
	if len(raw) > MaxReturnedAnswerBytes {
		return Answer{}, ErrTooLarge
	}
	r := newReader(raw)
	r.literal(returnedAnswerOpen)
	a := r.answerFields(MaxReturnedAnswerBytes)
	r.literal(returnedAnswerClose)
	if !r.end() {
		return Answer{}, ErrSpelling
	}
	if !a.valid() {
		return Answer{}, ErrValue
	}
	return a, nil
}

// ReturnedAnswer returns a stored answer as the API returns it: its index,
// run, enc, ciphertext and sig as stored, without v and state. It reads the
// stored answer strictly, and refuses one that is not in its one spelling.
func ReturnedAnswer(stored []byte) ([]byte, error) {
	a, _, err := ParseStoredAnswer(stored)
	if err != nil {
		return nil, err
	}
	return a.EncodeReturned()
}

// SealAnswer seals the result of item index to the result key with
// crypto/hpke, with an encapsulation of its own, the info AnswerInfo and
// empty additional data, and has the epoch sign it. The signature binds the
// batch id, the header hash, the index, the count, the run (empty for a
// managed job, and the writing run for a Pool job) and the hashes of the
// encapsulation and of the ciphertext. The caller drops the plaintext once it
// is sealed.
func SealAnswer(resultSuite string, resultKey []byte, batchID string, headerHash [HashSize]byte, index, count int64, run string, plaintext []byte, sign SignFunc) (Answer, error) {
	if len(plaintext) > MaxAnswerPlaintextBytes {
		return Answer{}, ErrTooLarge
	}
	info, err := AnswerInfo(batchID, headerHash, index, count, run)
	if err != nil {
		return Answer{}, err
	}
	enc, ciphertext, err := sealSingle(resultSuite, resultKey, info, plaintext)
	if err != nil {
		return Answer{}, err
	}
	message, err := AnswerSignatureInput(batchID, headerHash, index, count, run, enc, ciphertext)
	if err != nil {
		return Answer{}, err
	}
	sig, err := sign.sign(message)
	if err != nil {
		return Answer{}, err
	}
	return Answer{Index: index, Run: run, Enc: enc, Ciphertext: ciphertext, Sig: sig}, nil
}

// OpenAnswer opens an answer with the result key's private half, for the
// batch, its header hash, its count and the run that counts for the answer's
// index. It checks no signature; a client checks the signature first.
func OpenAnswer(resultSuite string, resultKey hpke.PrivateKey, a Answer, batchID string, headerHash [HashSize]byte, count int64, run string) ([]byte, error) {
	info, err := AnswerInfo(batchID, headerHash, a.Index, count, run)
	if err != nil {
		return nil, err
	}
	return openSingle(resultSuite, resultKey, a.Enc, info, a.Ciphertext)
}
