package sealedfmt

import (
	"crypto/ed25519"
	"crypto/hpke"
	"slices"
	"strconv"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// The client's checks (step 3, "What the client checks", and "What an answer
// proves"), with nothing but what a client keeps of its batch: the header,
// enc, the epoch's id and result-signing key, and the result key's private
// half. No check rests on storage or on TLS. A Go client reuses these; the
// gateway's tests run them as the reference client.

// CheckSealObject checks the seal object of a reply, in its one spelling: it
// names the batch's header hash, and its receipt verifies with the epoch's
// result-signing key for the batch id and that hash. It returns the receipt,
// the one part of the object that verified. The object's epoch is neither
// checked nor returned: the receipt's signature does not cover it, and the
// key it verifies with is the client's own epoch's.
func CheckSealObject(raw []byte, batch Batch, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	seal, err := ParseSealObject(raw)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	if seal.HeaderHash != batch.HeaderHash {
		return [SignatureSize]byte{}, ErrHeaderHash
	}
	if err := VerifyReceipt(signingKey, seal.Receipt[:], batch.ID, batch.HeaderHash); err != nil {
		return [SignatureSize]byte{}, err
	}
	return seal.Receipt, nil
}

// CheckHandedOn checks an answer that hands a stored receipt on, as a client
// receives it: it names the batch's id (ErrBatchID), it says sealed is true
// (ErrNotSealed), and its seal object, written again in its one spelling,
// passes CheckSealObject. It returns the receipt. One that somebody put in
// storage fails that check.
func CheckHandedOn(body []byte, batch Batch, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	id, sealed, raw, err := handedOnParts(body)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	if id != batch.ID {
		return [SignatureSize]byte{}, ErrBatchID
	}
	if !sealed {
		return [SignatureSize]byte{}, ErrNotSealed
	}
	seal, err := rebuild(raw, sealObjectShape())
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	return CheckSealObject(seal, batch, signingKey)
}

// CheckRefusal checks a signed refusal in its one spelling (RefusalFromAnswer
// gives it from a 409's body): it names the batch, and its signature verifies
// for the batch id, the header hash and its reason. It returns the reason. A
// refusal says that one instance holding the epoch refused this body; it
// says nothing about whether the batch exists.
func CheckRefusal(raw []byte, batch Batch, signingKey ed25519.PublicKey) (string, error) {
	refusal, err := ParseRefusal(raw)
	if err != nil {
		return "", err
	}
	if refusal.BatchID != batch.ID {
		return "", ErrBatchID
	}
	if err := VerifyRefusal(signingKey, refusal, batch.HeaderHash); err != nil {
		return "", err
	}
	return refusal.Reason, nil
}

// OpenValidationDetail checks and opens a validation error's sealed detail in
// its one spelling (DetailFromAnswer gives it from a 400's body). It is shown
// only when its enc has the result suite's length (ErrEncLength, before
// anything else), its signature verifies for the batch, it opens under the
// result key with the batch's DetailInfo, and its plaintext keeps the
// plaintext's rules; a plaintext that breaks one is ErrDetailPlaintext.
func OpenValidationDetail(raw []byte, batch Batch, resultKey hpke.PrivateKey, signingKey ed25519.PublicKey) (DetailPlaintext, error) {
	detail, err := ParseDetail(raw)
	if err != nil {
		return DetailPlaintext{}, err
	}
	if size, _ := EncSize(batch.Header.ResultSuite); len(detail.Enc) != size {
		return DetailPlaintext{}, ErrEncLength
	}
	if err := VerifyDetail(signingKey, detail, batch.ID, batch.HeaderHash); err != nil {
		return DetailPlaintext{}, err
	}
	info, err := DetailInfo(batch.ID, batch.HeaderHash)
	if err != nil {
		return DetailPlaintext{}, err
	}
	plaintext, err := openSingle(batch.Header.ResultSuite, resultKey, detail.Enc, info, detail.Ciphertext)
	if err != nil {
		return DetailPlaintext{}, err
	}
	shown, err := ParseDetailPlaintext(plaintext, batch.Header.Count)
	if err != nil {
		return DetailPlaintext{}, ErrDetailPlaintext
	}
	return shown, nil
}

// CheckError is the refusal of a finished job's answers by one of the
// client's checks: Check is the check's number, 1 to 4; Index is the index
// of the answer it is about (for check 2's refusal of an answer's spelling,
// the answer's position), or -1 when it is about the set or the summary; Err
// is the reason.
type CheckError struct {
	Check int
	Index int64
	Err   error
}

func (e *CheckError) Error() string {
	text := "sealedfmt: check " + strconv.Itoa(e.Check) + " refused"
	if e.Index >= 0 {
		text += " the answer at " + strconv.FormatInt(e.Index, 10)
	}
	return text + ": " + e.Err.Error()
}

// Unwrap gives the reason.
func (e *CheckError) Unwrap() error { return e.Err }

func refuse(check int, index int64, err error) error {
	return &CheckError{Check: check, Index: index, Err: err}
}

// placedAnswer is an answer that check 2 has placed at its index, with the
// run that counts there.
type placedAnswer struct {
	answer Answer
	run    string
}

// OpenedAnswer is one answer of a finished job after the client's checks.
type OpenedAnswer struct {
	Index     int64
	Run       string
	Plaintext []byte
}

// CheckFinished makes the client's four checks of a finished job, in order,
// on the summary and the answers in their one spellings (ReadResponseParts
// gives them from a read's answer), and opens the answers only when the whole
// set has passed checks 1 to 3:
//
//  1. The summary: its batch_id, header_hash and epoch are the client's, and
//     its count is the header's; then its signature with the epoch's
//     result-signing key. For a Pool job its kept names every index from 0
//     to count minus 1 exactly once.
//  2. There is exactly one answer for every index from 0 to count minus 1,
//     in whatever order they come.
//  3. Each answer's run is the one that counts for its index (for a Pool job
//     the one the summary's kept names, for a managed job none), its enc has
//     the result suite's length, and its signature, which binds the batch id,
//     the header hash, the index, the count and the run, verifies.
//  4. Each answer opens under the result key's private half.
//
// It returns the answers in index order. A client that has done this holds
// the complete set of answers that an enclave holding the epoch produced for
// exactly its batch.
func CheckFinished(summary []byte, answers [][]byte, batch Batch, epoch format3.EpochID, resultKey hpke.PrivateKey, signingKey ed25519.PublicKey) ([]OpenedAnswer, error) {
	// The batch is the client's own, as NewBatch reads it; one whose header
	// is not of its form, its count among it, is not checked against.
	if !batch.Header.valid() {
		return nil, ErrValue
	}
	count := batch.Header.Count
	s, err := ParseSummary(summary)
	if err != nil {
		return nil, refuse(1, -1, err)
	}
	switch {
	case s.BatchID != batch.ID:
		return nil, refuse(1, -1, ErrBatchID)
	case s.HeaderHash != batch.HeaderHash:
		return nil, refuse(1, -1, ErrHeaderHash)
	case s.Epoch != epoch:
		return nil, refuse(1, -1, ErrEpoch)
	case s.Count != count:
		return nil, refuse(1, -1, ErrCount)
	}
	if err := VerifySummary(signingKey, summary, batch.ID); err != nil {
		return nil, refuse(1, -1, err)
	}
	runs := make([]string, count)
	if batch.Header.Pool != nil {
		if runs, err = KeptRuns(s.Kept, count); err != nil {
			return nil, refuse(1, -1, err)
		}
	}

	parsed := make([]Answer, 0, len(answers))
	for position, raw := range answers {
		a, err := ParseReturnedAnswer(raw)
		if err != nil {
			return nil, refuse(2, int64(position), err)
		}
		parsed = append(parsed, a)
	}
	// Check 2 is the one place where an answer's index is used to look
	// anything up, and only once it is known to be below count (the reader
	// reads it from 0) and not seen before. The checks after it go by what
	// it placed.
	if int64(len(parsed)) != count {
		return nil, refuse(2, -1, ErrAnswerSet)
	}
	seen := make([]bool, count)
	placed := make([]placedAnswer, 0, count)
	for _, a := range parsed {
		if a.Index >= count || seen[a.Index] {
			return nil, refuse(2, -1, ErrAnswerSet)
		}
		seen[a.Index] = true
		placed = append(placed, placedAnswer{answer: a, run: runs[a.Index]})
	}

	encSize, _ := EncSize(batch.Header.ResultSuite)
	for _, p := range placed {
		a := p.answer
		if a.Run != p.run {
			return nil, refuse(3, a.Index, ErrRun)
		}
		if len(a.Enc) != encSize {
			return nil, refuse(3, a.Index, ErrEncLength)
		}
		if err := VerifyAnswer(signingKey, a, batch.ID, batch.HeaderHash, count, p.run); err != nil {
			return nil, refuse(3, a.Index, ErrSignature)
		}
	}

	slices.SortFunc(placed, func(x, y placedAnswer) int {
		switch {
		case x.answer.Index < y.answer.Index:
			return -1
		case x.answer.Index > y.answer.Index:
			return 1
		default:
			return 0
		}
	})
	opened := make([]OpenedAnswer, 0, len(placed))
	for _, p := range placed {
		plaintext, err := OpenAnswer(batch.Header.ResultSuite, resultKey, p.answer, batch.ID, batch.HeaderHash, count, p.run)
		if err != nil {
			return nil, refuse(4, p.answer.Index, ErrOpen)
		}
		opened = append(opened, OpenedAnswer{Index: p.answer.Index, Run: p.run, Plaintext: plaintext})
	}
	return opened, nil
}
