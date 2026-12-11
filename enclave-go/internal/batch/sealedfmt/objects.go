package sealedfmt

import (
	"encoding/base64"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
)

// The small objects of Appendix C's table: the seal object of the API's
// answers, the stored receipt, the signed refusal and a validation error's
// sealed detail. Each has one spelling.

// The two reasons of a signed refusal.
const (
	// ReasonSealWindowClosed: the epoch's seal window closed more than two
	// minutes ago.
	ReasonSealWindowClosed = "seal_window_closed"
	// ReasonHardEndBeyondEpoch: the epoch cannot take the job's hard end.
	ReasonHardEndBeyondEpoch = "hard_end_beyond_epoch"
)

func validRefusalReason(reason string) bool {
	return reason == ReasonSealWindowClosed || reason == ReasonHardEndBeyondEpoch
}

// The lengths, while they are read, of a batch id and of a reason; their
// exact forms are checked afterwards.
const (
	maxBatchIDBytes = len("batch_pool_") + 32
	maxReasonBytes  = len(ReasonHardEndBeyondEpoch)
)

// The seal object of the API's answers:
//
//	{"epoch":"<32 hex>","header_hash":"<64 hex>","receipt":"<base64 of 64 bytes>"}
//
// in the reply to a create, in a read of a running job and in a stored
// receipt handed on. receipt is in every one.
const (
	sealObjectOpen    = `{"epoch":"`
	sealObjectHash    = `","header_hash":"`
	sealObjectReceipt = `","receipt":"`
	sealObjectClose   = `"}`
)

// SealObject is the seal object of the API's answers.
type SealObject struct {
	Epoch      format3.EpochID
	HeaderHash [HashSize]byte
	Receipt    [SignatureSize]byte
}

// Encode returns the seal object in its one spelling.
func (s SealObject) Encode() ([]byte, error) {
	out := make([]byte, 0, 256)
	out = append(out, sealObjectOpen...)
	out = appendHex(out, s.Epoch[:])
	out = append(out, sealObjectHash...)
	out = appendHex(out, s.HeaderHash[:])
	out = append(out, sealObjectReceipt...)
	out = appendBase64(out, s.Receipt[:])
	return append(out, sealObjectClose...), nil
}

// ParseSealObject reads a seal object. It accepts the bytes Encode writes and
// nothing else.
func ParseSealObject(raw []byte) (SealObject, error) {
	if len(raw) > MaxSealObjectBytes {
		return SealObject{}, ErrTooLarge
	}
	var s SealObject
	r := newReader(raw)
	r.literal(sealObjectOpen)
	r.hex(s.Epoch[:])
	r.literal(sealObjectHash)
	r.hex(s.HeaderHash[:])
	r.literal(sealObjectReceipt)
	r.fixedBase64(s.Receipt[:])
	r.literal(sealObjectClose)
	if !r.end() {
		return SealObject{}, ErrSpelling
	}
	return s, nil
}

// The stored receipt, at accepted/<batch id>.json under ObjectRoot:
//
//	{"v":1,"batch_id":"..","header_hash":"<64 hex>","epoch":"<32 hex>","receipt":"<base64 of 64 bytes>"}
//
// It holds nothing that the record does not show, and is there for the
// instances that cannot use the epoch. A receipt is an Ed25519 signature,
// which has one value for a key and a message, so the object has one
// spelling.
const (
	storedReceiptOpen    = `{"v":1,"batch_id":"`
	storedReceiptHash    = `","header_hash":"`
	storedReceiptEpoch   = `","epoch":"`
	storedReceiptReceipt = `","receipt":"`
	storedReceiptClose   = `"}`
)

// StoredReceipt is the stored receipt of a sealed job.
type StoredReceipt struct {
	BatchID    string
	HeaderHash [HashSize]byte
	Epoch      format3.EpochID
	Receipt    [SignatureSize]byte
}

// Encode returns the stored receipt in its one spelling.
func (s StoredReceipt) Encode() ([]byte, error) {
	if !validBatchID(s.BatchID) {
		return nil, ErrValue
	}
	out := make([]byte, 0, 320)
	out = append(out, storedReceiptOpen...)
	out = append(out, s.BatchID...)
	out = append(out, storedReceiptHash...)
	out = appendHex(out, s.HeaderHash[:])
	out = append(out, storedReceiptEpoch...)
	out = appendHex(out, s.Epoch[:])
	out = append(out, storedReceiptReceipt...)
	out = appendBase64(out, s.Receipt[:])
	return append(out, storedReceiptClose...), nil
}

// ParseStoredReceipt reads a stored receipt. It accepts the bytes Encode
// writes and nothing else.
func ParseStoredReceipt(stored []byte) (StoredReceipt, error) {
	if len(stored) > MaxStoredReceiptBytes {
		return StoredReceipt{}, ErrTooLarge
	}
	var s StoredReceipt
	r := newReader(stored)
	r.literal(storedReceiptOpen)
	s.BatchID = r.text(maxBatchIDBytes)
	r.literal(storedReceiptHash)
	r.hex(s.HeaderHash[:])
	r.literal(storedReceiptEpoch)
	r.hex(s.Epoch[:])
	r.literal(storedReceiptReceipt)
	r.fixedBase64(s.Receipt[:])
	r.literal(storedReceiptClose)
	if !r.end() {
		return StoredReceipt{}, ErrSpelling
	}
	if !validBatchID(s.BatchID) {
		return StoredReceipt{}, ErrValue
	}
	return s, nil
}

// A signed refusal:
//
//	{"batch_id":"..","epoch":"<32 hex>","reason":"..","sig":"<base64 of 64 bytes>"}
const (
	refusalOpenField = `{"batch_id":"`
	refusalEpoch     = `","epoch":"`
	refusalReason    = `","reason":"`
	refusalSig       = `","sig":"`
	refusalEnd       = `"}`
)

// Refusal is a signed refusal: the batch id, the epoch, the reason, and the
// epoch's signature over the batch id, the header hash and the reason.
type Refusal struct {
	BatchID string
	Epoch   format3.EpochID
	Reason  string
	Sig     [SignatureSize]byte
}

// Encode returns the refusal in its one spelling.
func (f Refusal) Encode() ([]byte, error) {
	if !validBatchID(f.BatchID) || !validRefusalReason(f.Reason) {
		return nil, ErrValue
	}
	out := make([]byte, 0, 256)
	out = append(out, refusalOpenField...)
	out = append(out, f.BatchID...)
	out = append(out, refusalEpoch...)
	out = appendHex(out, f.Epoch[:])
	out = append(out, refusalReason...)
	out = append(out, f.Reason...)
	out = append(out, refusalSig...)
	out = appendBase64(out, f.Sig[:])
	return append(out, refusalEnd...), nil
}

// ParseRefusal reads a signed refusal. It accepts the bytes Encode writes and
// nothing else.
func ParseRefusal(raw []byte) (Refusal, error) {
	if len(raw) > MaxRefusalBytes {
		return Refusal{}, ErrTooLarge
	}
	var f Refusal
	r := newReader(raw)
	r.literal(refusalOpenField)
	f.BatchID = r.text(maxBatchIDBytes)
	r.literal(refusalEpoch)
	r.hex(f.Epoch[:])
	r.literal(refusalReason)
	f.Reason = r.text(maxReasonBytes)
	r.literal(refusalSig)
	r.fixedBase64(f.Sig[:])
	r.literal(refusalEnd)
	if !r.end() {
		return Refusal{}, ErrSpelling
	}
	if !validBatchID(f.BatchID) || !validRefusalReason(f.Reason) {
		return Refusal{}, ErrValue
	}
	return f, nil
}

// A validation error's sealed detail:
//
//	{"enc":"<base64>","ciphertext":"<base64>","sig":"<base64 of 64 bytes>"}
//
// The detail is one single-shot HPKE message to the result key with the info
// DetailInfo and empty additional data, signed by the epoch over the hashes
// of enc and of the ciphertext.
const (
	detailOpen       = `{"enc":"`
	detailCiphertext = `","ciphertext":"`
	detailSig        = `","sig":"`
	detailClose      = `"}`
)

// Detail is a validation error's sealed detail.
type Detail struct {
	Enc        []byte
	Ciphertext []byte
	Sig        [SignatureSize]byte
}

// Encode returns the detail in its one spelling.
func (d Detail) Encode() ([]byte, error) {
	if !validEnc(d.Enc) || len(d.Ciphertext) < MinSealedCiphertextBytes {
		return nil, ErrValue
	}
	out := make([]byte, 0, 128+base64.StdEncoding.EncodedLen(len(d.Enc))+base64.StdEncoding.EncodedLen(len(d.Ciphertext)))
	out = append(out, detailOpen...)
	out = appendBase64(out, d.Enc)
	out = append(out, detailCiphertext...)
	out = appendBase64(out, d.Ciphertext)
	out = append(out, detailSig...)
	out = appendBase64(out, d.Sig[:])
	out = append(out, detailClose...)
	if len(out) > MaxDetailBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// ParseDetail reads a sealed detail. It accepts the bytes Encode writes and
// nothing else.
func ParseDetail(raw []byte) (Detail, error) {
	if len(raw) > MaxDetailBytes {
		return Detail{}, ErrTooLarge
	}
	var d Detail
	r := newReader(raw)
	r.literal(detailOpen)
	d.Enc = r.base64(MaxDetailBytes)
	r.literal(detailCiphertext)
	d.Ciphertext = r.base64(MaxDetailBytes)
	r.literal(detailSig)
	r.fixedBase64(d.Sig[:])
	r.literal(detailClose)
	if !r.end() {
		return Detail{}, ErrSpelling
	}
	if !validEnc(d.Enc) || len(d.Ciphertext) < MinSealedCiphertextBytes {
		return Detail{}, ErrValue
	}
	return d, nil
}

// SealDetail seals a validation error's detail plaintext to the result key
// with crypto/hpke, as an answer is sealed but with DetailInfo as its info,
// and has the epoch sign it. It returns the detail in its one spelling. The
// plaintext is EncodeDetailPlaintext's.
func SealDetail(resultSuite string, resultKey []byte, batchID string, headerHash [HashSize]byte, plaintext []byte, sign SignFunc) ([]byte, error) {
	if len(plaintext) > MaxDetailPlaintextBytes {
		return nil, ErrTooLarge
	}
	info, err := DetailInfo(batchID, headerHash)
	if err != nil {
		return nil, err
	}
	enc, ciphertext, err := sealSingle(resultSuite, resultKey, info, plaintext)
	if err != nil {
		return nil, err
	}
	message, err := DetailSignatureInput(batchID, headerHash, enc, ciphertext)
	if err != nil {
		return nil, err
	}
	sig, err := sign.sign(message)
	if err != nil {
		return nil, err
	}
	return Detail{Enc: enc, Ciphertext: ciphertext, Sig: sig}.Encode()
}
