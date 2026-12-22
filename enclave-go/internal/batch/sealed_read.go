package batch

import (
	"context"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// The finished-answers branch of a read of a sealed job
// (docs/design/sealed-batches-step-3.md, "Reading" and "The finished-answers
// branch", as docs/design/sealed-batches-first-launch.md amends them): a read
// that carries the create's header and encapsulation in TR-Sealed-Header and
// TR-Sealed-Enc is answered, once the job's final summary is stored, with the
// summary as stored and every answer as returned, by index. It needs no epoch,
// no manifest and no record, and it verifies nothing: the client does.

// sealedServedFor is how long a finished sealed job is served after its
// summary's ended_at. No object of a sealed managed job was written more than
// 25 hours before its ended_at, so at the end of these 28 days the oldest is
// at most 29 days and one hour old, and the bucket's 30-day rule has removed
// none of them (docs/design/sealed-batches-first-launch.md, "No removal but
// finishing's and the bucket's 30-day rule").
const sealedServedFor = 28 * 24 * time.Hour

// errSealedAnswer is a stored answer that a finished read cannot hand on: it
// is missing, not in its one spelling, or not the answer of the index whose
// name it is stored under.
var errSealedAnswer = errors.New("batch: a sealed job's stored answer cannot be read")

// SealedReadHeaders are the values of a read's TR-Sealed-Header and
// TR-Sealed-Enc, each with spaces and tabs trimmed at its ends. Sent says that
// either name was in the request, and Repeated that either was there more
// than once. They are handed to the batch service only: no log line,
// attribution or request to the control plane or a provider carries them.
type SealedReadHeaders struct {
	Header   string
	Enc      string
	Sent     bool
	Repeated bool
}

// SealedFinishedRead is the read of a finished sealed job: its opening, which
// holds the stored summary, then one returned answer at a time from index 0
// to the header's count minus 1, then sealedfmt.ReadResponseClose.
type SealedFinishedRead struct {
	store   ObjectStore
	batchID string
	count   int64
	opening []byte
	next    int64
}

// Opening returns what the answer writes before its first stored answer.
func (r *SealedFinishedRead) Opening() []byte {
	return r.opening
}

// Next returns the next answer as returned, and false after the last. An
// answer that is missing or cannot be handed on is an error at its index, and
// the read goes no further: it never ends as if it were whole.
func (r *SealedFinishedRead) Next(ctx context.Context) ([]byte, bool, error) {
	if r.next >= r.count {
		return nil, false, nil
	}
	index := r.next
	name, err := sealedfmt.AnswerName(r.batchID, index, "")
	if err != nil {
		return nil, false, err
	}
	stored, err := r.store.Get(ctx, name)
	if errors.Is(err, ErrNotFound) {
		return nil, false, errSealedAnswer
	}
	if err != nil {
		return nil, false, err
	}
	if stored.Name != name {
		return nil, false, errSealedAnswer
	}
	answer, _, err := sealedfmt.ParseStoredAnswer(stored.Data)
	if err != nil || answer.Index != index || answer.Run != "" {
		return nil, false, errSealedAnswer
	}
	returned, err := answer.EncodeReturned()
	if err != nil {
		return nil, false, errSealedAnswer
	}
	r.next++
	return returned, true, nil
}

// prepareSealedRead takes a read of the job id that carries the two headers,
// by the caller whose key hashes to owner (as trustedrouter.LookupHash gives
// it). It returns the read of the finished job; or nil and no answer when the
// job has no summary yet, and the caller goes on with the lost marker and the
// record; or the answer to give.
//
// The headers are judged first, before anything is read: they must both be
// there once each, hash to the id asked for and name the caller as the owner.
// Anything else is the 404 of an unknown batch, so a read reveals nothing of a
// job but to the one owner its id is bound to. Only a managed job is read
// here: a sealed create with a pool block is refused, so no sealed Pool job
// exists in the first launch.
func (s *Service) prepareSealedRead(ctx context.Context, owner string, headers SealedReadHeaders, id string) (*SealedFinishedRead, *APIError) {
	if headers.Repeated || headers.Header == "" || headers.Enc == "" {
		return nil, unknownBatchAPIError()
	}
	batch, err := sealedfmt.BatchFromReadHeaders(headers.Header, headers.Enc)
	if err != nil || batch.ID != id || batch.Header.Owner != owner || batch.Header.Pool != nil {
		return nil, unknownBatchAPIError()
	}
	data, found, err := lookForSummary(ctx, s.store, id)
	if err != nil {
		return nil, internalAPIError("batch storage unavailable")
	}
	if !found {
		return nil, nil
	}
	summary, err := sealedfmt.ParseSummary(data)
	if err != nil {
		return nil, internalAPIError("batch results unavailable")
	}
	if !s.sealedClock().Before(time.Unix(summary.EndedAt, 0).Add(sealedServedFor)) {
		return nil, &APIError{Status: 410, Message: "batch expired", Type: "invalid_request_error", Code: "batch_expired"}
	}
	opening, err := sealedfmt.ReadResponseOpening(id, summary.Status, data)
	if err != nil {
		return nil, internalAPIError("batch results unavailable")
	}
	return &SealedFinishedRead{store: s.store, batchID: id, count: batch.Header.Count, opening: opening}, nil
}

// sealedClock is the clock that the 28 days of a finished sealed job are
// measured on: the custody clock, which finishing writes ended_at by. An
// instance that runs no custody has none, and uses the service's clock, as
// the custody clock itself does until its keyring is ready.
func (s *Service) sealedClock() time.Time {
	if s.storage != nil && s.storage.custody != nil {
		return s.storage.custody()
	}
	return s.now()
}

// unknownBatchAPIError is the answer to a read of a batch that does not exist,
// or that the caller may not know of.
func unknownBatchAPIError() *APIError {
	return &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
}
