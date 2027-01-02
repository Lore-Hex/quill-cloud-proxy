package batch

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// The finished-answers branch of a read of a sealed job
// (docs/design/sealed-batches-step-3.md, "Reading" and "The finished-answers
// branch", as docs/design/sealed-batches-first-launch.md amends them): a read
// that carries the create's header and encapsulation in TR-Sealed-Header and
// TR-Sealed-Enc is answered, once the job's final summary is stored, with the
// summary as stored and every answer as returned, by index. It needs no epoch,
// no manifest and no record, and it verifies nothing: the client does. A Pool
// job is read in the same way, with the answers of the runs that its summary
// names (docs/design/sealed-pool-orders.md, "Reading").

// How long a finished sealed job is served after its summary's ended_at.
const (
	// No object of a sealed managed job was written more than 25 hours before
	// its ended_at, so at the end of these 28 days the oldest is at most 29 days
	// and one hour old, and the bucket's 30-day rule has removed none of them
	// (docs/design/sealed-batches-first-launch.md, "No removal but finishing's
	// and the bucket's 30-day rule").
	sealedServedFor = 28 * 24 * time.Hour
	// A sealed Pool job runs for up to three days and 25 hours, so its oldest
	// object can be that old at its ended_at. 25 days later it is 29 days and
	// one hour old, as for a managed job (docs/design/sealed-pool-orders.md,
	// "What is taken").
	sealedPoolServedFor = 25 * 24 * time.Hour
)

// errSealedAnswer is a stored answer that a finished read cannot hand on: it
// is missing, not in its one spelling, or not the answer of the index, and for
// a Pool job of the run, whose name it is stored under.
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
	// runs is, for a Pool job, the run whose answer the summary names for
	// each item, one for every index. A managed job's answers have no runs.
	runs    []string
	opening []byte
	next    int64
	// released says that the SealedRead that holds this read was released.
	released bool
}

// Opening returns what the answer writes before its first stored answer.
func (r *SealedFinishedRead) Opening() []byte {
	return r.opening
}

// Next returns the next answer as returned, and false after the last. An
// answer that is missing or cannot be handed on is an error at its index, and
// the read goes no further: it never ends as if it were whole.
func (r *SealedFinishedRead) Next(ctx context.Context) ([]byte, bool, error) {
	if r.released {
		return nil, false, errReadReleased
	}
	if r.next >= r.count {
		return nil, false, nil
	}
	index, run := r.next, ""
	if r.runs != nil {
		run = r.runs[index]
	}
	name, err := sealedfmt.AnswerName(r.batchID, index, run)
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
	if err != nil || answer.Index != index || answer.Run != run {
		return nil, false, errSealedAnswer
	}
	returned, err := answer.EncodeReturned()
	if err != nil {
		return nil, false, errSealedAnswer
	}
	r.next++
	return returned, true, nil
}

// sealedReadBatch judges the two headers of a read of the job id by the
// caller whose key hashes to owner, before anything is read: they must both
// be there once each, hash to the id asked for and name the caller as the
// owner. Anything else is the 404 of an unknown batch, so a read reveals
// nothing of a job but to the one owner its id is bound to. A header with Pool
// terms hashes to a Pool job's id, and every name that is looked at after this
// is a name of that kind of job.
func sealedReadBatch(owner string, headers SealedReadHeaders, id string) (sealedfmt.Batch, *APIError) {
	if !headers.Sent || headers.Repeated || headers.Header == "" || headers.Enc == "" {
		return sealedfmt.Batch{}, unknownBatchAPIError()
	}
	batch, err := sealedfmt.BatchFromReadHeaders(headers.Header, headers.Enc)
	if err != nil || batch.ID != id || batch.Header.Owner != owner {
		return sealedfmt.Batch{}, unknownBatchAPIError()
	}
	return batch, nil
}

// readSealedSummary looks for the final summary of the batch whose headers
// sealedReadBatch judged. It returns the read of the finished job; or nil and
// no answer when there is no summary; or the answer to give: 410
// batch_expired from 28 days after the summary's ended_at on, and from 25 days
// for a Pool job, and a storage failure for a look that fails or a summary
// that does not read. A Pool job's summary says for each item which run's
// answer counts. It has to name every item once, or nothing of the job is
// sent.
func (s *Service) readSealedSummary(ctx context.Context, batch sealedfmt.Batch) (*SealedFinishedRead, *APIError) {
	id := batch.ID
	stored, found, err := lookForSummary(ctx, s.store, id)
	if err != nil {
		return nil, internalAPIError("batch storage unavailable")
	}
	if !found {
		return nil, nil
	}
	data := stored.Data
	summary, err := sealedfmt.ParseSummary(data)
	if err != nil {
		return nil, internalAPIError("batch results unavailable")
	}
	servedFor := sealedServedFor
	if batch.Header.Pool != nil {
		servedFor = sealedPoolServedFor
	}
	if !s.sealedClock().Before(time.Unix(summary.EndedAt, 0).Add(servedFor)) {
		return nil, &APIError{Status: 410, Message: "batch expired", Type: "invalid_request_error", Code: "batch_expired"}
	}
	var runs []string
	if batch.Header.Pool != nil {
		if runs, err = sealedfmt.KeptRuns(summary.Kept, batch.Header.Count); err != nil {
			return nil, internalAPIError("batch results unavailable")
		}
	}
	opening, err := sealedfmt.ReadResponseOpening(id, summary.Status, data)
	if err != nil {
		return nil, internalAPIError("batch results unavailable")
	}
	return &SealedFinishedRead{store: s.store, batchID: id, count: batch.Header.Count, runs: runs, opening: opening}, nil
}

// SealedRead is the answer to a read of a sealed job that carries the two
// headers: the finished answers of a job whose final summary is stored, or
// the status of a job that is still running. Exactly one of Finished and
// Running is set. The read keeps the service's work admission until it is
// released.
type SealedRead struct {
	// Finished is the read of a finished job.
	Finished *SealedFinishedRead
	// Running is the body of the 200 answer to a read of a job that is
	// still running: its status and counts, no results, and its seal with a
	// receipt signed for this answer. It is written as CheckRead and Writer
	// say.
	Running []byte
	// running is the operation that the running job's record was read
	// under, which asks for the permission of the job's epoch.
	running *storageOperation
	release func()
}

// CheckRead asks, immediately before the head of the answer is written,
// whether it may still be sent, as PreparedBatch.CheckRead does. A running
// job's answer carries a receipt that holds only while the instance may use
// the job's epoch, so it asks for the permission and the read's other
// checks; refused, the answer is 503 sealing_key_unavailable, as a receipt
// whose signature is refused. The finished answers need no epoch and are
// sent whatever custody says (docs/design/sealed-batches-step-3.md,
// "Reading").
func (r *SealedRead) CheckRead() *APIError {
	if r == nil || r.Running == nil {
		return nil
	}
	if r.running == nil || r.running.check() != nil {
		return sealedKeyUnavailableError()
	}
	return nil
}

// Writer is w through which the answer's body is written after its head. For
// a running job's answer it asks the checks of CheckRead before every write,
// as PreparedBatch.Writer does: once they refuse, the write fails and
// nothing more of the answer is sent. A running answer without the
// operation it was read under is refused, as CheckRead refuses it. The
// finished answers are written to w as they are.
func (r *SealedRead) Writer(w io.Writer) io.Writer {
	if r == nil || r.Running == nil {
		return w
	}
	if r.running == nil {
		return sealedRefusedWriter{}
	}
	return preparedWriter{w: w, operation: r.running}
}

// sealedRefusedWriter is the Writer of a running job's answer that has no
// operation to ask: nothing of the answer is written.
type sealedRefusedWriter struct{}

func (sealedRefusedWriter) Write([]byte) (int, error) { return 0, errHeldKeyUnavailable }

// Release ends the read, and the Next of its finished answers returns an
// error from then on. Every caller of ReadSealed releases its read when it
// stops writing it, at its end or before. Release may be called more than
// once.
func (r *SealedRead) Release() {
	if r == nil {
		return
	}
	if r.Finished != nil {
		r.Finished.released = true
	}
	if r.release != nil {
		r.release()
	}
}

// ReadSealed answers a read of the job id that carries either of the two
// sealed headers (docs/design/sealed-batches-step-3.md, "Reading", as
// docs/design/sealed-batches-first-launch.md amends it), whatever the create
// switch says:
//
//  1. the caller is authenticated as today;
//  2. the headers are judged before anything is read (sealedReadBatch);
//  3. a job whose final summary is stored is the finished-answers branch,
//     served for 28 days from the summary's ended_at, and a Pool job for 25
//     (docs/design/sealed-pool-orders.md, "Reading");
//  4. the job's lost marker is the 410 sealing_key_lost of its owner;
//  5. the record, active or finished, is opened with the checks of a read and
//     the sixth (loadSealedRead). An active record is answered with its
//     status and counts, no results, and its seal with a receipt signed for
//     the answer, which is written as SealedRead.CheckRead and
//     SealedRead.Writer say. A finished record means a summary, and a job
//     without one is a storage failure, never a partial set.
//
// Another holder can finish the job at any moment after the look of 3: it
// writes the summary first and removes the active record last. So whatever
// 4 and 5 find but an active record that opens, a lost marker, a record that
// does not open, a finished one or none, is answered only once a fresh look
// finds no summary; a summary found then is served as in 3.
//
// No result of today's format is listed or opened for a sealed job. ReadSealed
// takes the service's work admission as PrepareGet does, and a read that it
// returns keeps it until the read is released.
func (s *Service) ReadSealed(ctx context.Context, bearer string, headers SealedReadHeaders, id string) (*SealedRead, *APIError) {
	if !s.work.enter() {
		return nil, stoppedAPIError()
	}
	handedOver := false
	defer func() {
		if !handedOver {
			s.work.leave()
		}
	}()
	read, apiErr := s.readSealed(ctx, bearer, headers, id)
	if apiErr != nil {
		return nil, apiErr
	}
	// The read keeps its admission until it is released, as a prepared read
	// does: a read made before Stop goes on to its end, and Stop waits for it.
	read.release = sync.OnceFunc(s.work.leave)
	handedOver = true
	return read, nil
}

func (s *Service) readSealed(ctx context.Context, bearer string, headers SealedReadHeaders, id string) (*SealedRead, *APIError) {
	if err := s.keys.ValidateKey(ctx, bearer, "batch"); err != nil {
		return nil, controlPlaneAPIError(err)
	}
	owner := trustedrouter.LookupHash(bearer)
	batch, apiErr := sealedReadBatch(owner, headers, id)
	if apiErr != nil {
		return nil, apiErr
	}
	// finishedOr looks for the summary and answers otherwise without one.
	finishedOr := func(otherwise *APIError) (*SealedRead, *APIError) {
		finished, apiErr := s.readSealedSummary(ctx, batch)
		if apiErr != nil {
			return nil, apiErr
		}
		if finished == nil {
			return nil, otherwise
		}
		return &SealedRead{Finished: finished}, nil
	}
	if read, apiErr := finishedOr(nil); read != nil || apiErr != nil {
		return read, apiErr
	}
	if err := s.readMarker(ctx, id, owner); err != nil {
		if errors.Is(err, errStorageLost) {
			return finishedOr(storageAPIError(err))
		}
		return nil, storageAPIError(err)
	}
	names := jobNamesOf(id)
	for _, name := range []string{names.active, names.finished} {
		stored, err := s.store.Get(ctx, name)
		if definitelyAbsent(stored, err) {
			continue
		}
		if err != nil || stored.Name != name {
			return nil, internalAPIError("batch storage unavailable")
		}
		j, err := s.loadSealedRead(ctx, stored, owner, batch.HeaderHash)
		if errors.Is(err, errStorageOwner) {
			return nil, unknownBatchAPIError()
		}
		if err != nil {
			return finishedOr(storageAPIError(err))
		}
		if name == names.finished {
			return finishedOr(internalAPIError("batch results unavailable"))
		}
		h := j.storage.job
		_, body, apiErr, _ := s.sealedAcceptedAnswer(http.StatusOK, j.Batch, h.epoch, h.seal.HeaderHash)
		if apiErr != nil {
			return nil, apiErr
		}
		return &SealedRead{Running: body, running: j.storage}, nil
	}
	return finishedOr(unknownBatchAPIError())
}

// sealedHeaderRequiredError answers a read of a sealed job without its two
// headers, once the caller is known to be the owner.
func sealedHeaderRequiredError() *APIError {
	return &APIError{
		Status:  http.StatusBadRequest,
		Message: "this batch is sealed: read it with its TR-Sealed-Header and TR-Sealed-Enc headers",
		Type:    "invalid_request_error",
		Code:    "sealed_header_required",
	}
}

// sealedClock is the clock that the days of a finished sealed job are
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
