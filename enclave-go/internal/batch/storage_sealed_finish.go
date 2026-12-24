package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
)

// sealedFinishGraceSeconds is how long after a sealed job's hard end its
// finisher waits before it writes or signs anything for the job: 45
// seconds, how long our side waits for one write to the store, so that an
// answer sent just before the hard end is usually stored when the finisher
// looks (docs/design/sealed-batches-step-3.md, "The hard end").
const sealedFinishGraceSeconds int64 = 45

// The error answer of an item that did not run, or whose run did not end,
// before the job's hard end, in the words of the answer vectors
// (testdata/sealed-batches/answers.json).
const (
	sealedNotRunCode    = "batch_item_not_run"
	sealedNotRunMessage = "The item did not run before the job's hard end."
)

var (
	// errSealedSummaryOther marks an object at a sealed job's summary name
	// that is not the job's final summary: it does not read as a summary, it
	// names another batch, header hash, count or epoch, or the epoch's
	// signature of it is not the one it carries.
	errSealedSummaryOther = errors.New("batch: the object at the summary's name is not the job's final summary")

	// errSealedUnanswered marks a sealed job with an item that has no answer
	// that counts when its summary would be made.
	errSealedUnanswered = errors.New("batch: an item of the sealed job has no answer that counts")
)

// sealedManagedJob reports whether a job that a worker holds is a sealed
// managed job: its record says sealed, and so does the verified context it
// was read under. Such a job is finished by finishSealed; every other job
// keeps today's finishing.
func sealedManagedJob(j job) bool {
	return j.Sealed && sealedFinishable(j.storage)
}

// sealedFinishable reports whether op is a worker's operation on a sealed
// managed job of schema 2, the only jobs that the sealed run and its
// finisher take. A worker's operation has the job's clearance
// (bindOperation): without one, its check would not ask whether the job is
// clear, which every write and deletion of finishing asks
// (docs/design/sealed-batches-step-3.md, "Finishing a sealed job").
func sealedFinishable(op *storageOperation) bool {
	return op != nil && op.job != nil && op.clear != nil && op.job.sealed && op.job.seal != nil &&
		op.job.manifest.Kind == format3.KindManaged && op.job.schema == sealedfmt.RecordSchema
}

// attemptDue reports whether a job's next attempt has come, now being the
// service clock's time of the claim. A sealed managed job's next attempt is
// a time of the custody clock, the clock its finisher names it on
// (sealedFinishWindow), and is compared with that clock: a step of the
// service clock neither holds it back nor brings it early. Every other
// job's is a time of the service clock. A lease is always compared with the
// service clock.
func (s *Service) attemptDue(j job, now int64) bool {
	if sealedManagedJob(j) && s.storage != nil {
		now = s.storage.custody().Unix()
	}
	return j.NextAttemptAt <= now
}

// sealedJobError is the error that a worker's paths give once a job is known
// to be a sealed managed job: what a claim returns for it from the moment
// the record it read says so (recordSaysSealed), its loading and both of its
// sealed branches among it, and what a worker's pass returns for it, which
// their caller writes out in batch.claim_failed and batch.process_failed,
// and what a failed renewal of its lease writes in
// batch.lease_renewal_failed. A store's error can carry the text of the
// store's answer, so the text of a sealedJobError is fixed: the class of its
// cause, as batch.sealed_run_failed names it (sealedRunFailReason). The
// cause is kept for errors.Is.
type sealedJobError struct{ err error }

func (e sealedJobError) Error() string {
	return "batch: the sealed job stopped: " + sealedRunFailReason(e.err)
}
func (e sealedJobError) Unwrap() error { return e.err }

// recordSaysSealed reports whether a stored record says, before anything of
// it is verified, that its job is a sealed job: an envelope of schema 2
// whose record has "sealed": true. Every record that loads as a sealed
// managed job (sealedManagedJob) says so, since its verified record is the
// envelope's. A claim gives the errors of a job whose record says so the
// fixed text of sealedJobFailure from the moment it has read the record.
func recordSaysSealed(stored []byte) bool {
	envelope, ok := format3.ParseEnvelope(stored)
	if !ok || envelope.Schema != sealedfmt.RecordSchema {
		return false
	}
	var record struct {
		Sealed bool `json:"sealed"`
	}
	return json.Unmarshal(envelope.Record, &record) == nil && record.Sealed
}

// sealedJobFailure is err as a sealedJobError, and nil for nil: the one
// place where a worker's path gives the error of a sealed job its text.
func sealedJobFailure(err error) error {
	if err == nil {
		return nil
	}
	return sealedJobError{err: err}
}

// processAndFinishSealed is what a worker does with a sealed managed job it
// has claimed. Before the input is read it looks for the job's final
// summary, and a summary that checks finishes the job: nothing is run.
// Otherwise it runs the job's pending items as processSealed does and, when
// every item has an answer, finishes the job with the item states that the
// run holds. A failure is logged as processSealed logs one, by a fixed word.
func (s *Service) processAndFinishSealed(ctx context.Context, j job, op *storageOperation, generation int64) error {
	if s.storage == nil || s.storage.protector == nil || s.storage.signer == nil ||
		!sealedFinishable(op) || j.ID != op.job.batchID {
		return errSealedConflict
	}
	err := s.runSealed(ctx, j, op, generation, true)
	if err != nil {
		s.logf("batch.sealed_run_failed id=%q reason=%s", op.job.batchID, sealedRunFailReason(err))
	}
	return err
}

// expireSealed is the expiry of a sealed managed job that a claim has leased
// after its deadline; generation is the claim's write of the record. A
// sealed job has no provider-native work and no item records of today's
// format: what expiry does for it is finishing, under the claim's lease.
func (s *Service) expireSealed(ctx context.Context, j job, generation int64) (job, int64, bool, error) {
	return j, 0, false, s.finishSealedLeased(ctx, j, generation)
}

// finishSealedFound finishes a sealed managed job whose active record a claim
// found with a finished status, the status that a finisher writes before
// the error answers of step 1 (finishSealed). finishTerminal would write no
// summary and delete none of the job's objects, so the job is finished as
// an expiry finishes it, under a lease that this worker first writes into
// the record, as a claim does (writeSealedClaim): not while another worker's
// lease on the job is live or before the record's next attempt
// (attemptDue), and not when another write of the record came first.
func (s *Service) finishSealedFound(ctx context.Context, j job, generation int64) (job, int64, bool, error) {
	start := s.sampleLease()
	now := start.wall.Unix()
	if (j.LeaseUntil > now && j.LeaseOwner != s.workerID) || !s.attemptDue(j, now) {
		return j, generation, false, nil
	}
	limit := s.setLease(&j, start)
	j.NextAttemptAt = 0
	updated, err := s.writeSealedClaim(ctx, j, generation, limit)
	if errors.Is(err, ErrPrecondition) {
		return j, 0, false, nil
	}
	if err != nil {
		return j, 0, false, err
	}
	return j, 0, false, s.finishSealedLeased(ctx, j, updated.Generation)
}

// writeSealedClaim writes the record of a sealed job, j, which carries this
// worker's proposed lease (setLease, which gave its bound on the elapsed
// clock, limit), over the record at generation: the claim's write. The
// job's operation holds the proposed lease while it is written, so that the
// write's send check decides it when the request is given its connection
// (docs/design/sealed-batches.md, "A holder stops itself"): no request of
// the claim is decided once the proposed lease has ended on either clock,
// or the claim's context has. A request decided before that can still land
// after it, and then the stored lease is already past: the work under it
// stops at its first act, each of which decides the lease. After a write
// that the store acknowledged, the operation goes on holding the lease,
// which the work under it then holds (jobLease.holdOperation). After a
// write that was refused or failed, the operation drops the proposed lease
// (dropLease), and nothing more is sent under it; that is the operation's
// own: a write that the store committed although the worker saw it fail
// leaves the stored record naming this worker until the lease's end. The
// claim of a finished record (finishSealedFound) and any other claim of a
// sealed job (Service.writeClaim) write their lease here.
func (s *Service) writeSealedClaim(ctx context.Context, j job, generation int64, limit time.Time) (StoredObject, error) {
	op := j.storage
	if op == nil {
		return StoredObject{}, errStorageInvalid
	}
	encoded, err := json.Marshal(j)
	if err != nil {
		return StoredObject{}, err
	}
	return s.putSealedClaim(ctx, op, activeJobName(j.ID), encoded, j.LeaseUntil, limit, generation)
}

// putSealedClaim is the write of writeSealedClaim, for the claim of a sealed
// job of either kind: the record as encoded, with a proposed lease that ends
// at until on the service clock and at limit on the elapsed clock, over the
// record at generation.
func (s *Service) putSealedClaim(ctx context.Context, op *storageOperation, name string, encoded []byte, until int64, limit time.Time, generation int64) (StoredObject, error) {
	op.holdLease(ctx, s.now, until, limit)
	writeCtx, stopWrite := context.WithDeadline(storageContext(ctx, op), limit)
	updated, err := s.putObject(writeCtx, name, encoded, PutCondition{Generation: generation})
	stopWrite()
	if err != nil {
		op.dropLease()
	}
	return updated, err
}

// finishSealedLeased finishes a sealed managed job under the lease that this
// worker's last write of its active record holds (generation), with the
// heartbeat that renews the lease and the job's clearance while it works,
// as the run does. The job's operation holds the lease, and every act under
// it decides the lease with its last check (docs/design/sealed-batches.md,
// "A holder stops itself"): no signature is asked for, no request is
// decided and nothing read is accepted once the lease is past, lost or the
// heartbeat has ended the work.
// When nothing may be written for the job yet, the lease is given back
// until the moment from which it may, across the hard end if need be.
func (s *Service) finishSealedLeased(ctx context.Context, j job, generation int64) error {
	finishCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	lease := s.newJobLease(j, generation, true)
	lease.holdOperation(finishCtx)
	if time.Until(lease.deadline()) <= 0 {
		return errLeaseLost
	}
	stopHeartbeat := lease.maintain(finishCtx, cancel)
	defer stopHeartbeat()
	notBefore, err := s.finishSealed(finishCtx, lease, stopHeartbeat, nil)
	if err != nil || notBefore == 0 {
		return err
	}
	stopHeartbeat()
	// The release is part of the work under the lease: once the heartbeat
	// has ended the work, it is not sent (storageOperation.releasing).
	return lease.releaseAt(finishCtx, notBefore)
}

// sealedFinishWindow is the one place where finishing reads a sealed job's
// hard end, on the custody clock (docs/design/sealed-batches-step-3.md, "The
// hard end"):
//
//   - Before the hard end a job whose every item has an answer is finished,
//     and op refuses every write and every signature from the hard end on,
//     as the run's operation does: at the hard end no worker sends an answer
//     to the store any more, and finishing waits for the 45 seconds. Only
//     the release of the lease is written across it (jobLease.releaseAt).
//   - From the hard end until 45 seconds after it nothing of the job is
//     written or signed but that release, which names the end of those 45
//     seconds (notBefore) as the job's next attempt.
//   - From then on the job is finished with what is stored, and an item
//     without an answer gets its error answer (late). Nothing but the
//     epoch's own end limits that: op's check asks for the permission,
//     which a keyring gives only before the epoch's open_not_after, and the
//     create keeps a job's end_bound at least 7 days before that ("Epochs").
func (s *Service) sealedFinishWindow(op *storageOperation) (notBefore int64, late bool) {
	end := op.job.endBound
	now := s.storage.custody().Unix()
	switch {
	case now < end:
		op.setHardEnd(end, s.storage.custody)
		return 0, false
	case now < end+sealedFinishGraceSeconds:
		return end + sealedFinishGraceSeconds, false
	default:
		return 0, true
	}
}

// finishSealed finishes a sealed managed job that the worker holds under
// lease, in the order of docs/design/sealed-batches-step-3.md, "Finishing a
// sealed job". stop stops the lease's heartbeat before the active record is
// deleted.
//
// When the job may not be finished yet, it returns the custody time from
// which it may, and its caller gives the lease back until then. Such a
// deferral never publishes an answer or a summary and writes nothing of the
// record; what else it may do depends on when it comes:
//
//   - In the 45 seconds after the hard end (sealedFinishWindow) it reads,
//     writes and signs nothing.
//   - Before the hard end it looks for the summary first, as always, and a
//     summary there that names the job, but whose signature is not the
//     epoch's, costs one signature to tell (checkSealedSummary). It then
//     returns at the first gap in the listing of the answers, before it
//     reads any of them.
//   - A deferral after the answers are read comes only when every index has
//     one and a state does not count.
//
// It looks for the job's final summary first: one that checks is the job's
// end, and steps 3 to 5 are completed from it. Without one, step 1 gives
// every index an answer that counts, from the item states the run hands
// over or, when states is nil, from the run's own load; no stored answer is
// opened to count. The first launch stores no receipt, so step 1 makes sure
// of none (docs/design/sealed-batches-first-launch.md, "The scope of the
// first launch"). Step 2 makes the summary and writes it create-only, or at
// the generation of an object at its name that is not the job's summary;
// steps 3 to 5 follow from the summary that is stored.
//
// The status is expired when the deadline or the hard end stopped items:
// when an item has no answer at step 1, or the active record says so
// because a finisher wrote it before its error answers. That write is the
// worker's rewrite of the record: a worker whose rewrite is refused has
// lost the job and writes no summary.
func (s *Service) finishSealed(ctx context.Context, lease *jobLease, stop func(), states []itemState) (int64, error) {
	op := lease.storage
	if s.storage == nil || s.storage.protector == nil || s.storage.signer == nil || !sealedFinishable(op) {
		return 0, errSealedConflict
	}
	ctx = storageContext(ctx, op)
	notBefore, late := s.sealedFinishWindow(op)
	if notBefore != 0 {
		return notBefore, nil
	}
	finished, replace, err := s.finishIfSummarized(ctx, lease, stop)
	if finished || err != nil {
		return 0, err
	}

	// Step 1: every index has an answer that counts. Before the hard end an
	// index without an answer means waiting, which the listing shows before
	// any state is read.
	if states == nil {
		present, err := s.listSealedAnswerPresence(ctx, op)
		if err != nil {
			return 0, err
		}
		if !late && slices.Contains(present, false) {
			return op.job.endBound + sealedFinishGraceSeconds, nil
		}
		if states, err = s.loadSealedItemStates(ctx, op, present); err != nil {
			return 0, err
		}
	}
	if int64(len(states)) != op.job.manifest.Count {
		return 0, errSealedUnanswered
	}
	var pending []int
	for index, state := range states {
		if !state.finished {
			pending = append(pending, index)
		}
	}
	active, _ := lease.snapshot()
	expired := active.Status == StatusExpired || len(pending) > 0
	if len(pending) > 0 {
		if !late {
			return op.job.endBound + sealedFinishGraceSeconds, nil
		}
		if active.Status != StatusExpired {
			if err := lease.update(ctx, func(next *job) { next.Status = StatusExpired }); err != nil {
				return 0, err
			}
		}
		if err := s.storeNotRunAnswers(ctx, op, pending, states); err != nil {
			return 0, err
		}
	}

	// Step 2: the final summary.
	counts := countsForStates(states)
	if int64(counts.Completed+counts.Failed) != op.job.manifest.Count {
		return 0, errSealedUnanswered
	}
	status := sealedfmt.StatusCompleted
	if expired {
		status = sealedfmt.StatusExpired
	}
	usage := aggregateUsageStates(states)
	finalizedAt := s.storage.custody().Unix()
	summary := sealedfmt.Summary{
		BatchID:     op.job.batchID,
		HeaderHash:  op.job.seal.HeaderHash,
		Epoch:       op.job.epoch,
		Status:      status,
		Count:       op.job.manifest.Count,
		Completed:   int64(counts.Completed),
		Failed:      int64(counts.Failed),
		CreatedAt:   op.job.manifest.CreatedAt,
		FinalizedAt: finalizedAt,
		EndedAt:     min(finalizedAt, op.job.endBound),
		Usage: sealedfmt.Usage{
			PromptTokens:     int64(usage.PromptTokens),
			CompletionTokens: int64(usage.CompletionTokens),
			CostMicrodollars: int64(usage.CostMicrodollars),
			IsBYOK:           usage.IsBYOK,
		},
	}
	if time.Until(lease.deadline()) <= 0 {
		return 0, errLeaseLost
	}
	stored, wrote, err := s.writeSealedSummary(ctx, op, summary, replace)
	if err != nil {
		return 0, err
	}
	if wrote {
		// Only the instance whose write of the summary succeeded says that
		// the job ended, in place of batch.completed and without its cost.
		s.logf("batch.final id=%q status=%s completed=%d failed=%d", op.job.batchID, stored.Status, stored.Completed, stored.Failed)
	}
	return 0, s.finishSealedFrom(ctx, lease, stop, stored)
}

// finishIfSummarized looks for the job's final summary and, when it checks,
// completes steps 3 to 5 from it and reports true: nothing is run and
// nothing is counted again. Otherwise it returns the generation of what is
// at the summary's name when that is not the job's summary (0 when nothing
// is there), which step 2 replaces. Such an object finishes nothing and
// deletes nothing.
func (s *Service) finishIfSummarized(ctx context.Context, lease *jobLease, stop func()) (bool, int64, error) {
	summary, found, replace, err := s.lookForSealedSummary(ctx, lease.storage)
	if err != nil || !found {
		return false, replace, err
	}
	return true, 0, s.finishSealedFrom(ctx, lease, stop, summary)
}

// lookForSealedSummary reads and checks a sealed job's final summary for a
// worker that holds the job. Without one it returns the generation of what
// is at the summary's name and is not the job's summary, 0 when nothing is
// there. What the look found, or that it found nothing, is accepted only
// while the worker holds the job: once the read and the summary's check are
// done, the lease is decided (checkLease).
func (s *Service) lookForSealedSummary(ctx context.Context, op *storageOperation) (summary sealedfmt.Summary, found bool, replace int64, err error) {
	stored, found, err := lookForSummary(storageContext(ctx, op), s.store, op.job.batchID)
	if err != nil {
		return sealedfmt.Summary{}, false, 0, err
	}
	if found {
		summary, err = s.checkSealedSummary(op, stored.Data)
		if errors.Is(err, errSealedSummaryOther) {
			found, replace, err = false, stored.Generation, nil
		}
		if err != nil {
			return sealedfmt.Summary{}, false, 0, err
		}
	}
	if err := op.checkLease(); err != nil {
		return sealedfmt.Summary{}, false, 0, err
	}
	return summary, found, replace, nil
}

// checkSealedSummary checks that stored is this job's final summary: it reads
// in the summary's one spelling, its batch id, header hash, count and epoch
// are the manifest's, and the epoch signs it to the same bytes. The worker
// holds the epoch's signing key and not its public key: an Ed25519
// signature of one message by one key is one value, so signing the parsed
// summary again gives the stored bytes exactly when the stored signature is
// the epoch's (docs/design/sealed-batches-step-3.md, "Finishing a sealed
// job"). The identity is compared before anything is signed. A refusal of
// the signature is returned as it is: it says nothing of the summary.
func (s *Service) checkSealedSummary(op *storageOperation, stored []byte) (sealedfmt.Summary, error) {
	summary, err := sealedfmt.ParseSummary(stored)
	if err != nil {
		return sealedfmt.Summary{}, errSealedSummaryOther
	}
	if summary.BatchID != op.job.batchID || summary.HeaderHash != op.job.seal.HeaderHash ||
		summary.Count != op.job.manifest.Count || summary.Epoch != op.job.epoch {
		return sealedfmt.Summary{}, errSealedSummaryOther
	}
	again, err := s.makeSealedSummary(op, summary)
	if err != nil {
		return sealedfmt.Summary{}, err
	}
	if !bytes.Equal(again, stored) {
		return sealedfmt.Summary{}, errSealedSummaryOther
	}
	return summary, nil
}

// makeSealedSummary has the epoch sign the summary through the operation's
// signer, which asks the operation's check before the signature. When the
// signer gives no signature, its own error is returned: a refusal of the
// check ends the attempt as every refusal does, and sealedfmt's error would
// not say which.
func (s *Service) makeSealedSummary(op *storageOperation, summary sealedfmt.Summary) ([]byte, error) {
	var signErr error
	sign := s.sealedSigner(op)
	data, err := sealedfmt.MakeSummary(summary, func(message []byte) ([]byte, error) {
		sig, err := sign(message)
		if err != nil {
			signErr = err
		}
		return sig, err
	})
	if err != nil && signErr != nil {
		return nil, signErr
	}
	return data, err
}

// writeSealedSummary is step 2: the epoch signs the summary, and it is
// written create-only, or at the generation of an object at its name that is
// not this job's summary. When another write came first, what is there
// stands if it is this job's summary, and the worker goes on from it;
// anything else ends this attempt, and the next worker replaces it. wrote
// says whether this worker's write is the one stored.
func (s *Service) writeSealedSummary(ctx context.Context, op *storageOperation, summary sealedfmt.Summary, generation int64) (sealedfmt.Summary, bool, error) {
	name, err := sealedfmt.SummaryName(op.job.batchID)
	if err != nil {
		return sealedfmt.Summary{}, false, err
	}
	data, err := s.makeSealedSummary(op, summary)
	if err != nil {
		return sealedfmt.Summary{}, false, err
	}
	_, err = s.putObject(ctx, name, data, PutCondition{Generation: generation})
	if err == nil {
		return summary, true, nil
	}
	if !errors.Is(err, ErrPrecondition) {
		return sealedfmt.Summary{}, false, err
	}
	stored, found, err := lookForSummary(ctx, s.store, op.job.batchID)
	if err != nil {
		return sealedfmt.Summary{}, false, err
	}
	if !found {
		return sealedfmt.Summary{}, false, ErrPrecondition
	}
	theirs, err := s.checkSealedSummary(op, stored.Data)
	if err != nil {
		return sealedfmt.Summary{}, false, err
	}
	// The summary that came first is accepted only while the worker holds
	// the job: its check, which signs, is done.
	if err := op.checkLease(); err != nil {
		return sealedfmt.Summary{}, false, err
	}
	return theirs, false, nil
}

// storeNotRunAnswers is step 1 for the items without an answer: each gets the
// error answer batch_item_not_run, sealed and signed as every answer is and
// written create-only at the item's one name, with the custom_id of its
// request as every answer has. An answer already there is the item's, and
// the item counts by its state (storeSealedAnswer).
func (s *Service) storeNotRunAnswers(ctx context.Context, op *storageOperation, pending []int, states []itemState) error {
	payload, err := s.openSealedInput(ctx, op)
	if err != nil {
		return err
	}
	defer clearRequests(payload.Requests)
	for _, index := range pending {
		customID := payload.Requests[index].CustomID
		state, err := s.storeSealedAnswer(ctx, op, index, Result{
			ID:       resultID(op.job.batchID, customID),
			CustomID: customID,
			Error:    map[string]any{"code": sealedNotRunCode, "message": sealedNotRunMessage},
		})
		if err != nil {
			return err
		}
		states[index] = state
	}
	return nil
}

// finishSealedFrom completes steps 3 to 5 from a stored summary that checks:
// the finished record, the input, and the active record, last. Each write
// and deletion asks the operation's check
// first, as every write of a worker does: the permission, and that the job
// is clear. A finished name that holds a record of another schema ends this
// at step 3, and the active record stays
// (docs/design/sealed-batches-first-launch.md, "The storage reader").
func (s *Service) finishSealedFrom(ctx context.Context, lease *jobLease, stop func(), summary sealedfmt.Summary) error {
	op := lease.storage
	ctx = storageContext(ctx, op)
	id := op.job.batchID

	// Step 3: the finished record.
	active, _ := lease.snapshot()
	record, err := json.Marshal(sealedFinishedRecord(active, summary))
	if err != nil {
		return err
	}
	if err := s.finishStoredRecord(ctx, terminalJobName(id), record); err != nil {
		return err
	}

	return s.clearFinishedSealed(ctx, inputObjectName(id), activeJobName(id), stop, func() (int64, int64, time.Time) {
		active, generation, limit := lease.snapshotWithLimit(true)
		return generation, active.LeaseUntil, limit
	})
}

// clearFinishedSealed is steps 4 and 5 for a sealed job of either kind, once
// its finished record is stored: input and active are the names of its input
// and its active record, stop stops the lease's heartbeat, and held gives the
// generation of the lease's last write and its end on the service clock and on
// the elapsed one.
func (s *Service) clearFinishedSealed(ctx context.Context, input, active string, stop func(), held func() (generation, until int64, limit time.Time)) error {
	// Step 4: the input, by name. It was written create-only, and a missing
	// one is done. The manifest stays: a read through the record needs it.
	if err := s.deleteObject(ctx, input, 0); err != nil {
		return err
	}

	// Step 5: the active record, last, at the generation of the lease's
	// last write, as finishTerminal deletes it.
	stop()
	generation, leaseUntil, limit := held()
	until := time.Unix(leaseUntil, 0)
	if !s.now().Before(until) || time.Until(limit) <= 0 {
		return errLeaseLost
	}
	deleteCtx, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	if err := s.deleteFinishedActive(deleteCtx, active, generation, until); err != nil && !errors.Is(err, ErrPrecondition) {
		return err
	}
	return nil
}

// sealedFinishedRecord is the finished record of a sealed managed job, made
// from its active record and its stored summary: the status, finalized_at,
// ended_at, the counts and the usage are the summary's, never what this
// worker counted, so two finishers write equal records; what the worker's
// lease and attempts wrote into the active record is cleared.
func sealedFinishedRecord(active job, summary sealedfmt.Summary) job {
	finished := active
	finished.Status = summary.Status
	finalizedAt := summary.FinalizedAt
	finished.FinalizedAt = &finalizedAt
	finished.EndedAt = summary.EndedAt
	finished.RequestCounts.Completed = int(summary.Completed)
	finished.RequestCounts.Failed = int(summary.Failed)
	finished.Usage = sealedFinishedUsage(summary.Usage)
	finished.LeaseOwner = ""
	finished.LeaseUntil = 0
	finished.NextAttemptAt = 0
	finished.ExpiryAttempts = 0
	finished.Results = nil
	finished.Error = nil
	return finished
}

// sealedFinishedUsage is a summary's usage as a finished record has it.
func sealedFinishedUsage(usage sealedfmt.Usage) *Usage {
	return &Usage{
		PromptTokens:     int(usage.PromptTokens),
		CompletionTokens: int(usage.CompletionTokens),
		TotalTokens:      int(usage.PromptTokens + usage.CompletionTokens),
		Cost:             float64(usage.CostMicrodollars) / 1_000_000,
		IsBYOK:           usage.IsBYOK,
		CostMicrodollars: int(usage.CostMicrodollars),
	}
}
