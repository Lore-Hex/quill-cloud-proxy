package batch

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// The work on a sealed Pool job (docs/design/sealed-pool-orders.md). A worker
// makes one pass over the job at a time: it takes the job's lease, looks for
// the job's summary, and then does what the job's record and the custody
// clock ask for. A pass that cannot go on lets the job go, and a later one
// starts again from the record, on this gateway or on another.

// sealedPoolLeaseMarginSeconds is how long after the end of a lease that its
// worker did not let go another worker takes the job. Each of the two reads
// that end on its own clock, and those can be a minute apart. The one before
// sends nothing for the job after the end (storageOperation.checkLease), so with
// the margin it has stopped before the next one starts an item.
const sealedPoolLeaseMarginSeconds = 60

// sealedPoolLeaseOver reports whether, at now on this worker's service clock,
// the lease in the job's record keeps nobody from the job: it was let go, or it
// has ended, another worker's by the margin.
func (s *Service) sealedPoolLeaseOver(aj auctionJob, now int64) bool {
	if aj.LeaseOwner != "" && aj.LeaseOwner != s.workerID {
		return now >= aj.LeaseUntil+sealedPoolLeaseMarginSeconds
	}
	return now >= aj.LeaseUntil
}

// claimSealedPoolJob takes the lease of a sealed Pool job for this worker: not
// while another worker's lease keeps it (sealedPoolLeaseOver), and not before
// the record's next attempt, which is a time of the custody clock, as it is for
// a sealed managed job (attemptDue). The job's operation holds the proposed
// lease while it is written (putSealedClaim).
func (s *Service) claimSealedPoolJob(ctx context.Context, stored StoredObject, aj auctionJob) (*auctionJobLease, bool, error) {
	start := s.sampleLease()
	if (aj.LeaseOwner != s.workerID && !s.sealedPoolLeaseOver(aj, start.wall.Unix())) || aj.NextAttemptAt > s.storage.custody().Unix() {
		return nil, false, nil
	}
	aj.LeaseOwner = s.workerID
	aj.LeaseUntil = start.wall.Add(s.lease).Unix()
	aj.NextAttemptAt = 0
	aj.Results = nil
	limit := start.limit(aj.LeaseUntil)
	encoded, err := json.Marshal(aj)
	if err != nil {
		return nil, false, err
	}
	updated, err := s.putSealedClaim(ctx, aj.storage, auctionActiveJobName(aj.ID), encoded, aj.LeaseUntil, limit, stored.Generation)
	if errors.Is(err, ErrPrecondition) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	lease := &auctionJobLease{
		service:         s,
		job:             aj,
		generation:      updated.Generation,
		claimGeneration: updated.Generation,
		written:         map[int64]struct{}{updated.Generation: {}},
		wroteAt:         s.now(),
		held:            aj.storage,
		elapsedUntil:    limit,
	}
	lease.leaseUntil.Store(aj.LeaseUntil)
	return lease, true, nil
}

// holdOperation has the operation of a sealed job hold the lease while work
// is done under it in ctx, as jobLease.holdOperation does for a managed job:
// from now on the operation refuses every write, call, request and signature
// once the lease is past or lost, or ctx has ended.
func (l *auctionJobLease) holdOperation(ctx context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.held.holdLease(ctx, l.service.now, l.job.LeaseUntil, l.elapsedUntil)
}

// updateWhile is update for the record of a sealed job, for a change that may
// be written only as long as allowed says so. allowed is asked at the last
// moment before each try is sent, after the operation.
func (l *auctionJobLease) updateWhile(ctx context.Context, allowed func() error, mutate func(*auctionJob)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.leaseLost.Load() {
		return errLeaseLost
	}
	next := l.job
	mutate(&next)
	return l.renewHeld(ctx, next, allowed)
}

// renewHeld writes next as the record of a sealed job, with a new lease. The
// caller holds l.mu.
func (l *auctionJobLease) renewHeld(ctx context.Context, next auctionJob, allowed func() error) error {
	start := l.service.sampleLease()
	next.LeaseOwner = l.service.workerID
	next.LeaseUntil = start.wall.Add(l.service.lease).Unix()
	next.Results = nil
	return l.putHeld(ctx, l.held, next, start.limit(next.LeaseUntil), allowed)
}

// releaseHeld writes next, a sealed job's record without a lease. Only this
// write may cross the hard end (storageOperation.releasing). The caller holds
// l.mu.
func (l *auctionJobLease) releaseHeld(ctx context.Context, next auctionJob) error {
	return l.putHeld(ctx, l.held.releasing(), next, time.Time{}, nil)
}

// putHeld writes next as the record of a sealed job, whose operation holds the
// lease, and keeps it as the lease's copy only when the store took it. It is
// to the Pool's lease what jobLease.writeManaged is to a managed job's:
//
//   - No try is sent, and no answer is waited for, once the lease has ended
//     as the store has it. A write that was on its way then does not extend
//     the lease: the worker stops, whatever the write brought.
//   - A renewal gives the operation its new end only once the store has
//     written it, and an earlier end from before it is sent. A release that
//     the store has written leaves the operation no lease that lasts.
//   - A refusal of the first try says that another write of the record came
//     first, and ends the operation as soon as the store's adapter knows of
//     it.
//
// As for an ordinary Pool job a write without an answer is made again. A
// refusal of a repeat can come from this very write, so the record is read
// then. elapsedUntil is the new lease's end on the elapsed clock, and zero
// for a record without a lease. The caller holds l.mu.
func (l *auctionJobLease) putHeld(ctx context.Context, op *storageOperation, next auctionJob, elapsedUntil time.Time, allowed func() error) error {
	s, release := l.service, elapsedUntil.IsZero()
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	ends := l.heldUntilLocked()
	if time.Until(ends) <= 0 {
		return l.loseHeld()
	}
	ctx, cancel := context.WithDeadline(storageContext(ctx, op), ends)
	defer cancel()
	if allowed != nil {
		ctx = alsoAllowed(ctx, allowed)
	}
	if !release {
		l.held.shortenLease(next.LeaseUntil, elapsedUntil)
	}
	name, condition := auctionActiveJobName(next.ID), PutCondition{Generation: l.generation}
	try := func(ctx context.Context) (StoredObject, error) {
		if err := storageCheck(ctx); err != nil {
			return StoredObject{}, err
		}
		return s.tryPutObject(ctx, name, encoded, condition)
	}
	updated, err := try(noticeRefusal(ctx, l.held.publishLoss))
	if err != nil && !errors.Is(err, ErrPrecondition) && op.stoppedError() == nil && (allowed == nil || allowed() == nil) {
		updated, err = repeatUnanswered(ctx, s, try)
		if errors.Is(err, ErrPrecondition) {
			updated, err = l.heldRecordLanded(ctx, name, encoded)
		}
	}
	if errors.Is(err, ErrPrecondition) {
		return l.loseHeld()
	}
	if err != nil {
		return err
	}
	ended := time.Until(l.heldUntilLocked()) <= 0
	l.job, l.generation, l.elapsedUntil = next, updated.Generation, elapsedUntil
	l.leaseUntil.Store(next.LeaseUntil)
	l.written[updated.Generation] = struct{}{}
	l.wroteAt = s.now()
	if ended && !release {
		return l.loseHeld()
	}
	l.held.renewLease(next.LeaseUntil, elapsedUntil)
	return nil
}

// heldUntilLocked is the end of the lease on the elapsed clock, as the store
// has the lease. The caller holds l.mu.
func (l *auctionJobLease) heldUntilLocked() time.Time {
	return leaseDeadline(l.service.sampleLease(), l.job.LeaseUntil, l.elapsedUntil)
}

// loseHeld records that the worker does not hold the sealed job any more, for
// the lease and for the operation.
func (l *auctionJobLease) loseHeld() error {
	l.leaseLost.Store(true)
	l.held.loseLease()
	return errLeaseLost
}

// heldRecordLanded reads the record after a repeat of its write was refused.
// The bytes of this write say that an earlier try landed; anything else, or no
// record, that another write came first (ErrPrecondition).
func (l *auctionJobLease) heldRecordLanded(ctx context.Context, name string, encoded []byte) (StoredObject, error) {
	readCtx, cancel := context.WithTimeout(ctx, auctionWriteRepeatLimit)
	defer cancel()
	stored, err := l.service.store.Get(readCtx, name)
	if definitelyAbsent(stored, err) {
		return StoredObject{}, ErrPrecondition
	}
	if err != nil {
		return StoredObject{}, err
	}
	if !l.service.recordWriteMatches(readCtx, stored, encoded) {
		return StoredObject{}, ErrPrecondition
	}
	return stored, nil
}

// snapshotHeld is snapshot with the lease's end on the elapsed clock.
func (l *auctionJobLease) snapshotHeld() (auctionJob, int64, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.job, l.generation, l.elapsedUntil
}

// alsoAllowed adds allowed to what a send in ctx is asked: first what ctx asks
// already, and then allowed, so that no wait of the first comes after it.
func alsoAllowed(ctx context.Context, allowed func() error) context.Context {
	return sendcheck.With(ctx, func() error {
		if err := sendcheck.Check(ctx); err != nil {
			return err
		}
		return allowed()
	})
}

// auctionPoolError marks an error of a call to the control plane's book, so
// that a pass that ends with it can say so in its log line.
type auctionPoolError struct{ error }

func (e auctionPoolError) Unwrap() error { return e.error }

// sealedPoolPass is one pass of a worker over a sealed Pool job, under the
// lease that the worker holds for the job.
type sealedPoolPass struct {
	service *Service
	op      *storageOperation
	lease   *auctionJobLease
	// endWork ends the pass's work, and leaves the worker the lease to let the
	// job go with. stopHeartbeat ends the lease's renewals.
	endWork       context.CancelFunc
	stopHeartbeat func()
	// late says that the 45 seconds after the job's hard end were over when
	// the pass began: it finishes the job from what is stored, and calls
	// neither the book nor a provider. Any other pass stops at the hard end.
	late bool
	// replaceSummary is the generation of an object at the summary's name that
	// is not the job's summary, 0 when nothing is there.
	replaceSummary int64
	// input is the job's opened input, once the pass needed it (openInput).
	input *auctionEncryptedPayload
	// cancelAsked says that this pass has asked the book at the job's deadline
	// to cancel its order (askToCancel), cancelErr is the error that came back,
	// and orderEnded says that the book has told the pass that the order has
	// ended. canceling waits for the cancellation that the end asks for.
	cancelAsked bool
	cancelErr   error
	orderEnded  bool
	canceling   sync.WaitGroup
	// gone are, in order, the items whose named answer was gone when this pass
	// last looked. A line was written about each of them (loadStates).
	gone []int
	// finished says that the job's active record is gone, and again that the
	// pass did not fail and still wants another one after the usual delay.
	finished, again bool
}

// runSealedPoolJob makes one pass over a sealed Pool job that a worker loaded
// from stored, and logs a failed one by a fixed word, as a sealed managed
// job's run does.
func (s *Service) runSealedPoolJob(ctx context.Context, stored StoredObject, aj auctionJob) {
	err := s.passSealedPoolJob(ctx, stored, aj)
	if err == nil || ctx.Err() != nil {
		return
	}
	s.logf("batch.sealed_run_failed id=%q reason=%s", aj.ID, sealedPoolFailReason(err))
}

func sealedPoolFailReason(err error) string {
	switch {
	case errors.Is(err, errLeaseLost):
		return "lease_lost"
	case errors.As(err, new(auctionPoolError)):
		return "pool"
	default:
		return sealedRunFailReason(err)
	}
}

// passSealedPoolJob takes the job's lease, does the pass under it, and lets
// the job go when the pass has not finished it.
//
// The operation holds the lease in leaseCtx, which only the loss of the lease
// ends. The pass's work runs in a context of its own that ends at the hard
// end as well: the release is the one write that may still go out then.
func (s *Service) passSealedPoolJob(ctx context.Context, stored StoredObject, aj auctionJob) error {
	op := aj.storage
	if s.storage == nil || s.storage.protector == nil || s.storage.signer == nil || !sealedPoolJob(aj) || op.clear == nil {
		return errSealedConflict
	}
	// Before the hard end this binds the operation to it, the claim's write
	// included. In the 45 seconds after it nothing is written for the job.
	notBefore, late := s.sealedFinishWindow(op)
	if notBefore != 0 {
		return nil
	}
	lease, ok, err := s.claimAuctionJob(ctx, stored, aj)
	if err != nil || !ok {
		return err
	}
	leaseCtx, cancelLease := context.WithCancel(ctx)
	defer cancelLease()
	lease.holdOperation(leaseCtx)
	stopHeartbeat := lease.maintain(leaseCtx, cancelLease)
	defer stopHeartbeat()

	workCtx, endWork := context.WithCancel(storageContext(leaseCtx, op))
	defer endWork()
	if !late {
		// The work is cancelled then, and does not run into a deadline: a
		// request that the hard end cuts off has not timed out at its provider.
		atEnd := time.AfterFunc(time.Unix(op.job.endBound, 0).Sub(s.storage.custody()), endWork)
		defer atEnd.Stop()
	}
	pass := &sealedPoolPass{service: s, op: op, lease: lease, endWork: endWork, stopHeartbeat: stopHeartbeat, late: late}
	err = pass.run(workCtx)
	if pass.finished {
		return err
	}
	if err != nil {
		// What has stopped the operation by now is why the pass ended, also
		// when it was the end of the work's context that the pass ran into.
		if stopped := op.check(); stopped != nil {
			err = stopped
		}
	}
	brokeOff := s.storage.custody()
	if job, _ := lease.snapshot(); leaseCtx.Err() == nil && pass.leavesOrder(job, err) {
		// Before the job is let go (design, "The end", 15), and not in the
		// work's context, which can have ended. As long as the worker holds the
		// job the request goes out. Whatever comes of it, and however long it
		// takes, the pass ends as it would have.
		pass.askToCancel(storageContext(leaseCtx, op), job)
	}
	stopHeartbeat()
	// Once the lease was lost or its context has ended, nothing more is
	// written for the job, as for an ordinary Pool job: it is taken up again
	// when the lease has run out.
	if lease.lost() || leaseCtx.Err() != nil {
		return err
	}
	released := lease.releaseAt(leaseCtx, pass.nextAttempt(err, brokeOff))
	if err == nil {
		err = released
	}
	return err
}

// nextAttempt is the time on the custody clock before which no worker takes
// the job again, 0 for none: after the hard end the end of the 45 seconds,
// and otherwise the usual delay after brokeOff, when the pass failed or has
// more to ask.
func (p *sealedPoolPass) nextAttempt(err error, brokeOff time.Time) int64 {
	s := p.service
	if p.op.pastHardEnd() {
		return p.op.job.endBound + sealedFinishGraceSeconds
	}
	if err == nil && !p.again {
		return 0
	}
	delay := defaultAuctionRetryDelay
	if s.auction != nil {
		delay = s.auction.RetryDelay
	}
	return brokeOff.Add(delay).Unix()
}

// run does the pass's work. Before anything else it looks for the job's final
// summary, as the managed worker does: a job that has one is finished,
// whatever its record says.
func (p *sealedPoolPass) run(ctx context.Context) error {
	defer func() {
		p.canceling.Wait()
		if p.input != nil {
			clearRequests(p.input.Requests)
		}
	}()
	if err := p.op.check(); err != nil {
		return err
	}
	summary, found, replace, err := p.service.lookForSealedSummary(ctx, p.op)
	if err != nil {
		return err
	}
	if found {
		return p.finishFrom(ctx, summary)
	}
	p.replaceSummary = replace

	job, _ := p.lease.snapshot()
	if job.State == auctionStateRegistering && job.Ending == nil && !p.late {
		if err := p.register(ctx); err != nil {
			return err
		}
		job, _ = p.lease.snapshot()
	}
	if job.Ending != nil || p.late {
		return p.finish(ctx)
	}
	if job.State != auctionStateRegistered || p.service.auction == nil {
		return nil
	}
	ended, err := p.work(ctx)
	if (errors.Is(err, errAuctionGrantWaiting) || errors.Is(err, errAuctionDeadlineWait)) && p.op.stoppedError() == nil && ctx.Err() == nil {
		// The book has not decided a settlement, or work of the order is still
		// under a grant after the job's deadline, and a line says so. It is
		// asked again after the usual delay.
		p.again = true
		return nil
	}
	if err != nil || !ended {
		return err
	}
	return p.finish(ctx)
}

// sealedPoolJobDue reports whether the look through the stored jobs starts a
// pass over a sealed Pool job (design, "The end"). Times of the job are read
// on the custody clock, and a lease on the service clock, as a claim does.
//
// No pass starts under a lease that keeps the job (sealedPoolLeaseOver), before
// its next attempt, or in the 45 seconds after the hard end. After them every
// job is due, before the hard end one that has something to do: its order is not
// registered, it is ending, its deadline has come, a try is to be made again, or
// the worker that held it has stopped. A gateway without the Pool's clients can
// only end a job: one that is ending, or whose order was not registered in time.
func (s *Service) sealedPoolJobDue(aj auctionJob) bool {
	now, manifest := s.storage.custody().Unix(), aj.storage.job.manifest
	if !s.sealedPoolLeaseOver(aj, s.now().Unix()) || aj.NextAttemptAt > now {
		return false
	}
	if end := aj.storage.job.endBound; now >= end {
		return now >= end+sealedFinishGraceSeconds
	}
	switch {
	case aj.Ending != nil:
		return true
	case aj.State == auctionStateRegistering:
		return s.auction != nil || now >= sealedPoolRegisterBefore(manifest.CreatedAt, manifest.Pool.LifetimeSeconds)
	case s.auction == nil:
		return false
	default:
		return now >= aj.ExpiresAt || aj.NextAttemptAt != 0 || aj.LeaseOwner != ""
	}
}
