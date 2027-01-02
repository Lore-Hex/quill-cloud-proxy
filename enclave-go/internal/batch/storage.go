package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/format3"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch/sealedfmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// HeldRuntime is supplied before Start. The clocks and peer request belong to
// the same custody instance as Keys. No storage-mode switch selects a reader:
// Mode decides only what a new job gets.
type HeldRuntime struct {
	// Mode is the storage switch, the compiled sealedStorageMode: "off" (or
	// empty), today's creates, or "shadow", today's creates with the side
	// fields of shadow beside them, or "held", creates in format 3.
	Mode string
	Keys HeldKeyring
	// Sealed supplies the keys that only the sealed create uses; nil in a
	// build without custody and wherever no sealed create can be taken. A
	// configuration with Sealed and without Signer is refused.
	// ConfigureHeldStorage calls no method of it.
	Sealed SealedKeyring
	// Signer supplies the epoch's signature wherever custody runs, whatever
	// the create switch says: workers sign each answer and the summary of a
	// sealed job, and a read of a running one signs its receipt.
	// ConfigureHeldStorage calls no method of it.
	Signer   SealedSigner
	Clocks   HeldClocks
	AskPeers func()
	Ready    func() bool
	// Shadow, in shadow, is told every shadow observation before the
	// service counts it. It may be nil.
	Shadow ShadowObserver
}

type storageRuntime struct {
	protector *heldProtector
	sealed    *permittedSealedKeys
	signer    *permittedSealedSigner
	marks     *heldMarks
	judge     *heldJudge
	giving    *heldGivingUp
	jobs      *heldJobSearch
	markers   *heldMarkerSearch
	ask       func()
	running   func() time.Duration
	custody   func() time.Time
	ready     func() bool
	mu        sync.Mutex
	nextAsk   time.Duration
}

// ConfigureHeldStorage constructs the three independent tasks. It performs no
// I/O and must be called before Start and before the listener exists.
func (s *Service) ConfigureHeldStorage(config HeldRuntime) error {
	// A failure here can leave the service running for old jobs. Select
	// held first so that a failed setup still refuses new jobs.
	s.createHeld = config.Mode == StorageModeHeld
	// The create signs its receipts, refusals and rejections, so its keys
	// come with the signer or not at all: the configuration is refused, and
	// no held storage is set up.
	if config.Sealed != nil && config.Signer == nil {
		return errors.New("batch: the sealed create's keys need the signer")
	}
	if config.Keys == nil {
		if s.createHeld {
			return errors.New("batch: held storage needs a keyring")
		}
		return nil
	}
	shadow := false
	switch config.Mode {
	case "", StorageModeOff, StorageModeHeld:
	case StorageModeShadow:
		shadow = true
	default:
		return errors.New("batch: this storage mode is not built")
	}
	if config.Ready == nil {
		config.Ready = func() bool { return true }
	}
	store, ok := s.store.(TimedStore)
	if !ok || config.Clocks.Running == nil || config.Clocks.Custody == nil {
		return errors.New("batch: held storage needs store times and both clocks")
	}
	permissions := newHeldPermissions(config.Clocks)
	marks := newHeldMarks(store, config.Keys, permissions, s.workerID, s.storageTaskLog)
	judge := newHeldJudge(marks, config.Keys, config.Clocks.Running)
	judge.admit = s.work.admitUntilStop
	giving := newHeldGivingUp(store, judge, storageReleaser{s}, config.Clocks.Custody, config.Clocks.Running, s.storageTaskLog)
	s.heldKeyring = config.Keys
	s.storage = &storageRuntime{
		protector: &heldProtector{keys: &permittedKeys{keyring: config.Keys, permissions: permissions}, now: config.Clocks.Custody},
		marks:     marks, judge: judge, giving: giving,
		jobs:    newHeldJobSearch(store, config.Keys, judge, giving),
		markers: newHeldMarkerSearch(store, giving), ask: config.AskPeers, running: config.Clocks.Running,
		custody: config.Clocks.Custody, ready: config.Ready,
	}
	if config.Signer != nil {
		s.storage.signer = &permittedSealedSigner{signer: config.Signer, keys: &permittedKeys{keyring: config.Keys, permissions: permissions}}
		// A gateway that can sign can end a sealed Pool job, also without the
		// Pool's clients. It then has the Pool's worker for that alone.
		if s.auctionWorker == nil {
			s.auctionWorker = newAuctionWorkerState(s.jobWorkers)
		}
		s.auctionWorker.sealedLook = newSealedPoolLook(store)
	}
	if config.Sealed != nil {
		s.storage.sealed = &permittedSealedKeys{keyring: config.Sealed, keys: &permittedKeys{keyring: config.Keys, permissions: permissions}}
	}
	if shadow {
		runtime := newShadowRuntime(config.Shadow)
		s.shadow = runtime
		s.storage.jobs.shadowLost = func(batchID string) {
			runtime.observe(ShadowSearch, shadowKindOf(batchID), ShadowWouldGiveUp)
		}
	}
	s.invalid = &heldRetryLines{running: config.Clocks.Running, last: map[string]time.Duration{}}
	s.looks = newHeldLooks(s.store, config.Clocks.Running)
	giving.looks = s.looks
	s.executor = storageExecutor{s.executor}
	if s.auction != nil {
		s.auction.Orders = storageOrders{s.auction.Orders}
		s.auction.Grants = storageGrants{s.auction.Grants}
	}
	if s.nativeAuthorizer != nil {
		s.nativeAuthorizer = storageNativeAuthorizer{s.nativeAuthorizer}
	}
	for name, provider := range s.nativeProviders {
		s.nativeProviders[name] = storageNativeProvider{provider}
	}
	return nil
}

// Loss helpers supply only validated marker fields and fixed reason categories.
func (s *Service) storageTaskLog(format string, args ...any) {
	switch {
	case strings.HasPrefix(format, "batch.key_lost "):
		s.logf(format, args...)
	case strings.HasPrefix(format, "batch.key_lost_retry "):
		s.logf(format, args...)
	case strings.HasPrefix(format, "batch.custody_mark_failed "):
		s.logf("batch.custody_mark_failed")
	}
}

type storageReleaser struct{ service *Service }

func (r storageReleaser) CancelPoolOrder(ctx context.Context, orderID, owner string) error {
	if r.service.auction == nil {
		return errors.New("batch: pool unavailable")
	}
	_, err := r.service.auction.Orders.AuctionOrderCancel(ctx, trustedrouter.AuctionOrderCancelRequest{OrderID: orderID, APIKeyLookupHash: owner})
	return err
}
func (r storageReleaser) ReleaseNative(ctx context.Context, id string) (bool, bool, error) {
	_, err := r.service.store.Get(ctx, nativeStateName(id))
	if errors.Is(err, ErrNotFound) {
		return false, true, nil
	}
	if err != nil {
		return false, false, err
	}
	released := false
	var failures []error
	// Recovery is independent of the current submission allowlist and keys.
	for _, name := range []string{"openai", "parasail"} {
		provider := r.service.nativeProviders[name]
		if provider == nil {
			failures = append(failures, errors.New("batch: native release adapter unavailable"))
			continue
		}
		job, err := provider.Recover(ctx, nativeSubmissionToken(id))
		if errors.Is(err, ErrNativeNotFound) {
			continue
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if err = provider.Cancel(ctx, job); err != nil {
			failures = append(failures, err)
			continue
		}
		released = true
		if err = provider.Cleanup(ctx, job); err != nil {
			failures = append(failures, err)
		}
	}
	return released, len(failures) == 0, errors.Join(failures...)
}

// storageOperation retains the single verified context through all helpers.
// A read has no worker clearance: an already started read may finish.
// A sealed worker's operation carries the job's hard end and the lease under
// which the worker holds the job; every other operation leaves both nil and
// behaves unchanged.
type storageOperation struct {
	mu        sync.Mutex
	stopped   atomic.Pointer[error]
	job       *heldJob
	protector *heldProtector
	clear     *heldClearance
	hardEnd   *HeldUntil
	// lease is replaced as a whole, with mu held, whenever the worker's hold
	// of the job changes. The keyring's last question for a signature
	// (decideSignature) reads it as it is then, without a lock.
	lease atomic.Pointer[operationLease]
	// clearUntil is where, on the running clock, the clearance ends that the
	// last check read.
	clearUntil time.Duration
	// leaseLost is set, without a lock, once the worker is known to have
	// lost the job: the store refused a write of the job's record under the
	// lease (publishLoss), or a decision found the lease in force past
	// (decideLease). It is never cleared, whatever error the operation
	// recorded first, and every decision of a lease that the operation holds
	// reads it.
	leaseLost atomic.Bool
}

// operationLease is a worker's lease on its job as the worker's operation
// holds it (jobLease.holdOperation): the work done under the lease runs in
// work, whose Done channel is done, and the lease ends at until on the
// service clock (now) or at limit on the elapsed clock, whichever comes
// first, or once the worker is known to have lost the job (lost, the
// operation's leaseLost, which a release's view of the operation shares).
// The lease gives the operation its bounds each time they change
// (jobLease.setBounds, and storageOperation.shortenLease before a renewal
// is sent), so that the operation never reads them from the lease and never
// waits behind a paced write of the record, which holds the lease's lock.
type operationLease struct {
	work  context.Context
	done  <-chan struct{}
	now   func() time.Time
	until int64
	limit time.Time
	lost  *atomic.Bool
}

// left is how long the lease still lasts, by whichever of its two clocks
// ends it first.
func (l operationLease) left() time.Duration {
	at := leaseSample{elapsed: time.Now(), wall: l.now()}
	return time.Until(leaseDeadline(at, l.until, l.limit))
}

// decide is the lease's part of an act's decision: errLeaseLost once the
// lease is past or lost, the work's error once the work under the lease has
// ended, and nil while the worker holds the job. Its bounds are values,
// copied before it is asked. It reads the clocks, and then the two events
// that end the lease without a clock, each published without a lock and
// read without one: the loss of the job (lost) and the end of the work (the
// work's Done channel, taken when the lease was bound). An event published
// after the decision does not recall the act it decided
// (docs/design/sealed-batches.md, "A holder stops itself").
func (l operationLease) decide() error {
	if l.left() <= 0 || l.lost.Load() {
		return errLeaseLost
	}
	select {
	case <-l.done:
		if err := l.work.Err(); err != nil {
			return err
		}
		return context.Canceled
	default:
		return nil
	}
}

// decideLease is the lease's part of an act's decision, by the lease in
// force (operationLease.decide), and whether the operation holds one. It
// takes no lock. A lease that was replaced while it was decided is not the
// one in force any more, whether it was found to last or to be past: a
// renewal can end later, one that is about to be sent can end earlier
// (shortenLease), and a refused claim leaves none. The one in force is then
// asked instead. A decision that finds the lease in force past publishes the
// loss, so that the loss stays whatever the clocks say later.
func (o *storageOperation) decideLease() (held bool, err error) {
	for {
		lease := o.lease.Load()
		if lease == nil {
			return false, nil
		}
		err = lease.decide()
		if o.lease.Load() != lease {
			continue
		}
		if err == errLeaseLost {
			lease.lost.Store(true)
		}
		return true, err
	}
}

// holdLease makes the operation hold a worker's lease, under which work is
// done in work: from now on check refuses with errLeaseLost once the lease
// is past or lost, and with work's error once the work has ended, so that a
// worker that no longer holds the job signs, writes and deletes nothing of
// it.
func (o *storageOperation) holdLease(work context.Context, now func() time.Time, until int64, limit time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lease.Store(&operationLease{work: work, done: work.Done(), now: now, until: until, limit: limit, lost: &o.leaseLost})
}

// renewLease gives the operation the bounds of its lease as the store holds
// them: those of the record that the store has just written, or, once every
// attempt of a renewal was throttled, those of the record before it.
func (o *storageOperation) renewLease(until int64, limit time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if held := o.lease.Load(); held != nil {
		next := *held
		next.until, next.limit = until, limit
		o.lease.Store(&next)
	}
}

// shortenLease gives the operation, for each end of its lease, the earlier
// of the end in force and that of a renewal that is about to be sent
// (jobLease.writeManaged): a renewal that ends earlier is in force from
// before it is sent, since the store can write it at any moment from then
// on, and one that ends later is in force only once the store has written
// it (renewLease). A zero limit is no bound on the elapsed clock.
func (o *storageOperation) shortenLease(until int64, limit time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	held := o.lease.Load()
	if held == nil {
		return
	}
	next := *held
	next.until = min(next.until, until)
	if !limit.IsZero() && (next.limit.IsZero() || limit.Before(next.limit)) {
		next.limit = limit
	}
	o.lease.Store(&next)
}

// dropLease ends the operation's hold of a claim's proposed lease once the
// write of the claim was refused or failed (Service.writeSealedClaim). It
// is the operation's own: a write that the store committed although the
// worker saw it fail leaves the stored record naming this worker until the
// lease's end, and this worker sends nothing more under it.
func (o *storageOperation) dropLease() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lease.Store(nil)
}

// publishLoss publishes, without a lock, that the worker has lost the job:
// the store refused a conditional write of its record, because another
// write of the record came first. From then on every decision of the lease
// refuses with errLeaseLost, whatever the clocks say, so that no act of the
// work under the lease is decided after the refusal was known, before the
// heartbeat has ended the work. The store's adapter publishes it as soon as
// it knows of the refusal, before it closes the store's answer, which can
// wait (jobLease.writeManaged). The loss is the operation's for good (a new
// claim makes a new operation).
func (o *storageOperation) publishLoss() {
	if o != nil {
		o.leaseLost.Store(true)
	}
}

// loseLease publishes that the worker has lost the job (publishLoss), and
// then records it as the operation's refusal. An operation that holds no
// lease records no refusal.
func (o *storageOperation) loseLease() {
	if o == nil {
		return
	}
	o.publishLoss()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.lease.Load() != nil {
		o.stop(errLeaseLost)
	}
}

// releasing is the operation under which a worker gives its lease on the job
// back: the same job, permission and clearance, the same lease (its bounds on
// both clocks, the cancellation of the work under it and the loss of the job,
// which the view shares with the operation) and any refusal already recorded,
// all but the hard end. A release writes nothing of
// the job but its lease, and it may cross the hard end, so that another worker
// can take the job from the time that the release names instead of waiting for
// the lease to run out. Its check asks at the send what every write's asks, but
// the hard end: a release once the lease is past is not sent, since it would
// only free a job that is already free, and neither is one once the work under
// the lease has ended or a refusal was recorded. The release is written at the
// lease's generation (jobLease.writeManaged), and the lease's bounds do not
// change while it is written: the record's lock is held. An operation without a
// hard end is its own release.
func (o *storageOperation) releasing() *storageOperation {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.hardEnd == nil {
		return o
	}
	release := &storageOperation{job: o.job, protector: o.protector, clear: o.clear}
	if first := o.stoppedError(); !errors.Is(first, errHardEnd) {
		release.stop(first)
	}
	release.lease.Store(o.lease.Load())
	return release
}

type storageContextKey struct{}

func storageContext(ctx context.Context, op *storageOperation) context.Context {
	if op == nil {
		return ctx
	}
	ctx = heldFor(context.WithValue(ctx, storageContextKey{}, op), op.job.epoch)
	return sendcheck.OnRefusal(sendcheck.With(ctx, op.check), func(err error) { op.rememberError(err) })
}
func storageFrom(ctx context.Context) *storageOperation {
	op, _ := ctx.Value(storageContextKey{}).(*storageOperation)
	return op
}

// setHardEnd fixes the deadline on both clocks for the whole of the work
// under the operation. Start measuring elapsed time before reading custody
// so a wait there can only shorten the remaining time. Never extend this
// bound on a later mark: a finisher that follows the run under the same
// operation keeps the run's.
func (o *storageOperation) setHardEnd(endBound int64, custody func() time.Time) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.hardEnd != nil {
		return
	}
	end := &HeldUntil{Custody: time.Unix(endBound, 0)}
	o.hardEnd = end
	keys, ok := o.protector.keys.(*permittedKeys)
	if !ok || custody == nil {
		return
	}
	clocks := keys.permissions.clocks
	if clocks.Custody == nil || clocks.Running == nil {
		return
	}
	end.Clocks = HeldClocks{Custody: custody, Running: clocks.Running}
	start := clocks.Running()
	left := end.Custody.Sub(clocks.Custody())
	if start == runningClockFailed || left <= 0 {
		return
	}
	end.Running = start + min(left, runningClockFailed-start)
}

// hardEndBound returns the immutable deadline of the run, if any.
func (o *storageOperation) hardEndBound() *HeldUntil {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.hardEnd
}

func (o *storageOperation) pastHardEnd() bool {
	end := o.hardEndBound()
	return end != nil && !end.lasts()
}

func (o *storageOperation) stoppedError() error {
	if first := o.stopped.Load(); first != nil {
		return *first
	}
	return nil
}

// Once an attempt is refused, later recovery cannot turn that refusal into
// a stored item failure. A new claim or read creates a fresh operation.
//
// Every send of an operation asks check first: each write, deletion and
// signature, and every request through the store's transport, which asks it
// again when the request is given its connection. That last check is the
// act's decision (docs/design/sealed-batches.md, "A holder stops itself").
// Whatever can wait comes first: a read needs only the epoch's permission,
// and a worker collects its permission ends before it waits for the
// clearance and marker locks. With those locks held only clocks remain to
// be read, for the permission, the clearance and the hard end; the lease
// comes last (decideLease), which reads, without a lock, whether the job was
// lost or the work under the lease ended. The operation's own lock is held
// throughout.
func (o *storageOperation) check() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.checkLocked()
}

func (o *storageOperation) checkLocked() error {
	if err := o.stoppedError(); err != nil {
		return err
	}
	var err error
	if o.hardEnd != nil {
		err = o.checkRunLocked(false)
	} else if o.clear == nil {
		err = o.protector.usable(o.job.epoch)
	} else {
		lasts, ok := o.protector.keys.permit(o.job.epoch)
		if !ok {
			err = errHeldKeyUnavailable
		} else {
			err = o.clear.maySendWith(func(clearUntil time.Duration) error {
				o.clearUntil = clearUntil
				if !lasts() {
					return errHeldKeyUnavailable
				}
				if o.clear.looks.running() >= clearUntil {
					return errHeldNotClear
				}
				return nil
			})
		}
	}
	return o.finishCheck(err)
}

// checkItemStart follows the caller's send check. Its own wait for this
// operation can also outlast permission or clearance. Only the start
// margin leaves the operation open for items already in progress.
func (o *storageOperation) checkItemStart() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.stoppedError(); err != nil || o.hardEnd == nil {
		return err
	}
	return o.finishCheck(o.checkRunLocked(true))
}

// finishCheck ends a check whose other parts gave err. A worker's lease is
// decided last, after every wait of the check, also when only the start
// margin refused. A peer can stop the run while the check waits for
// permission or clearance: read the first stop last, even on a successful
// check. The caller holds o.mu.
func (o *storageOperation) finishCheck(err error) error {
	if err == nil || err == errSealedTooLateToStart {
		if _, ended := o.decideLease(); ended != nil {
			err = ended
		}
	}
	if err != nil && err != errSealedTooLateToStart {
		o.stop(err)
	}
	if first := o.stoppedError(); first != nil {
		return first
	}
	return err
}

// checkRunLocked takes the permission ends before waiting for clearance.
// The run and its permission share the instance's clocks. After the last
// clearance lookup one reading decides all three limits, including any
// clearance that ended during the custody clock read.
func (o *storageOperation) checkRunLocked(starting bool) error {
	end := o.hardEnd
	if end.Clocks.Custody == nil || end.Clocks.Running == nil {
		return errHardEnd
	}
	keys, ok := o.protector.keys.(*permittedKeys)
	if !ok {
		return errHeldKeyUnavailable
	}
	until, ok := keys.until(o.job.epoch)
	if !ok {
		return errHeldKeyUnavailable
	}
	decide := func(clearUntil time.Duration) error {
		o.clearUntil = clearUntil
		clear := o.clear == nil || o.clear.looks.running() < clearUntil
		now := end.Clocks.read()
		if !now.custody.Before(until.Custody) || now.running >= until.Running {
			return errHeldKeyUnavailable
		}
		if !clear || now.running >= clearUntil {
			return errHeldNotClear
		}
		if !now.custody.Before(end.Custody) || now.running >= end.Running {
			return errHardEnd
		}
		if starting && sealedTooLateToStart(now.custody, end.Custody, sealedStartMargin(o.job)) {
			return errSealedTooLateToStart
		}
		return nil
	}
	if o.clear == nil {
		return decide(runningClockFailed)
	}
	return o.clear.maySendWith(decide)
}

// decideSignature is the operation's part of the decision for a signature of
// its job under a permission that ends at until (permittedSealedSigner.sign).
// The keyring makes the decision, after a wait of its own, for its lock, and
// so it is given all that the operation decides by. That is, on each clock,
// the earliest end of the permission, the job's hard end and the clearance.
// And it is what ends the right to the signature on another clock or at no
// set time, which the keyring asks for last (HeldUntil.Stands), without a
// lock: the lease as it is by then (decideLease), renewed, shortened, past,
// lost or dropped, with the end of the work under it; the operation's first
// refusal; and what has ended the clearance before its time
// (heldClearanceWatch), whichever look of this instance brought it. The watch
// begins before the check, which knows all that came up to there. The
// operation's lock is held throughout.
func (o *storageOperation) decideSignature(until HeldUntil) (HeldUntil, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	var watch *heldClearanceWatch
	if o.clear != nil {
		watch = o.clear.watch()
	}
	if end := o.hardEnd; end != nil {
		until.Running = min(until.Running, end.Running)
		if end.Custody.Before(until.Custody) {
			until.Custody = end.Custody
		}
	}
	leased := o.lease.Load() != nil
	if err := o.checkLocked(); err != nil {
		return HeldUntil{}, err
	}
	if o.clear != nil {
		until.Running = min(until.Running, o.clearUntil)
	}
	until.Stands = func() bool {
		if held, ended := o.decideLease(); ended != nil || leased && !held {
			return false
		}
		if watch != nil && watch.ended() {
			return false
		}
		return o.stoppedError() == nil
	}
	return until, nil
}

// checkLease is the lease's own decision, for an act that sends nothing: a
// worker accepts what it read from the store only while it holds the job,
// and asks this once the read, and whatever opened or checked what it read,
// are done, right before what it read is accepted. It asks neither the
// permission, nor the clearance, nor the hard end, which the read's own
// path answers. A loss that it finds stops the operation, as check's does,
// and a loss found before is found again (leaseLost), whatever error the
// operation recorded first. An operation that holds no lease is not asked.
func (o *storageOperation) checkLease() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, err := o.decideLease()
	o.stop(err)
	return err
}

// Publish the first stop without waiting for a send that holds o.mu.
// A peer that detects damage must be able to stop that very send.
func (o *storageOperation) stop(err error) {
	if err != nil {
		o.stopped.CompareAndSwap(nil, &err)
	}
}

func (o *storageOperation) rememberError(err error) error {
	if errors.Is(err, errHeldKeyUnavailable) || errors.Is(err, errHeldNotClear) || errors.Is(err, errHardEnd) || errors.Is(err, sendcheck.ErrHelperUnavailable) {
		// Keep unsealed refusals serialized with their send checks.
		if o.job == nil || !o.job.sealed {
			o.mu.Lock()
			defer o.mu.Unlock()
		}
		o.stop(err)
	}
	return err
}

// renew looks for the job's marker, as the heartbeat does before each
// renewal of the lease, and then asks check. A look that would make the
// job clear counts only once the lease is decided, after the look's answer
// is there (heldClearance.lookUnder); one that finds the job's marker, or
// something at its name that does not read as one, counts whatever the
// lease says. An operation that holds no lease is not asked about one.
func (o *storageOperation) renew(ctx context.Context) error {
	if o == nil {
		return nil
	}
	if o.clear != nil {
		if err := o.clear.lookUnder(ctx, o.checkLease); err != nil {
			// A sealed worker may have stopped the run during this look.
			if o.job != nil && o.job.sealed {
				if first := o.stoppedError(); first != nil {
					return first
				}
			}
			return err
		}
	}
	return o.check()
}

var errStorageInvalid = errors.New("batch: invalid stored state")
var errStorageOwner = errors.New("batch: owner does not match")
var errStorageLost = errors.New("batch: sealing key lost")
var errSealedConflict = errors.New("batch: the job under this id is not a sealed job of its kind")
var errHardEnd = errors.New("batch: the job has reached its hard end")

func markerError(look heldMarkerLook, caller string) error {
	if look.state == markerUnreadable {
		return errStorageInvalid
	}
	if look.givenUp() {
		if caller != "" && caller != look.marker.Owner {
			return errStorageOwner
		}
		return errStorageLost
	}
	return nil
}
func (s *Service) readMarker(ctx context.Context, id, caller string) error {
	look, err := s.looks.forRead(ctx, id)
	if err != nil {
		return err
	}
	return markerError(look, caller)
}

func recordBatchID(name string) (string, bool) {
	for _, prefix := range []string{activePrefix, terminalPrefix, auctionActivePrefix, auctionTerminalPrefix} {
		rest, ok := strings.CutPrefix(name, prefix)
		if !ok {
			continue
		}
		id, ok := strings.CutSuffix(rest, ".json")
		kind := format3.KindManaged
		if prefix == auctionActivePrefix || prefix == auctionTerminalPrefix {
			kind = format3.KindPool
		}
		if ok && format3.ValidBatchID(kind, id) {
			return id, true
		}
	}
	return "", false
}

// jobNames are the names of a job's objects that the sealed create writes and
// the sealed create and the sealed reader look under.
type jobNames struct {
	manifest, input, active, finished string
}

// jobNamesOf gives the names of the job id, a managed job's or a Pool job's
// as the id says.
func jobNamesOf(id string) jobNames {
	if validAuctionBatchID(id) {
		return jobNames{
			manifest: auctionManifestObjectName(id), input: auctionInputObjectName(id),
			active: auctionActiveJobName(id), finished: auctionTerminalJobName(id),
		}
	}
	return jobNames{
		manifest: manifestObjectName(id), input: inputObjectName(id),
		active: activeJobName(id), finished: terminalJobName(id),
	}
}

func (s *Service) openRecord(ctx context.Context, stored StoredObject, caller string) (*storageOperation, []byte, error) {
	envelope, ok := format3.ParseEnvelope(stored.Data)
	if !ok {
		return nil, stored.Data, nil
	}
	if !knownSchema(envelope.Schema) {
		return nil, nil, errFormatNewer
	}
	id, ok := recordBatchID(stored.Name)
	if !ok {
		return nil, nil, errStorageInvalid
	}
	if s.storage == nil || !s.storage.ready() {
		return nil, nil, errHeldKeyUnavailable
	}
	p := s.storage.protector
	manifestName := manifestObjectName(id)
	if validAuctionBatchID(id) {
		manifestName = auctionManifestObjectName(id)
	}
	h, data, err := p.openJob(ctx, id, stored.Name, manifestName, stored.Data, func(ctx context.Context) ([]byte, error) {
		object, err := s.store.Get(ctx, manifestName)
		return object.Data, err
	})
	if errors.Is(err, errHeldKeyUnavailable) {
		s.requestMissingEpoch(envelope.Epoch)
		finished := strings.HasPrefix(stored.Name, terminalPrefix) || strings.HasPrefix(stored.Name, auctionTerminalPrefix)
		// A finished record of schema 2 is never given up: what a finished
		// sealed job left is read without the epoch, so a marker would take
		// a whole job from its owner (docs/design/sealed-batches-first-launch.md,
		// "The storage reader"). Such a read ends as it does while the key is
		// not usable. A marker that exists already is seen before any record
		// is read, as for every job.
		if !s.heldKeyring.Has(envelope.Epoch) && caller != "" && (!finished || envelope.Schema == format3.RecordSchema) {
			verdict, _ := s.storage.judge.verdict(ctx, envelope.Epoch)
			facts := readRecordFacts(stored.Data)
			if verdict == heldLost && markable(id, facts) {
				var look heldMarkerLook
				var markErr error
				if finished {
					if facts.owner != caller {
						return nil, nil, errStorageOwner
					}
					look, markErr = s.storage.giving.markFinished(ctx, id, envelope.Epoch, caller)
				} else {
					look, markErr = s.storage.giving.markActive(ctx, id, facts)
				}
				if markErr != nil {
					return nil, nil, markErr
				}
				if look.givenUp() {
					_, _ = s.looks.look(ctx, id)
					return nil, nil, markerError(look, caller)
				}
			}
		}
	}
	if err != nil {
		var check *heldCheckError
		if errors.As(err, &check) {
			s.logInvalid(stored.Name, envelope.Epoch.String(), check.check)
		}
		return nil, nil, err
	}
	return &storageOperation{job: h, protector: p}, data, nil
}
func (s *Service) requestEpochs() {
	r := s.storage
	if r == nil || r.ask == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.running()
	// A clock that could not be read says nothing about when the peers were
	// last asked: nothing is asked, and no next time is set from it.
	if now == runningClockFailed || now < r.nextAsk {
		return
	}
	r.nextAsk = now + 30*time.Second
	r.ask()
}

func (s *Service) requestMissingEpoch(epoch format3.EpochID) {
	if s.heldKeyring == nil || s.heldKeyring.Has(epoch) {
		return
	}
	s.requestEpochs()
}
func sameManifest(b Batch, owner string, deadline int64, m format3.Manifest) bool {
	return b.ID == m.BatchID && owner == m.Owner && b.Endpoint == m.Endpoint && b.Model == m.Model &&
		int64(b.RequestCounts.Total) == m.Count && b.CreatedAt == m.CreatedAt && deadline <= m.DeadlineBound
}
func (s *Service) loadJob(ctx context.Context, stored StoredObject, caller string) (job, error) {
	return s.loadJobAs(ctx, stored, caller, shadowLoadOperation(caller))
}

// loadJobAs is loadJob whose shadow checks, for a record of today's format,
// are counted under the given operation.
func (s *Service) loadJobAs(ctx context.Context, stored StoredObject, caller string, operation ShadowOperation) (job, error) {
	op, data, err := s.openRecord(ctx, stored, caller)
	if err != nil {
		return job{}, err
	}
	j, err := decodeJob(data)
	if err != nil {
		check := 4
		if op == nil {
			check = 1
		}
		return j, s.invalidRecord(stored.Name, op, check)
	}
	if op == nil {
		// A read by a caller who is not the owner is answered 404 by its
		// caller: nothing beside the job is looked at for it.
		if s.shadow != nil && (caller == "" || caller == j.OwnerLookupHash) {
			if operation == ShadowClaim {
				operation = s.shadowWorkerOperation(j.LeaseOwner, j.LeaseUntil)
			}
			j.side = s.shadowLoad(ctx, operation, stored, caller, func(m format3.Manifest) bool { return matchesManaged(j, m) })
		}
		return j, nil
	}
	if !matchesManagedJob(j, data, op.job) {
		return job{}, s.invalidRecord(stored.Name, op, 4)
	}
	if err := s.bindOperation(ctx, op, caller); err != nil {
		return job{}, err
	}
	j.storage = op
	return j, nil
}

// loadSealedJob opens the record a sealed managed create found under its id.
// It makes the checks of a read (1 to 4) and never writes a marker. Every
// record is checked as a read of its name checks it, with the decoder of
// the kind of job its name holds and, for an envelope, the comparison with
// its manifest (check 4), before what it is decides anything. A record that
// passes, but is not a sealed managed job of schema 2, is
// errSealedConflict: a job of today's format, or a record of schema 1 or 2
// that opens as another kind of job. A record that is not an envelope and
// does not decode as a job of today's format is not a job at all: that is
// check 1's failure, as for a read. It does not ask servesHeldJob, and binds
// no caller: the create answers with its own checks. Whoever uses the job's
// epoch afterwards asks for the permission at that act.
func (s *Service) loadSealedJob(ctx context.Context, stored StoredObject) (job, error) {
	if id, ok := recordBatchID(stored.Name); ok && validAuctionBatchID(id) {
		// No Pool job is a managed one, whatever its record says.
		if _, err := s.loadSealedPoolJob(ctx, stored); err != nil {
			return job{}, err
		}
		return job{}, errSealedConflict
	}
	op, data, err := s.openRecord(ctx, stored, "")
	if err != nil {
		return job{}, err
	}
	check := 4
	if op == nil {
		check = 1
	}
	j, err := decodeJob(data)
	if err != nil || (op != nil && !matchesManagedJob(j, data, op.job)) {
		return job{}, s.invalidRecord(stored.Name, op, check)
	}
	// A context is sealed only under schema 2, and a sealed one has its seal.
	if op == nil || !op.job.sealed || op.job.manifest.Kind != format3.KindManaged {
		return job{}, errSealedConflict
	}
	j.storage = op
	return j, nil
}

// loadSealedPoolJob is loadSealedJob for the record that a sealed create with
// a pool block found under its id: the same checks, with the decoder and the
// comparison of a Pool job. A record that passes them and is not a sealed Pool
// job with terms of the first version is errSealedConflict.
func (s *Service) loadSealedPoolJob(ctx context.Context, stored StoredObject) (auctionJob, error) {
	op, data, err := s.openRecord(ctx, stored, "")
	if err != nil {
		return auctionJob{}, err
	}
	check := 4
	if op == nil {
		check = 1
	}
	aj, err := decodeAuctionJob(data)
	if err != nil || (op != nil && !matchesPoolJob(aj, data, op.job)) {
		return auctionJob{}, s.invalidRecord(stored.Name, op, check)
	}
	if op == nil || !sealedPoolContext(op.job) {
		return auctionJob{}, errSealedConflict
	}
	aj.storage = op
	return aj, nil
}

// ordinaryPoolRecord says whether data, a stored record that is no envelope, is
// that of a Pool job, as a gateway without held storage writes it. The look for
// sealed Pool jobs asks this, to pass over that job from then on.
func ordinaryPoolRecord(data []byte) bool {
	_, err := decodeAuctionJob(data)
	return err == nil
}

// decodeSealedRead decodes the record that is stored under name, with the
// decoder of the kind of job that the name holds. It returns the batch object
// that a sealed job's record shows under that name, the record's owner, and
// check 4's comparison of the record with a verified context.
func decodeSealedRead(name string, data []byte) (shown Batch, owner string, matches func(*heldJob) bool, err error) {
	if id, ok := recordBatchID(name); ok && validAuctionBatchID(id) {
		aj, err := decodeAuctionJob(data)
		return sealedPoolBatch(name, aj), aj.OwnerLookupHash, func(h *heldJob) bool { return matchesPoolJob(aj, data, h) }, err
	}
	j, err := decodeJob(data)
	return sealedManagedBatch(name, j), j.OwnerLookupHash, func(h *heldJob) bool { return matchesManagedJob(j, data, h) }, err
}

// loadSealedRead opens the record that a read with the two sealed headers
// found under the id they hash to (docs/design/sealed-batches-step-3.md,
// "Reading", step 6), a managed job's or a Pool job's as the name says. It
// makes the checks of loadJob for the caller: 1 to 4, with an active job whose
// epoch is lost given up for its owner as loadJob gives one up; then 5,
// errStorageOwner for anyone but the owner. A job of schema 2 that this image
// does not serve, an unsealed one or a Pool job with other terms than the
// first version's, is then passed over as everywhere else, errFormatNewer: it
// is reserved for a later image (docs/design/sealed-batches-first-launch.md,
// "The storage reader"). Only then is the record judged against the headers:
// it has to be a sealed job of schema 2, and the header that the caller sent
// has to hash to the manifest's header_hash (check 6). Any other record under
// an id that only a sealed header gives, a job of today's format or of
// schema 1 among them, is in no state that a job can be in, and is answered as
// a failed check, with the batch.custody_invalid line of check 6. The read's
// operation is bound as loadJob binds one.
func (s *Service) loadSealedRead(ctx context.Context, stored StoredObject, caller string, headerHash [sealedfmt.HashSize]byte) (sealedJob, error) {
	op, data, err := s.openRecord(ctx, stored, caller)
	if err != nil {
		return sealedJob{}, err
	}
	shown, recordOwner, matches, err := decodeSealedRead(stored.Name, data)
	if err != nil {
		check := 4
		if op == nil {
			check = 1
		}
		return sealedJob{}, s.invalidRecord(stored.Name, op, check)
	}
	if op == nil {
		if recordOwner != caller {
			return sealedJob{}, errStorageOwner
		}
		return sealedJob{}, s.invalidRecord(stored.Name, nil, 6)
	}
	if !matches(op.job) {
		return sealedJob{}, s.invalidRecord(stored.Name, op, 4)
	}
	if _, owner := op.job.forCaller(caller); !owner {
		return sealedJob{}, errStorageOwner
	}
	if !servesHeldJob(op.job) {
		return sealedJob{}, errFormatNewer
	}
	if (!sealedManagedContext(op.job) && !sealedPoolContext(op.job)) || op.job.seal.HeaderHash != headerHash {
		return sealedJob{}, s.invalidRecord(stored.Name, op, 6)
	}
	if err := s.bindOperation(ctx, op, caller); err != nil {
		return sealedJob{}, err
	}
	return sealedJob{Batch: shown, storage: op}, nil
}

func (s *Service) loadAuctionJob(ctx context.Context, stored StoredObject, caller string) (auctionJob, error) {
	return s.loadAuctionJobAs(ctx, stored, caller, shadowLoadOperation(caller))
}

// loadAuctionJobAs is loadAuctionJob whose shadow checks, for a record of
// today's format, are counted under the given operation.
func (s *Service) loadAuctionJobAs(ctx context.Context, stored StoredObject, caller string, operation ShadowOperation) (auctionJob, error) {
	op, data, err := s.openRecord(ctx, stored, caller)
	if err != nil {
		return auctionJob{}, err
	}
	j, err := decodeAuctionJob(data)
	if err != nil {
		check := 4
		if op == nil {
			check = 1
		}
		return j, s.invalidRecord(stored.Name, op, check)
	}
	if op == nil {
		if s.shadow != nil && (caller == "" || caller == j.OwnerLookupHash) {
			if operation == ShadowClaim {
				operation = s.shadowWorkerOperation(j.LeaseOwner, j.LeaseUntil)
			}
			j.side = s.shadowLoad(ctx, operation, stored, caller, func(m format3.Manifest) bool { return matchesPool(j, m) })
		}
		return j, nil
	}
	if !matchesPoolJob(j, data, op.job) {
		return auctionJob{}, s.invalidRecord(stored.Name, op, 4)
	}
	if err := s.bindOperation(ctx, op, caller); err != nil {
		return auctionJob{}, err
	}
	j.storage = op
	return j, nil
}

// servesHeldJob reports whether this image serves the job of a verified
// context: every job of schema 1, and of schema 2 a sealed managed job
// (docs/design/sealed-batches-first-launch.md) and a sealed Pool job with
// terms of the first version (docs/design/sealed-pool-orders.md), each with
// its seal, which workers run, finish and give up and reads answer whatever
// the switches say. A schema 2 job that is unsealed, or a sealed Pool job
// with other terms, is reserved for a later program and is passed over.
func servesHeldJob(job *heldJob) bool {
	return job.schema == format3.RecordSchema || sealedManagedContext(job) || sealedPoolContext(job)
}

// sealedManagedContext reports whether a verified context is a sealed managed
// job of schema 2 with its seal.
func sealedManagedContext(job *heldJob) bool {
	return job.schema == sealedfmt.RecordSchema && job.sealed && job.seal != nil && job.manifest.Kind == format3.KindManaged
}

func (s *Service) bindOperation(ctx context.Context, op *storageOperation, caller string) error {
	if caller != "" {
		read, owner := op.job.forCaller(caller)
		if !owner {
			return errStorageOwner
		}
		if !servesHeldJob(read) {
			return errFormatNewer
		}
		op.job = read
	} else {
		if !servesHeldJob(op.job) {
			return errFormatNewer
		}
		op.clear = s.looks.clearance(op.job.batchID)
		if err := op.clear.look(ctx); err != nil {
			return err
		}
	}
	return op.check()
}

// invalidRecord answers a record that failed a check. A record without an
// operation took the format 2 path, so it has no epoch to name.
func (s *Service) invalidRecord(name string, op *storageOperation, check int) error {
	epoch := invalidFieldUnavailable
	if op != nil {
		epoch = op.job.epoch.String()
	}
	s.logInvalid(name, epoch, check)
	if op != nil {
		return &heldCheckError{check: check}
	}
	return errStorageInvalid
}

// invalidFieldUnavailable stands in a batch.custody_invalid line for a field
// that cannot be read: no batch id has this form.
const invalidFieldUnavailable = "unavailable"

// logInvalid writes batch.custody_invalid for a failed check (design, "Limits,
// answers and log lines": the batch id, the epoch and the check's number, at
// most one line per job an hour). The id is written only as validated from the
// record's object name and the epoch only as parsed from the envelope or the
// opened manifest; nothing from the record's content, no key and no error text
// is written.
func (s *Service) logInvalid(name, epoch string, check int) {
	id, ok := recordBatchID(name)
	key := id
	if !ok {
		id, key = invalidFieldUnavailable, name
	}
	if s.invalid.allow(key) {
		s.logf("batch.custody_invalid level=error id=%q epoch=%s check=%d", id, epoch, check)
	}
}
func storageAPIError(err error) *APIError {
	status, code := 500, "batch_state_invalid"
	switch {
	case errors.Is(err, errHeldKeyUnavailable), errors.Is(err, errHeldNotClear), errors.Is(err, errHeldLookTooOld):
		status, code = 503, "sealing_key_unavailable"
	case errors.Is(err, sendcheck.ErrHelperUnavailable):
		status, code = 503, "batch_route_unavailable"
	case errors.Is(err, errFormatNewer):
		status, code = 503, "batch_format_newer"
	case errors.Is(err, errStorageOwner):
		return &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
	case errors.Is(err, errStorageLost):
		status, code = 410, "sealing_key_lost"
	default:
		var check *heldCheckError
		if !errors.As(err, &check) && !errors.Is(err, errStorageInvalid) && !errors.Is(err, errHeldArtifact) {
			return internalAPIError("batch storage unavailable")
		}
	}
	e := &APIError{Status: status, Code: code, Type: "server_error", Message: code}
	if status == 503 {
		e.RetryAfter = 30
	}
	return e
}

func (s *Service) openArtifact(ctx context.Context, id, kind, name string, data []byte) ([]byte, error) {
	if op := storageFrom(ctx); op != nil {
		if op.job.batchID != id {
			return nil, errStorageInvalid
		}
		if err := op.check(); err != nil {
			return nil, err
		}
		plaintext, err := op.protector.open(ctx, op.job, name, data)
		return plaintext, op.rememberError(err)
	}
	if job, operation := s.shadowFrom(ctx, id); job != nil {
		// A shadow job is opened as today; its data key is then shown to
		// the check beside the artifact, which changes nothing of the open.
		if sides, ok := s.protector.(sideProtector); ok {
			return sides.openSide(ctx, id, kind, data, func(dek []byte) { s.shadowCheckArtifact(job, operation, data, dek) })
		}
	}
	return s.protector.Open(ctx, id, kind, data)
}
func (s *Service) sealArtifact(ctx context.Context, id, kind, name string, data []byte) ([]byte, error) {
	if op := storageFrom(ctx); op != nil {
		if op.job.batchID != id {
			return nil, errStorageInvalid
		}
		if err := op.check(); err != nil {
			return nil, err
		}
		stored, err := op.protector.seal(op.job, name, data)
		return stored, op.rememberError(err)
	}
	if job, operation := s.shadowFrom(ctx, id); job != nil {
		// A shadow job is sealed as today, with the same calls of the cloud
		// key service; its side field is added from the data key used.
		if sides, ok := s.protector.(sideProtector); ok {
			return sides.sealSide(ctx, id, kind, data, func(dek []byte) []byte { return s.shadowArtifactField(job, operation, dek) })
		}
	}
	return s.protector.Seal(ctx, id, kind, data)
}
func (s *Service) putObject(ctx context.Context, name string, data []byte, condition PutCondition) (stored StoredObject, err error) {
	// To the caller this is a write that the store did not answer.
	defer panicguard.Catch("batch_write", "", func(failure error) { stored, err = StoredObject{}, failure })
	op := storageFrom(ctx)
	if op != nil {
		if id, record := recordBatchID(name); record {
			if id != op.job.batchID {
				return StoredObject{}, errStorageInvalid
			}
			if envelope, ok := format3.ParseEnvelope(data); ok {
				data = envelope.Record
			}

			if !validRecordFor(op, data) {
				return StoredObject{}, &heldCheckError{check: 4}
			}
			var err error
			data, err = op.protector.sealRecord(op.job, name, data)
			if err != nil {
				return StoredObject{}, op.rememberError(err)
			}
		}
		if err := op.check(); err != nil {
			return StoredObject{}, err
		}
	} else if s.shadow != nil {
		// A record of a shadow job gets its field made anew for the name it
		// is written under, whatever it carried before.
		if id, record := recordBatchID(name); record {
			if job, operation := s.shadowFrom(ctx, id); job != nil {
				data = s.shadowRecord(job, operation, name, data)
			}
		}
	}
	return s.store.Put(ctx, name, data, condition)
}
func (s *Service) deleteObject(ctx context.Context, name string, generation int64) error {
	if op := storageFrom(ctx); op != nil {
		if err := op.check(); err != nil {
			return err
		}
	}
	return s.store.Delete(ctx, name, generation)
}

// finishStoredRecord verifies an existing finished record, its envelope and
// check 4, before preserving it. A different or invalid record is replaced
// only at the generation just read, and only when it is of this job's schema.
func (s *Service) finishStoredRecord(ctx context.Context, name string, data []byte) error {
	_, err := s.putObject(ctx, name, data, PutCondition{Generation: 0})
	if !errors.Is(err, ErrPrecondition) {
		return err
	}
	op := storageFrom(ctx)
	if op == nil {
		return nil
	}
	existing, err := s.store.Get(ctx, name)
	if err != nil {
		return err
	}
	// The finished name is the one name a job writes without having read and
	// bound what is there. A record of another schema under it is passed
	// over like every job of a schema this code does not write: it is not
	// replaced and not repaired, whether or not it would pass its checks, and
	// nothing of it is opened (docs/design/sealed-batches-first-launch.md,
	// "The storage reader").
	if envelope, ok := format3.ParseEnvelope(existing.Data); ok && envelope.Schema != op.job.schema {
		return errFormatNewer
	}
	h, plain, verifyErr := s.openRecord(ctx, existing, "")
	if verifyErr != nil {
		var check *heldCheckError
		if !errors.As(verifyErr, &check) && !errors.Is(verifyErr, errStorageInvalid) {
			return verifyErr
		}
	}
	if envelope, ok := format3.ParseEnvelope(data); ok {
		data = envelope.Record
	}
	// The record kept is one every reader can read, and reads as the job's:
	// it passes check 4 as well as its envelope's, and it decodes, as every
	// reader decodes it, to the record this write would store. Two records
	// can be equal as JSON values and still decode differently (a member
	// repeated in another case or with another type before its last copy),
	// with check 4 passing or failing on either.
	if verifyErr == nil && h != nil && h.job.manifestHash == op.job.manifestHash && h.job.epoch == op.job.epoch &&
		validRecordFor(h, plain) && sameDecodedRecord(h, plain, data) {
		var a, b any
		if decodeExactJSON(plain, &a) == nil && decodeExactJSON(data, &b) == nil && reflect.DeepEqual(a, b) {
			return op.check()
		}
	}
	_, err = s.putObject(ctx, name, data, PutCondition{Generation: existing.Generation})
	return err
}

func storageCheck(ctx context.Context) error { return sendcheck.Check(ctx) }

func (s *Service) recordWriteMatches(ctx context.Context, stored StoredObject, data []byte) bool {
	op := storageFrom(ctx)
	if op == nil {
		if s.shadow == nil {
			return bytes.Equal(stored.Data, data)
		}
		if id, record := recordBatchID(stored.Name); record {
			if job, _ := s.shadowFrom(ctx, id); job != nil {
				// The field of a shadow job's record is made at each write
				// and may differ between two tries: the record is compared.
				storedRecord, _ := format3.CutSide(stored.Data, true)
				record, _ := format3.CutSide(data, true)
				return bytes.Equal(storedRecord, record)
			}
		}
		return bytes.Equal(stored.Data, data)
	}
	h, plain, err := s.openRecord(ctx, stored, "")
	return err == nil && h != nil && h.job.epoch == op.job.epoch && h.job.manifestHash == op.job.manifestHash && bytes.Equal(plain, data)
}

// RunningClock is the suspend-aware clock used by held storage.
func RunningClock() time.Duration { return runningClock() }

// runningClockFailed is what runningClock answers when the clock cannot be
// read: a time no reading reaches.
const runningClockFailed = time.Duration(math.MaxInt64)

func (r *storageRuntime) searchJobs(ctx context.Context) {
	if r.ready() {
		r.jobs.run(ctx)
	}
}
func (r *storageRuntime) searchMarkers(ctx context.Context) {
	if r.ready() {
		r.markers.run(ctx)
	}
}

func matchesManaged(j job, m format3.Manifest) bool {
	return m.Kind == format3.KindManaged && sameManifest(j.Batch, j.OwnerLookupHash, j.ExpiresAt, m) && j.ExpiresAt == m.DeadlineBound
}

// matchesManagedJob is check 4 for a managed record: j is the record that
// data decoded to, and both are compared with the verified context.
func matchesManagedJob(j job, data []byte, h *heldJob) bool {
	return matchesManaged(j, h.manifest) && matchesSchema2Copies(data, h)
}
func matchesPool(j auctionJob, m format3.Manifest) bool {
	terms := format3.PoolTerms{OrderID: j.OrderID, Grade: j.Grade, LimitBPS: int64(j.LimitBPS), LifetimeSeconds: int64(j.LifetimeSeconds), OnDeadline: j.OnDeadline, MinPrivacy: j.MinPrivacy, MaxPrice: j.MaxPrice, FinishWithin: j.FinishWithin, Instant: j.Instant}
	return m.Kind == format3.KindPool && sameManifest(j.Batch, j.OwnerLookupHash, j.ExpiresAt, m) && m.Pool != nil && *m.Pool == terms
}

// matchesPoolJob is check 4 for a Pool record, as matchesManagedJob is for a
// managed one.
func matchesPoolJob(j auctionJob, data []byte, h *heldJob) bool {
	return matchesPool(j, h.manifest) && matchesSchema2Copies(data, h)
}

// recordSchema2Copies is how a record spells the two members that only a
// record of schema 2 has. A decoded struct cannot tell a member that is left
// out from one that is null or zero, and check 4 has to.
type recordSchema2Copies struct {
	Sealed   json.RawMessage `json:"sealed"`
	EndBound json.RawMessage `json:"end_bound"`
}

// matchesSchema2Copies is check 4's comparison of a record's sealed and
// end_bound with the verified context
// (docs/design/sealed-batches-first-launch.md, "The storage reader"), made
// on the record's own JSON. sealed is true or false and equals the
// manifest's; left out it reads as false. end_bound is there under schema
// 2, as the manifest's integer whatever its value, and is not there under
// schema 1.
func matchesSchema2Copies(data []byte, h *heldJob) bool {
	// Decoding into a struct takes null for an object with no members; a
	// record is an object.
	if value := bytes.TrimLeft(data, " \t\r\n"); len(value) == 0 || value[0] != '{' {
		return false
	}
	var copies recordSchema2Copies
	if err := json.Unmarshal(data, &copies); err != nil {
		return false
	}
	sealed := "false"
	if copies.Sealed != nil {
		sealed = string(copies.Sealed)
	}
	if sealed != strconv.FormatBool(h.sealed) {
		return false
	}
	if h.schema != sealedfmt.RecordSchema {
		return copies.EndBound == nil
	}
	return string(copies.EndBound) == strconv.FormatInt(h.endBound, 10)
}

// shadowRecordAgrees decodes a record of today's format of a shadow job and
// compares its copies of the manifest's fields with the manifest, as check 4
// does.
func shadowRecordAgrees(data []byte, m format3.Manifest) bool {
	if m.Kind == format3.KindPool {
		j, err := decodeAuctionJob(data)
		return err == nil && matchesPool(j, m)
	}
	j, err := decodeJob(data)
	return err == nil && matchesManaged(j, m)
}

func validRecordFor(op *storageOperation, data []byte) bool {
	if op.job.manifest.Kind == format3.KindPool {
		if op.job.schema == sealedfmt.RecordSchema && !sealedPoolContext(op.job) {
			return false
		}
		j, err := decodeAuctionJob(data)
		return err == nil && matchesPoolJob(j, data, op.job)
	}
	j, err := decodeJob(data)
	return err == nil && matchesManagedJob(j, data, op.job)
}

// sameDecodedRecord reports whether two records of the operation's job
// decode, with the decoder of the job's kind that its readers use, to equal
// records.
func sameDecodedRecord(op *storageOperation, a, b []byte) bool {
	if op.job.manifest.Kind == format3.KindPool {
		x, errX := decodeAuctionJob(a)
		y, errY := decodeAuctionJob(b)
		return errX == nil && errY == nil && reflect.DeepEqual(x, y)
	}
	x, errX := decodeJob(a)
	y, errY := decodeJob(b)
	return errX == nil && errY == nil && reflect.DeepEqual(x, y)
}

func decodeExactJSON(data []byte, out *any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode(out)
}
