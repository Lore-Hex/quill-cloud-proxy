package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	auctionReadyLimit      = 500
	auctionReadyTimeLimit  = 10 * time.Second
	auctionScanTimeLimit   = 5 * time.Second
	auctionClaimLimit      = 100
	auctionClaimMaxRounds  = 500
	auctionUnknownBatchTTL = 5 * time.Minute
	auctionUnknownBatchMax = 4096

	auctionGrantLeaseGiveUpMargin = 30 * time.Second
	auctionGiveUpAfter            = 24 * time.Hour
	auctionJobWriteGap            = time.Second
)

type auctionWorkerState struct {
	// Guarded by the single auctionWorkerLoop goroutine (ticks never overlap).
	quiet       bool
	quietReason string
	// quietUntil is when the book is asked again after a question that it did
	// not answer. It is set only while a look for sealed jobs has to go on
	// before that: a tick that comes earlier looks and does not ask the book.
	quietUntil    time.Time
	lastScan      time.Time
	scanPageToken string
	// scanUnlisted: the scan could not list the stored jobs when it tried
	// last. Until it can, sealed jobs are looked for on their own.
	scanUnlisted bool
	// Where the last scan stopped inside its page, and the order id where
	// the last pass over the ready orders stopped (empty = the head of the
	// list). The next one goes on from there, so that entries which are due
	// again every time cannot keep the entries after them from ever being
	// reached.
	scanAfterName   string
	readyAfterOrder string
	// readyFirst: a scan has given a worker to a sealed job, and no pass over
	// the ready orders has begun since. In the next tick that has one it comes
	// before the scan, so that sealed jobs that are due again every time cannot
	// take each free worker before a ready order gets one.
	readyFirst bool
	// sealedLook is the look for sealed jobs that are due where no scan finds
	// them. nil on a gateway that cannot work on them.
	sealedLook *sealedPoolLook

	// Bounded per-batch goroutine pool shared across ticks and scans.
	maxWorkers int
	inFlightMu sync.Mutex
	inFlight   map[string]struct{}
	workerCtx  context.Context
	closed     bool
	wg         sync.WaitGroup

	unknownMu sync.Mutex
	unknown   map[string]time.Time
}

func newAuctionWorkerState(maxWorkers int) *auctionWorkerState {
	return &auctionWorkerState{
		maxWorkers: max(1, maxWorkers),
		inFlight:   make(map[string]struct{}),
		unknown:    make(map[string]time.Time),
	}
}

func (w *auctionWorkerState) isPoolFull() bool {
	w.inFlightMu.Lock()
	defer w.inFlightMu.Unlock()
	return len(w.inFlight) >= w.maxWorkers
}

func (w *auctionWorkerState) isInFlight(batchID string) bool {
	w.inFlightMu.Lock()
	defer w.inFlightMu.Unlock()
	_, ok := w.inFlight[batchID]
	return ok
}

func (w *auctionWorkerState) activeCount() int {
	w.inFlightMu.Lock()
	defer w.inFlightMu.Unlock()
	return len(w.inFlight)
}

type auctionStartStatus int

const (
	auctionStartStarted auctionStartStatus = iota
	auctionStartAlreadyRunning
	auctionStartPoolFull
	auctionStartContextDone
)

func (w *auctionWorkerState) setContext(ctx context.Context) {
	w.inFlightMu.Lock()
	w.workerCtx = ctx
	w.closed = false
	w.inFlightMu.Unlock()
}

func (w *auctionWorkerState) close() {
	w.inFlightMu.Lock()
	w.closed = true
	w.inFlightMu.Unlock()
}

// tryStartAuctionBatch starts a pass over a stored Pool job, for the scan and
// for an order that the book lists as ready. A gateway that a release is about
// to replace starts none (service_draining.go): another gateway takes the job.
func (s *Service) tryStartAuctionBatch(ctx context.Context, batchID string, fn func(context.Context)) auctionStartStatus {
	if s.draining() {
		return auctionStartContextDone
	}
	return s.startAuctionPass(ctx, batchID, fn)
}

// startAuctionPass schedules fn, a pass over a Pool job, if a worker is free. A
// create calls it itself, so that a gateway that a release is about to replace
// can make the first pass over the job that it has just accepted. It makes that
// pass only if no other gateway can have begun the job by then, which
// createAuction and startSealedPoolJob check. Before the first pass, the book
// does not list the order of a sealed job, and the time to place the order can
// be over when the scan of another gateway comes.
func (s *Service) startAuctionPass(ctx context.Context, batchID string, fn func(context.Context)) auctionStartStatus {
	if ctx == nil || ctx.Err() != nil {
		return auctionStartContextDone
	}
	w := s.auctionWorker
	w.inFlightMu.Lock()
	if w.closed || ctx.Err() != nil {
		w.inFlightMu.Unlock()
		return auctionStartContextDone
	}
	if _, running := w.inFlight[batchID]; running {
		w.inFlightMu.Unlock()
		return auctionStartAlreadyRunning
	}
	if len(w.inFlight) >= w.maxWorkers {
		w.inFlightMu.Unlock()
		return auctionStartPoolFull
	}
	w.inFlight[batchID] = struct{}{}
	w.wg.Add(1)
	w.inFlightMu.Unlock()

	go func() {
		defer func() {
			w.inFlightMu.Lock()
			delete(w.inFlight, batchID)
			w.inFlightMu.Unlock()
			w.wg.Done()
		}()
		defer panicguard.Catch("auction_job", "", nil)
		fn(ctx)
	}()
	return auctionStartStarted
}

// startInstantAuctionDeadline starts the deadline pass for a newly registered
// instant batch on the shared worker pool using the worker loop's context.
// When the worker has not started, is stopping, or the pool is full, nothing
// blocks here and the scan picks the job up when a worker is free.
func (s *Service) startInstantAuctionDeadline(stored StoredObject, aj auctionJob) auctionStartStatus {
	if s.auctionWorker == nil || aj.terminal() {
		return auctionStartContextDone
	}
	s.auctionWorker.inFlightMu.Lock()
	ctx := s.auctionWorker.workerCtx
	closed := s.auctionWorker.closed
	s.auctionWorker.inFlightMu.Unlock()
	if ctx == nil || closed {
		return auctionStartContextDone
	}
	return s.startAuctionPass(ctx, aj.ID, func(runCtx context.Context) {
		s.processAuctionDeadline(runCtx, stored, aj)
	})
}

func (s *Service) waitAuctionWorkerIdle() {
	if s.auctionWorker == nil {
		return
	}
	s.auctionWorker.wg.Wait()
}

func (w *auctionWorkerState) isUnknownBatch(batchID string, now time.Time) bool {
	w.unknownMu.Lock()
	defer w.unknownMu.Unlock()
	exp, ok := w.unknown[batchID]
	if !ok {
		return false
	}
	if now.Before(exp) {
		return true
	}
	delete(w.unknown, batchID)
	return false
}

func (w *auctionWorkerState) rememberUnknownBatch(batchID string, now time.Time) {
	w.unknownMu.Lock()
	defer w.unknownMu.Unlock()
	if len(w.unknown) >= auctionUnknownBatchMax {
		for id, exp := range w.unknown {
			if !now.Before(exp) {
				delete(w.unknown, id)
			}
		}
	}
	if len(w.unknown) >= auctionUnknownBatchMax {
		var oldestID string
		var oldestExp time.Time
		for id, exp := range w.unknown {
			if oldestID == "" || exp.Before(oldestExp) {
				oldestID = id
				oldestExp = exp
			}
		}
		if oldestID != "" {
			delete(w.unknown, oldestID)
		}
	}
	w.unknown[batchID] = now.Add(auctionUnknownBatchTTL)
}

type auctionCappedTokens struct {
	Input  int64
	Cached int64
	Output int64
}

type auctionItemState struct {
	finished bool
	failed   bool
	usage    Usage
	grantID  string
	capped   auctionCappedTokens
	run      string
	// gone says that the job names an answer of run for the request, and that
	// storage does not have it any more. Only a sealed job's states say so
	// (docs/design/sealed-pool-orders.md, "Running", 8 and 13): the request is
	// not run again, stays named, and counts for nothing.
	gone bool
}

// auctionItemCheckpoint is a JSON superset of itemCheckpoint so PreparedBatch.Next
// decodes persisted Pool item results unchanged through openItemResult.
type auctionItemCheckpoint struct {
	Result            Result `json:"result"`
	Usage             Usage  `json:"usage"`
	CostMicrodollars  int    `json:"cost_microdollars"`
	GenerationID      string `json:"generation_id,omitempty"`
	Provider          string `json:"provider,omitempty"`
	Region            string `json:"region,omitempty"`
	GrantID           string `json:"grant_id,omitempty"`
	GrantInputTokens  int64  `json:"grant_input_tokens,omitempty"`
	GrantCachedTokens int64  `json:"grant_cached_tokens,omitempty"`
	GrantOutputTokens int64  `json:"grant_output_tokens,omitempty"`
}

// auctionItemStateCheckpoint is a JSON superset of itemStateCheckpoint that
// retains per-item grant attribution and capped counts for grant settlement.
type auctionItemStateCheckpoint struct {
	Finished          bool   `json:"finished"`
	Failed            bool   `json:"failed"`
	Usage             Usage  `json:"usage"`
	CostMicrodollars  int    `json:"cost_microdollars"`
	GenerationID      string `json:"generation_id,omitempty"`
	Provider          string `json:"provider,omitempty"`
	Region            string `json:"region,omitempty"`
	GrantID           string `json:"grant_id,omitempty"`
	GrantInputTokens  int64  `json:"grant_input_tokens,omitempty"`
	GrantCachedTokens int64  `json:"grant_cached_tokens,omitempty"`
	GrantOutputTokens int64  `json:"grant_output_tokens,omitempty"`
}

type auctionGrantSettleNumbers struct {
	DeliveredQuantity int   `json:"delivered_quantity"`
	InputTokens       int64 `json:"input_tokens"`
	CachedTokens      int64 `json:"cached_tokens"`
	OutputTokens      int64 `json:"output_tokens"`
}

type auctionGrantRecord struct {
	Grant trustedrouter.AuctionClaimedGrant `json:"grant"`
}

func (j auctionJob) terminal() bool {
	switch j.Status {
	case StatusCompleted, StatusFailed, StatusExpired, StatusCancelled:
		return true
	default:
		return false
	}
}

// auctionJobLease is this instance's hold on one job. The job's object is
// what counts (which results, which grants, what end), and it is written only
// here, under the generation the lease wrote last: once another instance has
// taken the job, storage refuses every write of this one.
type auctionJobLease struct {
	service *Service

	mu              sync.Mutex
	job             auctionJob
	generation      int64
	claimGeneration int64
	nextRun         int
	written         map[int64]struct{} // every generation this lease wrote
	wroteAt         time.Time
	leaseUntil      atomic.Int64 // the job's LeaseUntil as written last, read without mu
	leaseLost       atomic.Bool

	// held is the operation of a sealed job, which holds the lease as well
	// (holdOperation), and elapsedUntil the lease's end on the elapsed
	// clock. Every other job has neither, and its lease is as it was.
	held         *storageOperation
	elapsedUntil time.Time

	expiredOnce sync.Once
}

func (l *auctionJobLease) lost() bool {
	return l.leaseLost.Load()
}

// nextRunName names one run of requests (under a grant, or at the spot price)
// in the names of the results it stores. No other run has the same name: the
// generation is that of the write that took the job.
func (l *auctionJobLease) nextRunName() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nextRun++
	return fmt.Sprintf("%d-%d", l.claimGeneration, l.nextRun)
}

// auctionJobLeaseMargin is how long before the job lease's end, as this
// instance last wrote it, the instance stops acting for the job. The
// heartbeat writes the lease anew every third of its length, so in ordinary
// running two thirds of it or more are always left: the margin is reached
// only when no heartbeat has been written for half the lease's length.
func auctionJobLeaseMargin(lease time.Duration) time.Duration {
	return lease / 6
}

// heldAt reports whether this instance may still act for the job at now: the
// lease was not lost to another writer, and now is before the lease's end as
// this instance last wrote it to storage, less the margin. Another instance
// may take the job once that end has passed, and nothing tells this one when
// it does: a heartbeat that has not run cannot say so, and a context that
// only the heartbeat ends is still live.
func (l *auctionJobLease) heldAt(now time.Time) bool {
	if l.leaseLost.Load() {
		return false
	}
	end := time.Unix(l.leaseUntil.Load(), 0).Add(-auctionJobLeaseMargin(l.service.lease))
	return now.Before(end)
}

// stillHeld is heldAt for the places that are about to start something for
// the job: a claim of grants, a request under a grant, a request at the spot
// price. When the lease is at its end it stops this instance's work on the
// job by ending the lease's context. Nothing more is written to the job
// after that, not even to let it go: it keeps this instance's owner mark,
// and the scan takes it up again once the lease has run out, this instance
// included, with a write that storage has to accept.
func (l *auctionJobLease) stillHeld(now time.Time, cancel context.CancelFunc) bool {
	if l.heldAt(now) {
		return true
	}
	// First of all: a write of the job that hangs holds the lock that
	// snapshot waits for, and it is this that ends the write.
	cancel()
	l.expiredOnce.Do(func() {
		job, _ := l.snapshot()
		l.service.logf("batch.auction_job_lease_expired id=%q order_id=%q", job.ID, job.OrderID)
	})
	return false
}

// stillOwned asks storage whether the active job object is still at a
// generation that this lease wrote. Taking l.mu to check the written set
// waits for any write of this lease that was already under way.
func (l *auctionJobLease) stillOwned(ctx context.Context, cancel context.CancelFunc) (bool, error) {
	if l.leaseLost.Load() {
		cancel()
		return false, nil
	}
	l.mu.Lock()
	name := auctionActiveJobName(l.job.ID)
	l.mu.Unlock()
	objects, _, err := l.service.store.List(ctx, name, 1, "")
	if err != nil {
		return false, err
	}
	if len(objects) == 0 || objects[0].Name != name {
		l.leaseLost.Store(true)
		cancel()
		return false, nil
	}
	gen := objects[0].Generation
	l.mu.Lock()
	_, own := l.written[gen]
	l.mu.Unlock()
	if !own {
		l.leaseLost.Store(true)
		cancel()
		return false, nil
	}
	return true, nil
}

// pace waits until auctionJobWriteGap has passed since the lease's last write
// of the job. Storage takes about one write of an object a second; the
// results that get ready meanwhile share the next one.
func (l *auctionJobLease) pace(ctx context.Context) {
	// The results are written without the pause rather than not at all.
	defer panicguard.Catch("auction_pace", "", nil)
	l.mu.Lock()
	wroteAt := l.wroteAt
	l.mu.Unlock()
	if gap := auctionJobWriteGap - l.service.now().Sub(wroteAt); gap > 0 {
		_ = l.service.auctionWait(ctx, min(gap, auctionJobWriteGap))
	}
}

func (l *auctionJobLease) snapshot() (auctionJob, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.job, l.generation
}

func (l *auctionJobLease) update(ctx context.Context, mutate func(*auctionJob)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.leaseLost.Load() {
		return errLeaseLost
	}
	// The change is made on a copy and kept only once storage has taken it.
	// After a write that failed the lease still holds what storage holds, so
	// a later write (letting the job go, say) cannot carry the failed change
	// along. Because the copy is shallow, mutate must replace any slice it
	// changes rather than modifying it in place.
	next := l.job
	if mutate != nil {
		mutate(&next)
	}
	if l.held != nil {
		return l.renewHeld(ctx, next, nil)
	}
	next.LeaseOwner = l.service.workerID
	next.LeaseUntil = l.service.now().Add(l.service.lease).Unix()
	next.Results = nil
	return l.put(ctx, next, ShadowRewrite)
}

// finish writes the terminal job into the active object under this lease's
// generation, clearing the lease owner, and returns the stored job, its new
// generation, and the exact encoded bytes written.
func (l *auctionJobLease) finish(ctx context.Context, mutate func(*auctionJob)) (auctionJob, int64, []byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.leaseLost.Load() {
		return auctionJob{}, 0, nil, errLeaseLost
	}
	next := l.job
	if mutate != nil {
		mutate(&next)
	}
	next.LeaseOwner = ""
	next.LeaseUntil = 0
	next.NextAttemptAt = 0
	next.Results = nil
	encoded, err := json.Marshal(next)
	if err != nil {
		return auctionJob{}, 0, nil, err
	}
	if err := l.putEncoded(ctx, next, encoded, ShadowFinishing); err != nil {
		return auctionJob{}, 0, nil, err
	}
	return l.job, l.generation, encoded, nil
}

// put writes next as the active job under the lease's generation and keeps
// it as the lease's copy only when storage took it. The caller holds l.mu.
// operation is the shadow operation the write is counted under.
func (l *auctionJobLease) put(ctx context.Context, next auctionJob, operation ShadowOperation) error {
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return l.putEncoded(ctx, next, encoded, operation)
}

// putEncoded is put for a job that is encoded already. A write that storage
// did not answer is made again. When storage refuses a repeat, the job is
// read: the bytes of this write say that an earlier try landed, anything else
// that another instance has the job.
func (l *auctionJobLease) putEncoded(ctx context.Context, next auctionJob, encoded []byte, operation ShadowOperation) error {
	ctx = storageContext(ctx, next.storage)
	ctx = shadowContext(ctx, next.side, operation)
	if err := ctx.Err(); err != nil {
		return err
	}
	name := auctionActiveJobName(next.ID)
	cond := PutCondition{Generation: l.generation}
	try := func(ctx context.Context) (StoredObject, error) {
		return l.service.tryPutObject(ctx, name, encoded, cond)
	}
	updated, err := try(ctx)
	if err != nil && !errors.Is(err, ErrPrecondition) {
		updated, err = repeatUnanswered(ctx, l.service, try)
		if errors.Is(err, ErrPrecondition) {
			readCtx, cancel := context.WithTimeout(ctx, auctionWriteRepeatLimit)
			stored, getErr := l.service.store.Get(readCtx, name)
			cancel()
			if getErr != nil {
				if errors.Is(getErr, ErrNotFound) {
					l.leaseLost.Store(true)
					return errLeaseLost
				}
				return getErr
			}
			if l.service.recordWriteMatches(ctx, stored, encoded) {
				updated = stored
				err = nil
			}
		}
	}
	if errors.Is(err, ErrPrecondition) {
		l.leaseLost.Store(true)
		return errLeaseLost
	}
	if err != nil {
		return err
	}
	l.job = next
	l.leaseUntil.Store(next.LeaseUntil)
	l.generation = updated.Generation
	l.written[updated.Generation] = struct{}{}
	l.wroteAt = l.service.now()
	return nil
}

func (l *auctionJobLease) releaseAt(ctx context.Context, nextAttemptAt int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.leaseLost.Load() {
		return errLeaseLost
	}
	next := l.job
	next.LeaseOwner = ""
	next.LeaseUntil = 0
	next.NextAttemptAt = max(nextAttemptAt, 0)
	next.Results = nil
	if l.held != nil {
		return l.releaseHeld(ctx, next)
	}
	return l.put(ctx, next, ShadowRewrite)
}

func (l *auctionJobLease) maintain(ctx context.Context, cancel context.CancelFunc) func() {
	interval := l.service.lease / 3
	if interval < time.Second {
		interval = time.Second
	}
	waitCtx, stopWait := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer panicguard.Catch("auction_lease", "", func(error) { cancel() })
		wait := l.service.auctionLeaseWait
		if wait == nil {
			wait = auctionSleepDefault
		}
		for {
			if err := wait(waitCtx, interval); err != nil {
				return
			}
			renewJob, _ := l.snapshot()
			if err := renewJob.storage.renew(ctx); err != nil {
				cancel()
				return
			}
			if err := l.update(ctx, nil); err != nil {
				reason := "store_error"
				if errors.Is(err, errLeaseLost) {
					reason = "lease_lost"
				}
				cancel()
				job, _ := l.snapshot()
				l.service.logf("batch.auction_lease_renewal_failed id=%q order_id=%q reason=%q", job.ID, job.OrderID, reason)
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(stopWait)
		<-done
	}
}

func (s *Service) auctionWait(ctx context.Context, d time.Duration) error {
	sleep := s.auctionSleep
	if sleep == nil {
		sleep = auctionSleepDefault
	}
	return sleep(ctx, d)
}

func (s *Service) auctionWorkerLoop(ctx context.Context) {
	if s.auctionWorker == nil {
		return
	}
	s.auctionWorker.setContext(ctx)
	defer func() {
		s.auctionWorker.close()
		s.auctionWorker.wg.Wait()
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		wait := defaultAuctionQuietPollInterval
		panicguard.Step("auction_tick", "", func() { wait = s.runAuctionTick(ctx) })
		if err := s.auctionWait(ctx, wait); err != nil {
			return
		}
	}
}

func (s *Service) runAuctionTick(ctx context.Context) time.Duration {
	if s.auctionWorker == nil {
		return defaultAuctionQuietPollInterval
	}
	if s.auction == nil {
		// Without the Pool's clients the worker only looks for sealed jobs
		// that are due.
		if s.lookForSealedPoolJobs(ctx, time.Time{}, false) {
			return defaultAuctionLivePollInterval
		}
		return defaultAuctionScanInterval
	}
	if nextPoll := s.auctionWorker.quietUntil; !nextPoll.IsZero() {
		s.auctionWorker.quietUntil = time.Time{}
		if s.now().Before(nextPoll) {
			return s.lookBeforeNextPoll(ctx, nextPoll, false)
		}
	}
	tickStart := s.now()
	orders, err := s.listAuctionReadyOrders(ctx, s.auctionWorker.readyAfterOrder)
	if err != nil {
		if ctx.Err() == nil {
			s.enterAuctionQuiet(err)
			// No scan comes in this tick, so sealed jobs are looked for on
			// their own.
			if s.auctionWorker.sealedLook != nil {
				return s.lookBeforeNextPoll(ctx, s.now().Add(s.auction.QuietPollInterval), true)
			}
		}
		return s.auction.QuietPollInterval
	}
	s.enterAuctionLive()
	// A scan that is due goes before the ready pass of its tick, and its
	// interval counts as used only when the scan could look at storage and
	// was not stopped by its time limit: such a scan goes on at the next
	// tick. Otherwise ready orders, which are handed out on every tick,
	// could take every free worker each time a scan is due, and the work
	// only the scan finds (registrations left unfinished, deadlines, jobs
	// to take up again) would never start. In the other ticks the ready
	// pass has the free workers to itself.
	//
	// After a scan that gave a worker to a sealed job the ready pass goes
	// first, and the scan, when it is due, right after it with the workers
	// that are left. The pass has that turn once, whatever it finds, so a scan
	// that is due waits for one tick at most.
	readyFirst := s.auctionWorker.readyFirst
	if !readyFirst {
		s.scanAuctionJobsWhenDue(ctx)
	}
	if ctx.Err() != nil || s.auctionWorker.isPoolFull() {
		return s.auction.LivePollInterval
	}
	s.auctionWorker.readyFirst = false
	wait := s.runAuctionReadyPass(ctx, tickStart, orders)
	if s.auctionWorker.sealedLook == nil || !readyFirst && !s.auctionWorker.scanUnlisted {
		return wait
	}
	// What this tick still does for sealed jobs is done during the wait for the
	// next question to the book. It puts that off only when its calls take longer
	// than the wait.
	nextPoll := s.now().Add(wait)
	if readyFirst {
		s.scanAuctionJobsWhenDue(ctx)
	}
	if s.auctionWorker.scanUnlisted {
		return s.lookBeforeNextPoll(ctx, nextPoll, true)
	}
	return max(nextPoll.Sub(s.now()), 0)
}

// scanAuctionJobsWhenDue scans the stored jobs if the interval since the last
// scan is over.
func (s *Service) scanAuctionJobsWhenDue(ctx context.Context) {
	now := s.now()
	if last := s.auctionWorker.lastScan; !last.IsZero() && now.Sub(last) < s.auction.ScanInterval {
		return
	}
	if s.runAuctionScan(ctx) {
		s.auctionWorker.lastScan = now
	}
}

// runAuctionReadyPass goes through the ready orders from the kept place on and
// starts them. orders is the first page, which the book has given already. It
// returns how long after it the book is asked again.
func (s *Service) runAuctionReadyPass(ctx context.Context, tickStart time.Time, orders []trustedrouter.AuctionReadyOrder) time.Duration {
	startPlace := s.auctionWorker.readyAfterOrder
	after := startPlace
	wrapped := false

	for page := 0; ; page++ {
		if page > 0 {
			if ctx.Err() != nil || s.auctionWorker.isPoolFull() || s.now().Sub(tickStart) >= auctionReadyTimeLimit {
				return s.auction.LivePollInterval
			}
			var err error
			if orders, err = s.listAuctionReadyOrders(ctx, after); err != nil {
				if ctx.Err() == nil {
					s.enterAuctionQuiet(err)
				}
				return s.auction.QuietPollInterval
			}
		}
		if len(orders) > 0 {
			last := orders[len(orders)-1].OrderID
			if last == "" || last <= after {
				s.auctionWorker.readyAfterOrder = ""
				return s.auction.LivePollInterval
			}
		}
		stopBefore := ""
		if wrapped {
			stopBefore = startPlace
		}
		if !s.runAuctionReadyOrders(ctx, orders, stopBefore) {
			return s.auction.LivePollInterval
		}
		if len(orders) < auctionReadyLimit {
			s.auctionWorker.readyAfterOrder = ""
			if startPlace == "" || wrapped {
				return s.auction.LivePollInterval
			}
			wrapped = true
			after = ""
			continue
		}
		last := orders[len(orders)-1].OrderID
		s.auctionWorker.readyAfterOrder = last
		after = last
	}
}

func (s *Service) listAuctionReadyOrders(ctx context.Context, afterOrderID string) ([]trustedrouter.AuctionReadyOrder, error) {
	var res *trustedrouter.AuctionOrdersReadyResult
	err := panicguard.Try("auction_ready", "", func() (err error) {
		res, err = s.auction.Grants.AuctionOrdersReady(ctx, trustedrouter.AuctionOrdersReadyRequest{
			Limit:        auctionReadyLimit,
			AfterOrderID: afterOrderID,
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, nil
	}
	return res.Orders, nil
}

func classifyAuctionReadyError(err error) (string, int) {
	var cpErr *trustedrouter.ControlPlaneError
	if errors.As(err, &cpErr) {
		errType := strings.TrimSpace(cpErr.Type)
		if cpErr.StatusCode == http.StatusNotFound && errType == "" {
			return "not_deployed", cpErr.StatusCode
		}
		if cpErr.StatusCode == http.StatusServiceUnavailable && errType == "pool_unavailable" {
			return "switched_off", cpErr.StatusCode
		}
		return "error", cpErr.StatusCode
	}
	return "unreachable", 0
}

func (s *Service) enterAuctionQuiet(err error) {
	reason, status := classifyAuctionReadyError(err)
	if s.auctionWorker.quiet && s.auctionWorker.quietReason == reason {
		return
	}
	s.auctionWorker.quiet = true
	s.auctionWorker.quietReason = reason
	if reason == "error" {
		s.logf("batch.auction_quiet reason=%q status=%d", reason, status)
		return
	}
	s.logf("batch.auction_quiet reason=%q", reason)
}

func (s *Service) enterAuctionLive() {
	if !s.auctionWorker.quiet {
		return
	}
	s.auctionWorker.quiet = false
	s.auctionWorker.quietReason = ""
	s.logf("batch.auction_live")
}

// runAuctionReadyOrders starts the ready orders of one page in order and
// reports whether the pass should go on past this page. When stopBefore is
// non-empty (the pass wrapped around from the head), reaching an order id
// that is not below stopBefore ends the pass and puts the kept place back
// to the head.
func (s *Service) runAuctionReadyOrders(ctx context.Context, orders []trustedrouter.AuctionReadyOrder, stopBefore string) bool {
	if len(orders) == 0 {
		return true
	}
	seen := make(map[string]struct{}, len(orders))
	now := s.now()
	for _, entry := range orders {
		if ctx.Err() != nil || s.auctionWorker.isPoolFull() {
			return false
		}
		if stopBefore != "" && entry.OrderID >= stopBefore {
			s.auctionWorker.readyAfterOrder = ""
			return false
		}
		if !validAuctionBatchID(entry.BatchID) || entry.OrderID != auctionOrderIDForBatch(entry.BatchID) {
			continue
		}
		if _, dup := seen[entry.BatchID]; dup {
			continue
		}
		seen[entry.BatchID] = struct{}{}
		if s.auctionWorker.isUnknownBatch(entry.BatchID, now) {
			s.auctionWorker.readyAfterOrder = entry.OrderID
			continue
		}
		order := entry
		status := s.tryStartAuctionBatch(ctx, order.BatchID, func(runCtx context.Context) {
			s.processAuctionReadyOrder(runCtx, order)
		})
		if status == auctionStartPoolFull || status == auctionStartContextDone {
			return false
		}
		s.auctionWorker.readyAfterOrder = order.OrderID
	}
	return true
}

func (s *Service) claimAuctionJob(ctx context.Context, stored StoredObject, aj auctionJob) (*auctionJobLease, bool, error) {
	if sealedPoolJob(aj) {
		return s.claimSealedPoolJob(ctx, stored, aj)
	}
	ctx = storageContext(ctx, aj.storage)
	ctx = shadowContext(ctx, aj.side, s.shadowWorkerOperation(aj.LeaseOwner, aj.LeaseUntil))
	now := s.now()
	if aj.terminal() {
		return nil, false, nil
	}
	if aj.LeaseUntil > now.Unix() && aj.LeaseOwner != s.workerID {
		return nil, false, nil
	}
	if aj.NextAttemptAt > now.Unix() {
		return nil, false, nil
	}
	aj.LeaseOwner = s.workerID
	aj.LeaseUntil = now.Add(s.lease).Unix()
	aj.NextAttemptAt = 0
	aj.Results = nil
	encoded, err := json.Marshal(aj)
	if err != nil {
		return nil, false, err
	}
	updated, err := s.putObject(
		ctx,
		auctionActiveJobName(aj.ID),
		encoded,
		PutCondition{Generation: stored.Generation},
	)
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
	}
	lease.leaseUntil.Store(aj.LeaseUntil)
	return lease, true, nil
}

func (s *Service) processAuctionReadyOrder(ctx context.Context, entry trustedrouter.AuctionReadyOrder) {
	if !validAuctionBatchID(entry.BatchID) || entry.OrderID != auctionOrderIDForBatch(entry.BatchID) {
		return
	}
	if s.auctionWorker.isUnknownBatch(entry.BatchID, s.now()) {
		return
	}
	stored, err := s.store.Get(ctx, auctionActiveJobName(entry.BatchID))
	if errors.Is(err, ErrNotFound) {
		s.auctionWorker.rememberUnknownBatch(entry.BatchID, s.now())
		return
	}
	if err != nil {
		return
	}
	aj, err := s.loadAuctionJob(ctx, stored, "")
	ctx = storageContext(ctx, aj.storage)
	ctx = shadowContext(ctx, aj.side, ShadowClaim)
	if err == nil && sealedPoolJob(aj) {
		s.sealedPoolOrderReady(ctx, stored, aj)
		return
	}
	if err != nil || !auctionStateIsRegistered(aj.State) || aj.terminal() {
		return
	}
	if auctionJobDeadlineDue(aj, s.now()) {
		s.processAuctionDeadline(ctx, stored, aj)
		return
	}
	lease, ok, err := s.claimAuctionJob(ctx, stored, aj)
	if err != nil || !ok {
		return
	}

	leaseCtx, cancelLease := context.WithCancel(ctx)
	defer cancelLease()
	stopHeartbeat := lease.maintain(leaseCtx, cancelLease)
	released := false
	releaseLease := func(retry bool) {
		if released {
			return
		}
		released = true
		stopHeartbeat()
		// Once the lease's context has ended (the lease was lost or ran
		// out, a heartbeat could not be written, the instance is stopping)
		// this instance writes nothing more to the job, not even to let it
		// go: the job keeps its owner mark, and the scan takes it up again
		// when the lease has run out.
		if lease.lost() || leaseCtx.Err() != nil {
			return
		}
		nextAttempt := int64(0)
		if retry {
			nextAttempt = s.now().Add(s.auction.RetryDelay).Unix()
		}
		_ = lease.releaseAt(ctx, nextAttempt)
	}
	defer func() {
		if !released {
			stopHeartbeat()
		}
	}()

	payload, err := s.openAuctionInput(leaseCtx, aj)
	if err != nil {
		if errors.Is(err, errAuctionInputMismatch) {
			s.logf("batch.auction_input_mismatch id=%q order_id=%q", aj.ID, aj.OrderID)
		}
		releaseLease(true)
		return
	}
	defer clearRequests(payload.Requests)

	claimedJob, _ := lease.snapshot()
	states, pending, err := s.loadAuctionItemStatesAndPending(leaseCtx, claimedJob)
	if err != nil {
		releaseLease(true)
		return
	}

	if retry, err := s.resumeAuctionGrants(leaseCtx, cancelLease, lease, aj, payload, states, &pending); err != nil {
		releaseLease(retry)
		return
	}
	if retry, err := s.claimAndRunAuctionGrants(leaseCtx, cancelLease, lease, aj, payload, states, &pending, true); err != nil {
		releaseLease(retry)
		return
	}
	if leaseCtx.Err() != nil {
		return
	}

	if len(pending) == 0 {
		if err := s.finishAuctionBatch(ctx, leaseCtx, lease, stopHeartbeat, states, StatusCompleted); err != nil {
			releaseLease(true)
			return
		}
		released = true
		return
	}
	releaseLease(false)
}

var errAuctionInputMismatch = errors.New("auction batch input metadata mismatch")

func (s *Service) openAuctionInput(ctx context.Context, aj auctionJob) (auctionEncryptedPayload, error) {
	ctx = storageContext(ctx, aj.storage)
	ctx = shadowContext(ctx, aj.side, ShadowClaim)
	input, err := s.store.Get(ctx, aj.InputObject)
	if err != nil {
		return auctionEncryptedPayload{}, err
	}
	plaintext, err := s.openArtifact(ctx, aj.ID, "input", input.Name, input.Data)
	if err != nil {
		return auctionEncryptedPayload{}, err
	}
	var payload auctionEncryptedPayload
	err = json.Unmarshal(plaintext, &payload)
	clear(plaintext)
	if err != nil {
		return auctionEncryptedPayload{}, err
	}
	if payload.APIKeyLookupHash != aj.OwnerLookupHash ||
		len(payload.Requests) != aj.RequestCounts.Total ||
		len(payload.Bounds) != len(payload.Requests) {
		clearRequests(payload.Requests)
		return auctionEncryptedPayload{}, errAuctionInputMismatch
	}
	return payload, nil
}

type activeAuctionGrant struct {
	grant   trustedrouter.AuctionClaimedGrant
	renewer *auctionGrantRenewer
}

func stopAuctionGrantRenewers(grants []activeAuctionGrant) {
	for _, g := range grants {
		if g.renewer != nil {
			g.renewer.stop()
		}
	}
}

func findAuctionJobGrant(grants []auctionJobGrant, grantID string) (auctionJobGrant, bool) {
	for _, g := range grants {
		if g.ID == grantID {
			return g, true
		}
	}
	return auctionJobGrant{}, false
}

func addAuctionJobGrants(grants []auctionJobGrant, add []trustedrouter.AuctionClaimedGrant) []auctionJobGrant {
	out := make([]auctionJobGrant, len(grants), len(grants)+len(add))
	copy(out, grants)
	for _, g := range add {
		out = append(out, auctionJobGrant{ID: g.GrantID, State: auctionGrantStateOpen})
	}
	return out
}

func setAuctionJobGrantState(grants []auctionJobGrant, grantID, state string, settle *auctionGrantSettleNumbers) []auctionJobGrant {
	out := make([]auctionJobGrant, len(grants))
	for i, g := range grants {
		if g.ID == grantID {
			g.State = state
			if settle != nil {
				copied := *settle
				g.Settle = &copied
			} else {
				g.Settle = nil
			}
		}
		out[i] = g
	}
	return out
}

func removeAuctionJobGrant(grants []auctionJobGrant, grantID string) []auctionJobGrant {
	out := make([]auctionJobGrant, 0, len(grants))
	for _, g := range grants {
		if g.ID == grantID {
			continue
		}
		out = append(out, g)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// errAuctionGrantWaiting says that a grant's settlement was not decided: the
// call was not answered, or the answer was not a final one.
var errAuctionGrantWaiting = errors.New("auction grant settlement not decided")

// resumeAuctionGrants goes on with the grants the job lists: it settles the
// closing ones, renews the open ones, runs the batch's open requests under
// them and settles them. When a grant's settlement or renewal is not decided,
// it is asked for again by the next pass, and this one ends without running a
// request: a run can take longer than that grant's lease, and a grant whose
// lease runs out is not paid. For the same reason every other grant is settled
// or renewed before the pass ends. With an error the pass ends, and the bool
// says whether the job is taken up again after the retry delay.
func (s *Service) resumeAuctionGrants(
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	payload auctionEncryptedPayload,
	states []auctionItemState,
	pending *[]int,
) (bool, error) {
	job, _ := lease.snapshot()
	entries := append([]auctionJobGrant(nil), job.Grants...)
	var waiting error

	// Settle every grant already in "closing" before renewing any "open" grant.
	for _, entry := range entries {
		if entry.State != auctionGrantStateClosing {
			continue
		}
		if err := leaseCtx.Err(); err != nil {
			return false, err
		}
		retry, err := s.settleListedAuctionGrant(leaseCtx, cancelLease, lease, aj, entry)
		if errors.Is(err, errAuctionGrantWaiting) {
			waiting = err
		} else if err != nil {
			return retry, err
		}
	}

	var open []activeAuctionGrant
	defer func() { stopAuctionGrantRenewers(open) }()
	for _, entry := range entries {
		if entry.State != auctionGrantStateOpen {
			continue
		}
		if err := leaseCtx.Err(); err != nil {
			return false, err
		}
		grant, err := s.getAuctionGrantRecord(leaseCtx, aj.ID, entry.ID)
		if err != nil {
			return true, err
		}
		renewSentAt := s.now()
		if err = s.renewAuctionGrant(leaseCtx, aj.ID, entry.ID); err == nil {
			renewer := s.startAuctionGrantRenewer(leaseCtx, aj.ID, entry.ID, renewSentAt)
			open = append(open, activeAuctionGrant{grant: grant, renewer: renewer})
			continue
		}
		if _, definite := isAuctionControlPlaneDefiniteRefusal(err); !definite {
			waiting = auctionPoolError{err}
			continue
		}
		retry, err := s.closeAndSettleAuctionGrant(leaseCtx, cancelLease, lease, aj, states, entry.ID)
		if errors.Is(err, errAuctionGrantWaiting) {
			waiting = err
		} else if err != nil {
			return retry, err
		}
	}

	if waiting != nil {
		return true, waiting
	}

	for _, item := range open {
		if err := leaseCtx.Err(); err != nil {
			return false, err
		}
		if len(*pending) > 0 && !item.renewer.lost() {
			if err := s.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, pending, item.grant, item.renewer); err != nil {
				return true, err
			}
		}
		if err := leaseCtx.Err(); err != nil {
			return false, err
		}
		item.renewer.stop()
		if retry, err := s.closeAndSettleAuctionGrant(leaseCtx, cancelLease, lease, aj, states, item.grant.GrantID); err != nil {
			return retry, err
		}
	}
	return false, nil
}

func (s *Service) claimAndRunAuctionGrants(
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	payload auctionEncryptedPayload,
	states []auctionItemState,
	pending *[]int,
	stopAtDeadline bool,
) (bool, error) {
	now := s.now
	if sealedPoolJob(aj) {
		// The times of a sealed job are times of the custody clock.
		now = s.storage.custody
	}
	claimedBefore := make(map[string]bool)
	for range auctionClaimMaxRounds {
		if leaseCtx.Err() != nil {
			return false, leaseCtx.Err()
		}
		// Grants are claimed only while a request is still open. A batch
		// whose requests are all done, taken up again after it was
		// interrupted while finishing, is finished from what is stored
		// without a call to the control plane.
		if len(*pending) == 0 {
			return false, nil
		}
		// Before the deadline, a gateway that a release is about to replace
		// leaves what is on offer to another one. A pass that winds the order
		// up works it off: it could lapse before another gateway comes.
		if stopAtDeadline && (auctionJobDeadlineDue(aj, now()) || s.draining()) {
			return false, nil
		}
		if sealedPoolJob(aj) {
			// A grant whose requests could not start any more before the
			// job's hard end is not claimed.
			if err := aj.storage.checkItemStart(); errors.Is(err, errSealedTooLateToStart) {
				return false, nil
			} else if err != nil {
				return true, err
			}
		}
		// No grant is claimed for a job whose lease is at its end as this
		// instance knows it: another instance may hold the job by now.
		if !lease.stillHeld(s.now(), cancelLease) {
			return true, leaseCtx.Err()
		}
		claimSentAt := s.now()
		res, err := s.auction.Grants.AuctionGrantsClaim(leaseCtx, trustedrouter.AuctionGrantsClaimRequest{
			OrderID:      aj.OrderID,
			GatewayID:    auctionGatewayID(aj.ID),
			Limit:        auctionClaimLimit,
			LeaseSeconds: s.auction.GrantLeaseSeconds,
		})
		if err != nil {
			if _, definite := isAuctionControlPlaneDefiniteRefusal(err); definite {
				return false, nil
			}
			return true, auctionPoolError{err}
		}
		if res == nil || len(res.Grants) == 0 {
			return false, nil
		}
		if sealedPoolJob(aj) {
			// The book answers a claim with every grant that is claimed for the
			// order. One that a worker claimed and the job does not list does no
			// work and lapses. When there is no other, this pass has all it gets.
			fresh := false
			for _, grant := range res.Grants {
				fresh = fresh || !claimedBefore[grant.GrantID]
				claimedBefore[grant.GrantID] = true
			}
			if !fresh {
				return false, nil
			}
		}

		if retry, err := s.recordAndRunClaimedAuctionGrants(
			leaseCtx, cancelLease, lease, aj, payload, states, pending, res.Grants, claimSentAt,
		); err != nil {
			return retry, err
		}
	}
	return false, nil
}

func (s *Service) recordAndRunClaimedAuctionGrants(
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	payload auctionEncryptedPayload,
	states []auctionItemState,
	pending *[]int,
	claimed []trustedrouter.AuctionClaimedGrant,
	claimSentAt time.Time,
) (bool, error) {
	var newGrants []trustedrouter.AuctionClaimedGrant
	seenGrants := make(map[string]struct{}, len(claimed))

	for _, g := range claimed {
		if leaseCtx.Err() != nil {
			return false, leaseCtx.Err()
		}
		if !validAuctionGrantID(g.GrantID) {
			s.logf("batch.auction_grant_invalid_id id=%q order_id=%q", aj.ID, aj.OrderID)
			continue
		}
		if _, dup := seenGrants[g.GrantID]; dup {
			continue
		}
		seenGrants[g.GrantID] = struct{}{}
		if g.OrderID != "" && g.OrderID != aj.OrderID {
			s.logf("batch.auction_grant_order_mismatch id=%q order_id=%q grant_id=%q", aj.ID, aj.OrderID, g.GrantID)
			continue
		}
		g.OrderID = aj.OrderID

		// Every grant that the job listed is done by now, and the control
		// plane hands no grant out twice: a grant that is stored already was
		// dealt with, or its listing in the job did not land.
		existing, err := s.createAuctionGrantRecord(leaseCtx, aj.ID, g)
		if err != nil {
			return true, err
		}
		if existing {
			s.logf("batch.auction_grant_known id=%q order_id=%q grant_id=%q", aj.ID, aj.OrderID, g.GrantID)
			continue
		}
		newGrants = append(newGrants, g)
	}

	if len(newGrants) > 0 {
		if err := lease.update(leaseCtx, func(meta *auctionJob) {
			meta.Grants = addAuctionJobGrants(meta.Grants, newGrants)
		}); err != nil {
			if errors.Is(err, errLeaseLost) {
				cancelLease()
				return false, err
			}
			return true, err
		}
	}

	active := make([]activeAuctionGrant, 0, len(newGrants))
	defer func() { stopAuctionGrantRenewers(active) }()
	startRenewer := s.startAuctionGrantRenewer
	if sealedPoolJob(aj) {
		startRenewer = s.startSealedPoolGrantRenewer
	}
	for _, g := range newGrants {
		renewer := startRenewer(leaseCtx, aj.ID, g.GrantID, claimSentAt)
		active = append(active, activeAuctionGrant{grant: g, renewer: renewer})
	}

	for _, item := range active {
		if len(*pending) > 0 {
			item.renewer.awaitConfirmed(leaseCtx)
		}
		if leaseCtx.Err() != nil {
			return false, leaseCtx.Err()
		}
		if len(*pending) > 0 && !item.renewer.lost() {
			if err := s.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, pending, item.grant, item.renewer); err != nil {
				return true, err
			}
		}
		if leaseCtx.Err() != nil {
			return false, leaseCtx.Err()
		}
		item.renewer.stop()
		if retry, err := s.closeAndSettleAuctionGrant(leaseCtx, cancelLease, lease, aj, states, item.grant.GrantID); err != nil {
			return retry, err
		}
	}
	return false, nil
}

func (s *Service) runAuctionGrant(
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	payload auctionEncryptedPayload,
	states []auctionItemState,
	pending *[]int,
	grant trustedrouter.AuctionClaimedGrant,
	renewer *auctionGrantRenewer,
) error {
	if leaseCtx.Err() != nil {
		return leaseCtx.Err()
	}
	run := lease.nextRunName()
	provider := strings.TrimSpace(grant.Provider)
	model := strings.TrimSpace(grant.Model)
	upstreamModel := strings.TrimSpace(grant.UpstreamModel)
	upstream, ok := s.auction.Route(provider, model)
	if sealedPoolJob(aj) && trustedrouter.HelperProvider(provider) {
		// No item of a sealed job goes to a provider that is reached through a
		// separate process where the job's check cannot be asked
		// (docs/design/sealed-pool-orders.md, "A provider that a sealed item
		// does not go to"). For such a job this grant is one that the gateway
		// cannot run: it is settled with nothing delivered.
		ok = false
	}
	open := false
	if !ok && aj.State == auctionStateRegisteredOpen && aj.MinPrivacy == auctionMinPrivacyOpen &&
		provider != "" && model != "" && upstreamModel != "" &&
		s.auction.CanDispatchPrepaid != nil && s.auction.CanDispatchPrepaid(provider) {
		upstream = upstreamModel
		open = true
		ok = true
	}
	if !ok {
		s.logf("batch.auction_grant_unroutable id=%q order_id=%q grant_id=%q model=%q",
			aj.ID, aj.OrderID, grant.GrantID, model)
		return nil
	}
	alreadyDelivered := countDeliveredForGrant(states, grant.GrantID)
	// Compared before the subtraction: no quantity the control plane could
	// send makes the difference wrap into a positive number.
	if grant.Quantity <= 0 || alreadyDelivered >= grant.Quantity || len(*pending) == 0 {
		return nil
	}
	take := min(grant.Quantity-alreadyDelivered, len(*pending))
	selected := append([]int(nil), (*pending)[:take]...)

	seamGrant := trustedrouter.AuctionGrant{
		GrantID:        grant.GrantID,
		OrderID:        aj.OrderID,
		WorkspaceID:    aj.WorkspaceID,
		Provider:       provider,
		Model:          model,
		UpstreamModel:  upstream,
		EndpointID:     model + "@" + provider + "/prepaid",
		RevealProvider: grant.RevealProvider,
		Open:           open,
		Price:          grant.Price,
	}

	stopDispatch := make(chan struct{})
	var stopOnce sync.Once
	triggerStop := func() {
		stopOnce.Do(func() { close(stopDispatch) })
	}

	if renewer != nil {
		if renewer.setOnLost(triggerStop) {
			return nil
		}
		defer renewer.setOnLost(nil)
	}

	type itemCompletion struct {
		index    int
		hasState bool
		state    auctionItemState
		storeErr error
	}

	workerCount := min(max(1, s.concurrency), len(selected))
	work := make(chan int)
	completed := make(chan itemCompletion, workerCount)
	var wg sync.WaitGroup
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer panicguard.Catch("auction_item", "", func(err error) {
				triggerStop()
				select {
				case completed <- itemCompletion{storeErr: err}:
				case <-leaseCtx.Done():
				}
			})
			for index := range work {
				select {
				case <-stopDispatch:
					return
				case <-leaseCtx.Done():
					return
				default:
				}
				// Nothing starts once the job's lease is at its end as this
				// instance knows it: another instance may have taken the
				// job, renewed this grant, run this request and settled.
				// The heartbeat that would say so may not have run yet.
				if !lease.stillHeld(s.now(), cancelLease) {
					return
				}
				// Nothing starts once the grant's lease is at its end as
				// this gateway knows it, whether or not the renewer has
				// said so yet.
				if !renewer.heldAt(s.now()) {
					triggerStop()
					return
				}
				outcome := s.executeAuctionGrantedItem(
					leaseCtx,
					aj,
					payload.APIKeyLookupHash,
					index,
					payload.Requests[index],
					payload.Bounds[index],
					seamGrant,
					renewer,
				)
				if outcome.stopGrant {
					triggerStop()
				}
				if outcome.ctxEnded || leaseCtx.Err() != nil {
					return
				}
				if outcome.overload {
					// The grant is closed without this report, too.
					panicguard.Step("auction_overload", "", func() {
						if _, overloadErr := s.auction.Grants.AuctionGrantOverload(leaseCtx, trustedrouter.AuctionGrantOverloadRequest{
							GrantID:    seamGrant.GrantID,
							GatewayID:  auctionGatewayID(aj.ID),
							StatusCode: outcome.overloadCode,
							Detail:     outcome.overloadDetail,
						}); overloadErr != nil && leaseCtx.Err() == nil && !trustedrouter.AuctionUnavailable(overloadErr) {
							s.logf(
								"batch.auction_overload_report_failed level=warn id=%q grant_id=%q status=%d",
								aj.ID,
								seamGrant.GrantID,
								outcome.overloadCode,
							)
						}
					})
					continue
				}
				if !outcome.checkpoint {
					continue
				}
				// A result that was ready after the grant was given up is
				// not kept: the request stays open for a later grant or for
				// the spot price, and nothing is counted or charged for it.
				// The moment that counts is the one the result was ready
				// at, taken before anything was logged about it.
				if outcome.late {
					s.logf("batch.auction_result_discarded id=%q order_id=%q grant_id=%q index=%d",
						aj.ID, aj.OrderID, seamGrant.GrantID, index)
					triggerStop()
					continue
				}
				store := s.storeAuctionItemCheckpoint
				if sealedPoolJob(aj) {
					store = s.sealedPoolItemStore(aj.storage)
				}
				state, storeErr := store(
					leaseCtx,
					aj.ID,
					index,
					run,
					outcome.result,
					outcome.grantID,
					outcome.capped,
				)
				if storeErr != nil {
					triggerStop()
				}
				select {
				case completed <- itemCompletion{
					index:    index,
					hasState: storeErr == nil || state.finished,
					state:    state,
					storeErr: storeErr,
				}:
				case <-leaseCtx.Done():
					return
				}
			}
		}()
	}

	go func() {
		defer close(work)
		for _, index := range selected {
			select {
			case <-stopDispatch:
				return
			case <-leaseCtx.Done():
				return
			case work <- index:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(completed)
	}()

	// However this ends, the workers have ended before the input is cleared, and none
	// waits to hand over a result.
	defer func() {
		triggerStop()
		for range completed {
		}
	}()

	// A result counts once the job says so. Results that are ready at the
	// same time are kept by one write of the job.
	var fatalStoreErr error
	for item := range completed {
		lease.pace(leaseCtx)
		batch := []itemCompletion{item}
	drain:
		for {
			select {
			case next, ok := <-completed:
				if !ok {
					break drain
				}
				batch = append(batch, next)
			default:
				break drain
			}
		}

		var added []int
		for _, it := range batch {
			if it.hasState && leaseCtx.Err() == nil {
				states[it.index] = it.state
				added = append(added, it.index)
			}
			if it.storeErr != nil && !it.hasState && !errors.Is(it.storeErr, errAuctionResultWrite) && fatalStoreErr == nil {
				fatalStoreErr = it.storeErr
			}
		}
		if len(added) > 0 {
			counts := countsForAuctionStates(states)
			kept := encodeAuctionKeptResults(states)
			if err := lease.update(leaseCtx, func(meta *auctionJob) {
				meta.RequestCounts = counts
				meta.KeptResults = kept
			}); err != nil {
				for _, idx := range added {
					states[idx] = auctionItemState{}
				}
				cancelLease()
			}
		}
	}

	if leaseCtx.Err() != nil {
		return leaseCtx.Err()
	}

	*pending = pendingAuctionIndexes(states)
	if fatalStoreErr != nil {
		return fatalStoreErr
	}
	return nil
}

type auctionGrantRenewer struct {
	grantID    string
	stopWait   context.CancelFunc
	done       chan struct{}
	stopOnce   sync.Once
	onLostHook func(string)
	// confirmed is closed once work may start under the grant: from the
	// beginning, or, for a claim of a sealed job, when the book has confirmed a
	// renewal of it (startSealedPoolGrantRenewer).
	confirmed chan struct{}

	// Whether the claim is held is read without a lock (heldBy). giveUpAt is
	// nil as long as the claim is not confirmed.
	isLost   atomic.Bool
	giveUpAt atomic.Pointer[time.Time]

	// mu is for onLost: markLost and setOnLost agree under it on which of them
	// calls the function.
	mu     sync.Mutex
	onLost func()
}

// awaitConfirmed waits until the claim is confirmed or lost, or ctx has ended.
func (r *auctionGrantRenewer) awaitConfirmed(ctx context.Context) {
	select {
	case <-r.confirmed:
	case <-r.done:
	case <-ctx.Done():
	}
}

// heldAt reports whether a request may start under the grant at now: the
// grant is not lost and now is before the moment it is given up, the lease's
// end as this gateway knows it less the margin. A run without a renewer has
// no lease to watch.
func (r *auctionGrantRenewer) heldAt(now time.Time) bool {
	return r.heldBy(func() time.Time { return now })
}

// heldBy is heldAt for the moment at which it answers. It waits for nothing, and
// reads the clock last. So what was asked right before it still holds.
func (r *auctionGrantRenewer) heldBy(clock func() time.Time) bool {
	if r == nil {
		return true
	}
	giveUpAt := r.giveUpAt.Load()
	return !r.isLost.Load() && giveUpAt != nil && clock().Before(*giveUpAt)
}

func (r *auctionGrantRenewer) setGiveUpAt(at time.Time) { r.giveUpAt.Store(&at) }

func (r *auctionGrantRenewer) markLost() {
	r.mu.Lock()
	if r.isLost.Swap(true) {
		r.mu.Unlock()
		return
	}
	cb := r.onLost
	hook := r.onLostHook
	grantID := r.grantID
	r.mu.Unlock()
	if cb != nil {
		cb()
	}
	if hook != nil {
		hook(grantID)
	}
}

func (r *auctionGrantRenewer) lost() bool {
	return r != nil && r.isLost.Load()
}

func (r *auctionGrantRenewer) setOnLost(fn func()) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	r.onLost = fn
	lost := r.isLost.Load()
	r.mu.Unlock()
	if lost && fn != nil {
		fn()
	}
	return lost
}

func (r *auctionGrantRenewer) stop() {
	if r == nil {
		return
	}
	r.stopOnce.Do(r.stopWait)
	<-r.done
}

func (s *Service) startAuctionGrantRenewer(
	ctx context.Context,
	batchID string,
	grantID string,
	leaseObtainedAt time.Time,
) *auctionGrantRenewer {
	return s.startGrantRenewer(ctx, batchID, grantID, leaseObtainedAt, true)
}

// startGrantRenewer renews a claim that was obtained at leaseObtainedAt. Unless
// it is confirmed already, the first renewal is sent at once, and the claim is
// held only from when one was confirmed.
func (s *Service) startGrantRenewer(
	ctx context.Context,
	batchID string,
	grantID string,
	leaseObtainedAt time.Time,
	confirmed bool,
) *auctionGrantRenewer {
	leaseDuration := time.Duration(s.auction.GrantLeaseSeconds) * time.Second
	base := leaseObtainedAt
	giveUpAt := base.Add(leaseDuration - auctionGrantLeaseGiveUpMargin)
	waitCtx, stopWait := context.WithCancel(ctx)
	r := &auctionGrantRenewer{
		grantID:    grantID,
		stopWait:   stopWait,
		done:       make(chan struct{}),
		onLostHook: s.auctionOnGrantLost,
		confirmed:  make(chan struct{}),
	}
	if confirmed {
		r.setGiveUpAt(giveUpAt)
		close(r.confirmed)
	}
	// A lease already at its end when the renewer starts (the claim's answer
	// or the writing of its records took that long) is lost before anything
	// can start under the grant: the caller sees it lost at once.
	if !s.now().Before(giveUpAt) {
		r.markLost()
		close(r.done)
		return r
	}
	go func() {
		defer close(r.done)
		defer panicguard.Catch("auction_grant", "", func(error) { r.markLost() })
		wait := s.auctionRenewWait
		if wait == nil {
			wait = auctionSleepDefault
		}
		atOnce, retrying := !confirmed, false
		for {
			now := s.now()
			if !now.Before(giveUpAt) {
				r.markLost()
				return
			}
			// A renewal is due one interval after the lease was last
			// obtained, and no later than one retry delay before the grant
			// is given up; a retry is due one retry delay after the failed
			// try. No wait runs past the moment the grant is given up. The
			// first renewal of a claim that is not confirmed does not wait.
			var due time.Time
			if retrying {
				due = now.Add(s.auction.RetryDelay)
			} else {
				due = base.Add(s.auction.GrantRenewInterval)
				if latest := giveUpAt.Add(-s.auction.RetryDelay); due.After(latest) {
					due = latest
				}
			}
			waitDur := min(max(due.Sub(now), 0), giveUpAt.Sub(now))
			if atOnce {
				atOnce = false
			} else if err := wait(waitCtx, waitDur); err != nil {
				return
			}
			renewSentAt := s.now()
			if !renewSentAt.Before(giveUpAt) {
				r.markLost()
				return
			}
			// The call itself may not outlast the moment the grant is given up.
			callCtx, cancelCall := context.WithTimeout(waitCtx, giveUpAt.Sub(renewSentAt))
			err := s.renewAuctionGrant(callCtx, batchID, grantID)
			cancelCall()
			if err == nil {
				base = renewSentAt
				giveUpAt = base.Add(leaseDuration - auctionGrantLeaseGiveUpMargin)
				r.setGiveUpAt(giveUpAt)
				if !confirmed {
					confirmed = true
					close(r.confirmed)
				}
				retrying = false
				continue
			}
			if waitCtx.Err() != nil {
				return
			}
			if _, definite := isAuctionControlPlaneDefiniteRefusal(err); definite {
				r.markLost()
				return
			}
			if !confirmed && storageCheck(ctx) != nil {
				// The job is not this worker's any more, or its end has come. No
				// renewal is sent, and nothing has to wait for one.
				r.markLost()
				return
			}
			retrying = true
		}
	}()
	return r
}

type auctionItemRunOutcome struct {
	ctxEnded   bool
	checkpoint bool
	// late says that the result was ready only after the grant was given up;
	// it is set on every outcome that carries a result to keep.
	late           bool
	result         Result
	grantID        string
	capped         auctionCappedTokens
	overload       bool
	overloadCode   int
	overloadDetail string
	stopGrant      bool
}

// invokeAuctionGrantedItem is the sole non-test call site that runs a Pool item
// through the granted execution interface.
func (s *Service) invokeAuctionGrantedItem(
	ctx context.Context,
	apiKeyLookupHash string,
	endpoint string,
	body []byte,
	idempotencyKey string,
	grant trustedrouter.AuctionGrant,
) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
	if err := storageCheck(ctx); err != nil {
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, err
	}
	// The handoff of a sealed item judges the start margin as well, after any
	// wait of the check above (storageExecutor).
	if op := storageFrom(ctx); op != nil && op.job.sealed {
		if err := op.checkItemStart(); err != nil {
			return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, err
		}
	}
	return s.auction.Executor.ExecuteGranted(ctx, apiKeyLookupHash, endpoint, body, idempotencyKey, grant)
}

func (s *Service) executeAuctionGrantedItem(
	leaseCtx context.Context,
	aj auctionJob,
	apiKeyLookupHash string,
	index int,
	item Request,
	bound trustedrouter.AuctionRequestBound,
	grant trustedrouter.AuctionGrant,
	renewer *auctionGrantRenewer,
) (ended auctionItemRunOutcome) {
	// As when the gateway itself fails after the grant was taken: the request stays
	// open, and nothing further starts under the grant.
	defer panicguard.Catch("auction_item", "", func(error) {
		ended = auctionItemRunOutcome{stopGrant: true}
	})
	started := s.now()
	makeItemCtx := s.auctionItemContext
	if makeItemCtx == nil {
		makeItemCtx = context.WithTimeout
	}
	runCtx, sealed := leaseCtx, (*sealedPoolItem)(nil)
	if sealedPoolJob(aj) {
		runCtx, sealed = s.sealedPoolItemContext(leaseCtx, aj.storage, index, renewer)
	}
	itemCtx, itemCancel := makeItemCtx(runCtx, s.auction.ItemTimeout)
	defer itemCancel()

	idempotencyKey := fmt.Sprintf("tr-batch:%s:%d", aj.ID, index)
	bodyCopy := append([]byte(nil), item.Body...)
	defer clear(bodyCopy)

	status, requestID, respBody, outcome, execErr := s.invokeAuctionGrantedItem(
		itemCtx,
		apiKeyLookupHash,
		aj.Endpoint,
		bodyCopy,
		idempotencyKey,
		grant,
	)
	defer clear(respBody)
	// The result is ready now. Whether it is kept under the grant's lease is
	// decided at this moment, before a log line or anything else can take
	// time: a grant lost a moment later does not unmake a result that was
	// ready while it was held. Whether the job still belongs to this instance
	// is decided by storage when the job object is written.
	readyAt := s.now()
	late := !renewer.heldAt(readyAt)

	// Step 0: lease context ended (shutdown or lease lost): stay open, write and report nothing.
	if leaseCtx.Err() != nil {
		return auctionItemRunOutcome{ctxEnded: true}
	}
	// A sealed item that was not sent, or not sent again, because the check
	// before each send refused it: that says nothing about the request or its
	// provider. It stays open, and nothing further starts under the grant.
	if sealed.refusedBy(execErr) && !outcome.Settled {
		if outcome.ProviderAttempts > 0 {
			s.logItemEnd(aj.ID, index, status, outcome.ProviderAttempts, "interrupted", s.now().Sub(started), Usage{})
		}
		return auctionItemRunOutcome{stopGrant: true}
	}

	result := Result{ID: resultID(aj.ID, item.CustomID), CustomID: item.CustomID}

	// Step 1: settled -> delivered.
	if outcome.Settled {
		result = buildAuctionDeliveredResult(result, status, requestID, respBody, execErr)
		if tooLarge := new(ResponseTooLargeError); sealed != nil && errors.As(execErr, &tooLarge) {
			result = sealedResponseTooLarge(result, tooLarge.Usage)
		}
		capped := capAuctionTokens(outcome.Usage, bound)
		logOutcome := "success"
		if result.Response == nil {
			logOutcome = "invalid_response"
		}
		s.logItemEnd(aj.ID, index, status, max(outcome.ProviderAttempts, 1), logOutcome, s.now().Sub(started), result.Usage)
		return auctionItemRunOutcome{
			checkpoint: true,
			late:       late,
			result:     result,
			grantID:    grant.GrantID,
			capped:     capped,
		}
	}

	// Step 2: no counted provider invocation (gateway refused the request itself).
	// A refusal for the request's own content is the request's final result:
	// the statuses a provider's refusal is final for, and 501, which here can
	// only be the gateway saying it does not support a parameter on this
	// route. A 501 that a provider answers is a counted invocation and is
	// read below as the provider's failure. A refusal that is not about what
	// the request asks (one the local authorize made about the grant, or a
	// failure of the gateway's own after the grant was taken) is not the
	// request's: the request stays open and nothing further starts under the
	// grant.
	if outcome.ProviderAttempts == 0 {
		if execErr == nil && isAuctionGatewayRefusalStatus(status) && auctionRefusalIsTheRequests(outcome) {
			result.Error = auctionErrorFromResponse(status, respBody)
			s.logItemEnd(aj.ID, index, status, 0, "http_error", s.now().Sub(started), Usage{})
			return auctionItemRunOutcome{
				checkpoint: true,
				late:       late,
				result:     result,
				grantID:    grant.GrantID,
			}
		}
		s.logItemEnd(aj.ID, index, status, 0, "gateway_refused", s.now().Sub(started), Usage{})
		return auctionItemRunOutcome{stopGrant: true}
	}

	// Step 3: last counted invocation was cut short by the request context.
	if outcome.ProviderInterrupted {
		itemDeadlineExpired := leaseCtx.Err() == nil && errors.Is(itemCtx.Err(), context.DeadlineExceeded)
		if itemDeadlineExpired && outcome.ProviderAnswered {
			result.Error = map[string]any{
				"message": "the request ran past the time limit and was stopped",
				"type":    "timeout_error",
				"code":    "pool_request_timeout",
			}
			s.logItemEnd(aj.ID, index, status, outcome.ProviderAttempts, "timeout", s.now().Sub(started), Usage{})
			return auctionItemRunOutcome{
				checkpoint: true,
				late:       late,
				result:     result,
				grantID:    grant.GrantID,
			}
		}
		if itemDeadlineExpired {
			overloadCode := outcome.ProviderRawStatus
			if overloadCode == 0 {
				overloadCode = http.StatusGatewayTimeout
			}
			s.logItemEnd(aj.ID, index, overloadCode, outcome.ProviderAttempts, "provider_timeout", s.now().Sub(started), Usage{})
			return auctionItemRunOutcome{
				overload:     true,
				overloadCode: overloadCode,
				stopGrant:    true,
			}
		}
		s.logItemEnd(aj.ID, index, status, outcome.ProviderAttempts, "interrupted", s.now().Sub(started), Usage{})
		return auctionItemRunOutcome{stopGrant: true}
	}

	// Step 4: provider failed with a status indicating an invalid request.
	// An answer the ordinary lane's classifier read as the provider account's
	// own problem is not that, whatever its status: it is the provider's
	// failure and falls to step 5.
	accountFailure := isAuctionProviderAccountFailure(outcome)
	if outcome.ProviderFailed && isAuctionClientErrorStatus(outcome.ProviderRawStatus) && !accountFailure {
		errStatus := status
		if errStatus == 0 {
			errStatus = outcome.ProviderRawStatus
		}
		result.Error = auctionErrorFromResponse(errStatus, respBody)
		s.logItemEnd(aj.ID, index, errStatus, outcome.ProviderAttempts, "http_error", s.now().Sub(started), Usage{})
		return auctionItemRunOutcome{
			checkpoint: true,
			late:       late,
			result:     result,
			grantID:    grant.GrantID,
		}
	}

	// Step 5: provider failed otherwise -> report overload and stop grant.
	if outcome.ProviderFailed {
		overloadCode := outcome.ProviderRawStatus
		if overloadCode == 0 {
			overloadCode = http.StatusGatewayTimeout
		}
		detail := ""
		if accountFailure {
			detail = auctionOverloadDetailOutOfCredit
		}
		s.logItemEnd(aj.ID, index, overloadCode, outcome.ProviderAttempts, "provider_failed", s.now().Sub(started), Usage{})
		return auctionItemRunOutcome{
			overload:       true,
			overloadCode:   overloadCode,
			overloadDetail: detail,
			stopGrant:      true,
		}
	}

	// Step 6: attempts were made and neither ProviderInterrupted nor ProviderFailed
	// is set (the gateway itself ended the invocation or failed after it).
	s.logItemEnd(aj.ID, index, status, outcome.ProviderAttempts, "gateway_stopped", s.now().Sub(started), Usage{})
	return auctionItemRunOutcome{stopGrant: true}
}

func buildAuctionDeliveredResult(result Result, status int, requestID string, respBody []byte, execErr error) Result {
	if execErr != nil {
		result.Error = map[string]any{
			"message": execErr.Error(),
			"type":    "server_error",
			"code":    "batch_request_failed",
		}
		return result
	}
	if len(respBody) > maxResponseBytes {
		result.Error = map[string]any{
			"message": "batch response too large",
			"type":    "server_error",
			"code":    "batch_request_failed",
		}
		return result
	}
	if status < 200 || status >= 300 {
		result.Error = auctionErrorFromResponse(status, respBody)
		return result
	}
	decoded, err := decodeJSONValue(respBody)
	if err != nil {
		result.Error = map[string]any{
			"message": "upstream returned invalid JSON",
			"type":    "server_error",
			"code":    "invalid_upstream_response",
		}
		return result
	}
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		requestID = bodyRequestID(respBody)
	}
	if requestID == "" {
		requestID = randomID("request_", 12)
	}
	result.Response = &ResultResponse{StatusCode: status, RequestID: requestID, Body: decoded}
	result.Usage = usageFromBody(decoded)
	return result
}

func auctionErrorFromResponse(status int, body []byte) any {
	if errVal := errorFromResponse(status, body); errVal != nil {
		return errVal
	}
	return map[string]any{
		"message": fmt.Sprintf("request failed with HTTP %d", status),
		"type":    "api_error",
		"code":    "batch_request_failed",
	}
}

// isAuctionGatewayRefusalStatus reports whether the gateway's own answer,
// given before any call to a provider, refuses the request for what it
// asks: no later run of the same stored request could succeed.
func isAuctionGatewayRefusalStatus(status int) bool {
	return isAuctionClientErrorStatus(status) || status == http.StatusNotImplemented
}

// The two error types the request handlers record on a run when they close
// it for the request's own content without having called a provider: the
// request could not be put into the route's form, or an adapter refused its
// input before sending anything.
const (
	auctionErrorTypeAdapter     = "adapter_error"
	auctionErrorTypeClientInput = "client_error"
)

// auctionRefusalIsTheRequests reports whether a refusal the gateway answered
// without a counted call to a provider is about what the request asks, so
// that no later run of the same stored request could succeed. It is when the
// handler refused the request before the grant was touched, and when the run
// was closed with one of the two error types above. Every other recorded
// failure is not: a refusal the local authorize made about the grant (it
// records an error type of its own, such as a grant whose model the handler
// does not read back unchanged), a failure of the gateway's own that happens
// to carry such a status, and a run left neither settled nor failed. The
// request then stays open.
func auctionRefusalIsTheRequests(outcome trustedrouter.AuctionGrantOutcome) bool {
	if !outcome.Failed {
		return !outcome.Authorized
	}
	return outcome.ErrorType == auctionErrorTypeAdapter || outcome.ErrorType == auctionErrorTypeClientInput
}

// auctionErrorTypeProviderFunding is the error type the request handlers
// record on a run when the ordinary lane's classifier reads a provider's
// answer as its account being out of funds (the classifier is
// upstreamerror.FundingExhausted, applied by the handlers' failureReason).
// The worker does not classify provider answers itself.
const auctionErrorTypeProviderFunding = "provider_funding"

// auctionOverloadDetailPrefix begins the detail of every report about a
// provider account's own problem. The control plane counts a report whose
// detail begins so toward the offer's pause whatever its status.
const (
	auctionOverloadDetailPrefix      = "provider_account:"
	auctionOverloadDetailOutOfCredit = auctionOverloadDetailPrefix + "out_of_credit"
)

// isAuctionProviderAccountFailure reports whether the run was closed for the
// provider account's own problem. Such a failure is the provider's whatever
// status it came with: the request stays open and the failure is reported.
func isAuctionProviderAccountFailure(outcome trustedrouter.AuctionGrantOutcome) bool {
	return outcome.Failed && outcome.ErrorType == auctionErrorTypeProviderFunding
}

// isAuctionClientErrorStatus reports whether a status says the request
// itself is invalid, from the gateway or from a provider.
// AuctionRequestRefusalStatus reports whether status is one of the client
// error statuses (400, 413, 415, 422) that the worker's settle steps treat as
// a provider's refusal of the request's content. It goes by the status alone;
// what becomes of an item that carries one is decided by those steps (an
// interruption or a provider-funding classification comes first). The
// gateway's attempt classifier uses it to keep counting adapters' own
// refusals with these statuses, as it did before connections were watched.
func AuctionRequestRefusalStatus(status int) bool { return isAuctionClientErrorStatus(status) }

func isAuctionClientErrorStatus(status int) bool {
	switch status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge,
		http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return true
	default:
		return false
	}
}

// auctionMaxCountedTokens is the most tokens of one kind the worker counts
// for one request, whatever its registered pair says. It is far above any
// real request and small enough that the sums over a grant or a batch (at
// most 50,000 requests) cannot overflow.
const auctionMaxCountedTokens int64 = 1 << 40

// auctionSaturatingAdd adds two counts that are not negative and stops at
// the largest int64 instead of wrapping.
func auctionSaturatingAdd(a, b int64) int64 {
	a, b = max(a, 0), max(b, 0)
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// capAuctionTokens caps reported usage against the item's registered (I, M)
// bound. OutputTokens already includes ReasoningTokens across the gateway's
// adapter and settlement pipeline, so ReasoningTokens is not added a second time.
func capAuctionTokens(usage trustedrouter.Usage, bound trustedrouter.AuctionRequestBound) auctionCappedTokens {
	maxPrompt := min(max(bound[0], 0), auctionMaxCountedTokens)
	maxOutput := min(max(bound[1], 0), auctionMaxCountedTokens)

	rawInput := max(int64(usage.InputTokens), 0)
	rawCacheRead := max(int64(usage.CacheReadInputTokens), 0)
	rawCacheCreate := max(int64(usage.CacheCreationInputTokens), 0)
	rawOutput := max(int64(usage.OutputTokens), 0)

	promptTotal := rawInput
	if usage.InputExcludesCache {
		promptTotal = auctionSaturatingAdd(promptTotal, auctionSaturatingAdd(rawCacheRead, rawCacheCreate))
	}

	output := min(rawOutput, maxOutput)
	prompt := min(promptTotal, maxPrompt)
	cached := min(rawCacheRead, prompt)
	input := prompt - cached
	return auctionCappedTokens{
		Input:  input,
		Cached: cached,
		Output: output,
	}
}

// validAuctionGrantID checks that a control-plane grant id is safe as an opaque
// identifier and storage key component. It accepts 1 to 128 ASCII characters
// from the set [A-Za-z0-9_-] (including 42-character "grant_<uuid>" ids) and
// never parses or interprets the id's contents.
func validAuctionGrantID(id string) bool {
	if len(id) < 1 || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '_' || ch == '-' {
			continue
		}
		return false
	}
	return true
}

// createAuctionGrantRecord stores a grant as it was claimed, once. It reports
// true when the grant's object was there before.
func (s *Service) createAuctionGrantRecord(
	ctx context.Context,
	batchID string,
	grant trustedrouter.AuctionClaimedGrant,
) (bool, error) {
	record := auctionGrantRecord{Grant: grant}
	encoded, err := json.Marshal(record)
	if err != nil {
		return false, err
	}
	sealed, err := s.sealArtifact(ctx, batchID, auctionGrantKind(grant.GrantID), auctionGrantRecordName(batchID, grant.GrantID), encoded)
	clear(encoded)
	if err != nil {
		return false, err
	}
	name, create := auctionGrantRecordName(batchID, grant.GrantID), PutCondition{Generation: 0}
	_, err = s.putObject(ctx, name, sealed, create)
	if errors.Is(err, ErrPrecondition) {
		return true, nil
	}
	if err != nil {
		// The write was not answered. A repeat that is refused says that the
		// first try landed.
		_, err = s.repeatAuctionWrite(ctx, name, sealed, create)
		if errors.Is(err, ErrPrecondition) {
			err = nil
		}
	}
	return false, err
}

func (s *Service) getAuctionGrantRecord(
	ctx context.Context,
	batchID string,
	grantID string,
) (trustedrouter.AuctionClaimedGrant, error) {
	stored, err := s.store.Get(ctx, auctionGrantRecordName(batchID, grantID))
	if err != nil {
		return trustedrouter.AuctionClaimedGrant{}, err
	}
	plaintext, err := s.openArtifact(ctx, batchID, auctionGrantKind(grantID), stored.Name, stored.Data)
	if err != nil {
		return trustedrouter.AuctionClaimedGrant{}, err
	}
	var record auctionGrantRecord
	err = json.Unmarshal(plaintext, &record)
	clear(plaintext)
	if err != nil {
		return trustedrouter.AuctionClaimedGrant{}, err
	}
	return record.Grant, nil
}

func (s *Service) closeAndSettleAuctionGrant(
	ctx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	states []auctionItemState,
	grantID string,
) (bool, error) {
	job, _ := lease.snapshot()
	entry, ok := findAuctionJobGrant(job.Grants, grantID)
	if !ok || entry.State == auctionGrantStateUnresolved {
		return false, nil
	}
	if entry.State != auctionGrantStateClosing {
		numbers := settleNumbersForGrant(states, grantID)
		if err := lease.update(ctx, func(meta *auctionJob) {
			meta.Grants = setAuctionJobGrantState(meta.Grants, grantID, auctionGrantStateClosing, &numbers)
		}); err != nil {
			if errors.Is(err, errLeaseLost) {
				cancelLease()
				return false, err
			}
			return true, err
		}
		entry = auctionJobGrant{ID: grantID, State: auctionGrantStateClosing, Settle: &numbers}
	}
	return s.settleListedAuctionGrant(ctx, cancelLease, lease, aj, entry)
}

// renewAuctionGrant asks the book once for more time for a grant. Like a settlement, a
// renewal that panics is one without an answer: what follows such a one keeps the grant,
// and with it the payment for what was delivered under it.
func (s *Service) renewAuctionGrant(ctx context.Context, batchID, grantID string) error {
	return panicguard.Try("auction_renewal", "", func() error {
		_, err := s.auction.Grants.AuctionGrantRenew(ctx, trustedrouter.AuctionGrantRenewRequest{
			GrantID:      grantID,
			GatewayID:    auctionGatewayID(batchID),
			LeaseSeconds: s.auction.GrantLeaseSeconds,
		})
		return err
	})
}

// settleListedAuctionGrant settles a grant that the job lists as closing. It
// reports whether the job is to be tried again later when it returns an error.
func (s *Service) settleListedAuctionGrant(
	ctx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	entry auctionJobGrant,
) (bool, error) {
	undecided, err := s.trySettleAuctionGrant(ctx, cancelLease, lease, aj, entry)
	// Nothing was decided: a later pass asks again with the same numbers.
	// The grant's own renewals have ended by now, and a grant whose lease
	// runs out is not paid, so it is renewed here, once for every attempt
	// that was not answered. The renewal's answer decides nothing: one that
	// is refused may be about a grant that this settlement, its answer lost,
	// has settled, and the next attempt's answer says so.
	if undecided && ctx.Err() == nil {
		renewErr := s.renewAuctionGrant(ctx, aj.ID, entry.ID)
		s.logf("batch.auction_settle_waiting level=warn id=%q order_id=%q grant_id=%q delivered=%d renewed=%t",
			aj.ID, aj.OrderID, entry.ID, entry.Settle.DeliveredQuantity, renewErr == nil)
	}
	if undecided {
		err = fmt.Errorf("%w: %w", errAuctionGrantWaiting, err)
	}
	return !errors.Is(err, errLeaseLost), err
}

// trySettleAuctionGrant makes one attempt at settling a grant that the job
// lists as closing, and takes the grant off the job's list when the control
// plane's answer decided it. It reports true, with the error, when nothing
// was decided.
func (s *Service) trySettleAuctionGrant(
	ctx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	entry auctionJobGrant,
) (bool, error) {
	numbers := *entry.Settle
	var res *trustedrouter.AuctionGrantSettleResult
	err := panicguard.Try("auction_settlement", "", func() (err error) {
		res, err = s.auction.Grants.AuctionGrantSettle(ctx, trustedrouter.AuctionGrantSettleRequest{
			GrantID:           entry.ID,
			GatewayID:         auctionGatewayID(aj.ID),
			DeliveredQuantity: numbers.DeliveredQuantity,
			InputTokens:       numbers.InputTokens,
			OutputTokens:      numbers.OutputTokens,
			CachedTokens:      numbers.CachedTokens,
		})
		return err
	})
	refusal, definite := isAuctionControlPlaneDefiniteRefusal(err)
	if err != nil && !definite {
		return true, err
	}
	if err == nil && sealedPoolJob(aj) && (res == nil || res.GrantID != entry.ID || res.Status != "settled") {
		return true, errSealedPoolNotSettled
	}
	var charged int64
	if err == nil && res != nil {
		charged = max(res.ChargedMicrodollars, 0)
	}
	if updateErr := lease.update(ctx, func(meta *auctionJob) {
		meta.Grants = removeAuctionJobGrant(meta.Grants, entry.ID)
		meta.GrantCostMicrodollars = auctionSaturatingAdd(meta.GrantCostMicrodollars, charged)
		if err == nil && (charged > 0 || numbers.DeliveredQuantity > 0) {
			meta.GrantsSettled = true
		}
	}); updateErr != nil {
		if errors.Is(updateErr, errLeaseLost) {
			cancelLease()
		}
		return false, updateErr
	}
	if definite {
		s.logf(
			"batch.auction_settle_refused id=%q order_id=%q grant_id=%q delivered=%d input_tokens=%d cached_tokens=%d output_tokens=%d status=%d type=%q",
			aj.ID,
			aj.OrderID,
			entry.ID,
			numbers.DeliveredQuantity,
			numbers.InputTokens,
			numbers.CachedTokens,
			numbers.OutputTokens,
			refusal.StatusCode,
			strings.TrimSpace(refusal.Type),
		)
	}
	return false, nil
}

// isAuctionControlPlaneDefiniteRefusal reports whether a control-plane error
// is a final refusal for grant settlement or renewal. Only 400, 404, 409, 410,
// and 422 carrying a non-empty error type are final; all other answers
// (including 401, 403, 408, 429, 5xx, untyped 404, 503 pool_unavailable, and
// network errors) mean try again later.
func isAuctionControlPlaneDefiniteRefusal(err error) (*trustedrouter.ControlPlaneError, bool) {
	var cpErr *trustedrouter.ControlPlaneError
	if !errors.As(err, &cpErr) {
		return nil, false
	}
	if strings.TrimSpace(cpErr.Type) == "" {
		return nil, false
	}
	switch cpErr.StatusCode {
	case http.StatusBadRequest,
		http.StatusNotFound,
		http.StatusConflict,
		http.StatusGone,
		http.StatusUnprocessableEntity:
		return cpErr, true
	default:
		return nil, false
	}
}

// auctionOrderNotFoundType is the error type by which orders/status and
// orders/cancel say that no order with this id rests in the book. The
// control plane answers it when, and only when, it has read the book and the
// book holds no order with that id for the caller's workspace. Every other
// failure keeps its own answer: a deleted key is 404 invalid_api_key, the
// market switched off or a book that cannot be read is 503 pool_unavailable.
const auctionOrderNotFoundType = "order_not_found"

// isAuctionOrderNotFound reports a 404 with the type order_not_found. A 404
// without a type (a route that is not served) and a 404 of any other type
// (invalid_api_key, say) say nothing about the order.
func isAuctionOrderNotFound(err error) bool {
	var cpErr *trustedrouter.ControlPlaneError
	if !errors.As(err, &cpErr) {
		return false
	}
	return cpErr.StatusCode == http.StatusNotFound && strings.TrimSpace(cpErr.Type) == auctionOrderNotFoundType
}

// auctionRegisteringEndMargin is how long after the end of its order's
// lifetime a record left in state "registering" is given up. The lifetime is
// counted from the record's creation time, which is taken before the first
// orders/register call; the margin covers the time between the two and the
// book's own pass that ends the order.
const auctionRegisteringEndMargin = time.Hour

// auctionRegisteringEndReached reports whether the order of a record left in
// state "registering" can no longer rest in the book: its whole lifetime and
// the margin have passed since the record was created.
func auctionRegisteringEndReached(aj auctionJob, now time.Time) bool {
	end := time.Unix(aj.CreatedAt, 0).Add(time.Duration(aj.LifetimeSeconds)*time.Second + auctionRegisteringEndMargin)
	return now.After(end)
}

func settleNumbersForGrant(states []auctionItemState, grantID string) auctionGrantSettleNumbers {
	var out auctionGrantSettleNumbers
	for _, st := range states {
		if !st.finished || st.grantID != grantID {
			continue
		}
		out.DeliveredQuantity++
		out.InputTokens = auctionSaturatingAdd(out.InputTokens, st.capped.Input)
		out.CachedTokens = auctionSaturatingAdd(out.CachedTokens, st.capped.Cached)
		out.OutputTokens = auctionSaturatingAdd(out.OutputTokens, st.capped.Output)
	}
	return out
}

func countDeliveredForGrant(states []auctionItemState, grantID string) int {
	n := 0
	for _, st := range states {
		if st.finished && st.grantID == grantID {
			n++
		}
	}
	return n
}

var errAuctionResultWrite = errors.New("auction result write unanswered")

func (s *Service) storeAuctionItemCheckpoint(
	ctx context.Context,
	batchID string,
	index int,
	run string,
	result Result,
	grantID string,
	capped auctionCappedTokens,
) (auctionItemState, error) {
	cp := auctionItemCheckpoint{
		Result:            result,
		Usage:             result.Usage,
		CostMicrodollars:  result.Usage.CostMicrodollars,
		GenerationID:      result.Usage.GenerationID,
		Provider:          result.Usage.Provider,
		Region:            result.Usage.Region,
		GrantID:           grantID,
		GrantInputTokens:  capped.Input,
		GrantCachedTokens: capped.Cached,
		GrantOutputTokens: capped.Output,
	}
	encoded, err := json.Marshal(cp)
	if err != nil {
		return auctionItemState{}, err
	}
	sealed, err := s.sealArtifact(ctx, batchID, itemResultKind(index), auctionItemResultName(batchID, index, run), encoded)
	clear(encoded)
	if err != nil {
		return auctionItemState{}, err
	}
	name := auctionItemResultName(batchID, index, run)
	put := func(ctx context.Context) (StoredObject, error) {
		return s.tryPutObject(ctx, name, sealed, PutCondition{Generation: 0})
	}
	_, err = put(ctx)
	if err != nil && !errors.Is(err, ErrPrecondition) {
		// The write was not answered: repeat it so a transient transport
		// failure does not discard a delivered result.
		_, err = repeatUnanswered(ctx, s, put)
	}
	if errors.Is(err, ErrPrecondition) {
		// No other run uses this name, so a refused create-only write means
		// an earlier try of this same write already landed.
		err = nil
	}
	if err != nil {
		return auctionItemState{}, fmt.Errorf("%w: %w", errAuctionResultWrite, err)
	}
	state := auctionStateForCheckpoint(cp, run)
	stateErr := panicguard.Try("auction_state", "", func() error {
		return s.storeAuctionItemStateCheckpoint(ctx, batchID, index, run, state)
	})
	return state, stateErr
}

func (s *Service) storeAuctionItemStateCheckpoint(
	ctx context.Context,
	batchID string,
	index int,
	run string,
	state auctionItemState,
) error {
	encoded, err := marshalAuctionItemState(state)
	if err != nil {
		return err
	}
	sealed, err := s.sealArtifact(ctx, batchID, itemStateKind(index), auctionItemStateName(batchID, index, run), encoded)
	clear(encoded)
	if err != nil {
		return err
	}
	_, err = s.putObject(ctx, auctionItemStateName(batchID, index, run), sealed, PutCondition{Generation: 0})
	if errors.Is(err, ErrPrecondition) {
		return nil
	}
	return err
}

func (s *Service) openAuctionItemResult(
	ctx context.Context,
	batchID string,
	index int,
	encoded []byte,
) (auctionItemCheckpoint, error) {
	return s.openAuctionItemResultAt(ctx, batchID, index, auctionOldItemResultName(batchID, index), encoded)
}
func (s *Service) openAuctionItemResultAt(ctx context.Context, batchID string, index int, name string, encoded []byte) (auctionItemCheckpoint, error) {
	plaintext, err := s.openArtifact(ctx, batchID, itemResultKind(index), name, encoded)
	if err != nil {
		return auctionItemCheckpoint{}, err
	}
	defer clear(plaintext)
	var cp auctionItemCheckpoint
	if err := json.Unmarshal(plaintext, &cp); err != nil {
		return auctionItemCheckpoint{}, err
	}
	cp.Usage.CostMicrodollars = cp.CostMicrodollars
	cp.Usage.GenerationID = cp.GenerationID
	cp.Usage.Provider = cp.Provider
	cp.Usage.Region = cp.Region
	cp.Result.Usage = cp.Usage
	return cp, nil
}

func (s *Service) openAuctionItemState(
	ctx context.Context,
	batchID string,
	index int,
	run string,
	encoded []byte,
) (auctionItemState, error) {
	plaintext, err := s.openArtifact(ctx, batchID, itemStateKind(index), auctionItemStateName(batchID, index, run), encoded)
	if err != nil {
		return auctionItemState{}, err
	}
	defer clear(plaintext)
	return unmarshalAuctionItemState(plaintext, run)
}

func auctionStateForCheckpoint(cp auctionItemCheckpoint, run string) auctionItemState {
	base := stateForResult(cp.Result)
	return auctionItemState{
		finished: base.finished,
		failed:   base.failed,
		usage:    base.usage,
		grantID:  cp.GrantID,
		capped: auctionCappedTokens{
			Input:  cp.GrantInputTokens,
			Cached: cp.GrantCachedTokens,
			Output: cp.GrantOutputTokens,
		},
		run: run,
	}
}

func (s *Service) loadAuctionItemStatesAndPending(
	ctx context.Context,
	aj auctionJob,
) ([]auctionItemState, []int, error) {
	runs, err := decodeAuctionKeptResults(aj.KeptResults, aj.RequestCounts.Total)
	if err != nil {
		return nil, nil, err
	}
	states, err := s.loadKeptAuctionItemStates(ctx, aj.ID, runs)
	if err != nil {
		return nil, nil, err
	}
	return states, pendingAuctionIndexes(states), nil
}

func (s *Service) loadKeptAuctionItemStates(
	ctx context.Context,
	batchID string,
	runs []string,
) ([]auctionItemState, error) {
	type loadedItem struct {
		index int
		state auctionItemState
		err   error
	}
	count := 0
	for _, run := range runs {
		if run != "" {
			count++
		}
	}
	loaded := make([]auctionItemState, len(runs))
	if count == 0 {
		return loaded, nil
	}
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	workers := min(max(1, s.concurrency), count)
	indexes := make(chan int)
	completed := make(chan loadedItem, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer panicguard.Catch("auction_load", "", func(err error) {
				select {
				case completed <- loadedItem{err: err}:
				case <-workCtx.Done():
				}
			})
			for index := range indexes {
				run := runs[index]
				stored, err := s.store.Get(workCtx, auctionItemStateName(batchID, index, run))
				var state auctionItemState
				if err == nil {
					state, err = s.openAuctionItemState(workCtx, batchID, index, run, stored.Data)
				} else if errors.Is(err, ErrNotFound) {
					stored, err = s.store.Get(workCtx, auctionItemResultName(batchID, index, run))
					if err == nil {
						var cp auctionItemCheckpoint
						cp, err = s.openAuctionItemResultAt(workCtx, batchID, index, stored.Name, stored.Data)
						state = auctionStateForCheckpoint(cp, run)
					}
					if err == nil {
						// The summary only saves reading the result at a later
						// pass: when it cannot be stored, this pass goes on.
						_ = s.storeAuctionItemStateCheckpoint(workCtx, batchID, index, run, state)
					}
				}
				select {
				case completed <- loadedItem{index: index, state: state, err: err}:
				case <-workCtx.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(indexes)
		for index, run := range runs {
			if run == "" {
				continue
			}
			select {
			case indexes <- index:
			case <-workCtx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(completed)
	}()
	var firstErr error
	for item := range completed {
		if item.err != nil && firstErr == nil {
			firstErr = item.err
			cancel()
			continue
		}
		loaded[item.index] = item.state
	}
	if firstErr != nil {
		return nil, firstErr
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return loaded, nil
}

func pendingAuctionIndexes(states []auctionItemState) []int {
	pending := make([]int, 0)
	for index, st := range states {
		if !st.finished && !st.gone {
			pending = append(pending, index)
		}
	}
	return pending
}

func countsForAuctionStates(states []auctionItemState) RequestCounts {
	counts := RequestCounts{Total: len(states)}
	for _, st := range states {
		if !st.finished {
			continue
		}
		if st.failed {
			counts.Failed++
		} else {
			counts.Completed++
		}
	}
	return counts
}

func auctionBatchIDFromActiveObject(name string) (string, bool) {
	base, ok := strings.CutPrefix(name, auctionActivePrefix)
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(base, ".json")
	if !ok || !validAuctionBatchID(id) {
		return "", false
	}
	return id, true
}

// runAuctionScan reports whether the scan's interval counts as used. It does
// not when the scan could not look at storage at all (every worker was busy,
// or the tick's context had ended, before the first listing), nor when its
// time was over before the last object: the ready orders of the tick wait for
// the scan, so a scan of many jobs is spread over several ticks.
func (s *Service) runAuctionScan(ctx context.Context) bool {
	stopAt := s.now().Add(auctionScanTimeLimit)
	listed := false
	for {
		if ctx.Err() != nil || s.auctionWorker.isPoolFull() {
			return listed
		}
		pageToken := s.auctionWorker.scanPageToken
		objects, nextPageToken, err := s.store.List(ctx, auctionActivePrefix, maxActiveScan, pageToken)
		listed = true
		s.auctionWorker.scanUnlisted = err != nil
		if err != nil {
			// The next scan starts at the first page again, so the place
			// remembered inside the page that could not be listed goes
			// with it: it would hide the first page's jobs.
			s.auctionWorker.scanPageToken = ""
			s.auctionWorker.scanAfterName = ""
			return listed
		}
		pageDone, timeOver := s.scanAuctionObjects(ctx, objects, stopAt)
		if timeOver {
			return false
		}
		if !pageDone {
			return listed
		}
		// The page was gone through to its end.
		s.auctionWorker.scanAfterName = ""
		if nextPageToken == "" || nextPageToken == pageToken {
			s.auctionWorker.scanPageToken = ""
			return listed
		}
		s.auctionWorker.scanPageToken = nextPageToken
		if !s.now().Before(stopAt) {
			return false
		}
	}
}

// scanAuctionObjects goes through one listed page. It reports whether it
// reached the page's end and, if not, whether that is because stopAt was
// reached. A scan that stops inside a page, because every worker is busy or
// its time is over, remembers the last object it dealt with, and the next
// scan of that page goes on after it (objects are listed in the order of
// their names). Without that, jobs at the head of a page that are due again
// at every scan would take the free workers every time, and the jobs after
// them would never be reached. Every call deals with one object at least, so
// a scan whose listing takes all its time still gets on.
func (s *Service) scanAuctionObjects(ctx context.Context, objects []ObjectMeta, stopAt time.Time) (pageDone, timeOver bool) {
	after := s.auctionWorker.scanAfterName
	for i, object := range objects {
		if after != "" && object.Name <= after {
			continue
		}
		if ctx.Err() != nil || s.auctionWorker.isPoolFull() {
			return false, false
		}
		// A job that this code fails on is passed over: the others get their turn.
		dealtWith := true
		panicguard.Step("auction_scan", "", func() { dealtWith = s.scanAuctionObject(ctx, object) })
		if !dealtWith {
			return false, false
		}
		s.auctionWorker.scanAfterName = object.Name
		if i < len(objects)-1 && !s.now().Before(stopAt) {
			return false, true
		}
	}
	return true, false
}

// scanAuctionObject deals with one listed job and reports false when it
// could not, because no worker was free or the scan was stopped.
func (s *Service) scanAuctionObject(ctx context.Context, object ObjectMeta) bool {
	if batchID, ok := auctionBatchIDFromActiveObject(object.Name); ok && s.auctionWorker.isInFlight(batchID) {
		return true
	}
	stored, err := s.store.Get(ctx, object.Name)
	if err != nil {
		return true
	}
	aj, err := s.loadAuctionJob(ctx, stored, "")
	ctx = storageContext(ctx, aj.storage)
	ctx = shadowContext(ctx, aj.side, ShadowClaim)
	if err != nil {
		return true
	}
	if sealedPoolJob(aj) {
		return s.scanSealedPoolJob(ctx, stored, aj)
	}
	if aj.State == auctionStateRegisteredOld {
		s.logf("batch.auction_old_format id=%q", aj.ID)
		return true
	}
	if auctionStateIsRegistered(aj.State) && aj.terminal() {
		storedCopy, ajCopy := stored, aj
		action := func(runCtx context.Context) {
			// A finished job found under its active name: the copy to the
			// finished name gets a field made anew for that name.
			runCtx = shadowContext(storageContext(runCtx, ajCopy.storage), ajCopy.side, ShadowRecovery)
			_ = s.moveFinishedAuctionJob(runCtx, ajCopy.ID, storedCopy.Data, storedCopy.Generation)
		}
		status := s.tryStartAuctionBatch(ctx, aj.ID, action)
		return status != auctionStartPoolFull && status != auctionStartContextDone
	}
	if aj.terminal() {
		return true
	}
	now := s.now()
	var action func(context.Context)
	switch {
	case aj.State == auctionStateRegistering && now.Sub(time.Unix(aj.CreatedAt, 0)) > s.auction.SweepGrace:
		storedCopy, ajCopy := stored, aj
		action = func(runCtx context.Context) {
			s.sweepRegisteringAuctionJob(runCtx, storedCopy, ajCopy)
		}
	case auctionStateIsRegistered(aj.State) && auctionJobDeadlineDue(aj, now):
		storedCopy, ajCopy := stored, aj
		action = func(runCtx context.Context) {
			s.processAuctionDeadline(runCtx, storedCopy, ajCopy)
		}
	case auctionStateIsRegistered(aj.State) && auctionJobNeedsResume(aj, now):
		entry := trustedrouter.AuctionReadyOrder{OrderID: aj.OrderID, BatchID: aj.ID}
		action = func(runCtx context.Context) {
			s.processAuctionReadyOrder(runCtx, entry)
		}
	default:
		// Every other job gets no control-plane call and no write.
		return true
	}
	status := s.tryStartAuctionBatch(ctx, aj.ID, action)
	return status != auctionStartPoolFull && status != auctionStartContextDone
}

// auctionJobDeadlineDue reports whether a registered job should start its
// deadline pass at now. Instant batches are due right away unless they fell
// back to ordinary handling because the order was still open before ExpiresAt;
// other batches and fallen-back instant batches wait until ExpiresAt.
func auctionJobDeadlineDue(aj auctionJob, now time.Time) bool {
	return (aj.Instant && !aj.InstantFallback) || now.Unix() >= aj.ExpiresAt
}

// auctionJobNeedsResume reports whether a registered job has work of its own
// to take up again, whatever the control plane lists as ready: a retry that
// was scheduled when the job was last let go (a settle or a claim that
// failed), or a lease that ran out because the instance holding it stopped.
// Without this a grant left open or closing would wait for the next offer on
// its order, or for the batch's deadline, before it was settled. A job let go
// cleanly has neither mark and is left alone.
func auctionJobNeedsResume(aj auctionJob, now time.Time) bool {
	if aj.NextAttemptAt != 0 && aj.NextAttemptAt <= now.Unix() {
		return true
	}
	return aj.LeaseOwner != "" && aj.LeaseUntil <= now.Unix()
}

// auctionOrderStatus asks the control plane for the batch's own order and
// refuses an answer that names another order: nothing is deleted, finished or
// run at spot on the word of an answer about a different order.
func (s *Service) auctionOrderStatus(ctx context.Context, aj auctionJob) (*trustedrouter.AuctionOrderStatusResult, error) {
	res, err := s.auction.Orders.AuctionOrderStatus(ctx, trustedrouter.AuctionOrderStatusRequest{
		OrderID:          aj.OrderID,
		APIKeyLookupHash: aj.OwnerLookupHash,
	})
	if err != nil {
		return nil, err
	}
	if res == nil || (res.OrderID != "" && res.OrderID != aj.OrderID) {
		return nil, errAuctionOrderIdentity
	}
	return res, nil
}

var errAuctionOrderIdentity = errors.New("auction order status names another order")

// auctionDeadlineWaitReason says why a status answer, read at the deadline
// after the claims, does not let a batch with open requests go on, or ""
// when it does: the order is ended and none of its work is out under a grant
// (offered, or claimed and not settled). A rejected order never rested, so
// no grant was made for it. For an expired or canceled order the numbers
// decide: quantity - filled_quantity - open_quantity is the work under a
// grant, and an answer whose numbers cannot be read that way does not say
// that there is none. A filled order with requests still open here is not
// ended: its remaining work is under grants, or returns to the book when a
// grant lapses or is settled short.
func auctionDeadlineWaitReason(res *trustedrouter.AuctionOrderStatusResult) string {
	switch res.Status {
	case "rejected":
		return ""
	case "expired", "canceled":
	case "filled":
		return "order_filled"
	case "pending_new", "new", "partially_filled":
		return "order_open"
	default:
		return "status_unknown"
	}
	// The order is a batch, so it has no more requests than a batch can. What
	// is left of it is taken once and compared: numbers of any size cannot
	// wrap around.
	left := res.Quantity - res.FilledQuantity
	if res.Quantity <= 0 || res.Quantity > maxBatchRequests || res.FilledQuantity < 0 || res.OpenQuantity < 0 || res.OpenQuantity > left {
		return "status_numbers"
	}
	if res.OpenQuantity < left {
		return "work_under_grant"
	}
	return ""
}

// logAuctionDeadlineWait writes the one line of a deadline pass that waits.
func (s *Service) logAuctionDeadlineWait(aj auctionJob, res *trustedrouter.AuctionOrderStatusResult, reason string) {
	s.logf(
		"batch.auction_deadline_waiting id=%q order_id=%q status=%q reason=%q quantity=%d filled_quantity=%d open_quantity=%d",
		aj.ID, aj.OrderID, res.Status, reason, res.Quantity, res.FilledQuantity, res.OpenQuantity,
	)
}

func (s *Service) sweepRegisteringAuctionJob(ctx context.Context, stored StoredObject, aj auctionJob) {
	ctx = storageContext(ctx, aj.storage)
	ctx = shadowContext(ctx, aj.side, ShadowClaim)
	// A sealed job was accepted by its record: no sweep takes one.
	if aj.State != auctionStateRegistering || sealedPoolJob(aj) {
		return
	}
	lease, ok, err := s.claimAuctionJob(ctx, stored, aj)
	if err != nil || !ok {
		return
	}
	leaseCtx, cancelLease := context.WithCancel(ctx)
	defer cancelLease()
	stopHeartbeat := lease.maintain(leaseCtx, cancelLease)
	released := false
	releaseLease := func() {
		if released {
			return
		}
		released = true
		stopHeartbeat()
		// Once the lease's context has ended (the lease was lost or ran
		// out, a heartbeat could not be written, the instance is stopping)
		// this instance writes nothing more to the job, not even to let it
		// go: the job keeps its owner mark, and the scan takes it up again
		// when the lease has run out.
		if lease.lost() || leaseCtx.Err() != nil {
			return
		}
		_ = lease.releaseAt(ctx, s.now().Add(s.auction.RetryDelay).Unix())
	}
	defer func() {
		if !released {
			stopHeartbeat()
		}
	}()

	// The record is here because an orders/register call for its order had
	// an unknown outcome (or the instance stopped during creation), and the
	// buyer was answered with an error. The order may rest in the book, so
	// only an answer that speaks about this order ends the matter: a final
	// status from orders/status, or 404 order_not_found. No other answer
	// does: not 503 pool_unavailable or pool_index_unavailable, not 403, not
	// 429, not a 404 without a type or of another type (a deleted key is
	// 404 invalid_api_key); the record is kept and the pass is repeated. The
	// buyer has no batch, so the order is canceled first on every pass. The
	// record's end is the order's whole lifetime plus a margin after its
	// creation.
	reason := ""
	_, cancelErr := s.auction.Orders.AuctionOrderCancel(leaseCtx, trustedrouter.AuctionOrderCancelRequest{
		OrderID:          aj.OrderID,
		APIKeyLookupHash: aj.OwnerLookupHash,
	})
	if cancelErr == nil || isAuctionOrderNotFound(cancelErr) {
		statusRes, statusErr := s.auctionOrderStatus(leaseCtx, aj)
		if statusErr == nil && statusRes != nil {
			switch statusRes.Status {
			case "canceled", "expired", "rejected":
				reason = "order_" + statusRes.Status
			}
		} else if isAuctionOrderNotFound(statusErr) {
			reason = auctionOrderNotFoundType
		}
	}
	if reason == "" && auctionRegisteringEndReached(aj, s.now()) {
		reason = "lifetime_passed"
	}
	// The heartbeat is stopped before the decision, so that it cannot end
	// the lease's context between the decision and the delete.
	stopHeartbeat()
	if reason == "" || lease.lost() || leaseCtx.Err() != nil {
		releaseLease()
		return
	}
	released = true
	_, generation := lease.snapshot()
	delErr := s.deleteObject(ctx, auctionActiveJobName(aj.ID), generation)
	if errors.Is(delErr, ErrPrecondition) {
		return
	}
	if delErr == nil {
		_ = s.deleteObject(ctx, aj.InputObject, 0)
		s.logf("batch.auction_registering_ended id=%q order_id=%q reason=%q", aj.ID, aj.OrderID, reason)
	}
}

func (s *Service) processAuctionDeadline(ctx context.Context, stored StoredObject, aj auctionJob) {
	ctx = storageContext(ctx, aj.storage)
	ctx = shadowContext(ctx, aj.side, ShadowClaim)
	if !auctionStateIsRegistered(aj.State) || aj.terminal() || sealedPoolJob(aj) {
		return
	}
	lease, ok, err := s.claimAuctionJob(ctx, stored, aj)
	if err != nil || !ok {
		return
	}
	leaseCtx, cancelLease := context.WithCancel(ctx)
	defer cancelLease()
	stopHeartbeat := lease.maintain(leaseCtx, cancelLease)
	released := false
	releaseLease := func(retry bool) {
		if released {
			return
		}
		released = true
		stopHeartbeat()
		// Once the lease's context has ended (the lease was lost or ran
		// out, a heartbeat could not be written, the instance is stopping)
		// this instance writes nothing more to the job, not even to let it
		// go: the job keeps its owner mark, and the scan takes it up again
		// when the lease has run out.
		if lease.lost() || leaseCtx.Err() != nil {
			return
		}
		nextAttempt := int64(0)
		if retry {
			nextAttempt = s.now().Add(s.auction.RetryDelay).Unix()
		}
		_ = lease.releaseAt(ctx, nextAttempt)
	}
	defer func() {
		if !released {
			stopHeartbeat()
		}
	}()

	claimedJob, _ := lease.snapshot()
	states, pending, err := s.loadAuctionItemStatesAndPending(leaseCtx, claimedJob)
	if err != nil {
		releaseLease(true)
		return
	}

	giveUp := func() {
		if !s.giveUpAuctionBatch(ctx, leaseCtx, cancelLease, lease, stopHeartbeat, aj, states, pending) {
			releaseLease(true)
			return
		}
		released = true
		_, _ = s.auction.Orders.AuctionOrderCancel(ctx, trustedrouter.AuctionOrderCancelRequest{
			OrderID:          aj.OrderID,
			APIKeyLookupHash: aj.OwnerLookupHash,
		})
	}
	// The day after the deadline is looked at when a pass starts; a pass that
	// is under way goes on to its end. A batch that has begun at the spot
	// price is not given up: it goes on until every request has a result. One
	// that was charged and whose result was not kept is not charged again
	// under its key, but it is refused then, and the refusal is its result
	// (service_draining.go). Only a batch whose input is gone is given up,
	// since nothing of it can be run again.
	late := !s.now().Before(time.Unix(aj.ExpiresAt, 0).Add(auctionGiveUpAfter))
	if late && !claimedJob.SpotStarted {
		giveUp()
		return
	}

	payload, err := s.openAuctionInput(leaseCtx, aj)
	if err != nil {
		if errors.Is(err, errAuctionInputMismatch) {
			s.logf("batch.auction_input_mismatch id=%q order_id=%q", aj.ID, aj.OrderID)
		}
		if late && (errors.Is(err, errAuctionInputMismatch) || errors.Is(err, ErrNotFound)) {
			giveUp()
			return
		}
		releaseLease(true)
		return
	}
	defer clearRequests(payload.Requests)

	// A batch that has begun at the spot price goes on there: its grants are
	// settled, its order is ended, and an order that is ended gets no grant.
	orderStatus := "expired"
	if !claimedJob.SpotStarted {
		var retry bool
		orderStatus, retry, err = s.endAuctionGrants(leaseCtx, cancelLease, lease, aj, payload, states, &pending)
		if err != nil {
			releaseLease(retry)
			return
		}
	}

	terminalStatus := StatusCompleted
	if len(pending) > 0 {
		if orderStatus == "canceled" || orderStatus == "rejected" || aj.OnDeadline == auctionOnDeadlineCancel {
			terminalStatus = StatusExpired
		} else {
			if err := s.runAuctionSpotFallback(leaseCtx, cancelLease, lease, aj, payload, states); err != nil {
				releaseLease(!errors.Is(err, errAuctionSpotLeft))
				return
			}
			if leaseCtx.Err() != nil {
				return
			}
		}
	}

	if err := s.finishAuctionBatch(ctx, leaseCtx, lease, stopHeartbeat, states, terminalStatus); err != nil {
		releaseLease(true)
		return
	}
	released = true

	// Best-effort cancel to release any leftover hold.
	_, _ = s.auction.Orders.AuctionOrderCancel(ctx, trustedrouter.AuctionOrderCancelRequest{
		OrderID:          aj.OrderID,
		APIKeyLookupHash: aj.OwnerLookupHash,
	})
}

// errAuctionDeadlineWait says that a batch past its deadline waits: work of
// its order is, or can still come, under a grant.
var errAuctionDeadlineWait = errors.New("auction order has work under a grant")

// endAuctionGrants deals with a batch's grants once its deadline has passed:
// those it has are run and settled, those on offer claimed, run and settled,
// and the control plane is asked whether that was all. It returns the order's
// status. With an error the pass ends, and retry says whether the job is
// taken up again after the retry delay.
func (s *Service) endAuctionGrants(
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	payload auctionEncryptedPayload,
	states []auctionItemState,
	pending *[]int,
) (orderStatus string, retry bool, err error) {
	// Step 1: settle or resume the grants the job lists.
	if retry, err := s.resumeAuctionGrants(leaseCtx, cancelLease, lease, aj, payload, states, pending); err != nil {
		return "", retry, err
	}

	// Step 2: check control-plane order status.
	statusRes, err := s.auctionOrderStatus(leaseCtx, aj)
	if err != nil {
		return "", true, err
	}
	switch statusRes.Status {
	case "pending_new", "new", "partially_filled":
		if aj.Instant && !aj.InstantFallback && s.now().Unix() < aj.ExpiresAt {
			if retry, fallbackErr := s.recordInstantAuctionFallback(leaseCtx, cancelLease, lease, aj, statusRes); fallbackErr != nil {
				return "", retry, fallbackErr
			}
			return "", false, errAuctionDeadlineWait
		}
		s.logAuctionDeadlineWait(aj, statusRes, "order_open")
		return "", true, errAuctionDeadlineWait
	case "expired", "canceled", "filled", "rejected":
	default:
		s.logAuctionDeadlineWait(aj, statusRes, "status_unknown")
		return "", true, errAuctionDeadlineWait
	}

	// Drain any grants offered before the order closed.
	if retry, err := s.claimAndRunAuctionGrants(leaseCtx, cancelLease, lease, aj, payload, states, pending, false); err != nil {
		return "", retry, err
	}
	if err := leaseCtx.Err(); err != nil {
		return "", false, err
	}

	// The status word alone does not say that the order is finished. An
	// order that expired or was canceled can still have a grant on offer
	// (until the control plane lets it lapse) or claimed (until its lease
	// ends), and such a grant is settled with a charge like any other. The
	// control plane's count is: quantity - filled_quantity - open_quantity
	// is the work that is out under a grant, and no grant is made for an
	// order once it is expired, canceled or rejected. So before a request
	// runs at the spot price, and before the batch ends with requests still
	// open, the status is asked again, after the claims above, and the
	// batch goes on only when the order is ended and none of its work is
	// under a grant. Until then the job is let go and taken up again: what
	// is on offer is claimed by a later pass or lapses. Every pass that
	// waits logs one line with the reason. A batch does not wait for
	// ever: the first pass after auctionGiveUpAfter gives it up. An answer
	// whose numbers cannot be read keeps the batch waiting on purpose: the
	// spot price is not used on an answer that does not say that no grant is
	// out.
	if len(*pending) > 0 {
		statusRes, err = s.auctionOrderStatus(leaseCtx, aj)
		if err != nil {
			return "", true, err
		}
		if reason := auctionDeadlineWaitReason(statusRes); reason != "" {
			if reason == "order_open" && aj.Instant && !aj.InstantFallback && s.now().Unix() < aj.ExpiresAt {
				if retry, fallbackErr := s.recordInstantAuctionFallback(leaseCtx, cancelLease, lease, aj, statusRes); fallbackErr != nil {
					return "", retry, fallbackErr
				}
				return "", false, errAuctionDeadlineWait
			}
			s.logAuctionDeadlineWait(aj, statusRes, reason)
			return "", true, errAuctionDeadlineWait
		}
	}
	return statusRes.Status, false, nil
}

// recordInstantAuctionFallback records on the stored job that an instant
// batch's order was still open before ExpiresAt so ready ticks and scans treat
// it as an ordinary 60-second batch from then on.
func (s *Service) recordInstantAuctionFallback(
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	statusRes *trustedrouter.AuctionOrderStatusResult,
) (bool, error) {
	if err := lease.update(leaseCtx, func(meta *auctionJob) {
		meta.InstantFallback = true
	}); err != nil {
		if errors.Is(err, errLeaseLost) {
			cancelLease()
			return false, err
		}
		return true, err
	}
	s.logAuctionDeadlineWait(aj, statusRes, "order_open")
	return false, nil
}

// giveUpAuctionBatch ends a batch that has stayed open for at least
// auctionGiveUpAfter past its deadline. Every open grant is moved to closing
// in one job write, each closing grant gets one settlement attempt (leaving
// indecisive answers unresolved without renewal), no request is run, and the
// batch ends with the kept results it already has. It reports whether the
// batch reached a terminal state.
func (s *Service) giveUpAuctionBatch(
	ctx context.Context,
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	stopHeartbeat func(),
	aj auctionJob,
	states []auctionItemState,
	pending []int,
) bool {
	job, _ := lease.snapshot()
	hasOpen := false
	for _, g := range job.Grants {
		if g.State == auctionGrantStateOpen {
			hasOpen = true
			break
		}
	}
	if hasOpen {
		if err := lease.update(leaseCtx, func(meta *auctionJob) {
			updated := make([]auctionJobGrant, len(meta.Grants))
			for i, g := range meta.Grants {
				if g.State == auctionGrantStateOpen {
					numbers := settleNumbersForGrant(states, g.ID)
					g.State = auctionGrantStateClosing
					g.Settle = &numbers
				}
				updated[i] = g
			}
			meta.Grants = updated
		}); err != nil {
			return false
		}
		job, _ = lease.snapshot()
	}

	for _, entry := range job.Grants {
		if entry.State != auctionGrantStateClosing {
			continue
		}
		undecided, err := s.trySettleAuctionGrant(leaseCtx, cancelLease, lease, aj, entry)
		// After a panic the grant stays to be settled, as after a stop of this instance:
		// the book may have answered.
		if undecided && leaseCtx.Err() == nil && !panicguard.Is(err) {
			err = lease.update(leaseCtx, func(meta *auctionJob) {
				meta.Grants = setAuctionJobGrantState(meta.Grants, entry.ID, auctionGrantStateUnresolved, entry.Settle)
			})
		}
		if err != nil {
			return false
		}
	}

	terminalStatus := StatusCompleted
	if len(pending) > 0 {
		terminalStatus = StatusExpired
	}
	if err := s.finishAuctionBatch(ctx, leaseCtx, lease, stopHeartbeat, states, terminalStatus); err != nil {
		return false
	}

	finalJob, _ := lease.snapshot()
	var unresolvedIDs []string
	for _, g := range finalJob.Grants {
		if g.State == auctionGrantStateUnresolved {
			unresolvedIDs = append(unresolvedIDs, g.ID)
		}
	}
	s.logf(
		"batch.auction_given_up level=error id=%q order_id=%q open_requests=%d unresolved_grants=%q",
		aj.ID,
		aj.OrderID,
		len(pending),
		strings.Join(unresolvedIDs, ","),
	)
	return true
}

// errAuctionSpotLeft says that a release is about to replace the gateway: the
// requests in work have ended and are stored, and the others are for the
// gateway that takes the job next, at once (service_draining.go).
var errAuctionSpotLeft = errors.New("auction spot requests left to another gateway")

func (s *Service) runAuctionSpotFallback(
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	payload auctionEncryptedPayload,
	states []auctionItemState,
) error {
	run := lease.nextRunName()
	toRun := make([]int, 0, len(states))
	for index := range states {
		if states[index].finished {
			continue
		}
		toRun = append(toRun, index)
	}
	if len(toRun) == 0 {
		return nil
	}
	if job, _ := lease.snapshot(); !job.SpotStarted {
		if !lease.stillHeld(s.now(), cancelLease) {
			return errLeaseLost
		}
		if err := lease.update(leaseCtx, func(meta *auctionJob) { meta.SpotStarted = true }); err != nil {
			return err
		}
	}
	type completedItem struct {
		index    int
		hasState bool
		state    auctionItemState
		err      error
	}
	// An error ends the dispatch. The requests that are running then go on to
	// their end and their results are kept: the buyer pays for them.
	dispatchCtx, stopDispatch := context.WithCancel(leaseCtx)
	defer stopDispatch()
	workerCount := min(max(1, s.concurrency), len(toRun))
	completed := make(chan completedItem, workerCount)
	work := make(chan int)
	var wg sync.WaitGroup
	var left atomic.Bool
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer panicguard.Catch("auction_item", "", func(err error) {
				stopDispatch()
				completed <- completedItem{err: err}
			})
			for index := range work {
				if dispatchCtx.Err() != nil {
					return
				}
				if s.draining() {
					left.Store(true)
					return
				}
				// As under a grant, nothing starts once the job's lease is
				// at its end as this instance knows it: another instance
				// may have taken the job and may run the same request.
				if !lease.stillHeld(s.now(), cancelLease) {
					return
				}
				// Ask storage whether the active job is still at a generation
				// written by this lease before charging a request at spot.
				owned, err := lease.stillOwned(leaseCtx, cancelLease)
				if err != nil {
					stopDispatch()
					completed <- completedItem{index: index, err: err}
					return
				}
				if !owned || dispatchCtx.Err() != nil {
					return
				}
				// Asked again: the mark can have come while storage answered.
				if s.draining() {
					left.Store(true)
					return
				}
				state, err := s.executeAndCheckpointAuctionSpot(
					leaseCtx,
					aj,
					payload.APIKeyLookupHash,
					index,
					run,
					payload.Requests[index],
				)
				if err != nil {
					stopDispatch()
				}
				completed <- completedItem{index: index, hasState: state.finished, state: state, err: err}
				if err != nil {
					return
				}
			}
		}()
	}
	go func() {
		defer close(work)
		for _, index := range toRun {
			select {
			case work <- index:
			case <-dispatchCtx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(completed)
	}()

	// The loop takes every completed item until the workers are done, so a
	// worker's send never waits for good. However this ends, so does this.
	defer func() {
		stopDispatch()
		for range completed {
		}
	}()
	var processErr error
	for item := range completed {
		lease.pace(leaseCtx)
		batch := []completedItem{item}
	drain:
		for {
			select {
			case next, ok := <-completed:
				if !ok {
					break drain
				}
				batch = append(batch, next)
			default:
				break drain
			}
		}

		var added []int
		for _, it := range batch {
			if it.hasState && leaseCtx.Err() == nil {
				states[it.index] = it.state
				added = append(added, it.index)
			}
			if it.err != nil && processErr == nil {
				processErr = it.err
			}
		}
		if len(added) > 0 {
			counts := countsForAuctionStates(states)
			kept := encodeAuctionKeptResults(states)
			if err := lease.update(leaseCtx, func(meta *auctionJob) {
				meta.RequestCounts = counts
				meta.KeptResults = kept
			}); err != nil {
				for _, idx := range added {
					states[idx] = auctionItemState{}
				}
				if processErr == nil {
					processErr = err
				}
				cancelLease()
			}
		}
	}
	if processErr == nil && left.Load() {
		processErr = errAuctionSpotLeft
	}
	return processErr
}

func (s *Service) executeAndCheckpointAuctionSpot(
	ctx context.Context,
	aj auctionJob,
	apiKeyLookupHash string,
	index int,
	run string,
	item Request,
) (auctionItemState, error) {
	rewritten, err := rewriteAuctionSpotBody(item.Body, aj.Grade, aj.MinPrivacy)
	if err != nil {
		return auctionItemState{}, err
	}
	defer clear(rewritten)

	result := s.executeAuctionSpotItem(ctx, aj, apiKeyLookupHash, index, item.CustomID, rewritten)
	if ctx.Err() != nil {
		return auctionItemState{}, ctx.Err()
	}
	return s.storeAuctionItemCheckpoint(ctx, aj.ID, index, run, result, "", auctionCappedTokens{})
}

func (s *Service) executeAuctionSpotItem(
	ctx context.Context,
	aj auctionJob,
	apiKeyLookupHash string,
	index int,
	customID string,
	body []byte,
) (result Result) {
	started := s.now()
	result = Result{ID: resultID(aj.ID, customID), CustomID: customID}
	defer panicguard.Catch("auction_item", "", func(err error) { result = itemThatFailed(result, err) })
	idempotencyKey := fmt.Sprintf("tr-batch:%s:%d", aj.ID, index)
	status, requestID, respBody, err := s.executor.Execute(ctx, apiKeyLookupHash, aj.Endpoint, body, idempotencyKey)
	if err != nil {
		result = itemThatFailed(result, err)
		s.logItemEnd(aj.ID, index, 0, 1, "transport_error", s.now().Sub(started), Usage{})
		return result
	}
	defer clear(respBody)
	if len(respBody) > maxResponseBytes {
		result.Error = map[string]any{
			"message": "batch response too large",
			"type":    "server_error",
			"code":    "batch_request_failed",
		}
		s.logItemEnd(aj.ID, index, 0, 1, "transport_error", s.now().Sub(started), Usage{})
		return result
	}
	if status < 200 || status >= 300 {
		result.Error = auctionErrorFromResponse(status, respBody)
		s.logItemEnd(aj.ID, index, status, 1, "http_error", s.now().Sub(started), Usage{})
		return result
	}
	decoded, err := decodeJSONValue(respBody)
	if err != nil {
		result.Error = map[string]any{
			"message": "upstream returned invalid JSON",
			"type":    "server_error",
			"code":    "invalid_upstream_response",
		}
		s.logItemEnd(aj.ID, index, status, 1, "invalid_response", s.now().Sub(started), Usage{})
		return result
	}
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		requestID = bodyRequestID(respBody)
	}
	if requestID == "" {
		requestID = randomID("request_", 12)
	}
	result.Response = &ResultResponse{StatusCode: status, RequestID: requestID, Body: decoded}
	result.Usage = usageFromBody(decoded)
	s.logItemEnd(aj.ID, index, status, 1, "success", s.now().Sub(started), result.Usage)
	return result
}

// rewriteAuctionSpotBody transforms a stored Pool request body for spot
// fallback by setting model to trustedrouter/<grade> and, unless minPrivacy is
// "open", adding provider={"min_privacy":"confidential"}.
func rewriteAuctionSpotBody(body []byte, grade, minPrivacy string) ([]byte, error) {
	var raw map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return nil, fmt.Errorf("pool spot fallback: request body must be a JSON object")
	}
	if err := ensureEOF(dec); err != nil {
		return nil, fmt.Errorf("pool spot fallback: request body must be a single JSON object")
	}
	modelBytes, err := json.Marshal(auctionGradePrefix + grade)
	if err != nil {
		return nil, err
	}
	raw["model"] = modelBytes
	if minPrivacy != auctionMinPrivacyOpen {
		raw["provider"] = json.RawMessage(`{"min_privacy":"confidential"}`)
	}
	return json.Marshal(raw)
}

// aggregateAuctionUsage totals a finished Pool batch's usage for its public
// record. Which requests count follows the ordinary lane (a finished request
// counts unless it failed with nothing used and nothing charged), a request
// run under a grant counts its capped tokens and no cost of its own (the
// grants' charges are added once, from their settlements), and nothing wraps:
// a negative number counts as zero and a sum stops at the largest value
// instead of turning negative.
func aggregateAuctionUsage(states []auctionItemState, grantCostMicrodollars int64, hasSettledGrant bool) *Usage {
	var prompt, completion, cost int64
	isBYOK := true
	contributors := 0
	for _, st := range states {
		if !st.finished {
			continue
		}
		itemPrompt := max(int64(st.usage.PromptTokens), 0)
		itemCompletion := max(int64(st.usage.CompletionTokens), 0)
		itemCost := max(int64(st.usage.CostMicrodollars), 0)
		itemBYOK := st.usage.IsBYOK
		if st.grantID != "" {
			itemPrompt = auctionSaturatingAdd(st.capped.Input, st.capped.Cached)
			itemCompletion = max(st.capped.Output, 0)
			itemCost = 0
			itemBYOK = false
		}
		if st.failed && itemPrompt == 0 && itemCompletion == 0 && itemCost == 0 {
			continue
		}
		contributors++
		prompt = auctionSaturatingAdd(prompt, itemPrompt)
		completion = auctionSaturatingAdd(completion, itemCompletion)
		cost = auctionSaturatingAdd(cost, itemCost)
		isBYOK = isBYOK && itemBYOK
	}
	cost = auctionSaturatingAdd(cost, grantCostMicrodollars)
	usage := &Usage{
		PromptTokens:     int(prompt),
		CompletionTokens: int(completion),
		TotalTokens:      int(auctionSaturatingAdd(prompt, completion)),
		CostMicrodollars: int(cost),
		IsBYOK:           isBYOK && contributors > 0 && !hasSettledGrant,
	}
	usage.Cost = float64(usage.CostMicrodollars) / 1_000_000
	return usage
}

// finishAuctionBatch ends a batch: the write of the finished job into the
// active object is the end. Moving that object to the finished jobs comes
// after it, and the scan does it when this instance could not.
func (s *Service) finishAuctionBatch(
	ctx context.Context,
	leaseCtx context.Context,
	lease *auctionJobLease,
	stopHeartbeat func(),
	states []auctionItemState,
	terminalStatus string,
) error {
	job, _ := lease.snapshot()
	for _, g := range job.Grants {
		if g.State == auctionGrantStateOpen || g.State == auctionGrantStateClosing {
			return fmt.Errorf("auction batch cannot finish while grant %q is %s", g.ID, g.State)
		}
	}

	counts := countsForAuctionStates(states)
	kept := encodeAuctionKeptResults(states)
	usage := aggregateAuctionUsage(states, job.GrantCostMicrodollars, job.GrantsSettled)
	if terminalStatus == StatusExpired && counts.Completed+counts.Failed == 0 && job.GrantCostMicrodollars == 0 {
		usage = nil
	}

	stopHeartbeat()
	if lease.lost() || leaseCtx.Err() != nil {
		return errLeaseLost
	}

	finalized := s.now().Unix()
	finalJob, activeGeneration, encoded, err := lease.finish(ctx, func(meta *auctionJob) {
		meta.Status = terminalStatus
		meta.FinalizedAt = &finalized
		meta.RequestCounts = counts
		meta.KeptResults = kept
		meta.Usage = usage
		meta.Pool = meta.storedPoolInfo()
	})
	if err != nil {
		return err
	}
	_ = s.moveFinishedAuctionJob(shadowContext(ctx, finalJob.side, ShadowFinishing), finalJob.ID, encoded, activeGeneration)

	costMicro := 0
	if finalJob.Usage != nil {
		costMicro = finalJob.Usage.CostMicrodollars
	}
	s.logf(
		"batch.auction_completed id=%q order_id=%q status=%q total=%d completed=%d failed=%d cost_microdollars=%d",
		finalJob.ID,
		finalJob.OrderID,
		finalJob.Status,
		finalJob.RequestCounts.Total,
		finalJob.RequestCounts.Completed,
		finalJob.RequestCounts.Failed,
		costMicro,
	)
	return nil
}

// moveFinishedAuctionJob copies a finished job from the active objects to the
// finished ones and deletes the active object. It needs no lease: the copy is
// made once, and the delete is of the generation that was copied.
func (s *Service) moveFinishedAuctionJob(ctx context.Context, id string, encoded []byte, activeGeneration int64) error {
	if err := s.finishStoredRecord(ctx, auctionTerminalJobName(id), encoded); err != nil {
		return err
	}
	if err := s.deleteObject(ctx, auctionActiveJobName(id), activeGeneration); err != nil && !errors.Is(err, ErrPrecondition) {
		return err
	}
	return nil
}
