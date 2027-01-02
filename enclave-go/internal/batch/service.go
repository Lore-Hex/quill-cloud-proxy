package batch

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	activePrefix         = "trustedrouter-batches/v1/active/"
	terminalPrefix       = "trustedrouter-batches/v1/jobs/"
	artifactPrefix       = "trustedrouter-batches/v1/artifacts/"
	defaultConcurrency   = 8
	defaultJobWorkers    = 2
	maxActiveScan        = 1000
	maxItemResultScan    = 1000
	maxResponseBytes     = 64 * 1024 * 1024
	managedJobWriteGap   = time.Second
	managedWriteAttempts = 4
	// Envelope encryption base64-encodes ciphertext. Keep a full MiB of room
	// for the wrapped DEK and JSON envelope below GCS's object limit.
	maxBatchPlaintextBytes = (maxGCSObjectSize * 3 / 4) - (1024 * 1024)
)

// KeyValidator validates a caller's key at the control plane, without a
// hold. ValidateKeyInfo makes the same validation and also returns whose
// key it is, by which CreateUnderTest decides.
type KeyValidator interface {
	ValidateKey(context.Context, string, string) error
	ValidateKeyInfo(context.Context, string, string) (*trustedrouter.KeyIdentity, error)
}

type Executor interface {
	Execute(context.Context, string, string, []byte, string) (int, string, []byte, error)
}

type Options struct {
	Store            ObjectStore
	Protector        Protector
	Keys             KeyValidator
	Executor         Executor
	NativeAuthorizer NativeAuthorizer
	NativeProviders  []NativeProvider
	// NativeSubmitProviders is a measured, fail-closed allowlist for new
	// provider-retained Batch submissions. NativeProviders may contain more
	// adapters so an image with submissions disabled can still recover, cancel,
	// and clean up jobs created by an earlier image.
	NativeSubmitProviders []string
	WorkerID              string
	Concurrency           int
	JobWorkers            int
	PollInterval          time.Duration
	LeaseDuration         time.Duration
	Now                   func() time.Time
	Logf                  func(string, ...any)
	Auction               *AuctionOptions
	// SealedFanOutModel reports a model that is a route which fans out to
	// several requests of its own; a sealed create that names one is refused
	// by a rule about the clear part (first launch design, "A sealed item
	// never enters a route that fans out"). A service without the rule
	// refuses every sealed create.
	SealedFanOutModel func(model string) bool
	// SealedTestWorkspace reports the one workspace whose sealed creates are
	// taken while the create switch is at "test" (first launch design,
	// "Where the test binding lives"). Nil reports none.
	SealedTestWorkspace func(workspaceID string) bool
	// SealedPoolCreate is the switch for sealed creates with a pool block
	// (docs/design/sealed-pool-orders.md, "The switch"): "test" takes the
	// ones of the test workspace (SealedTestWorkspace), "accept" takes every
	// one, and any other value takes none. It is asked about a create that
	// the switch for sealed creates has let in, so it takes no caller whom
	// that one leaves out. It decides about creates only.
	SealedPoolCreate string
}

type Service struct {
	// work admits every request and task and lets Stop wait for them.
	work                  serviceWork
	heldKeyring           HeldKeyring
	managedWait           func(context.Context, time.Duration) error
	managedRenewWait      func(context.Context, time.Duration) error
	storage               *storageRuntime
	createHeld            bool
	shadow                *shadowRuntime
	looks                 *heldLooks
	invalid               *heldRetryLines
	store                 ObjectStore
	protector             Protector
	keys                  KeyValidator
	executor              Executor
	nativeAuthorizer      NativeAuthorizer
	nativeProviders       map[string]NativeProvider
	nativeSubmitProviders map[string]struct{}
	auction               *AuctionOptions
	auctionWorker         *auctionWorkerState
	auctionSleep          func(context.Context, time.Duration) error
	auctionLeaseWait      func(context.Context, time.Duration) error
	auctionRenewWait      func(context.Context, time.Duration) error
	auctionOnGrantLost    func(string)
	auctionItemContext    func(context.Context, time.Duration) (context.Context, context.CancelFunc)
	sealedItemDeadline    func(context.Context, time.Duration) (context.Context, context.CancelFunc)
	workerID              string
	concurrency           int
	jobWorkers            int
	poll                  time.Duration
	lease                 time.Duration
	now                   func() time.Time
	logf                  func(string, ...any)
	wake                  chan struct{}
	drainingSince         atomic.Pointer[time.Time] // service_draining.go
	scanPageToken         string
	sealedFanOut          func(string) bool
	sealedTestWorkspace   func(string) bool
	sealedPoolCreate      string
	sealedLines           sealedRefusalLines
}

var errLeaseLost = errors.New("batch lease lost")

type itemState struct {
	finished bool
	failed   bool
	usage    Usage
}

// jobLease serializes metadata checkpoints with lease heartbeats. Without a
// shared generation, a heartbeat and a completed item could race their GCS
// compare-and-set writes and make a healthy worker appear to have lost its
// lease.
type jobLease struct {
	service *Service

	// storage is the job's format 3 operation (nil for format 2). It is fixed
	// when the lease is made and read without mu, so a heartbeat's renewal
	// never waits behind a paced write.
	storage *storageOperation
	// renewedAt is when the job's clearance was last renewed (UnixNano of the
	// service clock): both heartbeats keep one schedule across the switch.
	renewedAt atomic.Int64

	mu         sync.Mutex
	job        job
	generation int64
	managed    bool
	wroteAt    time.Time
	// Pin the elapsed bound from the start of each acknowledged lease.
	// A slow service clock must not restore time spent before a write,
	// collecting completions or waiting for the store.
	elapsedUntil time.Time
	// holds: the lease's operation holds the lease (holdOperation), and is
	// given the bounds under mu each time they change (setBounds).
	holds bool
}

// Sample elapsed time first. A slow clock read, claim write or expiry
// lookup consumes part of the same lease as the work that follows.
type leaseSample struct {
	elapsed, wall time.Time
}

func (s *Service) sampleLease() leaseSample {
	return leaseSample{elapsed: time.Now(), wall: s.now()}
}

func (at leaseSample) limit(until int64) time.Time {
	// Use the exact whole-second expiry sent to the store.
	return at.elapsed.Add(time.Unix(until, 0).Sub(at.wall))
}

func (s *Service) setLease(meta *job, at leaseSample) time.Time {
	meta.leaseStart = at
	meta.LeaseOwner = s.workerID
	meta.LeaseUntil = at.wall.Add(s.lease).Unix()
	return at.limit(meta.LeaseUntil)
}

func (s *Service) newJobLease(meta job, generation int64, managed bool) *jobLease {
	now := s.now()
	l := &jobLease{service: s, storage: meta.storage, job: meta, generation: generation, managed: managed, wroteAt: now}
	// Claim has just checked the job's markers.
	l.renewedAt.Store(now.UnixNano())
	start := meta.leaseStart
	if start.elapsed.IsZero() {
		start = s.sampleLease()
	}
	l.elapsedUntil = start.limit(meta.LeaseUntil)
	return l
}

// leaseDeadline is the end, on the elapsed clock, of a lease that ends at
// until on the service clock and at elapsedUntil on the elapsed clock (zero:
// no elapsed bound), as seen at the sample at: whichever comes first.
func leaseDeadline(at leaseSample, until int64, elapsedUntil time.Time) time.Time {
	deadline := at.limit(until)
	if !elapsedUntil.IsZero() && elapsedUntil.Before(deadline) {
		return elapsedUntil
	}
	return deadline
}

// deadline is the end of the lease on the elapsed clock. The heartbeat
// replaces the record and its elapsed bound under mu while the work under
// the lease goes on, so both bounds are read together under mu, and the
// clocks are sampled after mu is let go. deadlineLocked is deadline for a
// caller that holds mu.
func (l *jobLease) deadline() time.Time {
	l.mu.Lock()
	until, elapsedUntil := l.job.LeaseUntil, l.elapsedUntil
	l.mu.Unlock()
	return leaseDeadline(l.service.sampleLease(), until, elapsedUntil)
}

func (l *jobLease) deadlineLocked() time.Time {
	return leaseDeadline(l.service.sampleLease(), l.job.LeaseUntil, l.elapsedUntil)
}

// holdOperation has the lease's operation hold the lease while work is done
// under it in ctx, whose cancellation the heartbeat calls when a renewal
// fails: from now on the operation refuses every act once the lease is
// past, the store has refused a write of the record (publishLoss) or ctx
// has ended (storageOperation.check), and it is given the lease's bounds
// each time they change (setBounds, and shortenLease before a renewal is
// sent). A sealed run and a sealed finisher hold their operation from the
// moment the lease is made.
func (l *jobLease) holdOperation(ctx context.Context) {
	if l.storage == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.holds = true
	l.storage.holdLease(ctx, l.service.now, l.job.LeaseUntil, l.elapsedUntil)
}

// setBounds sets the lease's record and its elapsed bound, and gives both
// bounds to the operation that holds the lease (holdOperation): the one
// place where they change once the lease is made, but for a renewal's
// shorter ends, which the operation is given before the renewal is sent
// (writeManaged). The caller holds mu.
func (l *jobLease) setBounds(next job, elapsedUntil time.Time) {
	l.job = next
	l.elapsedUntil = elapsedUntil
	if l.holds {
		l.storage.renewLease(next.LeaseUntil, elapsedUntil)
	}
}

// paceWrites puts every later write of the record on the managed path
// (writeManaged): it waits what is left of the gap since the last write, and a
// throttling answer is retried. No heartbeat of the original path may run.
func (l *jobLease) paceWrites() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.managed = true
}

func (s *Service) heartbeatInterval() time.Duration {
	return max(time.Second, s.lease/3)
}

type managedChange struct {
	mutate  func(*job)
	release bool
	// Only completed item counts can wait for a later write after throttling.
	progress func() (RequestCounts, error)
}

func (l *jobLease) progress(ctx context.Context, collect func() (RequestCounts, error)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	ctx = storageContext(ctx, l.storage)
	ctx = shadowContext(ctx, l.job.side, ShadowRewrite)
	return l.writeManaged(ctx, managedChange{progress: collect})
}

func (l *jobLease) update(ctx context.Context, mutate func(*job)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	ctx = storageContext(ctx, l.storage)
	ctx = shadowContext(ctx, l.job.side, ShadowRewrite)
	if l.managed {
		return l.writeManaged(ctx, managedChange{mutate: mutate})
	}
	next := l.job
	if mutate != nil {
		mutate(&next)
	}
	elapsedUntil := l.service.setLease(&next, l.service.sampleLease())
	return l.saveProgress(ctx, next, elapsedUntil)
}

// The original heartbeat and release share the same generation guard.
// A renewal commits exactly the expiry encoded for that attempt.
func (l *jobLease) saveProgress(ctx context.Context, next job, elapsedUntil time.Time) error {
	next.Results = nil
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	deadline := l.deadlineLocked()
	if time.Until(deadline) <= 0 {
		return errLeaseLost
	}
	writeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err := writeCtx.Err(); err != nil {
		return err
	}
	updated, err := l.service.putObject(writeCtx, activeJobName(next.ID), encoded, PutCondition{Generation: l.generation})
	if errors.Is(err, ErrPrecondition) {
		return errLeaseLost
	}
	if err != nil {
		return err
	}
	l.setBounds(next, elapsedUntil)
	l.generation = updated.Generation
	l.wroteAt = l.service.now()
	return nil
}

// writeManaged holds mu across pacing and retries. Only an explicit throttling
// answer is retried: storage has not applied that attempt, so its generation
// condition remains valid. Mutations run after waiting to collect ready items.
func (l *jobLease) writeManaged(ctx context.Context, change managedChange) error {
	until := time.Unix(l.job.LeaseUntil, 0)
	deadline := l.deadlineLocked()
	if time.Until(deadline) <= 0 {
		return errLeaseLost
	}
	writeCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	limit, _ := writeCtx.Deadline()
	for attempt := 0; attempt < managedWriteAttempts; attempt++ {
		gap := managedJobWriteGap - l.service.now().Sub(l.wroteAt)
		if gap > 0 {
			if err := l.waitManaged(writeCtx, until, gap); err != nil {
				return err
			}
		}
		if err := writeCtx.Err(); err != nil {
			return err
		}
		if !l.service.now().Before(until) {
			return errLeaseLost
		}
		next := l.job
		if change.mutate != nil {
			change.mutate(&next)
		}
		if change.progress != nil {
			counts, err := change.progress()
			if err != nil {
				return err
			}
			next.RequestCounts = counts
			if counts.Completed+counts.Failed == counts.Total {
				next.Status = StatusFinalizing
			}
		}
		var elapsedUntil time.Time
		if !change.release {
			elapsedUntil = l.service.setLease(&next, l.service.sampleLease())
		}
		next.Results = nil
		encoded, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if err := writeCtx.Err(); err != nil {
			return err
		}
		if !l.service.now().Before(until) || time.Until(limit) <= 0 {
			return errLeaseLost
		}
		putCtx := writeCtx
		if l.holds {
			// The operation that holds the lease never has a longer lease in
			// force than the store holds: a renewal that ends earlier than the
			// lease in force is in force from before it is sent, and one that
			// ends later only once the store has written it (setBounds). A
			// refusal of the write is published as soon as the store's adapter
			// knows of it, before it closes the store's answer.
			if !change.release {
				l.storage.shortenLease(next.LeaseUntil, elapsedUntil)
			}
			putCtx = noticeRefusal(writeCtx, l.storage.publishLoss)
		}
		// putObject, like saveProgress: a format 3 record is sealed under its
		// job's operation, and its send permission is asked, on every attempt.
		updated, err := l.service.putObject(putCtx, activeJobName(next.ID), encoded, PutCondition{Generation: l.generation})
		if errors.Is(err, ErrPrecondition) {
			// Another write of the record came first: this worker has lost
			// the job. An operation that holds the lease records the loss,
			// which it has published already where the store's adapter knew
			// of the refusal first. One that holds none is not asked, so that
			// the heartbeat ends the work at once.
			if l.holds {
				l.storage.loseLease()
			}
			l.wroteAt = l.service.now()
			return errLeaseLost
		}
		l.wroteAt = l.service.now()
		if err != ErrThrottled {
			if err == nil {
				l.setBounds(next, elapsedUntil)
				l.generation = updated.Generation
			}
			return err
		}
		if attempt == managedWriteAttempts-1 {
			// Leave time for a heartbeat and a full interval beyond it.
			// The job keeps the counts for that heartbeat. No new generation
			// or deadline was acknowledged by the store.
			left := min(until.Sub(l.service.now()), time.Until(limit))
			if change.progress != nil && next.Status == StatusInProgress &&
				left > 2*l.service.heartbeatInterval() && writeCtx.Err() == nil {
				kept := l.job
				kept.RequestCounts = next.RequestCounts
				l.setBounds(kept, limit)
				return nil
			}
			return err
		}
		delay, err := managedRetryDelay(attempt)
		if err != nil {
			return err
		}
		if err := l.waitManaged(writeCtx, until, delay); err != nil {
			return err
		}
	}
	return ErrThrottled
}

func managedRetryDelay(attempt int) (time.Duration, error) {
	base := managedJobWriteGap << attempt
	jitter, err := rand.Int(rand.Reader, big.NewInt(int64(base)))
	if err != nil {
		return 0, err
	}
	return base + time.Duration(jitter.Int64()), nil
}

func (l *jobLease) waitManaged(ctx context.Context, until time.Time, delay time.Duration) error {
	remaining := until.Sub(l.service.now())
	if remaining <= 0 {
		return errLeaseLost
	}
	if err := l.service.managedWait(ctx, min(delay, remaining)); err != nil {
		return err
	}
	if !l.service.now().Before(until) {
		return errLeaseLost
	}
	return ctx.Err()
}

func (l *jobLease) snapshot() (job, int64) {
	meta, generation, _ := l.snapshotWithLimit(false)
	return meta, generation
}

func (l *jobLease) snapshotWithLimit(managed bool) (job, int64, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var limit time.Time
	if managed {
		limit = l.elapsedUntil
	}
	return l.job, l.generation, limit
}

func (l *jobLease) release(ctx context.Context) error {
	return l.releaseAt(ctx, 0)
}

// releaseAt gives the lease back, with the time of the job's next attempt.
// It writes nothing of the job but the lease, and asks what every write of
// the record asks (the permission, the clearance, the lease's time and the
// generation) but not the job's hard end: a lease given back at the hard end
// lets another worker take the job at the next attempt, where a refused
// release would keep it from the job until the lease ran out
// (storageOperation.releasing).
func (l *jobLease) releaseAt(ctx context.Context, nextAttemptAt int64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	ctx = storageContext(ctx, l.storage.releasing())
	ctx = shadowContext(ctx, l.job.side, ShadowRewrite)
	release := func(next *job) {
		next.LeaseOwner = ""
		next.LeaseUntil = 0
		next.NextAttemptAt = max(nextAttemptAt, 0)
	}
	if l.managed {
		return l.writeManaged(ctx, managedChange{release: true, mutate: release})
	}
	next := l.job
	release(&next)
	return l.saveProgress(ctx, next, time.Time{})
}

func (l *jobLease) maintain(ctx context.Context, cancel context.CancelFunc) func() {
	if l.managed {
		return l.maintainManaged(ctx, cancel)
	}
	interval := l.service.heartbeatInterval()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer panicguard.Catch("batch_lease", "", func(error) { cancel() })
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case <-ticker.C:
				if err := l.storage.renew(ctx); err != nil {
					cancel()
					return
				}
				l.renewedAt.Store(l.service.now().UnixNano())
				if err := l.update(ctx, nil); err != nil {
					l.renewalFailed(err)
					cancel()
					return
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(stop) })
		<-done
	}
}

func (l *jobLease) maintainManaged(ctx context.Context, cancel context.CancelFunc) func() {
	renewCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer panicguard.Catch("batch_lease", "", func(error) { cancel() })
		interval := l.service.heartbeatInterval()
		for {
			// One schedule with the original heartbeat: the next renewal is an
			// interval after the last one, not a full interval after the switch.
			// The stamp has no monotonic reading: cap the wait at one interval
			// so a backward step of the wall clock cannot stretch it.
			wait := interval - l.service.now().Sub(time.Unix(0, l.renewedAt.Load()))
			if err := l.service.managedRenewWait(renewCtx, min(max(wait, 0), interval)); err != nil {
				return
			}
			// As the original heartbeat does, a format 3 job's clearance and
			// permission are renewed before its lease is, outside mu.
			if err := l.storage.renew(renewCtx); err != nil {
				if renewCtx.Err() == nil {
					cancel()
				}
				return
			}
			l.renewedAt.Store(l.service.now().UnixNano())
			if err := l.update(renewCtx, nil); err != nil {
				if renewCtx.Err() == nil {
					// Cancel first: the snapshot in renewalFailed waits for mu,
					// which a paced write may hold for seconds.
					cancel()
					l.renewalFailed(err)
				}
				return
			}
		}
	}()
	return func() { stop(); <-done }
}

// renewalFailed writes the line of a renewal of the lease that failed with
// err. The error of a sealed managed job is written by the fixed text of
// sealedJobFailure; every other job's by its own text.
func (l *jobLease) renewalFailed(err error) {
	current, _ := l.snapshot()
	if sealedManagedJob(current) {
		err = sealedJobFailure(err)
	}
	l.service.logf("batch.lease_renewal_failed id=%q err=%q", current.ID, err.Error())
}

func New(options Options) (*Service, error) {
	if options.Store == nil || options.Protector == nil || options.Keys == nil || options.Executor == nil {
		return nil, fmt.Errorf("batch service: store, protector, key validator, and executor are required")
	}
	if options.Concurrency <= 0 {
		options.Concurrency = defaultConcurrency
	}
	if options.JobWorkers <= 0 {
		options.JobWorkers = defaultJobWorkers
	}
	if options.PollInterval <= 0 {
		options.PollInterval = 5 * time.Second
	}
	if options.LeaseDuration <= 0 {
		options.LeaseDuration = 2 * time.Minute
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Logf == nil {
		options.Logf = func(string, ...any) {}
	}
	if options.WorkerID == "" {
		options.WorkerID = randomID("batch_worker_", 8)
	}
	nativeProviders := make(map[string]NativeProvider, len(options.NativeProviders))
	for _, provider := range options.NativeProviders {
		if provider == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(provider.Name()))
		if name == "" {
			continue
		}
		nativeProviders[name] = provider
	}
	nativeSubmitProviders := make(map[string]struct{}, len(options.NativeSubmitProviders))
	for _, configured := range options.NativeSubmitProviders {
		name := strings.ToLower(strings.TrimSpace(configured))
		if _, available := nativeProviders[name]; name != "" && available {
			nativeSubmitProviders[name] = struct{}{}
		}
	}
	var auction *AuctionOptions
	var auctionWorker *auctionWorkerState
	if options.Auction != nil {
		normalized, err := normalizeAuctionOptions(options.Auction)
		if err != nil {
			return nil, err
		}
		auction = normalized
		auctionWorker = newAuctionWorkerState(options.JobWorkers)
	}
	return &Service{
		store:                 options.Store,
		managedWait:           auctionSleepDefault,
		managedRenewWait:      auctionSleepDefault,
		looks:                 newHeldLooks(options.Store, runningClock),
		invalid:               &heldRetryLines{running: runningClock, last: map[string]time.Duration{}},
		protector:             options.Protector,
		keys:                  options.Keys,
		executor:              options.Executor,
		nativeAuthorizer:      options.NativeAuthorizer,
		nativeProviders:       nativeProviders,
		nativeSubmitProviders: nativeSubmitProviders,
		auction:               auction,
		auctionWorker:         auctionWorker,
		auctionSleep:          auctionSleepDefault,
		auctionLeaseWait:      auctionSleepDefault,
		auctionRenewWait:      auctionSleepDefault,
		auctionItemContext:    context.WithTimeout,
		sealedItemDeadline:    context.WithTimeout,
		workerID:              options.WorkerID,
		concurrency:           options.Concurrency,
		jobWorkers:            options.JobWorkers,
		poll:                  options.PollInterval,
		lease:                 options.LeaseDuration,
		now:                   options.Now,
		logf:                  options.Logf,
		wake:                  make(chan struct{}, 1),
		sealedFanOut:          options.SealedFanOutModel,
		sealedTestWorkspace:   options.SealedTestWorkspace,
		sealedPoolCreate:      options.SealedPoolCreate,
	}, nil
}

// Start runs the service's tasks until ctx ends. Each task is admitted as
// work that Stop waits for (service_stop.go); after Stop, Start starts
// nothing.
func (s *Service) Start(ctx context.Context) {
	if s.work.stopped() {
		return
	}
	run := func(task func(context.Context)) {
		if !s.work.enter() {
			return
		}
		go func() {
			defer s.work.leave()
			defer panicguard.Catch("batch_task", "", nil)
			task(ctx)
		}()
	}
	if s.storage != nil {
		run(s.storage.marks.run)
		run(func(ctx context.Context) { heldRunEvery(ctx, s.storage.searchJobs) })
		run(func(ctx context.Context) { heldRunEvery(ctx, s.storage.searchMarkers) })
	}
	if s.shadow != nil {
		run(func(ctx context.Context) { s.shadow.logCounts(ctx, shadowCountsEvery, s.logf) })
	}
	run(s.workerLoop)
	// A gateway without the Pool's clients has this worker for sealed jobs
	// alone (ConfigureHeldStorage).
	if s.auctionWorker != nil {
		s.auctionWorker.setContext(ctx)
		run(s.auctionWorkerLoop)
	}
}

func (s *Service) Create(ctx context.Context, bearer string, raw []byte) (*Batch, *APIError) {
	if !s.work.enter() {
		return nil, stoppedAPIError()
	}
	defer s.work.leave()
	if err := s.keys.ValidateKey(ctx, bearer, "batch"); err != nil {
		return nil, controlPlaneAPIError(err)
	}
	return s.createValidated(ctx, bearer, raw)
}

// createValidated is Create after its key validation. Its callers have just
// validated bearer.
func (s *Service) createValidated(ctx context.Context, bearer string, raw []byte) (*Batch, *APIError) {
	req, apiErr := parseCreate(raw, s.auction != nil)
	if apiErr != nil {
		return nil, apiErr
	}
	if req.pool != nil {
		return s.createAuction(ctx, bearer, req)
	}

	id := randomID("batch_", 16)
	now := s.now()
	ownerLookupHash := trustedrouter.LookupHash(bearer)
	job := newJob(id, ownerLookupHash, req, now)
	payload, err := json.Marshal(encryptedPayload{APIKeyLookupHash: ownerLookupHash, Requests: req.Requests})
	if err != nil {
		return nil, internalAPIError("could not encode batch")
	}
	if batchPlaintextTooLarge(len(payload)) {
		clear(payload)
		return nil, &APIError{
			Status:  http.StatusRequestEntityTooLarge,
			Message: "batch input is too large",
			Type:    "invalid_request_error",
			Code:    "batch_too_large",
			Param:   "requests",
		}
	}
	if s.createHeld {
		_, apiErr = s.writeHeldCreate(ctx, shadowManagedManifest(job), payload, job)
	} else {
		apiErr = s.writeManagedFormat2(ctx, job, payload)
	}
	if apiErr != nil {
		return nil, apiErr
	}
	s.logf("batch.created id=%q endpoint=%q request_count=%d", id, req.Endpoint, len(req.Requests))
	s.signalWorker()
	batch := job.Batch
	return &batch, nil
}

func (s *Service) writeManagedFormat2(ctx context.Context, job job, payload []byte) *APIError {
	// In shadow the epoch is picked and the manifest written before the
	// input; the input and the record then carry their side fields. With the
	// switch off job.side is nil and ctx carries nothing.
	job.side = s.shadowCreate(ctx, shadowManagedManifest(job))
	ctx = shadowContext(ctx, job.side, ShadowCreate)
	encrypted, err := s.sealArtifact(ctx, job.ID, "input", job.InputObject, payload)
	clear(payload)
	if err != nil {
		return internalAPIError("batch storage encryption unavailable")
	}
	inputObject, err := s.putObject(ctx, job.InputObject, encrypted, PutCondition{Generation: 0})
	if err != nil {
		return internalAPIError("batch storage unavailable")
	}
	jobData, err := json.Marshal(job)
	if err != nil {
		_ = s.deleteObject(ctx, inputObject.Name, inputObject.Generation)
		return internalAPIError("could not encode batch")
	}
	if _, err := s.putObject(ctx, activeJobName(job.ID), jobData, PutCondition{Generation: 0}); err != nil {
		_ = s.deleteObject(ctx, inputObject.Name, inputObject.Generation)
		return internalAPIError("batch storage unavailable")
	}
	return nil
}

func batchPlaintextTooLarge(size int) bool {
	return size > maxBatchPlaintextBytes
}

// PrepareGet authenticates a batch read and validates its complete result
// index before callers write response headers. Result bodies remain encrypted
// in object storage until Next asks for one.
func (s *Service) PrepareGet(ctx context.Context, bearer, id string) (*PreparedBatch, *APIError) {
	if !s.work.enter() {
		return nil, stoppedAPIError()
	}
	handedOver := false
	defer func() {
		if !handedOver {
			s.work.leave()
		}
	}()
	prepared, apiErr := s.prepareGet(ctx, bearer, id)
	if apiErr != nil || prepared == nil {
		return prepared, apiErr
	}
	// The read keeps its admission until it is released: a read prepared
	// before Stop goes on to its end, and Stop waits for it.
	prepared.release = sync.OnceFunc(s.work.leave)
	handedOver = true
	return prepared, nil
}

func (s *Service) prepareGet(ctx context.Context, bearer, id string) (*PreparedBatch, *APIError) {
	if err := s.keys.ValidateKey(ctx, bearer, "batch"); err != nil {
		return nil, controlPlaneAPIError(err)
	}
	if s.auction != nil && validAuctionBatchID(id) {
		return s.prepareGetAuction(ctx, bearer, id)
	}
	if !validBatchID(id) {
		return nil, &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
	}
	if err := s.readMarker(ctx, id, trustedrouter.LookupHash(bearer)); err != nil {
		return nil, storageAPIError(err)
	}
	stored, err := s.store.Get(ctx, activeJobName(id))
	if errors.Is(err, ErrNotFound) {
		stored, err = s.store.Get(ctx, terminalJobName(id))
	}
	if errors.Is(err, ErrNotFound) {
		return nil, &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
	}
	if err != nil {
		return nil, internalAPIError("batch storage unavailable")
	}
	job, err := s.loadJob(ctx, stored, trustedrouter.LookupHash(bearer))
	if err != nil {
		return nil, storageAPIError(err)
	}
	if job.OwnerLookupHash != trustedrouter.LookupHash(bearer) {
		return nil, &APIError{Status: 404, Message: "batch not found", Type: "invalid_request_error", Code: "not_found"}
	}
	// A job whose manifest says sealed is read with its two headers
	// (ReadSealed). Without them the read ends here, at check six, after the
	// owner's check and before anything of the job's results is listed or
	// opened.
	if job.storage != nil && job.storage.job.sealed {
		return nil, sealedHeaderRequiredError()
	}
	ctx = storageContext(ctx, job.storage)
	ctx = shadowContext(ctx, job.side, ShadowRead)
	prepared := &PreparedBatch{Batch: job.Batch, service: s, batchID: id, storage: job.storage, side: job.side}
	if prepared.Batch.Status == StatusCompleted || prepared.Batch.Status == StatusExpired {
		prepared.ResultSet = true
		if job.ResultsObject != "" {
			// Compatibility with batches finalized by the first beta build.
			resultObject, err := s.store.Get(ctx, job.ResultsObject)
			if err != nil {
				return nil, internalAPIError("batch results unavailable")
			}
			plaintext, err := s.openArtifact(ctx, id, "results", resultObject.Name, resultObject.Data)
			if err != nil {
				if job.storage != nil {
					return nil, storageAPIError(err)
				}
				return nil, internalAPIError("batch results unavailable")
			}
			if err := json.Unmarshal(plaintext, &prepared.legacy); err != nil {
				clear(plaintext)
				return nil, internalAPIError("batch results unavailable")
			}
			clear(plaintext)
		} else {
			prepared.present, err = s.listItemResultPresence(
				ctx, id, prepared.Batch.RequestCounts.Total,
			)
			if err != nil {
				return nil, internalAPIError("batch results unavailable")
			}
			if prepared.Batch.Status == StatusCompleted {
				for _, exists := range prepared.present {
					if !exists {
						return nil, internalAPIError("batch results unavailable")
					}
				}
			}
		}
	}
	if err := storageCheck(ctx); err != nil {
		return nil, storageAPIError(err)
	}
	return prepared, nil
}

func (s *Service) workerLoop(ctx context.Context) {
	ticker := time.NewTicker(s.poll)
	defer ticker.Stop()
	for {
		panicguard.Step("batch_scan", "", func() {
			if err := s.runAvailable(ctx); err != nil && ctx.Err() == nil {
				s.logf("batch.worker_error worker_id=%q err=%q", s.workerID, err.Error())
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.wake:
		}
	}
}

func (s *Service) signalWorker() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Service) runAvailable(ctx context.Context) error {
	objects, nextPageToken, err := s.store.List(ctx, activePrefix, maxActiveScan, s.scanPageToken)
	if err != nil {
		// GCS page tokens are opaque and may become invalid after enough object
		// churn. Retry from the prefix root on the next worker tick instead of
		// replaying one stale token forever.
		s.scanPageToken = ""
		return err
	}
	s.scanPageToken = nextPageToken
	workers := max(1, s.jobWorkers)
	limit := make(chan struct{}, workers)
	var wait sync.WaitGroup
objectsLoop:
	for _, object := range objects {
		if ctx.Err() != nil {
			break
		}
		select {
		case limit <- struct{}{}:
		case <-ctx.Done():
			break objectsLoop
		}
		wait.Add(1)
		go func(name string) {
			defer wait.Done()
			defer func() { <-limit }()
			defer panicguard.Catch("batch_job", "", nil)
			claimed, generation, ok, err := s.claim(ctx, name)
			if err != nil {
				s.logf("batch.claim_failed object=%q err=%q", name, err.Error())
				return
			}
			if !ok {
				return
			}
			if err := s.process(ctx, claimed, generation); err != nil {
				s.logf("batch.process_failed id=%q err=%q", claimed.ID, err.Error())
			}
		}(object.Name)
	}
	wait.Wait()
	return ctx.Err()
}

// writeClaim is the claim's write of the record of j, which carries this
// worker's proposed lease (setLease, which gave its bound on the elapsed
// clock, limit), over the record at generation. A sealed job's claim
// writes it as the claim of a finished sealed job does (writeSealedClaim):
// the job's operation holds the proposed lease while it is written, so that
// the write's send check refuses once that lease is past, after any wait
// before the send, and nothing of the lease remains after a write that was
// refused or failed. Any other job's claim is checked against the proposed
// lease once, before the write.
func (s *Service) writeClaim(ctx context.Context, name string, j job, generation int64, limit time.Time) (StoredObject, error) {
	if sealedManagedJob(j) {
		return s.writeSealedClaim(ctx, j, generation, limit)
	}
	encoded, err := json.Marshal(j)
	if err != nil {
		return StoredObject{}, err
	}
	if s.now().Unix() >= j.LeaseUntil || time.Until(limit) <= 0 {
		return StoredObject{}, errLeaseLost
	}
	writeCtx, stopWrite := context.WithDeadline(ctx, limit)
	defer stopWrite()
	if err := writeCtx.Err(); err != nil {
		return StoredObject{}, err
	}
	return s.putObject(writeCtx, name, encoded, PutCondition{Generation: generation})
}

func (s *Service) claim(ctx context.Context, name string) (claimed job, generation int64, ok bool, err error) {
	if s.draining() {
		return job{}, 0, false, nil
	}
	stored, err := s.store.Get(ctx, name)
	if err != nil {
		// Nothing says yet what the job is: the read of its record keeps
		// the text of its error, as every job's does.
		return job{}, 0, false, err
	}
	if recordSaysSealed(stored.Data) {
		// From here on the record says that the job is sealed, before
		// anything of it is verified, and whatever error the claim returns
		// is written out by its caller with the fixed text of
		// sealedJobFailure: its loading's among them, the read of its
		// manifest and the look for its lost marker.
		defer func() { err = sealedJobFailure(err) }()
	}
	job, err := s.loadJob(ctx, stored, "")
	if err != nil {
		return job, 0, false, err
	}
	ctx = storageContext(ctx, job.storage)
	ctx = shadowContext(ctx, job.side, s.shadowWorkerOperation(job.LeaseOwner, job.LeaseUntil))
	start := s.sampleLease()
	now := start.wall
	if job.terminal() {
		if job.storage != nil {
			if sealedManagedJob(job) {
				return s.finishSealedFound(ctx, job, stored.Generation)
			}
			return s.finishTerminal(ctx, job, stored.Generation, ShadowRecovery, time.Time{})
		}
		return job, stored.Generation, false, nil
	}
	if job.LeaseUntil > now.Unix() && job.LeaseOwner != s.workerID {
		return job, stored.Generation, false, nil
	}
	if !s.attemptDue(job, now.Unix()) {
		return job, stored.Generation, false, nil
	}
	expired := now.Unix() >= job.ExpiresAt
	job.Status = StatusInProgress
	limit := s.setLease(&job, start)
	job.NextAttemptAt = 0
	updated, err := s.writeClaim(ctx, name, job, stored.Generation, limit)
	if errors.Is(err, ErrPrecondition) {
		return job, 0, false, nil
	}
	if err != nil {
		return job, 0, false, err
	}
	if s.now().Unix() >= job.LeaseUntil || time.Until(limit) <= 0 {
		return job, updated.Generation, false, errLeaseLost
	}
	if expired {
		if sealedManagedJob(job) {
			return s.expireSealed(ctx, job, updated.Generation)
		}
		// Expiration can stream a large provider result file and reconcile many
		// ledger rows. Maintain the same generation-guarded lease throughout so
		// another region cannot settle and refund the same item concurrently.
		expireCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		managed := s.usesManagedLease(expireCtx, job)
		lease := s.newJobLease(job, updated.Generation, managed)
		if time.Until(lease.deadline()) <= 0 {
			return job, updated.Generation, false, errLeaseLost
		}
		stopHeartbeat := lease.maintain(expireCtx, cancel)
		if err := s.expireNative(expireCtx, job); err != nil {
			if errors.Is(err, errNativeStateNewerVersion) {
				stopHeartbeat()
				releaseErr := lease.releaseAt(ctx, s.now().Add(s.poll).Unix())
				return job, updated.Generation, false, releaseErr
			}
			attempt := job.ExpiryAttempts + 1
			updateErr := lease.update(ctx, func(meta *jobMetadata) {
				meta.ExpiryAttempts = attempt
			})
			stopHeartbeat()
			if updateErr != nil {
				return job, updated.Generation, false, errors.Join(err, updateErr)
			}
			releaseErr := lease.releaseAt(
				ctx, s.now().Add(nativeRetryDelay(attempt)).Unix(),
			)
			return job, updated.Generation, false, errors.Join(err, releaseErr)
		}
		states, err := s.loadItemStates(expireCtx, job)
		if err != nil {
			stopHeartbeat()
			return job, updated.Generation, false, err
		}
		finalized := s.now().Unix()
		counts := countsForStates(states)
		usage := aggregateUsageStates(states)
		if counts.Completed+counts.Failed == 0 {
			usage = nil
		}
		if err := lease.update(expireCtx, func(meta *jobMetadata) {
			meta.Status = StatusExpired
			meta.FinalizedAt = &finalized
			meta.RequestCounts = counts
			meta.Usage = usage
			meta.ExpiryAttempts = 0
		}); err != nil {
			stopHeartbeat()
			return job, updated.Generation, false, err
		}
		stopHeartbeat()
		job, generation, limit := lease.snapshotWithLimit(managed)
		return s.finishTerminal(ctx, job, generation, ShadowFinishing, limit)
	}
	return job, updated.Generation, true, nil
}

func (s *Service) loadItemStates(ctx context.Context, job job) ([]itemState, error) {
	states, _, err := s.loadItemStatesAndPending(ctx, job)
	return states, err
}

// finishTerminal writes a finished job under its finished name and deletes its
// active record. operation is ShadowFinishing for the worker that finished
// the job, and ShadowRecovery for a start that found it finished under its
// active name: a shadow job's finished record gets its field made anew for
// the finished name.
func (s *Service) finishTerminal(ctx context.Context, job job, activeGeneration int64, operation ShadowOperation, limit time.Time) (job, int64, bool, error) {
	ctx = storageContext(ctx, job.storage)
	var until time.Time
	if !limit.IsZero() {
		until = time.Unix(job.LeaseUntil, 0)
		if !s.now().Before(until) || time.Until(limit) <= 0 {
			return job, 0, false, errLeaseLost
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, limit)
		defer cancel()
	}
	ctx = shadowContext(ctx, job.side, operation)
	job.LeaseOwner = ""
	job.LeaseUntil = 0
	job.Results = nil
	encoded, err := json.Marshal(job)
	if err != nil {
		return job, 0, false, err
	}
	if err := s.finishStoredRecord(ctx, terminalJobName(job.ID), encoded); err != nil {
		return job, 0, false, err
	}
	if err := s.deleteFinishedActive(ctx, activeJobName(job.ID), activeGeneration, until); err != nil && !errors.Is(err, ErrPrecondition) {
		return job, 0, false, err
	}
	return job, 0, false, nil
}

// The terminal copy exists. Only a managed lease permits retrying removal
// of its active generation. A successor's record must survive every attempt.
func (s *Service) deleteFinishedActive(ctx context.Context, name string, generation int64, until time.Time) error {
	if generation <= 0 {
		return errLeaseLost
	}
	if until.IsZero() {
		return s.deleteObject(ctx, name, generation)
	}
	deadline := time.Now().Add(until.Sub(s.now()))
	deleteCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	limit, _ := deleteCtx.Deadline()
	for attempt := 0; ; attempt++ {
		if err := deleteCtx.Err(); err != nil {
			return err
		}
		if !s.now().Before(until) || time.Until(limit) <= 0 {
			return errLeaseLost
		}
		err := s.deleteObject(deleteCtx, name, generation)
		if err != ErrThrottled || attempt == managedWriteAttempts-1 {
			return err
		}
		delay, err := managedRetryDelay(attempt)
		if err != nil {
			return err
		}
		if delay >= min(until.Sub(s.now()), time.Until(limit)) {
			return errLeaseLost
		}
		if err := s.managedWait(deleteCtx, delay); err != nil {
			return err
		}
	}
}

// usesManagedLease reports whether an expiring job's lease writes are paced.
// A job with provider-native state, or whose state cannot be read, keeps the
// original lease path.
func (s *Service) usesManagedLease(ctx context.Context, meta job) bool {
	if s.nativeAuthorizer == nil {
		return true
	}
	_, _, found, err := s.loadNativeState(ctx, meta.ID)
	return err == nil && !found
}

func managedCompletionCapacity(pending, workers int) int {
	return max(workers, min(pending, 1024))
}

func (s *Service) process(ctx context.Context, job job, generation int64) error {
	// A sealed managed job takes the sealed run, which finishes it, before
	// anything else of this pass. The run holds its own lease and heartbeat
	// on the record, so this pass starts neither, and the job never reaches
	// the provider-native path or today's execution of items.
	if sealedManagedJob(job) {
		return sealedJobFailure(s.processAndFinishSealed(ctx, job, job.storage, generation))
	}
	ctx = storageContext(ctx, job.storage)
	// The claimed run's own work (its input, its results and states) is the
	// claim's; the lease's writes of the record are rewrites.
	ctx = shadowContext(ctx, job.side, ShadowClaim)
	remaining := time.Unix(job.ExpiresAt, 0).Sub(s.now())
	if remaining <= 0 {
		return context.DeadlineExceeded
	}
	processCtx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	// process runs only right after claim, which has just written the lease
	// (runAvailable), so the pass writes nothing at its start. It begins on the
	// original lease path, so provider-native submission and polling write as
	// before; the active record's writes are paced from the moment managed item
	// work starts (below), which is where one write per completed item came from.
	lease := s.newJobLease(job, generation, false)
	if time.Until(lease.deadline()) <= 0 {
		return errLeaseLost
	}
	stopHeartbeat := lease.maintain(processCtx, cancel)
	defer stopHeartbeat()
	if nextAttemptAt, deferred, err := s.nativeDeferred(processCtx, job.ID); err != nil {
		return err
	} else if deferred {
		stopHeartbeat()
		return lease.releaseAt(processCtx, nextAttemptAt)
	}

	input, err := s.store.Get(processCtx, job.InputObject)
	if err != nil {
		return err
	}
	plaintext, err := s.openArtifact(processCtx, job.ID, "input", input.Name, input.Data)
	if err != nil {
		return err
	}
	var payload encryptedPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		clear(plaintext)
		return err
	}
	clear(plaintext)
	defer clearRequests(payload.Requests)
	if payload.APIKeyLookupHash != job.OwnerLookupHash || len(payload.Requests) != job.RequestCounts.Total {
		return fmt.Errorf("batch input metadata mismatch")
	}

	states, pending, err := s.loadItemStatesAndPending(processCtx, job)
	if err != nil {
		return err
	}
	job.RequestCounts = countsForStates(states)
	// The recovered counts go out with the lease's next write (a heartbeat, a
	// provider-native update or managed progress) instead of a write of their
	// own; item results and states remain the durable record.
	lease.mu.Lock()
	lease.job.RequestCounts = job.RequestCounts
	lease.mu.Unlock()

	_, _, hasNativeState, err := s.loadNativeState(processCtx, job.ID)
	if err != nil {
		return err
	}
	managed, givenBack := !hasNativeState, false
	if len(pending) > 0 || hasNativeState {
		outcome, err := s.tryNative(
			processCtx, job, payload.APIKeyLookupHash, pending, payload.Requests,
		)
		if errors.Is(err, errItemLeft) {
			// The claim can have been a moment ago, and storage throttles
			// writes of one object that follow each other so soon.
			stopHeartbeat()
			lease.paceWrites()
			return lease.release(processCtx)
		}
		if err != nil {
			if outcome == nativePending {
				stopHeartbeat()
				if releaseErr := lease.releaseAt(processCtx, s.nativeNextAttemptAt(processCtx, job.ID)); releaseErr != nil {
					return errors.Join(err, releaseErr)
				}
			}
			return err
		}
		if outcome == nativePending {
			stopHeartbeat()
			return lease.releaseAt(processCtx, s.nativeNextAttemptAt(processCtx, job.ID))
		}
		if outcome == nativeCompleted {
			managed = false
			states, pending, err = s.loadItemStatesAndPending(processCtx, job)
			if err != nil {
				return err
			}
			if len(pending) != 0 {
				return fmt.Errorf("native batch completed with %d missing item checkpoints", len(pending))
			}
			if err := lease.update(processCtx, func(meta *jobMetadata) {
				meta.RequestCounts = countsForStates(states)
			}); err != nil {
				return err
			}
		} else if outcome == nativeManagedFallback {
			managed, givenBack = true, true
			// Native reconciliation may have checkpointed some provider results
			// before falling back. Refresh the pending set so managed execution
			// never repeats a result that was already settled and made durable.
			states, pending, err = s.loadItemStatesAndPending(processCtx, job)
			if err != nil {
				return err
			}
		}
	}

	// Managed item work starts here: from now on every write of the active
	// record is paced and a throttling answer is retried. wroteAt already
	// holds the last write, so the first paced write waits only what is left
	// of the gap.
	if !lease.managed {
		stopHeartbeat()
		lease.paceWrites()
		stopHeartbeat = lease.maintain(processCtx, cancel)
		defer stopHeartbeat()
	}
	if givenBack {
		// The way back from a provider's batch takes calls to the control plane
		// and to storage. This write asks whether the job is still this
		// worker's before an item is run.
		if err := lease.update(processCtx, func(meta *jobMetadata) {
			meta.RequestCounts = countsForStates(states)
		}); err != nil {
			return err
		}
	}

	type completedItem struct {
		index int
		state itemState
		err   error
	}
	workerCtx, stopWorkers := context.WithCancel(processCtx)
	defer stopWorkers()
	workerCount := min(s.concurrency, len(pending))
	// Room for completions that arrive while a paced write waits, so workers
	// keep going; each one's result is already durable.
	completed := make(chan completedItem, managedCompletionCapacity(len(pending), workerCount))
	work := make(chan int)
	var wg sync.WaitGroup
	// left: at least one item was left in this pass (errItemLeft).
	var left atomic.Bool
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer panicguard.Catch("batch_item", "", func(err error) {
				select {
				case completed <- completedItem{err: err}:
				case <-workerCtx.Done():
				}
			})
			for index := range work {
				state, err := s.executeAndCheckpoint(workerCtx, job, payload.APIKeyLookupHash, index, payload.Requests[index])
				if errors.Is(err, errItemLeft) {
					left.Store(true)
					return
				}
				select {
				case completed <- completedItem{index: index, state: state, err: err}:
				case <-workerCtx.Done():
					return
				}
				if err != nil {
					return
				}
			}
		}()
	}
	go func() {
		defer close(work)
		for _, index := range pending {
			select {
			case work <- index:
			case <-workerCtx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(completed)
	}()
	// However this ends, the workers have ended before the input is cleared.
	defer func() {
		stopWorkers()
		for range completed {
		}
	}()

	var processErr error
	collect := func(item completedItem) {
		if item.err != nil && processErr == nil {
			processErr = item.err
			stopWorkers()
		}
		if processErr == nil {
			states[item.index] = item.state
		}
	}
	// Drain ready checkpoints after pacing and on each retry. The last
	// complete set goes directly to finalizing, including failed items.
	progress := func() (RequestCounts, error) {
		for {
			select {
			case ready, ok := <-completed:
				if !ok {
					return countsForStates(states), processErr
				}
				collect(ready)
			default:
				return countsForStates(states), processErr
			}
		}
	}
	for item := range completed {
		collect(item)
		if processErr != nil {
			continue
		}
		if err := lease.progress(processCtx, progress); err != nil {
			processErr = err
			stopWorkers()
		}
	}
	if processErr != nil {
		return processErr
	}
	if left.Load() {
		// The items in work have ended and are stored.
		stopHeartbeat()
		return lease.release(processCtx)
	}
	if len(pending) == 0 {
		// A recovered job can already have every checkpoint.
		if err := lease.progress(processCtx, progress); err != nil {
			return err
		}
	}
	stopHeartbeat()
	job, generation, limit := lease.snapshotWithLimit(managed)
	if job.Status != StatusFinalizing {
		return fmt.Errorf("batch: missing item checkpoints")
	}
	job.Usage = aggregateUsageStates(states)
	job.Status = StatusCompleted
	finalized := s.now().Unix()
	job.FinalizedAt = &finalized
	_, _, _, err = s.finishTerminal(processCtx, job, generation, ShadowFinishing, limit)
	if err == nil {
		s.logf("batch.completed id=%q total=%d completed=%d failed=%d cost_microdollars=%d", job.ID, job.RequestCounts.Total, job.RequestCounts.Completed, job.RequestCounts.Failed, job.Usage.CostMicrodollars)
	}
	return err
}

// executeAndCheckpoint runs an item as an ordinary request and stores its
// result. Every such request of a managed job begins here, also one that a
// provider-native batch did not answer. errItemLeft: it was not begun.
func (s *Service) executeAndCheckpoint(
	ctx context.Context,
	job job,
	apiKeyLookupHash string,
	index int,
	request Request,
) (itemState, error) {
	if s.draining() {
		return itemState{}, errItemLeft
	}
	result := s.executeItem(ctx, job, apiKeyLookupHash, index, request)
	err := s.storeItemCheckpoint(ctx, job.ID, index, result)
	if errors.Is(err, ErrPrecondition) {
		var stored StoredObject
		stored, err = s.store.Get(ctx, itemResultName(job.ID, index))
		if err == nil {
			result, err = s.openItemResult(ctx, job.ID, index, stored.Data)
		}
		if err == nil {
			err = s.storeItemStateCheckpoint(ctx, job.ID, index, stateForResult(result))
		}
	}
	if err != nil {
		return itemState{}, err
	}
	return stateForResult(result), nil
}

func (s *Service) openItemResult(ctx context.Context, batchID string, index int, encoded []byte) (Result, error) {
	return s.openItemResultAt(ctx, batchID, index, itemResultName(batchID, index), encoded)
}
func (s *Service) openItemResultAt(ctx context.Context, batchID string, index int, name string, encoded []byte) (Result, error) {
	plaintext, err := s.openArtifact(ctx, batchID, itemResultKind(index), name, encoded)
	if err != nil {
		return Result{}, err
	}
	defer clear(plaintext)
	var checkpoint itemCheckpoint
	if err := json.Unmarshal(plaintext, &checkpoint); err != nil {
		return Result{}, err
	}
	checkpoint.Usage.CostMicrodollars = checkpoint.CostMicrodollars
	checkpoint.Usage.GenerationID = checkpoint.GenerationID
	checkpoint.Usage.Provider = checkpoint.Provider
	checkpoint.Usage.Region = checkpoint.Region
	checkpoint.Result.Usage = checkpoint.Usage
	return checkpoint.Result, nil
}

func (s *Service) openItemState(ctx context.Context, batchID string, index int, encoded []byte) (itemState, error) {
	plaintext, err := s.openArtifact(ctx, batchID, itemStateKind(index), itemStateName(batchID, index), encoded)
	if err != nil {
		return itemState{}, err
	}
	defer clear(plaintext)
	return unmarshalItemStateCheckpoint(plaintext)
}

func (s *Service) executeItem(ctx context.Context, job job, apiKeyLookupHash string, index int, item Request) Result {
	result, _ := s.executeItemWithError(ctx, job, apiKeyLookupHash, index, item)
	return result
}

// executeItemWithError is executeItem that also returns the executor's error,
// for the sealed run, which tells a response too large to return from the
// other failures. The result is executeItem's in every case.
func (s *Service) executeItemWithError(ctx context.Context, job job, apiKeyLookupHash string, index int, item Request) (result Result, failure error) {
	defer clear(item.Body)
	started := time.Now()
	result = Result{ID: resultID(job.ID, item.CustomID), CustomID: item.CustomID}
	// The item has run, and can have been charged for. It gets this end and is not run
	// again, as after any other failure.
	defer panicguard.Catch("batch_item", "", func(err error) {
		result, failure = itemThatFailed(result, err), err
	})
	status, requestID, body, attempts, err := s.invokeOnce(ctx, job, apiKeyLookupHash, index, item.Body)
	if errors.Is(err, errSealedTooLateToStart) {
		// A sealed item refused at the handoff did not start: it has no
		// answer and no end to log.
		return result, err
	}
	if err != nil {
		result.Error = map[string]any{
			"message": err.Error(),
			"type":    "server_error",
			"code":    "batch_request_failed",
		}
		s.logItemEnd(job.ID, index, 0, attempts, "transport_error", time.Since(started), Usage{})
		return result, err
	}
	defer clear(body)
	if status < 200 || status >= 300 {
		result.Error = errorFromResponse(status, body)
		s.logItemEnd(job.ID, index, status, attempts, "http_error", time.Since(started), Usage{})
		return result, nil
	}
	decoded, err := decodeJSONValue(body)
	if err != nil {
		result.Error = map[string]any{
			"message": "upstream returned invalid JSON",
			"type":    "server_error",
			"code":    "invalid_upstream_response",
		}
		s.logItemEnd(job.ID, index, status, attempts, "invalid_response", time.Since(started), Usage{})
		return result, nil
	}
	result.Response = &ResultResponse{StatusCode: status, RequestID: requestID, Body: decoded}
	result.Usage = usageFromBody(decoded)
	s.logItemEnd(job.ID, index, status, attempts, "success", time.Since(started), result.Usage)
	return result, nil
}

// itemThatFailed is the result of an item whose run ended without an answer.
func itemThatFailed(result Result, err error) Result {
	return Result{ID: result.ID, CustomID: result.CustomID, Error: map[string]any{
		"message": err.Error(),
		"type":    "server_error",
		"code":    "batch_request_failed",
	}}
}

func (s *Service) logItemEnd(batchID string, index, status, attempts int, outcome string, elapsed time.Duration, usage Usage) {
	// The item's end stands, whatever becomes of its line.
	defer panicguard.Catch("batch_log", "", nil)
	s.logf(
		"batch.item_end id=%q index=%d status=%d attempts=%d outcome=%q elapsed_ms=%d prompt_tokens=%d completion_tokens=%d cost_microdollars=%d is_byok=%t",
		batchID,
		index,
		status,
		attempts,
		outcome,
		elapsed.Milliseconds(),
		usage.PromptTokens,
		usage.CompletionTokens,
		usage.CostMicrodollars,
		usage.IsBYOK,
	)
}

func (s *Service) invokeOnce(ctx context.Context, job job, apiKeyLookupHash string, index int, body []byte) (int, string, []byte, int, error) {
	// The ordinary enclave path already performs provider fallback. Once it
	// returns, its authorization has been settled or refunded. Retrying that
	// whole path here could reuse a terminal authorization and invoke a provider
	// without a fresh billable reservation, so a final HTTP error becomes this
	// item's stable error result.
	idempotencyKey := fmt.Sprintf("tr-batch:%s:%d", job.ID, index)
	status, requestID, responseBody, err := s.executor.Execute(ctx, apiKeyLookupHash, job.Endpoint, body, idempotencyKey)
	if err != nil {
		return 0, "", nil, 1, err
	}
	if len(responseBody) > maxResponseBytes {
		return 0, "", nil, 1, fmt.Errorf("batch response too large")
	}
	requestID = strings.TrimSpace(requestID)
	if requestID == "" {
		requestID = bodyRequestID(responseBody)
	}
	if requestID == "" {
		requestID = randomID("request_", 12)
	}
	return status, requestID, responseBody, 1, nil
}

func usageFromBody(body any) Usage {
	payload, _ := body.(map[string]any)
	usageMap, _ := payload["usage"].(map[string]any)
	input := intValue(usageMap, "prompt_tokens", "input_tokens")
	output := intValue(usageMap, "completion_tokens", "output_tokens")
	cost := intValue(usageMap, "cost_microdollars", "total_cost_microdollars")
	providerUsage, _ := usageMap["provider_usage"].(map[string]any)
	isBYOK := strings.EqualFold(stringValue(providerUsage, "usage_type"), "byok")
	return Usage{
		PromptTokens:     input,
		CompletionTokens: output,
		TotalTokens:      input + output,
		CostMicrodollars: cost,
		Cost:             float64(cost) / 1_000_000,
		IsBYOK:           isBYOK,
	}
}

func decodeJSONValue(data []byte) (any, error) {
	if !json.Valid(data) {
		return nil, fmt.Errorf("invalid JSON")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	return value, nil
}

func stateForResult(result Result) itemState {
	return itemState{
		finished: result.Response != nil || result.Error != nil,
		failed:   result.Response == nil && result.Error != nil,
		usage:    result.Usage,
	}
}

func countsForStates(states []itemState) RequestCounts {
	counts := RequestCounts{Total: len(states)}
	for _, state := range states {
		if !state.finished {
			continue
		}
		if state.failed {
			counts.Failed++
		} else {
			counts.Completed++
		}
	}
	return counts
}

func aggregateUsageStates(states []itemState) *Usage {
	usage := &Usage{IsBYOK: true}
	contributors := 0
	for _, state := range states {
		if !state.finished {
			continue
		}
		// A settlement may commit before its provider result checkpoint is
		// durable. Recovery deliberately records that item as failed while
		// preserving the real charge. Include such charged failures in aggregate
		// usage; ordinary failed items carry zero usage and remain excluded.
		if state.failed && state.usage.PromptTokens == 0 &&
			state.usage.CompletionTokens == 0 && state.usage.CostMicrodollars == 0 {
			continue
		}
		contributors++
		usage.PromptTokens += state.usage.PromptTokens
		usage.CompletionTokens += state.usage.CompletionTokens
		usage.CostMicrodollars += state.usage.CostMicrodollars
		usage.IsBYOK = usage.IsBYOK && state.usage.IsBYOK
	}
	if contributors == 0 {
		usage.IsBYOK = false
	}
	usage.TotalTokens = usage.PromptTokens + usage.CompletionTokens
	usage.Cost = float64(usage.CostMicrodollars) / 1_000_000
	return usage
}

func errorFromResponse(status int, body []byte) any {
	value, err := decodeJSONValue(body)
	decoded, _ := value.(map[string]any)
	if err == nil {
		if errValue, ok := decoded["error"]; ok {
			return errValue
		}
	}
	return map[string]any{
		"message": fmt.Sprintf("request failed with HTTP %d", status),
		"type":    "api_error",
		"code":    "batch_request_failed",
	}
}

func intValue(values map[string]any, keys ...string) int {
	for _, key := range keys {
		switch value := values[key].(type) {
		case float64:
			return int(value)
		case int:
			return value
		case json.Number:
			n, _ := value.Int64()
			return int(n)
		}
	}
	return 0
}

func stringValue(values map[string]any, key string) string {
	value, _ := values[key].(string)
	return value
}

func bodyRequestID(body []byte) string {
	value, err := decodeJSONValue(body)
	if err != nil {
		return ""
	}
	decoded, _ := value.(map[string]any)
	id, _ := decoded["id"].(string)
	return id
}

func decodeJob(data []byte) (job, error) {
	var job job
	if err := json.Unmarshal(data, &job); err != nil {
		return job, err
	}
	if !validBatchID(job.ID) || !validLookupHash(job.OwnerLookupHash) ||
		job.Pool != nil ||
		job.Object != ObjectType || job.CompletionWindow != CompletionWindow ||
		job.InputObject != inputObjectName(job.ID) ||
		(job.ResultsObject != "" && job.ResultsObject != finalResultsName(job.ID)) ||
		job.Model == "" || job.CreatedAt <= 0 || job.ExpiresAt != job.CreatedAt+int64((24*time.Hour)/time.Second) ||
		job.RequestCounts.Total <= 0 || job.RequestCounts.Completed < 0 || job.RequestCounts.Failed < 0 ||
		job.RequestCounts.Completed+job.RequestCounts.Failed > job.RequestCounts.Total {
		return job, fmt.Errorf("invalid batch metadata")
	}
	if _, ok := supportedEndpoints[job.Endpoint]; !ok || !validBatchStatus(job.Status) {
		return job, fmt.Errorf("invalid batch metadata")
	}
	return job, nil
}

func validLookupHash(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func validBatchStatus(value string) bool {
	switch value {
	case StatusValidating, StatusInProgress, StatusFinalizing, StatusCompleted,
		StatusFailed, StatusExpired, StatusCancelling, StatusCancelled:
		return true
	default:
		return false
	}
}

func activeJobName(id string) string    { return activePrefix + id + ".json" }
func terminalJobName(id string) string  { return terminalPrefix + id + ".json" }
func inputObjectName(id string) string  { return artifactPrefix + id + "/input.enc" }
func finalResultsName(id string) string { return artifactPrefix + id + "/results.enc" }
func itemResultName(id string, index int) string {
	return fmt.Sprintf("%s%s/items/%08d.enc", artifactPrefix, id, index)
}
func itemStateName(id string, index int) string {
	return fmt.Sprintf("%s%s/states/%08d.enc", artifactPrefix, id, index)
}

func itemResultPrefix(id string) string { return artifactPrefix + id + "/items/" }

func (s *Service) listItemResultPresence(
	ctx context.Context,
	batchID string,
	total int,
) ([]bool, error) {
	return s.listItemResultPresenceAt(ctx, batchID, total, itemResultPrefix(batchID), itemResultName)
}

func (s *Service) listItemResultPresenceAt(
	ctx context.Context,
	batchID string,
	total int,
	prefix string,
	nameForIndex func(string, int) string,
) ([]bool, error) {
	present := make([]bool, total)
	pageToken := ""
	for {
		objects, nextPageToken, err := s.store.List(
			ctx, prefix, maxItemResultScan, pageToken,
		)
		if err != nil {
			return nil, err
		}
		for _, object := range objects {
			base := strings.TrimPrefix(object.Name, prefix)
			if base == object.Name || !strings.HasSuffix(base, ".enc") {
				return nil, fmt.Errorf("batch item result object name is invalid")
			}
			rawIndex := strings.TrimSuffix(base, ".enc")
			index, parseErr := strconv.Atoi(rawIndex)
			if parseErr != nil || index < 0 || index >= total || object.Name != nameForIndex(batchID, index) {
				return nil, fmt.Errorf("batch item result object index is invalid")
			}
			if present[index] {
				return nil, fmt.Errorf("batch item result object is duplicated")
			}
			present[index] = true
		}
		if nextPageToken == "" {
			return present, nil
		}
		if nextPageToken == pageToken {
			return nil, fmt.Errorf("batch item result listing did not advance")
		}
		pageToken = nextPageToken
	}
}

func (s *Service) loadListedItemStates(
	ctx context.Context,
	batchID string,
	present []bool,
) ([]itemState, error) {
	return s.loadPresentItemStates(ctx, present, func(workCtx context.Context, index int) (itemState, error) {
		stored, err := s.store.Get(workCtx, itemStateName(batchID, index))
		var state itemState
		if err == nil {
			state, err = s.openItemState(workCtx, batchID, index, stored.Data)
		} else if errors.Is(err, ErrNotFound) {
			// A crash can leave the full result durable before its compact
			// state companion. Repair from the source-of-truth result.
			stored, err = s.store.Get(workCtx, itemResultName(batchID, index))
			if err == nil {
				var result Result
				result, err = s.openItemResult(workCtx, batchID, index, stored.Data)
				state = stateForResult(result)
			}
			if err == nil {
				err = s.storeItemStateCheckpoint(workCtx, batchID, index, state)
			}
		}
		return state, err
	})
}

// loadPresentItemStates loads the state of every present item with load, on
// up to the service's concurrency at once, and stops at the first error.
func (s *Service) loadPresentItemStates(
	ctx context.Context,
	present []bool,
	load func(ctx context.Context, index int) (itemState, error),
) ([]itemState, error) {
	type loadedItem struct {
		index int
		state itemState
		err   error
	}
	count := 0
	for _, exists := range present {
		if exists {
			count++
		}
	}
	loaded := make([]itemState, len(present))
	if count == 0 {
		return loaded, nil
	}
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	workers := min(max(1, s.concurrency), count)
	indexes := make(chan int)
	completed := make(chan loadedItem, workers)
	var wait sync.WaitGroup
	for range workers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			defer panicguard.Catch("batch_load", "", func(err error) {
				select {
				case completed <- loadedItem{err: err}:
				case <-workCtx.Done():
				}
			})
			for index := range indexes {
				state, err := load(workCtx, index)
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
		for index, exists := range present {
			if !exists {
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
		wait.Wait()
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

func (s *Service) loadItemStatesAndPending(
	ctx context.Context,
	job job,
) ([]itemState, []int, error) {
	present, err := s.listItemResultPresence(ctx, job.ID, job.RequestCounts.Total)
	if err != nil {
		return nil, nil, err
	}
	states, err := s.loadListedItemStates(ctx, job.ID, present)
	if err != nil {
		return nil, nil, err
	}
	pending := make([]int, 0, len(present))
	for index, exists := range present {
		if !exists {
			pending = append(pending, index)
		}
	}
	return states, pending, nil
}
func itemResultKind(index int) string { return fmt.Sprintf("result:%d", index) }
func itemStateKind(index int) string  { return fmt.Sprintf("state:%d", index) }

func resultID(batchID, customID string) string {
	sum := sha256.Sum256([]byte(batchID + "\x00" + customID))
	return "batch_req_" + hex.EncodeToString(sum[:12])
}

func randomID(prefix string, size int) string {
	buffer := make([]byte, size)
	if _, err := rand.Read(buffer); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return prefix + hex.EncodeToString(buffer)
}

func validBatchID(id string) bool {
	if !strings.HasPrefix(id, "batch_") || len(id) != len("batch_")+32 {
		return false
	}
	_, err := hex.DecodeString(strings.TrimPrefix(id, "batch_"))
	return err == nil
}

func controlPlaneAPIError(err error) *APIError {
	var cpErr *trustedrouter.ControlPlaneError
	if errors.As(err, &cpErr) {
		status := cpErr.StatusCode
		if status < 400 || status > 599 {
			status = 503
		}
		message := cpErr.Message
		if message == "" {
			message = "batch authorization failed"
		}
		return &APIError{Status: status, Message: message, Type: "authentication_error", Code: cpErr.Type}
	}
	return &APIError{Status: 503, Message: "batch authorization unavailable", Type: "server_error", Code: "control_plane_unavailable"}
}

func internalAPIError(message string) *APIError {
	return &APIError{Status: 503, Message: message, Type: "server_error", Code: "batch_unavailable"}
}
