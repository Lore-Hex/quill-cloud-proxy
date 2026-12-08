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

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

const (
	auctionReadyLimit      = 500
	auctionReadyTimeLimit  = 10 * time.Second
	auctionClaimLimit      = 100
	auctionClaimMaxRounds  = 500
	auctionUnknownBatchTTL = 5 * time.Minute
	auctionUnknownBatchMax = 4096

	auctionGrantStateOpen    = "open"
	auctionGrantStateClosing = "closing"
	auctionGrantStateSettled = "settled"
	auctionGrantStateRefused = "refused"

	auctionGrantLeaseGiveUpMargin = 30 * time.Second
)

type auctionWorkerState struct {
	// Guarded by the single auctionWorkerLoop goroutine (ticks never overlap).
	quiet         bool
	quietReason   string
	lastScan      time.Time
	scanPageToken string
	// Where the last scan stopped inside its page, and the order id where
	// the last pass over the ready orders stopped (empty = the head of the
	// list). The next one goes on from there, so that entries which are due
	// again every time cannot keep the entries after them from ever being
	// reached.
	scanAfterName   string
	readyAfterOrder string

	// Bounded per-batch goroutine pool shared across ticks and scans.
	maxWorkers int
	inFlightMu sync.Mutex
	inFlight   map[string]struct{}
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

func (s *Service) tryStartAuctionBatch(ctx context.Context, batchID string, fn func(context.Context)) auctionStartStatus {
	if ctx.Err() != nil {
		return auctionStartContextDone
	}
	w := s.auctionWorker
	w.inFlightMu.Lock()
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
		fn(ctx)
	}()
	return auctionStartStarted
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

type auctionGrantSettleOutcome struct {
	ChargedMicrodollars  int64 `json:"charged_microdollars"`
	ProviderMicrodollars int64 `json:"provider_microdollars"`
	FeeMicrodollars      int64 `json:"fee_microdollars"`
}

type auctionGrantRecord struct {
	Grant         trustedrouter.AuctionClaimedGrant `json:"grant"`
	UpstreamModel string                            `json:"upstream_model,omitempty"`
	State         string                            `json:"state"`
	Settle        *auctionGrantSettleNumbers        `json:"settle,omitempty"`
	Outcome       *auctionGrantSettleOutcome        `json:"outcome,omitempty"`
}

type storedAuctionGrantRecord struct {
	record     auctionGrantRecord
	generation int64
}

func (j auctionJob) terminal() bool {
	switch j.Status {
	case StatusCompleted, StatusFailed, StatusExpired, StatusCancelled:
		return true
	default:
		return false
	}
}

type auctionJobLease struct {
	service *Service

	mu         sync.Mutex
	job        auctionJob
	generation int64
	leaseLost  atomic.Bool

	expiredOnce sync.Once
}

func (l *auctionJobLease) lost() bool {
	return l.leaseLost.Load()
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
	l.mu.Lock()
	defer l.mu.Unlock()
	end := time.Unix(l.job.LeaseUntil, 0).Add(-auctionJobLeaseMargin(l.service.lease))
	return now.Before(end)
}

// stillHeld is heldAt for the places that are about to start something for
// the job: a claim of grants, a request under a grant, a request at the spot
// price, the close of a grant. When the lease is at its end it stops this
// instance's work on the job by ending the lease's context. Nothing more is
// written to the job after that, not even to let it go: it keeps this
// instance's owner mark, and the scan takes it up again once the lease has
// run out, this instance included, with a write that storage has to accept.
func (l *auctionJobLease) stillHeld(now time.Time, cancel context.CancelFunc) bool {
	if l.heldAt(now) {
		return true
	}
	l.expiredOnce.Do(func() {
		job, _ := l.snapshot()
		l.service.logf("batch.auction_job_lease_expired id=%q order_id=%q", job.ID, job.OrderID)
	})
	cancel()
	return false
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
	// along.
	next := l.job
	if mutate != nil {
		mutate(&next)
	}
	next.LeaseOwner = l.service.workerID
	next.LeaseUntil = l.service.now().Add(l.service.lease).Unix()
	next.Results = nil
	return l.put(ctx, next)
}

// put writes next as the active job under the lease's generation and keeps
// it as the lease's copy only when storage took it. The caller holds l.mu.
func (l *auctionJobLease) put(ctx context.Context, next auctionJob) error {
	encoded, err := json.Marshal(next)
	if err != nil {
		return err
	}
	updated, err := l.service.store.Put(
		ctx,
		auctionActiveJobName(next.ID),
		encoded,
		PutCondition{Generation: l.generation},
	)
	if errors.Is(err, ErrPrecondition) {
		l.leaseLost.Store(true)
		return errLeaseLost
	}
	if err != nil {
		return err
	}
	l.job = next
	l.generation = updated.Generation
	return nil
}

func (l *auctionJobLease) release(ctx context.Context) error {
	return l.releaseAt(ctx, 0)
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
	return l.put(ctx, next)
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
		wait := l.service.auctionLeaseWait
		if wait == nil {
			wait = auctionSleepDefault
		}
		for {
			if err := wait(waitCtx, interval); err != nil {
				return
			}
			if err := l.update(ctx, nil); err != nil {
				reason := "store_error"
				if errors.Is(err, errLeaseLost) {
					reason = "lease_lost"
				}
				job, _ := l.snapshot()
				l.service.logf("batch.auction_lease_renewal_failed id=%q order_id=%q reason=%q", job.ID, job.OrderID, reason)
				cancel()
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
	if s.auction == nil || s.auctionWorker == nil {
		return
	}
	defer s.auctionWorker.wg.Wait()
	for {
		if ctx.Err() != nil {
			return
		}
		wait := s.runAuctionTick(ctx)
		if err := s.auctionWait(ctx, wait); err != nil {
			return
		}
	}
}

func (s *Service) runAuctionTick(ctx context.Context) time.Duration {
	if s.auction == nil || s.auctionWorker == nil {
		return defaultAuctionQuietPollInterval
	}
	tickStart := s.now()
	startPlace := s.auctionWorker.readyAfterOrder
	after := startPlace
	wrapped := false

	for page := 0; ; page++ {
		if page > 0 && (ctx.Err() != nil || s.auctionWorker.isPoolFull() || s.now().Sub(tickStart) >= auctionReadyTimeLimit) {
			return s.auction.LivePollInterval
		}
		orders, err := s.listAuctionReadyOrders(ctx, after)
		if err != nil {
			if ctx.Err() == nil {
				s.enterAuctionQuiet(err)
			}
			return s.auction.QuietPollInterval
		}
		if page == 0 {
			s.enterAuctionLive()
			// A scan that is due goes before the ready pass of its tick, and its
			// interval counts as used only when the scan could look at storage.
			// Otherwise ready orders, which are handed out on every tick, could take
			// every free worker each time a scan is due, and the work only the scan
			// finds (registrations left unfinished, deadlines, jobs to take up
			// again) would never start. In the other ticks the ready pass has the
			// free workers to itself.
			now := s.now()
			if s.auctionWorker.lastScan.IsZero() || now.Sub(s.auctionWorker.lastScan) >= s.auction.ScanInterval {
				if s.runAuctionScan(ctx) {
					s.auctionWorker.lastScan = now
				}
			}
			if ctx.Err() != nil || s.auctionWorker.isPoolFull() {
				return s.auction.LivePollInterval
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
	res, err := s.auction.Grants.AuctionOrdersReady(ctx, trustedrouter.AuctionOrdersReadyRequest{
		Limit:        auctionReadyLimit,
		AfterOrderID: afterOrderID,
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
	updated, err := s.store.Put(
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
	return &auctionJobLease{service: s, job: aj, generation: updated.Generation}, true, nil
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
	aj, err := decodeAuctionJob(stored.Data)
	if err != nil || aj.State != auctionStateRegistered || aj.terminal() {
		return
	}
	if s.now().Unix() >= aj.ExpiresAt {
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

	states, pending, err := s.loadAuctionItemStatesAndPending(leaseCtx, aj)
	if err != nil {
		releaseLease(true)
		return
	}
	if err := s.syncAuctionJobCounts(leaseCtx, lease, states); err != nil {
		releaseLease(true)
		return
	}

	resumedOpen, retry, err := s.resumeAuctionGrantRecords(leaseCtx, cancelLease, lease, aj, states)
	if err != nil {
		releaseLease(retry)
		return
	}
	defer stopAuctionGrantRenewers(resumedOpen)
	for _, item := range resumedOpen {
		if leaseCtx.Err() != nil {
			return
		}
		if len(pending) > 0 && !item.renewer.lost() {
			if err := s.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, &pending, item.rec, item.renewer); err != nil {
				releaseLease(true)
				return
			}
		}
		if leaseCtx.Err() != nil {
			return
		}
		item.renewer.stop()
		if retry, err := s.closeRunAuctionGrant(leaseCtx, cancelLease, lease, aj, states, item.rec); err != nil {
			releaseLease(retry)
			return
		}
	}

	if retry, err := s.claimAndRunAuctionGrants(leaseCtx, cancelLease, lease, aj, payload, states, &pending, true); err != nil {
		releaseLease(retry)
		return
	}
	if leaseCtx.Err() != nil {
		return
	}

	if len(pending) == 0 {
		if err := s.finishAuctionBatch(ctx, leaseCtx, lease, stopHeartbeat, aj, states, StatusCompleted); err != nil {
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
	input, err := s.store.Get(ctx, aj.InputObject)
	if err != nil {
		return auctionEncryptedPayload{}, err
	}
	plaintext, err := s.protector.Open(ctx, aj.ID, "input", input.Data)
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

func (s *Service) syncAuctionJobCounts(ctx context.Context, lease *auctionJobLease, states []auctionItemState) error {
	counts := countsForAuctionStates(states)
	return lease.update(ctx, func(meta *auctionJob) {
		meta.RequestCounts = counts
	})
}

type activeAuctionGrant struct {
	rec     *storedAuctionGrantRecord
	renewer *auctionGrantRenewer
}

func stopAuctionGrantRenewers(grants []activeAuctionGrant) {
	for _, g := range grants {
		if g.renewer != nil {
			g.renewer.stop()
		}
	}
}

func (s *Service) resumeAuctionGrantRecords(
	ctx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	states []auctionItemState,
) ([]activeAuctionGrant, bool, error) {
	records, err := s.listAuctionGrantRecords(ctx, aj.ID)
	if err != nil {
		return nil, true, err
	}
	// Settle every record already in "closing" before renewing any "open" record.
	for _, rec := range records {
		if rec.record.State != auctionGrantStateClosing {
			continue
		}
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		if retry, err := s.settleRecordedAuctionGrant(ctx, aj, rec); err != nil {
			return nil, retry, err
		}
	}
	var resumedOpen []activeAuctionGrant
	for _, rec := range records {
		if rec.record.State != auctionGrantStateOpen {
			continue
		}
		if ctx.Err() != nil {
			stopAuctionGrantRenewers(resumedOpen)
			return nil, false, ctx.Err()
		}
		renewSentAt := s.now()
		renewRes, err := s.auction.Grants.AuctionGrantRenew(ctx, trustedrouter.AuctionGrantRenewRequest{
			GrantID:      rec.record.Grant.GrantID,
			GatewayID:    auctionGatewayID(aj.ID),
			LeaseSeconds: s.auction.GrantLeaseSeconds,
		})
		if err == nil {
			if renewRes != nil && renewRes.LeaseExpiresAt != "" {
				rec.record.Grant.LeaseExpiresAt = renewRes.LeaseExpiresAt
			}
			// Taking an open grant up is a write of its record. A grant is
			// closed with a write under the record's generation, so after
			// this one an instance that held the grant before, and may
			// still be running a request under it, can no longer close it
			// with what it counted. For the same reason the record is not
			// written by an instance whose job lease is at its end: it would
			// keep the one that holds the job from closing the grant.
			if !lease.stillHeld(s.now(), cancelLease) {
				stopAuctionGrantRenewers(resumedOpen)
				return nil, false, errLeaseLost
			}
			if err := s.updateAuctionGrantRecord(ctx, aj.ID, rec); err != nil {
				stopAuctionGrantRenewers(resumedOpen)
				return nil, true, err
			}
			renewer := s.startAuctionGrantRenewer(ctx, aj.ID, rec.record.Grant.GrantID, renewSentAt)
			resumedOpen = append(resumedOpen, activeAuctionGrant{rec: rec, renewer: renewer})
			continue
		}
		if _, definite := isAuctionControlPlaneDefiniteRefusal(err); definite {
			// The renewals before this answer may have taken the job's lease
			// to its end.
			if retry, settleErr := s.closeRunAuctionGrant(ctx, cancelLease, lease, aj, states, rec); settleErr != nil {
				stopAuctionGrantRenewers(resumedOpen)
				return nil, retry, settleErr
			}
			continue
		}
		stopAuctionGrantRenewers(resumedOpen)
		return nil, true, err
	}
	return resumedOpen, false, nil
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
		if stopAtDeadline && s.now().Unix() >= aj.ExpiresAt {
			return false, nil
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
			return true, err
		}
		if res == nil || len(res.Grants) == 0 {
			return false, nil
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
	// Record every valid grant durably (create-only) and start its renewal
	// immediately so waiting grants keep their leases while earlier ones run.
	var toRun []activeAuctionGrant
	defer func() { stopAuctionGrantRenewers(toRun) }()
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
		upstream, _ := s.auction.Route(g.Provider, g.Model)
		rec, existing, err := s.createAuctionGrantRecord(leaseCtx, aj.ID, g, upstream)
		if err != nil {
			return true, err
		}
		if existing {
			switch rec.record.State {
			case auctionGrantStateSettled, auctionGrantStateRefused:
				continue
			case auctionGrantStateClosing:
				if retry, settleErr := s.settleRecordedAuctionGrant(leaseCtx, aj, rec); settleErr != nil {
					return retry, settleErr
				}
				continue
			default:
				// An open record that was already there was written by
				// another run of this job, which may still be going on: it
				// is taken up with a write, as on resume.
				if !lease.stillHeld(s.now(), cancelLease) {
					return false, errLeaseLost
				}
				if err := s.updateAuctionGrantRecord(leaseCtx, aj.ID, rec); err != nil {
					return true, err
				}
			}
		}
		renewer := s.startAuctionGrantRenewer(leaseCtx, aj.ID, rec.record.Grant.GrantID, claimSentAt)
		toRun = append(toRun, activeAuctionGrant{rec: rec, renewer: renewer})
	}

	for _, item := range toRun {
		if leaseCtx.Err() != nil {
			return false, leaseCtx.Err()
		}
		if len(*pending) > 0 && !item.renewer.lost() {
			if err := s.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, pending, item.rec, item.renewer); err != nil {
				return true, err
			}
		}
		if leaseCtx.Err() != nil {
			return false, leaseCtx.Err()
		}
		item.renewer.stop()
		if retry, err := s.closeRunAuctionGrant(leaseCtx, cancelLease, lease, aj, states, item.rec); err != nil {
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
	rec *storedAuctionGrantRecord,
	renewer *auctionGrantRenewer,
) error {
	if leaseCtx.Err() != nil {
		return leaseCtx.Err()
	}
	grant := rec.record.Grant
	upstream, ok := s.auction.Route(grant.Provider, grant.Model)
	if !ok {
		s.logf("batch.auction_grant_unroutable id=%q order_id=%q grant_id=%q model=%q",
			aj.ID, aj.OrderID, grant.GrantID, grant.Model)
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
		Provider:       grant.Provider,
		Model:          grant.Model,
		UpstreamModel:  upstream,
		EndpointID:     grant.Model + "@" + grant.Provider + "/prepaid",
		RevealProvider: grant.RevealProvider,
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
		index     int
		hasState  bool
		state     auctionItemState
		ambiguous bool
		storeErr  error
	}

	workerCount := min(max(1, s.concurrency), len(selected))
	work := make(chan int)
	completed := make(chan itemCompletion, workerCount)
	var wg sync.WaitGroup
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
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
					lease,
				)
				if outcome.stopGrant {
					triggerStop()
				}
				if outcome.ctxEnded || leaseCtx.Err() != nil {
					return
				}
				if outcome.overload {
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
				state, ambiguous, storeErr := s.storeAuctionItemCheckpoint(
					leaseCtx,
					aj.ID,
					index,
					outcome.result,
					outcome.grantID,
					outcome.capped,
				)
				if storeErr != nil {
					triggerStop()
				}
				select {
				case completed <- itemCompletion{
					index:     index,
					hasState:  storeErr == nil || state.finished,
					state:     state,
					ambiguous: ambiguous,
					storeErr:  storeErr,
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

	var ambiguousIndexes []int
	var fatalStoreErr error
	for item := range completed {
		if item.hasState {
			states[item.index] = item.state
			counts := countsForAuctionStates(states)
			if err := lease.update(leaseCtx, func(meta *auctionJob) {
				meta.RequestCounts = counts
			}); err != nil {
				cancelLease()
			}
		}
		if item.ambiguous {
			ambiguousIndexes = append(ambiguousIndexes, item.index)
		} else if item.storeErr != nil && !item.hasState && fatalStoreErr == nil {
			fatalStoreErr = item.storeErr
		}
	}

	if leaseCtx.Err() != nil {
		return leaseCtx.Err()
	}

	for _, idx := range ambiguousIndexes {
		stored, err := s.store.Get(leaseCtx, auctionItemResultName(aj.ID, idx))
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		cp, err := s.openAuctionItemResult(leaseCtx, aj.ID, idx, stored.Data)
		if err != nil {
			return err
		}
		state := auctionStateForCheckpoint(cp)
		_ = s.storeAuctionItemStateCheckpoint(leaseCtx, aj.ID, idx, state)
		states[idx] = state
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

	mu       sync.Mutex
	isLost   bool
	onLost   func()
	giveUpAt time.Time
}

// heldAt reports whether a request may start under the grant at now: the
// grant is not lost and now is before the moment it is given up, the lease's
// end as this gateway knows it less the margin. A run without a renewer has
// no lease to watch.
func (r *auctionGrantRenewer) heldAt(now time.Time) bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.isLost && now.Before(r.giveUpAt)
}

func (r *auctionGrantRenewer) setGiveUpAt(at time.Time) {
	r.mu.Lock()
	r.giveUpAt = at
	r.mu.Unlock()
}

func (r *auctionGrantRenewer) markLost() {
	r.mu.Lock()
	if r.isLost {
		r.mu.Unlock()
		return
	}
	r.isLost = true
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
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.isLost
}

func (r *auctionGrantRenewer) setOnLost(fn func()) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	r.onLost = fn
	lost := r.isLost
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
	leaseDuration := time.Duration(s.auction.GrantLeaseSeconds) * time.Second
	base := leaseObtainedAt
	giveUpAt := base.Add(leaseDuration - auctionGrantLeaseGiveUpMargin)
	waitCtx, stopWait := context.WithCancel(ctx)
	r := &auctionGrantRenewer{
		grantID:    grantID,
		stopWait:   stopWait,
		done:       make(chan struct{}),
		onLostHook: s.auctionOnGrantLost,
		giveUpAt:   giveUpAt,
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
		wait := s.auctionRenewWait
		if wait == nil {
			wait = auctionSleepDefault
		}
		retrying := false
		for {
			now := s.now()
			if !now.Before(giveUpAt) {
				r.markLost()
				return
			}
			// A renewal is due one interval after the lease was last
			// obtained, and no later than one retry delay before the grant
			// is given up; a retry is due one retry delay after the failed
			// try. No wait runs past the moment the grant is given up.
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
			if err := wait(waitCtx, waitDur); err != nil {
				return
			}
			renewSentAt := s.now()
			if !renewSentAt.Before(giveUpAt) {
				r.markLost()
				return
			}
			// The call itself may not outlast the moment the grant is given up.
			callCtx, cancelCall := context.WithTimeout(waitCtx, giveUpAt.Sub(renewSentAt))
			_, err := s.auction.Grants.AuctionGrantRenew(callCtx, trustedrouter.AuctionGrantRenewRequest{
				GrantID:      grantID,
				GatewayID:    auctionGatewayID(batchID),
				LeaseSeconds: s.auction.GrantLeaseSeconds,
			})
			cancelCall()
			if err == nil {
				base = renewSentAt
				giveUpAt = base.Add(leaseDuration - auctionGrantLeaseGiveUpMargin)
				r.setGiveUpAt(giveUpAt)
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
			retrying = true
		}
	}()
	return r
}

type auctionItemRunOutcome struct {
	ctxEnded   bool
	checkpoint bool
	// late says that the result was ready only after the grant was given
	// up, or only when the job's lease was at its end; it is set on every
	// outcome that carries a result to keep.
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
	lease *auctionJobLease,
) auctionItemRunOutcome {
	started := s.now()
	makeItemCtx := s.auctionItemContext
	if makeItemCtx == nil {
		makeItemCtx = context.WithTimeout
	}
	itemCtx, itemCancel := makeItemCtx(leaseCtx, s.auction.ItemTimeout)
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
	// The result is ready now. Whether it is kept is decided at this moment,
	// before a log line or anything else can take time, by two clocks. The
	// grant's lease: a grant that is lost a moment later does not unmake a
	// result that was ready while it was held. And the job's lease: once it
	// is at its end as this instance knows it, another instance may have
	// taken the job, resumed this grant and settled it, and a result stored
	// now would stand under a grant whose settlement does not count it. The
	// result's object is written create-only, not under the job's
	// generation, so storage does not refuse it: only this check does.
	readyAt := s.now()
	late := !lease.heldAt(readyAt) || !renewer.heldAt(readyAt)

	// Step 0: lease context ended (shutdown or lease lost): stay open, write and report nothing.
	if leaseCtx.Err() != nil {
		return auctionItemRunOutcome{ctxEnded: true}
	}

	result := Result{ID: resultID(aj.ID, item.CustomID), CustomID: item.CustomID}

	// Step 1: settled -> delivered.
	if outcome.Settled {
		result = buildAuctionDeliveredResult(result, status, requestID, respBody, execErr)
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

func (s *Service) createAuctionGrantRecord(
	ctx context.Context,
	batchID string,
	grant trustedrouter.AuctionClaimedGrant,
	upstreamModel string,
) (*storedAuctionGrantRecord, bool, error) {
	record := auctionGrantRecord{
		Grant:         grant,
		UpstreamModel: upstreamModel,
		State:         auctionGrantStateOpen,
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return nil, false, err
	}
	sealed, err := s.protector.Seal(ctx, batchID, auctionGrantKind(grant.GrantID), encoded)
	clear(encoded)
	if err != nil {
		return nil, false, err
	}
	stored, err := s.store.Put(
		ctx,
		auctionGrantRecordName(batchID, grant.GrantID),
		sealed,
		PutCondition{Generation: 0},
	)
	if errors.Is(err, ErrPrecondition) {
		existing, getErr := s.getAuctionGrantRecord(ctx, batchID, grant.GrantID)
		if getErr != nil {
			return nil, false, getErr
		}
		return existing, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	return &storedAuctionGrantRecord{record: record, generation: stored.Generation}, false, nil
}

func (s *Service) getAuctionGrantRecord(
	ctx context.Context,
	batchID string,
	grantID string,
) (*storedAuctionGrantRecord, error) {
	stored, err := s.store.Get(ctx, auctionGrantRecordName(batchID, grantID))
	if err != nil {
		return nil, err
	}
	plaintext, err := s.protector.Open(ctx, batchID, auctionGrantKind(grantID), stored.Data)
	if err != nil {
		return nil, err
	}
	var record auctionGrantRecord
	err = json.Unmarshal(plaintext, &record)
	clear(plaintext)
	if err != nil {
		return nil, err
	}
	return &storedAuctionGrantRecord{record: record, generation: stored.Generation}, nil
}

func (s *Service) updateAuctionGrantRecord(
	ctx context.Context,
	batchID string,
	rec *storedAuctionGrantRecord,
) error {
	encoded, err := json.Marshal(rec.record)
	if err != nil {
		return err
	}
	sealed, err := s.protector.Seal(ctx, batchID, auctionGrantKind(rec.record.Grant.GrantID), encoded)
	clear(encoded)
	if err != nil {
		return err
	}
	updated, err := s.store.Put(
		ctx,
		auctionGrantRecordName(batchID, rec.record.Grant.GrantID),
		sealed,
		PutCondition{Generation: rec.generation},
	)
	if err != nil {
		return err
	}
	rec.generation = updated.Generation
	return nil
}

func (s *Service) listAuctionGrantRecords(
	ctx context.Context,
	batchID string,
) ([]*storedAuctionGrantRecord, error) {
	prefix := auctionGrantPrefix(batchID)
	pageToken := ""
	var records []*storedAuctionGrantRecord
	for {
		objects, nextPageToken, err := s.store.List(ctx, prefix, maxItemResultScan, pageToken)
		if err != nil {
			return nil, err
		}
		for _, obj := range objects {
			base := strings.TrimPrefix(obj.Name, prefix)
			if base == obj.Name || !strings.HasSuffix(base, ".enc") {
				return nil, fmt.Errorf("auction grant record object name is invalid")
			}
			grantID := strings.TrimSuffix(base, ".enc")
			if !validAuctionGrantID(grantID) || obj.Name != auctionGrantRecordName(batchID, grantID) {
				return nil, fmt.Errorf("auction grant record grant_id is invalid")
			}
			rec, err := s.getAuctionGrantRecord(ctx, batchID, grantID)
			if err != nil {
				return nil, err
			}
			records = append(records, rec)
		}
		if nextPageToken == "" {
			return records, nil
		}
		if nextPageToken == pageToken {
			return nil, fmt.Errorf("auction grant record listing did not advance")
		}
		pageToken = nextPageToken
	}
}

// closeRunAuctionGrant closes and settles a grant this instance ran requests
// under, or was refused when it took the grant up, unless the job's lease is at its end as this instance last wrote
// it. Another instance may hold the job by then and run requests under the
// same grant, and what this instance counted would settle the grant short.
// The record stays open for whoever holds the job.
func (s *Service) closeRunAuctionGrant(
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	states []auctionItemState,
	rec *storedAuctionGrantRecord,
) (bool, error) {
	if !lease.stillHeld(s.now(), cancelLease) {
		return false, errLeaseLost
	}
	return s.closeAndSettleAuctionGrant(leaseCtx, aj, states, rec)
}

func (s *Service) closeAndSettleAuctionGrant(
	ctx context.Context,
	aj auctionJob,
	states []auctionItemState,
	rec *storedAuctionGrantRecord,
) (bool, error) {
	if rec.record.State == auctionGrantStateSettled || rec.record.State == auctionGrantStateRefused {
		return false, nil
	}
	if rec.record.State != auctionGrantStateClosing {
		numbers := settleNumbersForGrant(states, rec.record.Grant.GrantID)
		rec.record.State = auctionGrantStateClosing
		rec.record.Settle = &numbers
		if err := s.updateAuctionGrantRecord(ctx, aj.ID, rec); err != nil {
			return true, err
		}
	}
	return s.settleRecordedAuctionGrant(ctx, aj, rec)
}

func (s *Service) settleRecordedAuctionGrant(
	ctx context.Context,
	aj auctionJob,
	rec *storedAuctionGrantRecord,
) (bool, error) {
	if rec.record.Settle == nil {
		return true, fmt.Errorf("auction grant closing record missing settle numbers")
	}
	numbers := *rec.record.Settle
	res, err := s.auction.Grants.AuctionGrantSettle(ctx, trustedrouter.AuctionGrantSettleRequest{
		GrantID:           rec.record.Grant.GrantID,
		GatewayID:         auctionGatewayID(aj.ID),
		DeliveredQuantity: numbers.DeliveredQuantity,
		InputTokens:       numbers.InputTokens,
		OutputTokens:      numbers.OutputTokens,
		CachedTokens:      numbers.CachedTokens,
	})
	if err == nil {
		rec.record.State = auctionGrantStateSettled
		outcome := auctionGrantSettleOutcome{}
		if res != nil {
			outcome = auctionGrantSettleOutcome{
				ChargedMicrodollars:  res.ChargedMicrodollars,
				ProviderMicrodollars: res.ProviderMicrodollars,
				FeeMicrodollars:      res.FeeMicrodollars,
			}
		}
		rec.record.Outcome = &outcome
		if updateErr := s.updateAuctionGrantRecord(ctx, aj.ID, rec); updateErr != nil {
			return true, updateErr
		}
		return false, nil
	}
	if cpErr, definite := isAuctionControlPlaneDefiniteRefusal(err); definite {
		rec.record.State = auctionGrantStateRefused
		if updateErr := s.updateAuctionGrantRecord(ctx, aj.ID, rec); updateErr != nil {
			return true, updateErr
		}
		s.logf(
			"batch.auction_settle_refused id=%q order_id=%q grant_id=%q delivered=%d input_tokens=%d cached_tokens=%d output_tokens=%d status=%d type=%q",
			aj.ID,
			aj.OrderID,
			rec.record.Grant.GrantID,
			numbers.DeliveredQuantity,
			numbers.InputTokens,
			numbers.CachedTokens,
			numbers.OutputTokens,
			cpErr.StatusCode,
			strings.TrimSpace(cpErr.Type),
		)
		return false, nil
	}
	// Nothing was decided: a later pass asks again with the same numbers.
	// The grant's own renewals have ended by now, and a grant whose lease
	// runs out is not paid, so it is renewed here, once for every attempt
	// that was not answered. The renewal's answer decides nothing: one that
	// is refused may be about a grant that this settlement, its answer lost,
	// has settled, and the next attempt's answer says so.
	if ctx.Err() == nil {
		_, renewErr := s.auction.Grants.AuctionGrantRenew(ctx, trustedrouter.AuctionGrantRenewRequest{
			GrantID:      rec.record.Grant.GrantID,
			GatewayID:    auctionGatewayID(aj.ID),
			LeaseSeconds: s.auction.GrantLeaseSeconds,
		})
		s.logf("batch.auction_settle_waiting level=warn id=%q order_id=%q grant_id=%q delivered=%d renewed=%t",
			aj.ID, aj.OrderID, rec.record.Grant.GrantID, numbers.DeliveredQuantity, renewErr == nil)
	}
	return true, err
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

func (s *Service) storeAuctionItemCheckpoint(
	ctx context.Context,
	batchID string,
	index int,
	result Result,
	grantID string,
	capped auctionCappedTokens,
) (auctionItemState, bool, error) {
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
		return auctionItemState{}, false, err
	}
	sealed, err := s.protector.Seal(ctx, batchID, itemResultKind(index), encoded)
	clear(encoded)
	if err != nil {
		return auctionItemState{}, false, err
	}
	_, err = s.store.Put(ctx, auctionItemResultName(batchID, index), sealed, PutCondition{Generation: 0})
	if err != nil && !errors.Is(err, ErrPrecondition) {
		// The write was not answered: it may have landed, or land later. The
		// same write is made again until an answer says which result the
		// request has, so that its grant is not settled without a result
		// that turns up afterwards.
		err = s.repeatAuctionWrite(ctx, auctionItemResultName(batchID, index), sealed, PutCondition{Generation: 0})
	}
	if errors.Is(err, ErrPrecondition) {
		stored, getErr := s.store.Get(ctx, auctionItemResultName(batchID, index))
		if getErr != nil {
			return auctionItemState{}, false, getErr
		}
		existing, openErr := s.openAuctionItemResult(ctx, batchID, index, stored.Data)
		if openErr != nil {
			return auctionItemState{}, false, openErr
		}
		existingState := auctionStateForCheckpoint(existing)
		stateErr := s.storeAuctionItemStateCheckpoint(ctx, batchID, index, existingState)
		return existingState, false, stateErr
	}
	if err != nil {
		return auctionItemState{}, true, err
	}
	state := auctionStateForCheckpoint(cp)
	stateErr := s.storeAuctionItemStateCheckpoint(ctx, batchID, index, state)
	return state, false, stateErr
}

func (s *Service) storeAuctionItemStateCheckpoint(
	ctx context.Context,
	batchID string,
	index int,
	state auctionItemState,
) error {
	encoded, err := json.Marshal(auctionItemStateCheckpoint{
		Finished:          state.finished,
		Failed:            state.failed,
		Usage:             state.usage,
		CostMicrodollars:  state.usage.CostMicrodollars,
		GenerationID:      state.usage.GenerationID,
		Provider:          state.usage.Provider,
		Region:            state.usage.Region,
		GrantID:           state.grantID,
		GrantInputTokens:  state.capped.Input,
		GrantCachedTokens: state.capped.Cached,
		GrantOutputTokens: state.capped.Output,
	})
	if err != nil {
		return err
	}
	sealed, err := s.protector.Seal(ctx, batchID, itemStateKind(index), encoded)
	clear(encoded)
	if err != nil {
		return err
	}
	_, err = s.store.Put(ctx, auctionItemStateName(batchID, index), sealed, PutCondition{Generation: 0})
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
	plaintext, err := s.protector.Open(ctx, batchID, itemResultKind(index), encoded)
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
	encoded []byte,
) (auctionItemState, error) {
	plaintext, err := s.protector.Open(ctx, batchID, itemStateKind(index), encoded)
	if err != nil {
		return auctionItemState{}, err
	}
	defer clear(plaintext)
	var cp auctionItemStateCheckpoint
	if err := json.Unmarshal(plaintext, &cp); err != nil {
		return auctionItemState{}, err
	}
	cp.Usage.CostMicrodollars = cp.CostMicrodollars
	cp.Usage.GenerationID = cp.GenerationID
	cp.Usage.Provider = cp.Provider
	cp.Usage.Region = cp.Region
	return auctionItemState{
		finished: cp.Finished,
		failed:   cp.Failed,
		usage:    cp.Usage,
		grantID:  cp.GrantID,
		capped: auctionCappedTokens{
			Input:  cp.GrantInputTokens,
			Cached: cp.GrantCachedTokens,
			Output: cp.GrantOutputTokens,
		},
	}, nil
}

func auctionStateForCheckpoint(cp auctionItemCheckpoint) auctionItemState {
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
	}
}

func (s *Service) loadAuctionItemStatesAndPending(
	ctx context.Context,
	aj auctionJob,
) ([]auctionItemState, []int, error) {
	present, err := s.listItemResultPresenceAt(
		ctx,
		aj.ID,
		aj.RequestCounts.Total,
		auctionItemResultPrefix(aj.ID),
		auctionItemResultName,
	)
	if err != nil {
		return nil, nil, err
	}
	states, err := s.loadListedAuctionItemStates(ctx, aj.ID, present)
	if err != nil {
		return nil, nil, err
	}
	return states, pendingAuctionIndexes(states), nil
}

func (s *Service) loadListedAuctionItemStates(
	ctx context.Context,
	batchID string,
	present []bool,
) ([]auctionItemState, error) {
	type loadedItem struct {
		index int
		state auctionItemState
		err   error
	}
	count := 0
	for _, exists := range present {
		if exists {
			count++
		}
	}
	loaded := make([]auctionItemState, len(present))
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
			for index := range indexes {
				stored, err := s.store.Get(workCtx, auctionItemStateName(batchID, index))
				var state auctionItemState
				if err == nil {
					state, err = s.openAuctionItemState(workCtx, batchID, index, stored.Data)
				} else if errors.Is(err, ErrNotFound) {
					stored, err = s.store.Get(workCtx, auctionItemResultName(batchID, index))
					if err == nil {
						var cp auctionItemCheckpoint
						cp, err = s.openAuctionItemResult(workCtx, batchID, index, stored.Data)
						state = auctionStateForCheckpoint(cp)
					}
					if err == nil {
						err = s.storeAuctionItemStateCheckpoint(workCtx, batchID, index, state)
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
		if !st.finished {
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

// runAuctionScan reports whether the scan could look at storage at all: it
// could not when every worker was busy, or the tick's context had ended,
// before the first listing.
func (s *Service) runAuctionScan(ctx context.Context) bool {
	listed := false
	for {
		if ctx.Err() != nil || s.auctionWorker.isPoolFull() {
			return listed
		}
		pageToken := s.auctionWorker.scanPageToken
		objects, nextPageToken, err := s.store.List(ctx, auctionActivePrefix, maxActiveScan, pageToken)
		listed = true
		if err != nil {
			// The next scan starts at the first page again, so the place
			// remembered inside the page that could not be listed goes
			// with it: it would hide the first page's jobs.
			s.auctionWorker.scanPageToken = ""
			s.auctionWorker.scanAfterName = ""
			return listed
		}
		if !s.scanAuctionObjects(ctx, objects) {
			return listed
		}
		// The page was gone through to its end.
		s.auctionWorker.scanAfterName = ""
		if nextPageToken == "" || nextPageToken == pageToken {
			s.auctionWorker.scanPageToken = ""
			return listed
		}
		s.auctionWorker.scanPageToken = nextPageToken
	}
}

// scanAuctionObjects goes through one listed page and reports whether it
// reached the page's end. A scan that stops inside a page, because every
// worker is busy, remembers the last object it dealt with, and the next scan
// of that page goes on after it (objects are listed in the order of their
// names). Without that, jobs at the head of a page that are due again at
// every scan would take the free workers every time, and the jobs after them
// would never be reached.
func (s *Service) scanAuctionObjects(ctx context.Context, objects []ObjectMeta) bool {
	after := s.auctionWorker.scanAfterName
	for _, object := range objects {
		if after != "" && object.Name <= after {
			continue
		}
		if ctx.Err() != nil || s.auctionWorker.isPoolFull() {
			return false
		}
		if !s.scanAuctionObject(ctx, object) {
			return false
		}
		s.auctionWorker.scanAfterName = object.Name
	}
	return true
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
	aj, err := decodeAuctionJob(stored.Data)
	if err != nil || aj.terminal() {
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
	case aj.State == auctionStateRegistered && now.Unix() >= aj.ExpiresAt:
		storedCopy, ajCopy := stored, aj
		action = func(runCtx context.Context) {
			s.processAuctionDeadline(runCtx, storedCopy, ajCopy)
		}
	case aj.State == auctionStateRegistered && auctionJobNeedsResume(aj, now):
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
	if aj.State != auctionStateRegistering {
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
	delErr := s.store.Delete(ctx, auctionActiveJobName(aj.ID), generation)
	if errors.Is(delErr, ErrPrecondition) {
		return
	}
	if delErr == nil {
		_ = s.store.Delete(ctx, aj.InputObject, 0)
		s.logf("batch.auction_registering_ended id=%q order_id=%q reason=%q", aj.ID, aj.OrderID, reason)
	}
}

func (s *Service) processAuctionDeadline(ctx context.Context, stored StoredObject, aj auctionJob) {
	if aj.State != auctionStateRegistered || aj.terminal() {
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

	states, pending, err := s.loadAuctionItemStatesAndPending(leaseCtx, aj)
	if err != nil {
		releaseLease(true)
		return
	}
	if err := s.syncAuctionJobCounts(leaseCtx, lease, states); err != nil {
		releaseLease(true)
		return
	}

	// Step 1: settle or resume existing grant records.
	resumedOpen, retry, err := s.resumeAuctionGrantRecords(leaseCtx, cancelLease, lease, aj, states)
	if err != nil {
		releaseLease(retry)
		return
	}
	defer stopAuctionGrantRenewers(resumedOpen)
	for _, item := range resumedOpen {
		if leaseCtx.Err() != nil {
			return
		}
		if len(pending) > 0 && !item.renewer.lost() {
			if err := s.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, &pending, item.rec, item.renewer); err != nil {
				releaseLease(true)
				return
			}
		}
		if leaseCtx.Err() != nil {
			return
		}
		item.renewer.stop()
		if retry, err := s.closeRunAuctionGrant(leaseCtx, cancelLease, lease, aj, states, item.rec); err != nil {
			releaseLease(retry)
			return
		}
	}

	// Step 2: check control-plane order status.
	statusRes, err := s.auctionOrderStatus(leaseCtx, aj)
	if err != nil || statusRes == nil {
		releaseLease(true)
		return
	}
	switch statusRes.Status {
	case "pending_new", "new", "partially_filled":
		s.logAuctionDeadlineWait(aj, statusRes, "order_open")
		releaseLease(true)
		return
	case "expired", "canceled", "filled", "rejected":
	default:
		s.logAuctionDeadlineWait(aj, statusRes, "status_unknown")
		releaseLease(true)
		return
	}

	// Drain any grants offered before the order closed.
	if retry, err := s.claimAndRunAuctionGrants(leaseCtx, cancelLease, lease, aj, payload, states, &pending, false); err != nil {
		releaseLease(retry)
		return
	}
	if leaseCtx.Err() != nil {
		return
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
	// is on offer is claimed by a later pass or lapses. The wait has no
	// time limit of its own. What ends it is the control plane: a grant on
	// offer ages out and a claimed one ends with its lease, and then the
	// difference is zero. Every pass that waits logs one line with the
	// reason, so a batch that never ends is seen by that line repeating. An
	// answer whose numbers cannot be read keeps the batch waiting on
	// purpose: the spot price is not used on an answer that does not say
	// that no grant is out.
	if len(pending) > 0 {
		statusRes, err = s.auctionOrderStatus(leaseCtx, aj)
		if err != nil || statusRes == nil {
			releaseLease(true)
			return
		}
		if reason := auctionDeadlineWaitReason(statusRes); reason != "" {
			s.logAuctionDeadlineWait(aj, statusRes, reason)
			releaseLease(true)
			return
		}
	}

	terminalStatus := StatusCompleted
	if len(pending) > 0 {
		if statusRes.Status == "canceled" || statusRes.Status == "rejected" || aj.OnDeadline == auctionOnDeadlineCancel {
			terminalStatus = StatusExpired
		} else {
			if err := s.runAuctionSpotFallback(leaseCtx, cancelLease, lease, aj, payload, states); err != nil {
				releaseLease(true)
				return
			}
			if leaseCtx.Err() != nil {
				return
			}
		}
	}

	if err := s.finishAuctionBatch(ctx, leaseCtx, lease, stopHeartbeat, aj, states, terminalStatus); err != nil {
		releaseLease(true)
		return
	}
	released = true

	// Step 3: best-effort cancel to release any leftover hold.
	_, _ = s.auction.Orders.AuctionOrderCancel(ctx, trustedrouter.AuctionOrderCancelRequest{
		OrderID:          aj.OrderID,
		APIKeyLookupHash: aj.OwnerLookupHash,
	})
}

func (s *Service) runAuctionSpotFallback(
	leaseCtx context.Context,
	cancelLease context.CancelFunc,
	lease *auctionJobLease,
	aj auctionJob,
	payload auctionEncryptedPayload,
	states []auctionItemState,
) error {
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
	type completedItem struct {
		index int
		state auctionItemState
		err   error
	}
	workerCtx, stopWorkers := context.WithCancel(leaseCtx)
	defer stopWorkers()
	workerCount := min(max(1, s.concurrency), len(toRun))
	completed := make(chan completedItem, workerCount)
	work := make(chan int)
	var wg sync.WaitGroup
	for range workerCount {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range work {
				// As under a grant, nothing starts once the job's lease is
				// at its end as this instance knows it: another instance
				// may have taken the job and may run the same request.
				if !lease.stillHeld(s.now(), cancelLease) {
					return
				}
				// Storage is asked as well, because it is the truth about
				// what was delivered and a clock is not. A result that is
				// there now was stored by another instance that took the
				// job, under a grant or at the spot price. A granted run
				// makes no control-plane call under the request's key, so
				// a spot run of the same request would be charged on top
				// of the grant. The request is not run: the stored result
				// is the request's result.
				state, stored, err := s.storedAuctionItemState(workerCtx, aj.ID, index)
				if err == nil && stored {
					s.logf("batch.auction_spot_skipped id=%q order_id=%q index=%d", aj.ID, aj.OrderID, index)
				}
				if err == nil && !stored {
					state, err = s.executeAndCheckpointAuctionSpot(
						workerCtx,
						aj,
						payload.APIKeyLookupHash,
						index,
						payload.Requests[index],
					)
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
		for _, index := range toRun {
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

	var processErr error
	for item := range completed {
		if item.err != nil {
			if processErr == nil {
				processErr = item.err
				stopWorkers()
			}
			continue
		}
		if processErr != nil {
			continue
		}
		states[item.index] = item.state
		counts := countsForAuctionStates(states)
		if err := lease.update(leaseCtx, func(meta *auctionJob) {
			meta.RequestCounts = counts
		}); err != nil {
			processErr = err
			stopWorkers()
			cancelLease()
		}
	}
	return processErr
}

// storedAuctionItemState reads a request's result from storage if one is
// there: one listing of the result's own name, and the result itself only
// when it exists.
func (s *Service) storedAuctionItemState(
	ctx context.Context,
	batchID string,
	index int,
) (auctionItemState, bool, error) {
	name := auctionItemResultName(batchID, index)
	objects, _, err := s.store.List(ctx, name, 1, "")
	if err != nil {
		return auctionItemState{}, false, err
	}
	if len(objects) == 0 || objects[0].Name != name {
		return auctionItemState{}, false, nil
	}
	stored, err := s.store.Get(ctx, name)
	if err != nil {
		return auctionItemState{}, false, err
	}
	existing, err := s.openAuctionItemResult(ctx, batchID, index, stored.Data)
	if err != nil {
		return auctionItemState{}, false, err
	}
	return auctionStateForCheckpoint(existing), true, nil
}

func (s *Service) executeAndCheckpointAuctionSpot(
	ctx context.Context,
	aj auctionJob,
	apiKeyLookupHash string,
	index int,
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
	state, _, err := s.storeAuctionItemCheckpoint(ctx, aj.ID, index, result, "", auctionCappedTokens{})
	if err != nil {
		return auctionItemState{}, err
	}
	return state, nil
}

func (s *Service) executeAuctionSpotItem(
	ctx context.Context,
	aj auctionJob,
	apiKeyLookupHash string,
	index int,
	customID string,
	body []byte,
) Result {
	started := s.now()
	result := Result{ID: resultID(aj.ID, customID), CustomID: customID}
	idempotencyKey := fmt.Sprintf("tr-batch:%s:%d", aj.ID, index)
	status, requestID, respBody, err := s.executor.Execute(ctx, apiKeyLookupHash, aj.Endpoint, body, idempotencyKey)
	if err != nil {
		result.Error = map[string]any{
			"message": err.Error(),
			"type":    "server_error",
			"code":    "batch_request_failed",
		}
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

func (s *Service) finishAuctionBatch(
	ctx context.Context,
	leaseCtx context.Context,
	lease *auctionJobLease,
	stopHeartbeat func(),
	aj auctionJob,
	states []auctionItemState,
	terminalStatus string,
) error {
	records, err := s.listAuctionGrantRecords(leaseCtx, aj.ID)
	if err != nil {
		return err
	}
	var grantCostMicrodollars int64
	hasSettledGrant := false
	for _, rec := range records {
		if rec.record.State == auctionGrantStateOpen || rec.record.State == auctionGrantStateClosing {
			return fmt.Errorf("auction batch cannot finish while grant %q is %s", rec.record.Grant.GrantID, rec.record.State)
		}
		if rec.record.State == auctionGrantStateSettled && rec.record.Outcome != nil {
			grantCostMicrodollars = auctionSaturatingAdd(grantCostMicrodollars, rec.record.Outcome.ChargedMicrodollars)
			if rec.record.Outcome.ChargedMicrodollars > 0 || (rec.record.Settle != nil && rec.record.Settle.DeliveredQuantity > 0) {
				hasSettledGrant = true
			}
		}
	}

	counts := countsForAuctionStates(states)
	usage := aggregateAuctionUsage(states, grantCostMicrodollars, hasSettledGrant)
	if terminalStatus == StatusExpired && counts.Completed+counts.Failed == 0 && grantCostMicrodollars == 0 {
		usage = nil
	}

	if err := lease.update(leaseCtx, func(meta *auctionJob) {
		meta.Status = StatusFinalizing
		meta.RequestCounts = counts
	}); err != nil {
		return err
	}
	stopHeartbeat()
	if lease.lost() || leaseCtx.Err() != nil {
		return errLeaseLost
	}

	finalJob, activeGeneration := lease.snapshot()
	finalized := s.now().Unix()
	finalJob.LeaseOwner = ""
	finalJob.LeaseUntil = 0
	finalJob.NextAttemptAt = 0
	finalJob.Results = nil
	finalJob.Status = terminalStatus
	finalJob.FinalizedAt = &finalized
	finalJob.RequestCounts = counts
	finalJob.Usage = usage
	finalJob.Pool = finalJob.publicBatch().Pool

	encoded, err := json.Marshal(finalJob)
	if err != nil {
		return err
	}
	if _, err := s.store.Put(ctx, auctionTerminalJobName(finalJob.ID), encoded, PutCondition{Generation: 0}); err != nil && !errors.Is(err, ErrPrecondition) {
		return err
	}
	if err := s.store.Delete(ctx, auctionActiveJobName(finalJob.ID), activeGeneration); err != nil && !errors.Is(err, ErrPrecondition) {
		return err
	}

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
