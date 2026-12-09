package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// (a) An instance that lost the job stores a result afterwards: it is not
// served, not counted, not settled; the other instance runs the request and
// its result is served. Tested for both granted execution and spot fallback
// (where spot must not even start when another instance owns the job).
func TestAuctionLostInstanceResultIsNotKeptOrServed(t *testing.T) {
	t.Parallel()

	t.Run("granted_run", func(t *testing.T) {
		t.Parallel()
		one := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
		two := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			opts.WorkerID = "pool-worker-2"
		})
		two.service.store = one.store
		two.service.now = one.clock.Now

		created := one.createPoolBatch(t, makeNItemPoolBody(1))
		order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
		one.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_one", order.OrderID, 1), nil)

		// While instance one runs request 0, its job lease runs out; instance
		// two takes the job, finds grant_one's renewal refused, closes and
		// settles grant_one with nothing delivered, and releases the job.
		two.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusConflict, Type: "grant_expired"}
		}
		one.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			one.clock.Advance(121 * time.Second)
			two.service.processAuctionReadyOrder(t.Context(), order)
			return http.StatusOK, "req-from-one",
				[]byte(fmt.Sprintf(`{"id":"c-one","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"one"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`, grant.Model)),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 10, OutputTokens: 5},
				}, nil
		}

		one.service.processAuctionReadyOrder(t.Context(), order)

		// Instance one wrote its run's result object, but storage refused its
		// job write: nothing is kept, counted, or settled by instance one.
		if !hasStoredAuctionItemResult(one.store.snapshotObjects(), created.ID, 0) {
			t.Fatal("control: instance one did not store its run's result object")
		}
		if _, kept := keptAuctionItemResult(t, one, created.ID, 0); kept {
			t.Fatal("instance one's late result was kept in the job")
		}
		if aj := readActiveAuctionJob(t, one, created.ID); aj.RequestCounts.Completed != 0 || aj.RequestCounts.Failed != 0 {
			t.Fatalf("active job counts = %#v, want 0 completed and 0 failed", aj.RequestCounts)
		}
		if len(one.grants.settleReqs) != 0 {
			t.Fatalf("instance one sent settlements: %#v", one.grants.settleReqs)
		}
		if len(two.grants.settleReqs) != 1 || two.grants.settleReqs[0].GrantID != "grant_one" || two.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("instance two settle reqs = %#v, want grant_one settled with 0", two.grants.settleReqs)
		}

		// Instance two runs the request under a second grant and serves its result.
		two.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_two", order.OrderID, 1), nil)
		two.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return http.StatusOK, "req-from-two",
				[]byte(fmt.Sprintf(`{"id":"c-two","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"two"}}],"usage":{"prompt_tokens":12,"completion_tokens":6}}`, grant.Model)),
				trustedrouter.AuctionGrantOutcome{
					Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
					Usage: trustedrouter.Usage{InputTokens: 12, OutputTokens: 6},
				}, nil
		}
		two.service.processAuctionReadyOrder(t.Context(), order)

		if len(two.grants.settleReqs) != 2 || two.grants.settleReqs[1].GrantID != "grant_two" || two.grants.settleReqs[1].DeliveredQuantity != 1 {
			t.Fatalf("instance two settle reqs = %#v, want grant_two settled with 1", two.grants.settleReqs)
		}
		if got := len(storedAuctionItemResults(one.store.snapshotObjects(), created.ID, 0)); got != 2 {
			t.Fatalf("stored result objects for item 0 = %d, want 2 (one unkept, one kept)", got)
		}
		got, apiErr := getBatchForTest(t.Context(), two.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 ||
			got.Results[0].Response == nil || got.Results[0].Response.RequestID != "req-from-two" {
			t.Fatalf("GET = %#v err=%#v, want completed with req-from-two", got, apiErr)
		}
	})

	t.Run("spot_run_does_not_start_when_job_is_anothers", func(t *testing.T) {
		t.Parallel()
		one := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
		two := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			opts.WorkerID = "pool-worker-2"
		})
		two.service.store = one.store
		// Instance two's clock is ahead so instance one still thinks its own
		// job lease is held when it checks storage before starting spot.
		two.service.now = func() time.Time { return one.clock.Now().Add(125 * time.Second) }

		created := one.createPoolBatch(t, makeNItemPoolBody(1))
		order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
		markAuctionJob(t, one, created.ID, func(job *auctionJob) { job.ExpiresAt = one.clock.Now().Add(-time.Second).Unix() })
		expired := func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
		}
		one.orders.statusFn = expired
		two.orders.statusFn = expired

		twoRunning := make(chan struct{})
		releaseTwo := make(chan struct{})
		twoDone := make(chan struct{})
		two.ordExec.fn = func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
			close(twoRunning)
			<-releaseTwo
			return http.StatusOK, "req-two-spot", []byte(`{"id":"chatcmpl-two","usage":{"prompt_tokens":8,"completion_tokens":4,"cost_microdollars":2500}}`), nil
		}
		one.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			go func() {
				defer close(twoDone)
				two.service.processAuctionReadyOrder(t.Context(), order)
			}()
			select {
			case <-twoRunning:
			case <-time.After(30 * time.Second):
				t.Error("control: instance two did not claim the job and start spot")
			}
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}

		one.service.processAuctionReadyOrder(t.Context(), order)

		if len(one.ordExec.calls) != 0 {
			t.Fatalf("instance one started %d spot requests while instance two held the job, want 0", len(one.ordExec.calls))
		}
		close(releaseTwo)
		select {
		case <-twoDone:
		case <-time.After(30 * time.Second):
			t.Fatal("instance two did not finish")
		}
		got, apiErr := getBatchForTest(t.Context(), two.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 ||
			got.Results[0].Response == nil || got.Results[0].Response.RequestID != "req-two-spot" {
			t.Fatalf("GET = %#v err=%#v, want completed with req-two-spot", got, apiErr)
		}
	})

	t.Run("spot_run_in_flight_when_job_lost_is_not_kept_or_served", func(t *testing.T) {
		t.Parallel()
		one := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
		two := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			opts.WorkerID = "pool-worker-2"
		})
		two.service.store = one.store
		two.service.now = one.clock.Now

		created := one.createPoolBatch(t, makeNItemPoolBody(1))
		order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
		markAuctionJob(t, one, created.ID, func(job *auctionJob) { job.ExpiresAt = one.clock.Now().Add(-time.Second).Unix() })
		expired := func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
		}
		one.orders.statusFn = expired
		two.orders.statusFn = expired
		two.ordExec.fn = func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
			return http.StatusOK, "req-two-spot", []byte(`{"id":"chatcmpl-two","usage":{"prompt_tokens":8,"completion_tokens":4,"cost_microdollars":2500}}`), nil
		}
		one.ordExec.fn = func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
			// While instance one's spot call is in flight, instance two takes
			// the job, runs the request at spot, and completes the batch.
			one.clock.Advance(121 * time.Second)
			two.service.processAuctionReadyOrder(t.Context(), order)
			return http.StatusOK, "req-one-spot", []byte(`{"id":"chatcmpl-one","usage":{"prompt_tokens":9,"completion_tokens":3,"cost_microdollars":3000}}`), nil
		}

		one.service.processAuctionReadyOrder(t.Context(), order)

		if got := len(storedAuctionItemResults(one.store.snapshotObjects(), created.ID, 0)); got != 2 {
			t.Fatalf("stored result objects for item 0 = %d, want 2 (both runs wrote separate objects)", got)
		}
		got, apiErr := getBatchForTest(t.Context(), two.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 ||
			got.Results[0].Response == nil || got.Results[0].Response.RequestID != "req-two-spot" {
			t.Fatalf("GET = %#v err=%#v, want completed with req-two-spot", got, apiErr)
		}
	})

	t.Run("reverts_states_when_keep_write_fails", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{"grant", "spot"} {
			t.Run(mode, func(t *testing.T) {
				t.Parallel()
				h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
				created := h.createPoolBatch(t, makeNItemPoolBody(1))
				stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
				if err != nil {
					t.Fatal(err)
				}
				aj, err := decodeAuctionJob(stored.Data)
				if err != nil {
					t.Fatal(err)
				}
				lease, ok, err := h.service.claimAuctionJob(t.Context(), stored, aj)
				if err != nil || !ok {
					t.Fatalf("claimAuctionJob = (%t, %v)", ok, err)
				}
				payload, err := h.service.openAuctionInput(t.Context(), aj)
				if err != nil {
					t.Fatal(err)
				}
				// The write that marks the batch as begun at the spot price.
				if err := lease.update(t.Context(), func(job *auctionJob) { job.SpotStarted = true }); err != nil {
					t.Fatal(err)
				}
				// Make the active job write fail with precondition so keeping
				// the result fails.
				base := h.service.store
				activeName := auctionActiveJobName(created.ID)
				h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
					if name == activeName {
						return StoredObject{}, ErrPrecondition
					}
					return base.Put(ctx, name, data, cond)
				}}

				leaseCtx, cancelLease := context.WithCancel(t.Context())
				defer cancelLease()
				states := make([]auctionItemState, 1)
				pending := []int{0}
				if mode == "grant" {
					grant := routableClaimedGrant("grant_revert", aj.OrderID, 1)
					h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
						return deliveredOutcome(g.Model)
					}
					_ = h.service.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, &pending, grant, nil)
				} else {
					_ = h.service.runAuctionSpotFallback(leaseCtx, cancelLease, lease, aj, payload, states)
				}
				if states[0].finished {
					t.Fatalf("%s: states[0] remained finished after failed keep write: %#v", mode, states[0])
				}
				if leaseCtx.Err() == nil {
					t.Fatalf("%s: leaseCtx not canceled after failed keep write", mode)
				}
			})
		}
	})
}

// (b) An instance that lost the job cannot close a grant, settle it, or end
// the batch: no settle call, no terminal object.
func TestAuctionLostInstanceCannotCloseSettleOrFinishBatch(t *testing.T) {
	t.Parallel()

	t.Run("cannot_close_or_settle_grant", func(t *testing.T) {
		t.Parallel()
		one := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
		two := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			opts.WorkerID = "pool-worker-2"
		})
		two.service.store = one.store
		two.service.now = func() time.Time { return one.clock.Now().Add(125 * time.Second) }

		created := one.createPoolBatch(t, makeNItemPoolBody(1))
		order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
		one.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_open_lost", order.OrderID, 1), nil)

		twoClaimed := make(chan struct{})
		releaseTwo := make(chan struct{})
		twoDone := make(chan struct{})
		two.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			close(twoClaimed)
			<-releaseTwo
			return nil, errors.New("temporary renew error")
		}
		one.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			go func() {
				defer close(twoDone)
				two.service.processAuctionReadyOrder(t.Context(), order)
			}()
			select {
			case <-twoClaimed:
			case <-time.After(30 * time.Second):
				t.Error("control: instance two did not claim the job")
			}
			// End grant run without delivering, so instance one tries to close the grant.
			return http.StatusServiceUnavailable, "", nil, trustedrouter.AuctionGrantOutcome{}, nil
		}

		one.service.processAuctionReadyOrder(t.Context(), order)

		if len(one.grants.settleReqs) != 0 {
			t.Fatalf("instance one sent settle requests after losing job: %#v", one.grants.settleReqs)
		}
		if state := auctionGrantState(t, one, created.ID, "grant_open_lost"); state != auctionGrantStateOpen {
			t.Fatalf("grant state = %q, want open", state)
		}
		if _, exists := one.store.snapshotObjects()[auctionTerminalJobName(created.ID)]; exists {
			t.Fatal("terminal object was written after job loss")
		}
		close(releaseTwo)
		<-twoDone
	})

	t.Run("cannot_end_batch", func(t *testing.T) {
		t.Parallel()
		one := newWorkerHarness(t)
		two := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.WorkerID = "pool-worker-2" })
		two.service.store = one.store
		two.service.now = func() time.Time { return one.clock.Now().Add(125 * time.Second) }

		created := one.createPoolBatch(t, makeNItemPoolBody(1))
		seedAuctionKeptItem(
			t, one, created.ID, 0, "1-1",
			Result{ID: resultID(created.ID, "r-0"), CustomID: "r-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": 0}}},
			"grant_done",
			auctionCappedTokens{Input: 5, Output: 5},
		)

		stored, err := one.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}
		aj, err := decodeAuctionJob(stored.Data)
		if err != nil {
			t.Fatal(err)
		}
		leaseOne, ok, err := one.service.claimAuctionJob(t.Context(), stored, aj)
		if err != nil || !ok {
			t.Fatalf("one claimAuctionJob = (%t, %v)", ok, err)
		}

		// Instance two claims the same active job while instance one holds its stale lease.
		stored2, err := two.service.store.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}
		aj2, err := decodeAuctionJob(stored2.Data)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok2, err2 := two.service.claimAuctionJob(t.Context(), stored2, aj2); err2 != nil || !ok2 {
			t.Fatalf("two claimAuctionJob = (%t, %v)", ok2, err2)
		}

		states := []auctionItemState{{finished: true, run: "1-1"}}
		finishErr := one.service.finishAuctionBatch(t.Context(), t.Context(), leaseOne, func() {}, states, StatusCompleted)
		if !errors.Is(finishErr, errLeaseLost) {
			t.Fatalf("finishAuctionBatch err = %v, want errLeaseLost", finishErr)
		}
		if _, exists := one.store.snapshotObjects()[auctionTerminalJobName(created.ID)]; exists {
			t.Fatal("terminal object was written by instance that lost the job")
		}
		active := readActiveAuctionJob(t, one, created.ID)
		if active.Status != StatusInProgress || active.LeaseOwner != "pool-worker-2" {
			t.Fatalf("active job = (status=%q owner=%q), want in_progress owned by pool-worker-2", active.Status, active.LeaseOwner)
		}
	})

	t.Run("refuses_finish_while_open_or_closing_grant_listed", func(t *testing.T) {
		t.Parallel()
		for _, grantState := range []string{auctionGrantStateOpen, auctionGrantStateClosing} {
			t.Run(grantState, func(t *testing.T) {
				t.Parallel()
				h := newWorkerHarness(t)
				created := h.createPoolBatch(t, makeNItemPoolBody(1))
				seedAuctionKeptItem(
					t, h, created.ID, 0, "1-1",
					Result{ID: resultID(created.ID, "r-0"), CustomID: "r-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": 0}}},
					"grant_active",
					auctionCappedTokens{Input: 5, Output: 5},
				)
				var settle *auctionGrantSettleNumbers
				if grantState == auctionGrantStateClosing {
					settle = &auctionGrantSettleNumbers{DeliveredQuantity: 1}
				}
				seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_active", created.Pool.OrderID, 1), grantState, settle)

				stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
				if err != nil {
					t.Fatal(err)
				}
				aj, err := decodeAuctionJob(stored.Data)
				if err != nil {
					t.Fatal(err)
				}
				lease, ok, err := h.service.claimAuctionJob(t.Context(), stored, aj)
				if err != nil || !ok {
					t.Fatalf("claimAuctionJob = (%t, %v)", ok, err)
				}
				states := []auctionItemState{{finished: true, run: "1-1"}}
				if err := h.service.finishAuctionBatch(t.Context(), t.Context(), lease, func() {}, states, StatusCompleted); err == nil {
					t.Fatalf("finishAuctionBatch succeeded while %s grant was listed", grantState)
				}
				if _, exists := h.store.snapshotObjects()[auctionTerminalJobName(created.ID)]; exists {
					t.Fatalf("terminal object written while %s grant was listed", grantState)
				}
			})
		}
	})
}

// (c) A result write that lands only after the grant was settled without it is
// not served, and the request is run again.
func TestAuctionLateLandingResultWriteAfterGrantSettledIsNotServed(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
	created := h.createPoolBatch(t, makeNItemPoolBody(1))
	order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}

	base := h.service.store
	item0Prefix := fmt.Sprintf("%s%s/items/%08d.", auctionArtifactPrefix, created.ID, 0)
	var (
		failItem0   atomic.Bool
		savedMu     sync.Mutex
		savedName   string
		savedData   []byte
		savedCond   PutCondition
		savedFailed int
	)
	failItem0.Store(true)
	h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
		if failItem0.Load() && strings.HasPrefix(name, item0Prefix) {
			savedMu.Lock()
			if savedName == "" {
				savedName = name
				savedData = append([]byte(nil), data...)
				savedCond = cond
			}
			savedFailed++
			savedMu.Unlock()
			return StoredObject{}, errors.New("connection reset before answer")
		}
		return base.Put(ctx, name, data, cond)
	}}

	h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_1", order.OrderID, 1), nil)
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return http.StatusOK, "req-" + grant.GrantID,
			[]byte(fmt.Sprintf(`{"id":"c","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":%q}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`, grant.Model, grant.GrantID)),
			trustedrouter.AuctionGrantOutcome{
				Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
				Usage: trustedrouter.Usage{InputTokens: 10, OutputTokens: 5},
			}, nil
	}

	h.service.processAuctionReadyOrder(t.Context(), order)

	if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].GrantID != "grant_1" || h.grants.settleReqs[0].DeliveredQuantity != 0 {
		t.Fatalf("grant_1 settle = %#v, want 0 delivered", h.grants.settleReqs)
	}
	if savedFailed != 1+auctionWriteRepeats {
		t.Fatalf("failed result writes = %d, want %d", savedFailed, 1+auctionWriteRepeats)
	}

	// Now the unanswered write lands AFTER grant_1 was settled without it.
	if _, err := base.Put(t.Context(), savedName, savedData, savedCond); err != nil {
		t.Fatalf("late landing put: %v", err)
	}
	if !hasStoredAuctionItemResult(h.store.snapshotObjects(), created.ID, 0) {
		t.Fatal("control: late result object missing")
	}
	if _, kept := keptAuctionItemResult(t, h, created.ID, 0); kept {
		t.Fatal("late-landing result was kept in the job")
	}

	// Next pass runs the request again under grant_2 and serves grant_2's result.
	failItem0.Store(false)
	h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_2", order.OrderID, 1), nil)
	h.service.processAuctionReadyOrder(t.Context(), order)

	if len(h.grantExec.calls) != 2 {
		t.Fatalf("ExecuteGranted calls = %d, want 2 (request re-run under grant_2)", len(h.grantExec.calls))
	}
	if len(h.grants.settleReqs) != 2 || h.grants.settleReqs[1].GrantID != "grant_2" || h.grants.settleReqs[1].DeliveredQuantity != 1 {
		t.Fatalf("settles = %#v, want grant_2 settled with 1 delivered", h.grants.settleReqs)
	}
	if got := len(storedAuctionItemResults(h.store.snapshotObjects(), created.ID, 0)); got != 2 {
		t.Fatalf("stored result objects for item 0 = %d, want 2", got)
	}
	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 ||
		got.Results[0].Response == nil || got.Results[0].Response.RequestID != "req-grant_2" {
		t.Fatalf("GET = %#v err=%#v, want completed with req-grant_2", got, apiErr)
	}
}

// (d) The job write after a result is unanswered: landed (goes on, result kept
// once), not landed (repeat lands), or refused because another instance wrote
// (lease lost, nothing kept).
func TestAuctionUnansweredJobWriteAfterResult(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"landed", "not_landed", "other_instance_wrote"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_job_retry", order.OrderID, 2), nil)
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(g.Model)
			}

			base := h.service.store
			activeName := auctionActiveJobName(created.ID)
			var jobPuts int
			var injected bool
			h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if name == activeName {
					jobPuts++
					// Put 1 = claim, Put 2 = list grant open, Put 3 = keep item 0.
					if jobPuts == 3 && !injected {
						injected = true
						switch mode {
						case "landed":
							if _, err := base.Put(ctx, name, data, cond); err != nil {
								t.Errorf("control: landing first write: %v", err)
							}
						case "other_instance_wrote":
							other := readActiveAuctionJob(t, h, created.ID)
							other.LeaseOwner = "other-worker"
							other.LeaseUntil = h.clock.Now().Add(5 * time.Minute).Unix()
							raw, _ := json.Marshal(other)
							if _, err := base.Put(ctx, name, raw, cond); err != nil {
								t.Errorf("control: other instance write: %v", err)
							}
						}
						return StoredObject{}, errors.New("connection reset")
					}
				}
				return base.Put(ctx, name, data, cond)
			}}

			h.service.processAuctionReadyOrder(t.Context(), order)

			if !injected {
				t.Fatal("control: did not intercept the job write after item 0")
			}
			if mode == "other_instance_wrote" {
				if len(h.grants.settleReqs) != 0 {
					t.Fatalf("settle reqs = %#v, want none after lease lost", h.grants.settleReqs)
				}
				for i := range 2 {
					if _, kept := keptAuctionItemResult(t, h, created.ID, i); kept {
						t.Fatalf("item %d was kept after another instance wrote the job", i)
					}
				}
				aj := readActiveAuctionJob(t, h, created.ID)
				if aj.LeaseOwner != "other-worker" || aj.RequestCounts.Completed != 0 {
					t.Fatalf("active job = (owner=%q completed=%d), want other-worker with 0 completed", aj.LeaseOwner, aj.RequestCounts.Completed)
				}
				return
			}

			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
				t.Fatalf("settle reqs = %#v, want 1 settle with 2 delivered", h.grants.settleReqs)
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 || got.RequestCounts.Completed != 2 {
				t.Fatalf("GET = %#v err=%#v, want completed with 2 results", got, apiErr)
			}
		})
	}
}

// (e) An end of a batch interrupted after each of its writes (before the active
// terminal write, after the active terminal write, and after the terminal copy
// before deleting active) is finished by the scan, and the buyer can read it
// at each point.
func TestAuctionInterruptedBatchEndFinishedByScanAndReadableThroughout(t *testing.T) {
	t.Parallel()

	t.Run("interrupted_after_active_terminal_write_before_terminal_copy", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_end_1", order.OrderID, 2), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		base := h.service.store
		termName := auctionTerminalJobName(created.ID)
		var failTerm atomic.Bool
		failTerm.Store(true)
		h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
			if failTerm.Load() && name == termName {
				return StoredObject{}, errors.New("terminal copy failed")
			}
			return base.Put(ctx, name, data, cond)
		}}

		h.service.processAuctionReadyOrder(t.Context(), order)

		objs := h.store.snapshotObjects()
		activeBytes, hasActive := objs[auctionActiveJobName(created.ID)]
		if !hasActive {
			t.Fatal("active job missing after failed terminal copy")
		}
		if _, hasTerm := objs[termName]; hasTerm {
			t.Fatal("terminal job unexpectedly exists before scan")
		}
		activeJob, err := decodeAuctionJob(activeBytes)
		if err != nil || activeJob.Status != StatusCompleted || activeJob.LeaseOwner != "" {
			t.Fatalf("active job = %#v err=%v, want completed with empty owner", activeJob, err)
		}

		// Buyer sees the completed batch and both results immediately from active.
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
			t.Fatalf("GET before scan = %#v err=%#v, want completed with 2 results", got, apiErr)
		}

		// Scan completes the move without taking a lease or calling the control plane.
		failTerm.Store(false)
		nonReadyBefore := h.grants.nonReadyCalls()
		runAuctionTickAndWait(t.Context(), h.service)

		objs = h.store.snapshotObjects()
		if _, hasActive := objs[auctionActiveJobName(created.ID)]; hasActive {
			t.Fatal("active job still exists after scan finished move")
		}
		termBytes, hasTerm := objs[termName]
		if !hasTerm || !bytes.Equal(termBytes, activeBytes) {
			t.Fatalf("terminal job bytes differ from active terminal write (exists=%t)", hasTerm)
		}
		if h.grants.nonReadyCalls() != nonReadyBefore {
			t.Fatalf("scan made control-plane calls while moving finished job")
		}
		got2, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got2.Status != StatusCompleted || len(got2.Results) != 2 {
			t.Fatalf("GET after scan = %#v err=%#v, want completed with 2 results", got2, apiErr)
		}
	})

	t.Run("interrupted_after_terminal_copy_before_active_delete", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_end_2", order.OrderID, 2), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		base := h.service.store
		activeName := auctionActiveJobName(created.ID)
		var failDel atomic.Bool
		failDel.Store(true)
		h.service.store = &deleteHookObjectStore{ObjectStore: base, onDelete: func(ctx context.Context, name string, gen int64) error {
			if failDel.Load() && name == activeName {
				return errors.New("active delete failed")
			}
			return base.Delete(ctx, name, gen)
		}}

		h.service.processAuctionReadyOrder(t.Context(), order)

		objs := h.store.snapshotObjects()
		activeBytes, hasActive := objs[activeName]
		termBytes, hasTerm := objs[auctionTerminalJobName(created.ID)]
		if !hasActive || !hasTerm || !bytes.Equal(activeBytes, termBytes) {
			t.Fatalf("before scan: hasActive=%t hasTerm=%t equal=%t, want both with identical bytes", hasActive, hasTerm, bytes.Equal(activeBytes, termBytes))
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
			t.Fatalf("GET before scan = %#v err=%#v, want completed with 2 results", got, apiErr)
		}

		// Scan skips rewriting terminal (create-only refusal ignored) and deletes active.
		failDel.Store(false)
		nonReadyBefore := h.grants.nonReadyCalls()
		runAuctionTickAndWait(t.Context(), h.service)

		objs = h.store.snapshotObjects()
		if _, hasActive := objs[activeName]; hasActive {
			t.Fatal("active job still exists after scan")
		}
		if gotTerm, ok := objs[auctionTerminalJobName(created.ID)]; !ok || !bytes.Equal(gotTerm, termBytes) {
			t.Fatal("terminal job missing or altered after scan")
		}
		if h.grants.nonReadyCalls() != nonReadyBefore {
			t.Fatalf("scan made control-plane calls while deleting active job")
		}
		got2, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got2.Status != StatusCompleted || len(got2.Results) != 2 {
			t.Fatalf("GET after scan = %#v err=%#v, want completed with 2 results", got2, apiErr)
		}
	})

	t.Run("interrupted_before_active_terminal_write", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_end_0", order.OrderID, 2), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		base := h.service.store
		activeName := auctionActiveJobName(created.ID)
		var failFinish atomic.Bool
		failFinish.Store(true)
		h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
			if failFinish.Load() && name == activeName {
				if aj, err := decodeAuctionJob(data); err == nil && aj.terminal() {
					return StoredObject{}, errors.New("terminal active write failed")
				}
			}
			return base.Put(ctx, name, data, cond)
		}}

		h.service.processAuctionReadyOrder(t.Context(), order)

		// Before scan finishes it, the job is still in_progress with retry scheduled.
		gotBefore, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || gotBefore.Status != StatusInProgress {
			t.Fatalf("GET before scan = %#v err=%#v, want in_progress", gotBefore, apiErr)
		}

		failFinish.Store(false)
		h.clock.Advance(defaultAuctionRetryDelay + time.Second)
		nonReadyBefore := h.grants.nonReadyCalls()
		runAuctionTickAndWait(t.Context(), h.service)

		if h.grants.nonReadyCalls() != nonReadyBefore {
			t.Fatalf("scan made control-plane calls for already-finished items")
		}
		objs := h.store.snapshotObjects()
		if _, hasActive := objs[activeName]; hasActive {
			t.Fatal("active job still exists after scan")
		}
		if _, hasTerm := objs[auctionTerminalJobName(created.ID)]; !hasTerm {
			t.Fatal("terminal job missing after scan")
		}
		gotAfter, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || gotAfter.Status != StatusCompleted || len(gotAfter.Results) != 2 {
			t.Fatalf("GET after scan = %#v err=%#v, want completed with 2 results", gotAfter, apiErr)
		}
	})
}

type deleteHookObjectStore struct {
	ObjectStore
	onDelete func(ctx context.Context, name string, gen int64) error
}

func (s *deleteHookObjectStore) Delete(ctx context.Context, name string, gen int64) error {
	if s.onDelete != nil {
		return s.onDelete(ctx, name, gen)
	}
	return s.ObjectStore.Delete(ctx, name, gen)
}

// (f) Several results that are ready at the same moment are kept by one job write.
func TestAuctionReadyResultsKeptByOneJobWrite(t *testing.T) {
	t.Parallel()
	const total = 8
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 4 })
	created := h.createPoolBatch(t, makeNItemPoolBody(total))
	order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
	h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_batch_keep", order.OrderID, total), nil)

	firstKeepEntered := make(chan struct{})
	releaseFirstKeep := make(chan struct{})
	threeMoreQueued := make(chan struct{})

	var execStarts atomic.Int32
	var threeQueuedOnce sync.Once
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		n := execStarts.Add(1)
		// Call 1 finishes alone so the first keep job write takes only 1 item
		// and blocks in onPut. Calls 2..4 wait until that first keep write has
		// started, then finish and queue 3 results in the buffered completed
		// channel. Calls 5..8 each park on releaseFirstKeep; when call 8 enters,
		// all 4 workers are parked in calls 5..8, so calls 2..4 have all pushed
		// their completions into the channel before releaseFirstKeep is closed.
		if n >= 2 && n <= 4 {
			<-firstKeepEntered
		}
		if n == 8 {
			threeQueuedOnce.Do(func() { close(threeMoreQueued) })
		}
		if n >= 5 {
			<-releaseFirstKeep
		}
		return deliveredOutcome(g.Model)
	}

	base := h.service.store
	activeName := auctionActiveJobName(created.ID)
	var (
		mu              sync.Mutex
		keepDeltas      []int
		prevKept        int
		blockedFirst    bool
		firstKeepClosed sync.Once
	)
	h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
		if name == activeName {
			if aj, err := decodeAuctionJob(data); err == nil && !aj.terminal() {
				keptNow := aj.RequestCounts.Completed + aj.RequestCounts.Failed
				mu.Lock()
				delta := keptNow - prevKept
				if delta > 0 {
					keepDeltas = append(keepDeltas, delta)
					prevKept = keptNow
					if !blockedFirst {
						blockedFirst = true
						mu.Unlock()
						firstKeepClosed.Do(func() { close(firstKeepEntered) })
						<-releaseFirstKeep
						return base.Put(ctx, name, data, cond)
					}
				}
				mu.Unlock()
			}
		}
		return base.Put(ctx, name, data, cond)
	}}

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.service.processAuctionReadyOrder(t.Context(), order)
	}()

	select {
	case <-firstKeepEntered:
	case <-time.After(30 * time.Second):
		t.Fatal("first keep job write did not start")
	}
	select {
	case <-threeMoreQueued:
	case <-time.After(30 * time.Second):
		t.Fatal("workers did not queue 3 more completed items while first keep write was blocked")
	}
	close(releaseFirstKeep)
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("processAuctionReadyOrder did not finish")
	}

	mu.Lock()
	deltas := append([]int(nil), keepDeltas...)
	mu.Unlock()
	batched := false
	for _, d := range deltas {
		if d >= 3 {
			batched = true
			break
		}
	}
	if !batched || len(deltas) >= total {
		t.Fatalf("keep job write deltas = %v (count=%d), want at least one write keeping >=3 results and fewer than %d writes", deltas, len(deltas), total)
	}
	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != total {
		t.Fatalf("GET = %#v err=%#v, want completed with %d results", got, apiErr, total)
	}
}

// (g) Kept results: encode and decode for no results, all, single indexes,
// ranges, several runs, and every refusal of decodeAuctionJob.
func TestAuctionKeptResultsEncodeDecodeAndValidation(t *testing.T) {
	t.Parallel()

	t.Run("encode_and_decode_round_trips", func(t *testing.T) {
		t.Parallel()
		makeStates := func(total int, runs map[int]string) []auctionItemState {
			st := make([]auctionItemState, total)
			for idx, run := range runs {
				st[idx] = auctionItemState{finished: true, run: run}
			}
			return st
		}

		// 1. No results.
		if got := encodeAuctionKeptResults(makeStates(5, nil)); got != nil {
			t.Fatalf("empty states encoded = %#v, want nil", got)
		}
		decodedEmpty, err := decodeAuctionKeptResults(nil, 5)
		if err != nil || !reflect.DeepEqual(decodedEmpty, make([]string, 5)) {
			t.Fatalf("decode nil = (%#v, %v), want 5 empty strings", decodedEmpty, err)
		}

		// 2. All results under one run.
		allRuns := make(map[int]string, 10)
		for i := range 10 {
			allRuns[i] = "2-1"
		}
		encAll := encodeAuctionKeptResults(makeStates(10, allRuns))
		wantAll := []auctionKeptResults{{Run: "2-1", Items: "0-9"}}
		if !reflect.DeepEqual(encAll, wantAll) {
			t.Fatalf("encode all = %#v, want %#v", encAll, wantAll)
		}
		decAll, err := decodeAuctionKeptResults(encAll, 10)
		if err != nil {
			t.Fatalf("decode all: %v", err)
		}
		for i := range 10 {
			if decAll[i] != "2-1" {
				t.Fatalf("decAll[%d] = %q, want 2-1", i, decAll[i])
			}
		}

		// 3. Single index.
		encSingle := encodeAuctionKeptResults(makeStates(10, map[int]string{4: "3-2"}))
		wantSingle := []auctionKeptResults{{Run: "3-2", Items: "4"}}
		if !reflect.DeepEqual(encSingle, wantSingle) {
			t.Fatalf("encode single = %#v, want %#v", encSingle, wantSingle)
		}

		// 4. Ranges and singles: "0-41,43,50-51".
		mixedRuns := make(map[int]string)
		for i := 0; i <= 41; i++ {
			mixedRuns[i] = "7-1"
		}
		mixedRuns[43] = "7-1"
		mixedRuns[50] = "7-1"
		mixedRuns[51] = "7-1"
		encMixed := encodeAuctionKeptResults(makeStates(60, mixedRuns))
		wantMixed := []auctionKeptResults{{Run: "7-1", Items: "0-41,43,50-51"}}
		if !reflect.DeepEqual(encMixed, wantMixed) {
			t.Fatalf("encode mixed = %#v, want %#v", encMixed, wantMixed)
		}
		decMixed, err := decodeAuctionKeptResults(encMixed, 60)
		if err != nil {
			t.Fatalf("decode mixed: %v", err)
		}
		for i := range 60 {
			if decMixed[i] != mixedRuns[i] {
				t.Fatalf("decMixed[%d] = %q, want %q", i, decMixed[i], mixedRuns[i])
			}
		}

		// 5. Several interleaved runs.
		multiRuns := map[int]string{
			0: "2-1",
			1: "5-2",
			2: "2-1",
			3: "2-1",
			4: "2-1",
			5: "5-2",
			6: "5-2",
			7: "2-1",
			9: "9-1",
		}
		encMulti := encodeAuctionKeptResults(makeStates(10, multiRuns))
		wantMulti := []auctionKeptResults{
			{Run: "2-1", Items: "0,2-4,7"},
			{Run: "5-2", Items: "1,5-6"},
			{Run: "9-1", Items: "9"},
		}
		if !reflect.DeepEqual(encMulti, wantMulti) {
			t.Fatalf("encode multi = %#v, want %#v", encMulti, wantMulti)
		}
		decMulti, err := decodeAuctionKeptResults(encMulti, 10)
		if err != nil {
			t.Fatalf("decode multi: %v", err)
		}
		for i := range 10 {
			if decMulti[i] != multiRuns[i] {
				t.Fatalf("decMulti[%d] = %q, want %q", i, decMulti[i], multiRuns[i])
			}
		}
	})

	t.Run("decodeAuctionJob_refusals", func(t *testing.T) {
		t.Parallel()
		fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
		req, parseErr := parseCreate(validPoolCreateBody(), true)
		if parseErr != nil {
			t.Fatalf("parseCreate: %#v", parseErr)
		}
		const id = "batch_pool_0123456789abcdef0123456789abcdef"
		valid := newAuctionJob(id, auctionOrderIDForBatch(id), trustedrouter.LookupHash("sk-tr-owner"), req, fixedNow)
		valid.State = auctionStateRegistered
		valid.WorkspaceID = "ws_1"
		valid.Status = StatusInProgress

		// Sanity: valid kept results + open/closing/unresolved grants are accepted.
		withValid := valid
		withValid.KeptResults = []auctionKeptResults{{Run: "2-1", Items: "0-1"}}
		withValid.Grants = []auctionJobGrant{
			{ID: "grant_open", State: auctionGrantStateOpen},
			{ID: "grant_closing", State: auctionGrantStateClosing, Settle: &auctionGrantSettleNumbers{DeliveredQuantity: 1}},
			{ID: "grant_unres", State: auctionGrantStateUnresolved, Settle: &auctionGrantSettleNumbers{}},
		}
		rawValid, _ := json.Marshal(withValid)
		if _, err := decodeAuctionJob(rawValid); err != nil {
			t.Fatalf("decodeAuctionJob rejected valid job with kept results and grants: %v", err)
		}

		badCases := map[string]func(*auctionJob){
			"run empty":                func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "", Items: "0"}} },
			"run no hyphen":            func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "12", Items: "0"}} },
			"run missing right digits": func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-", Items: "0"}} },
			"run missing left digits":  func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "-1", Items: "0"}} },
			"run extra hyphen":         func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-2-3", Items: "0"}} },
			"run non-digit left":       func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "a-1", Items: "0"}} },
			"run non-digit right":      func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-b", Items: "0"}} },
			"run trailing space":       func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1 ", Items: "0"}} },
			"items empty":              func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: ""}} },
			"items leading comma":      func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: ",0"}} },
			"items trailing comma":     func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0,"}} },
			"items double comma":       func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0,,1"}} },
			"items reversed range":     func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "1-0"}} },
			"items bad range":          func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0-1-2"}} },
			"items missing range end":  func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0-"}} },
			"items negative":           func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "-1"}} },
			"items non-numeric":        func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "abc"}} },
			"items whitespace":         func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: " 0"}} },
			"items plus sign":          func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "+0"}} },
			"items integer overflow": func(j *auctionJob) {
				j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "99999999999999999999999999"}}
			},
			"index equals total":          func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "2"}} },
			"range end equals total":      func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0-2"}} },
			"index above total":           func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "9"}} },
			"duplicate single index":      func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0,0"}} },
			"duplicate overlapping range": func(j *auctionJob) { j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0-1,1"}} },
			"duplicate across runs": func(j *auctionJob) {
				j.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0"}, {Run: "1-2", Items: "0"}}
			},
			"grant invalid id empty": func(j *auctionJob) { j.Grants = []auctionJobGrant{{ID: "", State: auctionGrantStateOpen}} },
			"grant invalid id slash": func(j *auctionJob) { j.Grants = []auctionJobGrant{{ID: "../bad", State: auctionGrantStateOpen}} },
			"grant invalid id dot":   func(j *auctionJob) { j.Grants = []auctionJobGrant{{ID: "grant.1", State: auctionGrantStateOpen}} },
			"grant duplicate id": func(j *auctionJob) {
				j.Grants = []auctionJobGrant{{ID: "g1", State: auctionGrantStateOpen}, {ID: "g1", State: auctionGrantStateOpen}}
			},
			"grant unknown state":      func(j *auctionJob) { j.Grants = []auctionJobGrant{{ID: "g1", State: "settled"}} },
			"grant empty state":        func(j *auctionJob) { j.Grants = []auctionJobGrant{{ID: "g1", State: ""}} },
			"grant closing no numbers": func(j *auctionJob) { j.Grants = []auctionJobGrant{{ID: "g1", State: auctionGrantStateClosing}} },
			"grant unresolved no numbers": func(j *auctionJob) {
				j.Grants = []auctionJobGrant{{ID: "g1", State: auctionGrantStateUnresolved}}
			},
			"grant negative settle number": func(j *auctionJob) {
				j.Grants = []auctionJobGrant{{ID: "g1", State: auctionGrantStateClosing, Settle: &auctionGrantSettleNumbers{DeliveredQuantity: -1}}}
			},
			"negative grant cost": func(j *auctionJob) { j.GrantCostMicrodollars = -1 },
		}

		for name, mutate := range badCases {
			t.Run(name, func(t *testing.T) {
				j := valid
				mutate(&j)
				encoded, err := json.Marshal(j)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := decodeAuctionJob(encoded); err == nil {
					t.Fatalf("decodeAuctionJob accepted %s", name)
				}
			})
		}
	})
}

// (h) Giving up 24 hours past the deadline: one second before the day nothing
// is given up; at the day: closing grant whose settle never answers, open grant
// with kept results, open requests, unreadable input, and a settle that answers
// at that last attempt.
func TestAuctionGiveUpAfterOneDay(t *testing.T) {
	t.Parallel()
	if auctionGiveUpAfter != 24*time.Hour {
		t.Fatalf("auctionGiveUpAfter = %v; the design text says one day", auctionGiveUpAfter)
	}

	t.Run("one_second_before_day_does_not_give_up", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		expiresAt := h.clock.Now().Add(-time.Hour)
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = expiresAt.Unix() })
		seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_wait", orderID, 2), auctionGrantStateClosing, &auctionGrantSettleNumbers{DeliveredQuantity: 1})
		h.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable}
		}

		h.clock.Advance(expiresAt.Add(auctionGiveUpAfter - time.Second).Sub(h.clock.Now()))
		runAuctionTickAndWait(t.Context(), h.service)

		if state := auctionGrantState(t, h, created.ID, "grant_wait"); state != auctionGrantStateClosing {
			t.Fatalf("grant state = %q at 1s before give-up, want closing", state)
		}
		if len(h.grants.renewReqs) != 1 {
			t.Fatalf("renew calls = %d, want 1 (normal waiting behavior before give-up)", len(h.grants.renewReqs))
		}
		if got := countLogLines(h, "batch.auction_given_up "); got != 0 {
			t.Fatalf("given_up logs = %d, want 0", got)
		}
		if _, exists := h.store.snapshotObjects()[auctionTerminalJobName(created.ID)]; exists {
			t.Fatal("batch finished before 24h give-up")
		}
	})

	t.Run("at_day_closing_grant_unanswered_completes_with_unresolved", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		expiresAt := h.clock.Now().Add(-time.Hour)
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = expiresAt.Unix() })
		for i, cid := range []string{"secret-custom-0", "secret-custom-1"} {
			seedAuctionKeptItem(
				t, h, created.ID, i, "1-1",
				Result{ID: resultID(created.ID, cid), CustomID: cid, Response: &ResultResponse{StatusCode: 200, RequestID: fmt.Sprintf("r%d", i), Body: map[string]any{"ok": i}}},
				"grant_stuck",
				auctionCappedTokens{Input: 10, Output: 5},
			)
		}
		wantSettle := auctionGrantSettleNumbers{DeliveredQuantity: 2, InputTokens: 20, OutputTokens: 10}
		seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_stuck", orderID, 2), auctionGrantStateClosing, &wantSettle)
		h.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable}
		}

		h.clock.Advance(expiresAt.Add(auctionGiveUpAfter).Sub(h.clock.Now()))
		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.settleReqs) != 1 || len(h.grants.renewReqs) != 0 || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
			t.Fatalf("settle=%d renew=%d grantExec=%d ordExec=%d, want 1/0/0/0",
				len(h.grants.settleReqs), len(h.grants.renewReqs), len(h.grantExec.calls), len(h.ordExec.calls))
		}
		if len(h.orders.cancelReqs) != 1 {
			t.Fatalf("orders/cancel calls = %d, want 1", len(h.orders.cancelReqs))
		}
		fin := readAuctionJob(t, h, created.ID)
		if fin.Status != StatusCompleted || len(fin.Grants) != 1 || fin.Grants[0].ID != "grant_stuck" ||
			fin.Grants[0].State != auctionGrantStateUnresolved || fin.Grants[0].Settle == nil || *fin.Grants[0].Settle != wantSettle {
			t.Fatalf("finished job = (status=%q grants=%#v), want completed with unresolved grant_stuck keeping %#v", fin.Status, fin.Grants, wantSettle)
		}
		wantLog := fmt.Sprintf(`batch.auction_given_up level=error id=%q order_id=%q open_requests=0 unresolved_grants="grant_stuck"`, created.ID, orderID)
		if got := countLogLines(h, "batch.auction_given_up "); got != 1 || countLogLines(h, wantLog) != 1 {
			t.Fatalf("logs = %v, want single line %q", h.logLines(), wantLog)
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
			t.Fatalf("GET = %#v err=%#v, want completed with both results", got, apiErr)
		}
	})

	t.Run("at_day_open_grants_closed_in_one_write_with_kept_results", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		expiresAt := h.clock.Now().Add(-time.Hour)
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = expiresAt.Unix() })

		seedAuctionKeptItem(
			t, h, created.ID, 0, "1-1",
			Result{ID: resultID(created.ID, "secret-custom-0"), CustomID: "secret-custom-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": 0}}},
			"grant_open_1",
			auctionCappedTokens{Input: 11, Cached: 2, Output: 7},
		)
		seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_open_1", orderID, 2), auctionGrantStateOpen, nil)
		seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_open_2", orderID, 1), auctionGrantStateOpen, nil)

		// Track active job writes to prove both open grants become closing in ONE write.
		base := h.service.store
		activeName := auctionActiveJobName(created.ID)
		var closingWrites int
		h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
			if name == activeName {
				if aj, err := decodeAuctionJob(data); err == nil {
					if g1, ok1 := findAuctionJobGrant(aj.Grants, "grant_open_1"); ok1 && g1.State == auctionGrantStateClosing {
						if g2, ok2 := findAuctionJobGrant(aj.Grants, "grant_open_2"); ok2 && g2.State == auctionGrantStateClosing {
							closingWrites++
						}
					}
				}
			}
			return base.Put(ctx, name, data, cond)
		}}

		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			if req.GrantID == "grant_open_1" {
				return nil, errors.New("connection reset")
			}
			return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 300}, nil
		}

		h.clock.Advance(expiresAt.Add(auctionGiveUpAfter).Sub(h.clock.Now()))
		runAuctionTickAndWait(t.Context(), h.service)

		if closingWrites != 1 {
			t.Fatalf("writes setting both open grants to closing = %d, want 1", closingWrites)
		}
		if len(h.grants.settleReqs) != 2 || len(h.grants.renewReqs) != 0 || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
			t.Fatalf("settles=%#v renews=%d grantExec=%d ordExec=%d", h.grants.settleReqs, len(h.grants.renewReqs), len(h.grantExec.calls), len(h.ordExec.calls))
		}
		want1 := trustedrouter.AuctionGrantSettleRequest{
			GrantID: "grant_open_1", GatewayID: auctionGatewayID(created.ID),
			DeliveredQuantity: 1, InputTokens: 11, CachedTokens: 2, OutputTokens: 7,
		}
		if h.grants.settleReqs[0] != want1 {
			t.Fatalf("grant_open_1 settle = %#v, want %#v", h.grants.settleReqs[0], want1)
		}
		fin := readAuctionJob(t, h, created.ID)
		if fin.Status != StatusExpired || len(fin.Grants) != 1 || fin.Grants[0].ID != "grant_open_1" ||
			fin.Grants[0].State != auctionGrantStateUnresolved || fin.GrantCostMicrodollars != 300 {
			t.Fatalf("finished job = (status=%q grants=%#v cost=%d)", fin.Status, fin.Grants, fin.GrantCostMicrodollars)
		}
		wantLog := fmt.Sprintf(`batch.auction_given_up level=error id=%q order_id=%q open_requests=1 unresolved_grants="grant_open_1"`, created.ID, orderID)
		if got := countLogLines(h, wantLog); got != 1 {
			t.Fatalf("logs = %v, want %q", h.logLines(), wantLog)
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusExpired || len(got.Results) != 1 || got.Results[0].Response.RequestID != "r0" {
			t.Fatalf("GET = %#v err=%#v, want expired with item 0", got, apiErr)
		}
	})

	t.Run("at_day_open_requests_ends_expired_without_running", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		expiresAt := h.clock.Now().Add(-time.Hour)
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = expiresAt.Unix() })

		h.clock.Advance(expiresAt.Add(auctionGiveUpAfter).Sub(h.clock.Now()))
		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.orders.statusReqs) != 0 || len(h.grants.claimReqs) != 0 || len(h.ordExec.calls) != 0 || len(h.grantExec.calls) != 0 {
			t.Fatalf("unexpected work on give-up: status=%d claim=%d ord=%d grant=%d",
				len(h.orders.statusReqs), len(h.grants.claimReqs), len(h.ordExec.calls), len(h.grantExec.calls))
		}
		if len(h.orders.cancelReqs) != 1 {
			t.Fatalf("orders/cancel calls = %d, want 1", len(h.orders.cancelReqs))
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusExpired || len(got.Results) != 0 || got.Usage != nil {
			t.Fatalf("GET = %#v err=%#v, want expired with 0 results and nil usage", got, apiErr)
		}
		wantLog := fmt.Sprintf(`batch.auction_given_up level=error id=%q order_id=%q open_requests=2 unresolved_grants=""`, created.ID, orderID)
		if got := countLogLines(h, wantLog); got != 1 {
			t.Fatalf("logs = %v, want %q", h.logLines(), wantLog)
		}
	})

	t.Run("at_day_unreadable_input_still_gives_up", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		expiresAt := h.clock.Now().Add(-time.Hour)
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = expiresAt.Unix() })

		// Delete the batch input object so openAuctionInput cannot read it.
		if err := h.store.inner.Delete(t.Context(), auctionInputObjectName(created.ID), 0); err != nil {
			t.Fatal(err)
		}

		// Before 24h: unreadable input keeps the batch open (scheduled retry).
		h.clock.Advance(expiresAt.Add(auctionGiveUpAfter - time.Second).Sub(h.clock.Now()))
		runAuctionTickAndWait(t.Context(), h.service)
		if _, exists := h.store.snapshotObjects()[auctionActiveJobName(created.ID)]; !exists {
			t.Fatal("batch ended before 24h despite unreadable input")
		}

		// At 24h (and past both scan interval and retry delay): give up runs BEFORE openAuctionInput.
		h.clock.Advance(max(h.service.auction.ScanInterval, h.service.auction.RetryDelay) + time.Second)
		runAuctionTickAndWait(t.Context(), h.service)

		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusExpired || len(got.Results) != 0 {
			t.Fatalf("GET = %#v err=%#v, want expired", got, apiErr)
		}
		wantLog := fmt.Sprintf(`batch.auction_given_up level=error id=%q order_id=%q open_requests=2 unresolved_grants=""`, created.ID, orderID)
		if got := countLogLines(h, wantLog); got != 1 {
			t.Fatalf("logs = %v, want %q", h.logLines(), wantLog)
		}
		if len(h.orders.cancelReqs) != 1 {
			t.Fatalf("orders/cancel calls = %d, want 1", len(h.orders.cancelReqs))
		}
	})

	t.Run("at_day_settle_answers_at_last_attempt", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		expiresAt := h.clock.Now().Add(-time.Hour)
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) { aj.ExpiresAt = expiresAt.Unix() })
		for i, cid := range []string{"secret-custom-0", "secret-custom-1"} {
			seedAuctionKeptItem(
				t, h, created.ID, i, "1-1",
				Result{ID: resultID(created.ID, cid), CustomID: cid, Response: &ResultResponse{StatusCode: 200, RequestID: fmt.Sprintf("r%d", i), Body: map[string]any{"ok": i}}},
				"grant_last_try",
				auctionCappedTokens{Input: 10, Output: 5},
			)
		}
		seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_last_try", orderID, 2), auctionGrantStateClosing, &auctionGrantSettleNumbers{DeliveredQuantity: 2, InputTokens: 20, OutputTokens: 10})
		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 6000}, nil
		}

		h.clock.Advance(expiresAt.Add(auctionGiveUpAfter).Sub(h.clock.Now()))
		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.settleReqs) != 1 || len(h.grants.renewReqs) != 0 || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
			t.Fatalf("settle=%d renew=%d grantExec=%d ordExec=%d, want 1/0/0/0",
				len(h.grants.settleReqs), len(h.grants.renewReqs), len(h.grantExec.calls), len(h.ordExec.calls))
		}
		fin := readAuctionJob(t, h, created.ID)
		if fin.Status != StatusCompleted || len(fin.Grants) != 0 || fin.GrantCostMicrodollars != 6000 || !fin.GrantsSettled {
			t.Fatalf("finished job = (status=%q grants=%#v cost=%d settled=%t)", fin.Status, fin.Grants, fin.GrantCostMicrodollars, fin.GrantsSettled)
		}
		wantLog := fmt.Sprintf(`batch.auction_given_up level=error id=%q order_id=%q open_requests=0 unresolved_grants=""`, created.ID, orderID)
		if got := countLogLines(h, wantLog); got != 1 {
			t.Fatalf("logs = %v, want %q", h.logLines(), wantLog)
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || got.Usage == nil || got.Usage.Cost != 0.006 {
			t.Fatalf("GET = %#v err=%#v, want completed with cost 0.006", got, apiErr)
		}
	})
}

// (i) An old-format job ("registered"): ignored by the worker (scan logs
// batch.auction_old_format) and readable by listing when finished.
func TestAuctionOldFormatJobIgnoredByWorkerAndReadableWhenFinished(t *testing.T) {
	t.Parallel()

	for _, pastDeadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("active_old_job_ignored_by_scan_and_ready_order/past_deadline=%t", pastDeadline), func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
				aj.State = auctionStateRegisteredOld
				if pastDeadline {
					aj.ExpiresAt = h.clock.Now().Add(-time.Hour).Unix()
				}
				aj.NextAttemptAt = h.clock.Now().Add(-time.Second).Unix()
			})
			opsBefore := len(h.store.snapshotOps())
			ordersBefore := h.orders.totalCalls()

			h.grants.readyFn = readyOrderFn(created.Pool.OrderID, created.ID, nil)
			runAuctionTickAndWait(t.Context(), h.service)

			if h.grants.nonReadyCalls() != 0 || h.orders.totalCalls() != ordersBefore || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
				t.Fatalf("old job triggered work: grants=%d orders=%d grantExec=%d ordExec=%d",
					h.grants.nonReadyCalls(), h.orders.totalCalls()-ordersBefore, len(h.grantExec.calls), len(h.ordExec.calls))
			}
			for _, op := range h.store.snapshotOps()[opsBefore:] {
				if op.op == "put" || op.op == "delete" {
					t.Fatalf("old job triggered store mutation: %#v", op)
				}
			}
			wantLog := fmt.Sprintf("batch.auction_old_format id=%q", created.ID)
			if got := countLogLines(h, wantLog); got != 1 {
				t.Fatalf("old format log lines = %d, want 1 (%q); logs = %v", got, wantLog, h.logLines())
			}
		})
	}

	t.Run("finished_old_job_readable_by_listing", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		req, apiErr := parseCreate(validPoolCreateBody(), true)
		if apiErr != nil {
			t.Fatalf("parseCreate: %#v", apiErr)
		}
		const oldID = "batch_pool_77777777777777777777777777777777"
		oldJob := newAuctionJob(oldID, auctionOrderIDForBatch(oldID), trustedrouter.LookupHash("sk-tr-owner"), req, h.clock.Now())
		oldJob.State = auctionStateRegisteredOld
		oldJob.WorkspaceID = "ws_buyer_1"
		oldJob.Status = StatusCompleted
		fin := h.clock.Now().Unix()
		oldJob.FinalizedAt = &fin
		oldJob.RequestCounts = RequestCounts{Total: 2, Completed: 2}
		rawJob, _ := json.Marshal(oldJob)
		if _, err := h.store.inner.Put(t.Context(), auctionTerminalJobName(oldID), rawJob, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		for i, cid := range []string{"secret-custom-0", "secret-custom-1"} {
			cpBytes, _ := json.Marshal(itemCheckpoint{
				Result: Result{
					ID:       resultID(oldID, cid),
					CustomID: cid,
					Response: &ResultResponse{StatusCode: 200, RequestID: fmt.Sprintf("old-req-%d", i), Body: map[string]any{"ok": i}},
				},
			})
			sealed, err := h.protector.Seal(t.Context(), oldID, itemResultKind(i), cpBytes)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.store.inner.Put(t.Context(), auctionOldItemResultName(oldID, i), sealed, PutCondition{Generation: 0}); err != nil {
				t.Fatal(err)
			}
		}

		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", oldID)
		if getErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 ||
			got.Results[0].Response.RequestID != "old-req-0" || got.Results[1].Response.RequestID != "old-req-1" {
			t.Fatalf("GET finished old job = %#v err=%#v, want completed with both old results", got, getErr)
		}

		// Missing item on completed old job is refused.
		if err := h.store.inner.Delete(t.Context(), auctionOldItemResultName(oldID, 1), 0); err != nil {
			t.Fatal(err)
		}
		if _, missingErr := h.service.PrepareGet(t.Context(), "sk-tr-owner", oldID); missingErr == nil || missingErr.Message != "batch results unavailable" {
			t.Fatalf("PrepareGet old job with missing item = %#v, want batch results unavailable", missingErr)
		}
	})

	t.Run("completed_new_job_missing_kept_result_is_refused_without_listing", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		req, apiErr := parseCreate(validPoolCreateBody(), true)
		if apiErr != nil {
			t.Fatalf("parseCreate: %#v", apiErr)
		}
		const newID = "batch_pool_88888888888888888888888888888888"
		newJob := newAuctionJob(newID, auctionOrderIDForBatch(newID), trustedrouter.LookupHash("sk-tr-owner"), req, h.clock.Now())
		newJob.State = auctionStateRegistered
		newJob.WorkspaceID = "ws_buyer_1"
		newJob.Status = StatusCompleted
		fin := h.clock.Now().Unix()
		newJob.FinalizedAt = &fin
		newJob.RequestCounts = RequestCounts{Total: 2, Completed: 2}
		newJob.KeptResults = []auctionKeptResults{{Run: "2-1", Items: "0"}}
		rawJob, _ := json.Marshal(newJob)
		if _, err := h.store.inner.Put(t.Context(), auctionTerminalJobName(newID), rawJob, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		opsBefore := len(h.store.snapshotOps())
		if _, missingErr := h.service.PrepareGet(t.Context(), "sk-tr-owner", newID); missingErr == nil || missingErr.Message != "batch results unavailable" {
			t.Fatalf("PrepareGet completed new job with missing kept result = %#v, want batch results unavailable", missingErr)
		}
		for _, op := range h.store.snapshotOps()[opsBefore:] {
			if op.op == "list" {
				t.Fatalf("PrepareGet on new job called List: %#v", op)
			}
		}
	})
}

// Every state-dependent path (ready order, finished GET, scan move of a
// finished active job, scan resume/takeover, and deadline handling) treats
// "registered_open" the same as "registered_2".
func TestAuctionRegisteredOpenStatePaths(t *testing.T) {
	t.Parallel()

	openBody := func(onDeadline string) []byte {
		return []byte(fmt.Sprintf(`{
			"endpoint": "/v1/chat/completions",
			"model": "professional",
			"pool": {"max_price": "85%%", "finish_within": "4h", "on_deadline": %q, "min_privacy": "open"},
			"requests": [
				{"custom_id": "open-0", "body": {"messages": [{"role": "user", "content": "one"}]}},
				{"custom_id": "open-1", "body": {"messages": [{"role": "user", "content": "two"}]}}
			]
		}`, onDeadline))
	}

	t.Run("ready_order_and_finished_get_without_listing", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openBody("spot"))
		if got := readActiveAuctionJob(t, h, created.ID); got.State != auctionStateRegisteredOpen {
			t.Fatalf("created state = %q, want %q", got.State, auctionStateRegisteredOpen)
		}
		h.grants.readyFn = readyOrderFn(created.Pool.OrderID, created.ID, nil)
		h.grants.claimFn = claimOnceFn(trustedrouter.AuctionClaimedGrant{
			GrantID:       "grant_open_ready",
			OrderID:       created.Pool.OrderID,
			Quantity:      2,
			Model:         "openai/gpt-4o",
			UpstreamModel: "gpt-4o-2026",
			Provider:      "openai",
		}, nil)

		runAuctionTickAndWait(t.Context(), h.service)

		opsBefore := len(h.store.snapshotOps())
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
			t.Fatalf("GET finished registered_open job = (%#v, %#v), want completed with 2 results", got, getErr)
		}
		for _, op := range h.store.snapshotOps()[opsBefore:] {
			if op.op == "list" {
				t.Fatalf("PrepareGet on registered_open job called List: %#v", op)
			}
		}
	})

	t.Run("scan_moves_finished_active_job_to_terminal", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openBody("spot"))
		for i, cid := range []string{"open-0", "open-1"} {
			seedAuctionKeptItem(t, h, created.ID, i, "2-1",
				Result{ID: resultID(created.ID, cid), CustomID: cid, Response: &ResultResponse{StatusCode: 200, RequestID: fmt.Sprintf("req-%d", i), Body: map[string]any{"ok": i}}},
				"grant_done", auctionCappedTokens{Input: 10, Output: 5})
		}
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
			aj.Status = StatusCompleted
			fin := h.clock.Now().Unix()
			aj.FinalizedAt = &fin
			aj.RequestCounts = RequestCounts{Total: 2, Completed: 2}
		})

		runAuctionTickAndWait(t.Context(), h.service)

		if _, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("active job still present after scan move: err=%v", err)
		}
		termObj, err := h.store.inner.Get(t.Context(), auctionTerminalJobName(created.ID))
		if err != nil {
			t.Fatalf("terminal job missing after scan move: %v", err)
		}
		aj, err := decodeAuctionJob(termObj.Data)
		if err != nil || aj.State != auctionStateRegisteredOpen || aj.Status != StatusCompleted {
			t.Fatalf("terminal job = (%#v, %v), want completed %q", aj, err, auctionStateRegisteredOpen)
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
			t.Fatalf("GET moved registered_open job = (%#v, %#v), want completed with 2 results", got, getErr)
		}
	})

	for _, mode := range []string{"retry_due", "expired_lease"} {
		t.Run("scan_resumes_and_takes_over/"+mode, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, openBody("spot"))
			seedAuctionGrantRecord(t, h, created.ID, trustedrouter.AuctionClaimedGrant{
				GrantID:       "grant_open_" + mode,
				OrderID:       created.Pool.OrderID,
				Quantity:      2,
				Model:         "openai/gpt-4o",
				UpstreamModel: "gpt-4o-2026",
				Provider:      "openai",
			}, auctionGrantStateOpen, nil)
			markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
				if mode == "retry_due" {
					aj.NextAttemptAt = h.clock.Now().Add(-time.Second).Unix()
				} else {
					aj.LeaseOwner = "dead-worker"
					aj.LeaseUntil = h.clock.Now().Add(-time.Second).Unix()
				}
			})
			h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				return &trustedrouter.AuctionGrantRenewResult{}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.grantExec.calls) != 2 {
				t.Fatalf("ExecuteGranted calls = %d, want 2", len(h.grantExec.calls))
			}
			if !h.grantExec.calls[0].grant.Open || h.grantExec.calls[0].grant.UpstreamModel != "gpt-4o-2026" {
				t.Fatalf("grant = %#v, want open grant with gpt-4o-2026", h.grantExec.calls[0].grant)
			}
			got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if getErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
				t.Fatalf("GET resumed job = (%#v, %#v), want completed with 2 results", got, getErr)
			}
		})
	}

	for _, tc := range []struct {
		name       string
		onDeadline string
		wantStatus string
		wantSpot   int
	}{
		{"scan_deadline_cancel", "cancel", StatusExpired, 0},
		{"scan_deadline_spot", "spot", StatusCompleted, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, openBody(tc.onDeadline))
			markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
				aj.ExpiresAt = h.clock.Now().Add(-time.Second).Unix()
			})
			h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{
					OrderID:      created.Pool.OrderID,
					Status:       "expired",
					Quantity:     2,
					OpenQuantity: 2,
				}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.ordExec.calls) != tc.wantSpot {
				t.Fatalf("spot calls = %d, want %d", len(h.ordExec.calls), tc.wantSpot)
			}
			got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if getErr != nil || got.Status != tc.wantStatus {
				t.Fatalf("GET after deadline = (%#v, %#v), want status %q", got, getErr, tc.wantStatus)
			}
		})
	}

	t.Run("direct_processAuctionDeadline", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openBody("cancel"))
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
			aj.ExpiresAt = h.clock.Now().Add(-time.Second).Unix()
		})
		h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:      created.Pool.OrderID,
				Status:       "expired",
				Quantity:     2,
				OpenQuantity: 2,
			}, nil
		}
		stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}
		aj, err := decodeAuctionJob(stored.Data)
		if err != nil {
			t.Fatal(err)
		}

		h.service.processAuctionDeadline(t.Context(), stored, aj)

		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusExpired {
			t.Fatalf("GET after direct processAuctionDeadline = (%#v, %#v), want expired", got, getErr)
		}
	})
}

// Pin how this image (and the baseline image, which has the same unknown-state
// branch) handles a job in a state it does not know: scan and ready-order
// processing leave it untouched with no mutations or control-plane calls, and
// GET returns a 503 batch_unavailable error without mutating anything.
func TestAuctionUnknownStateJobIgnoredByWorkerAndUnavailableOnGet(t *testing.T) {
	t.Parallel()

	for _, pastDeadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("past_deadline=%t", pastDeadline), func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
			if err != nil {
				t.Fatal(err)
			}
			aj, err := decodeAuctionJob(stored.Data)
			if err != nil {
				t.Fatal(err)
			}
			aj.State = "registered_future"
			if pastDeadline {
				aj.ExpiresAt = h.clock.Now().Add(-time.Hour).Unix()
			}
			aj.NextAttemptAt = h.clock.Now().Add(-time.Second).Unix()
			aj.LeaseOwner = "other-worker"
			aj.LeaseUntil = h.clock.Now().Add(-time.Second).Unix()
			rawUnknown, err := json.Marshal(aj)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeAuctionJob(rawUnknown); err == nil {
				t.Fatal("decodeAuctionJob accepted unknown state registered_future")
			}
			if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(created.ID), rawUnknown, PutCondition{Generation: stored.Generation}); err != nil {
				t.Fatal(err)
			}

			opsBefore := len(h.store.snapshotOps())
			ordersBefore := h.orders.totalCalls()

			h.grants.readyFn = readyOrderFn(created.Pool.OrderID, created.ID, nil)
			runAuctionTickAndWait(t.Context(), h.service)

			if h.grants.nonReadyCalls() != 0 || h.orders.totalCalls() != ordersBefore || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
				t.Fatalf("unknown state job triggered work: grants=%d orders=%d grantExec=%d ordExec=%d",
					h.grants.nonReadyCalls(), h.orders.totalCalls()-ordersBefore, len(h.grantExec.calls), len(h.ordExec.calls))
			}
			if got := countLogLines(h, "batch.auction_old_format"); got != 0 {
				t.Fatalf("unknown state logged batch.auction_old_format %d times, want 0", got)
			}

			if _, getErr := h.service.PrepareGet(t.Context(), "sk-tr-owner", created.ID); getErr == nil ||
				getErr.Status != http.StatusServiceUnavailable || getErr.Code != "batch_unavailable" || getErr.Message != "batch metadata unavailable" {
				t.Fatalf("PrepareGet on unknown state = %#v, want 503 batch_unavailable (batch metadata unavailable)", getErr)
			}

			for _, op := range h.store.snapshotOps()[opsBefore:] {
				if op.op == "put" || op.op == "delete" {
					t.Fatalf("unknown state job triggered store mutation: %#v", op)
				}
			}
			if h.orders.totalCalls() != ordersBefore {
				t.Fatalf("PrepareGet on unknown state called orders %d times", h.orders.totalCalls()-ordersBefore)
			}
		})
	}
}

// (j) Storage call counts for a batch of N requests under one grant.
func TestAuctionStorageWriteCountsForBatchUnderOneGrant(t *testing.T) {
	t.Parallel()
	const n = 5
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
	created := h.createPoolBatch(t, makeNItemPoolBody(n))
	order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
	h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_count", order.OrderID, n), nil)
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return deliveredOutcome(g.Model)
	}

	opsBefore := len(h.store.snapshotOps())
	h.service.processAuctionReadyOrder(t.Context(), order)

	var (
		resultPuts   int
		statePuts    int
		grantPuts    int
		activePuts   int
		terminalPuts int
		activeDels   int
		lists        int
	)
	itemsPrefix := auctionArtifactPrefix + created.ID + "/items/"
	statesPrefix := auctionArtifactPrefix + created.ID + "/states/"
	grantsPrefix := auctionArtifactPrefix + created.ID + "/grants/"
	activeName := auctionActiveJobName(created.ID)
	termName := auctionTerminalJobName(created.ID)

	for _, op := range h.store.snapshotOps()[opsBefore:] {
		switch op.op {
		case "put":
			switch {
			case strings.HasPrefix(op.name, itemsPrefix):
				resultPuts++
			case strings.HasPrefix(op.name, statesPrefix):
				statePuts++
			case strings.HasPrefix(op.name, grantsPrefix):
				grantPuts++
			case op.name == activeName:
				activePuts++
			case op.name == termName:
				terminalPuts++
			default:
				t.Fatalf("unexpected put to %q", op.name)
			}
		case "delete":
			if op.name == activeName {
				activeDels++
			}
		case "list":
			lists++
		}
	}

	// Active job writes: 1 claim + 1 add open grant + [1..N] kept results (one
	// write per collected batch) + 1 closing + 1 settled + 1 finish = 6..N+5.
	if resultPuts != n {
		t.Fatalf("result puts = %d, want %d", resultPuts, n)
	}
	if statePuts != n {
		t.Fatalf("state puts = %d, want %d", statePuts, n)
	}
	if grantPuts != 1 {
		t.Fatalf("grant puts = %d, want 1", grantPuts)
	}
	if activePuts < 6 || activePuts > n+5 {
		t.Fatalf("active job puts = %d, want in [6, %d] (5 lifecycle writes + 1..%d kept writes)", activePuts, n+5, n)
	}
	if terminalPuts != 1 || activeDels != 1 {
		t.Fatalf("terminal puts = %d, active deletes = %d, want 1 and 1", terminalPuts, activeDels)
	}
	if lists != 0 {
		t.Fatalf("list calls during batch execution = %d, want 0", lists)
	}

	// GET lists nothing and reads only the terminal job and N kept results.
	opsBeforeGet := len(h.store.snapshotOps())
	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != n {
		t.Fatalf("GET = %#v err=%#v, want completed with %d results", got, apiErr, n)
	}
	getLists := 0
	for _, op := range h.store.snapshotOps()[opsBeforeGet:] {
		if op.op == "list" {
			getLists++
		}
	}
	if getLists != 0 {
		t.Fatalf("list calls during GET = %d, want 0", getLists)
	}
}

// Storage takes about one write of an object a second, so a job write that
// keeps results comes a second after the one before it, and not earlier.
func TestAuctionJobWritesThatKeepResultsAreASecondApart(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"grant", "spot"} {
		for _, tc := range []struct {
			name  string
			taken time.Duration // the time the request takes
			want  []time.Duration
		}{
			{"at once", 0, []time.Duration{time.Second}},
			{"a part of the second", 400 * time.Millisecond, []time.Duration{600 * time.Millisecond}},
			{"a second", time.Second, nil},
			{"the clock went back", -time.Hour, []time.Duration{time.Second}},
		} {
			t.Run(mode+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				h := newWorkerHarness(t)
				created := h.createPoolBatch(t, makeNItemPoolBody(1))
				stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
				if err != nil {
					t.Fatal(err)
				}
				aj, err := decodeAuctionJob(stored.Data)
				if err != nil {
					t.Fatal(err)
				}
				lease, ok, err := h.service.claimAuctionJob(t.Context(), stored, aj)
				if err != nil || !ok {
					t.Fatalf("claimAuctionJob = (%t, %v)", ok, err)
				}
				payload, err := h.service.openAuctionInput(t.Context(), aj)
				if err != nil {
					t.Fatal(err)
				}
				var waits []time.Duration
				h.service.auctionSleep = func(_ context.Context, d time.Duration) error {
					waits = append(waits, d)
					return nil
				}
				h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
					h.clock.Advance(tc.taken)
					return deliveredOutcome(g.Model)
				}
				h.ordExec.fn = func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
					h.clock.Advance(tc.taken)
					return http.StatusOK, "req-spot", []byte(`{"id":"chatcmpl-spot"}`), nil
				}
				leaseCtx, cancelLease := context.WithCancel(t.Context())
				defer cancelLease()
				states, pending := make([]auctionItemState, 1), []int{0}
				if mode == "grant" {
					grant := routableClaimedGrant("grant_pace", aj.OrderID, 1)
					err = h.service.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, &pending, grant, nil)
				} else {
					err = h.service.runAuctionSpotFallback(leaseCtx, cancelLease, lease, aj, payload, states)
				}
				if _, kept := keptAuctionItemResult(t, h, created.ID, 0); err != nil || !kept {
					t.Fatalf("control: err = %v, kept = %t", err, kept)
				}
				if !reflect.DeepEqual(waits, tc.want) {
					t.Fatalf("waits before the job write = %v, want %v", waits, tc.want)
				}
			})
		}
	}
}

// A request at the spot price whose result cannot be stored ends the pass,
// but a request that is running by then goes on to its end and is kept: the
// buyer pays for it.
func TestAuctionSpotRequestsRunningWhenAnotherFailsAreKept(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 2 })
	created := h.createPoolBatch(t, makeNItemPoolBody(3))
	order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
	markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
	h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
	}
	base := h.service.store
	var tries, failing atomic.Int32
	failing.Store(1)
	gaveUp, running := make(chan struct{}), make(chan struct{})
	h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
		if failing.Load() == 1 && strings.Contains(name, "/items/00000001.") {
			if tries.Add(1) == 1+auctionWriteRepeats {
				close(gaveUp)
			}
			return StoredObject{}, errors.New("storage did not answer")
		}
		return base.Put(ctx, name, data, cond)
	}}
	var mu sync.Mutex
	var ran []string
	h.ordExec.fn = func(ctx context.Context, _, _ string, _ []byte, key string) (int, string, []byte, error) {
		mu.Lock()
		ran = append(ran, key[strings.LastIndex(key, ":")+1:])
		mu.Unlock()
		if strings.HasSuffix(key, ":1") {
			<-running
		}
		if strings.HasSuffix(key, ":0") {
			close(running)
			<-gaveUp
			select {
			case <-ctx.Done():
				return 0, "", nil, ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		return http.StatusOK, "req-" + key, []byte(`{"id":"chatcmpl-spot"}`), nil
	}

	h.service.processAuctionReadyOrder(t.Context(), order)

	if _, kept := keptAuctionItemResult(t, h, created.ID, 0); !kept {
		t.Fatal("the request that was running was not kept")
	}
	if _, kept := keptAuctionItemResult(t, h, created.ID, 1); kept {
		t.Fatal("the request whose result was not stored was kept")
	}
	aj := readActiveAuctionJob(t, h, created.ID)
	if len(ran) != 2 || aj.LeaseOwner != "" || aj.NextAttemptAt == 0 {
		t.Fatalf("requests run = %q, owner = %q, next attempt = %d, want 0 and 1 run and a retry", ran, aj.LeaseOwner, aj.NextAttemptAt)
	}

	failing.Store(0)
	h.clock.Advance(defaultAuctionRetryDelay)
	h.service.processAuctionReadyOrder(t.Context(), order)
	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 3 || len(ran) != 4 {
		t.Fatalf("GET = %#v err=%#v, requests run = %q, want completed, request 0 run once", got, apiErr, ran)
	}
}

// A claimed grant whose sealed object's write is not answered is run all the
// same, whether the first try landed or a repeat does.
func TestAuctionClaimedGrantIsRunAfterAnUnansweredWrite(t *testing.T) {
	t.Parallel()
	for _, landed := range []bool{false, true} {
		t.Run(fmt.Sprintf("first_try_landed=%t", landed), func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_unanswered", order.OrderID, 1), nil)
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(g.Model)
			}
			base := h.service.store
			var tries atomic.Int32
			h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if name == auctionGrantRecordName(created.ID, "grant_unanswered") && tries.Add(1) == 1 {
					if landed {
						if _, err := base.Put(ctx, name, data, cond); err != nil {
							t.Errorf("control: first try: %v", err)
						}
					}
					return StoredObject{}, errors.New("storage did not answer")
				}
				return base.Put(ctx, name, data, cond)
			}}

			h.service.processAuctionReadyOrder(t.Context(), order)

			if tries.Load() != 2 {
				t.Fatalf("writes of the grant = %d, want 2", tries.Load())
			}
			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
				t.Fatalf("settlements = %#v, want one with one delivered", h.grants.settleReqs)
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted {
				t.Fatalf("GET = %#v err=%#v, want completed", got, apiErr)
			}
		})
	}
}

// A batch that ended at its deadline is ended also when it could not be moved
// to the finished jobs: the order is canceled, and the scan moves the job.
func TestAuctionBatchEndsWhenItsMoveFails(t *testing.T) {
	t.Parallel()
	for _, late := range []time.Duration{time.Second, auctionGiveUpAfter} {
		t.Run(late.String(), func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
			markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-late).Unix() })
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "canceled"}, nil
			}
			base := h.service.store
			var failing atomic.Bool
			failing.Store(true)
			h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if failing.Load() && name == auctionTerminalJobName(created.ID) {
					return StoredObject{}, errors.New("storage did not answer")
				}
				return base.Put(ctx, name, data, cond)
			}}

			h.service.processAuctionReadyOrder(t.Context(), order)

			if aj := readActiveAuctionJob(t, h, created.ID); aj.Status != StatusExpired || aj.LeaseOwner != "" || aj.NextAttemptAt != 0 {
				t.Fatalf("job status = %q owner = %q next attempt = %d, want expired and let go", aj.Status, aj.LeaseOwner, aj.NextAttemptAt)
			}
			if len(h.orders.cancelReqs) != 1 {
				t.Fatalf("orders/cancel calls = %d, want 1", len(h.orders.cancelReqs))
			}
			failing.Store(false)
			runAuctionTickAndWait(t.Context(), h.service)
			objects := h.store.snapshotObjects()
			if objects[auctionActiveJobName(created.ID)] != nil || objects[auctionTerminalJobName(created.ID)] == nil {
				t.Fatal("the scan did not move the job")
			}
			if len(h.orders.cancelReqs) != 1 {
				t.Fatalf("orders/cancel calls after the scan = %d, want 1", len(h.orders.cancelReqs))
			}
		})
	}
}

// The second counts from the job write before, not from the first one.
func TestAuctionEveryJobWriteThatKeepsResultsStartsTheSecondAnew(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
	created := h.createPoolBatch(t, makeNItemPoolBody(1))
	stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
	if err != nil {
		t.Fatal(err)
	}
	aj, err := decodeAuctionJob(stored.Data)
	if err != nil {
		t.Fatal(err)
	}
	lease, ok, err := h.service.claimAuctionJob(t.Context(), stored, aj)
	if err != nil || !ok {
		t.Fatalf("claimAuctionJob = (%t, %v)", ok, err)
	}
	var waits []time.Duration
	h.service.auctionSleep = func(_ context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	for _, passed := range []time.Duration{time.Second, 100 * time.Millisecond, time.Second, 0} {
		h.clock.Advance(passed)
		lease.pace(t.Context())
		if err := lease.update(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
	}
	if want := []time.Duration{900 * time.Millisecond, time.Second}; !reflect.DeepEqual(waits, want) {
		t.Fatalf("waits = %v, want %v", waits, want)
	}
}

// What a heartbeat writes is the lease's new end, also for the checks against
// the clock.
func TestAuctionJobLeaseIsHeldUntilTheEndItWroteLast(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(1))
	stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
	if err != nil {
		t.Fatal(err)
	}
	aj, err := decodeAuctionJob(stored.Data)
	if err != nil {
		t.Fatal(err)
	}
	lease, ok, err := h.service.claimAuctionJob(t.Context(), stored, aj)
	if err != nil || !ok {
		t.Fatalf("claimAuctionJob = (%t, %v)", ok, err)
	}
	for range 2 {
		h.clock.Advance(90 * time.Second)
		if !lease.heldAt(h.clock.Now()) {
			t.Fatal("the lease is not held 90 seconds after it was written")
		}
		if err := lease.update(t.Context(), nil); err != nil {
			t.Fatal(err)
		}
	}
	h.clock.Advance(100 * time.Second)
	if lease.heldAt(h.clock.Now()) {
		t.Fatal("the lease is held 100 seconds after it was written")
	}
}

// A job write that storage did not take leaves the lease's list of grants as
// it was: the functions that change the list make a new one.
func TestAuctionJobGrantListsAreNotChangedInPlace(t *testing.T) {
	t.Parallel()
	numbers := auctionGrantSettleNumbers{DeliveredQuantity: 3}
	grants := append(make([]auctionJobGrant, 0, 8),
		auctionJobGrant{ID: "a", State: auctionGrantStateOpen},
		auctionJobGrant{ID: "b", State: auctionGrantStateOpen})
	before := append([]auctionJobGrant(nil), grants[:cap(grants)]...)
	for _, changed := range [][]auctionJobGrant{
		setAuctionJobGrantState(grants, "a", auctionGrantStateClosing, &numbers),
		removeAuctionJobGrant(grants, "a"),
		addAuctionJobGrants(grants, []trustedrouter.AuctionClaimedGrant{{GrantID: "c"}}),
	} {
		if reflect.DeepEqual(changed, grants) {
			t.Fatalf("control: nothing was changed: %#v", changed)
		}
		if !reflect.DeepEqual(grants[:cap(grants)], before) {
			t.Fatalf("the list itself was changed: %#v, want %#v", grants[:cap(grants)], before)
		}
	}
}

// A request that is run again under another grant of the same pass stores its
// result under a name of its own: a write of the first run that no try
// answered and that landed all the same is not taken for the second run's.
func TestAuctionSecondRunOfOnePassStoresItsOwnResult(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, makeNItemPoolBody(1))
	order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
	var claims atomic.Int32
	h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claims.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{Grants: []trustedrouter.AuctionClaimedGrant{
			routableClaimedGrant("grant_first", order.OrderID, 1),
			routableClaimedGrant("grant_second", order.OrderID, 1),
		}}, nil
	}
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		status, _, body, outcome, err := deliveredOutcome(g.Model)
		return status, "req-" + g.GrantID, body, outcome, err
	}
	base := h.service.store
	var tries atomic.Int32
	h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
		if strings.Contains(name, "/items/") && tries.Add(1) <= 1+auctionWriteRepeats {
			_, _ = base.Put(ctx, name, data, cond)
			return StoredObject{}, errors.New("storage did not answer")
		}
		return base.Put(ctx, name, data, cond)
	}}

	h.service.processAuctionReadyOrder(t.Context(), order)

	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 1 || got.Results[0].Response.RequestID != "req-grant_second" {
		t.Fatalf("GET = %#v err=%#v, want the second run's result", got, apiErr)
	}
	if reqs := h.grants.settleReqs; len(reqs) != 2 || reqs[0].DeliveredQuantity != 0 || reqs[1].DeliveredQuantity != 1 {
		t.Fatalf("settlements = %#v, want none delivered under the first grant and one under the second", reqs)
	}
}

// Spot results that are ready at the same time are kept by one job write.
func TestAuctionSpotResultsThatAreReadyTogetherAreKeptByOneJobWrite(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 3 })
	created := h.createPoolBatch(t, makeNItemPoolBody(6))
	order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
	markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
	h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
	}
	var starts atomic.Int32
	second := make(chan struct{})
	h.ordExec.fn = func(context.Context, string, string, []byte, string) (int, string, []byte, error) {
		if starts.Add(1) == 6 {
			close(second)
		}
		return http.StatusOK, "req-spot", []byte(`{"id":"chatcmpl-spot"}`), nil
	}
	// The first wait before a job write ends when all six requests have
	// started: each worker has handed its first result over by then.
	h.service.auctionSleep = func(context.Context, time.Duration) error {
		select {
		case <-second:
		case <-time.After(30 * time.Second):
			t.Error("the requests did not all start")
		}
		return nil
	}
	base := h.service.store
	var kept []int
	h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
		if aj, err := decodeAuctionJob(data); name == auctionActiveJobName(created.ID) && err == nil && aj.RequestCounts.Completed > 0 {
			kept = append(kept, aj.RequestCounts.Completed)
		}
		return base.Put(ctx, name, data, cond)
	}}

	h.service.processAuctionReadyOrder(t.Context(), order)

	if len(kept) == 0 || kept[0] < 3 || kept[len(kept)-1] != 6 {
		t.Fatalf("requests kept after each job write = %v, want three or more after the first, six at the end", kept)
	}
}
