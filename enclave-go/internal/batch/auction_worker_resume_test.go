package batch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// An instance that takes a job up deals with every grant the job has a record
// of in the one pass: it settles the one that was being closed, closes and
// settles the one whose renewal is refused, and runs the one that is renewed.
func TestAuctionResumeDealsWithEveryRecordedGrant(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID
	seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_a_closing", orderID, 1), auctionGrantStateClosing, &auctionGrantSettleNumbers{})
	for _, id := range []string{"grant_b_refused", "grant_c_renewed"} {
		seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant(id, orderID, 2), auctionGrantStateOpen, nil)
	}
	h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		if req.GrantID == "grant_b_refused" {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusConflict, Type: "grant_expired"}
		}
		return &trustedrouter.AuctionGrantRenewResult{}, nil
	}
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return deliveredOutcome(g.Model)
	}

	h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: orderID, BatchID: created.ID})

	var settled []string
	delivered := map[string]int{}
	for _, req := range h.grants.settleReqs {
		settled = append(settled, req.GrantID)
		delivered[req.GrantID] = req.DeliveredQuantity
	}
	if want := []string{"grant_a_closing", "grant_b_refused", "grant_c_renewed"}; !slices.Equal(settled, want) {
		t.Fatalf("grants settled = %q, want %q", settled, want)
	}
	if delivered["grant_a_closing"] != 0 || delivered["grant_b_refused"] != 0 || delivered["grant_c_renewed"] != 2 {
		t.Fatalf("delivered = %v, want both requests under the renewed grant", delivered)
	}
}

// While a settlement or a renewal of one of the job's grants is not answered,
// no request runs: a run can take longer than that grant's lease, and a grant
// whose lease runs out is not paid. The job's other grants are settled or
// renewed in the same pass, for the same reason. No grant is claimed, and the
// job is let go and taken up again later.
func TestAuctionResumeKeepsTheOtherGrantsWhileOneWaits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		firstState   string
		firstSettle  *auctionGrantSettleNumbers
		renewErr     error
		wantRenewals []string
		wantSettles  []string
		wantState    string
	}{
		{"it was being closed", auctionGrantStateClosing, &auctionGrantSettleNumbers{}, nil,
			[]string{"grant_a", "grant_b"}, []string{"grant_a", "grant_c"}, auctionGrantStateClosing},
		{"its renewal is refused", auctionGrantStateOpen, nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusConflict, Type: "grant_expired"},
			[]string{"grant_a", "grant_a", "grant_b"}, []string{"grant_c", "grant_a"}, auctionGrantStateClosing},
		{"its renewal is not answered", auctionGrantStateOpen, nil, errors.New("connection reset"),
			[]string{"grant_a", "grant_b"}, []string{"grant_c"}, auctionGrantStateOpen},
	} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, past the deadline %t", tc.name, late), func(t *testing.T) {
				t.Parallel()
				h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
				created := h.createPoolBatch(t, makeNItemPoolBody(2))
				order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
				seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_a", order.OrderID, 1), tc.firstState, tc.firstSettle)
				seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_b", order.OrderID, 1), auctionGrantStateOpen, nil)
				seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_c", order.OrderID, 1), auctionGrantStateClosing, &auctionGrantSettleNumbers{})
				if late {
					markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.ExpiresAt = h.clock.Now().Add(-time.Second).Unix() })
				}
				var renewals []string
				h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
					renewals = append(renewals, req.GrantID)
					if req.GrantID == "grant_a" && tc.renewErr != nil {
						return nil, tc.renewErr
					}
					return &trustedrouter.AuctionGrantRenewResult{}, nil
				}
				h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
					if req.GrantID == "grant_a" {
						return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable}
					}
					return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled"}, nil
				}

				h.service.processAuctionReadyOrder(t.Context(), order)

				var settles []string
				for _, req := range h.grants.settleReqs {
					settles = append(settles, req.GrantID)
				}
				if !slices.Equal(renewals, tc.wantRenewals) || !slices.Equal(settles, tc.wantSettles) {
					t.Fatalf("renewals = %q, settlements = %q, want %q and %q", renewals, settles, tc.wantRenewals, tc.wantSettles)
				}
				if len(h.grantExec.calls) != 0 || len(h.grants.claimReqs) != 0 || len(h.orders.statusReqs) != 0 || len(h.ordExec.calls) != 0 {
					t.Fatalf("requests run = %d, claims = %d, status calls = %d, spot requests = %d, want none",
						len(h.grantExec.calls), len(h.grants.claimReqs), len(h.orders.statusReqs), len(h.ordExec.calls))
				}
				aj := readActiveAuctionJob(t, h, created.ID)
				if len(aj.Grants) != 2 || aj.Grants[0].ID != "grant_a" || aj.Grants[0].State != tc.wantState ||
					aj.Grants[1].ID != "grant_b" || aj.Grants[1].State != auctionGrantStateOpen {
					t.Fatalf("grants = %#v, want grant_a %s and grant_b open", aj.Grants, tc.wantState)
				}
				if aj.LeaseOwner != "" || aj.NextAttemptAt != h.clock.Now().Add(defaultAuctionRetryDelay).Unix() {
					t.Fatalf("job owner=%q next attempt=%d, want the job let go with a retry", aj.LeaseOwner, aj.NextAttemptAt)
				}
			})
		}
	}
}

// No grant's work goes unpaid because another grant waits for its settlement
// or is run: a grant that was delivered to stays alive until it is settled.
func TestAuctionDeliveredGrantsArePaidThoughAnotherWaits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		state string
		waits string
	}{
		{"the delivered one is open, the other one waits", auctionGrantStateOpen, "grant_other"},
		{"the delivered one waits, the other one is run", auctionGrantStateClosing, "grant_delivered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, makeNItemPoolBody(2))
			seedAuctionKeptItem(t, h, created.ID, 0, "1-1",
				Result{ID: resultID(created.ID, "item-0"), CustomID: "item-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": true}}},
				"grant_delivered", auctionCappedTokens{Input: 10, Output: 5})
			delivered := &auctionGrantSettleNumbers{DeliveredQuantity: 1, InputTokens: 10, OutputTokens: 5}
			other, otherState := &auctionGrantSettleNumbers{}, auctionGrantStateClosing
			if tc.state == auctionGrantStateOpen {
				delivered = nil
			} else {
				other, otherState = nil, auctionGrantStateOpen
			}
			seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_delivered", created.Pool.OrderID, 1), tc.state, delivered)
			seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_other", created.Pool.OrderID, 1), otherState, other)
			markAuctionJob(t, h, created.ID, func(job *auctionJob) { job.NextAttemptAt = h.clock.Now().Unix() })

			leaseTime := time.Duration(h.service.auction.GrantLeaseSeconds) * time.Second
			ends := map[string]time.Time{}
			for _, id := range []string{"grant_delivered", "grant_other"} {
				ends[id] = h.clock.Now().Add(leaseTime)
			}
			lapsed := &trustedrouter.ControlPlaneError{StatusCode: http.StatusConflict, Type: "grant_expired"}
			h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				if !h.clock.Now().Before(ends[req.GrantID]) {
					return nil, lapsed
				}
				ends[req.GrantID] = h.clock.Now().Add(leaseTime)
				return &trustedrouter.AuctionGrantRenewResult{}, nil
			}
			waiting := true
			paid := map[string]int{}
			h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				if !h.clock.Now().Before(ends[req.GrantID]) {
					return nil, lapsed
				}
				if waiting && req.GrantID == tc.waits {
					return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable}
				}
				paid[req.GrantID] += req.DeliveredQuantity
				return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 100}, nil
			}
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				// A long run: the other grant's lease would be over after it.
				// The run's own grant is renewed meanwhile.
				h.clock.Advance(leaseTime)
				ends["grant_other"] = h.clock.Now().Add(leaseTime)
				return deliveredOutcome(g.Model)
			}

			// Longer than a grant's lease, and then the answer.
			for range 12 {
				runAuctionTickAndWait(t.Context(), h.service)
				h.clock.Advance(defaultAuctionScanInterval)
			}
			waiting = false
			runAuctionTickAndWait(t.Context(), h.service)

			if paid["grant_delivered"] != 1 {
				t.Fatalf("paid = %v, want the delivered grant's one request", paid)
			}
		})
	}
}

// The same when the settlement that is not answered comes after the grant's
// run: nothing is run under the next grant, and nothing is claimed.
func TestAuctionResumeEndsAfterARunWhoseSettlementIsNotAnswered(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
	created := h.createPoolBatch(t, makeNItemPoolBody(2))
	order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
	for _, id := range []string{"grant_a", "grant_b"} {
		seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant(id, order.OrderID, 1), auctionGrantStateOpen, nil)
	}
	h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		return &trustedrouter.AuctionGrantRenewResult{}, nil
	}
	h.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable}
	}
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return deliveredOutcome(g.Model)
	}

	h.service.processAuctionReadyOrder(t.Context(), order)

	if len(h.grantExec.calls) != 1 || len(h.grants.settleReqs) != 1 || len(h.grants.claimReqs) != 0 {
		t.Fatalf("requests run = %d, settlements = %d, claims = %d, want 1, 1 and 0",
			len(h.grantExec.calls), len(h.grants.settleReqs), len(h.grants.claimReqs))
	}
	if a, b := auctionGrantState(t, h, created.ID, "grant_a"), auctionGrantState(t, h, created.ID, "grant_b"); a != auctionGrantStateClosing || b != auctionGrantStateOpen {
		t.Fatalf("grants = %s and %s, want closing and open", a, b)
	}
	if aj := readActiveAuctionJob(t, h, created.ID); aj.LeaseOwner != "" || aj.NextAttemptAt == 0 {
		t.Fatalf("job owner=%q next attempt=%d, want the job let go with a retry", aj.LeaseOwner, aj.NextAttemptAt)
	}
}

// Storage that does not take the job's write ends the pass at once: the other
// grants are not dealt with on what the job does not say.
func TestAuctionResumeEndsAtAJobWriteThatFails(t *testing.T) {
	t.Parallel()
	for _, state := range []string{auctionGrantStateClosing, auctionGrantStateOpen} {
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(2))
			order := trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID}
			var settle *auctionGrantSettleNumbers
			if state == auctionGrantStateClosing {
				settle = &auctionGrantSettleNumbers{}
			}
			for _, id := range []string{"grant_a", "grant_b"} {
				seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant(id, order.OrderID, 1), state, settle)
			}
			h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusConflict, Type: "grant_expired"}
			}
			base := h.service.store
			h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				aj, err := decodeAuctionJob(data)
				if name == auctionActiveJobName(created.ID) && err == nil && len(aj.Grants) < 2 {
					return StoredObject{}, errors.New("storage did not answer")
				}
				return base.Put(ctx, name, data, cond)
			}}

			h.service.processAuctionReadyOrder(t.Context(), order)

			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].GrantID != "grant_a" {
				t.Fatalf("settle requests = %#v, want the first grant's", h.grants.settleReqs)
			}
			if aj := readActiveAuctionJob(t, h, created.ID); len(aj.Grants) != 2 || aj.LeaseOwner != "" || aj.NextAttemptAt == 0 {
				t.Fatalf("grants = %#v owner = %q next attempt = %d, want both listed and the job let go", aj.Grants, aj.LeaseOwner, aj.NextAttemptAt)
			}
		})
	}
}

// A claimed grant whose listing in the job fails is neither run nor settled:
// on a lost lease the job is left alone; on a store error the job is let go
// with a retry.
func TestAuctionWorkerDoesNotRunAClaimedGrantWhenListingItInTheJobFails(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		putErr      error
		wantRetry   bool
		wantRefused int
	}{
		{"job write refused because lease was lost", ErrPrecondition, false, 1},
		{"job write failed after repeats", errors.New("storage unavailable"), true, 1 + auctionWriteRepeats},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			grant := routableClaimedGrant("grant_unlisted", created.Pool.OrderID, 2)
			h.grants.claimFn = claimOnceFn(grant, nil)

			base := h.service.store
			activeName := auctionActiveJobName(created.ID)
			jobPuts := 0
			failed := 0
			h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if name == activeName {
					jobPuts++
					// Put 1 is claimAuctionJob; puts 2..(1+wantRefused) are listing the grant.
					if jobPuts >= 2 && failed < tc.wantRefused {
						failed++
						return StoredObject{}, tc.putErr
					}
				}
				return base.Put(ctx, name, data, cond)
			}}

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

			if failed != tc.wantRefused {
				t.Fatalf("failed job writes = %d, want %d", failed, tc.wantRefused)
			}
			if len(h.grantExec.calls) != 0 || len(h.grants.settleReqs) != 0 {
				t.Fatalf("requests run = %d, settle requests = %d, want none", len(h.grantExec.calls), len(h.grants.settleReqs))
			}
			aj := readActiveAuctionJob(t, h, created.ID)
			if len(aj.Grants) != 0 {
				t.Fatalf("job grants = %#v, want none listed", aj.Grants)
			}
			if tc.wantRetry {
				if aj.LeaseOwner != "" || aj.NextAttemptAt == 0 {
					t.Fatalf("job owner=%q next attempt=%d, want the job let go with a retry", aj.LeaseOwner, aj.NextAttemptAt)
				}
			} else if aj.LeaseOwner == "" || aj.NextAttemptAt != 0 {
				t.Fatalf("job owner=%q next attempt=%d, want the job untouched after lease loss", aj.LeaseOwner, aj.NextAttemptAt)
			}
		})
	}
}

// The sealed grant object is written once and never updated on resume: a
// renewal on resume updates nothing in the sealed object and leaves its
// generation and bytes unchanged.
func TestAuctionResumeLeavesTheSealedGrantObjectUntouched(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, validPoolCreateBody())
	grant := routableClaimedGrant("grant_renewed", created.Pool.OrderID, 2)
	grant.LeaseExpiresAt = "2026-12-08T00:00:00Z"
	seedAuctionGrantRecord(t, h, created.ID, grant, auctionGrantStateOpen, nil)
	beforeObj, err := h.store.inner.Get(t.Context(), auctionGrantRecordName(created.ID, "grant_renewed"))
	if err != nil {
		t.Fatal(err)
	}
	h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		return &trustedrouter.AuctionGrantRenewResult{LeaseExpiresAt: "2026-12-08T00:05:00Z"}, nil
	}

	h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

	afterObj, err := h.store.inner.Get(t.Context(), auctionGrantRecordName(created.ID, "grant_renewed"))
	if err != nil {
		t.Fatal(err)
	}
	if afterObj.Generation != beforeObj.Generation || string(afterObj.Data) != string(beforeObj.Data) {
		t.Fatalf("sealed grant object changed: gen %d -> %d", beforeObj.Generation, afterObj.Generation)
	}
	if state := auctionGrantState(t, h, created.ID, "grant_renewed"); state != auctionGrantStateDone {
		t.Fatalf("grant state = %q, want %q", state, auctionGrantStateDone)
	}
}

// A job lease known to be lost is not held, however far off its end is.
func TestAuctionJobLeaseThatIsLostIsNotHeld(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	now := h.clock.Now()
	lease := &auctionJobLease{service: h.service}
	lease.leaseUntil.Store(now.Add(time.Hour).Unix())
	if !lease.heldAt(now) {
		t.Fatal("control: a lease an hour from its end is not held")
	}
	lease.leaseLost.Store(true)
	if lease.heldAt(now) {
		t.Fatal("a lost lease is held")
	}
}

// A resumed or taken-over open job recovers upstream_model from the sealed
// grant record written during claim and runs the open grant without claiming
// it again.
func TestAuctionResumePreservesOpenGrantUpstreamModel(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
		opts.Concurrency = 1
		opts.WorkerID = "first-worker"
	})
	raw := []byte(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {"max_price": "85%", "finish_within": "4h", "on_deadline": "spot", "min_privacy": "open"},
		"requests": [
			{"custom_id": "item-0", "body": {"messages": [{"role": "user", "content": "one"}]}},
			{"custom_id": "item-1", "body": {"messages": [{"role": "user", "content": "two"}]}}
		]
	}`)
	created := h.createPoolBatch(t, raw)
	orderID := created.Pool.OrderID
	openGrant := trustedrouter.AuctionClaimedGrant{
		GrantID:        "grant_open_resumed",
		OrderID:        orderID,
		Quantity:       2,
		Price:          71_500_000,
		Model:          "openai/gpt-4o",
		UpstreamModel:  "gpt-4o-2026",
		Provider:       "openai",
		RevealProvider: true,
	}

	// Worker 1 claims the grant through the real worker path (writing the
	// sealed grant record and listing it on the job), then stops before any
	// item finishes.
	worker1Ctx, cancelWorker1 := context.WithCancel(t.Context())
	defer cancelWorker1()
	h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
	h.grants.claimFn = claimOnceFn(openGrant, nil)
	h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		cancelWorker1()
		return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, context.Canceled
	}

	runAuctionTickAndWait(worker1Ctx, h.service)

	if len(h.grants.claimReqs) != 1 || len(h.grants.settleReqs) != 0 {
		t.Fatalf("after interrupt: claims=%d settles=%d, want 1 and 0", len(h.grants.claimReqs), len(h.grants.settleReqs))
	}
	if _, err := h.store.inner.Get(t.Context(), auctionGrantRecordName(created.ID, openGrant.GrantID)); err != nil {
		t.Fatalf("sealed grant record missing after claim: %v", err)
	}
	interrupted := readActiveAuctionJob(t, h, created.ID)
	if interrupted.State != auctionStateRegisteredOpen || interrupted.LeaseOwner != "first-worker" ||
		len(interrupted.Grants) != 1 || interrupted.Grants[0].ID != openGrant.GrantID ||
		interrupted.Grants[0].State != auctionGrantStateOpen || interrupted.RequestCounts.Completed != 0 {
		t.Fatalf("unexpected job state after interrupt: %#v", interrupted)
	}

	// Let Worker 1's lease expire, then take over from a fresh service on the
	// same storage.
	h.clock.Advance(3 * time.Minute)

	grantExec := &fakeAuctionGrantExecutor{}
	grants := &fakeAuctionGrants{
		renewFn: func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			return &trustedrouter.AuctionGrantRenewResult{}, nil
		},
	}
	restarted, err := New(Options{
		Store:         h.store,
		Protector:     h.protector,
		Keys:          allowKeys{"sk-tr-owner": true},
		Executor:      &fakeOrdinaryExecutor{},
		WorkerID:      "takeover-worker",
		Concurrency:   1,
		JobWorkers:    1,
		PollInterval:  time.Hour,
		LeaseDuration: 2 * time.Minute,
		Now:           h.clock.Now,
		Auction: &AuctionOptions{
			Orders:             &fakeAuctionOrders{},
			Grants:             grants,
			Executor:           grantExec,
			Route:              trustedrouter.ConfidentialAuctionRoute,
			CanDispatchPrepaid: func(provider string) bool { return provider == "openai" },
		},
	})
	if err != nil {
		t.Fatalf("New restarted: %v", err)
	}
	restarted.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	restarted.auctionRenewWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }

	runAuctionTickAndWait(t.Context(), restarted)

	if len(grants.claimReqs) != 0 {
		t.Fatalf("claims = %d, want 0 (resumed from sealed grant record)", len(grants.claimReqs))
	}
	if len(grants.renewReqs) != 1 || grants.renewReqs[0].GrantID != openGrant.GrantID {
		t.Fatalf("renew reqs = %#v, want 1 for %q", grants.renewReqs, openGrant.GrantID)
	}
	if len(grantExec.calls) != 2 {
		t.Fatalf("ExecuteGranted calls = %d, want 2", len(grantExec.calls))
	}
	for i, call := range grantExec.calls {
		if !call.grant.Open || call.grant.Provider != "openai" || call.grant.Model != "openai/gpt-4o" ||
			call.grant.UpstreamModel != "gpt-4o-2026" || call.grant.EndpointID != "openai/gpt-4o@openai/prepaid" ||
			!call.grant.RevealProvider || call.grant.Price != openGrant.Price {
			t.Fatalf("call[%d].grant = %#v, want open grant with upstream gpt-4o-2026 at price %d", i, call.grant, openGrant.Price)
		}
	}
	if len(grants.settleReqs) != 1 || grants.settleReqs[0].GrantID != openGrant.GrantID || grants.settleReqs[0].DeliveredQuantity != 2 {
		t.Fatalf("settle reqs = %#v, want 1 for %q with delivered=2", grants.settleReqs, openGrant.GrantID)
	}
	got, getErr := getBatchForTest(t.Context(), restarted, "sk-tr-owner", created.ID)
	if getErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
		t.Fatalf("GET after takeover = (%#v, %#v), want completed with 2 results", got, getErr)
	}
}
