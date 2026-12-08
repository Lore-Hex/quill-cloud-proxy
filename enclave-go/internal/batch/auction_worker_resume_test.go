package batch

import (
	"context"
	"errors"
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

// While a recorded grant's settlement is not answered, the pass does nothing
// more than renew that grant: no other grant is renewed, claimed or run. The
// job is let go and taken up again later.
func TestAuctionResumeStopsAtASettlementThatIsNotAnswered(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name         string
		firstState   string
		firstSettle  *auctionGrantSettleNumbers
		wantRenewals []string
	}{
		{"a grant that was being closed", auctionGrantStateClosing, &auctionGrantSettleNumbers{}, []string{"grant_a"}},
		{"a grant whose renewal is refused", auctionGrantStateOpen, nil, []string{"grant_a", "grant_a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_a", orderID, 1), tc.firstState, tc.firstSettle)
			seedAuctionGrantRecord(t, h, created.ID, routableClaimedGrant("grant_b", orderID, 1), auctionGrantStateOpen, nil)
			var renewals []string
			h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				renewals = append(renewals, req.GrantID)
				if req.GrantID == "grant_a" {
					return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusConflict, Type: "grant_expired"}
				}
				return &trustedrouter.AuctionGrantRenewResult{}, nil
			}
			h.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable}
			}

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: orderID, BatchID: created.ID})

			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].GrantID != "grant_a" {
				t.Fatalf("settle requests = %#v, want the one for grant_a", h.grants.settleReqs)
			}
			if !slices.Equal(renewals, tc.wantRenewals) || len(h.grants.claimReqs) != 0 || len(h.grantExec.calls) != 0 {
				t.Fatalf("renewals = %q, claims = %d, requests run = %d, want %q and nothing more",
					renewals, len(h.grants.claimReqs), len(h.grantExec.calls), tc.wantRenewals)
			}
			aj := readActiveAuctionJob(t, h, created.ID)
			if aj.LeaseOwner != "" || aj.NextAttemptAt != h.clock.Now().Add(defaultAuctionRetryDelay).Unix() {
				t.Fatalf("job owner=%q next attempt=%d, want the job let go with a retry", aj.LeaseOwner, aj.NextAttemptAt)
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
