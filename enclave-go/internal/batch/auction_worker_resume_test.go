package batch

import (
	"context"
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
	seedAuctionGrantRecord(t, h, created.ID, auctionGrantRecord{
		Grant: routableClaimedGrant("grant_a_closing", orderID, 1), State: auctionGrantStateClosing,
		Settle: &auctionGrantSettleNumbers{},
	})
	for _, id := range []string{"grant_b_refused", "grant_c_renewed"} {
		seedAuctionGrantRecord(t, h, created.ID, auctionGrantRecord{Grant: routableClaimedGrant(id, orderID, 2), State: auctionGrantStateOpen})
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
		first        auctionGrantRecord
		wantRenewals []string
	}{
		{"a grant that was being closed", auctionGrantRecord{State: auctionGrantStateClosing, Settle: &auctionGrantSettleNumbers{}}, []string{"grant_a"}},
		{"a grant whose renewal is refused", auctionGrantRecord{State: auctionGrantStateOpen}, []string{"grant_a", "grant_a"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			first := tc.first
			first.Grant = routableClaimedGrant("grant_a", orderID, 1)
			seedAuctionGrantRecord(t, h, created.ID, first)
			seedAuctionGrantRecord(t, h, created.ID, auctionGrantRecord{Grant: routableClaimedGrant("grant_b", orderID, 1), State: auctionGrantStateOpen})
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

// refusingGrantWriteStore refuses every write of one grant's record but the
// one that creates it, as storage does when another run wrote it in between.
type refusingGrantWriteStore struct {
	ObjectStore
	name    string
	refused int
}

func (s *refusingGrantWriteStore) Put(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
	if name == s.name && cond.Generation != 0 {
		s.refused++
		return StoredObject{}, ErrPrecondition
	}
	return s.ObjectStore.Put(ctx, name, data, cond)
}

// A grant that could not be taken up, because its record was written by
// another run in between, is not run.
func TestAuctionWorkerDoesNotRunAGrantItCouldNotTakeUp(t *testing.T) {
	t.Parallel()
	for _, path := range []string{"resume", "claim"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			grant := routableClaimedGrant("grant_taken", created.Pool.OrderID, 2)
			seed := func() {
				seedAuctionGrantRecord(t, h, created.ID, auctionGrantRecord{Grant: grant, State: auctionGrantStateOpen})
			}
			if path == "claim" {
				h.grants.claimFn = claimOnceFn(grant, seed)
			} else {
				seed()
			}
			st := &refusingGrantWriteStore{ObjectStore: h.service.store, name: auctionGrantRecordName(created.ID, "grant_taken")}
			h.service.store = st

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

			if st.refused != 1 {
				t.Fatalf("refused writes of the record = %d, want the one that takes the grant up", st.refused)
			}
			if len(h.grantExec.calls) != 0 || len(h.grants.settleReqs) != 0 {
				t.Fatalf("requests run = %d, settle requests = %d, want none", len(h.grantExec.calls), len(h.grants.settleReqs))
			}
			if aj := readActiveAuctionJob(t, h, created.ID); aj.LeaseOwner != "" || aj.NextAttemptAt == 0 {
				t.Fatalf("job owner=%q next attempt=%d, want the job let go with a retry", aj.LeaseOwner, aj.NextAttemptAt)
			}
		})
	}
}

// The end of a lease that a renewal on resume answers with is kept in the
// grant's record; an answer without one leaves the record's.
func TestAuctionResumeKeepsTheRenewedLeasesEnd(t *testing.T) {
	t.Parallel()
	before, after := "2026-12-08T00:00:00Z", "2026-12-08T00:05:00Z"
	for _, tc := range []struct {
		name   string
		answer *trustedrouter.AuctionGrantRenewResult
		want   string
	}{
		{"an end", &trustedrouter.AuctionGrantRenewResult{LeaseExpiresAt: after}, after},
		{"no end", &trustedrouter.AuctionGrantRenewResult{}, before},
		{"no answer body", nil, before},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			grant := routableClaimedGrant("grant_renewed", created.Pool.OrderID, 2)
			grant.LeaseExpiresAt = before
			seedAuctionGrantRecord(t, h, created.ID, auctionGrantRecord{Grant: grant, State: auctionGrantStateOpen})
			h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				return tc.answer, nil
			}

			h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{OrderID: created.Pool.OrderID, BatchID: created.ID})

			rec, err := h.service.getAuctionGrantRecord(t.Context(), created.ID, "grant_renewed")
			if err != nil || rec.record.State == auctionGrantStateOpen || rec.record.Grant.LeaseExpiresAt != tc.want {
				t.Fatalf("record = %#v err = %v, want the grant closed and its lease's end %q", rec, err, tc.want)
			}
		})
	}
}

// A job lease known to be lost is not held, however far off its end is.
func TestAuctionJobLeaseThatIsLostIsNotHeld(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	now := h.clock.Now()
	lease := &auctionJobLease{service: h.service, job: auctionJob{LeaseUntil: now.Add(time.Hour).Unix()}}
	if !lease.heldAt(now) {
		t.Fatal("control: a lease an hour from its end is not held")
	}
	lease.leaseLost.Store(true)
	if lease.heldAt(now) {
		t.Fatal("a lost lease is held")
	}
}
