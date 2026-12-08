package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// routableClaimedGrant is a claimed grant on a pair of the compiled
// confidential route list.
func routableClaimedGrant(id, orderID string, quantity int) trustedrouter.AuctionClaimedGrant {
	return trustedrouter.AuctionClaimedGrant{
		GrantID:  id,
		OrderID:  orderID,
		Quantity: quantity,
		Model:    "deepseek/deepseek-v4.1-flash-1017",
		Provider: "tinfoil",
	}
}

func readyOrderFn(orderID, batchID string, ready *atomic.Bool) func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
	return func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		if ready != nil && !ready.Load() {
			return &trustedrouter.AuctionOrdersReadyResult{}, nil
		}
		return &trustedrouter.AuctionOrdersReadyResult{
			Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: batchID}},
		}, nil
	}
}

func claimOnceFn(grant trustedrouter.AuctionClaimedGrant, before func()) func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
	var claims atomic.Int32
	return func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claims.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		if before != nil {
			before()
		}
		return &trustedrouter.AuctionGrantsClaimResult{Grants: []trustedrouter.AuctionClaimedGrant{grant}}, nil
	}
}

// The renewer keeps a grant only while its lease can still be trusted: a
// lease already at its last moment is lost before anything runs, a renewal
// is always tried before that moment, no wait and no try runs past it, and a
// definite refusal loses the grant at once.
func TestAuctionGrantRenewerKeepsWithinTheLease(t *testing.T) {
	t.Parallel()
	const batchID = "batch_pool_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// The lease is 600 s and a grant is given up 30 s before its end.
	const lastMoment = 570 * time.Second

	type run struct {
		h      *workerHarness
		waits  []time.Duration
		sentAt []time.Time
	}
	// start runs a renewer whose waits advance the clock by what they were
	// asked to wait, and stops it at the wait after maxWaits.
	start := func(t *testing.T, leaseAge time.Duration, maxWaits int, renewErr error, opts ...func(*Options, *AuctionOptions)) (*run, *auctionGrantRenewer) {
		t.Helper()
		r := &run{h: newWorkerHarness(t, opts...)}
		ctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		var mu sync.Mutex
		r.h.service.auctionRenewWait = func(waitCtx context.Context, d time.Duration) error {
			mu.Lock()
			r.waits = append(r.waits, d)
			stop := len(r.waits) > maxWaits
			mu.Unlock()
			if stop {
				cancel()
				return context.Canceled
			}
			if err := waitCtx.Err(); err != nil {
				return err
			}
			r.h.clock.Advance(d)
			return nil
		}
		r.h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			mu.Lock()
			r.sentAt = append(r.sentAt, r.h.clock.Now())
			mu.Unlock()
			if renewErr != nil {
				return nil, renewErr
			}
			return &trustedrouter.AuctionGrantRenewResult{}, nil
		}
		renewer := r.h.service.startAuctionGrantRenewer(ctx, batchID, "grant_a", r.h.clock.Now().Add(-leaseAge))
		<-renewer.done
		return r, renewer
	}

	t.Run("a lease at its last moment is lost before anything runs", func(t *testing.T) {
		t.Parallel()
		r, renewer := start(t, lastMoment, 100, nil)
		if !renewer.lost() || len(r.waits) != 0 || len(r.sentAt) != 0 {
			t.Fatalf("lost=%t waits=%v renewals=%d, want lost at once without a wait or a renewal", renewer.lost(), r.waits, len(r.sentAt))
		}
	})

	t.Run("a second before that it is renewed at once and kept", func(t *testing.T) {
		t.Parallel()
		r, renewer := start(t, lastMoment-time.Second, 1, nil)
		if renewer.lost() || len(r.sentAt) != 1 {
			t.Fatalf("lost=%t renewals=%d, want kept after one renewal", renewer.lost(), len(r.sentAt))
		}
		if len(r.waits) != 2 || r.waits[0] != 0 || r.waits[1] != defaultAuctionGrantRenewInterval {
			t.Fatalf("waits = %v, want none before the renewal and one interval after it", r.waits)
		}
	})

	t.Run("a lease already past its first interval is renewed at once", func(t *testing.T) {
		t.Parallel()
		r, renewer := start(t, 400*time.Second, 1, nil)
		if renewer.lost() || len(r.sentAt) != 1 || len(r.waits) != 2 || r.waits[0] != 0 || r.waits[1] != defaultAuctionGrantRenewInterval {
			t.Fatalf("lost=%t renewals=%d waits=%v, want one renewal at once and then one interval", renewer.lost(), len(r.sentAt), r.waits)
		}
	})

	t.Run("failed renewals are tried again within the lease and then the grant is given up", func(t *testing.T) {
		t.Parallel()
		r, renewer := start(t, 0, 100, errors.New("connection reset"))
		if !renewer.lost() {
			t.Fatal("the grant was kept although no renewal succeeded")
		}
		// Tries at 200 s, then every 30 s up to 560 s; the last wait is cut
		// to the 10 s that remain.
		if len(r.sentAt) != 13 {
			t.Fatalf("renewals = %d, want 13", len(r.sentAt))
		}
		begin := r.sentAt[0].Add(-defaultAuctionGrantRenewInterval)
		for i, sent := range r.sentAt {
			if !sent.Before(begin.Add(lastMoment)) {
				t.Fatalf("renewal %d was sent %v after the lease began, at or past its last moment", i, sent.Sub(begin))
			}
		}
		if got := r.waits[len(r.waits)-1]; len(r.waits) != 14 || got != 10*time.Second {
			t.Fatalf("waits = %v, want 14 with a last wait of 10 s", r.waits)
		}
	})

	t.Run("a definite refusal loses the grant at once", func(t *testing.T) {
		t.Parallel()
		refusal := &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "grant_held_elsewhere", Message: "held by another gateway"}
		r, renewer := start(t, 0, 100, refusal)
		if !renewer.lost() || len(r.sentAt) != 1 || len(r.waits) != 1 {
			t.Fatalf("lost=%t renewals=%d waits=%v, want lost after the one refused renewal", renewer.lost(), len(r.sentAt), r.waits)
		}
	})

	t.Run("an interval longer than the lease still renews before the last moment", func(t *testing.T) {
		t.Parallel()
		r, renewer := start(t, 0, 1, nil, func(_ *Options, a *AuctionOptions) { a.GrantRenewInterval = 900 * time.Second })
		if renewer.lost() || len(r.sentAt) != 1 || r.waits[0] != lastMoment-defaultAuctionRetryDelay {
			t.Fatalf("lost=%t renewals=%d waits=%v, want one renewal a retry delay before the last moment", renewer.lost(), len(r.sentAt), r.waits)
		}
	})
}

// The lease of a claimed grant runs from the moment the claim was sent. A
// claim whose answer came after the lease's last moment gives a grant under
// which nothing runs; it is closed with nothing delivered.
func TestAuctionWorkerGrantWhoseLeaseRanOutDuringTheClaimRunsNothing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		claimTook time.Duration
		wantRuns  int
	}{
		{"control: the answer came well within the lease", 100 * time.Second, 2},
		{"the answer came at the lease's last moment", 570 * time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, longJobLease)
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_slow_claim", orderID, 2), func() { h.clock.Advance(tc.claimTook) })

			runAuctionTickAndWait(t.Context(), h.service)

			if got := len(h.grantExec.calls); got != tc.wantRuns {
				t.Fatalf("requests run under the grant = %d, want %d", got, tc.wantRuns)
			}
			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != tc.wantRuns {
				t.Fatalf("settle requests = %#v, want one with delivered_quantity %d", h.grants.settleReqs, tc.wantRuns)
			}
		})
	}
}

// A registered job with unfinished work of its own is taken up again by the
// scan, whatever the control plane lists as ready: a grant whose settle
// failed is settled at the next scan after the retry delay, not at the next
// offer on the order or at the batch's deadline.
func TestAuctionWorkerScanTakesUpUnfinishedGrantWork(t *testing.T) {
	t.Parallel()

	t.Run("a settle that failed is repeated although the order is no longer listed", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		var ready atomic.Bool
		ready.Store(true)
		h.grants.readyFn = readyOrderFn(orderID, created.ID, &ready)
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_settle_retry", orderID, 2), nil)
		var settles atomic.Int32
		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			if settles.Add(1) == 1 {
				return nil, errors.New("connection reset")
			}
			return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 5000}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)
		if len(h.grantExec.calls) != 2 || len(h.grants.settleReqs) != 1 {
			t.Fatalf("control: runs=%d settles=%d after the first tick, want 2 and 1", len(h.grantExec.calls), len(h.grants.settleReqs))
		}

		// The order has nothing more on offer. Before the retry is due and a
		// scan is due, nothing happens.
		ready.Store(false)
		h.clock.Advance(10 * time.Second)
		runAuctionTickAndWait(t.Context(), h.service)
		if len(h.grants.settleReqs) != 1 {
			t.Fatalf("settles = %d before the retry was due, want 1", len(h.grants.settleReqs))
		}

		h.clock.Advance(defaultAuctionScanInterval)
		runAuctionTickAndWait(t.Context(), h.service)
		if len(h.grants.settleReqs) != 2 {
			t.Fatalf("settles = %d after the retry delay and a scan, want 2", len(h.grants.settleReqs))
		}
		if h.grants.settleReqs[0] != h.grants.settleReqs[1] || h.grants.settleReqs[1].DeliveredQuantity != 2 {
			t.Fatalf("the repeated settle differs: %#v then %#v", h.grants.settleReqs[0], h.grants.settleReqs[1])
		}
		if len(h.grantExec.calls) != 2 {
			t.Fatalf("requests were run again: %d runs", len(h.grantExec.calls))
		}
		objects := h.store.snapshotObjects()
		if _, active := objects[auctionActiveJobName(created.ID)]; active {
			t.Fatal("the batch is still active after its grant was settled")
		}
		if _, finished := objects[auctionTerminalJobName(created.ID)]; !finished {
			t.Fatal("the batch was not finished after its grant was settled")
		}
	})

	markJob := func(t *testing.T, h *workerHarness, id string, mutate func(*auctionJob)) {
		t.Helper()
		stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(id))
		if err != nil {
			t.Fatal(err)
		}
		aj, err := decodeAuctionJob(stored.Data)
		if err != nil {
			t.Fatal(err)
		}
		mutate(&aj)
		encoded, err := json.Marshal(aj)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(id), encoded, PutCondition{Generation: stored.Generation}); err != nil {
			t.Fatal(err)
		}
	}

	for _, tc := range []struct {
		name       string
		mutate     func(*auctionJob, time.Time)
		wantClaims int
	}{
		{"control: a job let go cleanly is left alone", func(*auctionJob, time.Time) {}, 0},
		{"a lease that ran out is taken up", func(aj *auctionJob, now time.Time) {
			aj.LeaseOwner, aj.LeaseUntil = "pool-worker-gone", now.Add(-time.Second).Unix()
		}, 1},
		{"a lease another worker still holds is left alone", func(aj *auctionJob, now time.Time) {
			aj.LeaseOwner, aj.LeaseUntil = "pool-worker-busy", now.Add(time.Minute).Unix()
		}, 0},
		{"a retry that is due is taken up", func(aj *auctionJob, now time.Time) {
			aj.NextAttemptAt = now.Add(-time.Second).Unix()
		}, 1},
		{"a retry that is not yet due is left alone", func(aj *auctionJob, now time.Time) {
			aj.NextAttemptAt = now.Add(time.Minute).Unix()
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			markJob(t, h, created.ID, func(aj *auctionJob) { tc.mutate(aj, h.clock.Now()) })

			// The control plane lists nothing as ready.
			runAuctionTickAndWait(t.Context(), h.service)

			if got := len(h.grants.claimReqs); got != tc.wantClaims {
				t.Fatalf("claims = %d, want %d", got, tc.wantClaims)
			}
			if tc.wantClaims == 1 && h.grants.claimReqs[0].OrderID != created.Pool.OrderID {
				t.Fatalf("claimed for %q, want the batch's order", h.grants.claimReqs[0].OrderID)
			}
		})
	}
}

// Token counts never wrap: not when a provider reports absurd numbers, and
// not in the sums over a grant.
func TestAuctionTokenArithmeticDoesNotWrap(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ a, b, want int64 }{
		{2, 3, 5},
		{math.MaxInt64, 1, math.MaxInt64},
		{1, math.MaxInt64, math.MaxInt64},
		{math.MaxInt64, math.MaxInt64, math.MaxInt64},
		{-5, 3, 3},
		{4, -1, 4},
	} {
		if got := auctionSaturatingAdd(tc.a, tc.b); got != tc.want {
			t.Errorf("auctionSaturatingAdd(%d, %d) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	// A prompt count that would wrap when the cached tokens are added to it
	// is capped at the registered pair like any other.
	got := capAuctionTokens(trustedrouter.Usage{
		InputTokens:          math.MaxInt,
		CacheReadInputTokens: 1,
		InputExcludesCache:   true,
	}, trustedrouter.AuctionRequestBound{100, 10})
	if want := (auctionCappedTokens{Input: 99, Cached: 1, Output: 0}); got != want {
		t.Fatalf("capped = %#v, want %#v", got, want)
	}
	got = capAuctionTokens(trustedrouter.Usage{
		InputTokens:              1,
		CacheReadInputTokens:     math.MaxInt,
		CacheCreationInputTokens: math.MaxInt,
		InputExcludesCache:       true,
	}, trustedrouter.AuctionRequestBound{100, 10})
	if want := (auctionCappedTokens{Input: 0, Cached: 100, Output: 0}); got != want {
		t.Fatalf("capped = %#v, want %#v", got, want)
	}

	// Whatever pair was registered, one request counts at most
	// auctionMaxCountedTokens of a kind, so the sums below stay exact.
	huge := capAuctionTokens(trustedrouter.Usage{InputTokens: math.MaxInt, OutputTokens: math.MaxInt},
		trustedrouter.AuctionRequestBound{math.MaxInt64, math.MaxInt64})
	if want := (auctionCappedTokens{Input: auctionMaxCountedTokens, Output: auctionMaxCountedTokens}); huge != want {
		t.Fatalf("capped = %#v, want %#v", huge, want)
	}
	const requests = 50_000
	states := make([]auctionItemState, requests)
	for i := range states {
		states[i] = auctionItemState{finished: true, grantID: "grant_huge", capped: huge}
	}
	numbers := settleNumbersForGrant(states, "grant_huge")
	if numbers.DeliveredQuantity != requests || numbers.InputTokens != requests*auctionMaxCountedTokens ||
		numbers.OutputTokens != requests*auctionMaxCountedTokens || numbers.CachedTokens != 0 {
		t.Fatalf("settle numbers = %#v, want exact positive sums", numbers)
	}

	// A count that was stored out of range is not allowed to wrap a sum either.
	wrapped := settleNumbersForGrant([]auctionItemState{
		{finished: true, grantID: "g", capped: auctionCappedTokens{Output: math.MaxInt64}},
		{finished: true, grantID: "g", capped: auctionCappedTokens{Output: math.MaxInt64}},
	}, "g")
	if wrapped.OutputTokens != math.MaxInt64 {
		t.Fatalf("output sum = %d, want it to stop at the largest value", wrapped.OutputTokens)
	}
}

// An answer from orders/status that names another order decides nothing:
// not the removal of an unfinished registration, and not what happens to a
// batch at its deadline.
func TestAuctionWorkerIgnoresAStatusAboutAnotherOrder(t *testing.T) {
	t.Parallel()
	const otherOrder = "pool_ffffffffffffffffffffffffffffffff"

	t.Run("an unfinished registration is not removed", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		const id = "batch_pool_55555555555555555555555555555555"
		req, apiErr := parseCreate(validPoolCreateBody(), true)
		if apiErr != nil {
			t.Fatalf("parseCreate: %#v", apiErr)
		}
		aj := newAuctionJob(id, auctionOrderIDForBatch(id), trustedrouter.LookupHash("sk-tr-owner"), req, h.clock.Now())
		encoded, _ := json.Marshal(aj)
		if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(id), encoded, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.inner.Put(t.Context(), aj.InputObject, []byte("sealed-input"), PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		h.clock.Advance(defaultAuctionSweepGrace + time.Second)
		h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{OrderID: otherOrder, Status: "canceled"}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.orders.statusReqs) != 1 {
			t.Fatalf("control: status calls = %d, want 1", len(h.orders.statusReqs))
		}
		objects := h.store.snapshotObjects()
		if _, ok := objects[auctionActiveJobName(id)]; !ok {
			t.Fatal("the job was removed on the word of an answer about another order")
		}
		if _, ok := objects[aj.InputObject]; !ok {
			t.Fatal("the input was removed on the word of an answer about another order")
		}
	})

	t.Run("a batch at its deadline is not finished or run at spot", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		answerFor := otherOrder
		var mu sync.Mutex
		h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			mu.Lock()
			defer mu.Unlock()
			return &trustedrouter.AuctionOrderStatusResult{OrderID: answerFor, Status: "expired"}, nil
		}
		h.clock.Advance(4*time.Hour + time.Second)

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.orders.statusReqs) != 1 {
			t.Fatalf("control: status calls = %d, want 1", len(h.orders.statusReqs))
		}
		if len(h.ordExec.calls) != 0 {
			t.Fatalf("%d requests were run at spot on the word of an answer about another order", len(h.ordExec.calls))
		}
		if _, ok := h.store.snapshotObjects()[auctionActiveJobName(created.ID)]; !ok {
			t.Fatal("the batch was finished on the word of an answer about another order")
		}

		// Control: the same answer about the batch's own order sends the open
		// requests to spot and finishes the batch.
		mu.Lock()
		answerFor = created.Pool.OrderID
		mu.Unlock()
		h.clock.Advance(defaultAuctionScanInterval + time.Second)
		runAuctionTickAndWait(t.Context(), h.service)
		if len(h.ordExec.calls) != 2 {
			t.Fatalf("control: requests run at spot = %d, want 2", len(h.ordExec.calls))
		}
		if _, ok := h.store.snapshotObjects()[auctionTerminalJobName(created.ID)]; !ok {
			t.Fatal("control: the batch was not finished")
		}
	})
}

// After `pending_new`, a status the gateway does not expect there (the order
// already canceled or expired, or a word it does not know) ends the wait at
// once as an unknown outcome: one status call, one cancel, and what is stored
// stays for the sweep.
func TestAuctionCreatePendingOrderWithAnUnexpectedStatusIsUnknownAtOnce(t *testing.T) {
	t.Parallel()
	for _, status := range []string{"canceled", "expired", "a_status_of_tomorrow", ""} {
		t.Run("status "+status, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{
				registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
					return &trustedrouter.AuctionOrderRegisterResult{OrderID: req.OrderID, Status: "pending_new"}, nil
				},
				statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
					return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: status}, nil
				},
			}
			svc := newTestAuctionService(t, store, orders, time.Now, nil)

			_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if apiErr == nil || apiErr.Status != 503 || apiErr.Code != "pool_unavailable" {
				t.Fatalf("apiErr = %#v, want 503 pool_unavailable", apiErr)
			}
			if len(orders.statusReqs) != 1 || len(orders.cancelReqs) != 1 {
				t.Fatalf("status calls = %d, cancel calls = %d, want 1 and 1", len(orders.statusReqs), len(orders.cancelReqs))
			}
			if objects := store.snapshotObjects(); len(objects) != 2 {
				t.Fatalf("stored objects = %d, want the job and the input left for the sweep", len(objects))
			}
		})
	}
}

// auctionJobNeedsResume marks exactly the two kinds of unfinished work.
func TestAuctionJobNeedsResume(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		job  auctionJob
		want bool
	}{
		{"let go cleanly", auctionJob{}, false},
		{"a retry due now", auctionJob{NextAttemptAt: now.Unix()}, true},
		{"a retry due a second ago", auctionJob{NextAttemptAt: now.Unix() - 1}, true},
		{"a retry due in a second", auctionJob{NextAttemptAt: now.Unix() + 1}, false},
		{"a lease that runs out now", auctionJob{LeaseOwner: "w", LeaseUntil: now.Unix()}, true},
		{"a lease that ran out", auctionJob{LeaseOwner: "w", LeaseUntil: now.Unix() - 1}, true},
		{"a lease still held", auctionJob{LeaseOwner: "w", LeaseUntil: now.Unix() + 1}, false},
		{"no owner and a stale time", auctionJob{LeaseUntil: now.Unix() - 1}, false},
	} {
		if got := auctionJobNeedsResume(tc.job, now); got != tc.want {
			t.Errorf("%s: needs resume = %t, want %t", tc.name, got, tc.want)
		}
	}
}

// deliveredOutcome is a granted request that a provider answered and the
// seam settled: ten prompt tokens and five completion tokens.
func deliveredOutcome(model string) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
	body := fmt.Sprintf(`{"id":"chatcmpl-1","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`, model)
	return http.StatusOK, "req-granted", []byte(body), trustedrouter.AuctionGrantOutcome{
		Authorized:       true,
		Settled:          true,
		ProviderAttempts: 1,
		ProviderAnswered: true,
		Usage:            trustedrouter.Usage{InputTokens: 10, OutputTokens: 5},
	}, nil
}

// markAuctionJob rewrites a stored active job as an interrupted worker would
// have left it.
func markAuctionJob(t *testing.T, h *workerHarness, id string, mutate func(*auctionJob)) {
	t.Helper()
	stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(id))
	if err != nil {
		t.Fatal(err)
	}
	aj, err := decodeAuctionJob(stored.Data)
	if err != nil {
		t.Fatal(err)
	}
	mutate(&aj)
	encoded, err := json.Marshal(aj)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(id), encoded, PutCondition{Generation: stored.Generation}); err != nil {
		t.Fatal(err)
	}
}

// renewerThatNeverWakes leaves the clock as the only thing that can say a
// grant's lease is over.
func renewerThatNeverWakes(ctx context.Context, _ time.Duration) error {
	<-ctx.Done()
	return ctx.Err()
}

// longJobLease keeps the job's own lease out of a test about the grant's
// lease. The job's heartbeat sleeps in the harness, so a clock that jumps
// minutes ahead would run the job's two-minute lease out first, and the
// worker would stop for that reason and not for the one under test.
func longJobLease(opts *Options, _ *AuctionOptions) { opts.LeaseDuration = 24 * time.Hour }

// sleepingRenewer is a renewer wait that never wakes and says when the
// renewer has gone to sleep in it. A test moves the clock only after that:
// a renewer that had not yet looked at the clock would see the new time and
// give the grant up itself, and the test would not show what the worker does
// when the clock alone says the lease is over.
func sleepingRenewer() (wait func(context.Context, time.Duration) error, asleep <-chan struct{}) {
	entered := make(chan struct{})
	var once sync.Once
	return func(ctx context.Context, _ time.Duration) error {
		once.Do(func() { close(entered) })
		<-ctx.Done()
		return ctx.Err()
	}, entered
}

// A provider answer that the ordinary lane's classifier read as the provider
// account's own problem is the provider's failure whatever its status: the
// request stays open, nothing further starts under the grant, and the one
// report carries the provider's status and a detail that begins with the
// fixed text the control plane counts such reports by.
func TestAuctionWorkerProviderAccountFailureIsReportedWhateverItsStatus(t *testing.T) {
	t.Parallel()
	if auctionOverloadDetailPrefix != "provider_account:" || auctionOverloadDetailOutOfCredit != "provider_account:out_of_credit" {
		t.Fatalf("detail prefix %q and out-of-credit detail %q, want provider_account: and provider_account:out_of_credit",
			auctionOverloadDetailPrefix, auctionOverloadDetailOutOfCredit)
	}
	for _, tc := range []struct {
		name       string
		rawStatus  int
		answered   int
		errorType  string
		wantStored bool
		wantReport bool
		wantDetail string
		wantRuns   int
	}{
		{"control: a provider's 400 without that verdict is the request's final error", 400, 400, "provider_error", true, false, "", 2},
		{"out of funds answered as 400", 400, 503, "provider_funding", false, true, "provider_account:out_of_credit", 1},
		{"out of funds answered as 422", 422, 503, "provider_funding", false, true, "provider_account:out_of_credit", 1},
		{"out of funds answered as 402", 402, 503, "provider_funding", false, true, "provider_account:out_of_credit", 1},
		{"control: a provider's 402 without that verdict is reported without a detail", 402, 402, "provider_error", false, true, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_account", orderID, 2), nil)
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				if !strings.HasSuffix(key, ":0") {
					return deliveredOutcome(grant.Model)
				}
				return tc.answered, "", []byte(`{"error":{"message":"upstream provider error","type":"provider_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized:        true,
						Failed:            true,
						ErrorStatus:       tc.answered,
						ErrorType:         tc.errorType,
						ProviderAttempts:  1,
						ProviderRawStatus: tc.rawStatus,
						ProviderFailed:    true,
					}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if got := len(h.grantExec.calls); got != tc.wantRuns {
				t.Fatalf("requests run = %d, want %d", got, tc.wantRuns)
			}
			if _, stored := h.store.snapshotObjects()[auctionItemResultName(created.ID, 0)]; stored != tc.wantStored {
				t.Fatalf("request 0 has a final result = %t, want %t", stored, tc.wantStored)
			}
			if !tc.wantReport {
				if len(h.grants.overloadReqs) != 0 {
					t.Fatalf("reports = %#v, want none", h.grants.overloadReqs)
				}
				return
			}
			want := trustedrouter.AuctionGrantOverloadRequest{
				GrantID:    "grant_account",
				GatewayID:  "pool:" + created.ID,
				StatusCode: tc.rawStatus,
				Detail:     tc.wantDetail,
			}
			if len(h.grants.overloadReqs) != 1 || h.grants.overloadReqs[0] != want {
				t.Fatalf("reports = %#v, want the one report %#v", h.grants.overloadReqs, want)
			}
			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
				t.Fatalf("settle requests = %#v, want one with nothing delivered", h.grants.settleReqs)
			}
		})
	}
}

// Neither does a request start under a grant, nor is a result kept, once the
// lease is at its end as the gateway knows it, even when the renewer has not
// said so: the clock alone decides.
func TestAuctionWorkerNothingStartsOrIsKeptPastTheLeaseEnd(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		firstRunTook  time.Duration
		wantRuns      int
		wantDelivered int
	}{
		{"control: the first request ended well within the lease", 100 * time.Second, 2, 2},
		{"the first request ended at the lease's last moment", 570 * time.Second, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, longJobLease, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			wait, asleep := sleepingRenewer()
			h.service.auctionRenewWait = wait
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_lease_end", orderID, 2), nil)
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				if strings.HasSuffix(key, ":0") {
					<-asleep
					h.clock.Advance(tc.firstRunTook)
				}
				return deliveredOutcome(grant.Model)
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if got := len(h.grantExec.calls); got != tc.wantRuns {
				t.Fatalf("requests started = %d, want %d", got, tc.wantRuns)
			}
			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != tc.wantDelivered {
				t.Fatalf("settle requests = %#v, want one with delivered_quantity %d", h.grants.settleReqs, tc.wantDelivered)
			}
			_, kept := h.store.snapshotObjects()[auctionItemResultName(created.ID, 0)]
			if kept != (tc.wantDelivered > 0) {
				t.Fatalf("request 0's result kept = %t, want %t", kept, tc.wantDelivered > 0)
			}
		})
	}
}

// A renewed lease runs from the moment the renewal was sent, not from its
// answer: a renewal sent 200 s into the lease and answered 100 s later gives
// a grant that is given up 570 s after the sending.
func TestAuctionGrantRenewerCountsTheLeaseFromWhenARenewalWasSent(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	begin := h.clock.Now()
	waits := 0
	h.service.auctionRenewWait = func(_ context.Context, d time.Duration) error {
		waits++
		if waits > 1 {
			cancel()
			return context.Canceled
		}
		h.clock.Advance(d)
		return nil
	}
	h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		h.clock.Advance(100 * time.Second)
		return &trustedrouter.AuctionGrantRenewResult{}, nil
	}

	renewer := h.service.startAuctionGrantRenewer(ctx, "batch_pool_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "grant_b", begin)
	<-renewer.done

	if len(h.grants.renewReqs) != 1 || renewer.lost() {
		t.Fatalf("renewals = %d, lost = %t, want one renewal and the grant kept", len(h.grants.renewReqs), renewer.lost())
	}
	if !renewer.heldAt(begin.Add(769*time.Second)) || renewer.heldAt(begin.Add(770*time.Second)) {
		t.Fatalf("held at 769 s = %t, at 770 s = %t; want held until 770 s after the lease began, 570 s after the renewal was sent",
			renewer.heldAt(begin.Add(769*time.Second)), renewer.heldAt(begin.Add(770*time.Second)))
	}
}

// A grant found open after a restart is renewed first, and its lease too
// runs from the moment that renewal was sent: when the answer came at the
// lease's last moment nothing runs under the grant.
func TestAuctionWorkerResumedGrantWhoseRenewalOutlastedTheLeaseRunsNothing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		renewTook time.Duration
		wantRuns  int
	}{
		{"control: the renewal was answered well within the lease", 100 * time.Second, 2},
		{"the renewal was answered at the lease's last moment", 570 * time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, longJobLease)
			h.service.auctionRenewWait = renewerThatNeverWakes
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			grant := routableClaimedGrant("grant_resumed", orderID, 2)
			upstream, ok := trustedrouter.ConfidentialAuctionRoute(grant.Provider, grant.Model)
			if !ok {
				t.Fatal("the test's pair is not on the compiled route list")
			}
			if _, _, err := h.service.createAuctionGrantRecord(t.Context(), created.ID, grant, upstream); err != nil {
				t.Fatal(err)
			}
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				h.clock.Advance(tc.renewTook)
				return &trustedrouter.AuctionGrantRenewResult{}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.grants.renewReqs) != 1 {
				t.Fatalf("renewals = %d, want 1", len(h.grants.renewReqs))
			}
			if got := len(h.grantExec.calls); got != tc.wantRuns {
				t.Fatalf("requests run under the resumed grant = %d, want %d", got, tc.wantRuns)
			}
			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != tc.wantRuns {
				t.Fatalf("settle requests = %#v, want one with delivered_quantity %d", h.grants.settleReqs, tc.wantRuns)
			}
		})
	}
}

// Each granted request gets the worker's own limit of nine minutes for the
// whole request, and that limit ends before a freshly leased grant would be
// given up.
func TestAuctionWorkerGivesEachGrantedRequestItsNineMinutes(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	var mu sync.Mutex
	var limits []time.Duration
	h.service.auctionItemContext = func(parent context.Context, d time.Duration) (context.Context, context.CancelFunc) {
		mu.Lock()
		limits = append(limits, d)
		mu.Unlock()
		return context.WithTimeout(parent, d)
	}
	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID
	h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
	h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_limit", orderID, 2), nil)

	runAuctionTickAndWait(t.Context(), h.service)

	mu.Lock()
	defer mu.Unlock()
	if len(limits) != 2 || limits[0] != 9*time.Minute || limits[1] != 9*time.Minute {
		t.Fatalf("limits handed to the requests = %v, want two of nine minutes", limits)
	}
	giveUpAfter := time.Duration(defaultAuctionGrantLeaseSeconds)*time.Second - auctionGrantLeaseGiveUpMargin
	if limits[0] >= giveUpAfter {
		t.Fatalf("the request limit %v does not end before a fresh grant is given up after %v", limits[0], giveUpAfter)
	}
}

// The sweep of a batch left "registering" deletes it only on a definite
// word about its order. A 404 without a type is a route that is not served,
// and a 404 of another type speaks about something else (the key, say), not
// about an order that does not exist: nothing is deleted on either.
func TestAuctionSweepDeletesNothingOnA404WithoutAType(t *testing.T) {
	t.Parallel()
	typed := &trustedrouter.ControlPlaneError{StatusCode: 404, Type: "order_not_found", Message: "no such order"}
	untyped := &trustedrouter.ControlPlaneError{StatusCode: 404, Message: "Not Found"}
	otherType := &trustedrouter.ControlPlaneError{StatusCode: 404, Type: "invalid_api_key", Message: "no such key"}
	for _, tc := range []struct {
		name        string
		cancelErr   error
		statusErr   error
		wantDeleted bool
		wantStatus  int
	}{
		{"control: both answer a 404 with a type", typed, typed, true, 1},
		{"cancel answers a 404 without a type", untyped, typed, false, 0},
		{"status answers a 404 without a type", typed, untyped, false, 1},
		{"cancel answers a 404 of another type", otherType, typed, false, 0},
		{"status answers a 404 of another type", typed, otherType, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			const id = "batch_pool_33333333333333333333333333333333"
			req, apiErr := parseCreate(validPoolCreateBody(), true)
			if apiErr != nil {
				t.Fatalf("parseCreate: %#v", apiErr)
			}
			aj := newAuctionJob(id, auctionOrderIDForBatch(id), trustedrouter.LookupHash("sk-tr-owner"), req, h.clock.Now())
			encoded, err := json.Marshal(aj)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(id), encoded, PutCondition{Generation: 0}); err != nil {
				t.Fatal(err)
			}
			if _, err := h.store.inner.Put(t.Context(), aj.InputObject, []byte("sealed-input"), PutCondition{Generation: 0}); err != nil {
				t.Fatal(err)
			}
			h.clock.Advance(defaultAuctionSweepGrace + time.Second)
			h.orders.cancelFn = func(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
				return nil, tc.cancelErr
			}
			h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return nil, tc.statusErr
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.orders.cancelReqs) != 1 || len(h.orders.statusReqs) != tc.wantStatus {
				t.Fatalf("cancel calls = %d, status calls = %d, want 1 and %d", len(h.orders.cancelReqs), len(h.orders.statusReqs), tc.wantStatus)
			}
			objects := h.store.snapshotObjects()
			_, jobKept := objects[auctionActiveJobName(id)]
			_, inputKept := objects[aj.InputObject]
			if jobKept == tc.wantDeleted || inputKept == tc.wantDeleted {
				t.Fatalf("job kept = %t, input kept = %t, want deleted = %t", jobKept, inputKept, tc.wantDeleted)
			}
		})
	}
}

// The lease keeps a change to the job once storage took it, and a later
// write under the same lease carries it. A change that storage did not take
// is not kept: a later write carries only what storage holds.
func TestAuctionJobLeaseKeepsWhatStorageTookAndNothingElse(t *testing.T) {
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
	lease, ok, err := h.service.claimAuctionJob(t.Context(), stored, aj)
	if err != nil || !ok {
		t.Fatalf("claimAuctionJob = (%t, %v)", ok, err)
	}
	if err := lease.update(t.Context(), func(meta *auctionJob) { meta.RequestCounts.Failed = 1 }); err != nil {
		t.Fatalf("update: %v", err)
	}
	before, _ := lease.snapshot()
	if before.Status == StatusFinalizing || before.RequestCounts.Failed != 1 {
		t.Fatalf("control: status %q counts %#v after an update storage took, want not finalizing and one failed", before.Status, before.RequestCounts)
	}

	h.store.mu.Lock()
	h.store.failPutAt = h.store.putCount + 1
	h.store.putErr = errors.New("storage write failed")
	h.store.mu.Unlock()
	err = lease.update(t.Context(), func(meta *auctionJob) {
		meta.Status = StatusFinalizing
		meta.RequestCounts.Completed = 2
	})
	if err == nil || errors.Is(err, errLeaseLost) || lease.lost() {
		t.Fatalf("update = %v, lost = %t, want the storage error and the lease kept", err, lease.lost())
	}
	if after, _ := lease.snapshot(); after.Status != before.Status || after.RequestCounts != before.RequestCounts {
		t.Fatalf("the lease kept the failed change: status %q counts %#v", after.Status, after.RequestCounts)
	}

	if err := lease.releaseAt(t.Context(), 0); err != nil {
		t.Fatalf("releaseAt: %v", err)
	}
	released, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeAuctionJob(released.Data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != before.Status || got.RequestCounts != before.RequestCounts || got.LeaseOwner != "" {
		t.Fatalf("stored after the release: status %q counts %#v owner %q, want the job as it was and let go",
			got.Status, got.RequestCounts, got.LeaseOwner)
	}

	// A release that storage did not take leaves the lease held as before.
	lease2, ok, err := h.service.claimAuctionJob(t.Context(), released, got)
	if err != nil || !ok {
		t.Fatalf("second claimAuctionJob = (%t, %v)", ok, err)
	}
	h.store.mu.Lock()
	h.store.failPutAt = h.store.putCount + 1
	h.store.mu.Unlock()
	if err := lease2.releaseAt(t.Context(), 12345); err == nil {
		t.Fatal("releaseAt reported no error for a write that failed")
	}
	if held, _ := lease2.snapshot(); held.LeaseOwner == "" || held.NextAttemptAt == 12345 {
		t.Fatalf("the lease kept the failed release: owner %q next attempt %d", held.LeaseOwner, held.NextAttemptAt)
	}
}

// A grant's quantity is compared with what was already delivered under it
// before anything is subtracted: no quantity makes the difference wrap.
func TestAuctionWorkerGrantQuantityCannotWrap(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		quantity int
		wantRuns int
	}{
		{"control: one of two is still to deliver", 2, 1},
		{"the quantity equals what was delivered", 1, 0},
		{"zero", 0, 0},
		{"negative", -1, 0},
		{"the smallest integer", math.MinInt, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			// Request 0 was delivered under the same grant before a restart.
			if _, _, err := h.service.storeAuctionItemCheckpoint(
				t.Context(), created.ID, 0,
				Result{ID: resultID(created.ID, "secret-custom-0"), CustomID: "secret-custom-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": 0}}},
				"grant_quantity",
				auctionCappedTokens{Input: 5, Output: 5},
			); err != nil {
				t.Fatal(err)
			}
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_quantity", orderID, tc.quantity), nil)

			runAuctionTickAndWait(t.Context(), h.service)

			if got := len(h.grantExec.calls); got != tc.wantRuns {
				t.Fatalf("requests run = %d, want %d", got, tc.wantRuns)
			}
		})
	}
}

// A batch that was interrupted while finishing, with every request done, is
// finished by the scan from what is stored: no grant is claimed and the
// control plane is not asked anything about it. If the finished job had
// already been written it is left as written.
func TestAuctionWorkerScanFinishesABatchInterruptedWhileFinishing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		finishedWritten bool
	}{
		{"before the finished job was written", false},
		{"after the finished job was written", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			for i, cid := range []string{"secret-custom-0", "secret-custom-1"} {
				if _, _, err := h.service.storeAuctionItemCheckpoint(
					t.Context(), created.ID, i,
					Result{ID: resultID(created.ID, cid), CustomID: cid, Response: &ResultResponse{StatusCode: 200, RequestID: "r", Body: map[string]any{"ok": i}}},
					"grant_earlier",
					auctionCappedTokens{Input: 5, Output: 5},
				); err != nil {
					t.Fatal(err)
				}
			}
			markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
				aj.Status = StatusFinalizing
				aj.LeaseOwner, aj.LeaseUntil = "pool-worker-gone", h.clock.Now().Add(-time.Second).Unix()
			})
			written := []byte(`{"written":"before the interruption"}`)
			if tc.finishedWritten {
				if _, err := h.store.inner.Put(t.Context(), auctionTerminalJobName(created.ID), written, PutCondition{Generation: 0}); err != nil {
					t.Fatal(err)
				}
			}

			// The control plane lists nothing as ready.
			runAuctionTickAndWait(t.Context(), h.service)

			objects := h.store.snapshotObjects()
			if _, active := objects[auctionActiveJobName(created.ID)]; active {
				t.Fatal("the batch is still active after the scan")
			}
			finished, ok := objects[auctionTerminalJobName(created.ID)]
			if !ok {
				t.Fatal("the batch was not finished by the scan")
			}
			if tc.finishedWritten && string(finished) != string(written) {
				t.Fatalf("the finished job was written again: %s", finished)
			}
			if !tc.finishedWritten {
				job, err := decodeAuctionJob(finished)
				if err != nil || job.Status != StatusCompleted || job.RequestCounts.Completed != 2 {
					t.Fatalf("finished job = %#v (%v), want completed with two requests", job, err)
				}
			}
			if calls := h.grants.nonReadyCalls(); calls != 0 || len(h.orders.statusReqs) != 0 || len(h.orders.cancelReqs) != 0 {
				t.Fatalf("grant calls = %d, status calls = %d, cancel calls = %d, want none",
					calls, len(h.orders.statusReqs), len(h.orders.cancelReqs))
			}
		})
	}
}

// A grant whose lease reached its end between the claim and the grant's
// first request starts nothing, although the renewer has not said the grant
// is lost.
func TestAuctionWorkerNothingStartsUnderAGrantWhoseLeaseEndedBeforeItsFirstRequest(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		delay    time.Duration
		wantRuns int
	}{
		{"control: the first request started well within the lease", 100 * time.Second, 2},
		{"the lease's last moment came before the first request", 570 * time.Second, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var h *workerHarness
			var armed atomic.Bool
			var routeCalls atomic.Int32
			wait, asleep := sleepingRenewer()
			h = newWorkerHarness(t, longJobLease, func(opts *Options, a *AuctionOptions) {
				opts.Concurrency = 1
				a.Route = func(provider, model string) (string, bool) {
					// After the claim the route is read once to record the
					// grant and once more when the grant is about to run: the
					// time passes at the second reading, with the renewer
					// asleep.
					if armed.Load() && routeCalls.Add(1) == 2 {
						<-asleep
						h.clock.Advance(tc.delay)
					}
					return trustedrouter.ConfidentialAuctionRoute(provider, model)
				}
			})
			h.service.auctionRenewWait = wait
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_late_start", orderID, 2), func() { armed.Store(true) })

			runAuctionTickAndWait(t.Context(), h.service)

			if routeCalls.Load() < 2 {
				t.Fatalf("control: the route was read %d times after the claim, want at least 2", routeCalls.Load())
			}
			if got := len(h.grantExec.calls); got != tc.wantRuns {
				t.Fatalf("requests started = %d, want %d", got, tc.wantRuns)
			}
			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != tc.wantRuns {
				t.Fatalf("settle requests = %#v, want one with delivered_quantity %d", h.grants.settleReqs, tc.wantRuns)
			}
		})
	}
}

func countLogLines(h *workerHarness, prefix string) int {
	n := 0
	for _, line := range h.logLines() {
		if strings.HasPrefix(line, prefix) {
			n++
		}
	}
	return n
}

func readActiveAuctionJob(t *testing.T, h *workerHarness, id string) auctionJob {
	t.Helper()
	stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(id))
	if err != nil {
		t.Fatal(err)
	}
	aj, err := decodeAuctionJob(stored.Data)
	if err != nil {
		t.Fatal(err)
	}
	return aj
}

// The job's own lease, by this instance's clock. Another instance may take a
// job whose lease has run out, renew its grant, run its requests and settle,
// and the heartbeat that would tell this instance may not have run yet. So
// nothing starts for a job once its lease is within the margin of its end as
// this instance last wrote it: the instance stops and writes nothing more to
// the job, which keeps its owner mark and is taken up again by the scan once
// the lease has run out, with a write that storage has to accept.
func TestAuctionWorkerNothingStartsOnceTheJobLeaseIsAtItsEnd(t *testing.T) {
	t.Parallel()
	// The harness's job lease is two minutes and its heartbeat sleeps, so the
	// lease is held for 100 s after it was last written: the margin is a
	// sixth of the lease.
	for _, tc := range []struct {
		name     string
		delay    time.Duration
		wantHeld bool
	}{
		{"control: the first request started while the job lease was held", 99 * time.Second, true},
		{"the job lease was at its end before the first request", 100 * time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var h *workerHarness
			var armed atomic.Bool
			var routeCalls atomic.Int32
			h = newWorkerHarness(t, func(opts *Options, a *AuctionOptions) {
				opts.Concurrency = 1
				a.Route = func(provider, model string) (string, bool) {
					// After the claim the route is read once to record the
					// grant and once more when the grant is about to run: the
					// time passes at the second reading, after the last write
					// of the job's lease and before the first request.
					if armed.Load() && routeCalls.Add(1) == 2 {
						h.clock.Advance(tc.delay)
					}
					return trustedrouter.ConfidentialAuctionRoute(provider, model)
				}
			})
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			var ready atomic.Bool
			ready.Store(true)
			h.grants.readyFn = readyOrderFn(orderID, created.ID, &ready)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_job_lease", orderID, 2), func() { armed.Store(true) })
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(grant.Model)
			}

			runAuctionTickAndWait(t.Context(), h.service)

			expired := countLogLines(h, "batch.auction_job_lease_expired ")
			if tc.wantHeld {
				if len(h.grantExec.calls) != 2 || expired != 0 || len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
					t.Fatalf("runs=%d expiry lines=%d settle requests=%#v, want both requests run and settled", len(h.grantExec.calls), expired, h.grants.settleReqs)
				}
				return
			}
			if got := len(h.grantExec.calls); got != 0 {
				t.Fatalf("requests started = %d after the job lease's end, want none", got)
			}
			if expired != 1 || len(h.grants.settleReqs) != 0 {
				t.Fatalf("expiry lines = %d, settle requests = %d, want one line and no settlement", expired, len(h.grants.settleReqs))
			}
			// The instance wrote nothing more to the job, not even to let it
			// go: the job keeps its owner mark and its lease's end.
			aj := readActiveAuctionJob(t, h, created.ID)
			if aj.LeaseOwner != "pool-worker-1" || aj.NextAttemptAt != 0 {
				t.Fatalf("job owner=%q next attempt=%d, want the owner mark kept and no retry written", aj.LeaseOwner, aj.NextAttemptAt)
			}

			// The scan takes the job up again when its lease has run out: the
			// grant is renewed, both requests run under it and it is settled.
			ready.Store(false)
			h.clock.Advance(defaultAuctionScanInterval)
			runAuctionTickAndWait(t.Context(), h.service)
			if len(h.grantExec.calls) != 2 || len(h.grants.renewReqs) != 1 || len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
				t.Fatalf("after the job was taken up again: runs=%d renewals=%d settle requests=%#v, want two runs, one renewal and one settlement of both",
					len(h.grantExec.calls), len(h.grants.renewReqs), h.grants.settleReqs)
			}
		})
	}
}

// No grant is claimed for a job whose lease is at its end either: by then
// another instance may hold the job and claim for it.
func TestAuctionWorkerClaimsNoGrantOnceTheJobLeaseIsAtItsEnd(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		delay      time.Duration
		wantClaims int
	}{
		{"control: the settlement ended while the job lease was held", 99 * time.Second, 2},
		{"the settlement ended when the job lease was at its end", 100 * time.Second, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			// One grant for one of the two requests: a second round of
			// claims follows its settlement.
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_first_round", orderID, 1), nil)
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(grant.Model)
			}
			h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				// The settlement comes after the last write of the job's
				// lease (the count of the finished request) and is the last
				// thing before the next claim.
				h.clock.Advance(tc.delay)
				return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 5000}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.grantExec.calls) != 1 || len(h.grants.settleReqs) != 1 {
				t.Fatalf("control: runs=%d settlements=%d in the first round, want 1 and 1", len(h.grantExec.calls), len(h.grants.settleReqs))
			}
			if got := len(h.grants.claimReqs); got != tc.wantClaims {
				t.Fatalf("claims = %d, want %d", got, tc.wantClaims)
			}
			wantExpired := 2 - tc.wantClaims
			if got := countLogLines(h, "batch.auction_job_lease_expired "); got != wantExpired {
				t.Fatalf("expiry lines = %d, want %d", got, wantExpired)
			}
			// A job whose lease was held is let go cleanly; one whose lease
			// was at its end is not written to again and keeps its owner.
			aj := readActiveAuctionJob(t, h, created.ID)
			wantOwner := ""
			if wantExpired == 1 {
				wantOwner = "pool-worker-1"
			}
			if aj.LeaseOwner != wantOwner || aj.NextAttemptAt != 0 {
				t.Fatalf("job owner=%q next attempt=%d, want owner %q and no retry", aj.LeaseOwner, aj.NextAttemptAt, wantOwner)
			}
		})
	}
}

// Whether a result is kept is decided at the moment it is ready. A grant
// that is lost a moment later, while the request's end is being logged, does
// not unmake it: the result is stored and counted in the settlement.
func TestAuctionWorkerKeepsAResultThatWasReadyBeforeTheGrantWasLost(t *testing.T) {
	t.Parallel()
	wake := make(chan struct{})
	lost := make(chan struct{})
	var whileLogging sync.Once
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
		opts.Concurrency = 1
		logf := opts.Logf
		opts.Logf = func(format string, args ...any) {
			logf(format, args...)
			if !strings.HasPrefix(format, "batch.item_end ") {
				return
			}
			// While the end of the first request is being logged the
			// renewal is refused, and the grant is lost before the log
			// call returns.
			whileLogging.Do(func() {
				close(wake)
				select {
				case <-lost:
				case <-time.After(30 * time.Second):
				}
			})
		}
	})
	h.service.auctionRenewWait = func(ctx context.Context, _ time.Duration) error {
		select {
		case <-wake:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	var lostOnce sync.Once
	h.service.auctionOnGrantLost = func(string) { lostOnce.Do(func() { close(lost) }) }
	h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		return nil, &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "grant_held_elsewhere", Message: "held by another gateway"}
	}
	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID
	h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
	h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_lost_while_logging", orderID, 2), nil)
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return deliveredOutcome(grant.Model)
	}

	runAuctionTickAndWait(t.Context(), h.service)

	select {
	case <-lost:
	default:
		t.Fatal("control: the grant was not lost while the first request's end was logged")
	}
	if got := len(h.grantExec.calls); got != 1 {
		t.Fatalf("requests started = %d, want only the one that began before the grant was lost", got)
	}
	if _, kept := h.store.snapshotObjects()[auctionItemResultName(created.ID, 0)]; !kept {
		t.Fatal("the result that was ready before the grant was lost was not kept")
	}
	if got := countLogLines(h, "batch.auction_result_discarded "); got != 0 {
		t.Fatalf("discard lines = %d, want none", got)
	}
	if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
		t.Fatalf("settle requests = %#v, want one with delivered_quantity 1", h.grants.settleReqs)
	}
}

// blockingClaims is a grants/claim that says which order it was asked for and
// then waits to be let go; it then fails in a way that is tried again.
func blockingClaims() (claim func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error), started <-chan string, letGo func()) {
	asked := make(chan string, 8)
	release := make(chan struct{})
	claim = func(ctx context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		asked <- req.OrderID
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, errors.New("connection reset")
	}
	return claim, asked, func() { release <- struct{}{} }
}

func nextClaimedOrder(t *testing.T, started <-chan string) string {
	t.Helper()
	select {
	case orderID := <-started:
		return orderID
	case <-time.After(30 * time.Second):
		t.Fatal("no grant was claimed")
		return ""
	}
}

// A scan that stops inside a page because every worker is busy goes on after
// the job it stopped at. A job at the head of the page that fails and is due
// again at every scan cannot keep the jobs after it from being reached, and
// when the page's end was reached the scan starts over.
func TestAuctionWorkerScanGoesOnWhereItStopped(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.JobWorkers = 1 })
	ids := []string{h.createPoolBatch(t, validPoolCreateBody()).ID, h.createPoolBatch(t, validPoolCreateBody()).ID}
	sort.Strings(ids)
	first, second := auctionOrderIDForBatch(ids[0]), auctionOrderIDForBatch(ids[1])
	// Neither order is listed as ready; both jobs have a retry that is due.
	due := h.clock.Now().Add(-time.Second).Unix()
	for _, id := range ids {
		markAuctionJob(t, h, id, func(aj *auctionJob) { aj.NextAttemptAt = due })
	}
	claim, started, letGo := blockingClaims()
	h.grants.claimFn = claim

	h.service.runAuctionTick(t.Context())
	if got := nextClaimedOrder(t, started); got != first {
		t.Fatalf("control: the first scan began with %q, want the first job listed, %q", got, first)
	}
	if h.service.auctionWorker.isInFlight(ids[1]) {
		t.Fatal("control: the second job was started although the one worker was busy")
	}
	letGo()
	h.service.waitAuctionWorkerIdle()

	// The first job's retry is due again at the next scan.
	h.clock.Advance(defaultAuctionScanInterval)
	h.service.runAuctionTick(t.Context())
	if got := nextClaimedOrder(t, started); got != second {
		t.Fatalf("the second scan began with %q again, want the job after it, %q", got, second)
	}
	letGo()
	h.service.waitAuctionWorkerIdle()

	// The page's end was reached: the next scan starts at its head.
	h.clock.Advance(defaultAuctionScanInterval)
	h.service.runAuctionTick(t.Context())
	if got := nextClaimedOrder(t, started); got != first {
		t.Fatalf("the third scan began with %q, want the head of the page, %q", got, first)
	}
	letGo()
	h.service.waitAuctionWorkerIdle()
}

// The same for the control plane's list of ready orders: a pass that stopped
// because every worker was busy goes on after the order it dealt with last,
// and wraps around.
func TestAuctionWorkerReadyOrdersGoOnWhereThePassStopped(t *testing.T) {
	t.Parallel()
	// No scan becomes due after the first tick: a due scan goes before the
	// ready pass and would take up, in storage order, the job whose retry is
	// due. This test is about the ready pass alone.
	h := newWorkerHarness(t, func(opts *Options, a *AuctionOptions) {
		opts.JobWorkers = 1
		a.ScanInterval = 24 * time.Hour
	})
	one, two := h.createPoolBatch(t, validPoolCreateBody()), h.createPoolBatch(t, validPoolCreateBody())
	h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{Orders: []trustedrouter.AuctionReadyOrder{
			{OrderID: one.Pool.OrderID, BatchID: one.ID},
			{OrderID: two.Pool.OrderID, BatchID: two.ID},
		}}, nil
	}
	claim, started, letGo := blockingClaims()
	h.grants.claimFn = claim

	h.service.runAuctionTick(t.Context())
	if got := nextClaimedOrder(t, started); got != one.Pool.OrderID {
		t.Fatalf("control: the first pass began with %q, want the first order listed", got)
	}
	if h.service.auctionWorker.isInFlight(two.ID) {
		t.Fatal("control: the second order was started although the one worker was busy")
	}
	letGo()
	h.service.waitAuctionWorkerIdle()

	// The first order's retry is due again, and it is still listed first.
	h.clock.Advance(defaultAuctionRetryDelay + time.Second)
	h.service.runAuctionTick(t.Context())
	if got := nextClaimedOrder(t, started); got != two.Pool.OrderID {
		t.Fatalf("the second pass began with %q again, want the order after it", got)
	}
	letGo()
	h.service.waitAuctionWorkerIdle()

	h.clock.Advance(defaultAuctionRetryDelay + time.Second)
	h.service.runAuctionTick(t.Context())
	if got := nextClaimedOrder(t, started); got != one.Pool.OrderID {
		t.Fatalf("the third pass began with %q, want to wrap around to the first order", got)
	}
	letGo()
	h.service.waitAuctionWorkerIdle()
}

// A renewal call gets only the time that is left until the grant is given
// up: a call that hangs cannot hold the renewer past that moment.
func TestAuctionGrantRenewalCallEndsByTheGiveUpMoment(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h.service.auctionRenewWait = func(waitCtx context.Context, d time.Duration) error {
		if err := waitCtx.Err(); err != nil {
			return err
		}
		h.clock.Advance(d)
		return nil
	}
	budgets := make(chan time.Duration, 1)
	h.grants.renewFn = func(callCtx context.Context, _ trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		budget := time.Duration(-1)
		if deadline, ok := callCtx.Deadline(); ok {
			budget = time.Until(deadline)
		}
		budgets <- budget
		// The renewer stops after this one call.
		cancel()
		return nil, context.Canceled
	}
	// The lease is 100 s old. Its renewal is due at 200 s and the grant is
	// given up at 570 s: the call has the 370 s between them.
	renewer := h.service.startAuctionGrantRenewer(ctx, "batch_pool_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "grant_a", h.clock.Now().Add(-100*time.Second))
	<-renewer.done
	select {
	case got := <-budgets:
		// The budget runs on the real clock from the moment the call was
		// made; a minute is allowed for a loaded machine.
		if got <= 310*time.Second || got > 370*time.Second {
			t.Fatalf("the renewal call was given %v, want the 370 s left until the grant is given up", got)
		}
	default:
		t.Fatal("no renewal was sent")
	}
}

// Once the lease's context has ended, this instance writes nothing more to
// the job, not even to let it go. Here a heartbeat could not be written
// because storage failed for a moment: the lease was not lost to anyone, and
// a job let go cleanly then would carry no mark for the scan, so a grant
// still to settle or a batch still to finish would wait for the deadline.
// The job keeps its owner mark and is taken up again when the lease has run
// out.
func TestAuctionWorkerWritesNothingToTheJobOnceItsLeaseContextEnded(t *testing.T) {
	t.Parallel()
	wake := make(chan struct{})
	heartbeatFailed := make(chan struct{})
	var failedOnce sync.Once
	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
		opts.Concurrency = 1
		logf := opts.Logf
		opts.Logf = func(format string, args ...any) {
			logf(format, args...)
			if strings.HasPrefix(format, "batch.auction_lease_renewal_failed ") {
				failedOnce.Do(func() { close(heartbeatFailed) })
			}
		}
	})
	h.service.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error {
		select {
		case <-wake:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID
	var ready atomic.Bool
	ready.Store(true)
	h.grants.readyFn = readyOrderFn(orderID, created.ID, &ready)
	// One grant for one of the two requests, so that the batch is not done
	// when the grant is settled.
	h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_heartbeat", orderID, 1), nil)
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return deliveredOutcome(grant.Model)
	}
	var settles atomic.Int32
	h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		if settles.Add(1) == 1 {
			// While the grant is being settled the heartbeat runs, and
			// storage refuses its write once.
			h.store.mu.Lock()
			h.store.failPutAt = h.store.putCount + 1
			h.store.putErr = errors.New("storage unavailable")
			h.store.mu.Unlock()
			close(wake)
			select {
			case <-heartbeatFailed:
			case <-time.After(30 * time.Second):
			}
		}
		return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 5000}, nil
	}

	runAuctionTickAndWait(t.Context(), h.service)

	select {
	case <-heartbeatFailed:
	default:
		t.Fatal("control: the heartbeat's write did not fail")
	}
	if got := countLogLines(h, `batch.auction_lease_renewal_failed id="`+created.ID+`" order_id="`+orderID+`" reason="store_error"`); got != 1 {
		t.Fatalf("control: store_error heartbeat lines = %d, want 1", got)
	}
	if got := len(h.grants.claimReqs); got != 1 {
		t.Fatalf("claims = %d after the lease's context ended, want only the first", got)
	}
	aj := readActiveAuctionJob(t, h, created.ID)
	if aj.LeaseOwner != "pool-worker-1" || aj.NextAttemptAt != 0 {
		t.Fatalf("job owner=%q next attempt=%d: the job was written to after its lease's context ended", aj.LeaseOwner, aj.NextAttemptAt)
	}

	// The order has nothing more on offer. When the lease has run out the
	// scan takes the job up again.
	ready.Store(false)
	h.clock.Advance(2*time.Minute + defaultAuctionScanInterval)
	runAuctionTickAndWait(t.Context(), h.service)
	if got := len(h.grants.claimReqs); got != 2 {
		t.Fatalf("claims = %d after the lease ran out and a scan, want 2: the job was not taken up again", got)
	}
}

// The public totals of a finished Pool batch follow the ordinary lane's
// rules for which requests count, and do not wrap: a negative number counts
// as zero and a sum stops at the largest value.
func TestAuctionBatchTotalsDoNotWrap(t *testing.T) {
	t.Parallel()
	granted := func(input, cached, output int64) auctionItemState {
		return auctionItemState{finished: true, grantID: "grant_a", capped: auctionCappedTokens{Input: input, Cached: cached, Output: output}}
	}
	spot := func(prompt, completion, cost int, failed bool) auctionItemState {
		return auctionItemState{finished: true, failed: failed, usage: Usage{PromptTokens: prompt, CompletionTokens: completion, CostMicrodollars: cost}}
	}
	for _, tc := range []struct {
		name      string
		states    []auctionItemState
		grantCost int64
		settled   bool
		want      Usage
	}{
		{
			name:    "two granted requests at the largest output",
			states:  []auctionItemState{granted(0, 0, math.MaxInt64), granted(0, 0, math.MaxInt64)},
			settled: true,
			want:    Usage{CompletionTokens: math.MaxInt64, TotalTokens: math.MaxInt64},
		},
		{
			name:    "a granted request whose input and cached input pass the largest value",
			states:  []auctionItemState{granted(math.MaxInt64, math.MaxInt64, 1)},
			settled: true,
			want:    Usage{PromptTokens: math.MaxInt64, CompletionTokens: 1, TotalTokens: math.MaxInt64},
		},
		{
			name:   "two spot requests whose provider reported the largest prompt",
			states: []auctionItemState{spot(math.MaxInt64, 1, 0, false), spot(math.MaxInt64, 1, 0, false)},
			want:   Usage{PromptTokens: math.MaxInt64, CompletionTokens: 2, TotalTokens: math.MaxInt64},
		},
		{
			name:   "negative numbers count as zero",
			states: []auctionItemState{granted(-5, -6, -7), spot(-1, -2, -3, false), spot(4, 5, 6, false)},
			want:   Usage{PromptTokens: 4, CompletionTokens: 5, TotalTokens: 9, CostMicrodollars: 6},
		},
		{
			name:      "costs stop at the largest value",
			states:    []auctionItemState{spot(1, 1, math.MaxInt64, false)},
			grantCost: math.MaxInt64,
			settled:   true,
			want:      Usage{PromptTokens: 1, CompletionTokens: 1, TotalTokens: 2, CostMicrodollars: math.MaxInt64},
		},
		{
			// A granted request counts its capped tokens, not what its own
			// result reports, and no cost of its own: its charge is in the
			// grants' charges.
			name: "the grants' charges are added once, beside the spot requests' own",
			states: []auctionItemState{
				{
					finished: true, grantID: "grant_a",
					capped: auctionCappedTokens{Input: 10, Cached: 2, Output: 5},
					usage:  Usage{PromptTokens: 100, CompletionTokens: 200, CostMicrodollars: 999},
				},
				granted(1, 0, 1), spot(2, 3, 40, false),
			},
			grantCost: 7000,
			settled:   true,
			want:      Usage{PromptTokens: 15, CompletionTokens: 9, TotalTokens: 24, CostMicrodollars: 7040},
		},
		{
			name:      "a negative charge counts as zero",
			states:    []auctionItemState{spot(1, 1, 10, false)},
			grantCost: -5,
			want:      Usage{PromptTokens: 1, CompletionTokens: 1, TotalTokens: 2, CostMicrodollars: 10},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := aggregateAuctionUsage(tc.states, tc.grantCost, tc.settled)
			tc.want.Cost = float64(tc.want.CostMicrodollars) / 1_000_000
			if got == nil || *got != tc.want {
				t.Fatalf("totals = %#v, want %#v", got, tc.want)
			}
		})
	}

	// For requests run at the spot price with ordinary numbers the totals are
	// the ordinary lane's, request for request: what counts, what is skipped,
	// and when the batch is marked as run on the buyer's own provider keys.
	t.Run("spot requests are totalled as the ordinary lane totals them", func(t *testing.T) {
		t.Parallel()
		byok := func(prompt, completion, cost int) auctionItemState {
			st := spot(prompt, completion, cost, false)
			st.usage.IsBYOK = true
			return st
		}
		for name, states := range map[string][]auctionItemState{
			"nothing finished":               {{}, {}},
			"a failed request with no usage": {spot(0, 0, 0, true), spot(3, 4, 50, false)},
			"a failed request with a charge": {spot(0, 0, 25, true), spot(3, 4, 50, false)},
			"every request on own keys":      {byok(3, 4, 0), byok(5, 6, 0)},
			"one request not on own keys":    {byok(3, 4, 0), spot(5, 6, 70, false)},
			"only failed requests":           {spot(0, 0, 0, true)},
		} {
			ordinary := make([]itemState, len(states))
			for i, st := range states {
				ordinary[i] = itemState{finished: st.finished, failed: st.failed, usage: st.usage}
			}
			want := aggregateUsageStates(ordinary)
			if got := aggregateAuctionUsage(states, 0, false); *got != *want {
				t.Errorf("%s: totals = %#v, want the ordinary lane's %#v", name, *got, *want)
			}
		}
		// A settled grant ends the own-keys mark, as it did before.
		if got := aggregateAuctionUsage([]auctionItemState{byok(3, 4, 0)}, 0, true); got.IsBYOK {
			t.Error("a batch with a settled grant is marked as run on the buyer's own keys")
		}
	})
}

func seedRegisteringAuctionJob(t *testing.T, h *workerHarness, id string) auctionJob {
	t.Helper()
	req, apiErr := parseCreate(validPoolCreateBody(), true)
	if apiErr != nil {
		t.Fatalf("parseCreate: %#v", apiErr)
	}
	aj := newAuctionJob(id, auctionOrderIDForBatch(id), trustedrouter.LookupHash("sk-tr-owner"), req, h.clock.Now())
	encoded, err := json.Marshal(aj)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(id), encoded, PutCondition{Generation: 0}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.inner.Put(t.Context(), aj.InputObject, []byte("sealed-input"), PutCondition{Generation: 0}); err != nil {
		t.Fatal(err)
	}
	return aj
}

func registeringRecordKept(t *testing.T, h *workerHarness, aj auctionJob) bool {
	t.Helper()
	objects := h.store.snapshotObjects()
	_, jobKept := objects[auctionActiveJobName(aj.ID)]
	_, inputKept := objects[aj.InputObject]
	if jobKept != inputKept {
		t.Fatalf("job kept = %t but input kept = %t", jobKept, inputKept)
	}
	if jobKept {
		if got := readActiveAuctionJob(t, h, aj.ID); got.State != auctionStateRegistering {
			t.Fatalf("kept job is in state %q, want %q", got.State, auctionStateRegistering)
		}
	}
	return jobKept
}

// A record left "registering" stands for an orders/register call whose
// outcome is not known: its order may rest in the book and hold the buyer's
// money. Only an answer that speaks about that order ends the record: a
// final status, or 404 order_not_found. Every other answer of orders/cancel
// or orders/status keeps it, also the typed refusals that would be final as
// the FIRST answer of orders/register.
func TestAuctionRegisteringRecordEndsOnlyOnAnAnswerAboutItsOrder(t *testing.T) {
	t.Parallel()
	refusal := func(status int, kind string) error {
		return &trustedrouter.ControlPlaneError{StatusCode: status, Type: kind, Message: "refused"}
	}
	notFound := refusal(404, "order_not_found")
	for _, tc := range []struct {
		name        string
		cancelErr   error
		statusErr   error
		statusOrder string
		wantStatus  int
		wantReason  string
	}{
		{"control: cancel answers and status says canceled", nil, nil, "canceled", 1, "order_canceled"},
		{"control: status says expired", nil, nil, "expired", 1, "order_expired"},
		{"control: status says rejected", nil, nil, "rejected", 1, "order_rejected"},
		{"control: status answers order_not_found", nil, notFound, "", 1, "order_not_found"},
		{"control: cancel and status answer order_not_found", notFound, notFound, "", 1, "order_not_found"},
		{"cancel answers 503 pool_unavailable", refusal(503, "pool_unavailable"), nil, "canceled", 0, ""},
		{"cancel answers 503 pool_index_unavailable", refusal(503, "pool_index_unavailable"), nil, "canceled", 0, ""},
		{"cancel answers 403", refusal(403, "key_disabled"), nil, "canceled", 0, ""},
		{"cancel answers 429", refusal(429, "rate_limited"), nil, "canceled", 0, ""},
		{"cancel answers 404 invalid_api_key (the key was deleted)", refusal(404, "invalid_api_key"), nil, "canceled", 0, ""},
		{"cancel fails without an answer", errors.New("connection reset"), nil, "canceled", 0, ""},
		{"status answers 503 pool_unavailable", nil, refusal(503, "pool_unavailable"), "", 1, ""},
		{"status answers 503 pool_index_unavailable", nil, refusal(503, "pool_index_unavailable"), "", 1, ""},
		{"status answers 403", nil, refusal(403, "key_disabled"), "", 1, ""},
		{"status answers 429", nil, refusal(429, "rate_limited"), "", 1, ""},
		{"status answers 404 invalid_api_key (the key was deleted)", nil, refusal(404, "invalid_api_key"), "", 1, ""},
		{"status fails without an answer", nil, errors.New("connection reset"), "", 1, ""},
		{"status says the order rests", nil, nil, "new", 1, ""},
		{"status says the order is partly filled", nil, nil, "partially_filled", 1, ""},
		{"status says the order is filled", nil, nil, "filled", 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			const id = "batch_pool_55555555555555555555555555555555"
			aj := seedRegisteringAuctionJob(t, h, id)
			h.clock.Advance(defaultAuctionSweepGrace + time.Second)
			h.orders.cancelFn = func(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
				if tc.cancelErr != nil {
					return nil, tc.cancelErr
				}
				return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
			}
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				if tc.statusErr != nil {
					return nil, tc.statusErr
				}
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: tc.statusOrder}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.orders.cancelReqs) != 1 || len(h.orders.statusReqs) != tc.wantStatus {
				t.Fatalf("cancel calls = %d, status calls = %d, want 1 and %d", len(h.orders.cancelReqs), len(h.orders.statusReqs), tc.wantStatus)
			}
			if got := h.orders.cancelReqs[0]; got.OrderID != aj.OrderID || got.APIKeyLookupHash != aj.OwnerLookupHash {
				t.Fatalf("cancel request = %#v, want the record's order and owner", got)
			}
			kept := registeringRecordKept(t, h, aj)
			ended := countLogLines(h, "batch.auction_registering_ended")
			if tc.wantReason == "" {
				if !kept || ended != 0 {
					t.Fatalf("record kept = %t, ended lines = %d, want kept and none", kept, ended)
				}
				return
			}
			if kept || ended != 1 {
				t.Fatalf("record kept = %t, ended lines = %d, want deleted and one", kept, ended)
			}
			want := fmt.Sprintf("batch.auction_registering_ended id=%q order_id=%q reason=%q", aj.ID, aj.OrderID, tc.wantReason)
			if lines := h.logLines(); !slices.Contains(lines, want) {
				t.Fatalf("log lines %q do not hold %q", lines, want)
			}
		})
	}
}

// The buyer of a record left "registering" was answered with an error, so
// an order found resting is canceled: every pass sends orders/cancel before
// it asks for the status, and the record stays until the status is final.
func TestAuctionRegisteringRecordCancelsTheOrderOnEveryPassUntilItIsFinal(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	const id = "batch_pool_66666666666666666666666666666666"
	aj := seedRegisteringAuctionJob(t, h, id)
	h.clock.Advance(defaultAuctionSweepGrace + time.Second)
	var mu sync.Mutex
	var order []string
	status := "new"
	h.orders.cancelFn = func(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, "cancel")
		return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
	}
	h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, "status:"+status)
		return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: status}, nil
	}

	runAuctionTickAndWait(t.Context(), h.service)
	if !registeringRecordKept(t, h, aj) {
		t.Fatal("the record was deleted while its order rests in the book")
	}

	// Within the retry delay nothing is sent again.
	h.clock.Advance(defaultAuctionRetryDelay - time.Second)
	h.service.auctionWorker.lastScan = time.Time{}
	runAuctionTickAndWait(t.Context(), h.service)
	mu.Lock()
	early := len(order)
	mu.Unlock()
	if early != 2 {
		t.Fatalf("calls before the retry is due = %d, want the first pass's 2", early)
	}

	h.clock.Advance(defaultAuctionScanInterval + time.Second)
	runAuctionTickAndWait(t.Context(), h.service)
	if !registeringRecordKept(t, h, aj) {
		t.Fatal("the record was deleted while its order rests in the book")
	}

	mu.Lock()
	status = "canceled"
	mu.Unlock()
	h.clock.Advance(defaultAuctionScanInterval + time.Second)
	runAuctionTickAndWait(t.Context(), h.service)
	if registeringRecordKept(t, h, aj) {
		t.Fatal("the record was kept although its order is canceled")
	}
	mu.Lock()
	defer mu.Unlock()
	want := []string{"cancel", "status:new", "cancel", "status:new", "cancel", "status:canceled"}
	if !slices.Equal(order, want) {
		t.Fatalf("calls = %q, want %q", order, want)
	}
}

// A record left "registering" has an end: once its order's whole lifetime
// and the margin have passed since the record was created, the order can no
// longer rest in the book, and the record is dropped whatever the control
// plane answers. One second earlier it is kept.
func TestAuctionRegisteringRecordIsDroppedOnceItsOrdersLifetimeAndTheMarginHavePassed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		past     time.Duration
		wantKept bool
	}{
		{"control: at the end exactly", 0, true},
		{"one second past the end", time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			const id = "batch_pool_77777777777777777777777777777777"
			aj := seedRegisteringAuctionJob(t, h, id)
			if aj.LifetimeSeconds < minAuctionLifetimeSeconds {
				t.Fatalf("lifetime = %d s, want a real one", aj.LifetimeSeconds)
			}
			h.orders.cancelFn = func(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable", Message: "off"}
			}
			end := time.Unix(aj.CreatedAt, 0).Add(time.Duration(aj.LifetimeSeconds)*time.Second + auctionRegisteringEndMargin)
			h.clock.Advance(end.Add(tc.past).Sub(h.clock.Now()))

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.orders.cancelReqs) != 1 || len(h.orders.statusReqs) != 0 {
				t.Fatalf("cancel calls = %d, status calls = %d, want 1 and 0", len(h.orders.cancelReqs), len(h.orders.statusReqs))
			}
			kept := registeringRecordKept(t, h, aj)
			if kept != tc.wantKept {
				t.Fatalf("record kept = %t, want %t", kept, tc.wantKept)
			}
			want := fmt.Sprintf("batch.auction_registering_ended id=%q order_id=%q reason=%q", aj.ID, aj.OrderID, "lifetime_passed")
			if got := slices.Contains(h.logLines(), want); got == tc.wantKept {
				t.Fatalf("the line %q is in the log = %t, want %t", want, got, !tc.wantKept)
			}
		})
	}
}
