package batch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// getHookObjectStore answers reads with onGet.
type getHookObjectStore struct {
	ObjectStore
	onGet func(ctx context.Context, name string) (StoredObject, error)
}

func (s *getHookObjectStore) Get(ctx context.Context, name string) (StoredObject, error) {
	return s.onGet(ctx, name)
}

// When the write that turns a batch to registered is not answered, creation
// finds out whether the batch is stored as registered. If it is, its grants
// are run and charged, so the buyer is given the batch and the order stays.
func TestAuctionCreateFindsOutWhetherTheBatchIsRegistered(t *testing.T) {
	t.Parallel()
	lost := errors.New("connection reset by peer")
	type env struct {
		base   ObjectStore
		cancel context.CancelFunc
		gets   int
	}
	land := func(t *testing.T, e *env, name string, data []byte, cond PutCondition) {
		if _, err := e.base.Put(context.Background(), name, data, cond); err != nil {
			t.Errorf("seeding the stored job: %v", err)
		}
	}
	for _, tc := range []struct {
		name string
		// first answers the first try of the write.
		first func(t *testing.T, e *env, name string, data []byte, cond PutCondition) error
		// get, when set, answers a read; nil reads what is stored.
		get         func(e *env) error
		wantBatch   bool
		wantCancel  int
		wantTries   int
		wantMaxGets int
	}{
		{
			name: "the write landed and its answer was lost",
			first: func(t *testing.T, e *env, name string, data []byte, cond PutCondition) error {
				land(t, e, name, data, cond)
				return lost
			},
			wantBatch: true,
			wantTries: 2,
		},
		{
			name: "the write landed and the client made it again itself",
			first: func(t *testing.T, e *env, name string, data []byte, cond PutCondition) error {
				land(t, e, name, data, cond)
				return ErrPrecondition
			},
			wantBatch: true,
			wantTries: 2,
		},
		{
			name:      "the write did not land",
			first:     func(*testing.T, *env, string, []byte, PutCondition) error { return lost },
			wantBatch: true,
			wantTries: 2,
		},
		{
			name: "the first reads fail",
			first: func(t *testing.T, e *env, name string, data []byte, cond PutCondition) error {
				land(t, e, name, data, cond)
				return lost
			},
			get: func(e *env) error {
				if e.gets < auctionWriteRepeats {
					return lost
				}
				return nil
			},
			wantBatch: true,
			wantTries: 2,
		},
		{
			name: "the batch is done by now",
			first: func(t *testing.T, e *env, name string, data []byte, _ PutCondition) error {
				id, _ := auctionBatchIDFromActiveObject(name)
				land(t, e, auctionTerminalJobName(id), data, PutCondition{})
				if err := e.base.Delete(context.Background(), name, 0); err != nil {
					t.Error(err)
				}
				return lost
			},
			wantBatch: true,
			wantTries: 2,
		},
		{
			name: "no read is answered",
			first: func(t *testing.T, e *env, name string, data []byte, cond PutCondition) error {
				land(t, e, name, data, cond)
				return lost
			},
			get:         func(*env) error { return lost },
			wantCancel:  1,
			wantTries:   2,
			wantMaxGets: auctionWriteRepeats + 1, // confirm reads + abandon read after cancel answered "canceled"
		},
		{
			name: "the job is stored as registering under a later write",
			first: func(t *testing.T, e *env, name string, data []byte, cond PutCondition) error {
				land(t, e, name, []byte(strings.Replace(string(data), `"`+auctionStateRegistered+`"`, `"`+auctionStateRegistering+`"`, 1)), cond)
				return lost
			},
			wantCancel: 1,
			wantTries:  3, // initial + confirm repeat + abandon registering rewrite after cancel answered "canceled"
		},
		{
			name: "the job is gone",
			first: func(t *testing.T, e *env, name string, _ []byte, _ PutCondition) error {
				if err := e.base.Delete(context.Background(), name, 0); err != nil {
					t.Error(err)
				}
				return lost
			},
			wantCancel: 1,
			wantTries:  2,
		},
		{
			name: "the caller has gone",
			first: func(_ *testing.T, e *env, _ string, _ []byte, _ PutCondition) error {
				e.cancel()
				return context.Canceled
			},
			wantCancel: 1,
			wantTries:  2, // initial + abandon registering rewrite after cancel answered "canceled"
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			recording := newRecordingObjectStore(nil)
			e := &env{base: recording, cancel: cancel}
			tries := 0
			var reading ObjectStore = &getHookObjectStore{ObjectStore: recording, onGet: func(ctx context.Context, name string) (StoredObject, error) {
				if strings.HasPrefix(name, auctionActivePrefix) {
					e.gets++
					if tc.get != nil {
						if err := tc.get(e); err != nil {
							return StoredObject{}, err
						}
					}
				}
				return recording.Get(ctx, name)
			}}
			store := &hookPutObjectStore{ObjectStore: reading, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 {
					return recording.Put(ctx, name, data, cond)
				}
				tries++
				if tries == 1 {
					return StoredObject{}, tc.first(t, e, name, data, cond)
				}
				return recording.Put(ctx, name, data, cond)
			}}
			orders := &fakeAuctionOrders{}
			svc := newTestAuctionService(t, store, orders, time.Now, nil)

			batch, apiErr := svc.Create(ctx, "sk-tr-owner", validPoolCreateBody())

			id := orders.registerReqs[0].BatchID
			if tc.wantBatch {
				if apiErr != nil || batch == nil || batch.ID != id || batch.Status != StatusInProgress {
					t.Fatalf("Create = (%#v, %#v), want the batch %s", batch, apiErr, id)
				}
			} else if batch != nil || apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || !strings.Contains(apiErr.Message, id) {
				t.Fatalf("Create = (%#v, %#v), want a 503 that names the batch %s", batch, apiErr, id)
			}
			if len(orders.cancelReqs) != tc.wantCancel || tries != tc.wantTries {
				t.Fatalf("cancel calls = %d, writes of the registered job = %d, want %d and %d", len(orders.cancelReqs), tries, tc.wantCancel, tc.wantTries)
			}
			maxGets := tc.wantMaxGets
			if maxGets == 0 {
				maxGets = auctionWriteRepeats
			}
			if e.gets > maxGets {
				t.Fatalf("reads of the job = %d, want at most %d", e.gets, maxGets)
			}
		})
	}

	t.Run("open batch write landed with answer lost confirms registered_open", func(t *testing.T) {
		t.Parallel()
		recording := newRecordingObjectStore(nil)
		tries := 0
		store := &hookPutObjectStore{ObjectStore: recording, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
			if cond.Generation == 0 {
				return recording.Put(ctx, name, data, cond)
			}
			tries++
			if tries == 1 {
				if _, err := recording.Put(context.Background(), name, data, cond); err != nil {
					t.Errorf("seeding registered_open job: %v", err)
				}
				return StoredObject{}, lost
			}
			return recording.Put(ctx, name, data, cond)
		}}
		orders := &fakeAuctionOrders{}
		svc := newTestAuctionService(t, store, orders, time.Now, nil)
		openBody := []byte(`{"endpoint":"/v1/chat/completions","model":"professional","pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"open"},"requests":[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}}]}`)

		batch, apiErr := svc.Create(t.Context(), "sk-tr-owner", openBody)
		if apiErr != nil || batch == nil || batch.Status != StatusInProgress {
			t.Fatalf("Create open = (%#v, %#v), want confirmed in_progress batch", batch, apiErr)
		}
		if len(orders.cancelReqs) != 0 || tries != 2 {
			t.Fatalf("cancel calls = %d, tries = %d, want 0 and 2", len(orders.cancelReqs), tries)
		}
		aj, err := decodeAuctionJob(recording.snapshotObjects()[auctionActiveJobName(batch.ID)])
		if err != nil || aj.State != auctionStateRegisteredOpen {
			t.Fatalf("stored open job = (%#v, %v), want state %q", aj, err, auctionStateRegisteredOpen)
		}
	})
}

// A caller that goes away while creation finds out whether its batch is
// registered does not end that.
func TestAuctionCreateConfirmsApartFromTheRequestsContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := newRecordingObjectStore(nil)
	tries := 0
	failing := &hookPutObjectStore{ObjectStore: store, onPut: func(putCtx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
		if cond.Generation == 0 {
			return store.Put(putCtx, name, data, cond)
		}
		tries++
		if tries == 2 {
			cancel()
		}
		if tries < 1+auctionWriteRepeats {
			return StoredObject{}, errors.New("no answer")
		}
		if err := putCtx.Err(); err != nil {
			return StoredObject{}, err
		}
		return store.Put(putCtx, name, data, cond)
	}}
	orders := &fakeAuctionOrders{}
	svc := newTestAuctionService(t, failing, orders, time.Now, nil)

	batch, apiErr := svc.Create(ctx, "sk-tr-owner", validPoolCreateBody())
	if apiErr != nil || batch == nil || len(orders.cancelReqs) != 0 || tries != 1+auctionWriteRepeats {
		t.Fatalf("Create = (%#v, %#v) after %d write(s) with %d cancel call(s), want the batch by the last write", batch, apiErr, tries, len(orders.cancelReqs))
	}
}

// A finished grant whose settlement is not answered for longer than a lease
// keeps its lease and is paid once settlements are answered again.
func TestAuctionClosingGrantIsRenewedUntilItsSettlementIsAnswered(t *testing.T) {
	t.Parallel()
	const passes = 25 // of 30 seconds each, longer than a 600-second lease
	for _, tc := range []struct {
		name string
		// renew, when set, answers the renewal of that number (from 1).
		renew func(n int) error
		// settle, when set, is run in place of each settlement that is not answered.
		settle      func()
		wantCost    int64
		wantRefused int
	}{
		{
			name: "both panic",
			renew: func(n int) error {
				if n%5 != 0 {
					panic("a defect")
				}
				return nil
			},
			settle:   func() { panic("a defect") },
			wantCost: 4500,
		},
		{name: "renewals work", wantCost: 4500},
		{
			name: "some renewals fail",
			renew: func(n int) error {
				if n%5 != 0 {
					return &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable}
				}
				return nil
			},
			wantCost: 4500,
		},
		{
			name:        "no renewal works",
			renew:       func(int) error { return errors.New("connection refused") },
			wantCost:    0,
			wantRefused: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			order := trustedrouter.AuctionReadyOrder{BatchID: created.ID, OrderID: created.Pool.OrderID}
			grant := routableClaimedGrant("grant_waiting", order.OrderID, 2)
			h.grants.claimFn = claimOnceFn(grant, nil)
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(g.Model)
			}
			leaseEnd := h.clock.Now().Add(defaultAuctionGrantLeaseSeconds * time.Second)
			renewals := 0
			h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				renewals++
				if want := (trustedrouter.AuctionGrantRenewRequest{GrantID: grant.GrantID, GatewayID: auctionGatewayID(created.ID), LeaseSeconds: defaultAuctionGrantLeaseSeconds}); req != want {
					t.Errorf("renewal = %#v, want %#v", req, want)
				}
				if tc.renew != nil {
					if err := tc.renew(renewals); err != nil {
						return nil, err
					}
				}
				if !h.clock.Now().Before(leaseEnd) {
					return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusUnprocessableEntity, Type: "grant_not_claimed"}
				}
				leaseEnd = h.clock.Now().Add(time.Duration(req.LeaseSeconds) * time.Second)
				return &trustedrouter.AuctionGrantRenewResult{LeaseExpiresAt: leaseEnd.Format(time.RFC3339)}, nil
			}
			answered := false
			h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				if !h.clock.Now().Before(leaseEnd) {
					return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusConflict, Type: "grant_expired"}
				}
				if !answered {
					if tc.settle != nil {
						tc.settle()
					}
					return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable}
				}
				return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 4500}, nil
			}

			h.service.processAuctionReadyOrder(t.Context(), order)
			for range passes {
				h.clock.Advance(defaultAuctionRetryDelay)
				h.service.processAuctionReadyOrder(t.Context(), order)
			}
			if tc.wantRefused == 0 {
				if renewals != passes+1 || len(h.grants.settleReqs) != passes+1 {
					t.Fatalf("renewals = %d after %d settle requests, want one for each of %d", renewals, len(h.grants.settleReqs), passes+1)
				}
				if state := auctionGrantState(t, h, created.ID, grant.GrantID); state != auctionGrantStateClosing {
					t.Fatalf("grant state while waiting = %q, want closing", state)
				}
			}
			answered = true
			h.clock.Advance(defaultAuctionRetryDelay)
			h.service.processAuctionReadyOrder(t.Context(), order)

			if state := auctionGrantState(t, h, created.ID, grant.GrantID); state != auctionGrantStateDone {
				t.Fatalf("grant state = %q, want %q", state, auctionGrantStateDone)
			}
			aj := readAuctionJob(t, h, created.ID)
			if aj.GrantCostMicrodollars != tc.wantCost || countLogLines(h, "batch.auction_settle_refused ") != tc.wantRefused {
				t.Fatalf("grant cost = %d refused logs = %d, want %d and %d",
					aj.GrantCostMicrodollars, countLogLines(h, "batch.auction_settle_refused "), tc.wantCost, tc.wantRefused)
			}
			for _, req := range h.grants.settleReqs {
				if req != h.grants.settleReqs[0] || req.DeliveredQuantity != 2 {
					t.Fatalf("settle requests = %#v, want the same one with both requests each time", h.grants.settleReqs)
				}
			}
			if len(h.grantExec.calls) != 2 {
				t.Fatalf("requests run = %d, want each once", len(h.grantExec.calls))
			}
		})
	}
}

// A renewal that is refused does not end a grant that waits for its
// settlement: the settlement may have been made with its answer lost, and the
// next attempt brings that answer back.
func TestAuctionClosingGrantWhoseRenewalIsRefusedIsStillSettled(t *testing.T) {
	t.Parallel()
	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, validPoolCreateBody())
	order := trustedrouter.AuctionReadyOrder{BatchID: created.ID, OrderID: created.Pool.OrderID}
	h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_settled_unheard", order.OrderID, 2), nil)
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return deliveredOutcome(g.Model)
	}
	settled := false
	h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		if !settled {
			settled = true
			return nil, errors.New("connection reset by peer")
		}
		return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 4500}, nil
	}
	h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		return nil, &trustedrouter.ControlPlaneError{StatusCode: http.StatusUnprocessableEntity, Type: "grant_not_claimed"}
	}

	h.service.processAuctionReadyOrder(t.Context(), order)
	if len(h.grants.renewReqs) != 1 {
		t.Fatalf("control: renewals = %d, want the one that is refused", len(h.grants.renewReqs))
	}
	h.clock.Advance(defaultAuctionRetryDelay)
	h.service.processAuctionReadyOrder(t.Context(), order)

	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted || got.Usage == nil || got.Usage.Cost != 0.0045 {
		t.Fatalf("batch = %#v err = %#v, want it completed with the charge of the settled grant", got, apiErr)
	}
}

// A result's write that storage did not answer is made again, so that the
// grant is settled with the result, wherever the first write got to.
func TestAuctionResultWriteThatIsNotAnsweredIsMadeAgain(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"lands at once", "lands after the grant is settled", "never lands"} {
		t.Run("the first write "+when, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(o *Options, _ *AuctionOptions) { o.Concurrency = 1 })
			created := h.createPoolBatch(t, validPoolCreateBody())
			order := trustedrouter.AuctionReadyOrder{BatchID: created.ID, OrderID: created.Pool.OrderID}
			grant := routableClaimedGrant("grant_write", order.OrderID, 2)
			h.grants.claimFn = claimOnceFn(grant, nil)
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(g.Model)
			}
			base := h.service.store
			tries := 0
			late := func() {}
			item0Prefix := fmt.Sprintf("%s%s/items/%08d.", auctionArtifactPrefix, created.ID, 0)
			h.service.store = &hookPutObjectStore{ObjectStore: base, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if !strings.HasPrefix(name, item0Prefix) {
					return base.Put(ctx, name, data, cond)
				}
				tries++
				if tries > 1 {
					if _, limited := ctx.Deadline(); !limited {
						t.Error("a repeated write has no time limit")
					}
					return base.Put(ctx, name, data, cond)
				}
				saved := append([]byte(nil), data...)
				switch when {
				case "lands at once":
					if _, err := base.Put(ctx, name, saved, cond); err != nil {
						t.Error(err)
					}
				case "lands after the grant is settled":
					late = func() {
						if _, err := base.Put(context.Background(), name, saved, cond); !errors.Is(err, ErrPrecondition) {
							t.Errorf("the late write = %v, want it refused", err)
						}
					}
				}
				return StoredObject{}, errors.New("connection reset by peer")
			}}

			h.service.processAuctionReadyOrder(t.Context(), order)
			late()

			if tries != 2 || len(h.grantExec.calls) != 2 {
				t.Fatalf("writes of the result = %d, requests run = %d, want 2 and 2", tries, len(h.grantExec.calls))
			}
			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
				t.Fatalf("settlements = %#v, want one with both requests", h.grants.settleReqs)
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
				t.Fatalf("batch = %#v err = %#v, want it completed with both results", got, apiErr)
			}
		})
	}
}

// A result's write is made again a set number of times, and not once the
// job's lease has ended.
func TestAuctionResultWriteIsMadeAgainASetNumberOfTimes(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		endsAfter int
		want      int
	}{
		{"no try is answered", 0, 1 + auctionWriteRepeats},
		{"the lease ends during the first try", 1, 1},
		{"the lease ends during the second try", 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			tries := 0
			h.service.store = &hookPutObjectStore{ObjectStore: h.service.store, onPut: func(context.Context, string, []byte, PutCondition) (StoredObject, error) {
				tries++
				if tries == tc.endsAfter {
					cancel()
				}
				return StoredObject{}, errors.New("no answer")
			}}

			state, err := h.service.storeAuctionItemCheckpoint(ctx, created.ID, 0, "1-1", Result{}, "grant_write", auctionCappedTokens{})
			if err == nil || !errors.Is(err, errAuctionResultWrite) || state.finished || tries != tc.want {
				t.Fatalf("after %d tries: finished = %t err = %v, want %d tries and unanswered result write error", tries, state.finished, err, tc.want)
			}
		})
	}
}
