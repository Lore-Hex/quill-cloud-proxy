package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func TestAuctionInstantAbandonOnUnansweredCreate(t *testing.T) {
	t.Parallel()

	expiredRegister := func(h *workerHarness) func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		return func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "expired",
				CeilingPrice:     4200,
				HoldMicrodollars: 0,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
	}
	expiredStatus := func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return &trustedrouter.AuctionOrderStatusResult{
			OrderID:        req.OrderID,
			Status:         "expired",
			Quantity:       2,
			FilledQuantity: 0,
			OpenQuantity:   2,
		}, nil
	}

	assertAbandoned := func(t *testing.T, h *workerHarness, batchID, orderID, wantWindow string) {
		t.Helper()
		objs := h.store.snapshotObjects()
		if _, active := objs[auctionActiveJobName(batchID)]; active {
			t.Fatalf("abandoned active job still present: %s", auctionActiveJobName(batchID))
		}
		if _, term := objs[auctionTerminalJobName(batchID)]; !term {
			t.Fatalf("abandoned terminal job missing: %s", auctionTerminalJobName(batchID))
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", batchID)
		if getErr != nil {
			t.Fatalf("PrepareGet after abandon: %#v", getErr)
		}
		wantCounts := RequestCounts{Total: 2, Completed: 0, Failed: 0}
		if got.Status != StatusExpired || got.FinalizedAt == nil || got.RequestCounts != wantCounts ||
			got.Usage != nil || len(got.Results) != 0 || got.CompletionWindow != wantWindow ||
			got.Pool == nil || got.Pool.FinishWithin != wantWindow {
			t.Fatalf("GET after abandon = %#v", got)
		}
		errMap, ok := got.Error.(map[string]any)
		if !ok || errMap["code"] != auctionAbandonReasonCreateUnanswered || errMap["type"] != "server_error" {
			t.Fatalf("GET error = %#v, want code=%q type=server_error", got.Error, auctionAbandonReasonCreateUnanswered)
		}

		// Later scan and ready tick must run nothing, claim nothing, settle nothing.
		h.grants.readyFn = readyOrderFn(orderID, batchID, nil)
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()
		runAuctionTickAndWait(t.Context(), h.service)
		if len(h.grants.claimReqs) != 0 || len(h.grants.settleReqs) != 0 || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
			t.Fatalf("post-abandon work ran: claims=%d settles=%d grantExec=%d spot=%d",
				len(h.grants.claimReqs), len(h.grants.settleReqs), len(h.grantExec.calls), len(h.ordExec.calls))
		}
	}

	t.Run("write_lands_confirm_reads_fail", func(t *testing.T) {
		t.Parallel()
		recording := newRecordingObjectStore(nil)
		var regPuts, activeGets atomic.Int32
		var orderMu sync.Mutex
		var events []string

		reading := &getHookObjectStore{
			ObjectStore: recording,
			onGet: func(ctx context.Context, name string) (StoredObject, error) {
				if strings.HasPrefix(name, auctionActivePrefix) {
					n := activeGets.Add(1)
					if n <= auctionWriteRepeats {
						return StoredObject{}, errors.New("confirm read timeout")
					}
					orderMu.Lock()
					events = append(events, "abandon.get")
					orderMu.Unlock()
				}
				return recording.Get(ctx, name)
			},
		}
		store := &hookPutObjectStore{
			ObjectStore: reading,
			onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
					return recording.Put(ctx, name, data, cond)
				}
				if regPuts.Add(1) == 1 {
					// Registered write lands, but its answer is lost.
					if _, err := recording.Put(context.Background(), name, data, cond); err != nil {
						t.Errorf("seed registered write: %v", err)
					}
					return StoredObject{}, errors.New("connection reset after write")
				}
				orderMu.Lock()
				events = append(events, "put")
				orderMu.Unlock()
				return recording.Put(ctx, name, data, cond)
			},
		}

		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Store = store
		})
		h.store = recording
		h.orders.registerFn = expiredRegister(h)
		h.orders.statusFn = expiredStatus
		h.orders.cancelFn = func(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
			orderMu.Lock()
			events = append(events, "orders.cancel")
			orderMu.Unlock()
			return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "expired"}, nil
		}

		created, apiErr := h.service.Create(t.Context(), "sk-tr-owner", instantPoolCreateBody("spot", "", 2))
		if created != nil || apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "pool_unavailable" {
			t.Fatalf("Create = (%#v, %#v), want 503 pool_unavailable", created, apiErr)
		}
		if len(h.orders.registerReqs) != 1 || len(h.orders.cancelReqs) != 1 {
			t.Fatalf("register=%d cancel=%d, want 1/1", len(h.orders.registerReqs), len(h.orders.cancelReqs))
		}
		batchID := h.orders.registerReqs[0].BatchID
		orderID := h.orders.registerReqs[0].OrderID
		if !strings.Contains(apiErr.Message, batchID) {
			t.Fatalf("503 message %q does not name batch %s", apiErr.Message, batchID)
		}
		// Abandon must run after orders/cancel.
		orderMu.Lock()
		evCopy := append([]string(nil), events...)
		orderMu.Unlock()
		cancelIdx, abandonIdx := -1, -1
		for i, ev := range evCopy {
			if ev == "orders.cancel" && cancelIdx == -1 {
				cancelIdx = i
			}
			if ev == "abandon.get" && abandonIdx == -1 {
				abandonIdx = i
			}
		}
		if cancelIdx < 0 || abandonIdx < 0 || abandonIdx < cancelIdx {
			t.Fatalf("event order = %v, want abandon.get after orders.cancel", evCopy)
		}
		if countLogLines(h, "batch.auction_instant_abandon_failed ") != 0 {
			t.Fatalf("unexpected abandon_failed log: %v", h.logLines())
		}

		// Use the real recording store for post-abandon scan/ready/GET checks.
		h.service.store = recording
		assertAbandoned(t, h, batchID, orderID, "instant")
	})

	t.Run("write_lands_caller_gone", func(t *testing.T) {
		t.Parallel()
		ctx, cancelReq := context.WithCancel(t.Context())
		defer cancelReq()

		recording := newRecordingObjectStore(nil)
		ctxStore := &contextAwareStore{recordingObjectStore: recording}
		var abandonGetHadDeadline atomic.Bool
		var abandonPutHadDeadline atomic.Bool
		var regPuts atomic.Int32

		reading := &getHookObjectStore{
			ObjectStore: ctxStore,
			onGet: func(getCtx context.Context, name string) (StoredObject, error) {
				if strings.HasPrefix(name, auctionActivePrefix) {
					if _, ok := getCtx.Deadline(); ok {
						abandonGetHadDeadline.Store(true)
					}
				}
				return ctxStore.Get(getCtx, name)
			},
		}
		store := &hookPutObjectStore{
			ObjectStore: reading,
			onPut: func(putCtx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
					return ctxStore.Put(putCtx, name, data, cond)
				}
				if regPuts.Add(1) == 1 {
					// Write lands in storage while caller cancels its request context.
					if _, err := recording.Put(context.Background(), name, data, cond); err != nil {
						t.Errorf("seed registered write: %v", err)
					}
					cancelReq()
					return StoredObject{}, context.Canceled
				}
				if _, ok := putCtx.Deadline(); ok {
					abandonPutHadDeadline.Store(true)
				}
				return ctxStore.Put(putCtx, name, data, cond)
			},
		}

		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Store = store
		})
		h.store = recording
		h.orders.registerFn = expiredRegister(h)
		h.orders.statusFn = expiredStatus
		var cancelCtxErr error
		h.orders.cancelFn = func(cancelCtx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
			cancelCtxErr = cancelCtx.Err()
			return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "expired"}, nil
		}

		created, apiErr := h.service.Create(ctx, "sk-tr-owner", instantPoolCreateBody("spot", "", 2))
		if created != nil || apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("Create = (%#v, %#v), want 503", created, apiErr)
		}
		if ctx.Err() == nil {
			t.Fatal("control: request context was not canceled")
		}
		if cancelCtxErr != nil {
			t.Fatalf("orders/cancel saw canceled context: %v", cancelCtxErr)
		}
		if !abandonGetHadDeadline.Load() || !abandonPutHadDeadline.Load() {
			t.Fatalf("abandon deadlines: get=%t put=%t, want both bounded", abandonGetHadDeadline.Load(), abandonPutHadDeadline.Load())
		}
		batchID := h.orders.registerReqs[0].BatchID
		orderID := h.orders.registerReqs[0].OrderID

		h.service.store = recording
		assertAbandoned(t, h, batchID, orderID, "instant")
	})

	for _, timing := range []string{"before_abandon_read", "between_abandon_read_and_write"} {
		t.Run("worker_takes_job_"+timing, func(t *testing.T) {
			t.Parallel()
			recording := newRecordingObjectStore(nil)
			var regPuts, activeGets atomic.Int32
			var h *workerHarness
			var workerTook atomic.Bool
			var capturedLease *auctionJobLease

			takeByWorker := func(name string) {
				if !workerTook.CompareAndSwap(false, true) {
					return
				}
				stored, err := recording.Get(context.Background(), name)
				if err != nil {
					t.Errorf("worker get: %v", err)
					return
				}
				aj, err := decodeAuctionJob(stored.Data)
				if err != nil {
					t.Errorf("worker decode: %v", err)
					return
				}
				lease, ok, err := h.service.claimAuctionJob(context.Background(), stored, aj)
				if err != nil || !ok {
					t.Errorf("worker claimAuctionJob: ok=%t err=%v", ok, err)
					return
				}
				capturedLease = lease
			}

			reading := &getHookObjectStore{
				ObjectStore: recording,
				onGet: func(getCtx context.Context, name string) (StoredObject, error) {
					if strings.HasPrefix(name, auctionActivePrefix) {
						n := activeGets.Add(1)
						if n <= auctionWriteRepeats {
							return StoredObject{}, errors.New("confirm read timeout")
						}
						if timing == "before_abandon_read" {
							takeByWorker(name)
						}
					}
					return recording.Get(getCtx, name)
				},
			}
			store := &hookPutObjectStore{
				ObjectStore: reading,
				onPut: func(putCtx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
					if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
						return recording.Put(putCtx, name, data, cond)
					}
					n := regPuts.Add(1)
					if n == 1 {
						if _, err := recording.Put(context.Background(), name, data, cond); err != nil {
							t.Errorf("seed registered write: %v", err)
						}
						return StoredObject{}, errors.New("connection reset after write")
					}
					if n == 2 {
						// repeatAuctionWrite inside confirmAuctionRegistered -> ErrPrecondition.
						return recording.Put(putCtx, name, data, cond)
					}
					if timing == "between_abandon_read_and_write" {
						// Worker takes the job between abandon's Get and abandon's conditional Put.
						takeByWorker(name)
					}
					return recording.Put(putCtx, name, data, cond)
				},
			}

			h = newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
				opts.Store = store
			})
			h.store = recording
			h.orders.registerFn = expiredRegister(h)
			h.orders.statusFn = expiredStatus

			created, apiErr := h.service.Create(t.Context(), "sk-tr-owner", instantPoolCreateBody("spot", "", 2))
			if created != nil || apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
				t.Fatalf("Create = (%#v, %#v), want 503", created, apiErr)
			}
			if !workerTook.Load() || capturedLease == nil {
				t.Fatal("control: worker did not take job")
			}
			if countLogLines(h, "batch.auction_instant_abandon_failed ") != 0 {
				t.Fatalf("worker takeover logged abandon_failed: %v", h.logLines())
			}

			batchID := h.orders.registerReqs[0].BatchID
			activeObj, err := recording.Get(t.Context(), auctionActiveJobName(batchID))
			if err != nil {
				t.Fatalf("active job missing after worker won race: %v", err)
			}
			aj, err := decodeAuctionJob(activeObj.Data)
			if err != nil || aj.terminal() || aj.LeaseOwner != "pool-worker-1" {
				t.Fatalf("active job = %#v err=%v, want non-terminal held by worker", aj, err)
			}

			// Release the synthetic lease cleanly and let the real scan run the job as today.
			h.service.store = recording
			if err := capturedLease.releaseAt(t.Context(), 0); err != nil {
				t.Fatalf("release synthetic lease: %v", err)
			}
			h.service.runAuctionScan(t.Context())
			h.service.waitAuctionWorkerIdle()

			if len(h.ordExec.calls) != 2 {
				t.Fatalf("spot calls = %d, want 2 (job runs as today)", len(h.ordExec.calls))
			}
			got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", batchID)
			if getErr != nil || got.Status != StatusCompleted || got.RequestCounts.Completed != 2 {
				t.Fatalf("GET after worker won race = (%#v, %#v)", got, getErr)
			}
		})
	}

	t.Run("storage_fails_for_abandon_read", func(t *testing.T) {
		t.Parallel()
		recording := newRecordingObjectStore(nil)
		var regPuts atomic.Int32
		const secretErr = "secret-backend-read-detail-do-not-log"

		reading := &getHookObjectStore{
			ObjectStore: recording,
			onGet: func(getCtx context.Context, name string) (StoredObject, error) {
				if strings.HasPrefix(name, auctionActivePrefix) {
					return StoredObject{}, errors.New(secretErr)
				}
				return recording.Get(getCtx, name)
			},
		}
		store := &hookPutObjectStore{
			ObjectStore: reading,
			onPut: func(putCtx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
					return recording.Put(putCtx, name, data, cond)
				}
				if regPuts.Add(1) == 1 {
					if _, err := recording.Put(context.Background(), name, data, cond); err != nil {
						t.Errorf("seed registered write: %v", err)
					}
					return StoredObject{}, errors.New("connection reset")
				}
				return recording.Put(putCtx, name, data, cond)
			},
		}

		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Store = store
		})
		h.orders.registerFn = expiredRegister(h)

		created, apiErr := h.service.Create(t.Context(), "sk-tr-owner", instantPoolCreateBody("spot", "", 2))
		if created != nil || apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("Create = (%#v, %#v), want 503", created, apiErr)
		}
		batchID := h.orders.registerReqs[0].BatchID
		orderID := h.orders.registerReqs[0].OrderID
		wantPrefix := fmt.Sprintf("batch.auction_instant_abandon_failed batch=%q order=%q", batchID, orderID)
		if got := countLogLines(h, wantPrefix); got != 1 {
			t.Fatalf("abandon_failed log lines = %d, want 1 with prefix %q; logs = %v", got, wantPrefix, h.logLines())
		}
		for _, line := range h.logLines() {
			if strings.Contains(line, secretErr) {
				t.Fatalf("log leaked raw error text: %q", line)
			}
		}
	})

	t.Run("storage_fails_for_abandon_write", func(t *testing.T) {
		t.Parallel()
		recording := newRecordingObjectStore(nil)
		var regPuts, activeGets atomic.Int32
		const secretErr = "secret-backend-write-detail-do-not-log"

		reading := &getHookObjectStore{
			ObjectStore: recording,
			onGet: func(getCtx context.Context, name string) (StoredObject, error) {
				if strings.HasPrefix(name, auctionActivePrefix) && activeGets.Add(1) <= auctionWriteRepeats {
					return StoredObject{}, errors.New("confirm read failed")
				}
				return recording.Get(getCtx, name)
			},
		}
		store := &hookPutObjectStore{
			ObjectStore: reading,
			onPut: func(putCtx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
					return recording.Put(putCtx, name, data, cond)
				}
				n := regPuts.Add(1)
				if n == 1 {
					if _, err := recording.Put(context.Background(), name, data, cond); err != nil {
						t.Errorf("seed registered write: %v", err)
					}
					return StoredObject{}, errors.New("connection reset")
				}
				if n == 2 {
					return recording.Put(putCtx, name, data, cond)
				}
				return StoredObject{}, errors.New(secretErr)
			},
		}

		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Store = store
		})
		h.orders.registerFn = expiredRegister(h)

		created, apiErr := h.service.Create(t.Context(), "sk-tr-owner", instantPoolCreateBody("spot", "", 2))
		if created != nil || apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("Create = (%#v, %#v), want 503", created, apiErr)
		}
		batchID := h.orders.registerReqs[0].BatchID
		orderID := h.orders.registerReqs[0].OrderID
		wantPrefix := fmt.Sprintf("batch.auction_instant_abandon_failed batch=%q order=%q", batchID, orderID)
		if got := countLogLines(h, wantPrefix); got != 1 {
			t.Fatalf("abandon_failed log lines = %d, want 1 with prefix %q; logs = %v", got, wantPrefix, h.logLines())
		}
		for _, line := range h.logLines() {
			if strings.Contains(line, secretErr) {
				t.Fatalf("log leaked raw error text: %q", line)
			}
		}
	})

	t.Run("still_registering_instant_job_is_swept_when_order_reads_expired", func(t *testing.T) {
		t.Parallel()
		recording := newRecordingObjectStore(nil)
		store := &hookPutObjectStore{
			ObjectStore: recording,
			onPut: func(putCtx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
					return recording.Put(putCtx, name, data, cond)
				}
				// Registered write never lands.
				return StoredObject{}, errors.New("storage down")
			},
		}

		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Store = store
		})
		h.store = recording
		h.orders.registerFn = expiredRegister(h)
		h.orders.statusFn = expiredStatus
		h.orders.cancelFn = func(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
			return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "expired"}, nil
		}

		created, apiErr := h.service.Create(t.Context(), "sk-tr-owner", instantPoolCreateBody("spot", "", 2))
		if created != nil || apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("Create = (%#v, %#v), want 503", created, apiErr)
		}
		if countLogLines(h, "batch.auction_instant_abandon_failed ") != 0 || countLogLines(h, "batch.auction_abandoned ") != 0 {
			t.Fatalf("abandon acted on registering job: %v", h.logLines())
		}
		batchID := h.orders.registerReqs[0].BatchID
		orderID := h.orders.registerReqs[0].OrderID

		// Job remains in state "registering".
		h.service.store = recording
		aj := readActiveAuctionJob(t, h, batchID)
		if aj.State != auctionStateRegistering || !aj.Instant {
			t.Fatalf("stored job = %#v, want registering instant", aj)
		}

		// Before sweep grace, scan and ready tick run nothing.
		h.grants.readyFn = readyOrderFn(orderID, batchID, nil)
		runAuctionTickAndWait(t.Context(), h.service)
		if len(h.grants.claimReqs) != 0 || len(h.ordExec.calls) != 0 {
			t.Fatalf("registering instant job ran work: claims=%d spot=%d", len(h.grants.claimReqs), len(h.ordExec.calls))
		}

		// After sweep grace, scan sweeps the registering instant job: cancels, reads "expired", deletes both objects.
		h.clock.Advance(defaultAuctionSweepGrace + time.Second)
		h.service.auctionWorker.lastScan = time.Time{}
		runAuctionTickAndWait(t.Context(), h.service)

		if objs := recording.snapshotObjects(); len(objs) != 0 {
			t.Fatalf("objects left after sweep of registering instant job: %v", objectNames(objs))
		}
		wantEnded := fmt.Sprintf("batch.auction_registering_ended id=%q order_id=%q reason=%q", batchID, orderID, "order_expired")
		if got := countLogLines(h, wantEnded); got != 1 {
			t.Fatalf("expected log %q, got %v", wantEnded, h.logLines())
		}
		if len(h.grants.claimReqs) != 0 || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
			t.Fatalf("swept registering instant job ran work: claims=%d grant=%d spot=%d",
				len(h.grants.claimReqs), len(h.grantExec.calls), len(h.ordExec.calls))
		}
	})

	t.Run("absent_job_does_nothing", func(t *testing.T) {
		t.Parallel()
		ctx, cancelReq := context.WithCancel(t.Context())
		defer cancelReq()
		recording := newRecordingObjectStore(nil)
		var regPuts atomic.Int32
		store := &hookPutObjectStore{
			ObjectStore: recording,
			onPut: func(putCtx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
					return recording.Put(putCtx, name, data, cond)
				}
				if regPuts.Add(1) == 1 {
					_ = recording.Delete(context.Background(), name, 0)
					cancelReq()
					return StoredObject{}, context.Canceled
				}
				return recording.Put(putCtx, name, data, cond)
			},
		}
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Store = store
		})
		h.orders.registerFn = expiredRegister(h)

		created, apiErr := h.service.Create(ctx, "sk-tr-owner", instantPoolCreateBody("spot", "", 2))
		if created != nil || apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("Create = (%#v, %#v), want 503", created, apiErr)
		}
		if countLogLines(h, "batch.auction_instant_abandon_failed ") != 0 || countLogLines(h, "batch.auction_abandoned ") != 0 {
			t.Fatalf("absent job logged abandon: %v", h.logLines())
		}
	})

	t.Run("non_instant_filled_also_abandoned_on_unanswered_create", func(t *testing.T) {
		t.Parallel()
		recording := newRecordingObjectStore(nil)
		var regPuts, activeGets atomic.Int32
		reading := &getHookObjectStore{
			ObjectStore: recording,
			onGet: func(getCtx context.Context, name string) (StoredObject, error) {
				if strings.HasPrefix(name, auctionActivePrefix) && activeGets.Add(1) <= auctionWriteRepeats {
					return StoredObject{}, errors.New("confirm read timeout")
				}
				return recording.Get(getCtx, name)
			},
		}
		store := &hookPutObjectStore{
			ObjectStore: reading,
			onPut: func(putCtx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
					return recording.Put(putCtx, name, data, cond)
				}
				if regPuts.Add(1) == 1 {
					if _, err := recording.Put(context.Background(), name, data, cond); err != nil {
						t.Errorf("seed registered write: %v", err)
					}
					return StoredObject{}, errors.New("connection reset after write")
				}
				return recording.Put(putCtx, name, data, cond)
			},
		}
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Store = store
		})
		h.store = recording
		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "filled",
				CeilingPrice:     4200,
				HoldMicrodollars: 20000,
				ExpiresAt:        h.clock.Now().Add(4 * time.Hour).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}

		created, apiErr := h.service.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
		if created != nil || apiErr == nil || apiErr.Status != http.StatusServiceUnavailable {
			t.Fatalf("Create = (%#v, %#v), want 503", created, apiErr)
		}
		batchID := h.orders.registerReqs[0].BatchID
		orderID := h.orders.registerReqs[0].OrderID

		h.service.store = recording
		assertAbandoned(t, h, batchID, orderID, "4h")
	})
}

func TestAuctionInstantFallbackToOrdinaryHandling(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		registerStatus string
		pollStatus     string
		onDeadline     string
		wantFinal      string
		wantSpotCalls  int
		wantCompleted  int
		wantResults    int
	}{
		{"new_spot", "new", "", "spot", StatusCompleted, 1, 2, 2},
		{"new_cancel", "new", "", "cancel", StatusExpired, 0, 1, 1},
		{"pending_new_then_new_spot", "pending_new", "new", "spot", StatusCompleted, 1, 2, 2},
		{"pending_new_then_partially_filled_cancel", "pending_new", "partially_filled", "cancel", StatusExpired, 0, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			startParkedAuctionWorker(t, h)

			var orderStatus atomic.Value
			if tc.pollStatus != "" {
				orderStatus.Store(tc.pollStatus)
			} else {
				orderStatus.Store(tc.registerStatus)
			}
			var filled atomic.Int32
			var openQty atomic.Int32
			openQty.Store(2)

			h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{
					OrderID:          req.OrderID,
					Status:           tc.registerStatus,
					CeilingPrice:     4200,
					HoldMicrodollars: 20000,
					ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
					Created:          true,
					WorkspaceID:      "ws_buyer_1",
				}, nil
			}
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{
					OrderID:          req.OrderID,
					Status:           orderStatus.Load().(string),
					Quantity:         2,
					FilledQuantity:   int(filled.Load()),
					OpenQuantity:     int(openQty.Load()),
					HoldMicrodollars: 20000,
					ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
					WorkspaceID:      "ws_buyer_1",
				}, nil
			}

			created := h.createPoolBatch(t, instantPoolCreateBody(tc.onDeadline, "", 2))
			h.service.waitAuctionWorkerIdle()

			// Immediate pass saw the order open: recorded fallback, claimed nothing, ran nothing.
			if len(h.grants.claimReqs) != 0 || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
				t.Fatalf("after immediate pass: claims=%d grant=%d spot=%d, want 0/0/0",
					len(h.grants.claimReqs), len(h.grantExec.calls), len(h.ordExec.calls))
			}
			rawJob := h.store.snapshotObjects()[auctionActiveJobName(created.ID)]
			var rawMap map[string]any
			if err := json.Unmarshal(rawJob, &rawMap); err != nil {
				t.Fatal(err)
			}
			if rawMap["instant"] != true || rawMap["instant_fallback"] != true || rawMap["finish_within"] != "60s" {
				t.Fatalf("stored fallen-back job JSON = %s", rawJob)
			}
			aj := readActiveAuctionJob(t, h, created.ID)
			if !aj.Instant || !aj.InstantFallback || aj.NextAttemptAt != 0 || aj.LeaseOwner != "" {
				t.Fatalf("fallen-back job = %#v", aj)
			}
			// Buyer still sees "instant" on GET while active.
			activeGet, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if getErr != nil || activeGet.CompletionWindow != "instant" || activeGet.Pool == nil || activeGet.Pool.FinishWithin != "instant" {
				t.Fatalf("active GET = (%#v, %#v), want instant", activeGet, getErr)
			}

			// Next ready tick BEFORE ExpiresAt claims and runs a grant on offer.
			h.clock.Advance(15 * time.Second)
			if h.clock.Now().Unix() >= aj.ExpiresAt {
				t.Fatal("test setup error: clock already at ExpiresAt")
			}
			var claims atomic.Int32
			h.grants.readyFn = readyOrderFn(created.Pool.OrderID, created.ID, nil)
			h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if claims.Add(1) > 1 {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{
						{
							GrantID:  "grant_fallback_1",
							OrderID:  req.OrderID,
							Quantity: 1,
							Price:    2500,
							Model:    "moonshotai/kimi-k3",
							Provider: "chutes",
						},
					},
				}, nil
			}
			h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				filled.Store(int32(req.DeliveredQuantity))
				openQty.Store(int32(2 - req.DeliveredQuantity))
				return &trustedrouter.AuctionGrantSettleResult{
					GrantID:             req.GrantID,
					Status:              "settled",
					ChargedMicrodollars: 2000,
				}, nil
			}

			// Suppress scan so only the ready tick runs.
			h.service.auctionWorker.lastScan = h.clock.Now()
			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.grantExec.calls) != 1 || len(h.grants.settleReqs) != 1 || len(h.ordExec.calls) != 0 {
				t.Fatalf("after ready tick before ExpiresAt: grantExec=%d settles=%d spot=%d, want 1/1/0",
					len(h.grantExec.calls), len(h.grants.settleReqs), len(h.ordExec.calls))
			}

			// At ExpiresAt, order ends and deadline pass finishes the remaining item per on_deadline.
			orderStatus.Store("expired")
			h.clock.Advance(45 * time.Second)
			h.service.runAuctionScan(t.Context())
			h.service.waitAuctionWorkerIdle()

			if len(h.ordExec.calls) != tc.wantSpotCalls {
				t.Fatalf("spot calls at ExpiresAt = %d, want %d", len(h.ordExec.calls), tc.wantSpotCalls)
			}
			got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if getErr != nil {
				t.Fatalf("final GET: %#v", getErr)
			}
			wantCounts := RequestCounts{Total: 2, Completed: tc.wantCompleted, Failed: 0}
			if got.Status != tc.wantFinal || got.RequestCounts != wantCounts || len(got.Results) != tc.wantResults ||
				got.CompletionWindow != "instant" || got.Pool == nil || got.Pool.FinishWithin != "instant" {
				t.Fatalf("final GET = %#v, want status=%q counts=%#v results=%d instant", got, tc.wantFinal, wantCounts, tc.wantResults)
			}
		})
	}

	// Guard claimAndRunAuctionGrants stopAtDeadline for a fallen-back instant job:
	// when the clock reaches ExpiresAt between claim rounds, the ready-tick claim
	// loop must stop at ExpiresAt as an ordinary 60s job does.
	t.Run("fallen_back_claim_loop_stops_at_expires_at", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		startParkedAuctionWorker(t, h)

		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "new",
				CeilingPrice:     4200,
				HoldMicrodollars: 20000,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "new",
				Quantity:       2,
				FilledQuantity: 0,
				OpenQuantity:   2,
			}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 2))
		h.service.waitAuctionWorkerIdle()
		if aj := readActiveAuctionJob(t, h, created.ID); !aj.InstantFallback {
			t.Fatalf("control: InstantFallback = false")
		}

		var claimRounds atomic.Int32
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			n := claimRounds.Add(1)
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:  fmt.Sprintf("grant_round_%d", n),
						OrderID:  req.OrderID,
						Quantity: 1,
						Price:    2500,
						Model:    "moonshotai/kimi-k3",
						Provider: "chutes",
					},
				},
			}, nil
		}
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			// Advance clock to ExpiresAt while the first round's item executes.
			h.clock.Advance(60 * time.Second)
			return deliveredOutcome(g.Model)
		}

		h.service.processAuctionReadyOrder(t.Context(), trustedrouter.AuctionReadyOrder{
			OrderID: created.Pool.OrderID,
			BatchID: created.ID,
		})

		// Must have stopped after round 1 because clock reached ExpiresAt.
		if claimRounds.Load() != 1 || len(h.grantExec.calls) != 1 || len(h.ordExec.calls) != 0 {
			t.Fatalf("claimRounds=%d grantExec=%d spot=%d, want 1/1/0 (stopped at ExpiresAt)",
				claimRounds.Load(), len(h.grantExec.calls), len(h.ordExec.calls))
		}
	})

	// An instant job that did not fall back omits "instant_fallback" and runs unchanged.
	t.Run("non_fallback_instant_job_omits_field_and_is_unchanged", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "expired",
				CeilingPrice:     4200,
				HoldMicrodollars: 0,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		rawJob := h.store.snapshotObjects()[auctionActiveJobName(created.ID)]
		if strings.Contains(string(rawJob), `"instant_fallback"`) {
			t.Fatalf("non-fallback instant job carries instant_fallback: %s", rawJob)
		}
		// decodeAuctionJob rejects instant_fallback=true when instant=false.
		var rawMap map[string]any
		if err := json.Unmarshal(rawJob, &rawMap); err != nil {
			t.Fatal(err)
		}
		delete(rawMap, "instant")
		rawMap["instant_fallback"] = true
		badBytes, err := json.Marshal(rawMap)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeAuctionJob(badBytes); err == nil {
			t.Fatalf("decodeAuctionJob accepted instant_fallback=true without instant=true: %s", badBytes)
		}
	})

	// Shared code reading a fallen-back job with both instant fields stripped
	// (modeling what an earlier image drops on write) decodes and runs as a 60s batch.
	t.Run("fallen_back_job_without_instant_fields_runs_as_60s_batch", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		startParkedAuctionWorker(t, h)
		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "new",
				CeilingPrice:     4200,
				HoldMicrodollars: 10000,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "new",
				Quantity:       1,
				FilledQuantity: 0,
				OpenQuantity:   1,
			}, nil
		}
		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		h.service.waitAuctionWorkerIdle()

		storedObj, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}
		var rawMap map[string]any
		if err := json.Unmarshal(storedObj.Data, &rawMap); err != nil {
			t.Fatal(err)
		}
		if rawMap["instant"] != true || rawMap["instant_fallback"] != true {
			t.Fatalf("expected both instant and instant_fallback in stored job: %s", storedObj.Data)
		}
		// Shared json.Unmarshal ignores unknown fields (including a future field).
		rawMap["future_flag"] = true
		withFuture, err := json.Marshal(rawMap)
		if err != nil {
			t.Fatal(err)
		}
		if decoded, err := decodeAuctionJob(withFuture); err != nil || !decoded.Instant || !decoded.InstantFallback {
			t.Fatalf("decodeAuctionJob(with future field) = (%#v, %v)", decoded, err)
		}
		// Stripping both instant fields leaves a valid 60s job that claims grants before ExpiresAt.
		delete(rawMap, "future_flag")
		delete(rawMap, "instant")
		delete(rawMap, "instant_fallback")
		stripped, err := json.Marshal(rawMap)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(created.ID), stripped, PutCondition{Generation: storedObj.Generation}); err != nil {
			t.Fatal(err)
		}
		var claims atomic.Int32
		h.grants.readyFn = readyOrderFn(created.Pool.OrderID, created.ID, nil)
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{GrantID: "grant_stripped", OrderID: req.OrderID, Quantity: 1, Price: 2500, Model: "moonshotai/kimi-k3", Provider: "chutes"},
				},
			}, nil
		}
		h.service.auctionWorker.lastScan = h.clock.Now()
		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 || len(h.ordExec.calls) != 0 {
			t.Fatalf("stripped fallen-back job ran grant=%d spot=%d, want 1/0", len(h.grantExec.calls), len(h.ordExec.calls))
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.CompletionWindow != "60s" {
			t.Fatalf("GET after stripped completion = (%#v, %#v), want completed 60s", got, getErr)
		}
	})
}

func TestAuctionInstantExpiredMatchedDeadlinePass(t *testing.T) {
	t.Parallel()

	// (a) Register answers "expired", all work is in grants on offer (across two
	// grants): every item is delivered under its grant, nothing runs at spot,
	// and the job ends completed immediately without waiting for ExpiresAt.
	t.Run("a_all_grants_run_nothing_at_spot", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		startParkedAuctionWorker(t, h)

		var mu sync.Mutex
		filled := 0
		openQty := 0 // all 3 items are in grants on offer
		claimed := false

		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "expired",
				CeilingPrice:     4200,
				HoldMicrodollars: 30000,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			mu.Lock()
			defer mu.Unlock()
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "expired",
				Quantity:       3,
				FilledQuantity: filled,
				OpenQuantity:   openQty,
			}, nil
		}
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			mu.Lock()
			defer mu.Unlock()
			if claimed {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			claimed = true
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{GrantID: "grant_exp_a1", OrderID: req.OrderID, Quantity: 2, Price: 2000, Model: "moonshotai/kimi-k3", Provider: "chutes"},
					{GrantID: "grant_exp_a2", OrderID: req.OrderID, Quantity: 1, Price: 2000, Model: "moonshotai/kimi-k3", Provider: "chutes"},
				},
			}, nil
		}
		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			mu.Lock()
			filled += req.DeliveredQuantity
			mu.Unlock()
			return &trustedrouter.AuctionGrantSettleResult{
				GrantID:             req.GrantID,
				Status:              "settled",
				ChargedMicrodollars: int64(req.DeliveredQuantity) * 1500,
			}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 3))
		h.service.waitAuctionWorkerIdle()

		if len(h.grantExec.calls) != 3 {
			t.Fatalf("ExecuteGranted calls = %d, want 3", len(h.grantExec.calls))
		}
		if len(h.ordExec.calls) != 0 {
			t.Fatalf("spot calls = %d, want 0", len(h.ordExec.calls))
		}
		if len(h.grants.settleReqs) != 2 || h.grants.settleReqs[0].DeliveredQuantity != 2 || h.grants.settleReqs[1].DeliveredQuantity != 1 {
			t.Fatalf("settle reqs = %#v, want 2 settles (2 and 1)", h.grants.settleReqs)
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil {
			t.Fatalf("PrepareGet: %#v", getErr)
		}
		if got.Status != StatusCompleted || got.CompletionWindow != "instant" ||
			got.RequestCounts != (RequestCounts{Total: 3, Completed: 3, Failed: 0}) ||
			len(got.Results) != 3 || got.Usage == nil || got.Usage.Cost != 0.0045 {
			t.Fatalf("GET = %#v", got)
		}
	})

	// (b) Grant's provider fails for some items, on_deadline "spot": failed items
	// run at the ordinary price in the same pass, at once, with no wait for
	// ExpiresAt and no second charge for already-delivered items.
	t.Run("b_grant_provider_fails_some_items_spot_same_pass", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		startParkedAuctionWorker(t, h)

		var mu sync.Mutex
		filled := 0
		openQty := 0 // all 3 items initially under grant_exp_b
		claimed := false
		expiresAt := h.clock.Now().Add(60 * time.Second)

		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "expired",
				CeilingPrice:     4200,
				HoldMicrodollars: 30000,
				ExpiresAt:        expiresAt.Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			mu.Lock()
			defer mu.Unlock()
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "expired",
				Quantity:       3,
				FilledQuantity: filled,
				OpenQuantity:   openQty,
			}, nil
		}
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			mu.Lock()
			defer mu.Unlock()
			if claimed {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			claimed = true
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{GrantID: "grant_exp_b", OrderID: req.OrderID, Quantity: 3, Price: 2000, Model: "moonshotai/kimi-k3", Provider: "chutes"},
				},
			}, nil
		}
		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			mu.Lock()
			filled += req.DeliveredQuantity
			// Undelivered work from the grant is closed on the expired order and
			// never reopens it, so open_quantity reflects the unfilled remainder.
			openQty += 3 - req.DeliveredQuantity
			mu.Unlock()
			return &trustedrouter.AuctionGrantSettleResult{
				GrantID:             req.GrantID,
				Status:              "settled",
				ChargedMicrodollars: int64(req.DeliveredQuantity) * 3000,
			}, nil
		}
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			if strings.HasSuffix(key, ":0") {
				return deliveredOutcome(g.Model)
			}
			return http.StatusServiceUnavailable, "req-fail", []byte(`{"error":{"message":"upstream down"}}`), trustedrouter.AuctionGrantOutcome{
				Authorized:        true,
				ProviderAttempts:  1,
				ProviderFailed:    true,
				ProviderRawStatus: http.StatusServiceUnavailable,
			}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 3))
		h.service.waitAuctionWorkerIdle()

		// Completed in the same pass at T0 without waiting for ExpiresAt.
		if !h.clock.Now().Before(expiresAt) {
			t.Fatalf("clock reached ExpiresAt: now=%v expiresAt=%v", h.clock.Now(), expiresAt)
		}
		if len(h.grants.overloadReqs) != 1 || h.grants.overloadReqs[0].StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("overload reqs = %#v, want 1 with 503", h.grants.overloadReqs)
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
			t.Fatalf("settle reqs = %#v, want 1 with delivered=1", h.grants.settleReqs)
		}
		if len(h.ordExec.calls) != 2 {
			t.Fatalf("spot calls = %d, want 2 (items 1 and 2 only)", len(h.ordExec.calls))
		}
		spotKeys := map[string]bool{}
		for _, call := range h.ordExec.calls {
			if strings.HasSuffix(call.idempotencyKey, ":0") {
				t.Fatalf("delivered item 0 was re-run at spot: %q", call.idempotencyKey)
			}
			spotKeys[call.idempotencyKey] = true
		}
		if !spotKeys[fmt.Sprintf("tr-batch:%s:1", created.ID)] || !spotKeys[fmt.Sprintf("tr-batch:%s:2", created.ID)] {
			t.Fatalf("spot keys = %v, want items 1 and 2", spotKeys)
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil {
			t.Fatalf("PrepareGet: %#v", getErr)
		}
		// Total cost = 3000 (grant for item 0) + 2*2500 (spot for items 1 and 2) = 8000 microdollars.
		if got.Status != StatusCompleted || got.CompletionWindow != "instant" ||
			got.RequestCounts != (RequestCounts{Total: 3, Completed: 3, Failed: 0}) ||
			len(got.Results) != 3 || got.Usage == nil || got.Usage.Cost != 0.008 {
			t.Fatalf("GET = %#v", got)
		}
	})

	// (c) Same provider failure with on_deadline "cancel": undelivered items are
	// not run at spot and the batch ends expired with only delivered results.
	for _, tc := range []struct {
		name          string
		deliverItem0  bool
		wantCompleted int
		wantUsageNil  bool
		wantCost      float64
	}{
		{"partial_delivered_cancel", true, 1, false, 0.003},
		{"zero_delivered_cancel", false, 0, true, 0},
	} {
		t.Run("c_"+tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
				opts.Concurrency = 1
			})
			startParkedAuctionWorker(t, h)

			var mu sync.Mutex
			filled := 0
			openQty := 0
			claimed := false

			h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{
					OrderID:          req.OrderID,
					Status:           "expired",
					CeilingPrice:     4200,
					HoldMicrodollars: 30000,
					ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
					Created:          true,
					WorkspaceID:      "ws_buyer_1",
				}, nil
			}
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				mu.Lock()
				defer mu.Unlock()
				return &trustedrouter.AuctionOrderStatusResult{
					OrderID:        req.OrderID,
					Status:         "expired",
					Quantity:       3,
					FilledQuantity: filled,
					OpenQuantity:   openQty,
				}, nil
			}
			h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				mu.Lock()
				defer mu.Unlock()
				if claimed {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				claimed = true
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{
						{GrantID: "grant_exp_c", OrderID: req.OrderID, Quantity: 3, Price: 2000, Model: "moonshotai/kimi-k3", Provider: "chutes"},
					},
				}, nil
			}
			h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				mu.Lock()
				filled += req.DeliveredQuantity
				openQty += 3 - req.DeliveredQuantity
				mu.Unlock()
				return &trustedrouter.AuctionGrantSettleResult{
					GrantID:             req.GrantID,
					Status:              "settled",
					ChargedMicrodollars: int64(req.DeliveredQuantity) * 3000,
				}, nil
			}
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				if tc.deliverItem0 && strings.HasSuffix(key, ":0") {
					return deliveredOutcome(g.Model)
				}
				return http.StatusServiceUnavailable, "req-fail", []byte(`{"error":{"message":"upstream down"}}`), trustedrouter.AuctionGrantOutcome{
					Authorized:        true,
					ProviderAttempts:  1,
					ProviderFailed:    true,
					ProviderRawStatus: http.StatusServiceUnavailable,
				}, nil
			}

			created := h.createPoolBatch(t, instantPoolCreateBody("cancel", "", 3))
			h.service.waitAuctionWorkerIdle()

			if len(h.ordExec.calls) != 0 {
				t.Fatalf("spot calls = %d, want 0 for on_deadline=cancel", len(h.ordExec.calls))
			}
			if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != tc.wantCompleted {
				t.Fatalf("settle reqs = %#v, want delivered=%d", h.grants.settleReqs, tc.wantCompleted)
			}
			got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if getErr != nil {
				t.Fatalf("PrepareGet: %#v", getErr)
			}
			wantCounts := RequestCounts{Total: 3, Completed: tc.wantCompleted, Failed: 0}
			if got.Status != StatusExpired || got.CompletionWindow != "instant" ||
				got.RequestCounts != wantCounts || len(got.Results) != tc.wantCompleted ||
				(got.Usage == nil) != tc.wantUsageNil {
				t.Fatalf("GET = %#v", got)
			}
			if !tc.wantUsageNil && got.Usage.Cost != tc.wantCost {
				t.Fatalf("GET usage cost = %v, want %v", got.Usage.Cost, tc.wantCost)
			}
		})
	}

	// (d) Register answers "expired" with no grants (paused or nothing matched).
	for _, tc := range []struct {
		name          string
		onDeadline    string
		wantStatus    string
		wantSpotCalls int
		wantCompleted int
		wantUsageNil  bool
	}{
		{"paused_or_unmatched_spot", "spot", StatusCompleted, 2, 2, false},
		{"paused_or_unmatched_cancel", "cancel", StatusExpired, 0, 0, true},
	} {
		t.Run("d_"+tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			startParkedAuctionWorker(t, h)

			h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{
					OrderID:          req.OrderID,
					Status:           "expired",
					CeilingPrice:     4200,
					HoldMicrodollars: 0,
					ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
					Created:          true,
					WorkspaceID:      "ws_buyer_1",
				}, nil
			}
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{
					OrderID:        req.OrderID,
					Status:         "expired",
					Quantity:       2,
					FilledQuantity: 0,
					OpenQuantity:   2,
				}, nil
			}

			created := h.createPoolBatch(t, instantPoolCreateBody(tc.onDeadline, "", 2))
			h.service.waitAuctionWorkerIdle()

			if len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != tc.wantSpotCalls {
				t.Fatalf("grantExec=%d spot=%d, want 0/%d", len(h.grantExec.calls), len(h.ordExec.calls), tc.wantSpotCalls)
			}
			got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if getErr != nil {
				t.Fatalf("PrepareGet: %#v", getErr)
			}
			wantCounts := RequestCounts{Total: 2, Completed: tc.wantCompleted, Failed: 0}
			if got.Status != tc.wantStatus || got.RequestCounts != wantCounts || len(got.Results) != tc.wantCompleted || (got.Usage == nil) != tc.wantUsageNil {
				t.Fatalf("GET = %#v", got)
			}
		})
	}

	// Guard: cannot run spot while a grant is still on offer or claimed
	// (quantity - filled_quantity - open_quantity > 0 -> "work_under_grant").
	t.Run("cannot_run_spot_while_grant_offered_or_claimed", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		startParkedAuctionWorker(t, h)

		var mu sync.Mutex
		filled := 0
		openQty := 0 // 2 units under grants: grant_1 claimed now, grant_2 still out
		claimed := false
		secondGrantLapsed := false

		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "expired",
				CeilingPrice:     4200,
				HoldMicrodollars: 20000,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			mu.Lock()
			defer mu.Unlock()
			oq := openQty
			if secondGrantLapsed {
				oq = 2 - filled
			}
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "expired",
				Quantity:       2,
				FilledQuantity: filled,
				OpenQuantity:   oq,
			}, nil
		}
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			mu.Lock()
			defer mu.Unlock()
			if claimed {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			claimed = true
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{GrantID: "grant_partial_out", OrderID: req.OrderID, Quantity: 1, Price: 2000, Model: "moonshotai/kimi-k3", Provider: "chutes"},
				},
			}, nil
		}
		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			mu.Lock()
			filled += req.DeliveredQuantity
			mu.Unlock()
			return &trustedrouter.AuctionGrantSettleResult{
				GrantID:             req.GrantID,
				Status:              "settled",
				ChargedMicrodollars: 2000,
			}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 2))
		h.service.waitAuctionWorkerIdle()

		// Item 0 ran under grant_1, but grant_2 (1 unit) is still out (2 - 1 - 0 = 1):
		// spot MUST NOT run yet.
		if len(h.grantExec.calls) != 1 || len(h.ordExec.calls) != 0 {
			t.Fatalf("while grant_2 out: grantExec=%d spot=%d, want 1/0", len(h.grantExec.calls), len(h.ordExec.calls))
		}
		foundWorkUnderGrant := false
		for _, line := range h.logLines() {
			if strings.HasPrefix(line, "batch.auction_deadline_waiting ") && strings.Contains(line, `reason="work_under_grant"`) {
				foundWorkUnderGrant = true
			}
		}
		if !foundWorkUnderGrant {
			t.Fatalf("missing work_under_grant log: %v", h.logLines())
		}

		// Once grant_2 lapses (2 - 1 - 1 == 0) and RetryDelay passes, spot runs item 1 only.
		mu.Lock()
		secondGrantLapsed = true
		mu.Unlock()
		h.clock.Advance(defaultAuctionRetryDelay)
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()

		if len(h.ordExec.calls) != 1 || !strings.HasSuffix(h.ordExec.calls[0].idempotencyKey, ":1") {
			t.Fatalf("spot calls after lapse = %#v, want 1 for item 1", h.ordExec.calls)
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.RequestCounts != (RequestCounts{Total: 2, Completed: 2, Failed: 0}) {
			t.Fatalf("GET after lapse = (%#v, %#v)", got, getErr)
		}
	})
}

func TestAuctionInstantGuardedLines(t *testing.T) {
	t.Parallel()

	expiredRegister := func(h *workerHarness) func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		return func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "expired",
				CeilingPrice:     4200,
				HoldMicrodollars: 0,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
	}
	expiredStatus := func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
		return &trustedrouter.AuctionOrderStatusResult{
			OrderID:        req.OrderID,
			Status:         "expired",
			Quantity:       1,
			FilledQuantity: 0,
			OpenQuantity:   1,
		}, nil
	}

	// Guards the closed flag in tryStartAuctionBatch (and startInstantAuctionDeadline)
	// with a live context whose Err() is nil.
	t.Run("closed_flag_blocks_start_with_live_context", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		liveCtx := t.Context()
		if liveCtx.Err() != nil {
			t.Fatalf("control: context is already done: %v", liveCtx.Err())
		}

		// Direct tryStartAuctionBatch after close() with a live context.
		h.service.auctionWorker.setContext(liveCtx)
		h.service.auctionWorker.close()
		var ran atomic.Bool
		st := h.service.tryStartAuctionBatch(liveCtx, "batch_pool_0123456789abcdef0123456789abcdef", func(context.Context) {
			ran.Store(true)
		})
		if st != auctionStartContextDone || ran.Load() || h.service.auctionWorker.activeCount() != 0 {
			t.Fatalf("tryStartAuctionBatch after close with live ctx = %v ran=%t active=%d, want ContextDone/false/0",
				st, ran.Load(), h.service.auctionWorker.activeCount())
		}

		// Also through auctionWorkerLoop exiting on sleep error while context stays live:
		// defer close() sets closed=true even though workerCtx is not done, so a subsequent
		// instant Create must not start a pass.
		h2 := newWorkerHarness(t)
		h2.service.auctionSleep = func(context.Context, time.Duration) error {
			return errors.New("sleep stopped")
		}
		h2.service.auctionWorkerLoop(liveCtx)
		h2.orders.registerFn = expiredRegister(h2)
		h2.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			t.Error("orders/status called after worker loop closed with live context")
			return nil, errors.New("should not run")
		}
		created := h2.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		if created.Status != StatusInProgress || h2.service.auctionWorker.activeCount() != 0 || len(h2.orders.statusReqs) != 0 {
			t.Fatalf("Create after closed loop = %#v active=%d status=%d", created, h2.service.auctionWorker.activeCount(), len(h2.orders.statusReqs))
		}
	})

	// Guards setContext in Service.Start: Create right after Start, before the
	// worker loop finishes or runs a scan/tick, starts its immediate pass.
	t.Run("create_right_after_start_starts_pass_before_loop_runs", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		workerCtx, cancel := context.WithCancel(t.Context())
		defer cancel()

		// Block orders/ready so the worker loop cannot run any scan or ready pass.
		releaseReady := make(chan struct{})
		defer close(releaseReady)
		h.grants.readyFn = func(ctx context.Context, _ trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			select {
			case <-releaseReady:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return &trustedrouter.AuctionOrdersReadyResult{}, nil
		}
		h.orders.registerFn = expiredRegister(h)
		h.orders.statusFn = expiredStatus

		h.service.Start(workerCtx)

		// Start sets workerCtx synchronously before returning.
		h.service.auctionWorker.inFlightMu.Lock()
		gotCtx := h.service.auctionWorker.workerCtx
		h.service.auctionWorker.inFlightMu.Unlock()
		if gotCtx != workerCtx {
			t.Fatalf("workerCtx right after Start = %v, want workerCtx", gotCtx)
		}

		// Create immediately after Start runs the instant deadline pass even while
		// orders/ready is blocked and no tick or scan has completed.
		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		h.service.waitAuctionWorkerIdle()

		if len(h.ordExec.calls) != 1 {
			t.Fatalf("spot calls right after Start = %d, want 1", len(h.ordExec.calls))
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.CompletionWindow != "instant" {
			t.Fatalf("GET right after Start = (%#v, %#v)", got, getErr)
		}
	})

	// Guards nil-context handling: Create on a service that was never started
	// starts nothing and does not panic, and tryStartAuctionBatch(nil, ...) returns
	// auctionStartContextDone without panicking.
	t.Run("never_started_service_and_nil_context_guard", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		h.orders.registerFn = expiredRegister(h)
		h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			t.Error("orders/status called on never-started service")
			return nil, errors.New("should not run")
		}

		// Direct nil-context guard in tryStartAuctionBatch.
		var ran atomic.Bool
		if st := h.service.tryStartAuctionBatch(nil, "batch_pool_0123456789abcdef0123456789abcdef", func(context.Context) {
			ran.Store(true)
		}); st != auctionStartContextDone || ran.Load() {
			t.Fatalf("tryStartAuctionBatch(nil) = %v ran=%t, want ContextDone/false", st, ran.Load())
		}

		// Create on a service whose Start was never called starts nothing and does not panic.
		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		if created.Status != StatusInProgress || created.CompletionWindow != "instant" {
			t.Fatalf("Create on unstarted service = %#v", created)
		}
		if h.service.auctionWorker.activeCount() != 0 || len(h.orders.statusReqs) != 0 || len(h.ordExec.calls) != 0 {
			t.Fatalf("unstarted service started work: active=%d status=%d spot=%d",
				h.service.auctionWorker.activeCount(), len(h.orders.statusReqs), len(h.ordExec.calls))
		}
	})

	// Guards the confirmAuctionRegistered branch where the repeated write lands
	// (err == nil) for an instant batch: Create succeeds and starts the pass.
	t.Run("confirm_repeated_write_lands_starts_immediate_pass", func(t *testing.T) {
		t.Parallel()
		recording := newRecordingObjectStore(nil)
		var regPuts, activeGets atomic.Int32
		reading := &getHookObjectStore{
			ObjectStore: recording,
			onGet: func(ctx context.Context, name string) (StoredObject, error) {
				if strings.HasPrefix(name, auctionActivePrefix) {
					activeGets.Add(1)
				}
				return recording.Get(ctx, name)
			},
		}
		store := &hookPutObjectStore{
			ObjectStore: reading,
			onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
					return recording.Put(ctx, name, data, cond)
				}
				if regPuts.Add(1) == 1 {
					// First Put fails WITHOUT landing in storage.
					return StoredObject{}, errors.New("transient write failure")
				}
				// Second Put (in repeatAuctionWrite) lands cleanly.
				return recording.Put(ctx, name, data, cond)
			},
		}

		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Store = store
		})
		startParkedAuctionWorker(t, h)
		h.orders.registerFn = expiredRegister(h)
		h.orders.statusFn = expiredStatus

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		h.service.waitAuctionWorkerIdle()

		if regPuts.Load() < 2 {
			t.Fatalf("registered puts = %d, want >= 2 (initial fail + repeat landing)", regPuts.Load())
		}
		if activeGets.Load() != 0 {
			t.Fatalf("confirm active gets = %d, want 0 (repeat write landed directly)", activeGets.Load())
		}
		if len(h.ordExec.calls) != 1 {
			t.Fatalf("spot calls = %d, want 1", len(h.ordExec.calls))
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.CompletionWindow != "instant" {
			t.Fatalf("GET = (%#v, %#v)", got, getErr)
		}
	})

	// Guards the skip when the confirmed job is already terminal (both moved to
	// terminal storage and still under the active prefix), plus the terminal
	// guard in startInstantAuctionDeadline.
	for _, location := range []string{"in_terminal_prefix", "in_active_prefix"} {
		t.Run("confirm_already_terminal_skips_immediate_pass_"+location, func(t *testing.T) {
			t.Parallel()
			recording := newRecordingObjectStore(nil)
			var regPuts atomic.Int32
			var h *workerHarness
			var terminalObj StoredObject
			var terminalAJ auctionJob

			store := &hookPutObjectStore{
				ObjectStore: recording,
				onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
					if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
						return recording.Put(ctx, name, data, cond)
					}
					if regPuts.Add(1) == 1 {
						// First write lands, and before confirm reads it another worker
						// finishes the batch (terminal).
						decoded, err := decodeAuctionJob(data)
						if err != nil {
							t.Errorf("decode registered data: %v", err)
						}
						fin := h.clock.Now().Unix()
						decoded.Status = StatusExpired
						decoded.FinalizedAt = &fin
						decoded.Pool = decoded.storedPoolInfo()
						termBytes, err := json.Marshal(decoded)
						if err != nil {
							t.Errorf("marshal terminal job: %v", err)
						}
						terminalAJ = decoded
						if location == "in_terminal_prefix" {
							storedTerm, err := recording.Put(context.Background(), auctionTerminalJobName(decoded.ID), termBytes, PutCondition{Generation: 0})
							if err != nil {
								t.Errorf("seed terminal job: %v", err)
							}
							terminalObj = storedTerm
							if err := recording.Delete(context.Background(), name, 0); err != nil {
								t.Errorf("delete active job: %v", err)
							}
						} else {
							storedAct, err := recording.Put(context.Background(), name, termBytes, cond)
							if err != nil {
								t.Errorf("seed terminal active job: %v", err)
							}
							terminalObj = storedAct
						}
						return StoredObject{}, errors.New("connection reset after write")
					}
					return recording.Put(ctx, name, data, cond)
				},
			}

			h = newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
				opts.Store = store
			})
			startParkedAuctionWorker(t, h)
			h.orders.registerFn = expiredRegister(h)
			h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				t.Error("orders/status called for already-terminal confirmed instant job")
				return nil, errors.New("should not run")
			}

			created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
			h.service.waitAuctionWorkerIdle()

			if created.CompletionWindow != "instant" || len(h.orders.statusReqs) != 0 || len(h.grants.claimReqs) != 0 || len(h.ordExec.calls) != 0 {
				t.Fatalf("terminal confirmed job ran pass: batch=%#v status=%d claims=%d spot=%d",
					created, len(h.orders.statusReqs), len(h.grants.claimReqs), len(h.ordExec.calls))
			}

			// Directly guard startInstantAuctionDeadline's terminal check as well.
			if st := h.service.startInstantAuctionDeadline(terminalObj, terminalAJ); st != auctionStartContextDone {
				t.Fatalf("startInstantAuctionDeadline(terminal) = %v, want ContextDone", st)
			}
		})
	}
}
