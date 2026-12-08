package batch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// classifyAuctionReadyError classifies only an untyped 404 as not_deployed and
// only 503 pool_unavailable as switched_off; every other control-plane error is
// classified as error and non-control-plane errors as unreachable.
func TestAuctionClassifyReadyError(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		err        error
		wantReason string
		wantStatus int
	}{
		{
			name:       "untyped_404_is_not_deployed",
			err:        &trustedrouter.ControlPlaneError{StatusCode: http.StatusNotFound, Type: ""},
			wantReason: "not_deployed",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "whitespace_type_404_is_not_deployed",
			err:        &trustedrouter.ControlPlaneError{StatusCode: http.StatusNotFound, Type: "   "},
			wantReason: "not_deployed",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "typed_404_is_error",
			err:        &trustedrouter.ControlPlaneError{StatusCode: http.StatusNotFound, Type: "invalid_api_key"},
			wantReason: "error",
			wantStatus: http.StatusNotFound,
		},
		{
			name:       "untyped_500_is_error",
			err:        &trustedrouter.ControlPlaneError{StatusCode: http.StatusInternalServerError, Type: ""},
			wantReason: "error",
			wantStatus: http.StatusInternalServerError,
		},
		{
			name:       "503_pool_unavailable_is_switched_off",
			err:        &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable, Type: "pool_unavailable"},
			wantReason: "switched_off",
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name:       "503_trimmed_pool_unavailable_is_switched_off",
			err:        &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable, Type: " pool_unavailable "},
			wantReason: "switched_off",
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name:       "503_other_type_is_error",
			err:        &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable, Type: "pool_index_unavailable"},
			wantReason: "error",
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name:       "503_untyped_is_error",
			err:        &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable, Type: ""},
			wantReason: "error",
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name:       "500_pool_unavailable_is_error",
			err:        &trustedrouter.ControlPlaneError{StatusCode: http.StatusInternalServerError, Type: "pool_unavailable"},
			wantReason: "error",
			wantStatus: http.StatusInternalServerError,
		},
		{
			name:       "transport_error_is_unreachable",
			err:        errors.New("dial tcp: connection refused"),
			wantReason: "unreachable",
			wantStatus: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			reason, status := classifyAuctionReadyError(tc.err)
			if reason != tc.wantReason || status != tc.wantStatus {
				t.Fatalf("classifyAuctionReadyError(%v) = (%q, %d), want (%q, %d)",
					tc.err, reason, status, tc.wantReason, tc.wantStatus)
			}
		})
	}
}

// validAuctionGrantID accepts 1 to 128 ASCII characters from [A-Za-z0-9_-]
// and rejects empty, longer, or out-of-set grant identifiers.
func TestAuctionValidGrantID(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		id   string
		want bool
	}{
		{name: "empty", id: "", want: false},
		{name: "length_1_lower", id: "a", want: true},
		{name: "length_1_upper_A", id: "A", want: true},
		{name: "length_1_upper_Z", id: "Z", want: true},
		{name: "length_1_lower_z", id: "z", want: true},
		{name: "length_1_digit_0", id: "0", want: true},
		{name: "length_1_digit_9", id: "9", want: true},
		{name: "all_boundary_chars", id: "azAZ09_-", want: true},
		{name: "length_128", id: strings.Repeat("g", 128), want: true},
		{name: "length_129", id: strings.Repeat("g", 129), want: false},
		{name: "uuid_grant", id: "grant_12345678-1234-1234-1234-1234567890ab", want: true},
		{name: "before_upper_A", id: "@", want: false},
		{name: "after_upper_Z", id: "[", want: false},
		{name: "before_lower_a", id: "`", want: false},
		{name: "after_lower_z", id: "{", want: false},
		{name: "before_digit_0", id: "/", want: false},
		{name: "after_digit_9", id: ":", want: false},
		{name: "contains_dot", id: "grant.1", want: false},
		{name: "contains_space", id: "grant 1", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := validAuctionGrantID(tc.id); got != tc.want {
				t.Fatalf("validAuctionGrantID(%q) = %t, want %t", tc.id, got, tc.want)
			}
		})
	}
}

// rewriteAuctionSpotBody requires a single non-null JSON object, sets model to
// trustedrouter/<grade>, and adds confidential min_privacy unless open.
func TestAuctionRewriteSpotBody(t *testing.T) {
	t.Parallel()

	t.Run("valid_confidential_and_open", func(t *testing.T) {
		t.Parallel()
		in := []byte(`{"messages":[{"role":"user","content":"hello"}]}`)

		confBytes, err := rewriteAuctionSpotBody(in, "professional", auctionMinPrivacyConfidential)
		if err != nil {
			t.Fatalf("rewriteAuctionSpotBody(confidential): %v", err)
		}
		var conf map[string]any
		if err := json.Unmarshal(confBytes, &conf); err != nil {
			t.Fatalf("unmarshal confidential: %v", err)
		}
		if conf["model"] != "trustedrouter/professional" {
			t.Fatalf("model = %v, want trustedrouter/professional", conf["model"])
		}
		prov, ok := conf["provider"].(map[string]any)
		if !ok || prov["min_privacy"] != "confidential" {
			t.Fatalf("provider = %#v, want min_privacy=confidential", conf["provider"])
		}

		openBytes, err := rewriteAuctionSpotBody(in, "efficient", auctionMinPrivacyOpen)
		if err != nil {
			t.Fatalf("rewriteAuctionSpotBody(open): %v", err)
		}
		var openObj map[string]any
		if err := json.Unmarshal(openBytes, &openObj); err != nil {
			t.Fatalf("unmarshal open: %v", err)
		}
		if openObj["model"] != "trustedrouter/efficient" {
			t.Fatalf("model = %v, want trustedrouter/efficient", openObj["model"])
		}
		if _, hasProv := openObj["provider"]; hasProv {
			t.Fatalf("open spot body unexpectedly set provider: %#v", openObj["provider"])
		}
	})

	invalidCases := []struct {
		name string
		body string
	}{
		{name: "json_null", body: "null"},
		{name: "json_array", body: `[1,2]`},
		{name: "malformed_json", body: `{not json`},
		{name: "truncated_object", body: `{"messages":`},
		{name: "empty_input", body: ``},
		{name: "two_objects", body: `{"messages":[]}{"extra":1}`},
		{name: "trailing_tokens", body: `{"messages":[]} trailing`},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, err := rewriteAuctionSpotBody([]byte(tc.body), "professional", auctionMinPrivacyConfidential)
			if err == nil {
				t.Fatalf("rewriteAuctionSpotBody(%q) succeeded with %s, want error", tc.body, out)
			}
		})
	}
}

// Once storage refuses a lease write with ErrPrecondition (another writer took
// the job), auctionJobLease marks itself lost, returns errLeaseLost, logs
// lease_lost on heartbeat renewal failure, and issues no further storage writes
// on subsequent update or releaseAt calls.
func TestAuctionJobLeaseStopsWritingAfterGenerationLoss(t *testing.T) {
	t.Parallel()

	t.Run("precondition_loss_marks_lost_and_blocks_further_writes", func(t *testing.T) {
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

		// Another worker advances the active job generation in storage.
		markAuctionJob(t, h, created.ID, func(meta *auctionJob) {
			meta.LeaseOwner = "pool-worker-2"
			meta.LeaseUntil = h.clock.Now().Add(2 * time.Minute).Unix()
		})

		err = lease.update(t.Context(), func(meta *auctionJob) {
			meta.RequestCounts.Completed = 1
		})
		if !errors.Is(err, errLeaseLost) || !lease.lost() {
			t.Fatalf("update after takeover = %v, lost = %t, want errLeaseLost and lost=true", err, lease.lost())
		}

		opsAfterLoss := len(h.store.snapshotOps())

		if err := lease.update(t.Context(), nil); !errors.Is(err, errLeaseLost) {
			t.Fatalf("second update = %v, want errLeaseLost", err)
		}
		if got := len(h.store.snapshotOps()); got != opsAfterLoss {
			t.Fatalf("store ops after update on lost lease = %d, want %d (no storage write)", got, opsAfterLoss)
		}

		if err := lease.releaseAt(t.Context(), h.clock.Now().Add(time.Minute).Unix()); !errors.Is(err, errLeaseLost) {
			t.Fatalf("releaseAt on lost lease = %v, want errLeaseLost", err)
		}
		if got := len(h.store.snapshotOps()); got != opsAfterLoss {
			t.Fatalf("store ops after releaseAt on lost lease = %d, want %d (no storage write)", got, opsAfterLoss)
		}
	})

	t.Run("heartbeat_logs_lease_lost_on_precondition", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		wake := make(chan struct{})
		var wakeOnce sync.Once
		h.service.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error {
			select {
			case <-wake:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}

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

		leaseCtx, cancelLease := context.WithCancel(t.Context())
		defer cancelLease()
		stopHeartbeat := lease.maintain(leaseCtx, cancelLease)
		defer stopHeartbeat()

		// Another worker takes the active job before the heartbeat fires.
		markAuctionJob(t, h, created.ID, func(meta *auctionJob) {
			meta.LeaseOwner = "pool-worker-other"
			meta.LeaseUntil = h.clock.Now().Add(2 * time.Minute).Unix()
		})
		wakeOnce.Do(func() { close(wake) })

		select {
		case <-leaseCtx.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("heartbeat did not cancel lease context after precondition failure")
		}
		stopHeartbeat()

		if !lease.lost() {
			t.Fatal("lease.lost() = false after heartbeat precondition failure, want true")
		}
		wantPrefix := `batch.auction_lease_renewal_failed id="` + created.ID + `" order_id="` + created.Pool.OrderID + `" reason="lease_lost"`
		if got := countLogLines(h, wantPrefix); got != 1 {
			t.Fatalf("lease_lost log lines = %d, want 1; logs = %v", got, h.logLines())
		}
	})
}

func seedAuctionGrantRecord(t *testing.T, h *workerHarness, batchID string, record auctionGrantRecord) {
	t.Helper()
	encoded, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal grant record: %v", err)
	}
	sealed, err := h.protector.Seal(t.Context(), batchID, auctionGrantKind(record.Grant.GrantID), encoded)
	if err != nil {
		t.Fatalf("seal grant record: %v", err)
	}
	if _, err := h.store.inner.Put(
		t.Context(),
		auctionGrantRecordName(batchID, record.Grant.GrantID),
		sealed,
		PutCondition{Generation: 0},
	); err != nil {
		t.Fatalf("put grant record: %v", err)
	}
}

// claimAndRunAuctionGrants stops claiming further rounds once the job's lease
// context has ended or (before deadline processing) once the clock reaches
// ExpiresAt.
func TestAuctionClaimLoopStopsOnEndedLeaseOrDeadline(t *testing.T) {
	t.Parallel()

	t.Run("stops_claiming_when_lease_context_ends_after_first_round", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		wake := make(chan struct{})
		var wakeOnce sync.Once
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
		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_round1", orderID, 1), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(grant.Model)
		}
		h.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			h.store.mu.Lock()
			h.store.failPutAt = h.store.putCount + 1
			h.store.putErr = errors.New("storage unavailable")
			h.store.mu.Unlock()
			wakeOnce.Do(func() { close(wake) })
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
				t.Error("lease context did not end after heartbeat write failure")
			}
			return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled"}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if got := len(h.grants.claimReqs); got != 1 {
			t.Fatalf("grants/claim calls = %d after lease context ended, want 1", got)
		}
	})

	for _, tc := range []struct {
		name       string
		offsetSec  int64
		wantClaims int
	}{
		{name: "control_one_second_before_expiry", offsetSec: -1, wantClaims: 2},
		{name: "at_exact_expiry", offsetSec: 0, wantClaims: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, longJobLease, func(opts *Options, _ *AuctionOptions) {
				opts.Concurrency = 1
			})
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			aj := readActiveAuctionJob(t, h, created.ID)

			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_before_deadline", orderID, 1), nil)
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(grant.Model)
			}
			h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
				target := time.Unix(aj.ExpiresAt+tc.offsetSec, 0)
				h.clock.Advance(target.Sub(h.clock.Now()))
				return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled"}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if got := len(h.grants.claimReqs); got != tc.wantClaims {
				t.Fatalf("grants/claim calls = %d, want %d", got, tc.wantClaims)
			}
		})
	}
}

// Once the lease context has ended, recordAndRunClaimedAuctionGrants stops
// before recording claimed grants and writes no grant record to storage.
func TestAuctionClaimRecordingStopsWhenLeaseContextEnds(t *testing.T) {
	t.Parallel()

	h := newWorkerHarness(t)
	wake := make(chan struct{})
	var wakeOnce sync.Once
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
	h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
	var claims atomic.Int32
	h.grants.claimFn = func(ctx context.Context, _ trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claims.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		h.store.mu.Lock()
		h.store.failPutAt = h.store.putCount + 1
		h.store.putErr = errors.New("storage unavailable")
		h.store.mu.Unlock()
		wakeOnce.Do(func() { close(wake) })
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Error("lease context did not end during grants/claim")
		}
		return &trustedrouter.AuctionGrantsClaimResult{
			Grants: []trustedrouter.AuctionClaimedGrant{
				routableClaimedGrant("grant_after_cancel", orderID, 2),
			},
		}, nil
	}

	runAuctionTickAndWait(t.Context(), h.service)

	if _, exists := h.store.snapshotObjects()[auctionGrantRecordName(created.ID, "grant_after_cancel")]; exists {
		t.Fatal("grant record was written after the lease context had already ended")
	}
	if len(h.grantExec.calls) != 0 || len(h.grants.settleReqs) != 0 {
		t.Fatalf("runs = %d, settles = %d, want 0 and 0", len(h.grantExec.calls), len(h.grants.settleReqs))
	}
}

// Claimed grants naming a different order are rejected and logged as a mismatch
// without recording or running them; grants with an empty order_id are accepted
// for the batch's order.
func TestAuctionClaimedGrantOrderIDCheck(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		grantOrderID   string
		wantRuns       int
		wantSettles    int
		wantMismatch   int
		wantRecordKept bool
	}{
		{
			name:           "mismatched_order_id_rejected",
			grantOrderID:   "pool_ffffffffffffffffffffffffffffffff",
			wantRuns:       0,
			wantSettles:    0,
			wantMismatch:   1,
			wantRecordKept: false,
		},
		{
			name:           "empty_order_id_accepted",
			grantOrderID:   "",
			wantRuns:       2,
			wantSettles:    1,
			wantMismatch:   0,
			wantRecordKept: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID
			grant := routableClaimedGrant("grant_order_check", tc.grantOrderID, 2)

			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(grant, nil)
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return deliveredOutcome(g.Model)
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if got := len(h.grantExec.calls); got != tc.wantRuns {
				t.Fatalf("ExecuteGranted calls = %d, want %d", got, tc.wantRuns)
			}
			if got := len(h.grants.settleReqs); got != tc.wantSettles {
				t.Fatalf("settle calls = %d, want %d", got, tc.wantSettles)
			}
			if got := countLogLines(h, "batch.auction_grant_order_mismatch "); got != tc.wantMismatch {
				t.Fatalf("order mismatch log lines = %d, want %d", got, tc.wantMismatch)
			}
			_, hasRecord := h.store.snapshotObjects()[auctionGrantRecordName(created.ID, "grant_order_check")]
			if hasRecord != tc.wantRecordKept {
				t.Fatalf("grant record stored = %t, want %t", hasRecord, tc.wantRecordKept)
			}
			if tc.wantRuns > 0 && h.grantExec.calls[0].grant.OrderID != orderID {
				t.Fatalf("executed grant order_id = %q, want %q", h.grantExec.calls[0].grant.OrderID, orderID)
			}
		})
	}
}

// When grants/claim returns a grant ID whose sealed record already exists,
// settled and refused records are skipped without re-running items, while a
// closing record is settled with its recorded numbers (continuing on success or
// aborting with a retry on settlement failure).
func TestAuctionReclaimedExistingGrantRecords(t *testing.T) {
	t.Parallel()

	t.Run("settled_and_refused_records_are_skipped", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		gSettled := routableClaimedGrant("grant_already_settled", orderID, 1)
		gRefused := routableClaimedGrant("grant_already_refused", orderID, 1)
		seedAuctionGrantRecord(t, h, created.ID, auctionGrantRecord{
			Grant: gSettled,
			State: auctionGrantStateSettled,
			Settle: &auctionGrantSettleNumbers{
				DeliveredQuantity: 0,
			},
			Outcome: &auctionGrantSettleOutcome{},
		})
		seedAuctionGrantRecord(t, h, created.ID, auctionGrantRecord{
			Grant: gRefused,
			State: auctionGrantStateRefused,
			Settle: &auctionGrantSettleNumbers{
				DeliveredQuantity: 0,
			},
		})

		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{gSettled, gRefused},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0 for already settled/refused grants", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 0 {
			t.Fatalf("settle calls = %d, want 0", len(h.grants.settleReqs))
		}
	})

	t.Run("closing_record_settles_and_continues_to_next_grant", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		gClosing := routableClaimedGrant("grant_reclaimed_closing", orderID, 2)
		gFresh := routableClaimedGrant("grant_reclaimed_fresh", orderID, 2)
		wantNumbers := auctionGrantSettleNumbers{
			DeliveredQuantity: 1,
			InputTokens:       12,
			CachedTokens:      3,
			OutputTokens:      7,
		}

		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			// Seed the closing record after resumeAuctionGrantRecords has run so
			// recordAndRunClaimedAuctionGrants encounters the existing record.
			seedAuctionGrantRecord(t, h, created.ID, auctionGrantRecord{
				Grant:  gClosing,
				State:  auctionGrantStateClosing,
				Settle: &wantNumbers,
			})
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{gClosing, gFresh},
			}, nil
		}
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.settleReqs) != 2 {
			t.Fatalf("settle calls = %d (%#v), want 2", len(h.grants.settleReqs), h.grants.settleReqs)
		}
		gotClosing := h.grants.settleReqs[0]
		if gotClosing.GrantID != gClosing.GrantID ||
			gotClosing.DeliveredQuantity != wantNumbers.DeliveredQuantity ||
			gotClosing.InputTokens != wantNumbers.InputTokens ||
			gotClosing.CachedTokens != wantNumbers.CachedTokens ||
			gotClosing.OutputTokens != wantNumbers.OutputTokens {
			t.Fatalf("first settle = %#v, want closing record numbers %#v", gotClosing, wantNumbers)
		}
		if h.grants.settleReqs[1].GrantID != gFresh.GrantID || h.grants.settleReqs[1].DeliveredQuantity != 2 {
			t.Fatalf("second settle = %#v, want fresh grant with 2 delivered", h.grants.settleReqs[1])
		}
		if len(h.grantExec.calls) != 2 {
			t.Fatalf("ExecuteGranted calls = %d, want 2", len(h.grantExec.calls))
		}
		for _, call := range h.grantExec.calls {
			if call.grant.GrantID != gFresh.GrantID {
				t.Fatalf("executed under grant %q, want only %q", call.grant.GrantID, gFresh.GrantID)
			}
		}
		rec, err := h.service.getAuctionGrantRecord(t.Context(), created.ID, gClosing.GrantID)
		if err != nil || rec.record.State != auctionGrantStateSettled {
			t.Fatalf("closing record after settle = (%#v, %v), want state settled", rec, err)
		}
	})

	t.Run("closing_record_settle_failure_aborts_and_schedules_retry", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		gClosing := routableClaimedGrant("grant_closing_fail", orderID, 2)
		gFresh := routableClaimedGrant("grant_after_closing_fail", orderID, 2)

		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			seedAuctionGrantRecord(t, h, created.ID, auctionGrantRecord{
				Grant:  gClosing,
				State:  auctionGrantStateClosing,
				Settle: &auctionGrantSettleNumbers{DeliveredQuantity: 1, InputTokens: 5, OutputTokens: 5},
			})
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{gClosing, gFresh},
			}, nil
		}
		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			if req.GrantID == gClosing.GrantID {
				return nil, errors.New("connection reset")
			}
			return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled"}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].GrantID != gClosing.GrantID {
			t.Fatalf("settle calls = %#v, want only %q", h.grants.settleReqs, gClosing.GrantID)
		}
		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0 after closing settle failure", len(h.grantExec.calls))
		}
		if _, exists := h.store.snapshotObjects()[auctionGrantRecordName(created.ID, gFresh.GrantID)]; exists {
			t.Fatal("subsequent grant was recorded after closing grant settlement failed")
		}
		aj := readActiveAuctionJob(t, h, created.ID)
		if aj.NextAttemptAt <= h.clock.Now().Unix() {
			t.Fatalf("NextAttemptAt = %d, want scheduled retry after %d", aj.NextAttemptAt, h.clock.Now().Unix())
		}
		rec, err := h.service.getAuctionGrantRecord(t.Context(), created.ID, gClosing.GrantID)
		if err != nil || rec.record.State != auctionGrantStateClosing {
			t.Fatalf("closing record state = (%#v, %v), want closing", rec, err)
		}
	})
}

// A waiting claimed grant is not entered for execution when no pending items
// remain or when its lease was already lost before its turn; it is closed and
// settled with zero delivered without entering runAuctionGrant.
func TestAuctionClaimedWaitingGrantsNotRunWhenNoPendingOrAlreadyLost(t *testing.T) {
	t.Parallel()

	t.Run("unneeded_waiting_grant_not_entered_after_all_items_done", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		gFill := routableClaimedGrant("grant_fill_all", orderID, 2)
		gExtra := trustedrouter.AuctionClaimedGrant{
			GrantID:  "grant_extra_unroutable",
			OrderID:  orderID,
			Quantity: 1,
			Provider: "unlisted",
			Model:    "example/unknown",
		}

		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{gFill, gExtra},
			}, nil
		}
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.settleReqs) != 2 {
			t.Fatalf("settle calls = %d, want 2", len(h.grants.settleReqs))
		}
		if h.grants.settleReqs[1].GrantID != gExtra.GrantID || h.grants.settleReqs[1].DeliveredQuantity != 0 {
			t.Fatalf("second settle = %#v, want %q with 0 delivered", h.grants.settleReqs[1], gExtra.GrantID)
		}
		if got := countLogLines(h, "batch.auction_grant_unroutable "); got != 0 {
			t.Fatalf("unroutable log lines = %d, want 0 when no pending items remain", got)
		}
	})

	t.Run("waiting_grant_lost_before_its_turn_not_entered", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		wakeRenew := make(chan struct{})
		lostWaiting := make(chan struct{})
		var wakeOnce sync.Once
		var lostOnce sync.Once

		h.service.auctionRenewWait = func(ctx context.Context, _ time.Duration) error {
			select {
			case <-wakeRenew:
			case <-ctx.Done():
				return ctx.Err()
			}
			select {
			case <-lostWaiting:
				<-ctx.Done()
				return ctx.Err()
			default:
				return nil
			}
		}
		h.service.auctionOnGrantLost = func(grantID string) {
			if grantID == "grant_waiting_lost" {
				lostOnce.Do(func() { close(lostWaiting) })
			}
		}

		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		gFirst := routableClaimedGrant("grant_first_qty1", orderID, 1)
		gWaiting := trustedrouter.AuctionClaimedGrant{
			GrantID:  "grant_waiting_lost",
			OrderID:  orderID,
			Quantity: 1,
			Provider: "unlisted",
			Model:    "example/unknown",
		}

		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{gFirst, gWaiting},
			}, nil
		}
		h.grants.renewFn = func(ctx context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			if req.GrantID == gWaiting.GrantID {
				return nil, &trustedrouter.ControlPlaneError{
					StatusCode: http.StatusConflict,
					Type:       "grant_held_elsewhere",
					Message:    "lost",
				}
			}
			select {
			case <-lostWaiting:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return &trustedrouter.AuctionGrantRenewResult{}, nil
		}
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			wakeOnce.Do(func() { close(wakeRenew) })
			select {
			case <-lostWaiting:
			case <-time.After(10 * time.Second):
				t.Error("waiting grant renewer did not lose its lease")
			}
			return deliveredOutcome(g.Model)
		}

		runAuctionTickAndWait(t.Context(), h.service)

		select {
		case <-lostWaiting:
		default:
			t.Fatal("control: waiting grant was not lost before its turn")
		}
		if len(h.grants.settleReqs) != 2 {
			t.Fatalf("settle calls = %d, want 2", len(h.grants.settleReqs))
		}
		if h.grants.settleReqs[1].GrantID != gWaiting.GrantID || h.grants.settleReqs[1].DeliveredQuantity != 0 {
			t.Fatalf("second settle = %#v, want %q with 0 delivered", h.grants.settleReqs[1], gWaiting.GrantID)
		}
		if got := countLogLines(h, "batch.auction_grant_unroutable "); got != 0 {
			t.Fatalf("unroutable log lines = %d, want 0 for a waiting grant lost before its turn", got)
		}
	})
}

// Once the lease context ends before a claimed grant closes, the worker stops
// without writing a closing state or calling grants/settle.
func TestAuctionClaimedGrantDoesNotSettleWhenLeaseContextEndsAfterRun(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
		logf := opts.Logf
		opts.Logf = func(format string, args ...any) {
			logf(format, args...)
			if strings.HasPrefix(format, "batch.auction_grant_unroutable ") {
				cancel()
			}
		}
	})

	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID
	gUnroutable := trustedrouter.AuctionClaimedGrant{
		GrantID:  "grant_cancel_before_settle",
		OrderID:  orderID,
		Quantity: 1,
		Provider: "unlisted",
		Model:    "example/unknown",
	}
	h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
	h.grants.claimFn = claimOnceFn(gUnroutable, nil)

	runAuctionTickAndWait(ctx, h.service)

	if got := countLogLines(h, "batch.auction_grant_unroutable "); got != 1 {
		t.Fatalf("control: unroutable log lines = %d, want 1", got)
	}
	if len(h.grants.settleReqs) != 0 {
		t.Fatalf("settle calls = %d after lease context ended, want 0", len(h.grants.settleReqs))
	}
	rec, err := h.service.getAuctionGrantRecord(t.Context(), created.ID, gUnroutable.GrantID)
	if err != nil || rec.record.State != auctionGrantStateOpen {
		t.Fatalf("grant record = (%#v, %v), want state open", rec, err)
	}
}

// When settling a claimed grant fails transiently while work remains, the
// worker stops the pass without running later grants or claiming again and
// schedules a retry on the active job.
func TestAuctionClaimedGrantSettleFailureStopsPassAndSchedulesRetry(t *testing.T) {
	t.Parallel()

	h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
		opts.Concurrency = 1
	})
	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID

	g1 := routableClaimedGrant("grant_settle_fail_1", orderID, 1)
	g2 := routableClaimedGrant("grant_settle_fail_2", orderID, 1)

	h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
	var claims atomic.Int32
	h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claims.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{
			Grants: []trustedrouter.AuctionClaimedGrant{g1, g2},
		}, nil
	}
	h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return deliveredOutcome(g.Model)
	}
	h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		if req.GrantID == g1.GrantID {
			return nil, errors.New("connection reset")
		}
		return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled"}, nil
	}

	runAuctionTickAndWait(t.Context(), h.service)

	if len(h.grantExec.calls) != 1 {
		t.Fatalf("ExecuteGranted calls = %d, want 1 (must stop before second grant)", len(h.grantExec.calls))
	}
	if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].GrantID != g1.GrantID {
		t.Fatalf("settle calls = %#v, want only %q", h.grants.settleReqs, g1.GrantID)
	}
	if len(h.grants.claimReqs) != 1 {
		t.Fatalf("claim calls = %d, want 1", len(h.grants.claimReqs))
	}
	aj := readActiveAuctionJob(t, h, created.ID)
	if aj.NextAttemptAt <= h.clock.Now().Unix() {
		t.Fatalf("NextAttemptAt = %d, want retry scheduled after %d", aj.NextAttemptAt, h.clock.Now().Unix())
	}
}

type hookPutObjectStore struct {
	ObjectStore
	onPut func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error)
}

func (s *hookPutObjectStore) Put(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
	if s.onPut != nil {
		return s.onPut(ctx, name, data, cond)
	}
	return s.ObjectStore.Put(ctx, name, data, cond)
}

type hookSealProtector struct {
	Protector
	onSeal func(ctx context.Context, batchID, kind string, plaintext []byte) ([]byte, error)
}

func (p *hookSealProtector) Seal(ctx context.Context, batchID, kind string, plaintext []byte) ([]byte, error) {
	if p.onSeal != nil {
		return p.onSeal(ctx, batchID, kind, plaintext)
	}
	return p.Protector.Seal(ctx, batchID, kind, plaintext)
}

// runAuctionGrant returns leaseCtx.Err() immediately if the lease context has
// already ended, and runs nothing when already-delivered items under the grant
// already exceed the grant's positive quantity even while other items remain
// pending.
func TestAuctionRunGrantHonorsEndedLeaseAndOverdeliveredQuantity(t *testing.T) {
	t.Parallel()

	t.Run("ended_lease_context_returns_error_before_routing", func(t *testing.T) {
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
		payload, err := h.service.openAuctionInput(t.Context(), aj)
		if err != nil {
			t.Fatal(err)
		}
		states, pending, err := h.service.loadAuctionItemStatesAndPending(t.Context(), aj)
		if err != nil {
			t.Fatal(err)
		}
		rec, _, err := h.service.createAuctionGrantRecord(t.Context(), aj.ID, trustedrouter.AuctionClaimedGrant{
			GrantID:  "grant_canceled_entry",
			OrderID:  aj.OrderID,
			Quantity: 1,
			Provider: "unlisted",
			Model:    "example/unknown",
		}, "")
		if err != nil {
			t.Fatal(err)
		}

		leaseCtx, cancelLease := context.WithCancel(t.Context())
		cancelLease()

		runErr := h.service.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, &pending, rec, nil)
		if !errors.Is(runErr, context.Canceled) {
			t.Fatalf("runAuctionGrant err = %v, want context.Canceled", runErr)
		}
		if got := countLogLines(h, "batch.auction_grant_unroutable "); got != 0 {
			t.Fatalf("unroutable log lines = %d, want 0 when lease context already ended", got)
		}
	})

	t.Run("already_delivered_exceeding_positive_quantity_runs_nothing", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, makeNItemPoolBody(3))
		orderID := created.Pool.OrderID

		for i, cid := range []string{"r-0", "r-1"} {
			if _, _, err := h.service.storeAuctionItemCheckpoint(
				t.Context(),
				created.ID,
				i,
				Result{
					ID:       resultID(created.ID, cid),
					CustomID: cid,
					Response: &ResultResponse{StatusCode: http.StatusOK, RequestID: "req", Body: map[string]any{"ok": i}},
				},
				"grant_overdelivered",
				auctionCappedTokens{Input: 5, Output: 5},
			); err != nil {
				t.Fatal(err)
			}
		}

		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		// Quantity 1 is strictly less than the 2 items already delivered under
		// this grant while item 2 is still pending.
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_overdelivered", orderID, 1), nil)

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0 when alreadyDelivered exceeds grant quantity", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
			t.Fatalf("settle calls = %#v, want 1 with delivered_quantity 2", h.grants.settleReqs)
		}
	})
}

// Once the lease context ends, runAuctionGrant neither checkpoints a finished
// item nor reports a provider failure to grants/overload, even when the lease
// context ended after ExecuteGranted returned.
func TestAuctionGrantItemDoesNotWriteOrReportIfLeaseEndsBeforeHandlingOutcome(t *testing.T) {
	t.Parallel()

	t.Run("settled_item_not_checkpointed_after_lease_ends", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			logf := opts.Logf
			opts.Logf = func(format string, args ...any) {
				logf(format, args...)
				if strings.HasPrefix(format, "batch.item_end ") {
					cancel()
				}
			}
		})

		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_end_before_cp", orderID, 2), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		runAuctionTickAndWait(ctx, h.service)

		if got := countLogLines(h, "batch.item_end "); got != 1 {
			t.Fatalf("control: batch.item_end log lines = %d, want 1", got)
		}
		if _, exists := h.store.snapshotObjects()[auctionItemResultName(created.ID, 0)]; exists {
			t.Fatal("item 0 checkpoint was written after lease context ended")
		}
	})

	t.Run("provider_failure_not_reported_after_lease_ends", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			logf := opts.Logf
			opts.Logf = func(format string, args ...any) {
				logf(format, args...)
				if strings.HasPrefix(format, "batch.item_end ") {
					cancel()
				}
			}
		})

		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_end_before_overload", orderID, 2), nil)
		h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return http.StatusBadGateway, "", nil, trustedrouter.AuctionGrantOutcome{
				Authorized:        true,
				Failed:            true,
				ProviderAttempts:  1,
				ProviderRawStatus: 529,
				ProviderFailed:    true,
			}, nil
		}

		runAuctionTickAndWait(ctx, h.service)

		if got := countLogLines(h, "batch.item_end "); got != 1 {
			t.Fatalf("control: batch.item_end log lines = %d, want 1", got)
		}
		if len(h.grants.overloadReqs) != 0 {
			t.Fatalf("overload reports = %d after lease context ended, want 0", len(h.grants.overloadReqs))
		}
	})
}

// On checkpoint write errors during a grant run, runAuctionGrant stops starting
// further items, preserves an item whose result checkpoint succeeded even if
// its state summary write failed, reconciles ambiguous result writes against
// storage, and returns a non-ambiguous fatal storage/seal error so the grant is
// not settled prematurely.
func TestAuctionGrantCheckpointFailureHandling(t *testing.T) {
	t.Parallel()

	t.Run("state_summary_write_failure_stops_grant_but_settles_checkpointed_item", func(t *testing.T) {
		t.Parallel()
		var targetStateName string
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			baseStore := opts.Store
			opts.Store = &hookPutObjectStore{
				ObjectStore: baseStore,
				onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
					if targetStateName != "" && name == targetStateName {
						return StoredObject{}, errors.New("state summary write failed")
					}
					return baseStore.Put(ctx, name, data, cond)
				},
			}
		})

		created := h.createPoolBatch(t, validPoolCreateBody())
		targetStateName = auctionItemStateName(created.ID, 0)
		orderID := created.Pool.OrderID
		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_state_err", orderID, 2), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1 (must stop dispatching on store error)", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
			t.Fatalf("settle calls = %#v, want 1 with delivered_quantity 1", h.grants.settleReqs)
		}
		aj := readActiveAuctionJob(t, h, created.ID)
		if aj.RequestCounts.Completed != 1 || aj.NextAttemptAt != 0 {
			t.Fatalf("active job completed=%d next_attempt=%d, want 1 and 0", aj.RequestCounts.Completed, aj.NextAttemptAt)
		}
	})

	t.Run("ambiguous_result_write_not_landed_leaves_item_open_and_settles_zero", func(t *testing.T) {
		t.Parallel()
		var targetResultName string
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			baseStore := opts.Store
			opts.Store = &hookPutObjectStore{
				ObjectStore: baseStore,
				onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
					if targetResultName != "" && name == targetResultName {
						return StoredObject{}, errors.New("write timed out before reaching storage")
					}
					return baseStore.Put(ctx, name, data, cond)
				},
			}
		})

		created := h.createPoolBatch(t, validPoolCreateBody())
		targetResultName = auctionItemResultName(created.ID, 0)
		orderID := created.Pool.OrderID
		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_ambig_miss", orderID, 2), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle calls = %#v, want 1 with delivered_quantity 0", h.grants.settleReqs)
		}
		if _, exists := h.store.snapshotObjects()[auctionItemResultName(created.ID, 0)]; exists {
			t.Fatal("item 0 unexpectedly exists in storage")
		}
	})

	t.Run("ambiguous_result_write_that_landed_is_recovered_and_settled", func(t *testing.T) {
		t.Parallel()
		var targetResultName string
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			baseStore := opts.Store
			opts.Store = &hookPutObjectStore{
				ObjectStore: baseStore,
				onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
					if targetResultName != "" && name == targetResultName {
						// The first write lands; neither it nor any that
						// repeats it is answered.
						_, _ = baseStore.Put(ctx, name, data, cond)
						return StoredObject{}, errors.New("connection reset after storage accepted write")
					}
					return baseStore.Put(ctx, name, data, cond)
				},
			}
		})

		created := h.createPoolBatch(t, validPoolCreateBody())
		targetResultName = auctionItemResultName(created.ID, 0)
		orderID := created.Pool.OrderID
		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_ambig_landed", orderID, 2), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 {
			t.Fatalf("settle calls = %#v, want 1 with delivered_quantity 1", h.grants.settleReqs)
		}
		if _, hasState := h.store.snapshotObjects()[auctionItemStateName(created.ID, 0)]; !hasState {
			t.Fatal("recovered item 0 did not write its state checkpoint")
		}
	})

	t.Run("non_ambiguous_seal_failure_aborts_grant_without_settling", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
			baseProtector := opts.Protector
			opts.Protector = &hookSealProtector{
				Protector: baseProtector,
				onSeal: func(ctx context.Context, batchID, kind string, plaintext []byte) ([]byte, error) {
					if kind == itemResultKind(0) {
						return nil, errors.New("kms seal unavailable")
					}
					return baseProtector.Seal(ctx, batchID, kind, plaintext)
				},
			}
		})

		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_seal_err", orderID, 2), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return deliveredOutcome(g.Model)
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 0 {
			t.Fatalf("settle calls = %d after fatal checkpoint error, want 0", len(h.grants.settleReqs))
		}
		aj := readActiveAuctionJob(t, h, created.ID)
		if aj.NextAttemptAt <= h.clock.Now().Unix() {
			t.Fatalf("NextAttemptAt = %d, want scheduled retry after %d", aj.NextAttemptAt, h.clock.Now().Unix())
		}
		rec, err := h.service.getAuctionGrantRecord(t.Context(), created.ID, "grant_seal_err")
		if err != nil || rec.record.State != auctionGrantStateOpen {
			t.Fatalf("grant record = (%#v, %v), want state open", rec, err)
		}
	})
}

// startAuctionGrantRenewer marks an already-expired lease lost synchronously
// before returning, stops without another wait once a failed renewal ends at or
// past giveUpAt, and exits without retrying or marking lost when canceled while
// a renewal call is in flight.
func TestAuctionGrantRenewerBoundaryAndStopBehavior(t *testing.T) {
	t.Parallel()
	const batchID = "batch_pool_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const giveUpOffset = 570 * time.Second

	t.Run("already_expired_lease_is_lost_synchronously_on_start", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		for i := range 64 {
			ctx, cancel := context.WithCancel(t.Context())
			r := h.service.startAuctionGrantRenewer(ctx, batchID, "grant_expired_now", h.clock.Now().Add(-giveUpOffset))
			lostNow := r.lost()
			doneNow := false
			select {
			case <-r.done:
				doneNow = true
			default:
			}
			r.stop()
			cancel()
			if !lostNow || !doneNow {
				t.Fatalf("iteration %d: lost=%t done=%t immediately upon return, want true/true", i, lostNow, doneNow)
			}
		}
	})

	t.Run("failed_renewal_finishing_past_give_up_does_not_wait_again", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var mu sync.Mutex
		var waits []time.Duration
		h.service.auctionRenewWait = func(waitCtx context.Context, d time.Duration) error {
			mu.Lock()
			waits = append(waits, d)
			n := len(waits)
			mu.Unlock()
			if err := waitCtx.Err(); err != nil {
				return err
			}
			if n > 3 {
				cancel()
				return context.Canceled
			}
			if d > 0 {
				h.clock.Advance(d)
			}
			return nil
		}
		h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			// Advance past giveUpAt (200s + 400s = 600s > 570s) during the failed call.
			h.clock.Advance(400 * time.Second)
			return nil, errors.New("connection reset")
		}

		r := h.service.startAuctionGrantRenewer(ctx, batchID, "grant_slow_renew_err", h.clock.Now())
		select {
		case <-r.done:
		case <-time.After(10 * time.Second):
			cancel()
			t.Fatal("renewer did not exit after giveUpAt passed")
		}

		mu.Lock()
		gotWaits := append([]time.Duration(nil), waits...)
		mu.Unlock()

		if !r.lost() {
			t.Fatal("renewer.lost() = false after renewal failed past giveUpAt, want true")
		}
		if len(gotWaits) != 1 || gotWaits[0] != defaultAuctionGrantRenewInterval {
			t.Fatalf("waits = %v, want single initial interval wait and no wait past giveUpAt", gotWaits)
		}
	})

	for _, tc := range []struct {
		name     string
		renewErr error
	}{
		{
			name:     "canceled_during_in_flight_transient_error_does_not_wait_again",
			renewErr: context.Canceled,
		},
		{
			name: "canceled_during_in_flight_definite_refusal_does_not_mark_lost",
			renewErr: &trustedrouter.ControlPlaneError{
				StatusCode: http.StatusConflict,
				Type:       "grant_held_elsewhere",
				Message:    "lost",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var mu sync.Mutex
			var waits []time.Duration
			h.service.auctionRenewWait = func(waitCtx context.Context, d time.Duration) error {
				mu.Lock()
				waits = append(waits, d)
				n := len(waits)
				mu.Unlock()
				if err := waitCtx.Err(); err != nil {
					return err
				}
				if n > 3 {
					cancel()
					return context.Canceled
				}
				h.clock.Advance(d)
				return nil
			}
			h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
				cancel()
				return nil, tc.renewErr
			}

			r := h.service.startAuctionGrantRenewer(ctx, batchID, "grant_stop_inflight", h.clock.Now())
			select {
			case <-r.done:
			case <-time.After(10 * time.Second):
				cancel()
				t.Fatal("renewer did not exit after cancellation")
			}

			mu.Lock()
			gotWaits := append([]time.Duration(nil), waits...)
			mu.Unlock()

			if r.lost() {
				t.Fatal("renewer.lost() = true after context cancellation, want false")
			}
			if len(gotWaits) != 1 {
				t.Fatalf("waits = %v, want 1 (must exit immediately on waitCtx cancellation)", gotWaits)
			}
		})
	}
}

// executeAuctionGrantedItem emits no item_end log when the lease context has
// ended, logs success vs invalid_response based on whether a settled response
// decoded cleanly, and falls back to ProviderRawStatus on provider client
// errors only when the HTTP status is 0.
func TestAuctionExecuteGrantedItemLoggingAndClientErrorStatus(t *testing.T) {
	t.Parallel()

	t.Run("ended_lease_context_emits_no_item_end_log", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, makeNItemPoolBody(1))
		orderID := created.Pool.OrderID
		h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
		h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_step0_log", orderID, 1), nil)
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, _ string, g trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			cancel()
			return deliveredOutcome(g.Model)
		}

		runAuctionTickAndWait(ctx, h.service)

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("control: ExecuteGranted calls = %d, want 1", len(h.grantExec.calls))
		}
		if got := countLogLines(h, "batch.item_end "); got != 0 {
			t.Fatalf("batch.item_end log lines = %d after lease context ended, want 0; logs = %v", got, h.logLines())
		}
		if _, exists := h.store.snapshotObjects()[auctionItemResultName(created.ID, 0)]; exists {
			t.Fatal("item 0 checkpoint must not be written after lease context ended")
		}
	})

	for _, tc := range []struct {
		name            string
		respBody        []byte
		wantLogFragment string
		wantHasResponse bool
	}{
		{
			name:            "settled_valid_json_logs_success",
			respBody:        []byte(`{"id":"chatcmpl-ok","usage":{"prompt_tokens":10,"completion_tokens":5}}`),
			wantLogFragment: `outcome="success"`,
			wantHasResponse: true,
		},
		{
			name:            "settled_invalid_json_logs_invalid_response",
			respBody:        []byte(`not valid json`),
			wantLogFragment: `outcome="invalid_response"`,
			wantHasResponse: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			orderID := created.Pool.OrderID
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_log_outcome", orderID, 1), nil)
			h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusOK, "req-1", tc.respBody, trustedrouter.AuctionGrantOutcome{
					Authorized:       true,
					Settled:          true,
					ProviderAttempts: 1,
					ProviderAnswered: true,
					Usage:            trustedrouter.Usage{InputTokens: 10, OutputTokens: 5},
				}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			found := false
			for _, line := range h.logLines() {
				if strings.HasPrefix(line, "batch.item_end ") && strings.Contains(line, tc.wantLogFragment) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing batch.item_end log with %s; logs = %v", tc.wantLogFragment, h.logLines())
			}
			itemBytes, ok := h.store.snapshotObjects()[auctionItemResultName(created.ID, 0)]
			if !ok {
				t.Fatal("item 0 checkpoint missing")
			}
			cp, err := h.service.openAuctionItemResult(t.Context(), created.ID, 0, itemBytes)
			if err != nil {
				t.Fatalf("openAuctionItemResult: %v", err)
			}
			if (cp.Result.Response != nil) != tc.wantHasResponse {
				t.Fatalf("Result.Response != nil is %t, want %t", cp.Result.Response != nil, tc.wantHasResponse)
			}
		})
	}

	for _, tc := range []struct {
		name           string
		httpStatus     int
		rawStatus      int
		wantErrMessage string
		wantLogStatus  string
	}{
		{
			name:           "zero_http_status_falls_back_to_provider_raw_status",
			httpStatus:     0,
			rawStatus:      http.StatusUnprocessableEntity,
			wantErrMessage: "request failed with HTTP 422",
			wantLogStatus:  "status=422",
		},
		{
			name:           "nonzero_http_status_kept_over_provider_raw_status",
			httpStatus:     http.StatusBadRequest,
			rawStatus:      http.StatusUnprocessableEntity,
			wantErrMessage: "request failed with HTTP 400",
			wantLogStatus:  "status=400",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, makeNItemPoolBody(1))
			orderID := created.Pool.OrderID
			h.grants.readyFn = readyOrderFn(orderID, created.ID, nil)
			h.grants.claimFn = claimOnceFn(routableClaimedGrant("grant_client_err_status", orderID, 1), nil)
			h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return tc.httpStatus, "", nil, trustedrouter.AuctionGrantOutcome{
					Authorized:        true,
					Failed:            true,
					ProviderAttempts:  1,
					ProviderRawStatus: tc.rawStatus,
					ProviderFailed:    true,
				}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			found := false
			for _, line := range h.logLines() {
				if strings.HasPrefix(line, "batch.item_end ") && strings.Contains(line, tc.wantLogStatus) {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing batch.item_end log with %s; logs = %v", tc.wantLogStatus, h.logLines())
			}
			itemBytes, ok := h.store.snapshotObjects()[auctionItemResultName(created.ID, 0)]
			if !ok {
				t.Fatal("item 0 checkpoint missing")
			}
			cp, err := h.service.openAuctionItemResult(t.Context(), created.ID, 0, itemBytes)
			if err != nil {
				t.Fatalf("openAuctionItemResult: %v", err)
			}
			errMap, ok := cp.Result.Error.(map[string]any)
			if !ok || errMap["message"] != tc.wantErrMessage {
				t.Fatalf("item 0 error = %#v, want message %q", cp.Result.Error, tc.wantErrMessage)
			}
		})
	}
}
