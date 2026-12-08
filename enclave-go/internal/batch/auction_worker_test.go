package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fakeAuctionGrants struct {
	mu           sync.Mutex
	timeline     *[]string
	readyReqs    []trustedrouter.AuctionOrdersReadyRequest
	claimReqs    []trustedrouter.AuctionGrantsClaimRequest
	renewReqs    []trustedrouter.AuctionGrantRenewRequest
	settleReqs   []trustedrouter.AuctionGrantSettleRequest
	overloadReqs []trustedrouter.AuctionGrantOverloadRequest

	readyFn    func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error)
	claimFn    func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error)
	renewFn    func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error)
	settleFn   func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error)
	overloadFn func(context.Context, trustedrouter.AuctionGrantOverloadRequest) (*trustedrouter.AuctionGrantOverloadResult, error)
}

func (f *fakeAuctionGrants) AuctionOrdersReady(
	ctx context.Context,
	req trustedrouter.AuctionOrdersReadyRequest,
) (*trustedrouter.AuctionOrdersReadyResult, error) {
	f.mu.Lock()
	f.readyReqs = append(f.readyReqs, req)
	if f.timeline != nil {
		*f.timeline = append(*f.timeline, "orders.ready")
	}
	fn := f.readyFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &trustedrouter.AuctionOrdersReadyResult{}, nil
}

func (f *fakeAuctionGrants) AuctionGrantsClaim(
	ctx context.Context,
	req trustedrouter.AuctionGrantsClaimRequest,
) (*trustedrouter.AuctionGrantsClaimResult, error) {
	f.mu.Lock()
	f.claimReqs = append(f.claimReqs, req)
	if f.timeline != nil {
		*f.timeline = append(*f.timeline, "grants.claim:"+req.OrderID)
	}
	fn := f.claimFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &trustedrouter.AuctionGrantsClaimResult{}, nil
}

func (f *fakeAuctionGrants) AuctionGrantRenew(
	ctx context.Context,
	req trustedrouter.AuctionGrantRenewRequest,
) (*trustedrouter.AuctionGrantRenewResult, error) {
	f.mu.Lock()
	f.renewReqs = append(f.renewReqs, req)
	if f.timeline != nil {
		*f.timeline = append(*f.timeline, "grants.renew:"+req.GrantID)
	}
	fn := f.renewFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &trustedrouter.AuctionGrantRenewResult{LeaseExpiresAt: "2026-08-04T15:00:00Z"}, nil
}

func (f *fakeAuctionGrants) AuctionGrantSettle(
	ctx context.Context,
	req trustedrouter.AuctionGrantSettleRequest,
) (*trustedrouter.AuctionGrantSettleResult, error) {
	f.mu.Lock()
	f.settleReqs = append(f.settleReqs, req)
	if f.timeline != nil {
		*f.timeline = append(*f.timeline, "grants.settle:"+req.GrantID)
	}
	fn := f.settleFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &trustedrouter.AuctionGrantSettleResult{
		GrantID:              req.GrantID,
		Status:               "settled",
		ChargedMicrodollars:  5000,
		ProviderMicrodollars: 4000,
		FeeMicrodollars:      1000,
	}, nil
}

func (f *fakeAuctionGrants) AuctionGrantOverload(
	ctx context.Context,
	req trustedrouter.AuctionGrantOverloadRequest,
) (*trustedrouter.AuctionGrantOverloadResult, error) {
	f.mu.Lock()
	f.overloadReqs = append(f.overloadReqs, req)
	if f.timeline != nil {
		*f.timeline = append(*f.timeline, fmt.Sprintf("grants.overload:%s:%d", req.GrantID, req.StatusCode))
	}
	fn := f.overloadFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &trustedrouter.AuctionGrantOverloadResult{OfferPaused: false}, nil
}

func (f *fakeAuctionGrants) nonReadyCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.claimReqs) + len(f.renewReqs) + len(f.settleReqs) + len(f.overloadReqs)
}

type grantedExecCall struct {
	lookupHash     string
	endpoint       string
	body           []byte
	idempotencyKey string
	grant          trustedrouter.AuctionGrant
}

type fakeAuctionGrantExecutor struct {
	mu       sync.Mutex
	timeline *[]string
	calls    []grantedExecCall
	fn       func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error)
}

func (f *fakeAuctionGrantExecutor) ExecuteGranted(
	ctx context.Context,
	apiKeyLookupHash string,
	endpoint string,
	body []byte,
	idempotencyKey string,
	grant trustedrouter.AuctionGrant,
) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
	f.mu.Lock()
	f.calls = append(f.calls, grantedExecCall{
		lookupHash:     apiKeyLookupHash,
		endpoint:       endpoint,
		body:           append([]byte(nil), body...),
		idempotencyKey: idempotencyKey,
		grant:          grant,
	})
	if f.timeline != nil {
		*f.timeline = append(*f.timeline, "exec.granted:"+idempotencyKey)
	}
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, apiKeyLookupHash, endpoint, body, idempotencyKey, grant)
	}
	resp := fmt.Sprintf(`{"id":"chatcmpl-1","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`, grant.Model)
	return http.StatusOK, "req-granted", []byte(resp), trustedrouter.AuctionGrantOutcome{
		Authorized:       true,
		Settled:          true,
		ProviderAttempts: 1,
		ProviderAnswered: true,
		Usage: trustedrouter.Usage{
			InputTokens:  10,
			OutputTokens: 5,
		},
	}, nil
}

type ordinaryExecCall struct {
	lookupHash     string
	endpoint       string
	body           []byte
	idempotencyKey string
}

type fakeOrdinaryExecutor struct {
	mu    sync.Mutex
	calls []ordinaryExecCall
	fn    func(context.Context, string, string, []byte, string) (int, string, []byte, error)
}

func (f *fakeOrdinaryExecutor) Execute(
	ctx context.Context,
	apiKeyLookupHash string,
	endpoint string,
	body []byte,
	idempotencyKey string,
) (int, string, []byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, ordinaryExecCall{
		lookupHash:     apiKeyLookupHash,
		endpoint:       endpoint,
		body:           append([]byte(nil), body...),
		idempotencyKey: idempotencyKey,
	})
	fn := f.fn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, apiKeyLookupHash, endpoint, body, idempotencyKey)
	}
	return http.StatusOK, "req-spot", []byte(`{"id":"chatcmpl-spot","usage":{"prompt_tokens":8,"completion_tokens":4,"cost_microdollars":2500}}`), nil
}

// sealedTagProtector prefixes ciphertext with a kind tag so tests can prove
// grant records and checkpoints were passed through Protector.Seal/Open rather
// than written as plaintext JSON.
type sealedTagProtector struct{}

func (sealedTagProtector) Seal(_ context.Context, batchID, kind string, plaintext []byte) ([]byte, error) {
	header := fmt.Sprintf("SEALED|%s|%s|", batchID, kind)
	out := make([]byte, 0, len(header)+len(plaintext))
	out = append(out, header...)
	for _, b := range plaintext {
		out = append(out, b^0x5a)
	}
	return out, nil
}

func (sealedTagProtector) Open(_ context.Context, batchID, kind string, encoded []byte) ([]byte, error) {
	header := fmt.Sprintf("SEALED|%s|%s|", batchID, kind)
	if !bytes.HasPrefix(encoded, []byte(header)) {
		return nil, fmt.Errorf("unexpected sealed header for %s/%s", batchID, kind)
	}
	rest := encoded[len(header):]
	out := make([]byte, len(rest))
	for i, b := range rest {
		out[i] = b ^ 0x5a
	}
	return out, nil
}

type workerHarness struct {
	store     *recordingObjectStore
	protector Protector
	orders    *fakeAuctionOrders
	grants    *fakeAuctionGrants
	grantExec *fakeAuctionGrantExecutor
	ordExec   *fakeOrdinaryExecutor
	clock     *fakeClock
	logsMu    sync.Mutex
	logs      []string
	service   *Service
}

func newWorkerHarness(t *testing.T, opts ...func(*Options, *AuctionOptions)) *workerHarness {
	t.Helper()
	h := &workerHarness{
		store:     newRecordingObjectStore(nil),
		protector: sealedTagProtector{},
		orders:    &fakeAuctionOrders{},
		grants:    &fakeAuctionGrants{},
		grantExec: &fakeAuctionGrantExecutor{},
		ordExec:   &fakeOrdinaryExecutor{},
		clock:     newFakeClock(time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)),
	}
	aOpts := &AuctionOptions{
		Orders:   h.orders,
		Grants:   h.grants,
		Executor: h.grantExec,
		Route:    trustedrouter.ConfidentialAuctionRoute,
		CanDispatchPrepaid: func(provider string) bool {
			switch provider {
			case "openai", "deepinfra", "chutes":
				return true
			default:
				return false
			}
		},
	}
	svcOpts := Options{
		Store:         h.store,
		Protector:     h.protector,
		Keys:          allowKeys{"sk-tr-owner": true, "sk-tr-other": true},
		Executor:      h.ordExec,
		WorkerID:      "pool-worker-1",
		Concurrency:   2,
		JobWorkers:    2,
		PollInterval:  time.Hour,
		LeaseDuration: 2 * time.Minute,
		Now:           h.clock.Now,
		Logf: func(format string, args ...any) {
			h.logsMu.Lock()
			defer h.logsMu.Unlock()
			h.logs = append(h.logs, fmt.Sprintf(format, args...))
		},
		Auction: aOpts,
	}
	for _, fn := range opts {
		fn(&svcOpts, aOpts)
	}
	svc, err := New(svcOpts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	svc.auctionSleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	svc.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	svc.auctionRenewWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	h.service = svc
	return h
}

func (h *workerHarness) logLines() []string {
	h.logsMu.Lock()
	defer h.logsMu.Unlock()
	return append([]string(nil), h.logs...)
}

func (h *workerHarness) createPoolBatch(t *testing.T, body []byte) *Batch {
	t.Helper()
	b, apiErr := h.service.Create(t.Context(), "sk-tr-owner", body)
	if apiErr != nil {
		t.Fatalf("Create: %#v", apiErr)
	}
	return b
}

func runAuctionTickAndWait(ctx context.Context, svc *Service) time.Duration {
	wait := svc.runAuctionTick(ctx)
	svc.waitAuctionWorkerIdle()
	return wait
}

const auctionGrantStateDone = "done"

// storedAuctionItemResults returns every stored result object for (batchID, index)
// under any run name (and the old unnamed form).
func storedAuctionItemResults(objs map[string][]byte, batchID string, index int) map[string][]byte {
	prefix := fmt.Sprintf("%s%s/items/%08d.", auctionArtifactPrefix, batchID, index)
	var out map[string][]byte
	for name, data := range objs {
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".enc") {
			if out == nil {
				out = make(map[string][]byte)
			}
			out[name] = data
		}
	}
	return out
}

func hasStoredAuctionItemResult(objs map[string][]byte, batchID string, index int) bool {
	return len(storedAuctionItemResults(objs, batchID, index)) > 0
}

// readAuctionJob reads and decodes the active or terminal job object for batchID.
func readAuctionJob(t *testing.T, h *workerHarness, batchID string) auctionJob {
	t.Helper()
	stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(batchID))
	if errors.Is(err, ErrNotFound) {
		stored, err = h.store.inner.Get(t.Context(), auctionTerminalJobName(batchID))
	}
	if err != nil {
		t.Fatalf("read auction job %s: %v", batchID, err)
	}
	aj, err := decodeAuctionJob(stored.Data)
	if err != nil {
		t.Fatalf("decode auction job %s: %v", batchID, err)
	}
	return aj
}

// keptAuctionItemResult returns the checkpoint kept by the active or finished
// job for request index, or false when the job keeps no result for it.
func keptAuctionItemResult(t *testing.T, h *workerHarness, batchID string, index int) (auctionItemCheckpoint, bool) {
	t.Helper()
	aj := readAuctionJob(t, h, batchID)
	runs, err := decodeAuctionKeptResults(aj.KeptResults, aj.RequestCounts.Total)
	if err != nil {
		t.Fatalf("decodeAuctionKeptResults(%s): %v", batchID, err)
	}
	if index < 0 || index >= len(runs) || runs[index] == "" {
		return auctionItemCheckpoint{}, false
	}
	stored, err := h.store.inner.Get(t.Context(), auctionItemResultName(batchID, index, runs[index]))
	if err != nil {
		t.Fatalf("get kept result %s[%d] run %q: %v", batchID, index, runs[index], err)
	}
	cp, err := h.service.openAuctionItemResult(t.Context(), batchID, index, stored.Data)
	if err != nil {
		t.Fatalf("open kept result %s[%d] run %q: %v", batchID, index, runs[index], err)
	}
	return cp, true
}

// auctionGrantState returns the state of grantID as listed in the active or
// finished job: open, closing, unresolved, or done.
func auctionGrantState(t *testing.T, h *workerHarness, batchID, grantID string) string {
	t.Helper()
	aj := readAuctionJob(t, h, batchID)
	if entry, ok := findAuctionJobGrant(aj.Grants, grantID); ok {
		return entry.State
	}
	return auctionGrantStateDone
}

// seedAuctionKeptItem writes a result and state checkpoint under run and lists
// it as kept in the active job.
func seedAuctionKeptItem(
	t *testing.T,
	h *workerHarness,
	batchID string,
	index int,
	run string,
	result Result,
	grantID string,
	capped auctionCappedTokens,
) {
	t.Helper()
	st, err := h.service.storeAuctionItemCheckpoint(t.Context(), batchID, index, run, result, grantID, capped)
	if err != nil {
		t.Fatalf("seedAuctionKeptItem(%d): %v", index, err)
	}
	markAuctionJob(t, h, batchID, func(aj *auctionJob) {
		runs, decErr := decodeAuctionKeptResults(aj.KeptResults, aj.RequestCounts.Total)
		if decErr != nil {
			t.Fatalf("decodeAuctionKeptResults: %v", decErr)
		}
		wasKept := runs[index] != ""
		runs[index] = run
		states := make([]auctionItemState, aj.RequestCounts.Total)
		for i, r := range runs {
			if r != "" {
				states[i] = auctionItemState{finished: true, run: r}
			}
		}
		aj.KeptResults = encodeAuctionKeptResults(states)
		if !wasKept {
			if st.failed {
				aj.RequestCounts.Failed++
			} else {
				aj.RequestCounts.Completed++
			}
		}
	})
}

func failNextJobWrite(h *workerHarness, err error) {
	h.store.mu.Lock()
	h.store.failPutAt = h.store.putCount + 1
	h.store.failPutEnd = h.store.putCount + 1 + auctionWriteRepeats
	h.store.putErr = err
	h.store.mu.Unlock()
}

// manualDeadlineContext lets T8 trigger context.DeadlineExceeded deterministically
// without wall-clock timers or sleeping.
type manualDeadlineContext struct {
	context.Context
	mu   sync.Mutex
	done chan struct{}
	err  error
}

func newManualDeadlineContext(parent context.Context) *manualDeadlineContext {
	c := &manualDeadlineContext{
		Context: parent,
		done:    make(chan struct{}),
	}
	go func() {
		select {
		case <-parent.Done():
			c.fail(parent.Err())
		case <-c.done:
		}
	}()
	return c
}

func (c *manualDeadlineContext) fail(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	c.err = err
	close(c.done)
}

func (c *manualDeadlineContext) Expire() { c.fail(context.DeadlineExceeded) }
func (c *manualDeadlineContext) Cancel() { c.fail(context.Canceled) }
func (c *manualDeadlineContext) Done() <-chan struct{} {
	return c.done
}
func (c *manualDeadlineContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// T1: Quiet state for all three AuctionUnavailable kinds and plain 500.
func TestAuctionWorkerT1QuietState(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		err        error
		wantReason string
		wantStatus string
	}{
		{
			name:       "404_not_deployed",
			err:        &trustedrouter.ControlPlaneError{StatusCode: 404, Type: "", Body: "404 page not found"},
			wantReason: `reason="not_deployed"`,
		},
		{
			name:       "503_switched_off",
			err:        &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable", Message: "off"},
			wantReason: `reason="switched_off"`,
		},
		{
			name:       "transport_unreachable",
			err:        errors.New("dial tcp: connection refused"),
			wantReason: `reason="unreachable"`,
		},
		{
			name:       "plain_500",
			err:        &trustedrouter.ControlPlaneError{StatusCode: 500, Type: "internal_error", Message: "boom"},
			wantReason: `reason="error"`,
			wantStatus: "status=500",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				return nil, tc.err
			}

			ctx, cancel := context.WithCancel(t.Context())
			var waits []time.Duration
			h.service.auctionSleep = func(_ context.Context, d time.Duration) error {
				waits = append(waits, d)
				h.clock.Advance(d)
				if len(waits) >= 5 {
					cancel()
					return context.Canceled
				}
				return nil
			}

			h.service.auctionWorkerLoop(ctx)

			if len(h.grants.readyReqs) != 5 {
				t.Fatalf("orders/ready calls = %d, want 5", len(h.grants.readyReqs))
			}
			for i, w := range waits {
				if w != 60*time.Second {
					t.Fatalf("wait[%d] = %v, want 60s", i, w)
				}
			}
			if ops := h.store.snapshotOps(); len(ops) != 0 {
				t.Fatalf("store saw %d ops during quiet state: %#v", len(ops), ops)
			}
			if h.grants.nonReadyCalls() != 0 || h.orders.totalCalls() != 0 {
				t.Fatalf("non-ready calls = %d, order calls = %d, want 0/0", h.grants.nonReadyCalls(), h.orders.totalCalls())
			}
			logs := h.logLines()
			if len(logs) != 1 {
				t.Fatalf("log lines = %d, want 1: %v", len(logs), logs)
			}
			if !strings.Contains(logs[0], "batch.auction_quiet") || !strings.Contains(logs[0], tc.wantReason) {
				t.Fatalf("log line = %q, want batch.auction_quiet with %s", logs[0], tc.wantReason)
			}
			if tc.wantStatus != "" && !strings.Contains(logs[0], tc.wantStatus) {
				t.Fatalf("log line = %q, want %s", logs[0], tc.wantStatus)
			}
		})
	}

	t.Run("logs_only_on_reason_change_and_live_recovery", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		var currentErr error
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			if currentErr != nil {
				return nil, currentErr
			}
			return &trustedrouter.AuctionOrdersReadyResult{}, nil
		}

		currentErr = &trustedrouter.ControlPlaneError{StatusCode: 404}
		for range 3 {
			if w := h.service.runAuctionTick(t.Context()); w != 60*time.Second {
				t.Fatalf("quiet wait = %v, want 60s", w)
			}
		}
		currentErr = &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable"}
		for range 3 {
			if w := h.service.runAuctionTick(t.Context()); w != 60*time.Second {
				t.Fatalf("quiet wait = %v, want 60s", w)
			}
		}
		currentErr = nil
		for range 2 {
			if w := h.service.runAuctionTick(t.Context()); w != 15*time.Second {
				t.Fatalf("live wait = %v, want 15s", w)
			}
		}

		logs := h.logLines()
		if len(logs) != 3 {
			t.Fatalf("logs = %v, want 3 lines (not_deployed, switched_off, live)", logs)
		}
		if !strings.Contains(logs[0], `reason="not_deployed"`) ||
			!strings.Contains(logs[1], `reason="switched_off"`) ||
			logs[2] != "batch.auction_live" {
			t.Fatalf("unexpected transition logs: %v", logs)
		}
	})
}

// T2: Feature off (Auction == nil) makes no orders/ready call and touches no auction prefix;
// also verifies New rejects any missing required field on AuctionOptions.
func TestAuctionWorkerT2FeatureOffAndOptionsValidation(t *testing.T) {
	t.Parallel()

	t.Run("start_with_auction_nil_runs_no_auction_worker", func(t *testing.T) {
		t.Parallel()
		store := newRecordingObjectStore(nil)
		listedOrdinary := make(chan struct{}, 1)
		wrappedStore := &listSignalingStore{
			ObjectStore: store,
			onList: func(prefix string) {
				if prefix == activePrefix {
					select {
					case listedOrdinary <- struct{}{}:
					default:
					}
				}
			},
		}
		svc, err := New(Options{
			Store:         wrappedStore,
			Protector:     copyProtector{},
			Keys:          allowKeys{"sk-tr-owner": true},
			Executor:      &fakeOrdinaryExecutor{},
			PollInterval:  time.Hour,
			LeaseDuration: time.Minute,
			Auction:       nil,
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		var auctionSleepCalls atomic.Int64
		svc.auctionSleep = func(ctx context.Context, _ time.Duration) error {
			auctionSleepCalls.Add(1)
			return ctx.Err()
		}

		ctx, cancel := context.WithCancel(t.Context())
		svc.Start(ctx)
		<-listedOrdinary
		cancel()

		if auctionSleepCalls.Load() != 0 {
			t.Fatalf("auctionSleep called %d times with Auction=nil", auctionSleepCalls.Load())
		}
		for _, op := range store.snapshotOps() {
			if strings.HasPrefix(op.name, auctionActivePrefix) ||
				strings.HasPrefix(op.name, auctionTerminalPrefix) ||
				strings.HasPrefix(op.name, auctionArtifactPrefix) {
				t.Fatalf("store touched auction prefix with Auction=nil: %#v", op)
			}
		}
	})

	t.Run("new_refuses_missing_required_auction_fields", func(t *testing.T) {
		t.Parallel()
		base := func() AuctionOptions {
			return AuctionOptions{
				Orders:   &fakeAuctionOrders{},
				Grants:   &fakeAuctionGrants{},
				Executor: &fakeAuctionGrantExecutor{},
				Route:    trustedrouter.ConfidentialAuctionRoute,
			}
		}
		cases := []struct {
			name   string
			mutate func(*AuctionOptions)
		}{
			{"nil Orders", func(o *AuctionOptions) { o.Orders = nil }},
			{"nil Grants", func(o *AuctionOptions) { o.Grants = nil }},
			{"nil Executor", func(o *AuctionOptions) { o.Executor = nil }},
			{"nil Route", func(o *AuctionOptions) { o.Route = nil }},
		}
		for _, tc := range cases {
			a := base()
			tc.mutate(&a)
			_, err := New(Options{
				Store:     newMemoryObjectStore(),
				Protector: copyProtector{},
				Keys:      allowKeys{"sk-tr-owner": true},
				Executor:  &fakeOrdinaryExecutor{},
				Auction:   &a,
			})
			if err == nil {
				t.Fatalf("New accepted AuctionOptions with %s", tc.name)
			}
		}
	})
}

type listSignalingStore struct {
	ObjectStore
	onList func(prefix string)
}

func (s *listSignalingStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if s.onList != nil {
		s.onList(prefix)
	}
	return s.ObjectStore.List(ctx, prefix, limit, pageToken)
}

// T3: One grant, two items end-to-end through the worker, GET returns both
// results with no provider leaked anywhere.
func TestAuctionWorkerT3OneGrantTwoItems(t *testing.T) {
	t.Parallel()

	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID

	h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{
			Orders: []trustedrouter.AuctionReadyOrder{
				{OrderID: orderID, BatchID: created.ID, Grade: "professional", OfferedGrants: 1, OfferedQuantity: 2},
			},
		}, nil
	}
	var claimed atomic.Int32
	h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if req.OrderID != orderID || req.GatewayID != "pool:"+created.ID || req.Limit != 100 || req.LeaseSeconds != 600 {
			t.Errorf("unexpected claim req: %#v", req)
		}
		if claimed.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{
			Grants: []trustedrouter.AuctionClaimedGrant{
				{
					GrantID:        "grant_t3_1",
					OrderID:        orderID,
					Quantity:       2,
					Price:          987654,
					Model:          "moonshotai/kimi-k3",
					Provider:       "chutes",
					RevealProvider: false,
					LeaseExpiresAt: "2026-08-04T12:10:00Z",
				},
			},
		}, nil
	}

	h.grantExec.fn = func(
		ctx context.Context,
		lookupHash string,
		endpoint string,
		body []byte,
		idempotencyKey string,
		grant trustedrouter.AuctionGrant,
	) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		// Verify active job lease is held during execution.
		activeObj, err := h.store.inner.Get(ctx, auctionActiveJobName(created.ID))
		if err != nil {
			t.Errorf("active job missing during execution: %v", err)
		} else {
			aj, decErr := decodeAuctionJob(activeObj.Data)
			if decErr != nil || aj.LeaseOwner != "pool-worker-1" || aj.LeaseUntil <= h.clock.Now().Unix() {
				t.Errorf("job lease not held during execution: %#v err=%v", aj, decErr)
			}
		}
		// Verify grant record already written and sealed before execution.
		grantObj, err := h.store.inner.Get(ctx, auctionGrantRecordName(created.ID, "grant_t3_1"))
		if err != nil {
			t.Errorf("grant record not written before execution: %v", err)
		} else if bytes.Contains(grantObj.Data, []byte("chutes")) {
			t.Errorf("grant record was not sealed (contains plaintext provider)")
		}

		wantGrant := trustedrouter.AuctionGrant{
			GrantID:        "grant_t3_1",
			OrderID:        orderID,
			WorkspaceID:    "ws_buyer_1",
			Provider:       "chutes",
			Model:          "moonshotai/kimi-k3",
			UpstreamModel:  "moonshotai/Kimi-K3-TEE",
			EndpointID:     "moonshotai/kimi-k3@chutes/prepaid",
			RevealProvider: false,
		}
		if grant != wantGrant {
			t.Errorf("grant = %#v, want %#v", grant, wantGrant)
		}
		if lookupHash != trustedrouter.LookupHash("sk-tr-owner") || endpoint != "/v1/chat/completions" {
			t.Errorf("lookupHash=%q endpoint=%q", lookupHash, endpoint)
		}

		idx := 0
		if strings.HasSuffix(idempotencyKey, ":1") {
			idx = 1
		}
		// Return output > bound[1] on item 1 (bound[1] is 512) to also check capping.
		outTok := 100
		if idx == 1 {
			outTok = 900
		}
		resp := fmt.Sprintf(`{"id":"chatcmpl-%d","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":"answer-%d"}}],"usage":{"prompt_tokens":20,"completion_tokens":%d}}`, idx, grant.Model, idx, outTok)
		return http.StatusOK, fmt.Sprintf("req-%d", idx), []byte(resp), trustedrouter.AuctionGrantOutcome{
			Authorized:       true,
			Settled:          true,
			ProviderAttempts: 1,
			ProviderAnswered: true,
			Usage: trustedrouter.Usage{
				InputTokens:          20,
				CacheReadInputTokens: 5,
				OutputTokens:         outTok,
			},
		}, nil
	}

	h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		return &trustedrouter.AuctionGrantSettleResult{
			GrantID:              req.GrantID,
			Status:               "settled",
			ChargedMicrodollars:  7500,
			ProviderMicrodollars: 6000,
			FeeMicrodollars:      1500,
		}, nil
	}

	runAuctionTickAndWait(t.Context(), h.service)

	if len(h.grantExec.calls) != 2 {
		t.Fatalf("ExecuteGranted calls = %d, want 2", len(h.grantExec.calls))
	}
	if len(h.grants.settleReqs) != 1 {
		t.Fatalf("grants/settle calls = %d, want 1", len(h.grants.settleReqs))
	}
	// Item 0: input=15, cached=5, output=100; Item 1: input=15, cached=5, output=min(900, 512)=512.
	wantSettle := trustedrouter.AuctionGrantSettleRequest{
		GrantID:           "grant_t3_1",
		GatewayID:         "pool:" + created.ID,
		DeliveredQuantity: 2,
		InputTokens:       30,
		CachedTokens:      10,
		OutputTokens:      612,
	}
	if h.grants.settleReqs[0] != wantSettle {
		t.Fatalf("settle req = %#v, want %#v", h.grants.settleReqs[0], wantSettle)
	}

	// Verify checkpoints exist under auction prefix only and active job is deleted.
	objs := h.store.snapshotObjects()
	if _, exists := objs[auctionActiveJobName(created.ID)]; exists {
		t.Fatalf("active auction job still exists after completion")
	}
	if _, exists := objs[auctionTerminalJobName(created.ID)]; !exists {
		t.Fatalf("terminal auction job missing")
	}
	for name := range objs {
		for _, ordPrefix := range []string{activePrefix, terminalPrefix, artifactPrefix} {
			if strings.HasPrefix(name, ordPrefix) {
				t.Fatalf("object written under ordinary prefix %q: %q", ordPrefix, name)
			}
		}
	}

	// Verify GET serves both results with model named and NO provider / upstream / endpoint / price anywhere.
	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil {
		t.Fatalf("GET completed batch: %#v", apiErr)
	}
	if got.Status != StatusCompleted || len(got.Results) != 2 {
		t.Fatalf("got batch = %#v", got)
	}
	if got.Usage == nil || got.Usage.Cost != 0.0075 || got.Usage.PromptTokens != 40 || got.Usage.CompletionTokens != 612 || got.Usage.TotalTokens != 652 {
		t.Fatalf("got usage = %#v, want Cost=0.0075 PromptTokens=40 CompletionTokens=612 TotalTokens=652", got.Usage)
	}
	foundCompletedLog := false
	for _, line := range h.logLines() {
		if strings.Contains(line, "batch.auction_completed") && strings.Contains(line, "cost_microdollars=7500") {
			foundCompletedLog = true
		}
	}
	if !foundCompletedLog {
		t.Fatalf("missing batch.auction_completed log with cost_microdollars=7500: %v", h.logLines())
	}
	if got.Results[0].CustomID != "secret-custom-0" || got.Results[1].CustomID != "secret-custom-1" {
		t.Fatalf("results order wrong: %#v", got.Results)
	}
	wireBytes, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"chutes", "Kimi-K3-TEE", "prepaid", "987654", "grant_t3_1"} {
		if bytes.Contains(wireBytes, []byte(secret)) {
			t.Fatalf("GET response leaked %q: %s", secret, string(wireBytes))
		}
	}
	if !bytes.Contains(wireBytes, []byte("moonshotai/kimi-k3")) {
		t.Fatalf("GET response missing model name: %s", string(wireBytes))
	}

	// Privacy check on all logs.
	for _, line := range h.logLines() {
		for _, secret := range []string{"sk-tr-owner", trustedrouter.LookupHash("sk-tr-owner"), "secret-custom-0", "secret-prompt-alpha", "answer-0", "chutes", "Kimi-K3-TEE"} {
			if strings.Contains(line, secret) {
				t.Fatalf("log line %q leaked %q", line, secret)
			}
		}
	}
}

// T4: Token caps across prompt, cache reads, completion, and both InputExcludesCache conventions.
func TestAuctionWorkerT4TokenCaps(t *testing.T) {
	t.Parallel()

	bound := trustedrouter.AuctionRequestBound{100, 50}
	cases := []struct {
		name  string
		usage trustedrouter.Usage
		want  auctionCappedTokens
	}{
		{
			name: "within_bounds_includes_cache",
			usage: trustedrouter.Usage{
				InputTokens:          80,
				CacheReadInputTokens: 30,
				OutputTokens:         40,
				ReasoningTokens:      25, // subset of OutputTokens, must not double-count
			},
			want: auctionCappedTokens{Input: 50, Cached: 30, Output: 40},
		},
		{
			name: "prompt_above_I_includes_cache",
			usage: trustedrouter.Usage{
				InputTokens:          180,
				CacheReadInputTokens: 40,
				OutputTokens:         30,
			},
			want: auctionCappedTokens{Input: 60, Cached: 40, Output: 30},
		},
		{
			name: "cache_reads_above_prompt_and_I_includes_cache",
			usage: trustedrouter.Usage{
				InputTokens:          200,
				CacheReadInputTokens: 150,
				OutputTokens:         10,
			},
			want: auctionCappedTokens{Input: 0, Cached: 100, Output: 10},
		},
		{
			name: "cache_reads_exceeds_reported_input_includes_cache",
			usage: trustedrouter.Usage{
				InputTokens:          60,
				CacheReadInputTokens: 90,
				OutputTokens:         10,
			},
			want: auctionCappedTokens{Input: 0, Cached: 60, Output: 10},
		},
		{
			name: "completion_above_M",
			usage: trustedrouter.Usage{
				InputTokens:  50,
				OutputTokens: 120,
			},
			want: auctionCappedTokens{Input: 50, Cached: 0, Output: 50},
		},
		{
			name: "input_excludes_cache_within_bounds",
			usage: trustedrouter.Usage{
				InputTokens:              30,
				CacheReadInputTokens:     40,
				CacheCreationInputTokens: 20,
				OutputTokens:             45,
				InputExcludesCache:       true,
			},
			// P = 30+40+20 = 90 <= 100; cached = min(40, 90) = 40; input = 90 - 40 = 50.
			want: auctionCappedTokens{Input: 50, Cached: 40, Output: 45},
		},
		{
			name: "input_excludes_cache_above_I",
			usage: trustedrouter.Usage{
				InputTokens:              50,
				CacheReadInputTokens:     80,
				CacheCreationInputTokens: 40,
				OutputTokens:             75,
				InputExcludesCache:       true,
			},
			// P = 170 -> prompt = 100; cached = min(80, 100) = 80; input = 20; output = 50.
			want: auctionCappedTokens{Input: 20, Cached: 80, Output: 50},
		},
		{
			name: "input_excludes_cache_reads_above_I",
			usage: trustedrouter.Usage{
				InputTokens:              20,
				CacheReadInputTokens:     130,
				CacheCreationInputTokens: 10,
				OutputTokens:             10,
				InputExcludesCache:       true,
			},
			// P = 160 -> prompt = 100; cached = min(130, 100) = 100; input = 0.
			want: auctionCappedTokens{Input: 0, Cached: 100, Output: 10},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := capAuctionTokens(tc.usage, bound)
			if got != tc.want {
				t.Fatalf("capAuctionTokens = %#v, want %#v", got, tc.want)
			}
			if got.Input+got.Cached > bound[0] || got.Output > bound[1] || got.Input < 0 || got.Cached < 0 || got.Output < 0 {
				t.Fatalf("cap invariant violated: got=%#v bound=%v", got, bound)
			}
		})
	}
}

// T5: Unroutable (provider, model) pair runs nothing and settles with zero.
func TestAuctionWorkerT5UnroutableGrantSettlesZero(t *testing.T) {
	t.Parallel()

	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID

	h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{
			Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
		}, nil
	}
	var claims atomic.Int32
	h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claims.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{
			Grants: []trustedrouter.AuctionClaimedGrant{
				{
					GrantID:  "grant_unroutable",
					OrderID:  orderID,
					Quantity: 2,
					Model:    "openai/gpt-4o",
					Provider: "openai",
				},
			},
		}, nil
	}

	runAuctionTickAndWait(t.Context(), h.service)

	if len(h.grantExec.calls) != 0 {
		t.Fatalf("ExecuteGranted calls = %d, want 0", len(h.grantExec.calls))
	}
	if len(h.grants.settleReqs) != 1 {
		t.Fatalf("settle calls = %d, want 1", len(h.grants.settleReqs))
	}
	want := trustedrouter.AuctionGrantSettleRequest{
		GrantID:           "grant_unroutable",
		GatewayID:         "pool:" + created.ID,
		DeliveredQuantity: 0,
	}
	if h.grants.settleReqs[0] != want {
		t.Fatalf("settle req = %#v, want %#v", h.grants.settleReqs[0], want)
	}
	foundLog := false
	for _, line := range h.logLines() {
		if strings.Contains(line, "batch.auction_grant_unroutable") {
			foundLog = true
			if !strings.Contains(line, "grant_unroutable") || !strings.Contains(line, "openai/gpt-4o") {
				t.Fatalf("unroutable log missing expected fields: %q", line)
			}
			if strings.Contains(line, `provider=`) {
				t.Fatalf("unroutable log leaked provider field: %q", line)
			}
		}
	}
	if !foundLog {
		t.Fatalf("missing batch.auction_grant_unroutable log line: %v", h.logLines())
	}
}

func TestAuctionWorkerOpenGrantRouting(t *testing.T) {
	t.Parallel()

	openPoolCreateBody := func() []byte {
		return []byte(`{
			"endpoint": "/v1/chat/completions",
			"model": "professional",
			"pool": {
				"max_price": "85%",
				"finish_within": "4h",
				"on_deadline": "spot",
				"min_privacy": "open"
			},
			"requests": [
				{"custom_id": "open-item-0", "body": {"messages": [{"role": "user", "content": "first prompt"}]}},
				{"custom_id": "open-item-1", "body": {"messages": [{"role": "user", "content": "second prompt"}], "max_tokens": 512}}
			]
		}`)
	}

	t.Run("confidential_order_uncompiled_pair_with_upstream_model_is_unroutable", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:       "grant_conf_uncompiled",
						OrderID:       orderID,
						Quantity:      2,
						Model:         "openai/gpt-4o",
						UpstreamModel: "gpt-4o-2026",
						Provider:      "openai",
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle reqs = %#v, want 1 with delivered=0", h.grants.settleReqs)
		}
		if got := countLogLines(h, "batch.auction_grant_unroutable "); got != 1 {
			t.Fatalf("unroutable log lines = %d, want 1", got)
		}
	})

	t.Run("open_order_uncompiled_pair_with_upstream_model_runs_open_grant", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:        "grant_open_uncompiled",
						OrderID:        orderID,
						Quantity:       2,
						Model:          "openai/gpt-4o",
						UpstreamModel:  "gpt-4o-2026",
						Provider:       "openai",
						RevealProvider: true,
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 2 {
			t.Fatalf("ExecuteGranted calls = %d, want 2", len(h.grantExec.calls))
		}
		wantGrant := trustedrouter.AuctionGrant{
			GrantID:        "grant_open_uncompiled",
			OrderID:        orderID,
			WorkspaceID:    "ws_buyer_1",
			Provider:       "openai",
			Model:          "openai/gpt-4o",
			UpstreamModel:  "gpt-4o-2026",
			EndpointID:     "openai/gpt-4o@openai/prepaid",
			RevealProvider: true,
			Open:           true,
		}
		for i, call := range h.grantExec.calls {
			if call.grant != wantGrant {
				t.Fatalf("call[%d].grant = %#v, want %#v", i, call.grant, wantGrant)
			}
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
			t.Fatalf("settle reqs = %#v, want 1 with delivered=2", h.grants.settleReqs)
		}
		if len(h.grants.overloadReqs) != 0 {
			t.Fatalf("overload reqs = %#v, want 0", h.grants.overloadReqs)
		}
	})

	t.Run("open_order_unknown_provider_is_unroutable_with_no_overload", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:       "grant_open_unknown_provider",
						OrderID:       orderID,
						Quantity:      2,
						Model:         "vendor/new-model",
						UpstreamModel: "new-model-v1",
						Provider:      "future-provider",
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle reqs = %#v, want 1 with delivered=0", h.grants.settleReqs)
		}
		if len(h.grants.overloadReqs) != 0 {
			t.Fatalf("overload reqs = %#v, want 0", h.grants.overloadReqs)
		}
		if got := countLogLines(h, "batch.auction_grant_unroutable "); got != 1 {
			t.Fatalf("unroutable log lines = %d, want 1", got)
		}
	})

	t.Run("open_order_nil_can_dispatch_is_unroutable", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(_ *Options, a *AuctionOptions) {
			a.CanDispatchPrepaid = nil
		})
		created := h.createPoolBatch(t, openPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:       "grant_open_nil_check",
						OrderID:       orderID,
						Quantity:      2,
						Model:         "openai/gpt-4o",
						UpstreamModel: "gpt-4o-2026",
						Provider:      "openai",
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle reqs = %#v, want 1 with delivered=0", h.grants.settleReqs)
		}
		if len(h.grants.overloadReqs) != 0 {
			t.Fatalf("overload reqs = %#v, want 0", h.grants.overloadReqs)
		}
		if got := countLogLines(h, "batch.auction_grant_unroutable "); got != 1 {
			t.Fatalf("unroutable log lines = %d, want 1", got)
		}
	})

	t.Run("open_order_compiled_pair_uses_compiled_upstream_with_open_false", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:       "grant_open_compiled",
						OrderID:       orderID,
						Quantity:      2,
						Model:         "moonshotai/kimi-k3",
						UpstreamModel: "different-upstream-from-control-plane",
						Provider:      "chutes",
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 2 {
			t.Fatalf("ExecuteGranted calls = %d, want 2", len(h.grantExec.calls))
		}
		wantGrant := trustedrouter.AuctionGrant{
			GrantID:        "grant_open_compiled",
			OrderID:        orderID,
			WorkspaceID:    "ws_buyer_1",
			Provider:       "chutes",
			Model:          "moonshotai/kimi-k3",
			UpstreamModel:  "moonshotai/Kimi-K3-TEE",
			EndpointID:     "moonshotai/kimi-k3@chutes/prepaid",
			RevealProvider: false,
			Open:           false,
		}
		for i, call := range h.grantExec.calls {
			if call.grant != wantGrant {
				t.Fatalf("call[%d].grant = %#v, want %#v", i, call.grant, wantGrant)
			}
		}
	})

	t.Run("open_order_compiled_pair_with_surrounding_spaces_runs_compiled_confidential", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:       "grant_open_compiled_spaces",
						OrderID:       orderID,
						Quantity:      2,
						Model:         " moonshotai/kimi-k3 ",
						UpstreamModel: "different-upstream-from-control-plane",
						Provider:      "  chutes\t",
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 2 {
			t.Fatalf("ExecuteGranted calls = %d, want 2", len(h.grantExec.calls))
		}
		wantGrant := trustedrouter.AuctionGrant{
			GrantID:        "grant_open_compiled_spaces",
			OrderID:        orderID,
			WorkspaceID:    "ws_buyer_1",
			Provider:       "chutes",
			Model:          "moonshotai/kimi-k3",
			UpstreamModel:  "moonshotai/Kimi-K3-TEE",
			EndpointID:     "moonshotai/kimi-k3@chutes/prepaid",
			RevealProvider: false,
			Open:           false,
		}
		for i, call := range h.grantExec.calls {
			if call.grant != wantGrant {
				t.Fatalf("call[%d].grant = %#v, want %#v", i, call.grant, wantGrant)
			}
		}
	})

	t.Run("direct_runAuctionGrant_pins_min_privacy_open_clause", func(t *testing.T) {
		t.Parallel()
		runDirect := func(t *testing.T, minPrivacy string) (*workerHarness, error) {
			t.Helper()
			h := newWorkerHarness(t)
			// Return a local refusal so a dispatched call never writes to storage.
			h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadGateway, "", nil, trustedrouter.AuctionGrantOutcome{}, nil
			}
			leaseCtx, cancelLease := context.WithCancel(t.Context())
			defer cancelLease()
			lease := &auctionJobLease{service: h.service, claimGeneration: 1}
			lease.leaseUntil.Store(h.clock.Now().Add(time.Hour).Unix())
			aj := auctionJob{
				Batch: Batch{
					ID:       "batch_pool_direct_min_privacy",
					Endpoint: "/v1/chat/completions",
				},
				OrderID:     "order_direct_min_privacy",
				WorkspaceID: "ws_buyer_1",
				State:       auctionStateRegisteredOpen,
				MinPrivacy:  minPrivacy,
			}
			payload := auctionEncryptedPayload{
				APIKeyLookupHash: "hash",
				Requests:         []Request{{CustomID: "r0", Body: json.RawMessage(`{"messages":[{"role":"user","content":"hi"}]}`)}},
				Bounds:           []trustedrouter.AuctionRequestBound{{16, 16}},
			}
			states := make([]auctionItemState, 1)
			pending := []int{0}
			grant := trustedrouter.AuctionClaimedGrant{
				GrantID:       "grant_direct_min_privacy",
				OrderID:       aj.OrderID,
				Quantity:      1,
				Model:         "openai/gpt-4o",
				UpstreamModel: "gpt-4o-2026",
				Provider:      "openai",
			}
			err := h.service.runAuctionGrant(leaseCtx, cancelLease, lease, aj, payload, states, &pending, grant, nil)
			return h, err
		}

		// State registered_open with min_privacy confidential must still refuse an open grant.
		hConf, err := runDirect(t, auctionMinPrivacyConfidential)
		if err != nil {
			t.Fatalf("runAuctionGrant(confidential): %v", err)
		}
		if len(hConf.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0 when MinPrivacy=confidential", len(hConf.grantExec.calls))
		}
		if got := countLogLines(hConf, "batch.auction_grant_unroutable "); got != 1 {
			t.Fatalf("unroutable log lines = %d, want 1", got)
		}

		// Flipping only MinPrivacy to open dispatches the open grant, pinning the clause.
		hOpen, err := runDirect(t, auctionMinPrivacyOpen)
		if err != nil {
			t.Fatalf("runAuctionGrant(open): %v", err)
		}
		if len(hOpen.grantExec.calls) != 1 || !hOpen.grantExec.calls[0].grant.Open {
			t.Fatalf("ExecuteGranted calls = %#v, want 1 open grant call when MinPrivacy=open", hOpen.grantExec.calls)
		}
	})

	t.Run("open_order_uncompiled_pair_empty_upstream_model_is_unroutable", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:       "grant_open_empty_upstream",
						OrderID:       orderID,
						Quantity:      2,
						Model:         "openai/gpt-4o",
						UpstreamModel: "",
						Provider:      "openai",
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle reqs = %#v, want 1 with delivered=0", h.grants.settleReqs)
		}
		if got := countLogLines(h, "batch.auction_grant_unroutable "); got != 1 {
			t.Fatalf("unroutable log lines = %d, want 1", got)
		}
	})

	t.Run("open_order_in_registered_2_state_uncompiled_pair_is_unroutable", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openPoolCreateBody())
		orderID := created.Pool.OrderID
		// Simulate an open order placed before this release: sits in the plain
		// book under registered_2, so only compiled confidential routes may run.
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
			aj.State = auctionStateRegistered
		})

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:       "grant_legacy_open_uncompiled",
						OrderID:       orderID,
						Quantity:      2,
						Model:         "openai/gpt-4o",
						UpstreamModel: "gpt-4o-2026",
						Provider:      "openai",
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle reqs = %#v, want 1 with delivered=0", h.grants.settleReqs)
		}
		if got := countLogLines(h, "batch.auction_grant_unroutable "); got != 1 {
			t.Fatalf("unroutable log lines = %d, want 1", got)
		}
	})

	t.Run("open_order_in_registered_2_state_compiled_pair_runs_confidential", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, openPoolCreateBody())
		orderID := created.Pool.OrderID
		markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
			aj.State = auctionStateRegistered
		})

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:       "grant_legacy_open_compiled",
						OrderID:       orderID,
						Quantity:      2,
						Model:         "moonshotai/kimi-k3",
						UpstreamModel: "different-upstream-from-control-plane",
						Provider:      "chutes",
					},
				},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 2 {
			t.Fatalf("ExecuteGranted calls = %d, want 2", len(h.grantExec.calls))
		}
		for i, call := range h.grantExec.calls {
			if call.grant.Open || call.grant.UpstreamModel != "moonshotai/Kimi-K3-TEE" {
				t.Fatalf("call[%d].grant = %#v, want compiled confidential grant", i, call.grant)
			}
		}
	})
}

// T6: Provider failed (with status 529 and with status 0 -> 504).
func TestAuctionWorkerT6ProviderFailedOverloadAndStopGrant(t *testing.T) {
	t.Parallel()

	threeReqBody := []byte(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {"max_price": "85%", "finish_within": "4h", "on_deadline": "spot"},
		"requests": [
			{"custom_id": "r0", "body": {"messages": [{"role": "user", "content": "zero"}]}},
			{"custom_id": "r1", "body": {"messages": [{"role": "user", "content": "one"}]}},
			{"custom_id": "r2", "body": {"messages": [{"role": "user", "content": "two"}]}}
		]
	}`)

	for _, tc := range []struct {
		name           string
		rawStatus      int
		wantReportCode int
	}{
		{"status_529", 529, 529},
		{"status_zero_reports_504", 0, 504},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
				opts.Concurrency = 1
			})
			created := h.createPoolBatch(t, threeReqBody)
			orderID := created.Pool.OrderID

			h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				return &trustedrouter.AuctionOrdersReadyResult{
					Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
				}, nil
			}
			var claims atomic.Int32
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if claims.Add(1) > 1 {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{{
						GrantID:  "grant_t6",
						OrderID:  orderID,
						Quantity: 3,
						Model:    "moonshotai/kimi-k3",
						Provider: "chutes",
					}},
				}, nil
			}
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				if strings.HasSuffix(key, ":0") {
					return http.StatusOK, "req-0", []byte(`{"id":"c0","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":12,"completion_tokens":8}}`), trustedrouter.AuctionGrantOutcome{
						Authorized:       true,
						Settled:          true,
						ProviderAttempts: 1,
						ProviderAnswered: true,
						Usage:            trustedrouter.Usage{InputTokens: 12, OutputTokens: 8},
					}, nil
				}
				return http.StatusBadGateway, "", []byte(`{"error":{"message":"upstream down"}}`), trustedrouter.AuctionGrantOutcome{
					Authorized:        true,
					Failed:            true,
					ProviderAttempts:  1,
					ProviderRawStatus: tc.rawStatus,
					ProviderAnswered:  false,
					ProviderFailed:    true,
				}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.grantExec.calls) != 2 {
				t.Fatalf("ExecuteGranted calls = %d, want 2 (item 2 must not start)", len(h.grantExec.calls))
			}
			if len(h.grants.overloadReqs) != 1 {
				t.Fatalf("overload calls = %d, want 1", len(h.grants.overloadReqs))
			}
			wantOverload := trustedrouter.AuctionGrantOverloadRequest{
				GrantID:    "grant_t6",
				GatewayID:  "pool:" + created.ID,
				StatusCode: tc.wantReportCode,
				Detail:     "",
			}
			if h.grants.overloadReqs[0] != wantOverload {
				t.Fatalf("overload req = %#v, want %#v", h.grants.overloadReqs[0], wantOverload)
			}
			if len(h.grants.settleReqs) != 1 {
				t.Fatalf("settle calls = %d, want 1", len(h.grants.settleReqs))
			}
			if h.grants.settleReqs[0].DeliveredQuantity != 1 || h.grants.settleReqs[0].InputTokens != 12 || h.grants.settleReqs[0].OutputTokens != 8 {
				t.Fatalf("settle req = %#v, want delivered=1 in=12 out=8", h.grants.settleReqs[0])
			}
			// Item 0 must be kept; item 1 and 2 must remain uncheckpointed.
			objs := h.store.snapshotObjects()
			if _, ok := keptAuctionItemResult(t, h, created.ID, 0); !ok {
				t.Fatalf("item 0 checkpoint missing")
			}
			if hasStoredAuctionItemResult(objs, created.ID, 1) {
				t.Fatalf("failed-provider item 1 must not be checkpointed")
			}
			if _, ok := objs[auctionTerminalJobName(created.ID)]; ok {
				t.Fatalf("batch must not finish while items are pending")
			}
		})
	}
}

// T7: Provider 400/413/415/422 -> final error checkpoint, delivered with zero tokens, no overload.
func TestAuctionWorkerT7InvalidRequestStatusesFinalError(t *testing.T) {
	t.Parallel()

	for _, status := range []int{400, 413, 415, 422} {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
				opts.Concurrency = 1
			})
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID

			h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
				return &trustedrouter.AuctionOrdersReadyResult{
					Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
				}, nil
			}
			var claims atomic.Int32
			h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if claims.Add(1) > 1 {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{{
						GrantID:  "grant_t7",
						OrderID:  orderID,
						Quantity: 2,
						Model:    "moonshotai/kimi-k3",
						Provider: "chutes",
					}},
				}, nil
			}
			h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				if strings.HasSuffix(key, ":0") {
					return status, "", []byte(`{"error":{"message":"bad request input","type":"invalid_request_error"}}`), trustedrouter.AuctionGrantOutcome{
						Authorized:        true,
						Failed:            true,
						ProviderAttempts:  1,
						ProviderRawStatus: status,
						ProviderFailed:    true,
					}, nil
				}
				return http.StatusOK, "req-1", []byte(`{"id":"c1","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":10,"completion_tokens":5}}`), trustedrouter.AuctionGrantOutcome{
					Authorized:       true,
					Settled:          true,
					ProviderAttempts: 1,
					ProviderAnswered: true,
					Usage:            trustedrouter.Usage{InputTokens: 10, OutputTokens: 5},
				}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.grants.overloadReqs) != 0 {
				t.Fatalf("overload calls = %d, want 0 for HTTP %d", len(h.grants.overloadReqs), status)
			}
			if len(h.grants.settleReqs) != 1 {
				t.Fatalf("settle calls = %d, want 1", len(h.grants.settleReqs))
			}
			want := trustedrouter.AuctionGrantSettleRequest{
				GrantID:           "grant_t7",
				GatewayID:         "pool:" + created.ID,
				DeliveredQuantity: 2,
				InputTokens:       10,
				OutputTokens:      5,
			}
			if h.grants.settleReqs[0] != want {
				t.Fatalf("settle = %#v, want %#v", h.grants.settleReqs[0], want)
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil {
				t.Fatalf("GET: %#v", apiErr)
			}
			if got.Status != StatusCompleted || got.RequestCounts.Failed != 1 || got.RequestCounts.Completed != 1 {
				t.Fatalf("batch = %#v", got)
			}
			if got.Results[0].Response != nil || got.Results[0].Error == nil {
				t.Fatalf("result[0] = %#v, want final error", got.Results[0])
			}
		})
	}
}

// T8: Per-item deadline with ProviderAnswered=true (final timeout error, zero
// tokens, no overload) vs ProviderAnswered=false (provider failure reported as 504).
func TestAuctionWorkerT8ItemDeadlineAnsweredVsUnanswered(t *testing.T) {
	t.Parallel()

	singleReqBody := []byte(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {"max_price": "85%", "finish_within": "4h", "on_deadline": "spot"},
		"requests": [{"custom_id": "r0", "body": {"messages": [{"role": "user", "content": "slow"}]}}]
	}`)

	t.Run("answered_then_deadline_is_final_timeout_error", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		var itemManual *manualDeadlineContext
		h.service.auctionItemContext = func(parent context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
			itemManual = newManualDeadlineContext(parent)
			return itemManual, itemManual.Cancel
		}
		created := h.createPoolBatch(t, singleReqBody)
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID:  "grant_t8_timeout",
					OrderID:  orderID,
					Quantity: 1,
					Model:    "moonshotai/kimi-k3",
					Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			itemManual.Expire()
			return http.StatusBadGateway, "", []byte(`{"partial":"secret partial output"}`), trustedrouter.AuctionGrantOutcome{
				Authorized:          true,
				Failed:              true,
				ProviderAttempts:    1,
				ProviderAnswered:    true,
				ProviderInterrupted: true,
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.overloadReqs) != 0 {
			t.Fatalf("overload calls = %d, want 0", len(h.grants.overloadReqs))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 1 ||
			h.grants.settleReqs[0].InputTokens != 0 || h.grants.settleReqs[0].OutputTokens != 0 {
			t.Fatalf("settle reqs = %#v, want 1 delivered with zero tokens", h.grants.settleReqs)
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil {
			t.Fatalf("GET: %#v", apiErr)
		}
		if got.Status != StatusCompleted || len(got.Results) != 1 || got.Results[0].Response != nil {
			t.Fatalf("batch = %#v", got)
		}
		wantErr := map[string]any{
			"message": "the request ran past the time limit and was stopped",
			"type":    "timeout_error",
			"code":    "pool_request_timeout",
		}
		if !reflect.DeepEqual(got.Results[0].Error, wantErr) {
			t.Fatalf("result error = %#v, want %#v", got.Results[0].Error, wantErr)
		}
		raw, _ := json.Marshal(got)
		if bytes.Contains(raw, []byte("secret partial output")) {
			t.Fatalf("partial output was not discarded: %s", raw)
		}
	})

	t.Run("unanswered_deadline_is_provider_failure_504", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		var itemManual *manualDeadlineContext
		h.service.auctionItemContext = func(parent context.Context, _ time.Duration) (context.Context, context.CancelFunc) {
			itemManual = newManualDeadlineContext(parent)
			return itemManual, itemManual.Cancel
		}
		created := h.createPoolBatch(t, singleReqBody)
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID:  "grant_t8_unanswered",
					OrderID:  orderID,
					Quantity: 1,
					Model:    "moonshotai/kimi-k3",
					Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			itemManual.Expire()
			return http.StatusGatewayTimeout, "", nil, trustedrouter.AuctionGrantOutcome{
				Authorized:          true,
				Failed:              true,
				ProviderAttempts:    1,
				ProviderAnswered:    false,
				ProviderInterrupted: true,
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.overloadReqs) != 1 || h.grants.overloadReqs[0].StatusCode != 504 {
			t.Fatalf("overload reqs = %#v, want single 504", h.grants.overloadReqs)
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle reqs = %#v, want delivered=0", h.grants.settleReqs)
		}
		if hasStoredAuctionItemResult(h.store.snapshotObjects(), created.ID, 0) {
			t.Fatalf("unanswered timeout must leave item pending")
		}
	})
}

// T9: Gateway's own refusal (ProviderAttempts == 0): 400 -> final error; 503 -> stays open, no overload.
func TestAuctionWorkerT9GatewayRefusal(t *testing.T) {
	t.Parallel()

	t.Run("400_is_final_error", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_t9_400", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(_ context.Context, _, _ string, _ []byte, key string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			if strings.HasSuffix(key, ":0") {
				// The handler refused the request before the grant was touched.
				return http.StatusBadRequest, "", []byte(`{"error":{"message":"invalid messages","type":"invalid_request_error"}}`), trustedrouter.AuctionGrantOutcome{}, nil
			}
			return http.StatusOK, "req-1", []byte(`{"id":"c1","model":"moonshotai/kimi-k3","usage":{"prompt_tokens":9,"completion_tokens":4}}`), trustedrouter.AuctionGrantOutcome{
				Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
				Usage: trustedrouter.Usage{InputTokens: 9, OutputTokens: 4},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.overloadReqs) != 0 {
			t.Fatalf("overload calls = %d, want 0", len(h.grants.overloadReqs))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
			t.Fatalf("settle reqs = %#v, want delivered=2", h.grants.settleReqs)
		}
	})

	t.Run("503_leaves_item_open_no_overload_stops_grant", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) { opts.Concurrency = 1 })
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_t9_503", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			return http.StatusServiceUnavailable, "", []byte(`{"error":{"message":"circuit open"}}`), trustedrouter.AuctionGrantOutcome{
				Authorized:       true,
				Failed:           true,
				ProviderAttempts: 0,
				ErrorStatus:      http.StatusServiceUnavailable,
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1 (item 1 must not start)", len(h.grantExec.calls))
		}
		if len(h.grants.overloadReqs) != 0 {
			t.Fatalf("overload calls = %d, want 0", len(h.grants.overloadReqs))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle reqs = %#v, want delivered=0", h.grants.settleReqs)
		}
		if hasStoredAuctionItemResult(h.store.snapshotObjects(), created.ID, 0) {
			t.Fatalf("item 0 must remain pending")
		}
	})
}

// T10: Crash and resume for closing records, open records (renew succeeds vs renew refused),
// and mid-run renew failure.
func TestAuctionWorkerT10CrashAndResume(t *testing.T) {
	t.Parallel()

	t.Run("closing_record_settled_with_recorded_numbers_no_rerun", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		for i, cid := range []string{"secret-custom-0", "secret-custom-1"} {
			seedAuctionKeptItem(
				t, h, created.ID, i, "1-1",
				Result{ID: resultID(created.ID, cid), CustomID: cid, Response: &ResultResponse{StatusCode: 200, RequestID: "r", Body: map[string]any{"ok": i}}},
				"grant_closing_1",
				auctionCappedTokens{Input: 100, Cached: 1, Output: 50},
			)
		}
		// Seed a closing grant entry with DISTINCT recorded numbers to prove
		// settlement uses the recorded numbers verbatim without recomputing.
		seedAuctionGrantRecord(t, h, created.ID,
			trustedrouter.AuctionClaimedGrant{
				GrantID: "grant_closing_1", OrderID: orderID, Quantity: 2,
				Model: "moonshotai/kimi-k3", Provider: "chutes",
			},
			auctionGrantStateClosing,
			&auctionGrantSettleNumbers{
				DeliveredQuantity: 2,
				InputTokens:       77,
				CachedTokens:      13,
				OutputTokens:      41,
			},
		)

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 0 || len(h.grants.renewReqs) != 0 {
			t.Fatalf("exec=%d renew=%d, want 0/0", len(h.grantExec.calls), len(h.grants.renewReqs))
		}
		want := trustedrouter.AuctionGrantSettleRequest{
			GrantID: "grant_closing_1", GatewayID: "pool:" + created.ID,
			DeliveredQuantity: 2, InputTokens: 77, CachedTokens: 13, OutputTokens: 41,
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0] != want {
			t.Fatalf("settle reqs = %#v, want %#v", h.grants.settleReqs, want)
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted {
			t.Fatalf("GET = %#v err=%#v", got, apiErr)
		}
	})

	t.Run("open_record_renewed_first_then_continued", func(t *testing.T) {
		t.Parallel()
		var timeline []string
		h := newWorkerHarness(t)
		h.grants.timeline = &timeline
		h.grantExec.timeline = &timeline
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		// Item 0 already durably delivered under grant_open_1; item 1 pending.
		seedAuctionKeptItem(
			t, h, created.ID, 0, "1-1",
			Result{ID: resultID(created.ID, "secret-custom-0"), CustomID: "secret-custom-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": 0}}},
			"grant_open_1",
			auctionCappedTokens{Input: 11, Cached: 2, Output: 19},
		)
		seedAuctionGrantRecord(t, h, created.ID, trustedrouter.AuctionClaimedGrant{
			GrantID: "grant_open_1", OrderID: orderID, Quantity: 2,
			Model: "moonshotai/kimi-k3", Provider: "chutes",
		}, auctionGrantStateOpen, nil)

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 || !strings.HasSuffix(h.grantExec.calls[0].idempotencyKey, ":1") {
			t.Fatalf("exec calls = %#v, want only item 1", h.grantExec.calls)
		}
		wantOrder := []string{
			"orders.ready",
			"grants.renew:grant_open_1",
			"exec.granted:tr-batch:" + created.ID + ":1",
			"grants.settle:grant_open_1",
		}
		if !slices.Equal(timeline, wantOrder) {
			t.Fatalf("timeline = %v, want %v", timeline, wantOrder)
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 ||
			h.grants.settleReqs[0].InputTokens != 21 || h.grants.settleReqs[0].CachedTokens != 2 || h.grants.settleReqs[0].OutputTokens != 24 {
			t.Fatalf("settle reqs = %#v, want delivered=2 in=21 cached=2 out=24", h.grants.settleReqs)
		}
	})

	t.Run("open_record_renew_refused_closes_and_settles_without_running", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		seedAuctionKeptItem(
			t, h, created.ID, 0, "1-1",
			Result{ID: resultID(created.ID, "secret-custom-0"), CustomID: "secret-custom-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": 0}}},
			"grant_open_refused",
			auctionCappedTokens{Input: 15, Cached: 3, Output: 22},
		)
		seedAuctionGrantRecord(t, h, created.ID, trustedrouter.AuctionClaimedGrant{
			GrantID: "grant_open_refused", OrderID: orderID, Quantity: 2,
			Model: "moonshotai/kimi-k3", Provider: "chutes",
		}, auctionGrantStateOpen, nil)

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "grant_expired", Message: "lease expired"}
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0 after refused renew", len(h.grantExec.calls))
		}
		want := trustedrouter.AuctionGrantSettleRequest{
			GrantID: "grant_open_refused", GatewayID: "pool:" + created.ID,
			DeliveredQuantity: 1, InputTokens: 15, CachedTokens: 3, OutputTokens: 22,
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0] != want {
			t.Fatalf("settle reqs = %#v, want %#v", h.grants.settleReqs, want)
		}
	})
}

// T11: Settle numbers are recorded durably in "closing" BEFORE the first settle
// call, and a failed settle is repeated with identical numbers by a NEW Service
// built on the same store.
func TestAuctionWorkerT11ClosingWrittenBeforeSettleAndRepeatedByFreshService(t *testing.T) {
	t.Parallel()

	h1 := newWorkerHarness(t)
	created := h1.createPoolBatch(t, validPoolCreateBody())
	orderID := created.Pool.OrderID

	h1.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{
			Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
		}, nil
	}
	var claims atomic.Int32
	h1.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claims.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{
			Grants: []trustedrouter.AuctionClaimedGrant{{
				GrantID: "grant_t11", OrderID: orderID, Quantity: 2,
				Model: "moonshotai/kimi-k3", Provider: "chutes",
			}},
		}, nil
	}

	var firstSettleReq trustedrouter.AuctionGrantSettleRequest
	h1.grants.settleFn = func(ctx context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
		firstSettleReq = req
		// Before the first settle returns, the active job MUST already list
		// this grant in state "closing" with these exact numbers.
		activeObj, err := h1.store.inner.Get(ctx, auctionActiveJobName(created.ID))
		if err != nil {
			t.Errorf("read active job before settle failed: %v", err)
		} else if aj, decErr := decodeAuctionJob(activeObj.Data); decErr != nil {
			t.Errorf("decode active job before settle failed: %v", decErr)
		} else if entry, ok := findAuctionJobGrant(aj.Grants, "grant_t11"); !ok ||
			entry.State != auctionGrantStateClosing || entry.Settle == nil ||
			entry.Settle.DeliveredQuantity != req.DeliveredQuantity ||
			entry.Settle.InputTokens != req.InputTokens ||
			entry.Settle.CachedTokens != req.CachedTokens ||
			entry.Settle.OutputTokens != req.OutputTokens {
			t.Errorf("job grant entry before settle = %#v (ok=%t), want closing with %#v", entry, ok, req)
		}
		return nil, &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "database_overloaded", Message: "try again"}
	}

	runAuctionTickAndWait(t.Context(), h1.service)

	if len(h1.grants.settleReqs) != 1 {
		t.Fatalf("first service settle calls = %d, want 1", len(h1.grants.settleReqs))
	}
	// Active job should have been released with RetryDelay.
	activeObj, err := h1.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
	if err != nil {
		t.Fatalf("active job missing after retryable settle failure: %v", err)
	}
	aj, err := decodeAuctionJob(activeObj.Data)
	if err != nil || aj.NextAttemptAt != h1.clock.Now().Add(defaultAuctionRetryDelay).Unix() {
		t.Fatalf("active job NextAttemptAt = %d, want %d (err=%v)", aj.NextAttemptAt, h1.clock.Now().Add(defaultAuctionRetryDelay).Unix(), err)
	}

	// Build a BRAND-NEW Service instance on the same store after retry delay.
	h1.clock.Advance(defaultAuctionRetryDelay + time.Second)
	grants2 := &fakeAuctionGrants{
		readyFn: func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		},
	}
	exec2 := &fakeAuctionGrantExecutor{}
	svc2, err := New(Options{
		Store:         h1.store,
		Protector:     h1.protector,
		Keys:          allowKeys{"sk-tr-owner": true},
		Executor:      &fakeOrdinaryExecutor{},
		WorkerID:      "pool-worker-2",
		Concurrency:   2,
		JobWorkers:    2,
		PollInterval:  time.Hour,
		LeaseDuration: 2 * time.Minute,
		Now:           h1.clock.Now,
		Auction: &AuctionOptions{
			Orders:   &fakeAuctionOrders{},
			Grants:   grants2,
			Executor: exec2,
			Route:    trustedrouter.ConfidentialAuctionRoute,
		},
	})
	if err != nil {
		t.Fatalf("New svc2: %v", err)
	}
	svc2.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	svc2.auctionRenewWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }

	runAuctionTickAndWait(t.Context(), svc2)

	if len(exec2.calls) != 0 {
		t.Fatalf("svc2 ran %d items, want 0", len(exec2.calls))
	}
	if len(grants2.settleReqs) != 1 || grants2.settleReqs[0] != firstSettleReq {
		t.Fatalf("svc2 settle reqs = %#v, want identical %#v", grants2.settleReqs, firstSettleReq)
	}
	got, apiErr := getBatchForTest(t.Context(), svc2, "sk-tr-owner", created.ID)
	if apiErr != nil || got.Status != StatusCompleted {
		t.Fatalf("svc2 GET = %#v err=%#v", got, apiErr)
	}
}

// T12: Lease enforcement (another worker's lease skips claim; losing lease mid-run stops all calls).
func TestAuctionWorkerT12JobLease(t *testing.T) {
	t.Parallel()

	t.Run("leased_by_other_worker_skips_claim", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}
		aj, err := decodeAuctionJob(stored.Data)
		if err != nil {
			t.Fatal(err)
		}
		aj.LeaseOwner = "other-worker"
		aj.LeaseUntil = h.clock.Now().Add(time.Minute).Unix()
		encoded, _ := json.Marshal(aj)
		if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(created.ID), encoded, PutCondition{Generation: stored.Generation}); err != nil {
			t.Fatal(err)
		}

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.claimReqs) != 0 || len(h.grantExec.calls) != 0 {
			t.Fatalf("claims=%d execs=%d, want 0/0 when leased by another worker", len(h.grants.claimReqs), len(h.grantExec.calls))
		}
	})

	t.Run("losing_lease_mid_run_cancels_item_and_stops_further_calls", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		leaseTick := make(chan struct{}, 1)
		itemStarted := make(chan struct{})
		itemCanceled := make(chan struct{})

		h.service.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-leaseTick:
				return nil
			}
		}

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_t12", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(ctx context.Context, _, _ string, _ []byte, _ string, _ trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			close(itemStarted)
			<-ctx.Done()
			close(itemCanceled)
			return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			runAuctionTickAndWait(t.Context(), h.service)
		}()

		<-itemStarted
		// Another instance takes the job over in storage (a new generation).
		stored, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}
		aj, err := decodeAuctionJob(stored.Data)
		if err != nil {
			t.Fatal(err)
		}
		aj.LeaseOwner = "other-worker"
		aj.LeaseUntil = h.clock.Now().Add(5 * time.Minute).Unix()
		takenBytes, _ := json.Marshal(aj)
		if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(created.ID), takenBytes, PutCondition{Generation: stored.Generation}); err != nil {
			t.Fatal(err)
		}

		// Trigger one lease heartbeat -> hits ErrPrecondition -> cancels leaseCtx.
		leaseTick <- struct{}{}
		<-itemCanceled
		<-done

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1", len(h.grantExec.calls))
		}
		if len(h.grants.settleReqs) != 0 || len(h.grants.overloadReqs) != 0 {
			t.Fatalf("settle=%d overload=%d, want 0/0 after lease loss", len(h.grants.settleReqs), len(h.grants.overloadReqs))
		}
		if hasStoredAuctionItemResult(h.store.snapshotObjects(), created.ID, 0) {
			t.Fatalf("item 0 must not be checkpointed after lease loss")
		}
		// Active job must still belong to other-worker (not overwritten by release).
		afterObj, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}
		afterJob, err := decodeAuctionJob(afterObj.Data)
		if err != nil || afterJob.LeaseOwner != "other-worker" {
			t.Fatalf("active job after lease loss = %#v, want owner other-worker", afterJob)
		}
	})
}

// T13: Deadline with "spot": pending items go to ordinary executor once each,
// with trustedrouter/<grade>, idempotency key, provider member for absent or
// confidential min_privacy and NO provider member for open (on a fresh Service),
// finished items are not re-run, and batch ends completed.
func TestAuctionWorkerT13DeadlineSpotFallback(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		poolJSON     string
		wantProvider bool
		freshService bool
	}{
		{
			name:         "absent_min_privacy_adds_confidential_provider",
			poolJSON:     `{"max_price":"85%","finish_within":"4h","on_deadline":"spot"}`,
			wantProvider: true,
		},
		{
			name:         "explicit_confidential_adds_confidential_provider",
			poolJSON:     `{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential"}`,
			wantProvider: true,
		},
		{
			name:         "explicit_open_on_fresh_service_omits_provider",
			poolJSON:     `{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"open"}`,
			wantProvider: false,
			freshService: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			raw := fmt.Sprintf(`{
				"endpoint": "/v1/chat/completions",
				"model": "professional",
				"pool": %s,
				"requests": [
					{"custom_id": "done-0", "body": {"messages": [{"role": "user", "content": "already done"}]}},
					{"custom_id": "spot-1", "body": {"messages": [{"role": "user", "content": "run at spot"}], "max_tokens": 256}}
				]
			}`, tc.poolJSON)
			created := h.createPoolBatch(t, []byte(raw))
			orderID := created.Pool.OrderID

			// Seed item 0 as already durably finished under a settled grant.
			seedAuctionKeptItem(
				t, h, created.ID, 0, "1-1",
				Result{
					ID:       resultID(created.ID, "done-0"),
					CustomID: "done-0",
					Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"id": "c0", "model": "moonshotai/kimi-k3", "usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 6}}},
					Usage:    Usage{PromptTokens: 10, CompletionTokens: 6, TotalTokens: 16},
				},
				"grant_prior",
				auctionCappedTokens{Input: 10, Output: 6},
			)
			seedAuctionGrantRecord(t, h, created.ID,
				trustedrouter.AuctionClaimedGrant{GrantID: "grant_prior", OrderID: orderID, Quantity: 1, Model: "moonshotai/kimi-k3", Provider: "chutes"},
				auctionGrantStateDone, nil,
			)
			markAuctionJob(t, h, created.ID, func(aj *auctionJob) {
				aj.GrantCostMicrodollars = 4000
				aj.GrantsSettled = true
			})

			// Advance past deadline (register result ExpiresAt was 2026-08-04T16:00:00Z).
			h.clock.Advance(5 * time.Hour)

			ordExec := &fakeOrdinaryExecutor{}
			orders := &fakeAuctionOrders{
				statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
					return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "expired"}, nil
				},
			}
			grants := &fakeAuctionGrants{}

			runner := h.service
			if tc.freshService {
				var err error
				runner, err = New(Options{
					Store:         h.store,
					Protector:     h.protector,
					Keys:          allowKeys{"sk-tr-owner": true},
					Executor:      ordExec,
					WorkerID:      "fresh-spot-worker",
					Concurrency:   2,
					JobWorkers:    2,
					PollInterval:  time.Hour,
					LeaseDuration: 2 * time.Minute,
					Now:           h.clock.Now,
					Auction: &AuctionOptions{
						Orders:   orders,
						Grants:   grants,
						Executor: &fakeAuctionGrantExecutor{},
						Route:    trustedrouter.ConfidentialAuctionRoute,
					},
				})
				if err != nil {
					t.Fatalf("New fresh service: %v", err)
				}
				runner.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
				runner.auctionRenewWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
			} else {
				h.orders.statusFn = orders.statusFn
				ordExec = h.ordExec
				orders = h.orders
			}

			runAuctionTickAndWait(t.Context(), runner)

			if len(ordExec.calls) != 1 {
				t.Fatalf("ordinary executor calls = %d, want 1 (item 0 must not re-run)", len(ordExec.calls))
			}
			call := ordExec.calls[0]
			if call.idempotencyKey != fmt.Sprintf("tr-batch:%s:1", created.ID) {
				t.Fatalf("idempotency key = %q, want tr-batch:%s:1", call.idempotencyKey, created.ID)
			}
			var sent map[string]any
			if err := json.Unmarshal(call.body, &sent); err != nil {
				t.Fatalf("unmarshal spot body: %v", err)
			}
			if sent["model"] != "trustedrouter/professional" {
				t.Fatalf("spot model = %#v, want trustedrouter/professional", sent["model"])
			}
			prov, hasProv := sent["provider"]
			if tc.wantProvider {
				wantProv := map[string]any{"min_privacy": "confidential"}
				if !hasProv || !reflect.DeepEqual(prov, wantProv) {
					t.Fatalf("spot provider = (present=%t, %#v), want %#v", hasProv, prov, wantProv)
				}
			} else if hasProv {
				t.Fatalf("spot body for open min_privacy must NOT carry provider member, got %#v", prov)
			}

			if len(orders.cancelReqs) != 1 {
				t.Fatalf("orders/cancel calls = %d, want 1", len(orders.cancelReqs))
			}

			got, apiErr := getBatchForTest(t.Context(), runner, "sk-tr-owner", created.ID)
			if apiErr != nil {
				t.Fatalf("GET: %#v", apiErr)
			}
			if got.Status != StatusCompleted || len(got.Results) != 2 {
				t.Fatalf("batch = %#v", got)
			}
			// Cost = (4000 settled prior grant + 2500 spot item 1) / 1_000_000 = 0.0065.
			if got.Usage == nil || got.Usage.Cost != 0.0065 || got.Usage.PromptTokens != 18 || got.Usage.CompletionTokens != 10 {
				t.Fatalf("usage = %#v, want Cost=0.0065 PromptTokens=18 CompletionTokens=10", got.Usage)
			}
		})
	}
}

// T14: Deadline with on_deadline="cancel", and a canceled order with on_deadline="spot".
func TestAuctionWorkerT14DeadlineCancelAndCanceledOrder(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		onDeadline  string
		orderStatus string
	}{
		{"on_deadline_cancel_expired_order", "cancel", "expired"},
		{"on_deadline_spot_canceled_order", "spot", "canceled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			body := fmt.Sprintf(`{
				"endpoint": "/v1/chat/completions",
				"model": "professional",
				"pool": {"max_price": "85%%", "finish_within": "4h", "on_deadline": %q},
				"requests": [
					{"custom_id": "done-0", "body": {"messages": [{"role": "user", "content": "done"}]}},
					{"custom_id": "pending-1", "body": {"messages": [{"role": "user", "content": "left"}]}}
				]
			}`, tc.onDeadline)
			created := h.createPoolBatch(t, []byte(body))

			seedAuctionKeptItem(
				t, h, created.ID, 0, "1-1",
				Result{ID: resultID(created.ID, "done-0"), CustomID: "done-0", Response: &ResultResponse{StatusCode: 200, RequestID: "r0", Body: map[string]any{"ok": true}}},
				"grant_0",
				auctionCappedTokens{Input: 5, Output: 5},
			)

			h.clock.Advance(5 * time.Hour)
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: tc.orderStatus}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.ordExec.calls) != 0 || len(h.grantExec.calls) != 0 {
				t.Fatalf("ord=%d granted=%d, want 0/0", len(h.ordExec.calls), len(h.grantExec.calls))
			}
			got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if apiErr != nil {
				t.Fatalf("GET: %#v", apiErr)
			}
			if got.Status != StatusExpired || len(got.Results) != 1 || got.Results[0].CustomID != "done-0" {
				t.Fatalf("expired batch = %#v, want status=expired with only done-0", got)
			}
		})
	}
}

// T15: Deadline when control plane still says "new" (clocks differ) -> nothing runs, nothing ends.
func TestAuctionWorkerT15DeadlineControlPlaneStillOpen(t *testing.T) {
	t.Parallel()

	for _, status := range []string{"pending_new", "new", "partially_filled"} {
		t.Run(status, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			h.clock.Advance(5 * time.Hour)
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: status}, nil
			}

			runAuctionTickAndWait(t.Context(), h.service)

			if len(h.grants.claimReqs) != 0 || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
				t.Fatalf("unexpected work while order=%q: claim=%d grantExec=%d ordExec=%d",
					status, len(h.grants.claimReqs), len(h.grantExec.calls), len(h.ordExec.calls))
			}
			if _, exists := h.store.snapshotObjects()[auctionTerminalJobName(created.ID)]; exists {
				t.Fatalf("batch ended prematurely while order=%q", status)
			}
			activeObj, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
			if err != nil {
				t.Fatalf("active job disappeared: %v", err)
			}
			aj, err := decodeAuctionJob(activeObj.Data)
			if err != nil || aj.NextAttemptAt != h.clock.Now().Add(defaultAuctionRetryDelay).Unix() {
				t.Fatalf("active job NextAttemptAt=%d want %d (err=%v)", aj.NextAttemptAt, h.clock.Now().Add(defaultAuctionRetryDelay).Unix(), err)
			}
		})
	}
}

// T16: Registering job sweep: older than grace -> cancel, status, delete; younger -> untouched;
// status failure -> left alone.
func TestAuctionWorkerT16RegisteringSweep(t *testing.T) {
	t.Parallel()

	seedRegistering := func(t *testing.T, h *workerHarness, id string, createdAt time.Time) auctionJob {
		t.Helper()
		req, apiErr := parseCreate(validPoolCreateBody(), true)
		if apiErr != nil {
			t.Fatalf("parseCreate: %#v", apiErr)
		}
		aj := newAuctionJob(id, auctionOrderIDForBatch(id), trustedrouter.LookupHash("sk-tr-owner"), req, createdAt)
		jobBytes, _ := json.Marshal(aj)
		if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(id), jobBytes, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.inner.Put(t.Context(), aj.InputObject, []byte("sealed-input"), PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
		return aj
	}

	t.Run("older_than_grace_canceled_checked_and_deleted", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		const id = "batch_pool_11111111111111111111111111111111"
		aj := seedRegistering(t, h, id, h.clock.Now())
		h.clock.Advance(defaultAuctionSweepGrace + time.Second)

		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "canceled"}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.orders.cancelReqs) != 1 || len(h.orders.statusReqs) != 1 {
			t.Fatalf("cancel=%d status=%d, want 1/1", len(h.orders.cancelReqs), len(h.orders.statusReqs))
		}
		if len(h.grants.claimReqs) != 0 {
			t.Fatalf("sweep claimed grants for registering job: %d", len(h.grants.claimReqs))
		}
		objs := h.store.snapshotObjects()
		if _, ok := objs[auctionActiveJobName(id)]; ok {
			t.Fatalf("active job was not deleted")
		}
		if _, ok := objs[aj.InputObject]; ok {
			t.Fatalf("input object was not deleted")
		}
	})

	t.Run("older_than_grace_404_with_type_deleted", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		const id = "batch_pool_22222222222222222222222222222222"
		aj := seedRegistering(t, h, id, h.clock.Now())
		h.clock.Advance(defaultAuctionSweepGrace + time.Second)

		notFound := &trustedrouter.ControlPlaneError{StatusCode: 404, Type: "order_not_found", Message: "no such order"}
		h.orders.cancelFn = func(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
			return nil, notFound
		}
		h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return nil, notFound
		}

		runAuctionTickAndWait(t.Context(), h.service)

		objs := h.store.snapshotObjects()
		if _, ok := objs[auctionActiveJobName(id)]; ok {
			t.Fatalf("active job was not deleted on 404 with type")
		}
		if _, ok := objs[aj.InputObject]; ok {
			t.Fatalf("input object was not deleted on 404 with type")
		}
	})

	t.Run("younger_than_grace_untouched", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		const id = "batch_pool_33333333333333333333333333333333"
		aj := seedRegistering(t, h, id, h.clock.Now())
		h.clock.Advance(defaultAuctionSweepGrace - time.Second)

		opsBefore := len(h.store.snapshotOps())
		runAuctionTickAndWait(t.Context(), h.service)

		if h.orders.totalCalls() != 0 || len(h.grants.claimReqs) != 0 {
			t.Fatalf("young registering job triggered CP calls: orders=%d claims=%d", h.orders.totalCalls(), len(h.grants.claimReqs))
		}
		for _, op := range h.store.snapshotOps()[opsBefore:] {
			if op.op == "put" || op.op == "delete" {
				t.Fatalf("young registering job triggered store mutation: %#v", op)
			}
		}
		objs := h.store.snapshotObjects()
		if _, ok := objs[auctionActiveJobName(id)]; !ok {
			t.Fatalf("young active job deleted")
		}
		if _, ok := objs[aj.InputObject]; !ok {
			t.Fatalf("young input deleted")
		}
	})

	t.Run("status_call_failure_leaves_job_and_input", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		const id = "batch_pool_44444444444444444444444444444444"
		aj := seedRegistering(t, h, id, h.clock.Now())
		h.clock.Advance(defaultAuctionSweepGrace + time.Second)

		h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 500, Type: "internal_error"}
		}

		runAuctionTickAndWait(t.Context(), h.service)

		objs := h.store.snapshotObjects()
		if _, ok := objs[auctionActiveJobName(id)]; !ok {
			t.Fatalf("active job deleted despite status failure")
		}
		if _, ok := objs[aj.InputObject]; !ok {
			t.Fatalf("input deleted despite status failure")
		}
	})
}

// T17: Ready order whose batch is not in this store is skipped, remembered,
// and not read again on the next tick within the TTL.
func TestAuctionWorkerT17UnknownReadyOrderRemembered(t *testing.T) {
	t.Parallel()

	h := newWorkerHarness(t)
	const missingBatchID = "batch_pool_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	missingOrderID := auctionOrderIDForBatch(missingBatchID)

	h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{
			Orders: []trustedrouter.AuctionReadyOrder{{OrderID: missingOrderID, BatchID: missingBatchID}},
		}, nil
	}

	countGetsForMissing := func() int {
		n := 0
		for _, op := range h.store.snapshotOps() {
			if op.op == "get" && op.name == auctionActiveJobName(missingBatchID) {
				n++
			}
		}
		return n
	}

	runAuctionTickAndWait(t.Context(), h.service)
	if got := countGetsForMissing(); got != 1 {
		t.Fatalf("tick 1 gets = %d, want 1", got)
	}

	// Next tick (within 5m TTL): must skip without touching the store.
	h.clock.Advance(time.Minute)
	runAuctionTickAndWait(t.Context(), h.service)
	if got := countGetsForMissing(); got != 1 {
		t.Fatalf("tick 2 gets = %d, want 1 (cached unknown batch should not be read again)", got)
	}
	if len(h.grants.claimReqs) != 0 {
		t.Fatalf("claim calls = %d, want 0", len(h.grants.claimReqs))
	}

	// After 5m TTL expires, it is checked again.
	h.clock.Advance(5 * time.Minute)
	runAuctionTickAndWait(t.Context(), h.service)
	if got := countGetsForMissing(); got != 2 {
		t.Fatalf("tick 3 gets after TTL = %d, want 2", got)
	}
}

// T18: An item already kept in the job under grant A is neither re-run nor
// counted under grant B; grant B runs only remaining pending items.
func TestAuctionWorkerT18ItemAlreadyCheckpointedUnderGrantANotCountedUnderGrantB(t *testing.T) {
	t.Parallel()

	twoReqBody := []byte(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {"max_price": "85%", "finish_within": "4h", "on_deadline": "spot"},
		"requests": [
			{"custom_id": "r0", "body": {"messages": [{"role": "user", "content": "already done"}]}},
			{"custom_id": "r1", "body": {"messages": [{"role": "user", "content": "for grant B"}]}}
		]
	}`)

	h := newWorkerHarness(t)
	created := h.createPoolBatch(t, twoReqBody)
	orderID := created.Pool.OrderID

	seedAuctionKeptItem(
		t, h, created.ID, 0, "1-1",
		Result{ID: resultID(created.ID, "r0"), CustomID: "r0", Response: &ResultResponse{StatusCode: 200, RequestID: "req-A", Body: map[string]any{"winner": "A"}}},
		"grant_A",
		auctionCappedTokens{Input: 7, Output: 9},
	)

	h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
		return &trustedrouter.AuctionOrdersReadyResult{
			Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
		}, nil
	}
	var claims atomic.Int32
	h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
		if claims.Add(1) > 1 {
			return &trustedrouter.AuctionGrantsClaimResult{}, nil
		}
		return &trustedrouter.AuctionGrantsClaimResult{
			Grants: []trustedrouter.AuctionClaimedGrant{{
				GrantID: "grant_B", OrderID: orderID, Quantity: 2,
				Model: "moonshotai/kimi-k3", Provider: "chutes",
			}},
		}, nil
	}
	h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return http.StatusOK, "req-B", []byte(`{"id":"cB","model":"moonshotai/kimi-k3"}`), trustedrouter.AuctionGrantOutcome{
			Authorized:       true,
			Settled:          true,
			ProviderAttempts: 1,
			ProviderAnswered: true,
			Usage:            trustedrouter.Usage{InputTokens: 20, OutputTokens: 30},
		}, nil
	}

	runAuctionTickAndWait(t.Context(), h.service)

	if len(h.grantExec.calls) != 1 || !strings.HasSuffix(h.grantExec.calls[0].idempotencyKey, ":1") {
		t.Fatalf("exec calls = %#v, want only item 1", h.grantExec.calls)
	}
	if len(h.grants.settleReqs) != 1 {
		t.Fatalf("settle reqs = %d, want 1", len(h.grants.settleReqs))
	}
	wantB := trustedrouter.AuctionGrantSettleRequest{
		GrantID:           "grant_B",
		GatewayID:         "pool:" + created.ID,
		DeliveredQuantity: 1,
		InputTokens:       20,
		CachedTokens:      0,
		OutputTokens:      30,
	}
	if h.grants.settleReqs[0] != wantB {
		t.Fatalf("grant_B settle = %#v, want %#v (item 0 belonged to grant_A)", h.grants.settleReqs[0], wantB)
	}
	// Verify GET returns grant_A's result for item 0 and grant_B's for item 1.
	got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
	if apiErr != nil || len(got.Results) != 2 || got.Results[0].Response.RequestID != "req-A" || got.Results[1].Response.RequestID != "req-B" {
		t.Fatalf("GET = %#v err=%#v, want grant_A then grant_B results", got, apiErr)
	}
}

// Additional invariants: invalid grant id skipped, settle refusal marks refused
// and preserves results, mid-run renew failure stops further dispatch while
// in-flight item finishes, and batch cannot finish with an open/closing grant.
func TestAuctionWorkerAdditionalInvariants(t *testing.T) {
	t.Parallel()

	t.Run("settle_definite_refusal_marks_refused_and_keeps_results", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{GrantID: "../bad/id", OrderID: orderID, Quantity: 1, Model: "moonshotai/kimi-k3", Provider: "chutes"},
					{GrantID: "grant_refused", OrderID: orderID, Quantity: 2, Model: "moonshotai/kimi-k3", Provider: "chutes"},
				},
			}, nil
		}
		h.grants.settleFn = func(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "grant_already_settled", Message: "duplicate"}
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if state := auctionGrantState(t, h, created.ID, "grant_refused"); state != auctionGrantStateDone {
			t.Fatalf("grant_refused state = %q, want %q", state, auctionGrantStateDone)
		}
		if aj := readAuctionJob(t, h, created.ID); aj.GrantCostMicrodollars != 0 || aj.GrantsSettled {
			t.Fatalf("job grant cost=%d settled=%t after refusal, want 0 and false", aj.GrantCostMicrodollars, aj.GrantsSettled)
		}
		got, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if apiErr != nil || got.Status != StatusCompleted || len(got.Results) != 2 {
			t.Fatalf("GET = %#v err=%#v, want completed with 2 results", got, apiErr)
		}
		foundRefusedLog := false
		for _, line := range h.logLines() {
			if strings.Contains(line, "batch.auction_settle_refused") &&
				strings.Contains(line, "status=409") &&
				strings.Contains(line, `type="grant_already_settled"`) {
				foundRefusedLog = true
			}
		}
		if !foundRefusedLog {
			t.Fatalf("missing batch.auction_settle_refused log: %v", h.logLines())
		}
	})

	t.Run("mid_run_renew_failure_discards_inflight_result_and_stops_new_items", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Concurrency = 1
		})
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		renewTrigger := make(chan struct{}, 1)
		grantLost := make(chan struct{})
		item0Started := make(chan struct{})
		releaseItem0 := make(chan struct{})

		h.service.auctionOnGrantLost = func(grantID string) {
			if grantID == "grant_mid_renew" {
				close(grantLost)
			}
		}
		h.service.auctionRenewWait = func(ctx context.Context, _ time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-renewTrigger:
				return nil
			}
		}
		h.grants.renewFn = func(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "grant_expired", Message: "lease expired"}
		}
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_mid_renew", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}
		h.grantExec.fn = func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			close(item0Started)
			<-releaseItem0
			return http.StatusOK, "req-0", []byte(`{"id":"c0","model":"moonshotai/kimi-k3"}`), trustedrouter.AuctionGrantOutcome{
				Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
				Usage: trustedrouter.Usage{InputTokens: 10, OutputTokens: 5},
			}, nil
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			runAuctionTickAndWait(t.Context(), h.service)
		}()

		<-item0Started
		renewTrigger <- struct{}{}
		<-grantLost
		close(releaseItem0)
		<-done

		if len(h.grantExec.calls) != 1 {
			t.Fatalf("ExecuteGranted calls = %d, want 1 (item 1 must not start after renew failed)", len(h.grantExec.calls))
		}
		// The request that was running when the renewal was refused finished
		// after the grant was lost: its result is not kept, nothing is
		// counted for it and it stays open.
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 0 {
			t.Fatalf("settle reqs = %#v, want delivered=0", h.grants.settleReqs)
		}
		if hasStoredAuctionItemResult(h.store.snapshotObjects(), created.ID, 0) {
			t.Fatal("the result that was ready after the grant was lost was kept")
		}
		discarded := 0
		for _, line := range h.logLines() {
			if strings.HasPrefix(line, "batch.auction_result_discarded ") {
				discarded++
			}
		}
		if discarded != 1 {
			t.Fatalf("batch.auction_result_discarded lines = %d, want 1: %v", discarded, h.logLines())
		}
	})

	t.Run("zero_pending_claims_nothing_and_finishes", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID

		for i, cid := range []string{"secret-custom-0", "secret-custom-1"} {
			seedAuctionKeptItem(
				t, h, created.ID, i, "1-1",
				Result{ID: resultID(created.ID, cid), CustomID: cid, Response: &ResultResponse{StatusCode: 200, RequestID: "r", Body: map[string]any{"ok": i}}},
				"grant_earlier",
				auctionCappedTokens{Input: 5, Output: 5},
			)
		}

		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{
				Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}},
			}, nil
		}
		h.grants.claimFn = func(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{{
					GrantID: "grant_extra", OrderID: orderID, Quantity: 2,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				}},
			}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		// A batch whose requests are all done claims no grant, although its
		// order is listed with grants on offer: it is finished from what is
		// stored.
		if len(h.grantExec.calls) != 0 {
			t.Fatalf("ExecuteGranted calls = %d, want 0", len(h.grantExec.calls))
		}
		if got := h.grants.nonReadyCalls(); got != 0 {
			t.Fatalf("grant calls = %d (claims %d), want none", got, len(h.grants.claimReqs))
		}
		objects := h.store.snapshotObjects()
		if _, active := objects[auctionActiveJobName(created.ID)]; active {
			t.Fatal("the batch is still active")
		}
		if _, finished := objects[auctionTerminalJobName(created.ID)]; !finished {
			t.Fatal("the batch was not finished")
		}
	})

	t.Run("orders_ready_follows_pagination_until_short_page", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.JobWorkers = auctionReadyLimit + 1
		})
		h.grants.readyFn = func(_ context.Context, req trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			if req.Limit != 500 {
				t.Errorf("limit = %d, want 500", req.Limit)
			}
			if req.AfterOrderID == "" {
				page1 := make([]trustedrouter.AuctionReadyOrder, 500)
				for i := range page1 {
					page1[i] = trustedrouter.AuctionReadyOrder{
						OrderID: fmt.Sprintf("pool_%032x", i+1),
						BatchID: fmt.Sprintf("batch_pool_%032x", i+1),
					}
				}
				return &trustedrouter.AuctionOrdersReadyResult{Orders: page1}, nil
			}
			if req.AfterOrderID != fmt.Sprintf("pool_%032x", 500) {
				t.Errorf("after_order_id = %q, want last id of page 1", req.AfterOrderID)
			}
			return &trustedrouter.AuctionOrdersReadyResult{Orders: nil}, nil
		}

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grants.readyReqs) != 2 {
			t.Fatalf("orders/ready calls = %d, want 2 pages", len(h.grants.readyReqs))
		}
	})

	t.Run("batch_refuses_to_finish_while_grant_is_open_or_closing", func(t *testing.T) {
		t.Parallel()
		for _, state := range []string{auctionGrantStateOpen, auctionGrantStateClosing} {
			h := newWorkerHarness(t)
			created := h.createPoolBatch(t, validPoolCreateBody())
			orderID := created.Pool.OrderID

			var settle *auctionGrantSettleNumbers
			if state == auctionGrantStateClosing {
				settle = &auctionGrantSettleNumbers{}
			}
			seedAuctionGrantRecord(t, h, created.ID,
				trustedrouter.AuctionClaimedGrant{
					GrantID: "grant_unfinished", OrderID: orderID, Quantity: 1,
					Model: "moonshotai/kimi-k3", Provider: "chutes",
				},
				state,
				settle,
			)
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
				t.Fatalf("claimAuctionJob: ok=%v err=%v", ok, err)
			}
			states := []auctionItemState{{finished: true, run: "1-1"}, {finished: true, run: "1-1"}}
			err = h.service.finishAuctionBatch(t.Context(), t.Context(), lease, func() {}, states, StatusCompleted)
			if err == nil {
				t.Fatalf("finishAuctionBatch succeeded while grant was %q", state)
			}
			if _, exists := h.store.snapshotObjects()[auctionTerminalJobName(created.ID)]; exists {
				t.Fatalf("terminal job written while grant was %q", state)
			}
		}
	})
}

// startParkedAuctionWorker starts h.service and waits until its auction worker
// loop completes its initial empty tick and enters the live poll sleep, so no
// later tick or scan runs unless the test calls it explicitly.
func startParkedAuctionWorker(t *testing.T, h *workerHarness) (context.Context, context.CancelFunc) {
	t.Helper()
	workerCtx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	parked := make(chan struct{})
	var parkOnce sync.Once
	h.service.auctionSleep = func(ctx context.Context, d time.Duration) error {
		if d == h.service.auction.LivePollInterval {
			parkOnce.Do(func() { close(parked) })
			<-ctx.Done()
			return ctx.Err()
		}
		return ctx.Err()
	}
	h.service.Start(workerCtx)
	<-parked
	return workerCtx, cancel
}

func instantPoolCreateBody(onDeadline, minPrivacy string, count int) []byte {
	pool := fmt.Sprintf(`"max_price":"85%%","finish_within":"instant","on_deadline":%q`, onDeadline)
	if minPrivacy != "" {
		pool += fmt.Sprintf(`,"min_privacy":%q`, minPrivacy)
	}
	reqs := make([]string, count)
	for i := range count {
		reqs[i] = fmt.Sprintf(`{"custom_id":"item-%d","body":{"messages":[{"role":"user","content":"prompt-%d"}]}}`, i, i)
	}
	return []byte(fmt.Sprintf(
		`{"endpoint":"/v1/chat/completions","model":"professional","pool":{%s},"requests":[%s]}`,
		pool, strings.Join(reqs, ","),
	))
}

// Tests (b), (c), (d), (e), (f), (g), (h) and additional invariants for Pool Instant.
func TestAuctionInstantExecutionPaths(t *testing.T) {
	t.Parallel()

	// (b) Fully matched: register answers "filled" with grants on offer;
	// immediate background pass starts without advancing clock or running a
	// scan, POST does not wait for it, canceling POST ctx does not cancel it,
	// and every item runs under a grant with nothing at spot.
	t.Run("fully_matched_starts_immediately_without_blocking_post", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		startParkedAuctionWorker(t, h)

		statusEntered := make(chan struct{})
		releasePass := make(chan struct{})
		var statusOnce sync.Once

		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			if !req.Instant || req.LifetimeSeconds != 60 {
				t.Errorf("register req = %#v, want Instant=true LifetimeSeconds=60", req)
			}
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "filled",
				CeilingPrice:     4200,
				HoldMicrodollars: 20000,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		h.orders.statusFn = func(ctx context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			statusOnce.Do(func() { close(statusEntered) })
			select {
			case <-releasePass:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "filled",
				Quantity:       2,
				FilledQuantity: 0,
				OpenQuantity:   0,
			}, nil
		}
		var claimCount atomic.Int32
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claimCount.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:  "grant_instant_full",
						OrderID:  req.OrderID,
						Quantity: 2,
						Price:    2500,
						Model:    "moonshotai/kimi-k3",
						Provider: "chutes",
					},
				},
			}, nil
		}

		// Use a request context that is canceled right after Create returns.
		reqCtx, cancelReq := context.WithCancel(t.Context())
		created, apiErr := h.service.Create(reqCtx, "sk-tr-owner", instantPoolCreateBody("spot", "", 2))
		cancelReq()
		if apiErr != nil {
			t.Fatalf("Create: %#v", apiErr)
		}
		if created.Status != StatusInProgress || created.CompletionWindow != "instant" ||
			created.Pool == nil || created.Pool.FinishWithin != "instant" {
			t.Fatalf("POST answer = %#v, want in_progress with instant window", created)
		}

		// The immediate pass started in the background (POST returned while it blocked).
		select {
		case <-statusEntered:
		case <-time.After(5 * time.Second):
			t.Fatal("immediate deadline pass did not start after Create")
		}
		close(releasePass)
		h.service.waitAuctionWorkerIdle()

		if len(h.grantExec.calls) != 2 {
			t.Fatalf("ExecuteGranted calls = %d, want 2", len(h.grantExec.calls))
		}
		if len(h.ordExec.calls) != 0 {
			t.Fatalf("spot calls = %d, want 0", len(h.ordExec.calls))
		}
		if len(h.grants.settleReqs) != 1 || h.grants.settleReqs[0].DeliveredQuantity != 2 {
			t.Fatalf("settle reqs = %#v, want 1 with delivered=2", h.grants.settleReqs)
		}

		// GET shows completed, "instant" window, and both results.
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil {
			t.Fatalf("PrepareGet: %#v", getErr)
		}
		if got.Status != StatusCompleted || got.CompletionWindow != "instant" ||
			got.Pool == nil || got.Pool.FinishWithin != "instant" ||
			got.RequestCounts != (RequestCounts{Total: 2, Completed: 2, Failed: 0}) ||
			len(got.Results) != 2 {
			t.Fatalf("GET = %#v", got)
		}
	})

	// (c) Partly matched: register answers "expired"; granted items run under
	// grants and the rest runs at spot (on_deadline=spot) or stays unrun
	// (on_deadline=cancel).
	for _, tc := range []struct {
		name          string
		onDeadline    string
		wantStatus    string
		wantSpotCalls int
		wantCompleted int
		wantResultLen int
	}{
		{"partly_matched_spot", "spot", StatusCompleted, 2, 3, 3},
		{"partly_matched_cancel", "cancel", StatusExpired, 0, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWorkerHarness(t)
			startParkedAuctionWorker(t, h)

			var settled atomic.Bool
			h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{
					OrderID:          req.OrderID,
					Status:           "expired",
					CeilingPrice:     4200,
					HoldMicrodollars: 10000,
					ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
					Created:          true,
					WorkspaceID:      "ws_buyer_1",
				}, nil
			}
			h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				filled := 0
				if settled.Load() {
					filled = 1
				}
				return &trustedrouter.AuctionOrderStatusResult{
					OrderID:        req.OrderID,
					Status:         "expired",
					Quantity:       3,
					FilledQuantity: filled,
					OpenQuantity:   2,
				}, nil
			}
			var claims atomic.Int32
			h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if claims.Add(1) > 1 {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{
						{
							GrantID:  "grant_instant_partial",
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
				settled.Store(true)
				return &trustedrouter.AuctionGrantSettleResult{
					GrantID:             req.GrantID,
					Status:              "settled",
					ChargedMicrodollars: 3000,
				}, nil
			}

			created := h.createPoolBatch(t, instantPoolCreateBody(tc.onDeadline, "", 3))
			h.service.waitAuctionWorkerIdle()

			if len(h.grantExec.calls) != 1 {
				t.Fatalf("grant calls = %d, want 1", len(h.grantExec.calls))
			}
			if len(h.ordExec.calls) != tc.wantSpotCalls {
				t.Fatalf("spot calls = %d, want %d", len(h.ordExec.calls), tc.wantSpotCalls)
			}
			got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if getErr != nil {
				t.Fatalf("PrepareGet: %#v", getErr)
			}
			wantCounts := RequestCounts{Total: 3, Completed: tc.wantCompleted, Failed: 0}
			if got.Status != tc.wantStatus || got.RequestCounts != wantCounts || len(got.Results) != tc.wantResultLen {
				t.Fatalf("GET = status %q counts %#v results %d, want %q %#v %d",
					got.Status, got.RequestCounts, len(got.Results), tc.wantStatus, wantCounts, tc.wantResultLen)
			}
			if got.CompletionWindow != "instant" || got.Pool == nil || got.Pool.FinishWithin != "instant" {
				t.Fatalf("GET window/pool = %q / %#v, want instant", got.CompletionWindow, got.Pool)
			}
		})
	}

	// (d) Nothing matched: all at spot, or nothing run with "cancel".
	for _, tc := range []struct {
		name          string
		onDeadline    string
		wantStatus    string
		wantSpotCalls int
		wantCompleted int
		wantUsageNil  bool
	}{
		{"nothing_matched_spot", "spot", StatusCompleted, 2, 2, false},
		{"nothing_matched_cancel", "cancel", StatusExpired, 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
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

			if len(h.grantExec.calls) != 0 {
				t.Fatalf("grant calls = %d, want 0", len(h.grantExec.calls))
			}
			if len(h.ordExec.calls) != tc.wantSpotCalls {
				t.Fatalf("spot calls = %d, want %d", len(h.ordExec.calls), tc.wantSpotCalls)
			}
			got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
			if getErr != nil {
				t.Fatalf("PrepareGet: %#v", getErr)
			}
			wantCounts := RequestCounts{Total: 2, Completed: tc.wantCompleted, Failed: 0}
			if got.Status != tc.wantStatus || got.RequestCounts != wantCounts || (got.Usage == nil) != tc.wantUsageNil || len(got.Results) != tc.wantCompleted {
				t.Fatalf("GET = %#v", got)
			}
			if got.CompletionWindow != "instant" || got.Pool == nil || got.Pool.FinishWithin != "instant" {
				t.Fatalf("GET window/pool = %q / %#v, want instant", got.CompletionWindow, got.Pool)
			}
		})
	}

	// (e) Still open at the first pass before ExpiresAt: records fallback to
	// ordinary 60s handling and lets the job go cleanly (NextAttemptAt == 0);
	// scans before ExpiresAt leave it alone; at ExpiresAt, if the order is
	// still open, it waits with RetryDelay and finishes once the order ends.
	t.Run("still_open_falls_back_before_expires_at_and_retries_past_expires_at", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		startParkedAuctionWorker(t, h)

		var orderEnded atomic.Bool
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
			if !orderEnded.Load() {
				return &trustedrouter.AuctionOrderStatusResult{
					OrderID:        req.OrderID,
					Status:         "new",
					Quantity:       2,
					FilledQuantity: 0,
					OpenQuantity:   2,
				}, nil
			}
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "expired",
				Quantity:       2,
				FilledQuantity: 0,
				OpenQuantity:   2,
			}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 2))
		h.service.waitAuctionWorkerIdle()

		// First pass saw "new" before ExpiresAt: recorded fallback, logged order_open,
		// released cleanly (NextAttemptAt == 0), claimed and ran nothing.
		if len(h.orders.statusReqs) != 1 || len(h.grants.claimReqs) != 0 || len(h.grantExec.calls) != 0 || len(h.ordExec.calls) != 0 {
			t.Fatalf("after first pass: status=%d claims=%d grant=%d spot=%d, want 1/0/0/0",
				len(h.orders.statusReqs), len(h.grants.claimReqs), len(h.grantExec.calls), len(h.ordExec.calls))
		}
		if got := countLogLines(h, "batch.auction_deadline_waiting "); got != 1 {
			t.Fatalf("deadline waiting logs = %d, want 1: %v", got, h.logLines())
		}
		foundOpenReason := false
		for _, line := range h.logLines() {
			if strings.HasPrefix(line, "batch.auction_deadline_waiting ") && strings.Contains(line, `reason="order_open"`) {
				foundOpenReason = true
			}
		}
		if !foundOpenReason {
			t.Fatalf("missing order_open waiting log: %v", h.logLines())
		}
		fallenBackJob := readActiveAuctionJob(t, h, created.ID)
		if !fallenBackJob.Instant || !fallenBackJob.InstantFallback || fallenBackJob.NextAttemptAt != 0 || fallenBackJob.LeaseOwner != "" {
			t.Fatalf("fallen-back job = %#v, want Instant=true InstantFallback=true NextAttemptAt=0 LeaseOwner=''", fallenBackJob)
		}

		// Before ExpiresAt, scans leave the fallen-back job alone (ordinary 60s handling).
		h.clock.Advance(30 * time.Second)
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()
		if len(h.orders.statusReqs) != 1 {
			t.Fatalf("status calls before ExpiresAt = %d, want 1", len(h.orders.statusReqs))
		}

		// At ExpiresAt, if the order is still open, the deadline pass waits with RetryDelay.
		h.clock.Advance(30 * time.Second)
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()
		if len(h.orders.statusReqs) != 2 {
			t.Fatalf("status calls at ExpiresAt = %d, want 2", len(h.orders.statusReqs))
		}
		waitingJob := readActiveAuctionJob(t, h, created.ID)
		if waitingJob.NextAttemptAt != h.clock.Now().Add(defaultAuctionRetryDelay).Unix() {
			t.Fatalf("NextAttemptAt past ExpiresAt = %d, want %d", waitingJob.NextAttemptAt, h.clock.Now().Add(defaultAuctionRetryDelay).Unix())
		}

		// Once RetryDelay elapses and the order ended, the next scan finishes the batch.
		orderEnded.Store(true)
		h.clock.Advance(defaultAuctionRetryDelay)
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()

		if len(h.ordExec.calls) != 2 {
			t.Fatalf("spot calls after retry = %d, want 2", len(h.ordExec.calls))
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.RequestCounts.Completed != 2 || got.CompletionWindow != "instant" {
			t.Fatalf("GET after retry = (%#v, %#v)", got, getErr)
		}
	})

	// (f) Instance stops after registering and before the pass: a fresh service
	// on the same storage picks the job up from the scan at once (clock not
	// advanced past ExpiresAt) and finishes it.
	t.Run("fresh_service_scan_picks_up_instant_job_before_expires_at", func(t *testing.T) {
		t.Parallel()
		h1 := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.WorkerID = "instance-1"
		})
		h1.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "filled",
				CeilingPrice:     4200,
				HoldMicrodollars: 20000,
				ExpiresAt:        h1.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		// Instance 1 registers and stores the job, then stops before running any pass.
		created := h1.createPoolBatch(t, instantPoolCreateBody("spot", "", 2))
		if len(h1.orders.statusReqs) != 0 || len(h1.grants.claimReqs) != 0 {
			t.Fatalf("instance 1 ran pass before stop: status=%d claims=%d", len(h1.orders.statusReqs), len(h1.grants.claimReqs))
		}

		// Fresh service on the exact same storage and same clock (60s before ExpiresAt).
		orders2 := &fakeAuctionOrders{
			statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{
					OrderID:        req.OrderID,
					Status:         "filled",
					Quantity:       2,
					FilledQuantity: 0,
					OpenQuantity:   0,
				}, nil
			},
		}
		var claims2 atomic.Int32
		grants2 := &fakeAuctionGrants{
			claimFn: func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
				if claims2.Add(1) > 1 {
					return &trustedrouter.AuctionGrantsClaimResult{}, nil
				}
				return &trustedrouter.AuctionGrantsClaimResult{
					Grants: []trustedrouter.AuctionClaimedGrant{
						{
							GrantID:  "grant_fresh_service",
							OrderID:  req.OrderID,
							Quantity: 2,
							Price:    2500,
							Model:    "moonshotai/kimi-k3",
							Provider: "chutes",
						},
					},
				}, nil
			},
		}
		grantExec2 := &fakeAuctionGrantExecutor{}
		ordExec2 := &fakeOrdinaryExecutor{}
		svc2, err := New(Options{
			Store:         h1.store.inner,
			Protector:     h1.protector,
			Keys:          allowKeys{"sk-tr-owner": true},
			Executor:      ordExec2,
			WorkerID:      "instance-2",
			Concurrency:   2,
			JobWorkers:    2,
			PollInterval:  time.Hour,
			LeaseDuration: 2 * time.Minute,
			Now:           h1.clock.Now,
			Auction: &AuctionOptions{
				Orders:   orders2,
				Grants:   grants2,
				Executor: grantExec2,
				Route:    trustedrouter.ConfidentialAuctionRoute,
			},
		})
		if err != nil {
			t.Fatalf("New(svc2): %v", err)
		}
		svc2.auctionSleep = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
		svc2.auctionLeaseWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
		svc2.auctionRenewWait = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }

		runAuctionTickAndWait(t.Context(), svc2)

		if len(grantExec2.calls) != 2 || len(ordExec2.calls) != 0 {
			t.Fatalf("fresh service ran grant=%d spot=%d, want 2/0", len(grantExec2.calls), len(ordExec2.calls))
		}
		got, getErr := getBatchForTest(t.Context(), svc2, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.CompletionWindow != "instant" ||
			got.Pool == nil || got.Pool.FinishWithin != "instant" || len(got.Results) != 2 {
			t.Fatalf("GET on fresh service = (%#v, %#v)", got, getErr)
		}
	})

	// Pool full during Create: Create returns immediately without exceeding
	// JobWorkers, and the next scan runs the instant job right away once a
	// worker frees up.
	t.Run("pool_full_does_not_block_post_and_scan_finishes_it", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.JobWorkers = 1
		})
		startParkedAuctionWorker(t, h)

		// Occupy the single worker slot.
		busyStarted := make(chan struct{})
		releaseBusy := make(chan struct{})
		if st := h.service.tryStartAuctionBatch(t.Context(), "batch_pool_ffffffffffffffffffffffffffffffff", func(context.Context) {
			close(busyStarted)
			<-releaseBusy
		}); st != auctionStartStarted {
			t.Fatalf("occupy slot status = %v, want started", st)
		}
		<-busyStarted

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
				Quantity:       1,
				FilledQuantity: 0,
				OpenQuantity:   1,
			}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		if h.service.auctionWorker.activeCount() != 1 || len(h.orders.statusReqs) != 0 {
			t.Fatalf("pool full state: active=%d statusCalls=%d, want 1/0", h.service.auctionWorker.activeCount(), len(h.orders.statusReqs))
		}

		close(releaseBusy)
		h.service.waitAuctionWorkerIdle()

		// Scan picks it up immediately with clock still 60s before ExpiresAt.
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()

		if len(h.ordExec.calls) != 1 {
			t.Fatalf("spot calls = %d, want 1", len(h.ordExec.calls))
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.CompletionWindow != "instant" {
			t.Fatalf("GET = (%#v, %#v)", got, getErr)
		}
	})

	// processAuctionReadyOrder treats a registered instant job as deadline-due
	// even before ExpiresAt, so a partly matched order listed in orders/ready
	// completes via the deadline path instead of staying open.
	t.Run("processAuctionReadyOrder_hands_instant_job_to_deadline_pass", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		var settled atomic.Bool
		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "expired",
				CeilingPrice:     4200,
				HoldMicrodollars: 10000,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			filled := 0
			if settled.Load() {
				filled = 1
			}
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "expired",
				Quantity:       2,
				FilledQuantity: filled,
				OpenQuantity:   1,
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:  "grant_instant_ready_handoff",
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
			settled.Store(true)
			return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 2000}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 2))
		// Prevent scan from running on this tick so ONLY processAuctionReadyOrder runs.
		h.service.auctionWorker.lastScan = h.clock.Now()
		h.grants.readyFn = readyOrderFn(created.Pool.OrderID, created.ID, nil)

		runAuctionTickAndWait(t.Context(), h.service)

		if len(h.grantExec.calls) != 1 || len(h.ordExec.calls) != 1 {
			t.Fatalf("grant=%d spot=%d, want 1/1", len(h.grantExec.calls), len(h.ordExec.calls))
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.RequestCounts.Completed != 2 {
			t.Fatalf("GET = (%#v, %#v)", got, getErr)
		}
	})

	// Open instant batch registers under "<grade>-open", runs open grants with
	// upstream_model, and falls back to spot without confidential floor.
	t.Run("open_instant_batch_runs_open_grant_and_open_spot", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		startParkedAuctionWorker(t, h)

		var settled atomic.Bool
		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			if req.Grade != "professional-open" || !req.Instant || req.LifetimeSeconds != 60 {
				t.Errorf("open instant register req = %#v", req)
			}
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:          req.OrderID,
				Status:           "expired",
				CeilingPrice:     4200,
				HoldMicrodollars: 10000,
				ExpiresAt:        h.clock.Now().Add(60 * time.Second).Format(time.RFC3339),
				Created:          true,
				WorkspaceID:      "ws_buyer_1",
			}, nil
		}
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			filled := 0
			if settled.Load() {
				filled = 1
			}
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "expired",
				Quantity:       2,
				FilledQuantity: filled,
				OpenQuantity:   1,
			}, nil
		}
		var claims atomic.Int32
		h.grants.claimFn = func(_ context.Context, req trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
			if claims.Add(1) > 1 {
				return &trustedrouter.AuctionGrantsClaimResult{}, nil
			}
			return &trustedrouter.AuctionGrantsClaimResult{
				Grants: []trustedrouter.AuctionClaimedGrant{
					{
						GrantID:       "grant_instant_open",
						OrderID:       req.OrderID,
						Quantity:      1,
						Price:         2500,
						Model:         "openai/gpt-4o",
						UpstreamModel: "gpt-4o-2026",
						Provider:      "openai",
					},
				},
			}, nil
		}
		h.grants.settleFn = func(_ context.Context, req trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
			settled.Store(true)
			return &trustedrouter.AuctionGrantSettleResult{GrantID: req.GrantID, Status: "settled", ChargedMicrodollars: 2000}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "open", 2))
		h.service.waitAuctionWorkerIdle()

		if len(h.grantExec.calls) != 1 || !h.grantExec.calls[0].grant.Open || h.grantExec.calls[0].grant.UpstreamModel != "gpt-4o-2026" {
			t.Fatalf("grant calls = %#v, want 1 open grant", h.grantExec.calls)
		}
		if len(h.ordExec.calls) != 1 || strings.Contains(string(h.ordExec.calls[0].body), `"min_privacy"`) {
			t.Fatalf("spot calls = %#v, want 1 without min_privacy", h.ordExec.calls)
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.CompletionWindow != "instant" ||
			got.Pool == nil || got.Pool.FinishWithin != "instant" || got.Pool.MinPrivacy != "open" {
			t.Fatalf("GET = (%#v, %#v)", got, getErr)
		}
	})

	// Give-up rule keeps using ExpiresAt (one day after ExpiresAt, not CreatedAt).
	t.Run("give_up_keeps_using_expires_at", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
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

		// At CreatedAt + 24h (still 60s before ExpiresAt + 24h), must wait, not give up.
		h.clock.Advance(auctionGiveUpAfter)
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()
		if got := countLogLines(h, "batch.auction_given_up"); got != 0 {
			t.Fatalf("given up before ExpiresAt+24h: %v", h.logLines())
		}

		// At ExpiresAt + 24h (also past RetryDelay), must give up.
		h.clock.Advance(60 * time.Second)
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()
		if got := countLogLines(h, "batch.auction_given_up"); got != 1 {
			t.Fatalf("given up logs = %d, want 1: %v", got, h.logLines())
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusExpired || got.CompletionWindow != "instant" {
			t.Fatalf("GET after give-up = (%#v, %#v)", got, getErr)
		}
	})

	// (h) Stored-shape compatibility on this version's shared code: stripping
	// "instant" from an active or terminal instant job stored by this version
	// yields a valid 60-second job that decodes cleanly, waits for ExpiresAt,
	// and serves GET cleanly. (Earlier image behaviour itself is documented in
	// docs/design/batch-api.md from the earlier image's source.)
	t.Run("stripped_instant_job_decodes_and_runs_as_60s_batch", func(t *testing.T) {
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
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:        req.OrderID,
				Status:         "expired",
				Quantity:       1,
				FilledQuantity: 0,
				OpenQuantity:   1,
			}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		storedObj, err := h.store.inner.Get(t.Context(), auctionActiveJobName(created.ID))
		if err != nil {
			t.Fatal(err)
		}

		// Strip "instant" to model what baseline 88a138f decodes via json.Unmarshal.
		var rawMap map[string]any
		if err := json.Unmarshal(storedObj.Data, &rawMap); err != nil {
			t.Fatal(err)
		}
		if rawMap["instant"] != true {
			t.Fatalf("stored instant job missing instant=true: %s", storedObj.Data)
		}
		delete(rawMap, "instant")
		baselineView, err := json.Marshal(rawMap)
		if err != nil {
			t.Fatal(err)
		}
		decodedBaseline, err := decodeAuctionJob(baselineView)
		if err != nil {
			t.Fatalf("baseline-decoded instant job failed decodeAuctionJob: %v\n%s", err, baselineView)
		}
		if decodedBaseline.Instant || decodedBaseline.LifetimeSeconds != 60 ||
			decodedBaseline.FinishWithin != "60s" || decodedBaseline.CompletionWindow != "60s" ||
			decodedBaseline.Pool == nil || decodedBaseline.Pool.FinishWithin != "60s" {
			t.Fatalf("baseline-decoded job = %#v", decodedBaseline)
		}
		if _, err := h.store.inner.Put(t.Context(), auctionActiveJobName(created.ID), baselineView, PutCondition{Generation: storedObj.Generation}); err != nil {
			t.Fatal(err)
		}

		// Before ExpiresAt (at T0), a baseline worker leaves it alone without writing.
		opsBefore := len(h.store.snapshotOps())
		statusBefore := len(h.orders.statusReqs)
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()
		if len(h.orders.statusReqs) != statusBefore || len(h.ordExec.calls) != 0 {
			t.Fatalf("baseline view ran before 60s deadline: status=%d spot=%d", len(h.orders.statusReqs)-statusBefore, len(h.ordExec.calls))
		}
		for _, op := range h.store.snapshotOps()[opsBefore:] {
			if op.op == "put" || op.op == "delete" {
				t.Fatalf("baseline view mutated store before 60s deadline: %#v", op)
			}
		}

		// At ExpiresAt (+60s), the 60-second deadline path runs and finishes it.
		h.clock.Advance(60 * time.Second)
		h.service.runAuctionScan(t.Context())
		h.service.waitAuctionWorkerIdle()
		if len(h.ordExec.calls) != 1 {
			t.Fatalf("baseline view spot calls at 60s = %d, want 1", len(h.ordExec.calls))
		}
		got60, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got60.Status != StatusCompleted || got60.CompletionWindow != "60s" || len(got60.Results) != 1 {
			t.Fatalf("GET after baseline 60s completion = (%#v, %#v)", got60, getErr)
		}

		// Also verify a terminal job written by this version (keeping instant=true)
		// keeps canonical "60s" in pool.finish_within so baseline can decode and serve GET.
		h2 := newWorkerHarness(t)
		startParkedAuctionWorker(t, h2)
		h2.orders.registerFn = h.orders.registerFn
		h2.orders.statusFn = h.orders.statusFn
		finished := h2.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		h2.service.waitAuctionWorkerIdle()

		termObj, err := h2.store.inner.Get(t.Context(), auctionTerminalJobName(finished.ID))
		if err != nil {
			t.Fatalf("terminal job missing: %v", err)
		}
		var termMap map[string]any
		if err := json.Unmarshal(termObj.Data, &termMap); err != nil {
			t.Fatal(err)
		}
		if termMap["instant"] != true || termMap["finish_within"] != "60s" || termMap["completion_window"] != "60s" {
			t.Fatalf("terminal instant job = %s", termObj.Data)
		}
		if termPool, _ := termMap["pool"].(map[string]any); termPool["finish_within"] != "60s" {
			t.Fatalf("terminal instant job pool.finish_within = %#v, want 60s", termPool["finish_within"])
		}
		delete(termMap, "instant")
		termBaselineBytes, err := json.Marshal(termMap)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeAuctionJob(termBaselineBytes); err != nil {
			t.Fatalf("baseline decode of terminal instant job failed: %v\n%s", err, termBaselineBytes)
		}
	})

	// Shutdown waits for an immediately started instant pass, and a Create
	// arriving after shutdown does not race with WaitGroup.Wait.
	t.Run("shutdown_waits_for_immediate_pass_and_blocks_late_starts", func(t *testing.T) {
		t.Parallel()
		h := newWorkerHarness(t)
		workerCtx, cancel := context.WithCancel(t.Context())
		parked := make(chan struct{})
		var parkOnce sync.Once
		h.service.auctionSleep = func(ctx context.Context, d time.Duration) error {
			if d == h.service.auction.LivePollInterval {
				parkOnce.Do(func() { close(parked) })
				<-ctx.Done()
				return ctx.Err()
			}
			return ctx.Err()
		}
		loopDone := make(chan struct{})
		go func() {
			defer close(loopDone)
			h.service.auctionWorkerLoop(workerCtx)
		}()
		<-parked

		entered := make(chan struct{})
		exited := make(chan struct{})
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
		h.orders.statusFn = func(ctx context.Context, _ trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			close(entered)
			<-ctx.Done()
			close(exited)
			return nil, ctx.Err()
		}

		_ = h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			cancel()
			<-loopDone
			t.Fatal("immediate instant pass did not start")
		}
		cancel()
		<-loopDone
		select {
		case <-exited:
		default:
			t.Fatal("auctionWorkerLoop returned before immediate instant pass exited")
		}
		if got := h.service.auctionWorker.activeCount(); got != 0 {
			t.Fatalf("activeCount after shutdown = %d, want 0", got)
		}

		// A Create after worker shutdown still registers and stores cleanly without starting.
		h.orders.statusFn = func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			t.Error("status called after worker shutdown")
			return nil, context.Canceled
		}
		late := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		if late.CompletionWindow != "instant" || late.Status != StatusInProgress {
			t.Fatalf("late Create = %#v", late)
		}
	})

	// If the update to registered lands with a lost answer, confirmAuctionRegistered
	// still starts the immediate deadline pass for an instant batch.
	t.Run("confirmed_registered_write_still_starts_immediately", func(t *testing.T) {
		t.Parallel()
		recording := newRecordingObjectStore(nil)
		var tries atomic.Int32
		hooked := &hookPutObjectStore{
			ObjectStore: recording,
			onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
				if cond.Generation == 0 || !strings.HasPrefix(name, auctionActivePrefix) {
					return recording.Put(ctx, name, data, cond)
				}
				if tries.Add(1) == 1 {
					if _, err := recording.Put(context.Background(), name, data, cond); err != nil {
						t.Errorf("seed registered job: %v", err)
					}
					return StoredObject{}, errors.New("connection reset after write")
				}
				return recording.Put(ctx, name, data, cond)
			},
		}
		h := newWorkerHarness(t, func(opts *Options, _ *AuctionOptions) {
			opts.Store = hooked
		})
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
				Quantity:       1,
				FilledQuantity: 0,
				OpenQuantity:   1,
			}, nil
		}

		created := h.createPoolBatch(t, instantPoolCreateBody("spot", "", 1))
		h.service.waitAuctionWorkerIdle()

		if len(h.ordExec.calls) != 1 {
			t.Fatalf("spot calls after confirmed write = %d, want 1", len(h.ordExec.calls))
		}
		got, getErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", created.ID)
		if getErr != nil || got.Status != StatusCompleted || got.CompletionWindow != "instant" {
			t.Fatalf("GET after confirmed write = (%#v, %#v)", got, getErr)
		}
	})
}
