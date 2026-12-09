package batch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type storeOp struct {
	op         string
	name       string
	generation int64
}

type recordingObjectStore struct {
	inner      *memoryObjectStore
	mu         sync.Mutex
	ops        []storeOp
	timeline   *[]string
	failPutAt  int // 1-based Put count to fail; 0 disables
	failPutEnd int // inclusive end of failing Put range; 0 defaults to failPutAt
	putCount   int
	putErr     error
}

func newRecordingObjectStore(timeline *[]string) *recordingObjectStore {
	return &recordingObjectStore{
		inner:    newMemoryObjectStore(),
		timeline: timeline,
	}
}

func (s *recordingObjectStore) record(op, name string, gen int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ops = append(s.ops, storeOp{op: op, name: name, generation: gen})
	if s.timeline != nil {
		*s.timeline = append(*s.timeline, fmt.Sprintf("store.%s:%s", op, name))
	}
}

func (s *recordingObjectStore) Get(ctx context.Context, name string) (StoredObject, error) {
	s.record("get", name, 0)
	return s.inner.Get(ctx, name)
}

func (s *recordingObjectStore) Put(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
	s.mu.Lock()
	s.putCount++
	failEnd := max(s.failPutEnd, s.failPutAt)
	failNow := s.failPutAt > 0 && s.putCount >= s.failPutAt && s.putCount <= failEnd
	failErr := s.putErr
	s.mu.Unlock()
	s.record("put", name, cond.Generation)
	if failNow {
		return StoredObject{}, failErr
	}
	return s.inner.Put(ctx, name, data, cond)
}

func (s *recordingObjectStore) Delete(ctx context.Context, name string, gen int64) error {
	s.record("delete", name, gen)
	return s.inner.Delete(ctx, name, gen)
}

func (s *recordingObjectStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	s.record("list", prefix, 0)
	return s.inner.List(ctx, prefix, limit, pageToken)
}

func (s *recordingObjectStore) snapshotOps() []storeOp {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]storeOp(nil), s.ops...)
}

func (s *recordingObjectStore) snapshotObjects() map[string][]byte {
	s.inner.mu.Lock()
	defer s.inner.mu.Unlock()
	out := make(map[string][]byte, len(s.inner.objects))
	for k, v := range s.inner.objects {
		out[k] = append([]byte(nil), v.Data...)
	}
	return out
}

type fakeAuctionOrders struct {
	mu           sync.Mutex
	timeline     *[]string
	registerReqs []trustedrouter.AuctionOrderRegisterRequest
	statusReqs   []trustedrouter.AuctionOrderStatusRequest
	cancelReqs   []trustedrouter.AuctionOrderCancelRequest
	// statusNumbersAsGiven: see AuctionOrderStatus.
	statusNumbersAsGiven bool

	registerFn func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error)
	statusFn   func(context.Context, trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error)
	cancelFn   func(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error)
}

func (f *fakeAuctionOrders) AuctionOrderRegister(
	ctx context.Context,
	req trustedrouter.AuctionOrderRegisterRequest,
) (*trustedrouter.AuctionOrderRegisterResult, error) {
	f.mu.Lock()
	f.registerReqs = append(f.registerReqs, req)
	if f.timeline != nil {
		*f.timeline = append(*f.timeline, "orders.register:"+req.OrderID)
	}
	fn := f.registerFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &trustedrouter.AuctionOrderRegisterResult{
		OrderID:          req.OrderID,
		Status:           "new",
		CeilingPrice:     3500,
		HoldMicrodollars: 120000,
		ExpiresAt:        "2026-08-04T16:00:00Z",
		Created:          true,
		WorkspaceID:      "ws_buyer_1",
	}, nil
}

func (f *fakeAuctionOrders) AuctionOrderStatus(
	ctx context.Context,
	req trustedrouter.AuctionOrderStatusRequest,
) (*trustedrouter.AuctionOrderStatusResult, error) {
	f.mu.Lock()
	f.statusReqs = append(f.statusReqs, req)
	if f.timeline != nil {
		*f.timeline = append(*f.timeline, "orders.status:"+req.OrderID)
	}
	fn := f.statusFn
	asGiven := f.statusNumbersAsGiven
	f.mu.Unlock()
	if fn != nil {
		res, err := fn(ctx, req)
		// A test's answer that gives no numbers at all stands for an order
		// with none of its work under a grant, unless the test says that
		// its numbers are to be taken as given.
		if err == nil && res != nil && !asGiven && res.Quantity == 0 && res.FilledQuantity == 0 && res.OpenQuantity == 0 {
			withNumbers := *res
			withNumbers.Quantity = 1
			withNumbers.OpenQuantity = 1
			res = &withNumbers
		}
		return res, err
	}
	return &trustedrouter.AuctionOrderStatusResult{
		OrderID:          req.OrderID,
		Status:           "new",
		HoldMicrodollars: 120000,
		ExpiresAt:        "2026-08-04T16:00:00Z",
		OnDeadline:       "spot",
		WorkspaceID:      "ws_buyer_1",
	}, nil
}

func (f *fakeAuctionOrders) AuctionOrderCancel(
	ctx context.Context,
	req trustedrouter.AuctionOrderCancelRequest,
) (*trustedrouter.AuctionOrderCancelResult, error) {
	f.mu.Lock()
	f.cancelReqs = append(f.cancelReqs, req)
	if f.timeline != nil {
		*f.timeline = append(*f.timeline, "orders.cancel:"+req.OrderID)
	}
	fn := f.cancelFn
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return &trustedrouter.AuctionOrderCancelResult{
		OrderID: req.OrderID,
		Status:  "canceled",
	}, nil
}

func (f *fakeAuctionOrders) totalCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.registerReqs) + len(f.statusReqs) + len(f.cancelReqs)
}

type unusedAuctionGrants struct{}

func (unusedAuctionGrants) AuctionOrdersReady(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
	return nil, errors.New("auction grants client must not run")
}
func (unusedAuctionGrants) AuctionGrantsClaim(context.Context, trustedrouter.AuctionGrantsClaimRequest) (*trustedrouter.AuctionGrantsClaimResult, error) {
	return nil, errors.New("auction grants client must not run")
}
func (unusedAuctionGrants) AuctionGrantRenew(context.Context, trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
	return nil, errors.New("auction grants client must not run")
}
func (unusedAuctionGrants) AuctionGrantSettle(context.Context, trustedrouter.AuctionGrantSettleRequest) (*trustedrouter.AuctionGrantSettleResult, error) {
	return nil, errors.New("auction grants client must not run")
}
func (unusedAuctionGrants) AuctionGrantOverload(context.Context, trustedrouter.AuctionGrantOverloadRequest) (*trustedrouter.AuctionGrantOverloadResult, error) {
	return nil, errors.New("auction grants client must not run")
}

type unusedAuctionGrantExecutor struct{}

func (unusedAuctionGrantExecutor) ExecuteGranted(
	context.Context,
	string,
	string,
	[]byte,
	string,
	trustedrouter.AuctionGrant,
) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
	return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, errors.New("granted executor must not run")
}

func newTestAuctionService(
	t *testing.T,
	store ObjectStore,
	orders AuctionOrderClient,
	now func() time.Time,
	logf func(string, ...any),
) *Service {
	t.Helper()
	var auction *AuctionOptions
	if orders != nil {
		auction = &AuctionOptions{
			Orders:   orders,
			Grants:   unusedAuctionGrants{},
			Executor: unusedAuctionGrantExecutor{},
			Route:    trustedrouter.ConfidentialAuctionRoute,
		}
	}
	svc, err := New(Options{
		Store:         store,
		Protector:     copyProtector{},
		Keys:          allowKeys{"sk-tr-owner": true, "sk-tr-other": true},
		Executor:      httpTestExecutor{client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("executor must not run") })}},
		WorkerID:      "auction-test-worker",
		Concurrency:   2,
		PollInterval:  time.Hour,
		LeaseDuration: time.Minute,
		Now:           now,
		Logf:          logf,
		Auction:       auction,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	svc.auctionSleep = func(ctx context.Context, _ time.Duration) error {
		return ctx.Err()
	}
	return svc
}

func validPoolCreateBody() []byte {
	return []byte(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {
			"max_price": "85%",
			"finish_within": "4h",
			"on_deadline": "spot"
		},
		"requests": [
			{"custom_id": "secret-custom-0", "body": {"messages": [{"role": "user", "content": "secret-prompt-alpha"}]}},
			{"custom_id": "secret-custom-1", "body": {"messages": [{"role": "user", "content": "secret-prompt-beta"}], "max_tokens": 512}}
		]
	}`)
}

// Golden strings captured from the parent commit before types.go was touched.
func TestAuctionOrdinaryBatchAndJobGoldenJSON(t *testing.T) {
	t.Parallel()

	const (
		wantActiveBatch    = `{"id":"batch_0123456789abcdef0123456789abcdef","object":"batch","endpoint":"/v1/chat/completions","model":"test/model","completion_window":"24h","status":"validating","created_at":1785844800,"finalized_at":null,"request_counts":{"total":1,"completed":0,"failed":0},"usage":null,"results":null,"error":null}`
		wantCompletedBatch = `{"id":"batch_0123456789abcdef0123456789abcdef","object":"batch","endpoint":"/v1/chat/completions","model":"test/model","completion_window":"24h","status":"completed","created_at":1785844800,"finalized_at":1785844860,"request_counts":{"total":1,"completed":1,"failed":0},"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"cost":0.000012,"is_byok":false},"results":[{"id":"batch_req_0123456789abcdef01234567","custom_id":"one","response":{"status_code":200,"request_id":"req_1","body":{"id":"chatcmpl-1"}},"error":null}],"error":null}`
		wantActiveJob      = `{"id":"batch_0123456789abcdef0123456789abcdef","object":"batch","endpoint":"/v1/chat/completions","model":"test/model","completion_window":"24h","status":"validating","created_at":1785844800,"finalized_at":null,"request_counts":{"total":1,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"owner_lookup_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","input_object":"trustedrouter-batches/v1/artifacts/batch_0123456789abcdef0123456789abcdef/input.enc","expires_at":1785931200}`
		wantCompletedJob   = `{"id":"batch_0123456789abcdef0123456789abcdef","object":"batch","endpoint":"/v1/chat/completions","model":"test/model","completion_window":"24h","status":"completed","created_at":1785844800,"finalized_at":1785844860,"request_counts":{"total":1,"completed":1,"failed":0},"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"cost":0.000012,"is_byok":false},"results":null,"error":null,"owner_lookup_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","input_object":"trustedrouter-batches/v1/artifacts/batch_0123456789abcdef0123456789abcdef/input.enc","results_object":"trustedrouter-batches/v1/artifacts/batch_0123456789abcdef0123456789abcdef/results.enc","lease_owner":"worker-1","lease_until":1785844920,"next_attempt_at":1785844980,"expiry_attempts":2,"expires_at":1785931200}`
	)

	now := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	ownerHash := strings.Repeat("a", 64)
	jActive := newJob(
		"batch_0123456789abcdef0123456789abcdef",
		ownerHash,
		CreateRequest{
			Endpoint: "/v1/chat/completions",
			Model:    "test/model",
			Requests: []Request{{CustomID: "one", Body: json.RawMessage(`{"model":"test/model"}`)}},
		},
		now,
	)
	finalized := now.Add(time.Minute).Unix()
	bCompleted := jActive.Batch
	bCompleted.Status = StatusCompleted
	bCompleted.FinalizedAt = &finalized
	bCompleted.RequestCounts = RequestCounts{Total: 1, Completed: 1, Failed: 0}
	bCompleted.Usage = &Usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15, Cost: 0.000012, IsBYOK: false, CostMicrodollars: 12}
	bCompleted.Results = []Result{{
		ID:       "batch_req_0123456789abcdef01234567",
		CustomID: "one",
		Response: &ResultResponse{StatusCode: 200, RequestID: "req_1", Body: map[string]any{"id": "chatcmpl-1"}},
	}}
	jCompleted := jActive
	jCompleted.Batch = bCompleted
	jCompleted.Results = nil
	jCompleted.ResultsObject = finalResultsName(jActive.ID)
	jCompleted.LeaseOwner = "worker-1"
	jCompleted.LeaseUntil = now.Add(2 * time.Minute).Unix()
	jCompleted.NextAttemptAt = now.Add(3 * time.Minute).Unix()
	jCompleted.ExpiryAttempts = 2

	for _, tc := range []struct {
		name string
		val  any
		want string
	}{
		{"activeBatch", jActive.Batch, wantActiveBatch},
		{"completedBatch", bCompleted, wantCompletedBatch},
		{"activeJob", jActive, wantActiveJob},
		{"completedJob", jCompleted, wantCompletedJob},
	} {
		got, err := json.Marshal(tc.val)
		if err != nil {
			t.Fatalf("marshal %s: %v", tc.name, err)
		}
		if string(got) != tc.want {
			t.Fatalf("%s golden mismatch:\n got: %s\nwant: %s", tc.name, string(got), tc.want)
		}
	}

	// Ordinary decodeJob must also refuse a job carrying a pool block.
	withPool := jActive
	withPool.Pool = &PoolInfo{MaxPrice: "85%", FinishWithin: "4h", OnDeadline: "spot", OrderID: "pool_0123456789abcdef0123456789abcdef"}
	encoded, err := json.Marshal(withPool)
	if err != nil {
		t.Fatalf("marshal withPool: %v", err)
	}
	if _, err := decodeJob(encoded); err == nil {
		t.Fatal("decodeJob accepted an ordinary job with a pool block")
	}
}

func TestAuctionObjectNamesPinOrdinaryAndAuctionPrefixes(t *testing.T) {
	t.Parallel()

	const ordID = "batch_0123456789abcdef0123456789abcdef"
	const poolID = "batch_pool_0123456789abcdef0123456789abcdef"

	if !validBatchID(ordID) || validBatchID(poolID) {
		t.Fatalf("validBatchID(%q)=%v validBatchID(%q)=%v", ordID, validBatchID(ordID), poolID, validBatchID(poolID))
	}
	if !validAuctionBatchID(poolID) || validAuctionBatchID(ordID) {
		t.Fatalf("validAuctionBatchID(%q)=%v validAuctionBatchID(%q)=%v", poolID, validAuctionBatchID(poolID), ordID, validAuctionBatchID(ordID))
	}
	for _, bad := range []string{
		"batch_pool_0123456789ABCDEF0123456789abcdef", // uppercase hex
		"batch_pool_0123456789abcdef",                 // too short
		"batch_pool_0123456789abcdef0123456789abcdef0",
		"batch_pool_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
	} {
		if validAuctionBatchID(bad) {
			t.Fatalf("validAuctionBatchID accepted %q", bad)
		}
	}

	// Pin every ordinary object name.
	if got := activeJobName(ordID); got != "trustedrouter-batches/v1/active/"+ordID+".json" {
		t.Fatalf("activeJobName = %q", got)
	}
	if got := terminalJobName(ordID); got != "trustedrouter-batches/v1/jobs/"+ordID+".json" {
		t.Fatalf("terminalJobName = %q", got)
	}
	if got := inputObjectName(ordID); got != "trustedrouter-batches/v1/artifacts/"+ordID+"/input.enc" {
		t.Fatalf("inputObjectName = %q", got)
	}
	if got := finalResultsName(ordID); got != "trustedrouter-batches/v1/artifacts/"+ordID+"/results.enc" {
		t.Fatalf("finalResultsName = %q", got)
	}
	if got := itemResultName(ordID, 7); got != "trustedrouter-batches/v1/artifacts/"+ordID+"/items/00000007.enc" {
		t.Fatalf("itemResultName = %q", got)
	}
	if got := itemStateName(ordID, 7); got != "trustedrouter-batches/v1/artifacts/"+ordID+"/states/00000007.enc" {
		t.Fatalf("itemStateName = %q", got)
	}
	if got := itemResultPrefix(ordID); got != "trustedrouter-batches/v1/artifacts/"+ordID+"/items/" {
		t.Fatalf("itemResultPrefix = %q", got)
	}

	// Pin every auction object name.
	if got := auctionActiveJobName(poolID); got != "trustedrouter-batches/v1/auction/active/"+poolID+".json" {
		t.Fatalf("auctionActiveJobName = %q", got)
	}
	if got := auctionTerminalJobName(poolID); got != "trustedrouter-batches/v1/auction/jobs/"+poolID+".json" {
		t.Fatalf("auctionTerminalJobName = %q", got)
	}
	if got := auctionInputObjectName(poolID); got != "trustedrouter-batches/v1/auction/artifacts/"+poolID+"/input.enc" {
		t.Fatalf("auctionInputObjectName = %q", got)
	}
	if got := auctionFinalResultsName(poolID); got != "trustedrouter-batches/v1/auction/artifacts/"+poolID+"/results.enc" {
		t.Fatalf("auctionFinalResultsName = %q", got)
	}
	if got := auctionItemResultName(poolID, 7, "2-1"); got != "trustedrouter-batches/v1/auction/artifacts/"+poolID+"/items/00000007.2-1.enc" {
		t.Fatalf("auctionItemResultName = %q", got)
	}
	if got := auctionItemStateName(poolID, 7, "2-1"); got != "trustedrouter-batches/v1/auction/artifacts/"+poolID+"/states/00000007.2-1.enc" {
		t.Fatalf("auctionItemStateName = %q", got)
	}
	if got := auctionOldItemResultName(poolID, 7); got != "trustedrouter-batches/v1/auction/artifacts/"+poolID+"/items/00000007.enc" {
		t.Fatalf("auctionOldItemResultName = %q", got)
	}
	if got := auctionItemResultPrefix(poolID); got != "trustedrouter-batches/v1/auction/artifacts/"+poolID+"/items/" {
		t.Fatalf("auctionItemResultPrefix = %q", got)
	}
}

func TestAuctionK1FeatureOffIdenticalToToday(t *testing.T) {
	t.Parallel()

	now := func() time.Time { return time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC) }
	store := newRecordingObjectStore(nil)
	serviceOff := newTestAuctionService(t, store, nil, now, nil)

	bodyWithPool := []byte(`{"endpoint":"/v1/chat/completions","model":"professional","pool":{"max_price":"85%","finish_within":"4h"},"requests":[{"custom_id":"one","body":{"messages":[{"role":"user","content":"hi"}]}}]}`)
	bodyWithPoool := bytes.Replace(bodyWithPool, []byte(`"pool":`), []byte(`"poool":`), 1)

	_, errPool := serviceOff.Create(t.Context(), "sk-tr-owner", bodyWithPool)
	_, errPoool := serviceOff.Create(t.Context(), "sk-tr-owner", bodyWithPoool)
	if errPool == nil || errPoool == nil {
		t.Fatalf("expected errors: pool=%#v poool=%#v", errPool, errPoool)
	}
	if errPool.Status != errPoool.Status || errPool.Type != errPoool.Type || errPool.Code != errPoool.Code {
		t.Fatalf("pool err = %#v, poool err = %#v", errPool, errPoool)
	}
	if errPool.Status != 400 || errPool.Type != "invalid_request_error" || errPool.Code != "bad_request" || errPool.Param != "pool" {
		t.Fatalf("pool err = %#v, want today's 400 unknown-field error", errPool)
	}
	if strings.ReplaceAll(errPool.Message, "pool", "FIELD") != strings.ReplaceAll(errPoool.Message, "poool", "FIELD") {
		t.Fatalf("messages differ beyond field name: pool=%q poool=%q", errPool.Message, errPoool.Message)
	}
	if errPool.Message != `unknown field "pool"` {
		t.Fatalf("pool message = %q, want %q", errPool.Message, `unknown field "pool"`)
	}
	if ops := store.snapshotOps(); len(ops) != 0 {
		t.Fatalf("store saw calls with feature off: %#v", ops)
	}

	// Even if a Pool job exists in storage, PrepareGet with feature off treats
	// the Pool-shaped ID identically to an unknown ordinary ID and touches no object.
	const poolID = "batch_pool_0123456789abcdef0123456789abcdef"
	_, errGetPool := serviceOff.PrepareGet(t.Context(), "sk-tr-owner", poolID)
	_, errGetBad := serviceOff.PrepareGet(t.Context(), "sk-tr-owner", "batch_not_valid")
	if ops := store.snapshotOps(); len(ops) != 0 {
		t.Fatalf("store saw calls for Pool-shaped ID with feature off: %#v", ops)
	}
	_, errGetMissingOrd := serviceOff.PrepareGet(t.Context(), "sk-tr-owner", "batch_0123456789abcdef0123456789abcdef")
	if errGetPool == nil || errGetBad == nil || errGetMissingOrd == nil {
		t.Fatalf("expected 404 errors: pool=%#v bad=%#v missingOrd=%#v", errGetPool, errGetBad, errGetMissingOrd)
	}
	if *errGetPool != *errGetBad || *errGetPool != *errGetMissingOrd {
		t.Fatalf("404 answers differ: pool=%#v bad=%#v missingOrd=%#v", errGetPool, errGetBad, errGetMissingOrd)
	}
}

func TestAuctionK2FeatureOnOrdinaryPathIdentical(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }

	cases := []struct {
		name   string
		bearer string
		body   string
		valid  bool
	}{
		{
			name:   "valid chat",
			bearer: "sk-tr-owner",
			body:   `{"endpoint":"/v1/chat/completions","model":"test/model","requests":[{"custom_id":"a","body":{"messages":[{"role":"user","content":"hello"}]}},{"custom_id":"b","body":{"model":"test/model","messages":[{"role":"user","content":"world"}]}}]}`,
			valid:  true,
		},
		{
			name:   "valid responses",
			bearer: "sk-tr-owner",
			body:   `{"endpoint":"/v1/responses","model":"test/model","requests":[{"custom_id":"r1","body":{"input":"hello"}}]}`,
			valid:  true,
		},
		{
			name:   "valid messages",
			bearer: "sk-tr-owner",
			body:   `{"endpoint":"/v1/messages","model":"test/model","requests":[{"custom_id":"m1","body":{"messages":[{"role":"user","content":"hello"}]}}]}`,
			valid:  true,
		},
		{
			name:   "valid embeddings",
			bearer: "sk-tr-owner",
			body:   `{"endpoint":"/v1/embeddings","model":"embed/model","requests":[{"custom_id":"e1","body":{"input":["one","two"]}}]}`,
			valid:  true,
		},
		{
			name:   "invalid json",
			bearer: "sk-tr-owner",
			body:   `{bad`,
		},
		{
			name:   "invalid order",
			bearer: "sk-tr-owner",
			body:   `{"requests":[{"custom_id":"a","body":{}}],"endpoint":"/v1/chat/completions","model":"m"}`,
		},
		{
			name:   "unknown field",
			bearer: "sk-tr-owner",
			body:   `{"endpoint":"/v1/chat/completions","model":"m","metadata":{},"requests":[{"custom_id":"a","body":{}}]}`,
		},
		{
			name:   "streaming rejected",
			bearer: "sk-tr-owner",
			body:   `{"endpoint":"/v1/chat/completions","model":"m","requests":[{"custom_id":"a","body":{"stream":true}}]}`,
		},
		{
			name:   "invalid key",
			bearer: "sk-tr-invalid",
			body:   `{"endpoint":"/v1/chat/completions","model":"m","requests":[{"custom_id":"a","body":{}}]}`,
		},
	}

	normalizeID := func(s, id string) string {
		if id == "" {
			return s
		}
		return strings.ReplaceAll(s, id, "batch_<ID>")
	}

	for _, tc := range cases {
		t.Run("POST_"+tc.name, func(t *testing.T) {
			t.Parallel()
			storeOff := newRecordingObjectStore(nil)
			storeOn := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{}
			svcOff := newTestAuctionService(t, storeOff, nil, nowFn, nil)
			svcOn := newTestAuctionService(t, storeOn, orders, nowFn, nil)

			batchOff, errOff := svcOff.Create(t.Context(), tc.bearer, []byte(tc.body))
			batchOn, errOn := svcOn.Create(t.Context(), tc.bearer, []byte(tc.body))

			if orders.totalCalls() != 0 {
				t.Fatalf("ordinary request called auction orders %d times", orders.totalCalls())
			}
			if !tc.valid {
				if batchOff != nil || batchOn != nil {
					t.Fatalf("expected nil batches: off=%#v on=%#v", batchOff, batchOn)
				}
				if !reflect.DeepEqual(errOff, errOn) {
					t.Fatalf("errors differ:\n off: %#v\n  on: %#v", errOff, errOn)
				}
				if !reflect.DeepEqual(storeOff.snapshotOps(), storeOn.snapshotOps()) {
					t.Fatalf("store ops differ:\n off: %#v\n  on: %#v", storeOff.snapshotOps(), storeOn.snapshotOps())
				}
				return
			}
			if errOff != nil || errOn != nil {
				t.Fatalf("unexpected errors: off=%#v on=%#v", errOff, errOn)
			}
			rawOff, err := json.Marshal(batchOff)
			if err != nil {
				t.Fatal(err)
			}
			rawOn, err := json.Marshal(batchOn)
			if err != nil {
				t.Fatal(err)
			}
			if normalizeID(string(rawOff), batchOff.ID) != normalizeID(string(rawOn), batchOn.ID) {
				t.Fatalf("response JSON differs:\n off: %s\n  on: %s", rawOff, rawOn)
			}

			normOps := func(ops []storeOp, id string) []storeOp {
				out := make([]storeOp, len(ops))
				for i, o := range ops {
					out[i] = storeOp{op: o.op, name: normalizeID(o.name, id), generation: o.generation}
				}
				return out
			}
			if !reflect.DeepEqual(normOps(storeOff.snapshotOps(), batchOff.ID), normOps(storeOn.snapshotOps(), batchOn.ID)) {
				t.Fatalf("store ops differ:\n off: %#v\n  on: %#v", storeOff.snapshotOps(), storeOn.snapshotOps())
			}

			normObjs := func(objs map[string][]byte, id string) map[string]string {
				out := make(map[string]string, len(objs))
				for k, v := range objs {
					out[normalizeID(k, id)] = normalizeID(string(v), id)
				}
				return out
			}
			if !reflect.DeepEqual(normObjs(storeOff.snapshotObjects(), batchOff.ID), normObjs(storeOn.snapshotObjects(), batchOn.ID)) {
				t.Fatalf("stored objects differ:\n off: %#v\n  on: %#v", normObjs(storeOff.snapshotObjects(), batchOff.ID), normObjs(storeOn.snapshotObjects(), batchOn.ID))
			}
		})
	}

	// Ordinary GET comparison on identical seeded stores (active, completed, missing, cross-owner).
	t.Run("GET_ordinary_batches", func(t *testing.T) {
		t.Parallel()
		storeOff := newRecordingObjectStore(nil)
		storeOn := newRecordingObjectStore(nil)
		orders := &fakeAuctionOrders{}
		svcOff := newTestAuctionService(t, storeOff, nil, nowFn, nil)
		svcOn := newTestAuctionService(t, storeOn, orders, nowFn, nil)

		const activeID = "batch_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		const doneID = "batch_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
		const missingID = "batch_cccccccccccccccccccccccccccccccc"
		ownerHash := trustedrouter.LookupHash("sk-tr-owner")

		activeJob := newJob(activeID, ownerHash, CreateRequest{
			Endpoint: "/v1/chat/completions", Model: "test/model",
			Requests: []Request{{CustomID: "c1", Body: json.RawMessage(`{"model":"test/model"}`)}},
		}, fixedNow)
		activeBytes, _ := json.Marshal(activeJob)

		doneJob := newJob(doneID, ownerHash, CreateRequest{
			Endpoint: "/v1/chat/completions", Model: "test/model",
			Requests: []Request{{CustomID: "c1", Body: json.RawMessage(`{"model":"test/model"}`)}},
		}, fixedNow)
		doneJob.Status = StatusCompleted
		fin := fixedNow.Add(time.Minute).Unix()
		doneJob.FinalizedAt = &fin
		doneJob.RequestCounts.Completed = 1
		doneBytes, _ := json.Marshal(doneJob)

		itemCP, _ := json.Marshal(itemCheckpoint{
			Result: Result{
				ID:       resultID(doneID, "c1"),
				CustomID: "c1",
				Response: &ResultResponse{StatusCode: 200, RequestID: "req_1", Body: map[string]any{"ok": true}},
			},
		})

		for _, st := range []*memoryObjectStore{storeOff.inner, storeOn.inner} {
			_, _ = st.Put(t.Context(), activeJobName(activeID), activeBytes, PutCondition{Generation: 0})
			_, _ = st.Put(t.Context(), terminalJobName(doneID), doneBytes, PutCondition{Generation: 0})
			_, _ = st.Put(t.Context(), itemResultName(doneID, 0), itemCP, PutCondition{Generation: 0})
		}

		for _, q := range []struct {
			bearer string
			id     string
		}{
			{"sk-tr-owner", activeID},
			{"sk-tr-owner", doneID},
			{"sk-tr-other", activeID},
			{"sk-tr-owner", missingID},
			{"sk-tr-invalid", activeID},
		} {
			gotOff, errOff := getBatchForTest(t.Context(), svcOff, q.bearer, q.id)
			gotOn, errOn := getBatchForTest(t.Context(), svcOn, q.bearer, q.id)
			if !reflect.DeepEqual(errOff, errOn) {
				t.Fatalf("GET(%s,%s) err differs: off=%#v on=%#v", q.bearer, q.id, errOff, errOn)
			}
			rawOff, _ := json.Marshal(gotOff)
			rawOn, _ := json.Marshal(gotOn)
			if !bytes.Equal(rawOff, rawOn) {
				t.Fatalf("GET(%s,%s) JSON differs:\n off: %s\n  on: %s", q.bearer, q.id, rawOff, rawOn)
			}
		}
		if !reflect.DeepEqual(storeOff.snapshotOps(), storeOn.snapshotOps()) {
			t.Fatalf("GET store ops differ:\n off: %#v\n  on: %#v", storeOff.snapshotOps(), storeOn.snapshotOps())
		}
		if orders.totalCalls() != 0 {
			t.Fatalf("ordinary GET called auction orders %d times", orders.totalCalls())
		}
	})
}

func TestAuctionCreateStoresBoundsMatchingRegisterRequest(t *testing.T) {
	t.Parallel()

	nowFn := func() time.Time { return time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC) }
	for _, tc := range []struct {
		endpoint     string
		reqBody      string
		explicitBody string
		wantCapField string
	}{
		{"/v1/chat/completions", `{"messages":[{"role":"user","content":"hello"}]}`, `{"messages":[{"role":"user","content":"hello"}],"max_tokens":250}`, "max_tokens"},
		{"/v1/messages", `{"messages":[{"role":"user","content":"hello"}]}`, `{"messages":[{"role":"user","content":"hello"}],"max_tokens":250}`, "max_tokens"},
		{"/v1/responses", `{"input":"hello"}`, `{"input":"hello","max_output_tokens":250}`, "max_output_tokens"},
	} {
		t.Run(tc.endpoint, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{}
			svc := newTestAuctionService(t, store, orders, nowFn, nil)

			raw := fmt.Sprintf(
				`{"endpoint":%q,"model":"efficient","pool":{"max_price":"112.5%%","finish_within":"2h"},"requests":[{"custom_id":"r0","body":%s},{"custom_id":"r1","body":%s}]}`,
				tc.endpoint,
				tc.reqBody,
				tc.explicitBody,
			)
			created, apiErr := svc.Create(t.Context(), "sk-tr-owner", []byte(raw))
			if apiErr != nil {
				t.Fatalf("Create: %#v", apiErr)
			}
			inputObj, err := store.inner.Get(t.Context(), auctionInputObjectName(created.ID))
			if err != nil {
				t.Fatalf("get input object: %v", err)
			}
			var payload auctionEncryptedPayload
			if err := json.Unmarshal(inputObj.Data, &payload); err != nil {
				t.Fatalf("unmarshal input payload: %v", err)
			}
			if payload.APIKeyLookupHash != trustedrouter.LookupHash("sk-tr-owner") {
				t.Fatalf("lookup hash mismatch")
			}
			if len(payload.Requests) != 2 || len(payload.Bounds) != 2 {
				t.Fatalf("requests=%d bounds=%d", len(payload.Requests), len(payload.Bounds))
			}
			var firstBody map[string]any
			if err := json.Unmarshal(payload.Requests[0].Body, &firstBody); err != nil {
				t.Fatal(err)
			}
			if firstBody[tc.wantCapField] != float64(4096) {
				t.Fatalf("default cap field %q = %#v, want 4096 (body=%s)", tc.wantCapField, firstBody[tc.wantCapField], string(payload.Requests[0].Body))
			}
			if payload.Bounds[0] != (trustedrouter.AuctionRequestBound{int64(len(payload.Requests[0].Body)), 4096}) {
				t.Fatalf("bound[0] = %v, want [%d, 4096]", payload.Bounds[0], len(payload.Requests[0].Body))
			}
			if payload.Bounds[1] != (trustedrouter.AuctionRequestBound{int64(len(payload.Requests[1].Body)), 250}) {
				t.Fatalf("bound[1] = %v, want [%d, 250]", payload.Bounds[1], len(payload.Requests[1].Body))
			}
			if len(orders.registerReqs) != 1 || !reflect.DeepEqual(orders.registerReqs[0].Requests, payload.Bounds) {
				t.Fatalf("registered bounds %v != stored bounds %v", orders.registerReqs[0].Requests, payload.Bounds)
			}
		})
	}
}

func TestAuctionCreateNewOrderStoresUnderAuctionPrefixOnly(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	var timeline []string
	store := newRecordingObjectStore(&timeline)
	var logsMu sync.Mutex
	var logs []string
	var jobPresentDuringRegister bool
	var stateDuringRegister string

	orders := &fakeAuctionOrders{timeline: &timeline}
	orders.registerFn = func(ctx context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
		storedJob, err := store.inner.Get(ctx, auctionActiveJobName(req.BatchID))
		if err == nil {
			if decoded, decErr := decodeAuctionJob(storedJob.Data); decErr == nil {
				jobPresentDuringRegister = true
				stateDuringRegister = decoded.State
			}
		}
		return &trustedrouter.AuctionOrderRegisterResult{
			OrderID:          req.OrderID,
			Status:           "new",
			CeilingPrice:     4200,
			HoldMicrodollars: 250000,
			ExpiresAt:        "2026-08-04T16:00:00Z",
			Created:          true,
			WorkspaceID:      "ws_buyer_1",
		}, nil
	}

	svc := newTestAuctionService(t, store, orders, func() time.Time { return fixedNow }, func(format string, args ...any) {
		logsMu.Lock()
		defer logsMu.Unlock()
		logs = append(logs, fmt.Sprintf(format, args...))
	})

	created, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
	if apiErr != nil {
		t.Fatalf("Create: %#v", apiErr)
	}
	if !validAuctionBatchID(created.ID) {
		t.Fatalf("created ID = %q, want batch_pool_<32 hex>", created.ID)
	}
	wantOrderID := auctionOrderIDForBatch(created.ID)
	if created.Status != StatusInProgress || created.Model != "professional" || created.CompletionWindow != "4h" {
		t.Fatalf("created = %#v", created)
	}
	wantPool := &PoolInfo{MaxPrice: "85%", FinishWithin: "4h", OnDeadline: "spot", MinPrivacy: "confidential", OrderID: wantOrderID}
	if !reflect.DeepEqual(created.Pool, wantPool) {
		t.Fatalf("created.Pool = %#v, want %#v", created.Pool, wantPool)
	}

	// Prove job was persisted in state "registering" BEFORE orders/register ran.
	if !jobPresentDuringRegister || stateDuringRegister != auctionStateRegistering {
		t.Fatalf("during register: present=%v state=%q, want true/registering", jobPresentDuringRegister, stateDuringRegister)
	}
	wantTimeline := []string{
		"store.put:" + auctionInputObjectName(created.ID),
		"store.put:" + auctionActiveJobName(created.ID),
		"orders.register:" + wantOrderID,
		"store.put:" + auctionActiveJobName(created.ID),
	}
	if !reflect.DeepEqual(timeline, wantTimeline) {
		t.Fatalf("call order:\n got: %v\nwant: %v", timeline, wantTimeline)
	}

	// Verify active job is now "registered" under auction prefix and NOTHING is under ordinary prefixes.
	objs := store.snapshotObjects()
	if len(objs) != 2 {
		t.Fatalf("store has %d objects, want 2: %v", len(objs), objs)
	}
	for name := range objs {
		for _, ordinaryPrefix := range []string{activePrefix, terminalPrefix, artifactPrefix} {
			if strings.HasPrefix(name, ordinaryPrefix) {
				t.Fatalf("Pool batch wrote under ordinary prefix %q: %q", ordinaryPrefix, name)
			}
		}
	}
	aj, err := decodeAuctionJob(objs[auctionActiveJobName(created.ID)])
	if err != nil {
		t.Fatalf("decodeAuctionJob: %v", err)
	}
	if aj.State != auctionStateRegistered || aj.Status != StatusInProgress ||
		aj.WorkspaceID != "ws_buyer_1" || aj.CeilingPrice != 4200 || aj.HoldMicrodollars != 250000 ||
		aj.ExpiresAt != time.Date(2026, 8, 4, 16, 0, 0, 0, time.UTC).Unix() {
		t.Fatalf("stored auctionJob = %#v", aj)
	}

	// Ordinary worker pass finds nothing to run (executor would fail if invoked).
	if err := svc.runAvailable(t.Context()); err != nil {
		t.Fatalf("runAvailable: %v", err)
	}

	// Verify register request JSON matches the exact contract fields.
	if len(orders.registerReqs) != 1 {
		t.Fatalf("register calls = %d, want 1", len(orders.registerReqs))
	}
	regJSON, err := json.Marshal(orders.registerReqs[0])
	if err != nil {
		t.Fatal(err)
	}
	var regMap map[string]any
	if err := json.Unmarshal(regJSON, &regMap); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(regMap))
	for k := range regMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	wantKeys := []string{"api_key_lookup_hash", "batch_id", "grade", "lifetime_seconds", "limit_bps", "on_deadline", "order_id", "requests"}
	if !slices.Equal(keys, wantKeys) {
		t.Fatalf("register JSON keys = %v, want %v", keys, wantKeys)
	}
	if regMap["order_id"] != wantOrderID || regMap["batch_id"] != created.ID ||
		regMap["api_key_lookup_hash"] != trustedrouter.LookupHash("sk-tr-owner") ||
		regMap["grade"] != "professional" || regMap["limit_bps"] != float64(8500) ||
		regMap["lifetime_seconds"] != float64(14400) || regMap["on_deadline"] != "spot" {
		t.Fatalf("register JSON = %s", string(regJSON))
	}

	// Logs: one line with IDs and counts only; no key, no lookup hash, no custom_id or prompt.
	logsMu.Lock()
	logLines := append([]string(nil), logs...)
	logsMu.Unlock()
	if len(logLines) != 1 {
		t.Fatalf("log lines = %d, want 1: %v", len(logLines), logLines)
	}
	line := logLines[0]
	for _, want := range []string{created.ID, wantOrderID, "request_count=2"} {
		if !strings.Contains(line, want) {
			t.Fatalf("log line %q missing %q", line, want)
		}
	}
	for _, secret := range []string{"sk-tr-owner", trustedrouter.LookupHash("sk-tr-owner"), "secret-custom-0", "secret-prompt-alpha"} {
		if strings.Contains(line, secret) {
			t.Fatalf("log line %q leaked %q", line, secret)
		}
	}
}

func TestAuctionCreateRejectedDeletesStoreAndReturns402(t *testing.T) {
	t.Parallel()

	store := newRecordingObjectStore(nil)
	orders := &fakeAuctionOrders{
		registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID: req.OrderID,
				Status:  "rejected",
			}, nil
		},
	}
	svc := newTestAuctionService(t, store, orders, time.Now, nil)

	_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
	if apiErr == nil || apiErr.Status != 402 || apiErr.Code != "pool_insufficient_balance" {
		t.Fatalf("apiErr = %#v, want 402 pool_insufficient_balance", apiErr)
	}
	if objs := store.snapshotObjects(); len(objs) != 0 {
		t.Fatalf("store not empty after rejected order: %v", objs)
	}
	if len(orders.cancelReqs) != 0 {
		t.Fatalf("cancel calls = %d, want 0", len(orders.cancelReqs))
	}
}

func TestAuctionCreatePendingNewOutcomes(t *testing.T) {
	t.Parallel()

	t.Run("pending_new then new", func(t *testing.T) {
		t.Parallel()
		store := newRecordingObjectStore(nil)
		polls := 0
		orders := &fakeAuctionOrders{
			registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{
					OrderID:      req.OrderID,
					Status:       "pending_new",
					CeilingPrice: 3100,
				}, nil
			},
			statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				polls++
				if polls < 3 {
					return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "pending_new"}, nil
				}
				return &trustedrouter.AuctionOrderStatusResult{
					OrderID:          req.OrderID,
					Status:           "new",
					HoldMicrodollars: 99000,
					ExpiresAt:        "2026-08-04T16:00:00Z",
					WorkspaceID:      "ws_buyer_1",
				}, nil
			},
		}
		svc := newTestAuctionService(t, store, orders, time.Now, nil)

		created, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
		if apiErr != nil {
			t.Fatalf("Create: %#v", apiErr)
		}
		if created.Status != StatusInProgress || len(orders.statusReqs) != 3 || len(orders.cancelReqs) != 0 {
			t.Fatalf("created=%#v statusCalls=%d cancelCalls=%d", created, len(orders.statusReqs), len(orders.cancelReqs))
		}
		aj, err := decodeAuctionJob(store.snapshotObjects()[auctionActiveJobName(created.ID)])
		if err != nil || aj.State != auctionStateRegistered || aj.CeilingPrice != 3100 || aj.HoldMicrodollars != 99000 || aj.WorkspaceID != "ws_buyer_1" {
			t.Fatalf("stored job = %#v err=%v", aj, err)
		}
	})

	t.Run("pending_new then rejected", func(t *testing.T) {
		t.Parallel()
		store := newRecordingObjectStore(nil)
		orders := &fakeAuctionOrders{
			registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{OrderID: req.OrderID, Status: "pending_new"}, nil
			},
			statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "rejected"}, nil
			},
		}
		svc := newTestAuctionService(t, store, orders, time.Now, nil)

		_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
		if apiErr == nil || apiErr.Status != 402 || apiErr.Code != "pool_insufficient_balance" {
			t.Fatalf("apiErr = %#v, want 402 pool_insufficient_balance", apiErr)
		}
		if len(store.snapshotObjects()) != 0 || len(orders.cancelReqs) != 0 {
			t.Fatalf("store=%d cancels=%d, want 0/0", len(store.snapshotObjects()), len(orders.cancelReqs))
		}
	})

	t.Run("pending_new throughout", func(t *testing.T) {
		t.Parallel()
		store := newRecordingObjectStore(nil)
		orders := &fakeAuctionOrders{
			registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{OrderID: req.OrderID, Status: "pending_new"}, nil
			},
			statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
				return &trustedrouter.AuctionOrderStatusResult{OrderID: req.OrderID, Status: "pending_new"}, nil
			},
		}
		svc := newTestAuctionService(t, store, orders, time.Now, nil)

		_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
		if apiErr == nil || apiErr.Status != 503 || apiErr.Code != "pool_unavailable" {
			t.Fatalf("apiErr = %#v, want 503 pool_unavailable", apiErr)
		}
		if len(orders.statusReqs) != auctionPendingMaxPolls {
			t.Fatalf("status polls = %d, want %d", len(orders.statusReqs), auctionPendingMaxPolls)
		}
		if len(orders.cancelReqs) != 1 {
			t.Fatalf("cancel calls = %d, want 1", len(orders.cancelReqs))
		}
		objs := store.snapshotObjects()
		if len(objs) != 2 {
			t.Fatalf("store objects = %d, want 2 (job left registering + input)", len(objs))
		}
		jobID := orders.registerReqs[0].BatchID
		aj, err := decodeAuctionJob(objs[auctionActiveJobName(jobID)])
		if err != nil || aj.State != auctionStateRegistering {
			t.Fatalf("left job = %#v err=%v, want state registering", aj, err)
		}
	})

	t.Run("pending_new honors canceled context", func(t *testing.T) {
		t.Parallel()
		store := newRecordingObjectStore(nil)
		ctx, cancel := context.WithCancel(t.Context())
		orders := &fakeAuctionOrders{
			registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				cancel()
				return &trustedrouter.AuctionOrderRegisterResult{OrderID: req.OrderID, Status: "pending_new"}, nil
			},
		}
		svc := newTestAuctionService(t, store, orders, time.Now, nil)

		_, apiErr := svc.Create(ctx, "sk-tr-owner", validPoolCreateBody())
		if apiErr == nil || apiErr.Status != 503 || apiErr.Code != "pool_unavailable" {
			t.Fatalf("apiErr = %#v, want 503 pool_unavailable", apiErr)
		}
		if len(orders.statusReqs) != 0 {
			t.Fatalf("status polls after cancel = %d, want 0", len(orders.statusReqs))
		}
		if len(orders.cancelReqs) != 1 {
			t.Fatalf("cancel calls = %d, want 1", len(orders.cancelReqs))
		}
	})
}

func TestAuctionCreateDefiniteRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		regErr     error
		wantStatus int
		wantCode   string
		wantMsg    string
	}{
		{
			name:       "403 forbidden",
			regErr:     &trustedrouter.ControlPlaneError{StatusCode: 403, Type: "pool_workspace_disabled", Message: "pool disabled for workspace"},
			wantStatus: 403,
			wantCode:   "pool_workspace_disabled",
			wantMsg:    "pool disabled for workspace",
		},
		{
			name:       "404 with type becomes 401",
			regErr:     &trustedrouter.ControlPlaneError{StatusCode: 404, Type: "invalid_api_key", Message: "unknown key"},
			wantStatus: 401,
			wantCode:   "invalid_api_key",
			wantMsg:    "unknown key",
		},
		{
			name:       "409 conflict becomes 400",
			regErr:     &trustedrouter.ControlPlaneError{StatusCode: 409, Type: "order_exists", Message: "order already registered"},
			wantStatus: 400,
			wantCode:   "order_exists",
			wantMsg:    "order already registered",
		},
		{
			name:       "422 unprocessable becomes 400",
			regErr:     &trustedrouter.ControlPlaneError{StatusCode: 422, Type: "invalid_grade", Message: "grade is not active"},
			wantStatus: 400,
			wantCode:   "invalid_grade",
			wantMsg:    "grade is not active",
		},
		{
			name:       "404 without type becomes 503 pool_unavailable",
			regErr:     &trustedrouter.ControlPlaneError{StatusCode: 404, Type: "", Body: "404 page not found"},
			wantStatus: 503,
			wantCode:   "pool_unavailable",
		},
		{
			name:       "503 pool_unavailable",
			regErr:     &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_unavailable", Message: "pool is turned off"},
			wantStatus: 503,
			wantCode:   "pool_unavailable",
			wantMsg:    "pool is turned off",
		},
		{
			name:       "503 pool_index_unavailable",
			regErr:     &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "pool_index_unavailable", Message: "index stale"},
			wantStatus: 503,
			wantCode:   "pool_index_unavailable",
			wantMsg:    "index stale",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{
				registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
					return nil, tc.regErr
				},
			}
			svc := newTestAuctionService(t, store, orders, time.Now, nil)

			_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if apiErr == nil {
				t.Fatalf("expected error, got nil")
			}
			if apiErr.Status != tc.wantStatus || apiErr.Code != tc.wantCode {
				t.Fatalf("apiErr = %#v, want status=%d code=%q", apiErr, tc.wantStatus, tc.wantCode)
			}
			if tc.wantMsg != "" && apiErr.Message != tc.wantMsg {
				t.Fatalf("message = %q, want %q", apiErr.Message, tc.wantMsg)
			}
			if objs := store.snapshotObjects(); len(objs) != 0 {
				t.Fatalf("store not empty after definite refusal: %v", objs)
			}
			if len(orders.cancelReqs) != 0 {
				t.Fatalf("cancel calls = %d, want 0", len(orders.cancelReqs))
			}
		})
	}
}

func TestAuctionCreateUnknownOutcomesCancelOnceAndLeaveRegistering(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		registerFn func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error)
	}{
		{
			name: "transport error",
			registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return nil, errors.New("dial tcp: connection reset by peer")
			},
		},
		{
			// The request may have reached the control plane and placed the
			// order before the answer was lost.
			name: "timeout",
			registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return nil, fmt.Errorf("post /internal/gateway/auction/orders/register: %w", context.DeadlineExceeded)
			},
		},
		{
			// What the control plane answers when something fails after the
			// order was placed.
			name: "503 service_unavailable",
			registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "service_unavailable", Message: "retry"}
			},
		},
		{
			name: "500 internal error",
			registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 500, Type: "internal_error", Message: "boom"}
			},
		},
		{
			name: "503 other error type",
			registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 503, Type: "database_overloaded", Message: "retry"}
			},
		},
		{
			name: "200 unparseable expires_at",
			registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{
					OrderID:          req.OrderID,
					Status:           "new",
					CeilingPrice:     1000,
					HoldMicrodollars: 5000,
					ExpiresAt:        "not-a-date",
					WorkspaceID:      "ws_1",
				}, nil
			},
		},
		{
			name: "200 unexpected status",
			registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{
					OrderID: req.OrderID,
					Status:  "mystery_status",
				}, nil
			},
		},
		{
			name: "200 mismatched order_id",
			registerFn: func(_ context.Context, _ trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				return &trustedrouter.AuctionOrderRegisterResult{
					OrderID:     "pool_wrong",
					Status:      "new",
					ExpiresAt:   "2026-08-04T16:00:00Z",
					WorkspaceID: "ws_1",
				}, nil
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{
				registerFn: tc.registerFn,
				cancelFn: func(context.Context, trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
					return nil, errors.New("cancel failed too, must be ignored")
				},
			}
			svc := newTestAuctionService(t, store, orders, time.Now, nil)

			_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if apiErr == nil || apiErr.Status != 503 || apiErr.Code != "pool_unavailable" {
				t.Fatalf("apiErr = %#v, want 503 pool_unavailable", apiErr)
			}
			if len(orders.cancelReqs) != 1 {
				t.Fatalf("cancel calls = %d, want 1", len(orders.cancelReqs))
			}
			jobID := orders.registerReqs[0].BatchID
			objs := store.snapshotObjects()
			if len(objs) != 2 {
				t.Fatalf("store has %d objects, want 2 (active job + input left behind)", len(objs))
			}
			aj, err := decodeAuctionJob(objs[auctionActiveJobName(jobID)])
			if err != nil || aj.State != auctionStateRegistering {
				t.Fatalf("stored job = %#v err=%v, want state registering", aj, err)
			}
		})
	}

	// If no try of updating the job from "registering" to "registered" is
	// answered after "new", call orders/cancel once, leave the stored job as it
	// is, and answer 503 pool_unavailable with the batch's id.
	t.Run("update to registered fails cancels once and leaves state untouched", func(t *testing.T) {
		t.Parallel()
		store := newRecordingObjectStore(nil)
		tries, withoutLimit := 0, 0
		failing := &hookPutObjectStore{ObjectStore: store, onPut: func(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
			// Put 1 = input, Put 2 = registering job, then the conditional registered update
			if cond.Generation == 0 {
				return store.Put(ctx, name, data, cond)
			}
			tries++
			if _, limited := ctx.Deadline(); !limited {
				withoutLimit++
			}
			return StoredObject{}, errors.New("gcs write failed")
		}}
		orders := &fakeAuctionOrders{}
		svc := newTestAuctionService(t, failing, orders, time.Now, nil)

		_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
		if apiErr == nil || apiErr.Status != 503 || apiErr.Code != "pool_unavailable" {
			t.Fatalf("apiErr = %#v, want 503 pool_unavailable", apiErr)
		}
		if len(orders.cancelReqs) != 1 {
			t.Fatalf("cancel calls = %d, want 1", len(orders.cancelReqs))
		}
		// Initial write (no deadline), auctionWriteRepeats confirm writes, and
		// abandon's registering-state rewrite after cancel answered "canceled"
		// (all with a time limit).
		if tries != 1+auctionWriteRepeats+1 || withoutLimit != 1 {
			t.Fatalf("conditional job Puts = %d, %d of them without a time limit, want the first and %d more with a limit", tries, withoutLimit, auctionWriteRepeats+1)
		}
		objs := store.snapshotObjects()
		if len(objs) != 2 {
			t.Fatalf("store has %d objects, want 2 left untouched", len(objs))
		}
		jobID := orders.registerReqs[0].BatchID
		if !strings.Contains(apiErr.Message, jobID) {
			t.Fatalf("message = %q, want it to name the batch %s", apiErr.Message, jobID)
		}
		aj, err := decodeAuctionJob(objs[auctionActiveJobName(jobID)])
		if err != nil || aj.State != auctionStateRegistering {
			t.Fatalf("stored job = %#v err=%v, want state registering", aj, err)
		}
	})
}

func TestAuctionCreateKeyCheckFailsBeforeStoreOrRegister(t *testing.T) {
	t.Parallel()

	store := newRecordingObjectStore(nil)
	orders := &fakeAuctionOrders{}
	svc := newTestAuctionService(t, store, orders, time.Now, nil)

	_, apiErr := svc.Create(t.Context(), "sk-tr-invalid", validPoolCreateBody())
	if apiErr == nil || apiErr.Status != 401 {
		t.Fatalf("apiErr = %#v, want 401", apiErr)
	}
	if len(store.snapshotOps()) != 0 {
		t.Fatalf("store saw calls after invalid key: %#v", store.snapshotOps())
	}
	if orders.totalCalls() != 0 {
		t.Fatalf("orders saw %d calls after invalid key", orders.totalCalls())
	}
}

func TestAuctionPrepareGetOwnerOwnershipAndFeatureOff(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return fixedNow }
	store := newRecordingObjectStore(nil)
	orders := &fakeAuctionOrders{}
	svcOn := newTestAuctionService(t, store, orders, nowFn, nil)
	svcOff := newTestAuctionService(t, store, nil, nowFn, nil)

	// 1. Registered active Pool batch read by owner vs other key vs missing ID.
	created, apiErr := svcOn.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
	if apiErr != nil {
		t.Fatalf("Create: %#v", apiErr)
	}
	fetched, apiErr := getBatchForTest(t.Context(), svcOn, "sk-tr-owner", created.ID)
	if apiErr != nil {
		t.Fatalf("owner PrepareGet: %#v", apiErr)
	}
	if fetched.ID != created.ID || fetched.Status != StatusInProgress || fetched.Model != "professional" ||
		fetched.CompletionWindow != "4h" || !reflect.DeepEqual(fetched.Pool, created.Pool) {
		t.Fatalf("fetched = %#v, want matching %#v", fetched, created)
	}

	const missingPoolID = "batch_pool_ffffffffffffffffffffffffffffffff"
	_, errOther := svcOn.PrepareGet(t.Context(), "sk-tr-other", created.ID)
	_, errMissing := svcOn.PrepareGet(t.Context(), "sk-tr-owner", missingPoolID)
	if errOther == nil || errMissing == nil || *errOther != *errMissing || errOther.Status != 404 || errOther.Code != "not_found" {
		t.Fatalf("other=%#v missing=%#v, want identical 404 not_found", errOther, errMissing)
	}

	// 2. With feature off, Pool-shaped ID gets the exact same answer as an unknown ordinary ID.
	opsBefore := len(store.snapshotOps())
	_, errOffPool := svcOff.PrepareGet(t.Context(), "sk-tr-owner", created.ID)
	if len(store.snapshotOps()) != opsBefore {
		t.Fatal("feature-off PrepareGet touched the store for a Pool-shaped ID")
	}
	_, errOffOrd := svcOff.PrepareGet(t.Context(), "sk-tr-owner", "batch_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee")
	if errOffPool == nil || errOffOrd == nil || *errOffPool != *errOffOrd {
		t.Fatalf("feature-off pool=%#v ord=%#v, want identical 404", errOffPool, errOffOrd)
	}

	// 3. A Pool job left in state "registering" is returned with status "validating".
	const regID = "batch_pool_11111111111111111111111111111111"
	regReq, parseErr := parseCreate(validPoolCreateBody(), true)
	if parseErr != nil {
		t.Fatalf("parseCreate: %#v", parseErr)
	}
	regJob := newAuctionJob(regID, auctionOrderIDForBatch(regID), trustedrouter.LookupHash("sk-tr-owner"), regReq, fixedNow)
	regBytes, _ := json.Marshal(regJob)
	if _, err := store.inner.Put(t.Context(), auctionActiveJobName(regID), regBytes, PutCondition{Generation: 0}); err != nil {
		t.Fatal(err)
	}
	regPrepared, apiErr := svcOn.PrepareGet(t.Context(), "sk-tr-owner", regID)
	if apiErr != nil {
		t.Fatalf("PrepareGet registering: %#v", apiErr)
	}
	if regPrepared.Batch.Status != StatusValidating || regPrepared.ResultSet || regPrepared.Batch.Pool == nil || regPrepared.Batch.Pool.OrderID != auctionOrderIDForBatch(regID) {
		t.Fatalf("registering prepared = %#v", regPrepared)
	}

	// 4. Terminal Pool batch reads per-item checkpoints from the auction artifact prefix.
	const termID = "batch_pool_22222222222222222222222222222222"
	termJob := newAuctionJob(termID, auctionOrderIDForBatch(termID), trustedrouter.LookupHash("sk-tr-owner"), regReq, fixedNow)
	termJob.State = auctionStateRegistered
	termJob.WorkspaceID = "ws_buyer_1"
	termJob.Status = StatusCompleted
	fin := fixedNow.Add(time.Hour).Unix()
	termJob.FinalizedAt = &fin
	termJob.RequestCounts = RequestCounts{Total: 2, Completed: 2}
	termJob.KeptResults = []auctionKeptResults{{Run: "1-1", Items: "0-1"}}
	termBytes, _ := json.Marshal(termJob)
	if _, err := store.inner.Put(t.Context(), auctionTerminalJobName(termID), termBytes, PutCondition{Generation: 0}); err != nil {
		t.Fatal(err)
	}
	for i, cid := range []string{"secret-custom-0", "secret-custom-1"} {
		cp, _ := json.Marshal(itemCheckpoint{
			Result: Result{
				ID:       resultID(termID, cid),
				CustomID: cid,
				Response: &ResultResponse{StatusCode: 200, RequestID: fmt.Sprintf("req-%d", i), Body: map[string]any{"ok": i}},
			},
		})
		if _, err := store.inner.Put(t.Context(), auctionItemResultName(termID, i, "1-1"), cp, PutCondition{Generation: 0}); err != nil {
			t.Fatal(err)
		}
	}
	completed, apiErr := getBatchForTest(t.Context(), svcOn, "sk-tr-owner", termID)
	if apiErr != nil {
		t.Fatalf("terminal PrepareGet: %#v", apiErr)
	}
	if completed.Status != StatusCompleted || len(completed.Results) != 2 ||
		completed.Results[0].CustomID != "secret-custom-0" || completed.Results[1].CustomID != "secret-custom-1" ||
		completed.Pool == nil || completed.Pool.OrderID != auctionOrderIDForBatch(termID) {
		t.Fatalf("completed Pool batch = %#v", completed)
	}

	// 5. Terminal Pool batch with legacy results.enc under auction artifact prefix.
	const legacyID = "batch_pool_33333333333333333333333333333333"
	legacyJob := newAuctionJob(legacyID, auctionOrderIDForBatch(legacyID), trustedrouter.LookupHash("sk-tr-owner"), regReq, fixedNow)
	legacyJob.State = auctionStateRegistered
	legacyJob.WorkspaceID = "ws_buyer_1"
	legacyJob.Status = StatusCompleted
	legacyJob.FinalizedAt = &fin
	legacyJob.RequestCounts = RequestCounts{Total: 2, Completed: 2}
	legacyJob.ResultsObject = auctionFinalResultsName(legacyID)
	legacyJobBytes, _ := json.Marshal(legacyJob)
	if _, err := store.inner.Put(t.Context(), auctionTerminalJobName(legacyID), legacyJobBytes, PutCondition{Generation: 0}); err != nil {
		t.Fatal(err)
	}
	legacyResults, _ := json.Marshal([]Result{
		{ID: resultID(legacyID, "secret-custom-0"), CustomID: "secret-custom-0", Response: &ResultResponse{StatusCode: 200, RequestID: "leg-0", Body: map[string]any{"ok": 0}}},
		{ID: resultID(legacyID, "secret-custom-1"), CustomID: "secret-custom-1", Response: &ResultResponse{StatusCode: 200, RequestID: "leg-1", Body: map[string]any{"ok": 1}}},
	})
	if _, err := store.inner.Put(t.Context(), auctionFinalResultsName(legacyID), legacyResults, PutCondition{Generation: 0}); err != nil {
		t.Fatal(err)
	}
	legacyGot, apiErr := getBatchForTest(t.Context(), svcOn, "sk-tr-owner", legacyID)
	if apiErr != nil {
		t.Fatalf("legacy terminal PrepareGet: %#v", apiErr)
	}
	if len(legacyGot.Results) != 2 || legacyGot.Results[0].Response.RequestID != "leg-0" || legacyGot.Results[1].Response.RequestID != "leg-1" {
		t.Fatalf("legacy Pool batch results = %#v", legacyGot.Results)
	}

	// 6. New rejects non-nil AuctionOptions with nil Orders.
	if _, err := New(Options{
		Store:     store,
		Protector: copyProtector{},
		Keys:      allowKeys{"sk-tr-owner": true},
		Executor:  httpTestExecutor{client: http.DefaultClient},
		Auction:   &AuctionOptions{},
	}); err == nil {
		t.Fatal("New accepted AuctionOptions with nil Orders")
	}
}

func TestAuctionDecodeJobStrictInvariants(t *testing.T) {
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
	valid.CeilingPrice = 2000
	valid.HoldMicrodollars = 50000

	rawValid, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeAuctionJob(rawValid); err != nil {
		t.Fatalf("decodeAuctionJob rejected valid job: %v", err)
	}
	for _, state := range []string{auctionStateRegistered, auctionStateRegisteredOpen} {
		openJob := valid
		openJob.MinPrivacy = auctionMinPrivacyOpen
		openJob.Pool = &PoolInfo{
			MaxPrice:     openJob.MaxPrice,
			FinishWithin: openJob.FinishWithin,
			OnDeadline:   openJob.OnDeadline,
			MinPrivacy:   auctionMinPrivacyOpen,
			OrderID:      openJob.OrderID,
		}
		openJob.State = state
		encoded, err := json.Marshal(openJob)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeAuctionJob(encoded); err != nil {
			t.Fatalf("decodeAuctionJob rejected valid open job in state %q: %v", state, err)
		}
	}

	mutations := map[string]func(*auctionJob){
		"ordinary batch id":          func(j *auctionJob) { j.ID = "batch_0123456789abcdef0123456789abcdef" },
		"mismatched order id":        func(j *auctionJob) { j.OrderID = "pool_ffffffffffffffffffffffffffffffff" },
		"embeddings endpoint":        func(j *auctionJob) { j.Endpoint = "/v1/embeddings" },
		"invalid grade":              func(j *auctionJob) { j.Grade = "gpt-4o"; j.Model = "gpt-4o" },
		"model differs from grade":   func(j *auctionJob) { j.Model = "efficient" },
		"redirected input object":    func(j *auctionJob) { j.InputObject = inputObjectName(id) },
		"redirected results object":  func(j *auctionJob) { j.ResultsObject = finalResultsName(id) },
		"invalid owner hash":         func(j *auctionJob) { j.OwnerLookupHash = "not-a-hash" },
		"limit_bps zero":             func(j *auctionJob) { j.LimitBPS = 0 },
		"max_price mismatch":         func(j *auctionJob) { j.MaxPrice = "90%" },
		"lifetime too short":         func(j *auctionJob) { j.LifetimeSeconds = 30; j.FinishWithin = "30s"; j.CompletionWindow = "30s" },
		"finish_within mismatch":     func(j *auctionJob) { j.CompletionWindow = "24h" },
		"invalid on_deadline":        func(j *auctionJob) { j.OnDeadline = "wait" },
		"unknown state":              func(j *auctionJob) { j.State = "running" },
		"registered empty workspace": func(j *auctionJob) { j.WorkspaceID = "" },
		"registered_open on confidential": func(j *auctionJob) {
			j.State = auctionStateRegisteredOpen
		},
		"registered_open empty workspace": func(j *auctionJob) {
			j.MinPrivacy = auctionMinPrivacyOpen
			j.Pool = nil
			j.State = auctionStateRegisteredOpen
			j.WorkspaceID = ""
		},
		"negative ceiling": func(j *auctionJob) { j.CeilingPrice = -1 },
		"negative hold":    func(j *auctionJob) { j.HoldMicrodollars = -1 },
		"pool sub-object differs": func(j *auctionJob) {
			j.Pool = &PoolInfo{MaxPrice: "99%", FinishWithin: j.FinishWithin, OnDeadline: j.OnDeadline, OrderID: j.OrderID}
		},
	}
	for name, mutate := range mutations {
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
}

func TestAuctionCreateGradeSpellingsRegisterBareGrade(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		model     string
		wantGrade string
	}{
		{"professional", "professional"},
		{"trustedrouter/professional", "professional"},
		{"efficient", "efficient"},
		{"trustedrouter/efficient", "efficient"},
	} {
		t.Run(tc.model, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{}
			svc := newTestAuctionService(t, store, orders, func() time.Time { return fixedNow }, nil)

			raw := fmt.Sprintf(
				`{"endpoint":"/v1/chat/completions","model":%q,"pool":{"max_price":"85%%","finish_within":"2h"},"requests":[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}},{"custom_id":"r1","body":{"model":%q,"messages":[{"role":"user","content":"yo"}]}}]}`,
				tc.model, tc.model,
			)
			created, apiErr := svc.Create(t.Context(), "sk-tr-owner", []byte(raw))
			if apiErr != nil {
				t.Fatalf("Create(%q): %#v", tc.model, apiErr)
			}
			if created.Model != tc.model {
				t.Fatalf("created.Model = %q, want %q", created.Model, tc.model)
			}
			if len(orders.registerReqs) != 1 || orders.registerReqs[0].Grade != tc.wantGrade {
				t.Fatalf("registered grade = %#v, want %q", orders.registerReqs, tc.wantGrade)
			}
			objs := store.snapshotObjects()
			aj, err := decodeAuctionJob(objs[auctionActiveJobName(created.ID)])
			if err != nil {
				t.Fatalf("decodeAuctionJob: %v", err)
			}
			if aj.Model != tc.model || aj.Grade != tc.wantGrade {
				t.Fatalf("stored job model=%q grade=%q, want model=%q grade=%q", aj.Model, aj.Grade, tc.model, tc.wantGrade)
			}
			var payload auctionEncryptedPayload
			if err := json.Unmarshal(objs[auctionInputObjectName(created.ID)], &payload); err != nil {
				t.Fatalf("unmarshal payload: %v", err)
			}
			for i, item := range payload.Requests {
				var body map[string]any
				if err := json.Unmarshal(item.Body, &body); err != nil {
					t.Fatalf("unmarshal item %d: %v", i, err)
				}
				if body["model"] != tc.model {
					t.Fatalf("item %d model = %#v, want %q", i, body["model"], tc.model)
				}
			}
			fetched, getErr := getBatchForTest(t.Context(), svc, "sk-tr-owner", created.ID)
			if getErr != nil {
				t.Fatalf("PrepareGet: %#v", getErr)
			}
			if fetched.Model != tc.model {
				t.Fatalf("GET model = %q, want %q", fetched.Model, tc.model)
			}
		})
	}

	// Stored job decoding with prefixed model vs mismatched grade.
	t.Run("decodeAuctionJob prefixed model", func(t *testing.T) {
		t.Parallel()
		req, parseErr := parseCreate([]byte(`{"endpoint":"/v1/chat/completions","model":"trustedrouter/efficient","pool":{"max_price":"85%","finish_within":"2h"},"requests":[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}}]}`), true)
		if parseErr != nil {
			t.Fatalf("parseCreate: %#v", parseErr)
		}
		const id = "batch_pool_0123456789abcdef0123456789abcdef"
		job := newAuctionJob(id, auctionOrderIDForBatch(id), trustedrouter.LookupHash("sk-tr-owner"), req, fixedNow)
		job.State = auctionStateRegistered
		job.WorkspaceID = "ws_1"
		job.Status = StatusInProgress
		rawOK, err := json.Marshal(job)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeAuctionJob(rawOK); err != nil {
			t.Fatalf("decodeAuctionJob rejected model=trustedrouter/efficient grade=efficient: %v", err)
		}

		bad := job
		bad.Grade = "advanced"
		rawBad, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeAuctionJob(rawBad); err == nil {
			t.Fatal("decodeAuctionJob accepted model=trustedrouter/efficient with grade=advanced")
		}
	})
}

func TestAuctionCreateMinPrivacyStorageWireAndGet(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name              string
		poolJSON          string
		want              string
		wantRegisterGrade string
		wantState         string
	}{
		{"absent defaults to confidential", `{"max_price":"85%","finish_within":"4h","on_deadline":"spot"}`, "confidential", "professional", auctionStateRegistered},
		{"explicit confidential", `{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential"}`, "confidential", "professional", auctionStateRegistered},
		{"explicit open", `{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"open"}`, "open", "professional-open", auctionStateRegisteredOpen},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			var receivedRegisterBody []byte
			cpClient := trustedrouter.New(
				"http://127.0.0.1:1",
				"internal-secret",
				&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if r.URL.Path != "/internal/gateway/auction/orders/register" {
						return nil, fmt.Errorf("unexpected path %s", r.URL.Path)
					}
					body, err := io.ReadAll(r.Body)
					if err != nil {
						return nil, err
					}
					receivedRegisterBody = body
					var req struct {
						OrderID string `json:"order_id"`
					}
					if err := json.Unmarshal(body, &req); err != nil {
						return nil, err
					}
					resp := fmt.Sprintf(
						`{"data":{"order_id":%q,"status":"new","ceiling_price":3500,"hold_microdollars":120000,"expires_at":"2026-08-04T16:00:00Z","created":true,"workspace_id":"ws_buyer_1"}}`,
						req.OrderID,
					)
					return jsonResponse(http.StatusOK, resp), nil
				})},
			)
			svc := newTestAuctionService(t, store, cpClient, func() time.Time { return fixedNow }, nil)

			raw := fmt.Sprintf(
				`{"endpoint":"/v1/chat/completions","model":"professional","pool":%s,"requests":[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}}]}`,
				tc.poolJSON,
			)
			created, apiErr := svc.Create(t.Context(), "sk-tr-owner", []byte(raw))
			if apiErr != nil {
				t.Fatalf("Create: %#v", apiErr)
			}
			if created.Pool == nil || created.Pool.MinPrivacy != tc.want {
				t.Fatalf("created.Pool = %#v, want MinPrivacy=%q", created.Pool, tc.want)
			}

			// Public pool object must emit min_privacy right after on_deadline.
			poolRaw, err := json.Marshal(created.Pool)
			if err != nil {
				t.Fatal(err)
			}
			wantPoolJSON := fmt.Sprintf(
				`{"max_price":"85%%","finish_within":"4h","on_deadline":"spot","min_privacy":%q,"order_id":%q}`,
				tc.want, created.Pool.OrderID,
			)
			if string(poolRaw) != wantPoolJSON {
				t.Fatalf("public pool JSON = %s, want %s", string(poolRaw), wantPoolJSON)
			}

			// Stored job JSON must always write min_privacy with the expected value.
			jobBytes := store.snapshotObjects()[auctionActiveJobName(created.ID)]
			var rawJob map[string]any
			if err := json.Unmarshal(jobBytes, &rawJob); err != nil {
				t.Fatal(err)
			}
			if rawJob["min_privacy"] != tc.want {
				t.Fatalf("stored job min_privacy = %#v, want %q", rawJob["min_privacy"], tc.want)
			}
			if rawJob["state"] != tc.wantState {
				t.Fatalf("stored job state = %#v, want %q", rawJob["state"], tc.wantState)
			}
			aj, err := decodeAuctionJob(jobBytes)
			if err != nil || aj.MinPrivacy != tc.want || aj.State != tc.wantState {
				t.Fatalf("decodeAuctionJob = %#v err=%v, want min_privacy=%q state=%q", aj, err, tc.want, tc.wantState)
			}
			if aj.Grade != "professional" || aj.Model != "professional" {
				t.Fatalf("stored job grade=%q model=%q, want professional", aj.Grade, aj.Model)
			}

			// GET shows the stored min_privacy value.
			fetched, getErr := getBatchForTest(t.Context(), svc, "sk-tr-owner", created.ID)
			if getErr != nil {
				t.Fatalf("PrepareGet: %#v", getErr)
			}
			if fetched.Pool == nil || fetched.Pool.MinPrivacy != tc.want {
				t.Fatalf("GET pool = %#v, want MinPrivacy=%q", fetched.Pool, tc.want)
			}

			// Fake control plane received the exact previous key set for orders/register.
			var regMap map[string]any
			if err := json.Unmarshal(receivedRegisterBody, &regMap); err != nil {
				t.Fatalf("unmarshal received orders/register body: %v", err)
			}
			keys := make([]string, 0, len(regMap))
			for k := range regMap {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			wantKeys := []string{"api_key_lookup_hash", "batch_id", "grade", "lifetime_seconds", "limit_bps", "on_deadline", "order_id", "requests"}
			if !slices.Equal(keys, wantKeys) {
				t.Fatalf("orders/register wire keys = %v, want %v", keys, wantKeys)
			}
			if regMap["grade"] != tc.wantRegisterGrade {
				t.Fatalf("orders/register grade = %#v, want %q", regMap["grade"], tc.wantRegisterGrade)
			}
		})
	}

	t.Run("buyer model with -open suffix is refused", func(t *testing.T) {
		t.Parallel()
		for _, model := range []string{"professional-open", "trustedrouter/professional-open"} {
			t.Run(model, func(t *testing.T) {
				t.Parallel()
				store := newRecordingObjectStore(nil)
				orders := &fakeAuctionOrders{}
				svc := newTestAuctionService(t, store, orders, func() time.Time { return fixedNow }, nil)
				raw := fmt.Sprintf(
					`{"endpoint":"/v1/chat/completions","model":%q,"pool":{"max_price":"85%%","finish_within":"4h","min_privacy":"open"},"requests":[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}}]}`,
					model,
				)
				_, apiErr := svc.Create(t.Context(), "sk-tr-owner", []byte(raw))
				if apiErr == nil || apiErr.Status != http.StatusBadRequest || apiErr.Param != "model" {
					t.Fatalf("Create(%q) = %#v, want 400 param=model", model, apiErr)
				}
				if len(store.snapshotOps()) != 0 {
					t.Fatalf("store touched on refused model %q: %#v", model, store.snapshotOps())
				}
				if orders.totalCalls() != 0 {
					t.Fatalf("orders called %d times on refused model %q", orders.totalCalls(), model)
				}
			})
		}
	})

	t.Run("decodeAuctionJob rejects missing or invalid min_privacy", func(t *testing.T) {
		t.Parallel()
		req, parseErr := parseCreate(validPoolCreateBody(), true)
		if parseErr != nil {
			t.Fatalf("parseCreate: %#v", parseErr)
		}
		const id = "batch_pool_0123456789abcdef0123456789abcdef"
		valid := newAuctionJob(id, auctionOrderIDForBatch(id), trustedrouter.LookupHash("sk-tr-owner"), req, fixedNow)
		valid.State = auctionStateRegistered
		valid.WorkspaceID = "ws_1"
		valid.Status = StatusInProgress
		rawValid, err := json.Marshal(valid)
		if err != nil {
			t.Fatal(err)
		}

		// Missing min_privacy key entirely (with pool also omitted so only
		// the top-level min_privacy invariant is exercised).
		var rawMap map[string]any
		if err := json.Unmarshal(rawValid, &rawMap); err != nil {
			t.Fatal(err)
		}
		delete(rawMap, "min_privacy")
		delete(rawMap, "pool")
		missingBytes, err := json.Marshal(rawMap)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeAuctionJob(missingBytes); err == nil {
			t.Fatal("decodeAuctionJob accepted stored job with no min_privacy")
		}

		for _, badVal := range []string{"", "Open", "any"} {
			bad := valid
			bad.MinPrivacy = badVal
			badPool := *valid.Pool
			badPool.MinPrivacy = badVal
			bad.Pool = &badPool
			badBytes, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeAuctionJob(badBytes); err == nil {
				t.Fatalf("decodeAuctionJob accepted stored job with min_privacy=%q", badVal)
			}
		}

		differing := valid
		differing.Pool = &PoolInfo{
			MaxPrice:     valid.MaxPrice,
			FinishWithin: valid.FinishWithin,
			OnDeadline:   valid.OnDeadline,
			MinPrivacy:   "open",
			OrderID:      valid.OrderID,
		}
		differingBytes, err := json.Marshal(differing)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodeAuctionJob(differingBytes); err == nil {
			t.Fatal("decodeAuctionJob accepted stored job with mismatched pool.min_privacy")
		}
	})
}

func TestAuctionCreatePendingNewPartiallyFilledAndFilled(t *testing.T) {
	t.Parallel()

	for _, status := range []string{"partially_filled", "filled"} {
		t.Run("pending_new_then_"+status, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{
				registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
					return &trustedrouter.AuctionOrderRegisterResult{
						OrderID: req.OrderID,
						Status:  "pending_new",
					}, nil
				},
				statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
					return &trustedrouter.AuctionOrderStatusResult{
						OrderID:          req.OrderID,
						Status:           status,
						HoldMicrodollars: 88000,
						ExpiresAt:        "2026-08-04T16:00:00Z",
						WorkspaceID:      "ws_buyer_1",
					}, nil
				},
			}
			svc := newTestAuctionService(t, store, orders, time.Now, nil)

			created, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if apiErr != nil {
				t.Fatalf("Create: %#v", apiErr)
			}
			if created.Status != StatusInProgress {
				t.Fatalf("created.Status = %q, want %q", created.Status, StatusInProgress)
			}
			if len(orders.cancelReqs) != 0 {
				t.Fatalf("cancel calls = %d, want 0", len(orders.cancelReqs))
			}
			aj, err := decodeAuctionJob(store.snapshotObjects()[auctionActiveJobName(created.ID)])
			if err != nil || aj.State != auctionStateRegistered || aj.WorkspaceID != "ws_buyer_1" || aj.HoldMicrodollars != 88000 {
				t.Fatalf("stored job = %#v err=%v", aj, err)
			}
		})
	}
}

func TestAuctionCreate400And429Outcomes(t *testing.T) {
	t.Parallel()

	definiteCases := []struct {
		name        string
		cpErr       *trustedrouter.ControlPlaneError
		wantStatus  int
		wantType    string
		wantCode    string
		wantMessage string
	}{
		{
			name:        "400 with error type",
			cpErr:       &trustedrouter.ControlPlaneError{StatusCode: http.StatusBadRequest, Type: "invalid_order_bounds", Message: "bounds malformed"},
			wantStatus:  http.StatusBadRequest,
			wantType:    "invalid_request_error",
			wantCode:    "invalid_order_bounds",
			wantMessage: "bounds malformed",
		},
		{
			name:        "400 with error type and empty message",
			cpErr:       &trustedrouter.ControlPlaneError{StatusCode: http.StatusBadRequest, Type: "invalid_order_bounds", Message: "  "},
			wantStatus:  http.StatusBadRequest,
			wantType:    "invalid_request_error",
			wantCode:    "invalid_order_bounds",
			wantMessage: "invalid pool batch",
		},
		{
			name:        "429 with error type",
			cpErr:       &trustedrouter.ControlPlaneError{StatusCode: http.StatusTooManyRequests, Type: "rate_limit_exceeded", Message: "too many pool batches"},
			wantStatus:  http.StatusTooManyRequests,
			wantType:    "rate_limit_error",
			wantCode:    "rate_limit_exceeded",
			wantMessage: "too many pool batches",
		},
		{
			name:        "429 with error type and empty message",
			cpErr:       &trustedrouter.ControlPlaneError{StatusCode: http.StatusTooManyRequests, Type: "rate_limit_exceeded", Message: ""},
			wantStatus:  http.StatusTooManyRequests,
			wantType:    "rate_limit_error",
			wantCode:    "rate_limit_exceeded",
			wantMessage: "too many pool batches, retry later",
		},
	}

	for _, tc := range definiteCases {
		t.Run("definite_"+tc.name, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{
				registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
					return nil, tc.cpErr
				},
			}
			svc := newTestAuctionService(t, store, orders, time.Now, nil)

			_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if apiErr == nil {
				t.Fatalf("expected APIError, got nil")
			}
			if apiErr.Status != tc.wantStatus || apiErr.Type != tc.wantType || apiErr.Code != tc.wantCode || apiErr.Message != tc.wantMessage {
				t.Fatalf("apiErr = %#v, want status=%d type=%q code=%q message=%q",
					apiErr, tc.wantStatus, tc.wantType, tc.wantCode, tc.wantMessage)
			}
			if objs := store.snapshotObjects(); len(objs) != 0 {
				t.Fatalf("store not empty after definite %d refusal: %v", tc.wantStatus, objs)
			}
			if len(orders.cancelReqs) != 0 {
				t.Fatalf("cancel calls = %d, want 0", len(orders.cancelReqs))
			}
		})
	}

	unknownCases := []struct {
		name  string
		cpErr *trustedrouter.ControlPlaneError
	}{
		{
			name:  "400 without error type",
			cpErr: &trustedrouter.ControlPlaneError{StatusCode: http.StatusBadRequest, Type: "", Message: "proxy bad request"},
		},
		{
			name:  "429 without error type",
			cpErr: &trustedrouter.ControlPlaneError{StatusCode: http.StatusTooManyRequests, Type: "   ", Message: "edge rate limited"},
		},
	}

	for _, tc := range unknownCases {
		t.Run("unknown_"+tc.name, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{
				registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
					return nil, tc.cpErr
				},
			}
			svc := newTestAuctionService(t, store, orders, time.Now, nil)

			_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if apiErr == nil || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "pool_unavailable" {
				t.Fatalf("apiErr = %#v, want 503 pool_unavailable", apiErr)
			}
			if len(orders.cancelReqs) != 1 {
				t.Fatalf("cancel calls = %d, want 1", len(orders.cancelReqs))
			}
			objs := store.snapshotObjects()
			if len(objs) != 2 {
				t.Fatalf("store has %d objects, want 2 left registering", len(objs))
			}
			jobID := orders.registerReqs[0].BatchID
			aj, err := decodeAuctionJob(objs[auctionActiveJobName(jobID)])
			if err != nil || aj.State != auctionStateRegistering {
				t.Fatalf("stored job = %#v err=%v, want registering", aj, err)
			}
		})
	}
}

func TestAuctionCreateZeroCeilingPriceAfterPendingNew(t *testing.T) {
	t.Parallel()

	store := newRecordingObjectStore(nil)
	orders := &fakeAuctionOrders{
		registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{
				OrderID:      req.OrderID,
				Status:       "pending_new",
				CeilingPrice: 0,
			}, nil
		},
		statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID:          req.OrderID,
				Status:           "new",
				HoldMicrodollars: 75000,
				ExpiresAt:        "2026-08-04T16:00:00Z",
				WorkspaceID:      "ws_buyer_1",
			}, nil
		},
	}
	svc := newTestAuctionService(t, store, orders, time.Now, nil)

	created, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
	if apiErr != nil {
		t.Fatalf("Create: %#v", apiErr)
	}
	aj, err := decodeAuctionJob(store.snapshotObjects()[auctionActiveJobName(created.ID)])
	if err != nil || aj.CeilingPrice != 0 || aj.State != auctionStateRegistered {
		t.Fatalf("stored job = %#v err=%v, want CeilingPrice=0 State=registered", aj, err)
	}
	fetched, getErr := getBatchForTest(t.Context(), svc, "sk-tr-owner", created.ID)
	if getErr != nil || fetched.ID != created.ID {
		t.Fatalf("PrepareGet = %#v err=%#v", fetched, getErr)
	}
}

func TestAuctionCreateRejectedErrorType(t *testing.T) {
	t.Parallel()

	store := newRecordingObjectStore(nil)
	orders := &fakeAuctionOrders{
		registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return &trustedrouter.AuctionOrderRegisterResult{OrderID: req.OrderID, Status: "rejected"}, nil
		},
	}
	svc := newTestAuctionService(t, store, orders, time.Now, nil)

	_, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
	if apiErr == nil || apiErr.Status != http.StatusPaymentRequired || apiErr.Type != "insufficient_balance_error" || apiErr.Code != "pool_insufficient_balance" {
		t.Fatalf("apiErr = %#v, want 402 insufficient_balance_error / pool_insufficient_balance", apiErr)
	}
}

func TestAuctionInstantCreateRegisterBodyStorageAndGet(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)

	t.Run("register_body_raw_json_instant_vs_non_instant", func(t *testing.T) {
		t.Parallel()

		createWith := func(finishWithin, minPrivacy string) ([]byte, *Batch, []byte) {
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{
				registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
					status := "new"
					if req.Instant {
						status = "filled"
					}
					return &trustedrouter.AuctionOrderRegisterResult{
						OrderID:          req.OrderID,
						Status:           status,
						CeilingPrice:     4200,
						HoldMicrodollars: 10000,
						ExpiresAt:        fixedNow.Add(time.Duration(req.LifetimeSeconds) * time.Second).Format(time.RFC3339),
						Created:          true,
						WorkspaceID:      "ws_buyer_1",
					}, nil
				},
			}
			svc := newTestAuctionService(t, store, orders, func() time.Time { return fixedNow }, nil)
			poolJSON := fmt.Sprintf(`{"max_price":"85%%","finish_within":%q,"on_deadline":"spot"`, finishWithin)
			if minPrivacy != "" {
				poolJSON += fmt.Sprintf(`,"min_privacy":%q`, minPrivacy)
			}
			poolJSON += `}`
			body := []byte(fmt.Sprintf(
				`{"endpoint":"/v1/chat/completions","model":"professional","pool":%s,"requests":[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}}]}`,
				poolJSON,
			))
			created, apiErr := svc.Create(t.Context(), "sk-tr-owner", body)
			if apiErr != nil {
				t.Fatalf("Create(%q, %q): %#v", finishWithin, minPrivacy, apiErr)
			}
			if len(orders.registerReqs) != 1 {
				t.Fatalf("register calls = %d, want 1", len(orders.registerReqs))
			}
			rawReg, err := json.Marshal(orders.registerReqs[0])
			if err != nil {
				t.Fatal(err)
			}
			fetched, getErr := getBatchForTest(t.Context(), svc, "sk-tr-owner", created.ID)
			if getErr != nil {
				t.Fatalf("PrepareGet(%q): %#v", finishWithin, getErr)
			}
			if fetched.CompletionWindow != finishWithin || fetched.Pool == nil || fetched.Pool.FinishWithin != finishWithin {
				t.Fatalf("GET(%q): completion_window=%q pool=%#v", finishWithin, fetched.CompletionWindow, fetched.Pool)
			}
			return rawReg, created, store.snapshotObjects()[auctionActiveJobName(created.ID)]
		}

		// Non-instant 60s batch must have NO "instant" key in register body or stored job.
		nonInstantReg, nonInstantBatch, nonInstantJobBytes := createWith("60s", "")
		if strings.Contains(string(nonInstantReg), `"instant"`) {
			t.Fatalf("non-instant register JSON carries instant key: %s", nonInstantReg)
		}
		var nonInstantRegMap map[string]any
		if err := json.Unmarshal(nonInstantReg, &nonInstantRegMap); err != nil {
			t.Fatal(err)
		}
		if _, hasInstant := nonInstantRegMap["instant"]; hasInstant {
			t.Fatalf("non-instant register map has instant key: %#v", nonInstantRegMap)
		}
		if nonInstantRegMap["lifetime_seconds"] != float64(60) || nonInstantRegMap["grade"] != "professional" {
			t.Fatalf("non-instant register JSON = %s", nonInstantReg)
		}
		if nonInstantBatch.CompletionWindow != "60s" || nonInstantBatch.Pool.FinishWithin != "60s" {
			t.Fatalf("non-instant POST = %#v", nonInstantBatch)
		}
		if strings.Contains(string(nonInstantJobBytes), `"instant"`) {
			t.Fatalf("non-instant stored job carries instant key: %s", nonInstantJobBytes)
		}

		// Instant confidential batch sends "instant":true and lifetime_seconds 60.
		instantReg, instantBatch, instantJobBytes := createWith("instant", "")
		var instantRegMap map[string]any
		if err := json.Unmarshal(instantReg, &instantRegMap); err != nil {
			t.Fatal(err)
		}
		if instantRegMap["instant"] != true || instantRegMap["lifetime_seconds"] != float64(60) || instantRegMap["grade"] != "professional" {
			t.Fatalf("instant register JSON = %s", instantReg)
		}
		if instantBatch.CompletionWindow != "instant" || instantBatch.Pool == nil || instantBatch.Pool.FinishWithin != "instant" {
			t.Fatalf("instant POST = %#v", instantBatch)
		}
		var storedMap map[string]any
		if err := json.Unmarshal(instantJobBytes, &storedMap); err != nil {
			t.Fatal(err)
		}
		if storedMap["instant"] != true || storedMap["finish_within"] != "60s" ||
			storedMap["completion_window"] != "60s" || storedMap["lifetime_seconds"] != float64(60) ||
			storedMap["state"] != auctionStateRegistered {
			t.Fatalf("stored instant job JSON = %s", instantJobBytes)
		}
		poolMap, _ := storedMap["pool"].(map[string]any)
		if poolMap["finish_within"] != "60s" {
			t.Fatalf("stored instant job pool.finish_within = %#v, want 60s", poolMap["finish_within"])
		}
		decoded, err := decodeAuctionJob(instantJobBytes)
		if err != nil || !decoded.Instant || decoded.FinishWithin != "60s" || decoded.CompletionWindow != "60s" || decoded.LifetimeSeconds != 60 {
			t.Fatalf("decodeAuctionJob(instant) = (%#v, %v)", decoded, err)
		}

		// Instant open batch registers under "<grade>-open" with "instant":true and state registered_open.
		openInstantReg, openInstantBatch, openInstantJobBytes := createWith("instant", "open")
		var openRegMap map[string]any
		if err := json.Unmarshal(openInstantReg, &openRegMap); err != nil {
			t.Fatal(err)
		}
		if openRegMap["instant"] != true || openRegMap["lifetime_seconds"] != float64(60) || openRegMap["grade"] != "professional-open" {
			t.Fatalf("open instant register JSON = %s", openInstantReg)
		}
		if openInstantBatch.CompletionWindow != "instant" || openInstantBatch.Pool == nil ||
			openInstantBatch.Pool.FinishWithin != "instant" || openInstantBatch.Pool.MinPrivacy != "open" {
			t.Fatalf("open instant POST = %#v", openInstantBatch)
		}
		decodedOpen, err := decodeAuctionJob(openInstantJobBytes)
		if err != nil || !decodedOpen.Instant || decodedOpen.State != auctionStateRegisteredOpen || decodedOpen.FinishWithin != "60s" {
			t.Fatalf("decodeAuctionJob(open instant) = (%#v, %v)", decodedOpen, err)
		}
	})

	t.Run("register_status_handling_instant_vs_non_instant", func(t *testing.T) {
		t.Parallel()

		instantBody := []byte(`{"endpoint":"/v1/chat/completions","model":"professional","pool":{"max_price":"85%","finish_within":"instant","on_deadline":"spot"},"requests":[{"custom_id":"r0","body":{"messages":[{"role":"user","content":"hi"}]}}]}`)
		regularBody := validPoolCreateBody()

		for _, tc := range []struct {
			name        string
			body        []byte
			regStatus   string
			pollStatus  string
			wantCreated bool
			wantStatus  int
		}{
			{"instant filled accepted", instantBody, "filled", "", true, 0},
			{"instant expired accepted", instantBody, "expired", "", true, 0},
			{"instant new accepted", instantBody, "new", "", true, 0},
			{"instant pending_new then expired accepted", instantBody, "pending_new", "expired", true, 0},
			{"instant pending_new then filled accepted", instantBody, "pending_new", "filled", true, 0},
			{"instant rejected refused 402", instantBody, "rejected", "", false, http.StatusPaymentRequired},
			{"instant canceled unknown 503", instantBody, "canceled", "", false, http.StatusServiceUnavailable},
			{"non-instant expired stays unknown 503", regularBody, "expired", "", false, http.StatusServiceUnavailable},
			{"non-instant pending_new then expired stays unknown 503", regularBody, "pending_new", "expired", false, http.StatusServiceUnavailable},
			{"non-instant filled still accepted", regularBody, "filled", "", true, 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				store := newRecordingObjectStore(nil)
				orders := &fakeAuctionOrders{
					registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
						return &trustedrouter.AuctionOrderRegisterResult{
							OrderID:          req.OrderID,
							Status:           tc.regStatus,
							CeilingPrice:     4200,
							HoldMicrodollars: 0,
							ExpiresAt:        fixedNow.Add(time.Duration(req.LifetimeSeconds) * time.Second).Format(time.RFC3339),
							Created:          true,
							WorkspaceID:      "ws_buyer_1",
						}, nil
					},
					statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
						return &trustedrouter.AuctionOrderStatusResult{
							OrderID:          req.OrderID,
							Status:           tc.pollStatus,
							HoldMicrodollars: 0,
							ExpiresAt:        fixedNow.Add(time.Minute).Format(time.RFC3339),
							WorkspaceID:      "ws_buyer_1",
						}, nil
					},
				}
				svc := newTestAuctionService(t, store, orders, func() time.Time { return fixedNow }, nil)
				created, apiErr := svc.Create(t.Context(), "sk-tr-owner", tc.body)
				if tc.wantCreated {
					if apiErr != nil || created == nil || created.Status != StatusInProgress {
						t.Fatalf("Create = (%#v, %#v), want in_progress batch", created, apiErr)
					}
					if len(orders.cancelReqs) != 0 {
						t.Fatalf("cancel calls = %d, want 0", len(orders.cancelReqs))
					}
					return
				}
				if apiErr == nil || apiErr.Status != tc.wantStatus {
					t.Fatalf("Create = (%#v, %#v), want HTTP %d", created, apiErr, tc.wantStatus)
				}
				if tc.wantStatus == http.StatusServiceUnavailable && len(orders.cancelReqs) != 1 {
					t.Fatalf("cancel calls = %d, want 1 for unknown status", len(orders.cancelReqs))
				}
			})
		}
	})

	t.Run("decode_instant_invariants_and_unknown_field_tolerance", func(t *testing.T) {
		t.Parallel()

		id := "batch_pool_0123456789abcdef0123456789abcdef"
		validInstant := auctionJob{
			Batch: Batch{
				ID:               id,
				Object:           ObjectType,
				Endpoint:         "/v1/chat/completions",
				Model:            "professional",
				CompletionWindow: "60s",
				Status:           StatusInProgress,
				CreatedAt:        fixedNow.Unix(),
				RequestCounts:    RequestCounts{Total: 1},
				Pool: &PoolInfo{
					MaxPrice:     "85%",
					FinishWithin: "60s",
					OnDeadline:   "spot",
					MinPrivacy:   "confidential",
					OrderID:      auctionOrderIDForBatch(id),
				},
			},
			OwnerLookupHash: trustedrouter.LookupHash("sk-tr-owner"),
			InputObject:     auctionInputObjectName(id),
			ExpiresAt:       fixedNow.Add(time.Minute).Unix(),
			OrderID:         auctionOrderIDForBatch(id),
			Grade:           "professional",
			LimitBPS:        8500,
			LifetimeSeconds: 60,
			OnDeadline:      "spot",
			MinPrivacy:      "confidential",
			MaxPrice:        "85%",
			FinishWithin:    "60s",
			Instant:         true,
			WorkspaceID:     "ws_1",
			State:           auctionStateRegistered,
		}
		rawValid, err := json.Marshal(validInstant)
		if err != nil {
			t.Fatal(err)
		}
		if decoded, err := decodeAuctionJob(rawValid); err != nil || !decoded.Instant {
			t.Fatalf("decodeAuctionJob(valid instant) = (%#v, %v)", decoded, err)
		}
		// Unknown fields are ignored by json.Unmarshal (same path baseline uses).
		var withExtra map[string]any
		if err := json.Unmarshal(rawValid, &withExtra); err != nil {
			t.Fatal(err)
		}
		withExtra["future_field"] = true
		rawExtra, err := json.Marshal(withExtra)
		if err != nil {
			t.Fatal(err)
		}
		if decoded, err := decodeAuctionJob(rawExtra); err != nil || !decoded.Instant {
			t.Fatalf("decodeAuctionJob(with unknown field) = (%#v, %v)", decoded, err)
		}

		// Invalid instant combinations must fail decodeAuctionJob.
		for name, mutate := range map[string]func(*auctionJob){
			"stored finish_within instant": func(j *auctionJob) {
				j.FinishWithin = "instant"
				j.CompletionWindow = "instant"
				j.Pool.FinishWithin = "instant"
			},
			"instant with 1m instead of canonical 60s": func(j *auctionJob) {
				j.FinishWithin = "1m"
				j.CompletionWindow = "1m"
				j.Pool.FinishWithin = "1m"
			},
			"instant with 4h lifetime": func(j *auctionJob) {
				j.FinishWithin = "4h"
				j.CompletionWindow = "4h"
				j.LifetimeSeconds = 14400
				j.Pool.FinishWithin = "4h"
			},
			"pool finish_within differs from stored 60s": func(j *auctionJob) {
				j.Pool.FinishWithin = "instant"
			},
		} {
			bad := validInstant
			badPool := *validInstant.Pool
			bad.Pool = &badPool
			mutate(&bad)
			rawBad, err := json.Marshal(bad)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := decodeAuctionJob(rawBad); err == nil {
				t.Fatalf("decodeAuctionJob accepted %s: %s", name, rawBad)
			}
		}
	})
}
