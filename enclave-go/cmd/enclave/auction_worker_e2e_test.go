package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type e2eMemoryStore struct {
	mu            sync.Mutex
	next          int64
	objects       map[string]batchapi.StoredObject
	terminalName  string
	terminalDone  chan struct{}
	terminalClose sync.Once
}

func newE2EMemoryStore() *e2eMemoryStore {
	return &e2eMemoryStore{
		next:         1,
		objects:      make(map[string]batchapi.StoredObject),
		terminalDone: make(chan struct{}),
	}
}

func (s *e2eMemoryStore) watchTerminal(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.terminalName = name
	if _, ok := s.objects[name]; ok {
		s.terminalClose.Do(func() { close(s.terminalDone) })
	}
}

func (s *e2eMemoryStore) Get(_ context.Context, name string) (batchapi.StoredObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	obj, ok := s.objects[name]
	if !ok {
		return batchapi.StoredObject{}, batchapi.ErrNotFound
	}
	obj.Data = append([]byte(nil), obj.Data...)
	return obj, nil
}

func (s *e2eMemoryStore) Put(_ context.Context, name string, data []byte, cond batchapi.PutCondition) (batchapi.StoredObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, exists := s.objects[name]
	if cond.Generation == 0 && exists {
		return batchapi.StoredObject{}, batchapi.ErrPrecondition
	}
	if cond.Generation > 0 && (!exists || existing.Generation != cond.Generation) {
		return batchapi.StoredObject{}, batchapi.ErrPrecondition
	}
	obj := batchapi.StoredObject{
		Name:       name,
		Data:       append([]byte(nil), data...),
		Generation: s.next,
	}
	s.next++
	s.objects[name] = obj
	if s.terminalName != "" && name == s.terminalName {
		s.terminalClose.Do(func() { close(s.terminalDone) })
	}
	return obj, nil
}

func (s *e2eMemoryStore) Delete(_ context.Context, name string, generation int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, exists := s.objects[name]
	if !exists {
		return nil
	}
	if generation > 0 && existing.Generation != generation {
		return batchapi.ErrPrecondition
	}
	delete(s.objects, name)
	return nil
}

func (s *e2eMemoryStore) List(_ context.Context, prefix string, limit int, pageToken string) ([]batchapi.ObjectMeta, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var names []string
	for name := range s.objects {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if pageToken != "" {
		start := sort.SearchStrings(names, pageToken)
		if start < len(names) && names[start] == pageToken {
			start++
		}
		names = names[start:]
	}
	nextToken := ""
	if limit > 0 && len(names) > limit {
		nextToken = names[limit-1]
		names = names[:limit]
	}
	out := make([]batchapi.ObjectMeta, 0, len(names))
	for _, name := range names {
		out = append(out, batchapi.ObjectMeta{Name: name, Generation: s.objects[name].Generation})
	}
	return out, nextToken, nil
}

type e2eTagProtector struct{}

func (e2eTagProtector) Seal(_ context.Context, batchID, kind string, plaintext []byte) ([]byte, error) {
	prefix := fmt.Sprintf("E2E|%s|%s|", batchID, kind)
	out := make([]byte, 0, len(prefix)+len(plaintext))
	out = append(out, prefix...)
	for _, b := range plaintext {
		out = append(out, b^0x3c)
	}
	return out, nil
}

func (e2eTagProtector) Open(_ context.Context, batchID, kind string, encoded []byte) ([]byte, error) {
	prefix := fmt.Sprintf("E2E|%s|%s|", batchID, kind)
	if !bytes.HasPrefix(encoded, []byte(prefix)) {
		return nil, fmt.Errorf("unexpected sealed header for %s/%s", batchID, kind)
	}
	rest := encoded[len(prefix):]
	out := make([]byte, len(rest))
	for i, b := range rest {
		out[i] = b ^ 0x3c
	}
	return out, nil
}

// T20: End-to-end Pool batch execution through the REAL batchEnclaveExecutor
// and auction_grant_test.go fixtures.
func TestAuctionWorkerT20EndToEndWithRealBatchEnclaveExecutor(t *testing.T) {
	isolateProviderCircuits(t)

	grantFixture := validAuctionGrant(false)
	const (
		buyerBearer = "sk-tr-e2e-buyer" //nolint:gosec // deterministic public test fixture, not a credential
		workspaceID = "ws_buyer_1"
		grantID     = "grant_e2e_1"
	)

	var (
		mu              sync.Mutex
		registeredOrder string
		registeredBatch string
		claimedOnce     bool
		forbiddenPaths  []string
		settleReqs      []trustedrouter.AuctionGrantSettleRequest
	)

	cpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/gateway/authorize", "/internal/gateway/settle", "/internal/gateway/refund":
			mu.Lock()
			forbiddenPaths = append(forbiddenPaths, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = fmt.Fprint(w, `{"error":{"message":"unexpected per-item billing call","type":"unexpected_call"}}`)
		case "/internal/gateway/validate":
			_, _ = fmt.Fprintf(w, `{"data":{"workspace_id":%q,"key_id":"key_1"}}`, workspaceID)
		case "/internal/gateway/auction/orders/register":
			var req trustedrouter.AuctionOrderRegisterRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			registeredOrder = req.OrderID
			registeredBatch = req.BatchID
			mu.Unlock()
			_, _ = fmt.Fprintf(w,
				`{"data":{"order_id":%q,"status":"new","ceiling_price":3500,"hold_microdollars":120000,"expires_at":"2026-08-04T16:00:00Z","created":true,"workspace_id":%q}}`,
				req.OrderID, workspaceID,
			)
		case "/internal/gateway/auction/orders/ready":
			mu.Lock()
			orderID := registeredOrder
			batchID := registeredBatch
			settled := len(settleReqs) > 0
			mu.Unlock()
			if orderID == "" || settled {
				_, _ = fmt.Fprint(w, `{"data":{"orders":[]}}`)
				return
			}
			_, _ = fmt.Fprintf(w,
				`{"data":{"orders":[{"order_id":%q,"batch_id":%q,"grade":"professional","offered_grants":1,"offered_quantity":2}]}}`,
				orderID, batchID,
			)
		case "/internal/gateway/auction/grants/claim":
			var req trustedrouter.AuctionGrantsClaimRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			already := claimedOnce
			claimedOnce = true
			mu.Unlock()
			if already {
				_, _ = fmt.Fprint(w, `{"data":{"grants":[]}}`)
				return
			}
			_, _ = fmt.Fprintf(w,
				`{"data":{"grants":[{"grant_id":%q,"order_id":%q,"quantity":2,"price":4321,"model":%q,"provider":%q,"reveal_provider":false,"lease_expires_at":"2026-08-04T12:10:00Z"}]}}`,
				grantID, req.OrderID, grantFixture.Model, grantFixture.Provider,
			)
		case "/internal/gateway/auction/grants/settle":
			var req trustedrouter.AuctionGrantSettleRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			settleReqs = append(settleReqs, req)
			mu.Unlock()
			_, _ = fmt.Fprintf(w,
				`{"data":{"grant_id":%q,"status":"settled","charged_microdollars":6200,"provider_microdollars":5000,"fee_microdollars":1200}}`,
				req.GrantID,
			)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"unexpected path %s","type":"not_found"}}`, r.URL.Path)
		}
	}))
	defer cpServer.Close()

	gateway := trustedrouter.New(cpServer.URL, "internal-e2e-token", cpServer.Client())
	gateway.ConfigureAuctionGrants(true)

	// Fake provider reports 19 input tokens and 23 output tokens for each item.
	// Request 0 has max_tokens=15 so its output is capped to 15; request 1 has
	// max_tokens=100 so its output stays 23 -> capped sums: input=38, output=38.
	provider := &auctionFakeLLM{inputTokens: 19, outputTokens: 23, text: "Hello from e2e pool"}
	executor := &batchEnclaveExecutor{
		registry: auth.New(nil),
		backend:  provider,
		gateway:  gateway,
	}

	store := newE2EMemoryStore()
	fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)

	svc, err := batchapi.New(batchapi.Options{
		Store:         store,
		Protector:     e2eTagProtector{},
		Keys:          gateway,
		Executor:      executor,
		WorkerID:      "e2e-worker",
		Concurrency:   2,
		JobWorkers:    1,
		PollInterval:  time.Hour,
		LeaseDuration: 2 * time.Minute,
		Now:           func() time.Time { return fixedNow },
		Auction: &batchapi.AuctionOptions{
			Orders:           gateway,
			Grants:           gateway,
			Executor:         executor,
			Route:            trustedrouter.ConfidentialAuctionRoute,
			LivePollInterval: time.Hour,
		},
	})
	if err != nil {
		t.Fatalf("batchapi.New: %v", err)
	}

	createBody := []byte(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {
			"max_price": "85%",
			"finish_within": "4h",
			"on_deadline": "spot"
		},
		"requests": [
			{"custom_id": "item-0", "body": {"messages": [{"role": "user", "content": "first prompt"}], "max_tokens": 15}},
			{"custom_id": "item-1", "body": {"messages": [{"role": "user", "content": "second prompt"}], "max_tokens": 100}}
		]
	}`)

	created, apiErr := svc.Create(t.Context(), buyerBearer, createBody)
	if apiErr != nil {
		t.Fatalf("Create: %#v", apiErr)
	}
	store.watchTerminal("trustedrouter-batches/v1/auction/jobs/" + created.ID + ".json")

	workerCtx, cancelWorker := context.WithCancel(t.Context())
	defer cancelWorker()
	svc.Start(workerCtx)

	<-store.terminalDone
	cancelWorker()

	// 1. Provider was called twice on the resolved upstream model with confidential dispatch.
	calls, opts, confs, dispatchOKs := provider.snapshot()
	if calls != 2 || len(opts) != 2 {
		t.Fatalf("provider calls = %d, want 2", calls)
	}
	for i, opt := range opts {
		if opt.Provider != grantFixture.Provider || opt.Model != grantFixture.Model ||
			opt.UpstreamModel != grantFixture.UpstreamModel || opt.EndpointID != grantFixture.EndpointID {
			t.Fatalf("provider opt[%d] = %#v, want route %#v", i, opt, grantFixture)
		}
		if !confs[i] || !dispatchOKs[i] {
			t.Fatalf("provider dispatch[%d]: confidential=%t dispatchOK=%t", i, confs[i], dispatchOKs[i])
		}
	}

	// 2. Control-plane spy saw zero per-item authorize, settle, or refund calls.
	mu.Lock()
	gotForbidden := append([]string(nil), forbiddenPaths...)
	gotSettles := append([]trustedrouter.AuctionGrantSettleRequest(nil), settleReqs...)
	mu.Unlock()
	if len(gotForbidden) != 0 {
		t.Fatalf("control plane saw forbidden per-item billing calls: %v", gotForbidden)
	}

	// 3. grants/settle carries delivered 2 and the capped token sums.
	wantSettle := trustedrouter.AuctionGrantSettleRequest{
		GrantID:           grantID,
		GatewayID:         "pool:" + created.ID,
		DeliveredQuantity: 2,
		InputTokens:       38,
		CachedTokens:      0,
		OutputTokens:      38,
	}
	if len(gotSettles) != 1 || gotSettles[0] != wantSettle {
		t.Fatalf("grants/settle = %#v, want %#v", gotSettles, wantSettle)
	}

	// 4. Stored results returned by PrepareGet + Next name the model and NOT the provider.
	prepared, getErr := svc.PrepareGet(t.Context(), buyerBearer, created.ID)
	if getErr != nil {
		t.Fatalf("PrepareGet: %#v", getErr)
	}
	if prepared.Batch.Status != batchapi.StatusCompleted || !prepared.ResultSet {
		t.Fatalf("prepared batch = %#v, want completed with ResultSet", prepared.Batch)
	}
	if prepared.Batch.Usage == nil || prepared.Batch.Usage.Cost != 0.0062 {
		t.Fatalf("batch usage = %#v, want Cost=0.0062", prepared.Batch.Usage)
	}
	var results []batchapi.Result
	for {
		item, ok, err := prepared.Next(t.Context())
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		if !ok {
			break
		}
		results = append(results, item)
	}
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	if results[0].CustomID != "item-0" || results[1].CustomID != "item-1" {
		t.Fatalf("result custom_ids = (%q, %q), want (item-0, item-1)", results[0].CustomID, results[1].CustomID)
	}
	for i, res := range results {
		if res.Response == nil || res.Response.StatusCode != http.StatusOK || res.Error != nil {
			t.Fatalf("result[%d] = %#v, want 200 response", i, res)
		}
		bodyMap, _ := res.Response.Body.(map[string]any)
		if bodyMap["model"] != grantFixture.Model {
			t.Fatalf("result[%d] model = %#v, want %q", i, bodyMap["model"], grantFixture.Model)
		}
		rawResult, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{grantFixture.Provider, grantFixture.UpstreamModel, grantFixture.EndpointID, "msg_upstream_secret", "4321"} {
			if bytes.Contains(rawResult, []byte(secret)) {
				t.Fatalf("result[%d] leaked %q: %s", i, secret, string(rawResult))
			}
		}
	}
}

func TestAuctionWorkerOpenGrantCanDispatchPrepaidEndToEnd(t *testing.T) {
	isolateProviderCircuits(t)

	const (
		buyerBearer = "sk-tr-e2e-open-buyer" //nolint:gosec // deterministic public test fixture, not a credential
		workspaceID = "ws_buyer_open"
	)

	var (
		mu              sync.Mutex
		registeredOrder string
		registeredBatch string
		claimedOnce     bool
		settleReqs      []trustedrouter.AuctionGrantSettleRequest
		overloadReqs    []trustedrouter.AuctionGrantOverloadRequest
		unroutableLogs  int
	)
	settledAll := make(chan struct{})
	var closeOnce sync.Once

	gateway := trustedrouter.New("https://trustedrouter.com", "internal-e2e-token", &http.Client{
		Transport: astraTransport(func(r *http.Request) (*http.Response, error) {
			switch r.URL.Path {
			case "/internal/gateway/validate":
				return astraResponse(200, fmt.Sprintf(`{"data":{"workspace_id":%q,"key_id":"key_1"}}`, workspaceID)), nil
			case "/internal/gateway/auction/orders/register":
				var req trustedrouter.AuctionOrderRegisterRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					return astraResponse(400, `{}`), nil
				}
				mu.Lock()
				registeredOrder = req.OrderID
				registeredBatch = req.BatchID
				mu.Unlock()
				return astraResponse(200, fmt.Sprintf(
					`{"data":{"order_id":%q,"status":"new","ceiling_price":3500,"hold_microdollars":120000,"expires_at":"2026-08-04T16:00:00Z","created":true,"workspace_id":%q}}`,
					req.OrderID, workspaceID,
				)), nil
			case "/internal/gateway/auction/orders/ready":
				mu.Lock()
				orderID, batchID, done := registeredOrder, registeredBatch, len(settleReqs) >= 2
				mu.Unlock()
				if orderID == "" || done {
					return astraResponse(200, `{"data":{"orders":[]}}`), nil
				}
				return astraResponse(200, fmt.Sprintf(
					`{"data":{"orders":[{"order_id":%q,"batch_id":%q,"grade":"professional-open","offered_grants":2,"offered_quantity":2}]}}`,
					orderID, batchID,
				)), nil
			case "/internal/gateway/auction/grants/claim":
				var req trustedrouter.AuctionGrantsClaimRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					return astraResponse(400, `{}`), nil
				}
				mu.Lock()
				already := claimedOnce
				claimedOnce = true
				mu.Unlock()
				if already {
					return astraResponse(200, `{"data":{"grants":[]}}`), nil
				}
				return astraResponse(200, fmt.Sprintf(
					`{"data":{"grants":[`+
						`{"grant_id":"grant_unknown_prov","order_id":%q,"quantity":1,"price":1000,"model":"vendor/m1","upstream_model":"m1-v1","provider":"future-provider","reveal_provider":false,"lease_expires_at":"2026-08-04T12:10:00Z"},`+
						`{"grant_id":"grant_no_cred_prov","order_id":%q,"quantity":1,"price":1000,"model":"cerebras/m2","upstream_model":"m2-v1","provider":"cerebras","reveal_provider":false,"lease_expires_at":"2026-08-04T12:10:00Z"}`+
						`]}}`,
					req.OrderID, req.OrderID,
				)), nil
			case "/internal/gateway/auction/grants/settle":
				var req trustedrouter.AuctionGrantSettleRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					return astraResponse(400, `{}`), nil
				}
				mu.Lock()
				settleReqs = append(settleReqs, req)
				if len(settleReqs) >= 2 {
					closeOnce.Do(func() { close(settledAll) })
				}
				mu.Unlock()
				return astraResponse(200, fmt.Sprintf(
					`{"data":{"grant_id":%q,"status":"settled","charged_microdollars":0,"provider_microdollars":0,"fee_microdollars":0}}`,
					req.GrantID,
				)), nil
			case "/internal/gateway/auction/grants/overload":
				var req trustedrouter.AuctionGrantOverloadRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				mu.Lock()
				overloadReqs = append(overloadReqs, req)
				mu.Unlock()
				return astraResponse(200, `{"data":{"offer_paused":true}}`), nil
			default:
				return astraResponse(404, fmt.Sprintf(`{"error":{"message":"unexpected path %s"}}`, r.URL.Path)), nil
			}
		}),
	})
	gateway.ConfigureAuctionGrants(true)

	backend := llm.New(&types.BootstrapData{OpenAIAPIKey: "oa-prepaid-key"})
	if !llm.CanDispatchPrepaid(backend, "openai") {
		t.Fatal("CanDispatchPrepaid(openai) = false, want true")
	}
	if llm.CanDispatchPrepaid(backend, "future-provider") || llm.CanDispatchPrepaid(backend, "cerebras") {
		t.Fatal("CanDispatchPrepaid returned true for unsupported or unconfigured provider")
	}

	executor := &batchEnclaveExecutor{
		registry: auth.New(nil),
		backend:  backend,
		gateway:  gateway,
	}

	store := newE2EMemoryStore()
	fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)

	svc, err := batchapi.New(batchapi.Options{
		Store:         store,
		Protector:     e2eTagProtector{},
		Keys:          gateway,
		Executor:      executor,
		WorkerID:      "e2e-open-worker",
		Concurrency:   2,
		JobWorkers:    1,
		PollInterval:  time.Hour,
		LeaseDuration: 2 * time.Minute,
		Now:           func() time.Time { return fixedNow },
		Logf: func(format string, args ...any) {
			if strings.Contains(fmt.Sprintf(format, args...), "batch.auction_grant_unroutable ") {
				mu.Lock()
				unroutableLogs++
				mu.Unlock()
			}
		},
		Auction: &batchapi.AuctionOptions{
			Orders:   gateway,
			Grants:   gateway,
			Executor: executor,
			Route:    trustedrouter.ConfidentialAuctionRoute,
			CanDispatchPrepaid: func(provider string) bool {
				return llm.CanDispatchPrepaid(backend, provider)
			},
			LivePollInterval: time.Hour,
		},
	})
	if err != nil {
		t.Fatalf("batchapi.New: %v", err)
	}

	createBody := []byte(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {
			"max_price": "85%",
			"finish_within": "4h",
			"on_deadline": "spot",
			"min_privacy": "open"
		},
		"requests": [
			{"custom_id": "item-0", "body": {"messages": [{"role": "user", "content": "first prompt"}], "max_tokens": 15}}
		]
	}`)
	if _, apiErr := svc.Create(t.Context(), buyerBearer, createBody); apiErr != nil {
		t.Fatalf("Create: %#v", apiErr)
	}

	workerCtx, cancelWorker := context.WithCancel(t.Context())
	defer cancelWorker()
	svc.Start(workerCtx)

	select {
	case <-settledAll:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for unroutable open grants to settle")
	}
	cancelWorker()

	mu.Lock()
	defer mu.Unlock()
	if len(overloadReqs) != 0 {
		t.Fatalf("overload requests = %#v, want 0", overloadReqs)
	}
	if unroutableLogs != 2 {
		t.Fatalf("unroutable log lines = %d, want 2", unroutableLogs)
	}
	if len(settleReqs) != 2 {
		t.Fatalf("settle requests = %#v, want 2", settleReqs)
	}
	for _, req := range settleReqs {
		if req.DeliveredQuantity != 0 {
			t.Fatalf("settle request %q delivered=%d, want 0", req.GrantID, req.DeliveredQuantity)
		}
	}
}
