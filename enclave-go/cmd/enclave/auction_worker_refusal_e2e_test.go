package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	batchapi "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/batch"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// auctionRefusalRun is what the control plane saw of one Pool batch of one
// request, run by the real worker through the real batch executor.
type auctionRefusalRun struct {
	settles   []trustedrouter.AuctionGrantSettleRequest
	overloads []trustedrouter.AuctionGrantOverloadRequest
	svc       *batchapi.Service
	store     *e2eMemoryStore
	batchID   string
}

// With finish set, it also waits for the batch to finish before stopping the
// worker.
func runAuctionRefusalBatch(t *testing.T, provider llm.Client, finish bool) auctionRefusalRun {
	t.Helper()
	isolateProviderCircuits(t)
	stubTransientRetrySleep(t)
	grantFixture := validAuctionGrant(false)
	const (
		buyerBearer = "sk-tr-e2e-buyer" //nolint:gosec // deterministic public test fixture, not a credential
		workspaceID = "ws_buyer_1"
		grantID     = "grant_refusal_1"
	)
	var (
		mu              sync.Mutex
		registeredOrder string
		registeredBatch string
		claimedOnce     bool
		run             auctionRefusalRun
	)
	settled := make(chan struct{})
	var settledOnce sync.Once

	cpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/internal/gateway/validate":
			_, _ = fmt.Fprintf(w, `{"data":{"workspace_id":%q,"key_id":"key_1"}}`, workspaceID)
		case "/internal/gateway/auction/orders/register":
			var req trustedrouter.AuctionOrderRegisterRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			registeredOrder, registeredBatch = req.OrderID, req.BatchID
			mu.Unlock()
			_, _ = fmt.Fprintf(w,
				`{"data":{"order_id":%q,"status":"new","ceiling_price":3500,"hold_microdollars":120000,"expires_at":"2026-08-04T16:00:00Z","created":true,"workspace_id":%q}}`,
				req.OrderID, workspaceID,
			)
		case "/internal/gateway/auction/orders/ready":
			mu.Lock()
			orderID, batchID, claimed := registeredOrder, registeredBatch, claimedOnce
			mu.Unlock()
			if orderID == "" || claimed {
				_, _ = fmt.Fprint(w, `{"data":{"orders":[]}}`)
				return
			}
			_, _ = fmt.Fprintf(w,
				`{"data":{"orders":[{"order_id":%q,"batch_id":%q,"grade":"professional","offered_grants":1,"offered_quantity":1}]}}`,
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
				`{"data":{"grants":[{"grant_id":%q,"order_id":%q,"quantity":1,"price":4321,"model":%q,"provider":%q,"reveal_provider":false,"lease_expires_at":"2026-08-04T12:10:00Z"}]}}`,
				grantID, req.OrderID, grantFixture.Model, grantFixture.Provider,
			)
		case "/internal/gateway/auction/grants/overload":
			var req trustedrouter.AuctionGrantOverloadRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			run.overloads = append(run.overloads, req)
			mu.Unlock()
			_, _ = fmt.Fprint(w, `{"data":{"offer_paused":false}}`)
		case "/internal/gateway/auction/grants/settle":
			var req trustedrouter.AuctionGrantSettleRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			run.settles = append(run.settles, req)
			mu.Unlock()
			_, _ = fmt.Fprintf(w,
				`{"data":{"grant_id":%q,"status":"settled","charged_microdollars":0,"provider_microdollars":0,"fee_microdollars":0}}`,
				req.GrantID,
			)
			settledOnce.Do(func() { close(settled) })
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, `{"error":{"message":"unexpected path %s","type":"not_found"}}`, r.URL.Path)
		}
	}))
	t.Cleanup(cpServer.Close)

	gateway := trustedrouter.New(cpServer.URL, "internal-e2e-token", cpServer.Client())
	gateway.ConfigureAuctionGrants(true)
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: provider, gateway: gateway}
	run.store = newE2EMemoryStore()
	fixedNow := time.Date(2026, 8, 4, 12, 0, 0, 0, time.UTC)
	svc, err := batchapi.New(batchapi.Options{
		Store:         run.store,
		Protector:     e2eTagProtector{},
		Keys:          gateway,
		Executor:      executor,
		WorkerID:      "e2e-refusal-worker",
		Concurrency:   1,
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
	run.svc = svc
	created, apiErr := svc.Create(t.Context(), buyerBearer, []byte(`{
		"endpoint": "/v1/chat/completions",
		"model": "professional",
		"pool": {"max_price": "85%", "finish_within": "4h", "on_deadline": "spot"},
		"requests": [{"custom_id": "item-0", "body": {"messages": [{"role": "user", "content": "a prompt"}], "max_tokens": 15}}]
	}`))
	if apiErr != nil {
		t.Fatalf("Create: %#v", apiErr)
	}
	run.batchID = created.ID
	run.store.watchTerminal("trustedrouter-batches/v1/auction/jobs/" + created.ID + ".json")

	ctx, cancelWorker := context.WithCancel(t.Context())
	defer cancelWorker()
	svc.Start(ctx)
	select {
	case <-settled:
	case <-time.After(10 * time.Second):
		t.Fatal("the grant was never settled")
	}
	if finish {
		select {
		case <-run.store.terminalDone:
		case <-time.After(10 * time.Second):
			t.Fatal("the batch did not finish")
		}
	}
	cancelWorker()
	mu.Lock()
	defer mu.Unlock()
	run.settles = append([]trustedrouter.AuctionGrantSettleRequest(nil), run.settles...)
	run.overloads = append([]trustedrouter.AuctionGrantOverloadRequest(nil), run.overloads...)
	return run
}

// The worker's reading of an adapter's refusals, end to end: an adapter's own
// refusal of the request is the item's final error and is charged to no one;
// a refusal that is not about the request leaves the item open and reports
// nothing against the provider; a provider that failed after a connection is
// reported, which shows the report would have been seen.
func TestAuctionWorkerReadsAdapterRefusalsEndToEnd(t *testing.T) {
	t.Run("the adapter's own 400 is the item's final error", func(t *testing.T) {
		provider := &auctionScriptedLLM{steps: []auctionStep{{beforeSending: true, err: auctionProviderStatus(http.StatusBadRequest)}}}
		run := runAuctionRefusalBatch(t, provider, true)
		if len(run.overloads) != 0 {
			t.Fatalf("a refusal of the request was reported against the provider: %#v", run.overloads)
		}
		if len(run.settles) != 1 || run.settles[0].DeliveredQuantity != 1 ||
			run.settles[0].InputTokens != 0 || run.settles[0].OutputTokens != 0 {
			t.Fatalf("grants/settle = %#v, want one settlement delivering the final error with no tokens", run.settles)
		}
		prepared, getErr := run.svc.PrepareGet(t.Context(), "sk-tr-e2e-buyer", run.batchID)
		if getErr != nil {
			t.Fatalf("PrepareGet: %#v", getErr)
		}
		item, ok, err := prepared.Next(t.Context())
		if err != nil || !ok {
			t.Fatalf("Next = %v, %t", err, ok)
		}
		if item.Error == nil || item.Response != nil {
			t.Fatalf("result = %#v, want a final error", item)
		}
	})

	t.Run("a refusal of the gateway's own leaves the item open, unreported", func(t *testing.T) {
		provider := &auctionScriptedLLM{steps: []auctionStep{{beforeSending: true, err: errors.New("llm/test: no client for this model")}}}
		run := runAuctionRefusalBatch(t, provider, false)
		if provider.callCount() == 0 {
			t.Fatal("control: the adapter must have been invoked")
		}
		if len(run.overloads) != 0 {
			t.Fatalf("a refusal of the gateway's own was reported against the provider: %#v", run.overloads)
		}
		if len(run.settles) != 1 || run.settles[0].DeliveredQuantity != 0 {
			t.Fatalf("grants/settle = %#v, want the grant closed with nothing delivered", run.settles)
		}
	})

	t.Run("control: a provider that failed after a connection is reported", func(t *testing.T) {
		provider := &auctionScriptedLLM{steps: []auctionStep{{err: auctionProviderStatus(http.StatusServiceUnavailable)}}}
		run := runAuctionRefusalBatch(t, provider, false)
		if len(run.overloads) != 1 || run.overloads[0].StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("grants/overload = %#v, want one report with status 503", run.overloads)
		}
		if len(run.settles) != 1 || run.settles[0].DeliveredQuantity != 0 {
			t.Fatalf("grants/settle = %#v, want the grant closed with nothing delivered", run.settles)
		}
	})
}
