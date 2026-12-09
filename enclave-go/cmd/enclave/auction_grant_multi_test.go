//go:build llm_multi

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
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

// An ordinary request authorized for a provider this image cannot dispatch to
// answers 502 "provider error" and is refunded as a provider error. Pool's
// check before an open grant (llm.CanDispatchPrepaid) is a table of its own
// and leaves this answer as it was.
func TestOrdinaryRequestToUnsupportedProviderAnswer(t *testing.T) {
	isolateProviderCircuits(t)

	t.Run("ordinary_request_to_unsupported_provider_answer_unchanged", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			endpoint string
			body     string
			wantType string
		}{
			{
				name:     "chat_completions",
				endpoint: "/v1/chat/completions",
				body:     `{"model":"vendor/future-model","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":16}`,
				wantType: "provider_error",
			},
			{
				name:     "messages",
				endpoint: "/v1/messages",
				body:     `{"model":"vendor/future-model","stream":false,"messages":[{"role":"user","content":"hi"}],"max_tokens":16}`,
				wantType: "api_error",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var refundMu sync.Mutex
				var refunds []map[string]any
				gateway := trustedrouter.New("https://trustedrouter.com", "internal-token", &http.Client{
					Transport: astraTransport(func(r *http.Request) (*http.Response, error) {
						switch r.URL.Path {
						case "/internal/gateway/authorize":
							return astraResponse(200, `{"data":{"authorization_id":"auth_unsup","workspace_id":"ws_1","model":"vendor/future-model","upstream_model":"future-v1","provider":"future-provider","endpoint_id":"vendor/future-model@future-provider/prepaid","usage_type":"Credits","max_tokens":16}}`), nil
						case "/internal/gateway/refund":
							var payload map[string]any
							_ = json.NewDecoder(r.Body).Decode(&payload)
							refundMu.Lock()
							refunds = append(refunds, payload)
							refundMu.Unlock()
							return astraResponse(200, `{"data":{"refunded":true}}`), nil
						default:
							return astraResponse(500, fmt.Sprintf(`{"error":{"message":"unexpected path %s"}}`, r.URL.Path)), nil
						}
					}),
				})

				conn := newScriptedConn(astraRaw(tc.endpoint, tc.body, "Connection: close\r\n"), nil)
				serveOne(context.Background(), conn, auth.New(nil), llm.New(&types.BootstrapData{}), nil, nil, gateway, nil)
				rawResp := conn.writes.Bytes()

				if status := parseHTTPStatus(rawResp); status != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502; raw=%s", status, rawResp)
				}
				_, respBody, found := bytes.Cut(rawResp, []byte("\r\n\r\n"))
				if !found {
					t.Fatalf("missing HTTP body in %q", rawResp)
				}
				var decoded map[string]any
				if err := json.Unmarshal(respBody, &decoded); err != nil {
					t.Fatalf("decode error JSON: %v body=%s", err, respBody)
				}
				errObj, _ := decoded["error"].(map[string]any)
				if errObj == nil {
					t.Fatalf("missing error object: %s", respBody)
				}
				if errObj["message"] != "provider error" || errObj["type"] != tc.wantType ||
					errObj["source"] != "provider" || errObj["status"] != float64(502) ||
					errObj["code"] != nil || errObj["param"] != nil {
					t.Fatalf("unexpected ordinary error body: %#v", errObj)
				}
				refundMu.Lock()
				defer refundMu.Unlock()
				if len(refunds) != 1 || refunds[0]["error_type"] != "provider_error" || refunds[0]["error_status"] != float64(502) {
					t.Fatalf("refunds = %#v, want 1 with error_status=502 error_type=provider_error", refunds)
				}
			})
		}
	})
}
