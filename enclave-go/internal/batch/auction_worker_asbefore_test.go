package batch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// ordinaryPoolSteps are the steps of an ordinary Pool job, each with all of
// its bytes: every write and delete of the store, with the plaintext of what is
// encrypted there, every call of the book and of a provider, and every log
// line.
type ordinaryPoolSteps struct {
	mu    sync.Mutex
	steps []string
}

func (s *ordinaryPoolSteps) add(format string, args ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.steps = append(s.steps, fmt.Sprintf(format, args...))
}

func (s *ordinaryPoolSteps) call(name string, request any) {
	sent, err := json.Marshal(request)
	if err != nil {
		panic(err)
	}
	s.add("book: %s %s", name, sent)
}

// ordinaryPoolStore notes what is written to a store and deleted from it.
// refuse gives the error with which a write fails, if it does.
type ordinaryPoolStore struct {
	ObjectStore
	steps  *ordinaryPoolSteps
	refuse func(name string) error
}

func (s *ordinaryPoolStore) Put(ctx context.Context, name string, data []byte, condition PutCondition) (StoredObject, error) {
	written := string(data)
	if header := strings.SplitN(written, "|", 4); len(header) == 4 && header[0] == "SEALED" {
		plaintext, err := sealedTagProtector{}.Open(ctx, header[1], header[2], data)
		if err != nil {
			return StoredObject{}, err
		}
		written = fmt.Sprintf("encrypted as %s for %s: %s", header[2], header[1], plaintext)
	}
	s.steps.add("write: %s over %d: %s", strings.TrimPrefix(name, "trustedrouter-batches/v1/"), condition.Generation, written)
	if err := s.refuse(name); err != nil {
		s.steps.add("the write failed")
		return StoredObject{}, err
	}
	return s.ObjectStore.Put(ctx, name, data, condition)
}

func (s *ordinaryPoolStore) Delete(ctx context.Context, name string, generation int64) error {
	s.steps.add("delete: %s at %d", strings.TrimPrefix(name, "trustedrouter-batches/v1/"), generation)
	return s.ObjectStore.Delete(ctx, name, generation)
}

// newOrdinaryPoolHarness is a gateway for ordinary Pool jobs that works on one
// item after the other, and the steps that it takes.
func newOrdinaryPoolHarness(t *testing.T, refuse func(name string) error) (*workerHarness, *ordinaryPoolSteps) {
	t.Helper()
	steps := &ordinaryPoolSteps{}
	h := newWorkerHarness(t, func(o *Options, _ *AuctionOptions) {
		o.Concurrency = 1
		o.Store = &ordinaryPoolStore{ObjectStore: o.Store, steps: steps, refuse: refuse}
		o.Logf = func(format string, args ...any) { steps.add("log: "+format, args...) }
	})
	h.grants.renewFn = func(_ context.Context, req trustedrouter.AuctionGrantRenewRequest) (*trustedrouter.AuctionGrantRenewResult, error) {
		steps.call("renew", req)
		return &trustedrouter.AuctionGrantRenewResult{LeaseExpiresAt: "2026-08-04T15:00:00Z"}, nil
	}
	h.grants.overloadFn = func(_ context.Context, req trustedrouter.AuctionGrantOverloadRequest) (*trustedrouter.AuctionGrantOverloadResult, error) {
		steps.call("overload", req)
		return &trustedrouter.AuctionGrantOverloadResult{}, nil
	}
	h.orders.cancelFn = func(_ context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
		steps.call("cancel", req)
		return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
	}
	return h, steps
}

// ordinaryPoolAnswers gives each call of one kind the next of these answers. An answer that
// is an error is the call's error.
func ordinaryPoolAnswers[Request, Result any](steps *ordinaryPoolSteps, name string, next ...any) func(context.Context, Request) (*Result, error) {
	return func(_ context.Context, req Request) (*Result, error) {
		steps.call(name, req)
		if len(next) == 0 {
			return nil, errors.New("one call too many: " + name)
		}
		answer := next[0]
		next = next[1:]
		if err, failed := answer.(error); failed {
			return nil, err
		}
		result := answer.(Result)
		return &result, nil
	}
}

// requireSteps compares the steps with those of the release before sealed Pool
// jobs had a worker. The ids of a job are random, so they are named here.
func (s *ordinaryPoolSteps) requireSteps(t *testing.T, id, want string) {
	t.Helper()
	random := strings.TrimPrefix(id, "batch_pool_")
	names := strings.NewReplacer(
		resultID(id, "secret-custom-0"), "RESULT-0", resultID(id, "secret-custom-1"), "RESULT-1",
		random, "ID", trustedrouter.LookupHash("sk-tr-owner"), "OWNER",
	)
	s.mu.Lock()
	defer s.mu.Unlock()
	wanted := strings.Split(strings.TrimSpace(want), "\n")
	for i := range max(len(s.steps), len(wanted)) {
		step, before := "nothing", "nothing"
		if i < len(s.steps) {
			step = names.Replace(s.steps[i])
		}
		if i < len(wanted) {
			before = wanted[i]
		}
		if step != before {
			t.Errorf("step %d is\n%s\nand was\n%s", i+1, step, before)
		}
	}
}

// An ordinary Pool job is what it was before sealed Pool jobs had a worker: the
// bytes that are stored, what the book and the providers are sent, the client's
// answer and the log lines.
func TestOrdinaryPoolJobIsAsBefore(t *testing.T) {
	unavailable := &trustedrouter.ControlPlaneError{StatusCode: http.StatusServiceUnavailable, Type: "pool_unavailable", Message: "not now"}
	// An ordinary job does not look at the end that a claim is answered with. In
	// the second test it is long over when the grant is claimed.
	grant := func(id, orderID string) trustedrouter.AuctionGrantsClaimResult {
		return trustedrouter.AuctionGrantsClaimResult{Grants: []trustedrouter.AuctionClaimedGrant{{
			GrantID: id, OrderID: orderID, Quantity: 1, Price: 2500, Model: "moonshotai/kimi-k3", Provider: "chutes", LeaseExpiresAt: "2026-08-04T12:10:00Z",
		}}}
	}
	type settled = trustedrouter.AuctionGrantSettleResult
	answered := func(steps *ordinaryPoolSteps, next ...func(ctx context.Context) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error)) func(context.Context, string, string, []byte, string, trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return func(ctx context.Context, owner, endpoint string, body []byte, key string, grant trustedrouter.AuctionGrant) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
			steps.add("provider: %s for %s as %s under %+v: %s", endpoint, owner, key, grant, body)
			if len(next) == 0 {
				return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, errors.New("one request too many")
			}
			answer := next[0]
			next = next[1:]
			return answer(ctx)
		}
	}
	good := func(context.Context) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
		return http.StatusOK, "req-1", []byte(`{"id":"chatcmpl-1","choices":[{"index":0,"message":{"role":"assistant","content":"an answer"}}],"usage":{"prompt_tokens":20,"completion_tokens":9}}`),
			trustedrouter.AuctionGrantOutcome{
				Authorized: true, Settled: true, ProviderAttempts: 1, ProviderAnswered: true,
				Usage: trustedrouter.Usage{InputTokens: 20, CacheReadInputTokens: 5, OutputTokens: 9},
			}, nil
	}

	t.Run("two grants, with a stop and calls without an answer", func(t *testing.T) {
		answersStored := 0
		h, steps := newOrdinaryPoolHarness(t, func(name string) error {
			if strings.Contains(name, "/items/") {
				if answersStored++; answersStored == 1 {
					return errors.New("store: unavailable")
				}
			}
			return nil
		})
		type registered = trustedrouter.AuctionOrderRegisterResult
		h.orders.registerFn = func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*registered, error) {
			steps.call("register", req)
			return &registered{
				OrderID: req.OrderID, Status: "pending_new", CeilingPrice: 3500, HoldMicrodollars: 120000,
				ExpiresAt: "2026-08-04T16:00:00Z", Created: true, WorkspaceID: "ws_buyer_1",
			}, nil
		}
		asked := 0
		h.orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
			steps.call("status", req)
			status := "pending_new"
			if asked++; asked > 1 {
				status = "new"
			}
			return &trustedrouter.AuctionOrderStatusResult{
				OrderID: req.OrderID, Status: status, Quantity: 2, OpenQuantity: 2, HoldMicrodollars: 120000,
				ExpiresAt: "2026-08-04T16:00:00Z", OnDeadline: "spot", WorkspaceID: "ws_buyer_1",
			}, nil
		}
		created := h.createPoolBatch(t, validPoolCreateBody())
		orderID := created.Pool.OrderID
		h.grants.readyFn = func(context.Context, trustedrouter.AuctionOrdersReadyRequest) (*trustedrouter.AuctionOrdersReadyResult, error) {
			return &trustedrouter.AuctionOrdersReadyResult{Orders: []trustedrouter.AuctionReadyOrder{{OrderID: orderID, BatchID: created.ID}}}, nil
		}
		h.grants.claimFn = ordinaryPoolAnswers[trustedrouter.AuctionGrantsClaimRequest, trustedrouter.AuctionGrantsClaimResult](steps, "claim",
			grant("grant-1", orderID), unavailable, grant("grant-2", orderID))
		renewals := ordinaryPoolAnswers[trustedrouter.AuctionGrantRenewRequest, trustedrouter.AuctionGrantRenewResult](steps, "renew",
			unavailable, trustedrouter.AuctionGrantRenewResult{}, trustedrouter.AuctionGrantRenewResult{})
		h.grants.renewFn = renewals
		// The last answer does not name its grant, which an ordinary job does
		// not look at.
		h.grants.settleFn = ordinaryPoolAnswers[trustedrouter.AuctionGrantSettleRequest, settled](steps, "settle",
			unavailable, settled{GrantID: "grant-1", Status: "settled", ChargedMicrodollars: 7500}, settled{Status: "settled"})

		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		h.grantExec.fn = answered(steps,
			func(ctx context.Context) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				stop()
				<-ctx.Done()
				return 0, "", nil, trustedrouter.AuctionGrantOutcome{}, ctx.Err()
			},
			good,
			func(context.Context) (int, string, []byte, trustedrouter.AuctionGrantOutcome, error) {
				return http.StatusBadRequest, "", []byte(`{"error":{"message":"The request is not valid.","type":"invalid_request_error"}}`),
					trustedrouter.AuctionGrantOutcome{
						Authorized: true, Failed: true, ProviderAttempts: 1, ProviderRawStatus: http.StatusBadRequest, ProviderFailed: true,
					}, nil
			},
		)
		steps.add("the gateway stops while the first item runs")
		runAuctionTickAndWait(ctx, h.service)
		for _, wait := range []time.Duration{3 * time.Minute, 31 * time.Second, 31 * time.Second, 31 * time.Second} {
			h.clock.Advance(wait)
			steps.add("%s later", wait)
			runAuctionTickAndWait(t.Context(), h.service)
		}
		requireOrdinaryPoolAnswer(t, h, steps, created.ID)
		steps.requireSteps(t, created.ID, ordinaryPoolTwoGrants)
	})

	t.Run("an end at the deadline", func(t *testing.T) {
		h, steps := newOrdinaryPoolHarness(t, func(string) error { return nil })
		created := h.createPoolBatch(t, []byte(strings.Replace(string(validPoolCreateBody()), `"spot"`, `"cancel"`, 1)))
		orderID := created.Pool.OrderID
		status := func(status string, filled int) trustedrouter.AuctionOrderStatusResult {
			return trustedrouter.AuctionOrderStatusResult{OrderID: orderID, Status: status, Quantity: 2, FilledQuantity: filled, OpenQuantity: 1}
		}
		h.orders.statusFn = ordinaryPoolAnswers[trustedrouter.AuctionOrderStatusRequest, trustedrouter.AuctionOrderStatusResult](steps, "status",
			status("new", 0), status("expired", 0), status("expired", 0), status("expired", 1), status("expired", 1))
		h.grants.claimFn = ordinaryPoolAnswers[trustedrouter.AuctionGrantsClaimRequest, trustedrouter.AuctionGrantsClaimResult](steps, "claim",
			unavailable, grant("grant-1", orderID), trustedrouter.AuctionGrantsClaimResult{})
		h.grants.settleFn = ordinaryPoolAnswers[trustedrouter.AuctionGrantSettleRequest, settled](steps, "settle",
			settled{GrantID: "grant-1", Status: "settled", ChargedMicrodollars: 7500})
		h.grantExec.fn = answered(steps, good)
		for _, wait := range []time.Duration{4 * time.Hour, 61 * time.Second, 61 * time.Second} {
			h.clock.Advance(wait)
			steps.add("%s later", wait)
			runAuctionTickAndWait(t.Context(), h.service)
		}
		requireOrdinaryPoolAnswer(t, h, steps, created.ID)
		steps.requireSteps(t, created.ID, ordinaryPoolEndAtTheDeadline)
	})
}

// requireOrdinaryPoolAnswer adds what the client reads at the end to the steps.
func requireOrdinaryPoolAnswer(t *testing.T, h *workerHarness, steps *ordinaryPoolSteps, id string) {
	t.Helper()
	batch, apiErr := getBatchForTest(t.Context(), h.service, "sk-tr-owner", id)
	if apiErr != nil {
		t.Fatalf("the client's read: %#v", apiErr)
	}
	read, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	steps.add("read: %s", read)
}

const ordinaryPoolTwoGrants = `
write: auction/artifacts/batch_pool_ID/input.enc over 0: encrypted as input for batch_pool_ID: {"api_key_lookup_hash":"OWNER","requests":[{"custom_id":"secret-custom-0","body":{"max_tokens":4096,"messages":[{"role":"user","content":"secret-prompt-alpha"}],"model":"professional"}},{"custom_id":"secret-custom-1","body":{"max_tokens":512,"messages":[{"role":"user","content":"secret-prompt-beta"}],"model":"professional"}}],"bounds":[[103,4096],[101,512]]}
write: auction/active/batch_pool_ID.json over 0: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"validating","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","state":"registering"}
book: register {"order_id":"pool_ID","batch_id":"batch_pool_ID","api_key_lookup_hash":"OWNER","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","requests":[[103,4096],[101,512]]}
book: status {"order_id":"pool_ID","api_key_lookup_hash":"OWNER"}
book: status {"order_id":"pool_ID","api_key_lookup_hash":"OWNER"}
write: auction/active/batch_pool_ID.json over 2: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2"}
log: batch.auction_created id="batch_pool_ID" order_id="pool_ID" endpoint="/v1/chat/completions" grade="professional" request_count=2
the gateway stops while the first item runs
write: auction/active/batch_pool_ID.json over 3: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785844920,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2"}
book: claim {"order_id":"pool_ID","gateway_id":"pool:batch_pool_ID","limit":100,"lease_seconds":600}
write: auction/artifacts/batch_pool_ID/grants/grant-1.enc over 0: encrypted as grant:grant-1 for batch_pool_ID: {"grant":{"grant_id":"grant-1","order_id":"pool_ID","quantity":1,"price":2500,"model":"moonshotai/kimi-k3","provider":"chutes","reveal_provider":false,"lease_expires_at":"2026-08-04T12:10:00Z"}}
write: auction/active/batch_pool_ID.json over 4: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785844920,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","grants":[{"id":"grant-1","state":"open"}]}
provider: /v1/chat/completions for OWNER as tr-batch:batch_pool_ID:0 under {GrantID:grant-1 OrderID:pool_ID WorkspaceID:ws_buyer_1 Provider:chutes Model:moonshotai/kimi-k3 UpstreamModel:moonshotai/Kimi-K3-TEE EndpointID:moonshotai/kimi-k3@chutes/prepaid RevealProvider:false Open:false Price:2500}: {"max_tokens":4096,"messages":[{"role":"user","content":"secret-prompt-alpha"}],"model":"professional"}
3m0s later
write: auction/active/batch_pool_ID.json over 6: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845100,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","grants":[{"id":"grant-1","state":"open"}]}
book: renew {"grant_id":"grant-1","gateway_id":"pool:batch_pool_ID","lease_seconds":600}
write: auction/active/batch_pool_ID.json over 7: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","next_attempt_at":1785845010,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","grants":[{"id":"grant-1","state":"open"}]}
31s later
write: auction/active/batch_pool_ID.json over 8: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845131,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","grants":[{"id":"grant-1","state":"open"}]}
book: renew {"grant_id":"grant-1","gateway_id":"pool:batch_pool_ID","lease_seconds":600}
provider: /v1/chat/completions for OWNER as tr-batch:batch_pool_ID:0 under {GrantID:grant-1 OrderID:pool_ID WorkspaceID:ws_buyer_1 Provider:chutes Model:moonshotai/kimi-k3 UpstreamModel:moonshotai/Kimi-K3-TEE EndpointID:moonshotai/kimi-k3@chutes/prepaid RevealProvider:false Open:false Price:2500}: {"max_tokens":4096,"messages":[{"role":"user","content":"secret-prompt-alpha"}],"model":"professional"}
log: batch.item_end id="batch_pool_ID" index=0 status=200 attempts=1 outcome="success" elapsed_ms=0 prompt_tokens=20 completion_tokens=9 cost_microdollars=0 is_byok=false
write: auction/artifacts/batch_pool_ID/items/00000000.9-1.enc over 0: encrypted as result:0 for batch_pool_ID: {"result":{"id":"RESULT-0","custom_id":"secret-custom-0","response":{"status_code":200,"request_id":"req-1","body":{"choices":[{"index":0,"message":{"content":"an answer","role":"assistant"}}],"id":"chatcmpl-1","usage":{"completion_tokens":9,"prompt_tokens":20}}},"error":null},"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0,"is_byok":false},"cost_microdollars":0,"grant_id":"grant-1","grant_input_tokens":15,"grant_cached_tokens":5,"grant_output_tokens":9}
the write failed
write: auction/artifacts/batch_pool_ID/items/00000000.9-1.enc over 0: encrypted as result:0 for batch_pool_ID: {"result":{"id":"RESULT-0","custom_id":"secret-custom-0","response":{"status_code":200,"request_id":"req-1","body":{"choices":[{"index":0,"message":{"content":"an answer","role":"assistant"}}],"id":"chatcmpl-1","usage":{"completion_tokens":9,"prompt_tokens":20}}},"error":null},"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0,"is_byok":false},"cost_microdollars":0,"grant_id":"grant-1","grant_input_tokens":15,"grant_cached_tokens":5,"grant_output_tokens":9}
write: auction/artifacts/batch_pool_ID/states/00000000.9-1.enc over 0: encrypted as state:0 for batch_pool_ID: {"finished":true,"failed":false,"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0,"is_byok":false},"cost_microdollars":0,"grant_id":"grant-1","grant_input_tokens":15,"grant_cached_tokens":5,"grant_output_tokens":9}
write: auction/active/batch_pool_ID.json over 9: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845131,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"}],"grants":[{"id":"grant-1","state":"open"}]}
write: auction/active/batch_pool_ID.json over 12: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845131,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"}],"grants":[{"id":"grant-1","state":"closing","settle":{"delivered_quantity":1,"input_tokens":15,"cached_tokens":5,"output_tokens":9}}]}
book: settle {"grant_id":"grant-1","gateway_id":"pool:batch_pool_ID","delivered_quantity":1,"input_tokens":15,"output_tokens":9,"cached_tokens":5}
book: renew {"grant_id":"grant-1","gateway_id":"pool:batch_pool_ID","lease_seconds":600}
log: batch.auction_settle_waiting level=warn id="batch_pool_ID" order_id="pool_ID" grant_id="grant-1" delivered=1 renewed=true
write: auction/active/batch_pool_ID.json over 13: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","next_attempt_at":1785845041,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"}],"grants":[{"id":"grant-1","state":"closing","settle":{"delivered_quantity":1,"input_tokens":15,"cached_tokens":5,"output_tokens":9}}]}
31s later
write: auction/active/batch_pool_ID.json over 14: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845162,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"}],"grants":[{"id":"grant-1","state":"closing","settle":{"delivered_quantity":1,"input_tokens":15,"cached_tokens":5,"output_tokens":9}}]}
book: settle {"grant_id":"grant-1","gateway_id":"pool:batch_pool_ID","delivered_quantity":1,"input_tokens":15,"output_tokens":9,"cached_tokens":5}
write: auction/active/batch_pool_ID.json over 15: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845162,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"}],"grant_cost_microdollars":7500,"grants_settled":true}
book: claim {"order_id":"pool_ID","gateway_id":"pool:batch_pool_ID","limit":100,"lease_seconds":600}
write: auction/active/batch_pool_ID.json over 16: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","next_attempt_at":1785845072,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"}],"grant_cost_microdollars":7500,"grants_settled":true}
31s later
write: auction/active/batch_pool_ID.json over 17: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845193,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"}],"grant_cost_microdollars":7500,"grants_settled":true}
book: claim {"order_id":"pool_ID","gateway_id":"pool:batch_pool_ID","limit":100,"lease_seconds":600}
write: auction/artifacts/batch_pool_ID/grants/grant-2.enc over 0: encrypted as grant:grant-2 for batch_pool_ID: {"grant":{"grant_id":"grant-2","order_id":"pool_ID","quantity":1,"price":2500,"model":"moonshotai/kimi-k3","provider":"chutes","reveal_provider":false,"lease_expires_at":"2026-08-04T12:10:00Z"}}
write: auction/active/batch_pool_ID.json over 18: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845193,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"}],"grants":[{"id":"grant-2","state":"open"}],"grant_cost_microdollars":7500,"grants_settled":true}
provider: /v1/chat/completions for OWNER as tr-batch:batch_pool_ID:1 under {GrantID:grant-2 OrderID:pool_ID WorkspaceID:ws_buyer_1 Provider:chutes Model:moonshotai/kimi-k3 UpstreamModel:moonshotai/Kimi-K3-TEE EndpointID:moonshotai/kimi-k3@chutes/prepaid RevealProvider:false Open:false Price:2500}: {"max_tokens":512,"messages":[{"role":"user","content":"secret-prompt-beta"}],"model":"professional"}
log: batch.item_end id="batch_pool_ID" index=1 status=400 attempts=1 outcome="http_error" elapsed_ms=0 prompt_tokens=0 completion_tokens=0 cost_microdollars=0 is_byok=false
write: auction/artifacts/batch_pool_ID/items/00000001.18-1.enc over 0: encrypted as result:1 for batch_pool_ID: {"result":{"id":"RESULT-1","custom_id":"secret-custom-1","response":null,"error":{"message":"The request is not valid.","type":"invalid_request_error"}},"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"cost":0,"is_byok":false},"cost_microdollars":0,"grant_id":"grant-2"}
write: auction/artifacts/batch_pool_ID/states/00000001.18-1.enc over 0: encrypted as state:1 for batch_pool_ID: {"finished":true,"failed":true,"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0,"cost":0,"is_byok":false},"cost_microdollars":0,"grant_id":"grant-2"}
write: auction/active/batch_pool_ID.json over 20: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":1},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845193,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"},{"run":"18-1","items":"1"}],"grants":[{"id":"grant-2","state":"open"}],"grant_cost_microdollars":7500,"grants_settled":true}
write: auction/active/batch_pool_ID.json over 23: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":1},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845193,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"},{"run":"18-1","items":"1"}],"grants":[{"id":"grant-2","state":"closing","settle":{"delivered_quantity":1,"input_tokens":0,"cached_tokens":0,"output_tokens":0}}],"grant_cost_microdollars":7500,"grants_settled":true}
book: settle {"grant_id":"grant-2","gateway_id":"pool:batch_pool_ID","delivered_quantity":1,"input_tokens":0,"output_tokens":0,"cached_tokens":0}
write: auction/active/batch_pool_ID.json over 24: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":1},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785845193,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"},{"run":"18-1","items":"1"}],"grant_cost_microdollars":7500,"grants_settled":true}
write: auction/active/batch_pool_ID.json over 25: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"completed","created_at":1785844800,"finalized_at":1785845073,"request_counts":{"total":2,"completed":1,"failed":1},"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0.0075,"is_byok":false},"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"},{"run":"18-1","items":"1"}],"grant_cost_microdollars":7500,"grants_settled":true}
write: auction/jobs/batch_pool_ID.json over 0: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"completed","created_at":1785844800,"finalized_at":1785845073,"request_counts":{"total":2,"completed":1,"failed":1},"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0.0075,"is_byok":false},"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"9-1","items":"0"},{"run":"18-1","items":"1"}],"grant_cost_microdollars":7500,"grants_settled":true}
delete: auction/active/batch_pool_ID.json at 26
log: batch.auction_completed id="batch_pool_ID" order_id="pool_ID" status="completed" total=2 completed=1 failed=1 cost_microdollars=7500
read: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"completed","created_at":1785844800,"finalized_at":1785845073,"request_counts":{"total":2,"completed":1,"failed":1},"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0.0075,"is_byok":false},"results":[{"id":"RESULT-0","custom_id":"secret-custom-0","response":{"status_code":200,"request_id":"req-1","body":{"choices":[{"index":0,"message":{"content":"an answer","role":"assistant"}}],"id":"chatcmpl-1","usage":{"completion_tokens":9,"prompt_tokens":20}}},"error":null},{"id":"RESULT-1","custom_id":"secret-custom-1","response":null,"error":{"message":"The request is not valid.","type":"invalid_request_error"}}],"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"spot","min_privacy":"confidential","order_id":"pool_ID"}}
`

const ordinaryPoolEndAtTheDeadline = `
write: auction/artifacts/batch_pool_ID/input.enc over 0: encrypted as input for batch_pool_ID: {"api_key_lookup_hash":"OWNER","requests":[{"custom_id":"secret-custom-0","body":{"max_tokens":4096,"messages":[{"role":"user","content":"secret-prompt-alpha"}],"model":"professional"}},{"custom_id":"secret-custom-1","body":{"max_tokens":512,"messages":[{"role":"user","content":"secret-prompt-beta"}],"model":"professional"}}],"bounds":[[103,4096],[101,512]]}
write: auction/active/batch_pool_ID.json over 0: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"validating","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","state":"registering"}
write: auction/active/batch_pool_ID.json over 2: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2"}
log: batch.auction_created id="batch_pool_ID" order_id="pool_ID" endpoint="/v1/chat/completions" grade="professional" request_count=2
4h0m0s later
write: auction/active/batch_pool_ID.json over 3: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785859320,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2"}
book: status {"order_id":"pool_ID","api_key_lookup_hash":"OWNER"}
log: batch.auction_deadline_waiting id="batch_pool_ID" order_id="pool_ID" status="new" reason="order_open" quantity=2 filled_quantity=0 open_quantity=1
write: auction/active/batch_pool_ID.json over 4: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","next_attempt_at":1785859230,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2"}
1m1s later
write: auction/active/batch_pool_ID.json over 5: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785859381,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2"}
book: status {"order_id":"pool_ID","api_key_lookup_hash":"OWNER"}
book: claim {"order_id":"pool_ID","gateway_id":"pool:batch_pool_ID","limit":100,"lease_seconds":600}
write: auction/active/batch_pool_ID.json over 6: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","next_attempt_at":1785859291,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2"}
1m1s later
write: auction/active/batch_pool_ID.json over 7: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785859442,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2"}
book: status {"order_id":"pool_ID","api_key_lookup_hash":"OWNER"}
book: claim {"order_id":"pool_ID","gateway_id":"pool:batch_pool_ID","limit":100,"lease_seconds":600}
write: auction/artifacts/batch_pool_ID/grants/grant-1.enc over 0: encrypted as grant:grant-1 for batch_pool_ID: {"grant":{"grant_id":"grant-1","order_id":"pool_ID","quantity":1,"price":2500,"model":"moonshotai/kimi-k3","provider":"chutes","reveal_provider":false,"lease_expires_at":"2026-08-04T12:10:00Z"}}
write: auction/active/batch_pool_ID.json over 8: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":0,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785859442,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","grants":[{"id":"grant-1","state":"open"}]}
provider: /v1/chat/completions for OWNER as tr-batch:batch_pool_ID:0 under {GrantID:grant-1 OrderID:pool_ID WorkspaceID:ws_buyer_1 Provider:chutes Model:moonshotai/kimi-k3 UpstreamModel:moonshotai/Kimi-K3-TEE EndpointID:moonshotai/kimi-k3@chutes/prepaid RevealProvider:false Open:false Price:2500}: {"max_tokens":4096,"messages":[{"role":"user","content":"secret-prompt-alpha"}],"model":"professional"}
log: batch.item_end id="batch_pool_ID" index=0 status=200 attempts=1 outcome="success" elapsed_ms=0 prompt_tokens=20 completion_tokens=9 cost_microdollars=0 is_byok=false
write: auction/artifacts/batch_pool_ID/items/00000000.8-1.enc over 0: encrypted as result:0 for batch_pool_ID: {"result":{"id":"RESULT-0","custom_id":"secret-custom-0","response":{"status_code":200,"request_id":"req-1","body":{"choices":[{"index":0,"message":{"content":"an answer","role":"assistant"}}],"id":"chatcmpl-1","usage":{"completion_tokens":9,"prompt_tokens":20}}},"error":null},"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0,"is_byok":false},"cost_microdollars":0,"grant_id":"grant-1","grant_input_tokens":15,"grant_cached_tokens":5,"grant_output_tokens":9}
write: auction/artifacts/batch_pool_ID/states/00000000.8-1.enc over 0: encrypted as state:0 for batch_pool_ID: {"finished":true,"failed":false,"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0,"is_byok":false},"cost_microdollars":0,"grant_id":"grant-1","grant_input_tokens":15,"grant_cached_tokens":5,"grant_output_tokens":9}
write: auction/active/batch_pool_ID.json over 10: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785859442,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"8-1","items":"0"}],"grants":[{"id":"grant-1","state":"open"}]}
write: auction/active/batch_pool_ID.json over 13: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785859442,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"8-1","items":"0"}],"grants":[{"id":"grant-1","state":"closing","settle":{"delivered_quantity":1,"input_tokens":15,"cached_tokens":5,"output_tokens":9}}]}
book: settle {"grant_id":"grant-1","gateway_id":"pool:batch_pool_ID","delivered_quantity":1,"input_tokens":15,"output_tokens":9,"cached_tokens":5}
write: auction/active/batch_pool_ID.json over 14: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"in_progress","created_at":1785844800,"finalized_at":null,"request_counts":{"total":2,"completed":1,"failed":0},"usage":null,"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","lease_owner":"pool-worker-1","lease_until":1785859442,"expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"8-1","items":"0"}],"grant_cost_microdollars":7500,"grants_settled":true}
book: claim {"order_id":"pool_ID","gateway_id":"pool:batch_pool_ID","limit":100,"lease_seconds":600}
book: status {"order_id":"pool_ID","api_key_lookup_hash":"OWNER"}
write: auction/active/batch_pool_ID.json over 15: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"expired","created_at":1785844800,"finalized_at":1785859322,"request_counts":{"total":2,"completed":1,"failed":0},"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0.0075,"is_byok":false},"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"8-1","items":"0"}],"grant_cost_microdollars":7500,"grants_settled":true}
write: auction/jobs/batch_pool_ID.json over 0: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"expired","created_at":1785844800,"finalized_at":1785859322,"request_counts":{"total":2,"completed":1,"failed":0},"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0.0075,"is_byok":false},"results":null,"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"},"owner_lookup_hash":"OWNER","input_object":"trustedrouter-batches/v1/auction/artifacts/batch_pool_ID/input.enc","expires_at":1785859200,"order_id":"pool_ID","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"cancel","min_privacy":"confidential","max_price":"85%","finish_within":"4h","workspace_id":"ws_buyer_1","ceiling_price":3500,"hold_microdollars":120000,"state":"registered_2","kept_results":[{"run":"8-1","items":"0"}],"grant_cost_microdollars":7500,"grants_settled":true}
delete: auction/active/batch_pool_ID.json at 16
log: batch.auction_completed id="batch_pool_ID" order_id="pool_ID" status="expired" total=2 completed=1 failed=0 cost_microdollars=7500
book: cancel {"order_id":"pool_ID","api_key_lookup_hash":"OWNER"}
read: {"id":"batch_pool_ID","object":"batch","endpoint":"/v1/chat/completions","model":"professional","completion_window":"4h","status":"expired","created_at":1785844800,"finalized_at":1785859322,"request_counts":{"total":2,"completed":1,"failed":0},"usage":{"prompt_tokens":20,"completion_tokens":9,"total_tokens":29,"cost":0.0075,"is_byok":false},"results":[{"id":"RESULT-0","custom_id":"secret-custom-0","response":{"status_code":200,"request_id":"req-1","body":{"choices":[{"index":0,"message":{"content":"an answer","role":"assistant"}}],"id":"chatcmpl-1","usage":{"completion_tokens":9,"prompt_tokens":20}}},"error":null}],"error":null,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"confidential","order_id":"pool_ID"}}
`
