package batch

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func goodAuctionRegisterResult(orderID string) *trustedrouter.AuctionOrderRegisterResult {
	return &trustedrouter.AuctionOrderRegisterResult{
		OrderID:          orderID,
		Status:           "new",
		CeilingPrice:     3500,
		HoldMicrodollars: 120000,
		ExpiresAt:        "2026-08-04T16:00:00Z",
		Created:          true,
		WorkspaceID:      "ws_buyer_1",
	}
}

// Every answer to registration that does not say plainly what became of the
// order is an unknown outcome: the order is cancelled once, the stored
// objects stay for the sweep, and the buyer is told to try again.
func TestAuctionCreateUnknownOutcomes(t *testing.T) {
	t.Parallel()

	pending := func(orderID string) *trustedrouter.AuctionOrderRegisterResult {
		result := goodAuctionRegisterResult(orderID)
		result.Status = "pending_new"
		return result
	}
	status := func(orderID, state string) *trustedrouter.AuctionOrderStatusResult {
		return &trustedrouter.AuctionOrderStatusResult{
			OrderID:          orderID,
			Status:           state,
			HoldMicrodollars: 120000,
			ExpiresAt:        "2026-08-04T16:00:00Z",
			OnDeadline:       "spot",
			WorkspaceID:      "ws_buyer_1",
		}
	}
	for _, tc := range []struct {
		name     string
		register func(orderID string) (*trustedrouter.AuctionOrderRegisterResult, error)
		status   func(orderID string) *trustedrouter.AuctionOrderStatusResult
	}{
		{name: "a 409 without an error type", register: func(string) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 409, Body: "conflict"}
		}},
		{name: "a 422 without an error type", register: func(string) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return nil, &trustedrouter.ControlPlaneError{StatusCode: 422, Body: `{"detail":[{"msg":"field required"}]}`}
		}},
		{name: "no workspace in the answer", register: func(orderID string) (*trustedrouter.AuctionOrderRegisterResult, error) {
			result := goodAuctionRegisterResult(orderID)
			result.WorkspaceID = ""
			return result, nil
		}},
		{name: "a negative ceiling price", register: func(orderID string) (*trustedrouter.AuctionOrderRegisterResult, error) {
			result := goodAuctionRegisterResult(orderID)
			result.CeilingPrice = -1
			return result, nil
		}},
		{name: "a negative hold", register: func(orderID string) (*trustedrouter.AuctionOrderRegisterResult, error) {
			result := goodAuctionRegisterResult(orderID)
			result.HoldMicrodollars = -1
			return result, nil
		}},
		{
			name:     "the status of another order",
			register: func(orderID string) (*trustedrouter.AuctionOrderRegisterResult, error) { return pending(orderID), nil },
			status: func(string) *trustedrouter.AuctionOrderStatusResult {
				return status("pool_ffffffffffffffffffffffffffffffff", "new")
			},
		},
		{
			name:     "a status this code does not know",
			register: func(orderID string) (*trustedrouter.AuctionOrderRegisterResult, error) { return pending(orderID), nil },
			status:   func(orderID string) *trustedrouter.AuctionOrderStatusResult { return status(orderID, "suspended") },
		},
		{
			name:     "a negative hold in the status",
			register: func(orderID string) (*trustedrouter.AuctionOrderRegisterResult, error) { return pending(orderID), nil },
			status: func(orderID string) *trustedrouter.AuctionOrderStatusResult {
				result := status(orderID, "new")
				result.HoldMicrodollars = -1
				return result
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{
				registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
					return tc.register(req.OrderID)
				},
			}
			if tc.status != nil {
				orders.statusFn = func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
					return tc.status(req.OrderID), nil
				}
			}
			svc := newTestAuctionService(t, store, orders, time.Now, nil)

			batch, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if batch != nil || apiErr == nil || apiErr.Status != 503 || apiErr.Code != "pool_unavailable" {
				t.Fatalf("Create = (%#v, %#v), want 503 pool_unavailable", batch, apiErr)
			}
			if cancels := len(orders.cancelReqs); cancels != 1 {
				t.Fatalf("cancel calls = %d, want 1", cancels)
			}
			if objects := store.snapshotObjects(); len(objects) != 2 {
				t.Fatalf("%d object(s) stored, want the input and the job kept for the sweep: %v", len(objects), objectNames(objects))
			}
		})
	}

	// Control: the same fixtures unchanged register the batch, so each case
	// above was refused for the one thing it changed.
	t.Run("control", func(t *testing.T) {
		t.Parallel()
		for _, viaStatus := range []bool{false, true} {
			store := newRecordingObjectStore(nil)
			orders := &fakeAuctionOrders{
				registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
					if viaStatus {
						return pending(req.OrderID), nil
					}
					return goodAuctionRegisterResult(req.OrderID), nil
				},
				statusFn: func(_ context.Context, req trustedrouter.AuctionOrderStatusRequest) (*trustedrouter.AuctionOrderStatusResult, error) {
					return status(req.OrderID, "new"), nil
				},
			}
			svc := newTestAuctionService(t, store, orders, time.Now, nil)
			batch, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
			if apiErr != nil || batch == nil || len(orders.cancelReqs) != 0 {
				t.Fatalf("viaStatus=%t: Create = (%#v, %#v) with %d cancel call(s), want a registered batch", viaStatus, batch, apiErr, len(orders.cancelReqs))
			}
		}
	})
}

// The one cancel call after an unknown outcome is made apart from the
// request's context: a caller that went away during registration still has
// its order cancelled.
func TestAuctionCreateCancelsTheOrderAfterTheRequestHasEnded(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := newRecordingObjectStore(nil)
	var cancelCtxErr error
	cancelCalled := false
	orders := &fakeAuctionOrders{
		registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			cancel()
			return nil, errors.New("connection reset by peer")
		},
		cancelFn: func(cancelCtx context.Context, req trustedrouter.AuctionOrderCancelRequest) (*trustedrouter.AuctionOrderCancelResult, error) {
			cancelCalled, cancelCtxErr = true, cancelCtx.Err()
			return &trustedrouter.AuctionOrderCancelResult{OrderID: req.OrderID, Status: "canceled"}, nil
		},
	}
	svc := newTestAuctionService(t, store, orders, time.Now, nil)

	_, apiErr := svc.Create(ctx, "sk-tr-owner", validPoolCreateBody())
	if apiErr == nil || apiErr.Status != 503 || apiErr.Code != "pool_unavailable" {
		t.Fatalf("apiErr = %#v, want 503 pool_unavailable", apiErr)
	}
	if ctx.Err() == nil {
		t.Fatal("control: the request's context did not end")
	}
	if !cancelCalled || cancelCtxErr != nil {
		t.Fatalf("cancel call: made=%t, its context's error=%v; want it made under a live context", cancelCalled, cancelCtxErr)
	}
}

// markingProtector seals by marking and scrambling, so that stored bytes
// show whether they went through it, and records what it was asked to seal.
type markingProtector struct {
	mu    sync.Mutex
	seals []string
	fail  error
}

const markingProtectorPrefix = "sealed:"

func (p *markingProtector) Seal(_ context.Context, id, purpose string, plaintext []byte) ([]byte, error) {
	p.mu.Lock()
	p.seals = append(p.seals, id+"/"+purpose)
	p.mu.Unlock()
	if p.fail != nil {
		return nil, p.fail
	}
	sealed := []byte(markingProtectorPrefix)
	for _, value := range plaintext {
		sealed = append(sealed, value^0x5a)
	}
	return sealed, nil
}

func (p *markingProtector) Open(_ context.Context, _, _ string, encoded []byte) ([]byte, error) {
	if !bytes.HasPrefix(encoded, []byte(markingProtectorPrefix)) {
		return nil, errors.New("not sealed by this protector")
	}
	opened := make([]byte, 0, len(encoded))
	for _, value := range encoded[len(markingProtectorPrefix):] {
		opened = append(opened, value^0x5a)
	}
	return opened, nil
}

// A pool batch's input is sealed, under the batch's id and as its input,
// before it is stored: no stored object holds the requests in the clear.
func TestAuctionCreateSealsTheInputBeforeStoringIt(t *testing.T) {
	t.Parallel()
	store := newRecordingObjectStore(nil)
	orders := &fakeAuctionOrders{
		registerFn: func(_ context.Context, req trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
			return goodAuctionRegisterResult(req.OrderID), nil
		},
	}
	svc := newTestAuctionService(t, store, orders, time.Now, nil)
	protector := &markingProtector{}
	svc.protector = protector

	batch, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
	if apiErr != nil || batch == nil {
		t.Fatalf("Create = (%#v, %#v), want a registered batch", batch, apiErr)
	}
	if len(protector.seals) != 1 || protector.seals[0] != batch.ID+"/input" {
		t.Fatalf("sealed %v, want only %q", protector.seals, batch.ID+"/input")
	}
	objects := store.snapshotObjects()
	sealedObjects := 0
	for name, data := range objects {
		for _, secret := range []string{"secret-prompt-alpha", "secret-prompt-beta", "secret-custom-0", "secret-custom-1"} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatalf("object %q holds %q in the clear", name, secret)
			}
		}
		if bytes.HasPrefix(data, []byte(markingProtectorPrefix)) {
			sealedObjects++
			opened, err := protector.Open(t.Context(), batch.ID, "input", data)
			if err != nil || !strings.Contains(string(opened), "secret-prompt-alpha") {
				t.Fatalf("control: the sealed object %q does not open to the requests (%v)", name, err)
			}
		}
	}
	if len(objects) != 2 || sealedObjects != 1 {
		t.Fatalf("%d object(s) stored of which %d sealed, want the job and the sealed input", len(objects), sealedObjects)
	}
}

// When sealing fails nothing is stored and nothing is registered.
func TestAuctionCreateStoresNothingWhenSealingFails(t *testing.T) {
	t.Parallel()
	store := newRecordingObjectStore(nil)
	orders := &fakeAuctionOrders{}
	svc := newTestAuctionService(t, store, orders, time.Now, nil)
	svc.protector = &markingProtector{fail: errors.New("key service unavailable")}

	batch, apiErr := svc.Create(t.Context(), "sk-tr-owner", validPoolCreateBody())
	if batch != nil || apiErr == nil || apiErr.Status != 503 || apiErr.Message != "batch storage encryption unavailable" {
		t.Fatalf("Create = (%#v, %#v), want the 503 for sealing", batch, apiErr)
	}
	if objects := store.snapshotObjects(); len(objects) != 0 {
		t.Fatalf("%d object(s) stored, want none: %v", len(objects), objectNames(objects))
	}
	if calls := orders.totalCalls(); calls != 0 {
		t.Fatalf("control-plane calls = %d, want 0", calls)
	}
}

// Client libraries send store and background as false. That is accepted;
// only a request for a stored or background response is refused.
func TestAuctionAcceptsStoreAndBackgroundWhenFalse(t *testing.T) {
	t.Parallel()
	body := []byte(`{"endpoint":"/v1/responses","model":"professional","pool":{"max_price":"85%","finish_within":"1h"},` +
		`"requests":[{"custom_id":"plain","body":{"input":"hi","store":false,"background":false}}]}`)
	if _, apiErr := parseCreate(body, true); apiErr != nil {
		t.Fatalf("parseCreate refused store and background set to false: %#v", apiErr)
	}
}
