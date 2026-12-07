package batch

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// contextAwareStore refuses every operation whose context has ended, as a
// real object store does, and can end the request's context right after a
// chosen Put has been stored.
type contextAwareStore struct {
	*recordingObjectStore
	mu             sync.Mutex
	puts           int
	cancelAfterPut int // 1-based count of stored Puts after which cancel runs; 0 disables
	cancel         context.CancelFunc
}

func (s *contextAwareStore) Get(ctx context.Context, name string) (StoredObject, error) {
	if err := ctx.Err(); err != nil {
		return StoredObject{}, err
	}
	return s.recordingObjectStore.Get(ctx, name)
}

func (s *contextAwareStore) Put(ctx context.Context, name string, data []byte, cond PutCondition) (StoredObject, error) {
	if err := ctx.Err(); err != nil {
		return StoredObject{}, err
	}
	stored, err := s.recordingObjectStore.Put(ctx, name, data, cond)
	if err == nil {
		s.mu.Lock()
		s.puts++
		cancelNow := s.cancelAfterPut > 0 && s.puts == s.cancelAfterPut
		s.mu.Unlock()
		if cancelNow {
			s.cancel()
		}
	}
	return stored, err
}

func (s *contextAwareStore) Delete(ctx context.Context, name string, generation int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.recordingObjectStore.Delete(ctx, name, generation)
}

func (s *contextAwareStore) List(ctx context.Context, prefix string, limit int, pageToken string) ([]ObjectMeta, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	return s.recordingObjectStore.List(ctx, prefix, limit, pageToken)
}

// A caller that goes away while its pool batch is being created does not
// leave the batch's objects behind: what a refusal removes is removed apart
// from the request's context.
func TestAuctionCreateRemovesItsObjectsWhenTheRequestHasEnded(t *testing.T) {
	t.Parallel()

	t.Run("the request ends after the input is stored", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		store := &contextAwareStore{recordingObjectStore: newRecordingObjectStore(nil), cancelAfterPut: 1, cancel: cancel}
		orders := &fakeAuctionOrders{}
		svc := newTestAuctionService(t, store, orders, time.Now, nil)

		batch, apiErr := svc.Create(ctx, "sk-tr-owner", validPoolCreateBody())
		if batch != nil || apiErr == nil || apiErr.Status != 503 || apiErr.Code != "batch_unavailable" {
			t.Fatalf("Create = (%#v, %#v), want the 503 for storage", batch, apiErr)
		}
		if ctx.Err() == nil {
			t.Fatal("control: the request's context did not end")
		}
		if objects := store.snapshotObjects(); len(objects) != 0 {
			t.Fatalf("%d object(s) left behind: %v", len(objects), objectNames(objects))
		}
		if calls := orders.totalCalls(); calls != 0 {
			t.Fatalf("control-plane calls = %d, want 0: nothing was registered", calls)
		}
	})

	t.Run("the request ends as registration is refused", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		store := &contextAwareStore{recordingObjectStore: newRecordingObjectStore(nil)}
		orders := &fakeAuctionOrders{
			registerFn: func(context.Context, trustedrouter.AuctionOrderRegisterRequest) (*trustedrouter.AuctionOrderRegisterResult, error) {
				if stored := len(store.snapshotObjects()); stored != 2 {
					t.Errorf("control: %d object(s) stored at registration, want the input and the job", stored)
				}
				cancel()
				return nil, &trustedrouter.ControlPlaneError{StatusCode: 403, Type: "pool_workspace_disabled", Message: "pool disabled for workspace"}
			},
		}
		svc := newTestAuctionService(t, store, orders, time.Now, nil)

		batch, apiErr := svc.Create(ctx, "sk-tr-owner", validPoolCreateBody())
		if batch != nil || apiErr == nil || apiErr.Status != 403 || apiErr.Code != "pool_workspace_disabled" {
			t.Fatalf("Create = (%#v, %#v), want the 403 refusal", batch, apiErr)
		}
		if objects := store.snapshotObjects(); len(objects) != 0 {
			t.Fatalf("%d object(s) left behind: %v", len(objects), objectNames(objects))
		}
		if cancels := len(orders.cancelReqs); cancels != 0 {
			t.Fatalf("cancel calls = %d, want 0: the refusal was definite", cancels)
		}
	})
}

func objectNames(objects map[string][]byte) []string {
	names := make([]string, 0, len(objects))
	for name := range objects {
		names = append(names, name)
	}
	return names
}
