package batch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/maple"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestStorageRedirectRefusal(t *testing.T) {
	for _, status := range []int{307, 308} {
		for _, permission := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/permission=%t", status, permission), func(t *testing.T) {
				f := newStorageFixture(t, false)
				calls := 0
				client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					if permission {
						f.clocks.advanceRunning(heldPermissionFor)
					} else {
						f.clocks.advanceRunning(heldClearFor)
					}
					return &http.Response{StatusCode: status, Header: http.Header{"Location": {"/next"}}, Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
				})}
				want := errHeldNotClear
				if permission {
					want = errHeldKeyUnavailable
				}
				f.service.executor = storageExecutor{&fakeOrdinaryExecutor{fn: func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
					req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.invalid/start", strings.NewReader("payload"))
					response, err := sendcheck.Do(client, req)
					if response != nil {
						_ = response.Body.Close()
					}
					if !errors.Is(err, want) {
						t.Fatalf("send error=%v", err)
					}
					f.service.storage.marks.writeAll(t.Context())
					return 500, "", nil, errors.New("translated provider error")
				}}}
				claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
				if err != nil || !ok {
					t.Fatal("claim failed")
				}
				if err = f.service.process(t.Context(), claimed, generation); !errors.Is(err, want) {
					t.Fatalf("process=%v", err)
				}
				if calls != 1 {
					t.Fatalf("outbound attempts=%d", calls)
				}
				if _, err = f.store.Get(t.Context(), itemResultName(f.id, 0)); !errors.Is(err, ErrNotFound) {
					t.Fatal("refusal stored an item")
				}
			})
		}
	}
}

func TestStorageHelperRefusalIsRetryable(t *testing.T) {
	for _, route := range []string{"maple", "privatemode"} {
		t.Run(route, func(t *testing.T) {
			f := newStorageFixture(t, false)
			f.service.executor = storageExecutor{&fakeOrdinaryExecutor{fn: func(ctx context.Context, _, _ string, _ []byte, _ string) (int, string, []byte, error) {
				var err error
				if route == "maple" {
					_, _, err = maple.Start(ctx, "", "", nil)
				} else {
					err = sendcheck.RefuseHelper(ctx)
				}
				if !errors.Is(err, sendcheck.ErrHelperUnavailable) {
					t.Fatalf("route error=%v", err)
				}
				// Translation must not turn a route refusal into a stored item error.
				return 500, "", nil, errors.New("translated helper error")
			}}}
			claimed, generation, ok, err := f.service.claim(t.Context(), f.name)
			if err != nil || !ok {
				t.Fatal("claim failed")
			}
			err = f.service.process(t.Context(), claimed, generation)
			if !errors.Is(err, sendcheck.ErrHelperUnavailable) {
				t.Fatalf("process=%v", err)
			}
			apiErr := storageAPIError(err)
			if apiErr.Status != 503 {
				t.Fatalf("not retryable: %+v", apiErr)
			}
			if _, err = f.store.Get(t.Context(), itemResultName(f.id, 0)); !errors.Is(err, ErrNotFound) {
				t.Fatal("helper refusal stored an item")
			}
			if _, err = f.load(t); err != nil {
				t.Fatal("fresh operation cannot read the job")
			}
		})
	}
}
