package trustedrouter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestGrowthDeliveryRequires204AndRejectsRedirect(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1); w.WriteHeader(204) }))
	defer target.Close()
	for _, status := range []int{204, 200, 302, 307, 401, 503} {
		from := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/internal/gateway/growth-attempts" || r.Method != "POST" || r.Header.Get(internalTokenHeader) != "test-gateway" {
				t.Error("wrong destination or auth")
			}
			w.Header().Set("Location", target.URL)
			w.WriteHeader(status)
		}))
		c := New(from.URL, "test-gateway", from.Client())
		err := c.DeliverGrowthAttempts(context.Background(), nil, &GrowthDelivery{Source: "fixture"})
		from.Close()
		if (err == nil) != (status == 204) {
			t.Fatalf("incorrect acknowledgement for %d", status)
		}
	}
	if redirected.Load() != 0 {
		t.Fatal("followed credential-bearing redirect")
	}
}
