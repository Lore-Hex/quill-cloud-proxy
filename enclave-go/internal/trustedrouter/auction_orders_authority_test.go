package trustedrouter

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// auctionRouteCalls lists one valid call of each of the eight Pool routes.
func auctionRouteCalls(client *Client) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"orders/register": func(ctx context.Context) error {
			_, err := client.AuctionOrderRegister(ctx, AuctionOrderRegisterRequest{
				OrderID: "pool_0123456789abcdef0123456789abcdef", BatchID: "batch_pool_0123456789abcdef0123456789abcdef",
				Grade: "professional", LimitBPS: 8500, LifetimeSeconds: 3600, OnDeadline: "spot",
				Requests: []AuctionRequestBound{{10, 20}},
			})
			return err
		},
		"orders/cancel": func(ctx context.Context) error {
			_, err := client.AuctionOrderCancel(ctx, AuctionOrderCancelRequest{OrderID: "pool_0123456789abcdef0123456789abcdef"})
			return err
		},
		"orders/status": func(ctx context.Context) error {
			_, err := client.AuctionOrderStatus(ctx, AuctionOrderStatusRequest{OrderID: "pool_0123456789abcdef0123456789abcdef"})
			return err
		},
		"orders/ready": func(ctx context.Context) error {
			_, err := client.AuctionOrdersReady(ctx, AuctionOrdersReadyRequest{Limit: 500})
			return err
		},
		"grants/claim": func(ctx context.Context) error {
			_, err := client.AuctionGrantsClaim(ctx, AuctionGrantsClaimRequest{
				OrderID: "pool_0123456789abcdef0123456789abcdef", GatewayID: "pool:batch", Limit: 100, LeaseSeconds: 600,
			})
			return err
		},
		"grants/renew": func(ctx context.Context) error {
			_, err := client.AuctionGrantRenew(ctx, AuctionGrantRenewRequest{GrantID: "grant_1", GatewayID: "pool:batch", LeaseSeconds: 600})
			return err
		},
		"grants/settle": func(ctx context.Context) error {
			_, err := client.AuctionGrantSettle(ctx, AuctionGrantSettleRequest{GrantID: "grant_1", GatewayID: "pool:batch"})
			return err
		},
		"grants/overload": func(ctx context.Context) error {
			_, err := client.AuctionGrantOverload(ctx, AuctionGrantOverloadRequest{GrantID: "grant_1", GatewayID: "pool:batch", StatusCode: 529})
			return err
		},
	}
}

// Every Pool route is called on the first configured endpoint, the billing
// authority, once, and never on a fallback endpoint: orders and grants live
// in the authority's database, and a worker that asks once a minute must not
// make the transport fail over, and write its failover lines, once a minute.
func TestAuctionRoutesAreCalledOnTheBillingAuthorityOnly(t *testing.T) {
	var fallbackCalls atomic.Int32
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fallbackCalls.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer fallback.Close()

	t.Run("a live authority receives each route", func(t *testing.T) {
		var authorityCalls atomic.Int32
		paths := make(chan string, 8)
		authority := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authorityCalls.Add(1)
			paths <- r.URL.Path
			w.WriteHeader(http.StatusNotFound)
		}))
		defer authority.Close()
		client := New(authority.URL+","+fallback.URL, "tok", authority.Client())
		before := fallbackCalls.Load()
		for route, call := range auctionRouteCalls(client) {
			err := call(t.Context())
			var cpErr *ControlPlaneError
			if !errors.As(err, &cpErr) || cpErr.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: err = %v, want the authority's 404", route, err)
			}
			if got := <-paths; got != auctionRoutePrefix+route {
				t.Fatalf("%s was sent to %q", route, got)
			}
		}
		if authorityCalls.Load() != 8 || fallbackCalls.Load() != before {
			t.Fatalf("authority calls = %d, fallback calls = %d, want 8 and none", authorityCalls.Load(), fallbackCalls.Load()-before)
		}
	})

	t.Run("an authority that cannot be dialled is not replaced by the fallback", func(t *testing.T) {
		// A dial failure is the only failure that moves an ordinary call to
		// the next endpoint. The transport here reports one for the
		// authority's host, in the form the client's own dialer reports it,
		// and reaches the fallback as usual: the same in every build, where
		// the default transport differs by cloud.
		// A loopback address passes the client's check of its endpoints;
		// nothing listens there and nothing is dialled, the transport
		// answers for it.
		const deadHost = "127.0.0.1:18081"
		plain := fallback.Client().Transport
		client := New("http://"+deadHost+","+fallback.URL, "tok", &http.Client{
			Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				if request.URL.Host == deadHost {
					return nil, &dialFailure{err: errors.New("authority unavailable")}
				}
				return plain.RoundTrip(request)
			}),
		})

		// Control: an ordinary call on the same client does fail over, so the
		// fallback is reachable and the first endpoint is really undialable.
		before := fallbackCalls.Load()
		if err := client.postJSON(t.Context(), "/internal/gateway/control", map[string]string{}, nil); err == nil {
			t.Fatal("control: the fallback's 404 was not reported")
		}
		if fallbackCalls.Load() != before+1 {
			t.Fatalf("control: the ordinary call reached the fallback %d times, want once", fallbackCalls.Load()-before)
		}

		before = fallbackCalls.Load()
		for route, call := range auctionRouteCalls(client) {
			err := call(t.Context())
			if err == nil {
				t.Fatalf("%s: no error from an undialable authority", route)
			}
			var cpErr *ControlPlaneError
			if errors.As(err, &cpErr) {
				t.Fatalf("%s: err = %v, a control-plane answer although the authority was never reached", route, err)
			}
			if !AuctionUnavailable(err) {
				t.Fatalf("%s: err = %v is not read as Pool being unavailable", route, err)
			}
		}
		if got := fallbackCalls.Load() - before; got != 0 {
			t.Fatalf("Pool calls reached the fallback endpoint %d times, want none", got)
		}
	})
}
