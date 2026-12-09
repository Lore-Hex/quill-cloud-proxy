package trustedrouter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type recordedAuctionHTTPRequest struct {
	method      string
	path        string
	contentType string
	tokenHeader string
	rawBody     []byte
}

func assertExactJSON(t *testing.T, gotRaw []byte, wantJSON string) {
	t.Helper()
	var got any
	if err := json.Unmarshal(gotRaw, &got); err != nil {
		t.Fatalf("unmarshal got JSON %q: %v", string(gotRaw), err)
	}
	var want any
	if err := json.Unmarshal([]byte(wantJSON), &want); err != nil {
		t.Fatalf("unmarshal want JSON %q: %v", wantJSON, err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("request JSON mismatch:\n got: %s\nwant: %s", string(gotRaw), wantJSON)
	}
}

func TestAuctionOrdersRoutesContracts(t *testing.T) {
	const token = "auction-internal-secret"

	// Capture the credential header name that Authorize sends so we verify the
	// auction routes carry the exact same credential header.
	var authHeaderName string
	authServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name, values := range r.Header {
			for _, v := range values {
				if v == token {
					authHeaderName = name
				}
			}
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"stop","type":"unauthorized"}}`))
	}))
	defer authServer.Close()
	authClient := New(authServer.URL, token, authServer.Client())
	_, _ = authClient.Authorize(context.Background(), "sk-tr-test", &qtypes.OpenAIChatRequest{Model: "test/model"})
	if authHeaderName == "" {
		t.Fatal("Authorize did not send the internal credential header")
	}
	if !strings.EqualFold(authHeaderName, internalTokenHeader) {
		t.Fatalf("Authorize header = %q, want %q", authHeaderName, internalTokenHeader)
	}

	type routeTest struct {
		name         string
		wantPath     string
		wantReqJSON  string
		responseJSON string
		call         func(c *Client) (any, error)
		wantResp     any
	}

	tests := []routeTest{
		{
			name:     "orders/register",
			wantPath: "/internal/gateway/auction/orders/register",
			wantReqJSON: `{
				"order_id":"pool_0123456789abcdef0123456789abcdef",
				"batch_id":"batch_pool_0123456789abcdef0123456789abcdef",
				"api_key_lookup_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"grade":"professional",
				"limit_bps":8500,
				"lifetime_seconds":14400,
				"on_deadline":"spot",
				"requests":[[120,4096],[340,512]]
			}`,
			responseJSON: `{"extra_top":1,"data":{"order_id":"pool_0123456789abcdef0123456789abcdef","status":"new","ceiling_price":4200,"hold_microdollars":987654,"expires_at":"2026-12-08T00:00:00Z","created":true,"workspace_id":"ws_123","unknown_field":"ignored"}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionOrderRegister(context.Background(), AuctionOrderRegisterRequest{
					OrderID:          "pool_0123456789abcdef0123456789abcdef",
					BatchID:          "batch_pool_0123456789abcdef0123456789abcdef",
					APIKeyLookupHash: strings.Repeat("a", 64),
					Grade:            "professional",
					LimitBPS:         8500,
					LifetimeSeconds:  14400,
					OnDeadline:       "spot",
					Requests:         []AuctionRequestBound{{120, 4096}, {340, 512}},
				})
			},
			wantResp: &AuctionOrderRegisterResult{
				OrderID:          "pool_0123456789abcdef0123456789abcdef",
				Status:           "new",
				CeilingPrice:     4200,
				HoldMicrodollars: 987654,
				ExpiresAt:        "2026-12-08T00:00:00Z",
				Created:          true,
				WorkspaceID:      "ws_123",
			},
		},
		{
			name:     "orders/register instant",
			wantPath: "/internal/gateway/auction/orders/register",
			wantReqJSON: `{
				"order_id":"pool_0123456789abcdef0123456789abcdef",
				"batch_id":"batch_pool_0123456789abcdef0123456789abcdef",
				"api_key_lookup_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"grade":"professional",
				"limit_bps":8500,
				"lifetime_seconds":60,
				"on_deadline":"spot",
				"instant":true,
				"requests":[[120,4096]]
			}`,
			responseJSON: `{"data":{"order_id":"pool_0123456789abcdef0123456789abcdef","status":"filled","ceiling_price":4200,"hold_microdollars":10000,"expires_at":"2026-12-08T00:01:00Z","created":true,"workspace_id":"ws_123"}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionOrderRegister(context.Background(), AuctionOrderRegisterRequest{
					OrderID:          "pool_0123456789abcdef0123456789abcdef",
					BatchID:          "batch_pool_0123456789abcdef0123456789abcdef",
					APIKeyLookupHash: strings.Repeat("a", 64),
					Grade:            "professional",
					LimitBPS:         8500,
					LifetimeSeconds:  60,
					OnDeadline:       "spot",
					Instant:          true,
					Requests:         []AuctionRequestBound{{120, 4096}},
				})
			},
			wantResp: &AuctionOrderRegisterResult{
				OrderID:          "pool_0123456789abcdef0123456789abcdef",
				Status:           "filled",
				CeilingPrice:     4200,
				HoldMicrodollars: 10000,
				ExpiresAt:        "2026-12-08T00:01:00Z",
				Created:          true,
				WorkspaceID:      "ws_123",
			},
		},
		{
			name:         "orders/cancel",
			wantPath:     "/internal/gateway/auction/orders/cancel",
			wantReqJSON:  `{"order_id":"pool_abc","api_key_lookup_hash":"bbbb"}`,
			responseJSON: `{"data":{"order_id":"pool_abc","status":"canceled","future_flag":true}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionOrderCancel(context.Background(), AuctionOrderCancelRequest{
					OrderID:          "pool_abc",
					APIKeyLookupHash: "bbbb",
				})
			},
			wantResp: &AuctionOrderCancelResult{
				OrderID: "pool_abc",
				Status:  "canceled",
			},
		},
		{
			name:         "orders/status",
			wantPath:     "/internal/gateway/auction/orders/status",
			wantReqJSON:  `{"order_id":"pool_abc","api_key_lookup_hash":"bbbb"}`,
			responseJSON: `{"data":{"order_id":"pool_abc","status":"partially_filled","quantity":10,"filled_quantity":4,"open_quantity":6,"hold_microdollars":50000,"charged_microdollars":12000,"expires_at":"2026-12-08T01:00:00Z","on_deadline":"spot","workspace_id":"ws_123","extra":99}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionOrderStatus(context.Background(), AuctionOrderStatusRequest{
					OrderID:          "pool_abc",
					APIKeyLookupHash: "bbbb",
				})
			},
			wantResp: &AuctionOrderStatusResult{
				OrderID:             "pool_abc",
				Status:              "partially_filled",
				Quantity:            10,
				FilledQuantity:      4,
				OpenQuantity:        6,
				HoldMicrodollars:    50000,
				ChargedMicrodollars: 12000,
				ExpiresAt:           "2026-12-08T01:00:00Z",
				OnDeadline:          "spot",
				WorkspaceID:         "ws_123",
			},
		},
		{
			name:         "orders/ready without after_order_id",
			wantPath:     "/internal/gateway/auction/orders/ready",
			wantReqJSON:  `{"limit":50}`,
			responseJSON: `{"data":{"orders":[{"order_id":"pool_1","batch_id":"batch_pool_1","grade":"efficient","offered_grants":2,"offered_quantity":20,"extra":"ok"}]}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionOrdersReady(context.Background(), AuctionOrdersReadyRequest{
					Limit: 50,
				})
			},
			wantResp: &AuctionOrdersReadyResult{
				Orders: []AuctionReadyOrder{
					{
						OrderID:         "pool_1",
						BatchID:         "batch_pool_1",
						Grade:           "efficient",
						OfferedGrants:   2,
						OfferedQuantity: 20,
					},
				},
			},
		},
		{
			name:         "orders/ready with after_order_id",
			wantPath:     "/internal/gateway/auction/orders/ready",
			wantReqJSON:  `{"limit":25,"after_order_id":"pool_0"}`,
			responseJSON: `{"data":{"orders":[]}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionOrdersReady(context.Background(), AuctionOrdersReadyRequest{
					Limit:        25,
					AfterOrderID: "pool_0",
				})
			},
			wantResp: &AuctionOrdersReadyResult{
				Orders: []AuctionReadyOrder{},
			},
		},
		{
			name:         "grants/claim",
			wantPath:     "/internal/gateway/auction/grants/claim",
			wantReqJSON:  `{"order_id":"pool_1","gateway_id":"gw-us-1","limit":10,"lease_seconds":120}`,
			responseJSON: `{"data":{"grants":[{"grant_id":"grant_1","order_id":"pool_1","quantity":5,"price":1500,"model":"deepseek/deepseek-v3.2","provider":"chutes","reveal_provider":true,"lease_expires_at":"2026-12-08T00:02:00Z","extra":1}]}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionGrantsClaim(context.Background(), AuctionGrantsClaimRequest{
					OrderID:      "pool_1",
					GatewayID:    "gw-us-1",
					Limit:        10,
					LeaseSeconds: 120,
				})
			},
			wantResp: &AuctionGrantsClaimResult{
				Grants: []AuctionClaimedGrant{
					{
						GrantID:        "grant_1",
						OrderID:        "pool_1",
						Quantity:       5,
						Price:          1500,
						Model:          "deepseek/deepseek-v3.2",
						Provider:       "chutes",
						RevealProvider: true,
						LeaseExpiresAt: "2026-12-08T00:02:00Z",
					},
				},
			},
		},
		{
			name:         "grants/claim with upstream_model",
			wantPath:     "/internal/gateway/auction/grants/claim",
			wantReqJSON:  `{"order_id":"pool_2","gateway_id":"gw-us-1","limit":10,"lease_seconds":120}`,
			responseJSON: `{"data":{"grants":[{"grant_id":"grant_2","order_id":"pool_2","quantity":3,"price":900,"model":"openai/gpt-4o","upstream_model":"gpt-4o-2026","provider":"openai","reveal_provider":false,"lease_expires_at":"2026-12-08T00:02:00Z"}]}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionGrantsClaim(context.Background(), AuctionGrantsClaimRequest{
					OrderID:      "pool_2",
					GatewayID:    "gw-us-1",
					Limit:        10,
					LeaseSeconds: 120,
				})
			},
			wantResp: &AuctionGrantsClaimResult{
				Grants: []AuctionClaimedGrant{
					{
						GrantID:        "grant_2",
						OrderID:        "pool_2",
						Quantity:       3,
						Price:          900,
						Model:          "openai/gpt-4o",
						UpstreamModel:  "gpt-4o-2026",
						Provider:       "openai",
						RevealProvider: false,
						LeaseExpiresAt: "2026-12-08T00:02:00Z",
					},
				},
			},
		},
		{
			name:         "grants/renew",
			wantPath:     "/internal/gateway/auction/grants/renew",
			wantReqJSON:  `{"grant_id":"grant_1","gateway_id":"gw-us-1","lease_seconds":90}`,
			responseJSON: `{"data":{"lease_expires_at":"2026-12-08T00:03:30Z","ignored":true}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionGrantRenew(context.Background(), AuctionGrantRenewRequest{
					GrantID:      "grant_1",
					GatewayID:    "gw-us-1",
					LeaseSeconds: 90,
				})
			},
			wantResp: &AuctionGrantRenewResult{
				LeaseExpiresAt: "2026-12-08T00:03:30Z",
			},
		},
		{
			name:         "grants/settle",
			wantPath:     "/internal/gateway/auction/grants/settle",
			wantReqJSON:  `{"grant_id":"grant_1","gateway_id":"gw-us-1","delivered_quantity":5,"input_tokens":1234,"output_tokens":567,"cached_tokens":89}`,
			responseJSON: `{"data":{"grant_id":"grant_1","status":"settled","charged_microdollars":7000,"provider_microdollars":6500,"fee_microdollars":500,"extra":"x"}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionGrantSettle(context.Background(), AuctionGrantSettleRequest{
					GrantID:           "grant_1",
					GatewayID:         "gw-us-1",
					DeliveredQuantity: 5,
					InputTokens:       1234,
					OutputTokens:      567,
					CachedTokens:      89,
				})
			},
			wantResp: &AuctionGrantSettleResult{
				GrantID:              "grant_1",
				Status:               "settled",
				ChargedMicrodollars:  7000,
				ProviderMicrodollars: 6500,
				FeeMicrodollars:      500,
			},
		},
		{
			name:         "grants/overload without detail",
			wantPath:     "/internal/gateway/auction/grants/overload",
			wantReqJSON:  `{"grant_id":"grant_1","gateway_id":"gw-us-1","status_code":429}`,
			responseJSON: `{"data":{"offer_paused":true,"extra":"ok"}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionGrantOverload(context.Background(), AuctionGrantOverloadRequest{
					GrantID:    "grant_1",
					GatewayID:  "gw-us-1",
					StatusCode: 429,
				})
			},
			wantResp: &AuctionGrantOverloadResult{OfferPaused: true},
		},
		{
			name:         "grants/overload with detail",
			wantPath:     "/internal/gateway/auction/grants/overload",
			wantReqJSON:  `{"grant_id":"grant_1","gateway_id":"gw-us-1","status_code":503,"detail":"upstream overloaded"}`,
			responseJSON: `{"data":{"offer_paused":false}}`,
			call: func(c *Client) (any, error) {
				return c.AuctionGrantOverload(context.Background(), AuctionGrantOverloadRequest{
					GrantID:    "grant_1",
					GatewayID:  "gw-us-1",
					StatusCode: 503,
					Detail:     "upstream overloaded",
				})
			},
			wantResp: &AuctionGrantOverloadResult{OfferPaused: false},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var gotReq recordedAuctionHTTPRequest
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read body: %v", err)
				}
				mu.Lock()
				gotReq = recordedAuctionHTTPRequest{
					method:      r.Method,
					path:        r.URL.Path,
					contentType: r.Header.Get("Content-Type"),
					tokenHeader: r.Header.Get(authHeaderName),
					rawBody:     body,
				}
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(tc.responseJSON))
			}))
			defer server.Close()

			client := New(server.URL, token, server.Client())
			got, err := tc.call(client)
			if err != nil {
				t.Fatalf("call error: %v", err)
			}
			mu.Lock()
			rec := gotReq
			mu.Unlock()
			if rec.method != http.MethodPost {
				t.Fatalf("method = %q, want POST", rec.method)
			}
			if rec.path != tc.wantPath {
				t.Fatalf("path = %q, want %q", rec.path, tc.wantPath)
			}
			if rec.contentType != "application/json" {
				t.Fatalf("Content-Type = %q, want application/json", rec.contentType)
			}
			if rec.tokenHeader != token {
				t.Fatalf("header %s = %q, want %q", authHeaderName, rec.tokenHeader, token)
			}
			assertExactJSON(t, rec.rawBody, tc.wantReqJSON)
			if !reflect.DeepEqual(got, tc.wantResp) {
				t.Fatalf("decoded answer = %#v, want %#v", got, tc.wantResp)
			}
		})

		t.Run(tc.name+" error", func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"error":{"type":"pool_invalid_limit","message":"limit out of range"}}`))
			}))
			defer server.Close()

			client := New(server.URL, token, server.Client())
			_, err := tc.call(client)
			var cpErr *ControlPlaneError
			if !errors.As(err, &cpErr) {
				t.Fatalf("err = %T (%v), want *ControlPlaneError", err, err)
			}
			if cpErr.StatusCode != http.StatusUnprocessableEntity ||
				cpErr.Type != "pool_invalid_limit" ||
				cpErr.Message != "limit out of range" ||
				cpErr.Path != tc.wantPath {
				t.Fatalf("ControlPlaneError = %#v", cpErr)
			}
		})
	}
}

func TestAuctionUnavailableTruthTable(t *testing.T) {
	// Test both constructed errors and live HTTP responses (specifically 404
	// with non-JSON body and 404 with a non-error JSON body such as FastAPI's
	// default {"detail":"Not Found"}).
	liveError := func(t *testing.T, status int, body string) error {
		t.Helper()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		defer server.Close()
		client := New(server.URL, "tok", server.Client())
		_, err := client.AuctionOrderStatus(context.Background(), AuctionOrderStatusRequest{
			OrderID:          "pool_1",
			APIKeyLookupHash: "hash",
		})
		if err == nil {
			t.Fatalf("expected error for status %d", status)
		}
		return err
	}

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "404 without type (JSON error object)",
			err:  liveError(t, http.StatusNotFound, `{"error":{"message":"not found","type":""}}`),
			want: true,
		},
		{
			name: "404 without type (non-error JSON body)",
			err:  liveError(t, http.StatusNotFound, `{"detail":"Not Found"}`),
			want: true,
		},
		{
			name: "404 with non-JSON body",
			err:  liveError(t, http.StatusNotFound, "404 page not found\n"),
			want: true,
		},
		{
			name: "404 with type",
			err:  liveError(t, http.StatusNotFound, `{"error":{"message":"unknown key","type":"invalid_api_key"}}`),
			want: false,
		},
		{
			name: "503 pool_unavailable",
			err:  liveError(t, http.StatusServiceUnavailable, `{"error":{"message":"Pool disabled","type":"pool_unavailable"}}`),
			want: true,
		},
		{
			name: "503 pool_index_unavailable",
			err:  liveError(t, http.StatusServiceUnavailable, `{"error":{"message":"Index stale","type":"pool_index_unavailable"}}`),
			want: false,
		},
		{
			name: "500 internal error",
			err:  liveError(t, http.StatusInternalServerError, `{"error":{"message":"boom","type":"internal_error"}}`),
			want: false,
		},
		{
			name: "transport error",
			err:  errors.New("dial tcp 127.0.0.1:1: connection refused"),
			want: true,
		},
		{
			name: "timeout error",
			err:  fmt.Errorf("wrapped: %w", context.DeadlineExceeded),
			want: true,
		},
		{
			name: "context.Canceled",
			err:  context.Canceled,
			want: false,
		},
		{
			name: "wrapped context.Canceled",
			err:  fmt.Errorf("wrapped: %w", context.Canceled),
			want: false,
		},
		{
			name: "nil",
			err:  nil,
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := AuctionUnavailable(tc.err); got != tc.want {
				t.Fatalf("AuctionUnavailable(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestAuctionOrdersRefuseGrantContextWithZeroRequests(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	ctx, _ := grantedContext(t, validTestAuctionGrant())

	calls := []struct {
		name string
		fn   func() error
	}{
		{"orders/register", func() error {
			_, err := client.AuctionOrderRegister(ctx, AuctionOrderRegisterRequest{
				OrderID:  "pool_1",
				Requests: []AuctionRequestBound{{10, 10}},
			})
			return err
		}},
		{"orders/cancel", func() error {
			_, err := client.AuctionOrderCancel(ctx, AuctionOrderCancelRequest{OrderID: "pool_1"})
			return err
		}},
		{"orders/status", func() error {
			_, err := client.AuctionOrderStatus(ctx, AuctionOrderStatusRequest{OrderID: "pool_1"})
			return err
		}},
		{"orders/ready", func() error {
			_, err := client.AuctionOrdersReady(ctx, AuctionOrdersReadyRequest{Limit: 10})
			return err
		}},
		{"grants/claim", func() error {
			_, err := client.AuctionGrantsClaim(ctx, AuctionGrantsClaimRequest{OrderID: "pool_1", GatewayID: "gw", Limit: 1, LeaseSeconds: 60})
			return err
		}},
		{"grants/renew", func() error {
			_, err := client.AuctionGrantRenew(ctx, AuctionGrantRenewRequest{GrantID: "g1", GatewayID: "gw", LeaseSeconds: 60})
			return err
		}},
		{"grants/settle", func() error {
			_, err := client.AuctionGrantSettle(ctx, AuctionGrantSettleRequest{GrantID: "g1", GatewayID: "gw"})
			return err
		}},
		{"grants/overload", func() error {
			_, err := client.AuctionGrantOverload(ctx, AuctionGrantOverloadRequest{GrantID: "g1", GatewayID: "gw", StatusCode: 429})
			return err
		}},
	}

	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			assertControlPlaneError(t, err, http.StatusServiceUnavailable, "pool_grant_control_plane_forbidden")
		})
	}
	cp.assertZeroCalls(t)
}

type auctionDeadlineInspectTransport struct {
	mu        sync.Mutex
	deadlines map[string]time.Duration
}

func (rt *auctionDeadlineInspectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	deadline, ok := req.Context().Deadline()
	if !ok {
		return nil, fmt.Errorf("missing deadline on %s", req.URL.Path)
	}
	rt.mu.Lock()
	if rt.deadlines == nil {
		rt.deadlines = map[string]time.Duration{}
	}
	rt.deadlines[req.URL.Path] = time.Until(deadline)
	rt.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"data":{}}`)),
	}, nil
}

func TestAuctionOrdersSetPerCallTimeout(t *testing.T) {
	rt := &auctionDeadlineInspectTransport{}
	client := New("http://127.0.0.1:1", "tok", &http.Client{Transport: rt})

	if _, err := client.AuctionOrderRegister(context.Background(), AuctionOrderRegisterRequest{
		Requests: []AuctionRequestBound{{10, 10}},
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	if _, err := client.AuctionOrderStatus(context.Background(), AuctionOrderStatusRequest{}); err != nil {
		t.Fatalf("status: %v", err)
	}
	if _, err := client.AuctionOrderCancel(context.Background(), AuctionOrderCancelRequest{}); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := client.AuctionOrdersReady(context.Background(), AuctionOrdersReadyRequest{Limit: 1}); err != nil {
		t.Fatalf("ready: %v", err)
	}
	if _, err := client.AuctionGrantsClaim(context.Background(), AuctionGrantsClaimRequest{Limit: 1, LeaseSeconds: 60}); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := client.AuctionGrantRenew(context.Background(), AuctionGrantRenewRequest{LeaseSeconds: 60}); err != nil {
		t.Fatalf("renew: %v", err)
	}
	if _, err := client.AuctionGrantSettle(context.Background(), AuctionGrantSettleRequest{}); err != nil {
		t.Fatalf("settle: %v", err)
	}
	if _, err := client.AuctionGrantOverload(context.Background(), AuctionGrantOverloadRequest{}); err != nil {
		t.Fatalf("overload: %v", err)
	}

	if len(rt.deadlines) != 8 {
		t.Fatalf("saw %d paths, want 8", len(rt.deadlines))
	}
	for path, remaining := range rt.deadlines {
		want := auctionCallTimeout
		if strings.HasSuffix(path, "/orders/register") {
			want = auctionRegisterTimeout
		}
		if remaining <= 0 || remaining > want+time.Second {
			t.Fatalf("%s deadline remaining = %v, want in (0, %v]", path, remaining, want)
		}
	}
}

func TestAuctionOrdersRejectsInvalidInputsAndMissingData(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)

	if _, err := client.AuctionOrderRegister(context.Background(), AuctionOrderRegisterRequest{}); err == nil {
		t.Fatal("expected error for empty register requests")
	}
	tooMany := AuctionOrderRegisterRequest{Requests: make([]AuctionRequestBound, auctionMaxRegisterRequests+1)}
	if _, err := client.AuctionOrderRegister(context.Background(), tooMany); err == nil || !strings.Contains(err.Error(), "requires 1 to") {
		t.Fatalf("register of one request too many: err = %v, want the count refused", err)
	}
	if _, err := client.AuctionOrdersReady(context.Background(), AuctionOrdersReadyRequest{Limit: 0}); err == nil {
		t.Fatal("expected error for ready limit 0")
	}
	if _, err := client.AuctionOrdersReady(context.Background(), AuctionOrdersReadyRequest{Limit: 501}); err == nil {
		t.Fatal("expected error for ready limit 501")
	}
	if _, err := client.AuctionGrantsClaim(context.Background(), AuctionGrantsClaimRequest{Limit: 0, LeaseSeconds: 60}); err == nil {
		t.Fatal("expected error for claim limit 0")
	}
	if _, err := client.AuctionGrantsClaim(context.Background(), AuctionGrantsClaimRequest{Limit: 101, LeaseSeconds: 60}); err == nil {
		t.Fatal("expected error for claim limit 101")
	}
	if _, err := client.AuctionGrantsClaim(context.Background(), AuctionGrantsClaimRequest{Limit: 1, LeaseSeconds: 0}); err == nil {
		t.Fatal("expected error for claim lease_seconds 0")
	}
	if _, err := client.AuctionGrantsClaim(context.Background(), AuctionGrantsClaimRequest{Limit: 1, LeaseSeconds: 3601}); err == nil {
		t.Fatal("expected error for claim lease_seconds 3601")
	}
	if _, err := client.AuctionGrantRenew(context.Background(), AuctionGrantRenewRequest{LeaseSeconds: 0}); err == nil {
		t.Fatal("expected error for renew lease_seconds 0")
	}
	if _, err := client.AuctionGrantOverload(context.Background(), AuctionGrantOverloadRequest{Detail: strings.Repeat("x", 201)}); err == nil {
		t.Fatal("expected error for overload detail > 200 chars")
	}
	cp.assertZeroCalls(t)

	// Missing "data" envelope must return an error rather than a zero struct.
	missingServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer missingServer.Close()
	missingClient := New(missingServer.URL, "tok", missingServer.Client())
	if _, err := missingClient.AuctionOrderCancel(context.Background(), AuctionOrderCancelRequest{OrderID: "pool_1"}); err == nil {
		t.Fatal("expected error when response omits data")
	}
	// Exactly 200 runes in detail is allowed.
	okServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{"offer_paused":true}}`))
	}))
	defer okServer.Close()
	okClient := New(okServer.URL, "tok", okServer.Client())
	if _, err := okClient.AuctionGrantOverload(context.Background(), AuctionGrantOverloadRequest{
		GrantID:    "g1",
		GatewayID:  "gw",
		StatusCode: 429,
		Detail:     strings.Repeat("x", 200),
	}); err != nil {
		t.Fatalf("200-char detail rejected: %v", err)
	}
}

func TestAuctionOrderRegisterInstantWireBytes(t *testing.T) {
	base := AuctionOrderRegisterRequest{
		OrderID:          "pool_0123456789abcdef0123456789abcdef",
		BatchID:          "batch_pool_0123456789abcdef0123456789abcdef",
		APIKeyLookupHash: strings.Repeat("a", 64),
		Grade:            "professional",
		LimitBPS:         8500,
		LifetimeSeconds:  14400,
		OnDeadline:       "spot",
		Requests:         []AuctionRequestBound{{120, 4096}},
	}
	nonInstantRaw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal non-instant: %v", err)
	}
	const wantNonInstant = `{"order_id":"pool_0123456789abcdef0123456789abcdef","batch_id":"batch_pool_0123456789abcdef0123456789abcdef","api_key_lookup_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","grade":"professional","limit_bps":8500,"lifetime_seconds":14400,"on_deadline":"spot","requests":[[120,4096]]}`
	if string(nonInstantRaw) != wantNonInstant {
		t.Fatalf("non-instant wire JSON changed:\n got: %s\nwant: %s", nonInstantRaw, wantNonInstant)
	}
	if strings.Contains(string(nonInstantRaw), `"instant"`) {
		t.Fatalf("non-instant wire JSON unexpectedly carries instant key: %s", nonInstantRaw)
	}

	instantReq := base
	instantReq.LifetimeSeconds = 60
	instantReq.Instant = true
	instantRaw, err := json.Marshal(instantReq)
	if err != nil {
		t.Fatalf("marshal instant: %v", err)
	}
	const wantInstant = `{"order_id":"pool_0123456789abcdef0123456789abcdef","batch_id":"batch_pool_0123456789abcdef0123456789abcdef","api_key_lookup_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","grade":"professional","limit_bps":8500,"lifetime_seconds":60,"on_deadline":"spot","instant":true,"requests":[[120,4096]]}`
	if string(instantRaw) != wantInstant {
		t.Fatalf("instant wire JSON mismatch:\n got: %s\nwant: %s", instantRaw, wantInstant)
	}
}
