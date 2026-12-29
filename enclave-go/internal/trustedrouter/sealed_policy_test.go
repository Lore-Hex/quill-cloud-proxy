package trustedrouter

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type sealedPolicyHeaders struct {
	path      string
	asyncMode string
}

const sealedPolicyReply = `{"data":{"authorization_id":"auth_1","workspace_id":"ws_1","api_key_hash":"key_1","model":"test/model","endpoint_id":"test/model@test/prepaid","provider":"test","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[],"settlement_mode":"async","settlement_ticket":"opaque","async_eligible":true}}`

// sealedPolicyGateway is a client that negotiates asynchronous settlement and
// a control plane that records the settlement mode of every request. The
// function it returns gives the one request sent since it was last called, and
// fails the test when there was none, or a second one it would have hidden.
func sealedPolicyGateway(t *testing.T) (*Client, func() sealedPolicyHeaders) {
	t.Helper()
	var mu sync.Mutex
	var sent []sealedPolicyHeaders
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent = append(sent, sealedPolicyHeaders{path: r.URL.Path, asyncMode: r.Header.Get(asyncSettlementHeader)})
		mu.Unlock()
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = io.WriteString(w, sealedPolicyReply)
		case "/internal/gateway/settle", "/internal/gateway/refund":
			var body struct {
				ID string `json:"authorization_id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
				return
			}
			outcome, amount := "settled", 9
			if r.URL.Path == refundPath {
				outcome, amount = "refunded", 0
			}
			if err := json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"settled": true, "authorization_id": body.ID, "disposition": "finalized", "finalization_outcome": outcome, "cost_microdollars": amount}}); err != nil {
				t.Error(err)
			}
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)
	c := New(server.URL, "internal-token", server.Client())
	c.asyncNegotiate = true
	c.asyncTicketKeys = map[string]asyncTicketKey{"kid": {}}
	return c, func() sealedPolicyHeaders {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(sent) != 1 {
			t.Fatalf("%d requests since the last check, want 1: %+v", len(sent), sent)
		}
		only := sent[0]
		sent = nil
		return only
	}
}

func assertNoSettlementPolicyHeaders(t *testing.T, label string, got sealedPolicyHeaders) {
	t.Helper()
	if got.asyncMode != "" {
		t.Errorf("%s (%s): %s = %q, want empty", label, got.path, asyncSettlementHeader, got.asyncMode)
	}
}

func assertSealedWithoutAsync(t *testing.T, label string, auth *Authorization, err error) {
	t.Helper()
	if err != nil || auth == nil {
		t.Fatalf("%s = (%v, %v), want auth", label, auth, err)
	}
	if !auth.sealed {
		t.Fatalf("%s: sealed = false, want true", label)
	}
	if auth.async != nil {
		t.Errorf("%s: async authorization bound, want nil", label)
	}
}

// TestSealedPolicyAuthorizeHeaders checks that marked chat and embeddings
// authorizations never ask for asynchronous settlement, while the same unmarked
// chat requests, and unmarked decide requests, do. A sealed item cannot use the
// decide route.
func TestSealedPolicyAuthorizeHeaders(t *testing.T) {
	const itemKey = "tr-batch:batch_policy:5"
	marked := WithSealedItem(context.Background(), "batch_policy", 5)
	c, last := sealedPolicyGateway(t)
	chat := &qtypes.OpenAIChatRequest{Model: "test/model", IdempotencyKey: itemKey, Provider: anyProvider()}
	embed := &qtypes.EmbeddingRequest{Model: "test/embed", IdempotencyKey: itemKey, Provider: anyProvider()}

	for _, tc := range []struct {
		name string
		mode string // of the unmarked request
		call func(context.Context) (*Authorization, error)
	}{
		{"chat.completions", "async-v1", func(ctx context.Context) (*Authorization, error) {
			return c.AuthorizeWithRoute(ctx, "bearer", chat, "chat.completions")
		}},
		{"responses", "async-v1", func(ctx context.Context) (*Authorization, error) {
			return c.AuthorizeWithRoute(ctx, "bearer", chat, "responses")
		}},
		{"messages", "async-v1", func(ctx context.Context) (*Authorization, error) {
			return c.AuthorizeWithRoute(ctx, "bearer", chat, "messages")
		}},
		{"embeddings", "", func(ctx context.Context) (*Authorization, error) {
			return c.AuthorizeEmbeddings(ctx, "bearer", embed, 8)
		}},
		{"decide", "async-v1", func(ctx context.Context) (*Authorization, error) {
			return c.AuthorizeEmbeddingsWithRoute(ctx, "bearer", embed, 8, "decide")
		}},
		{"decide sync", "", func(ctx context.Context) (*Authorization, error) {
			return c.AuthorizeEmbeddingsWithRouteSync(ctx, "bearer", embed, 8, "decide")
		}},
	} {
		if !strings.HasPrefix(tc.name, "decide") {
			auth, err := tc.call(marked)
			assertSealedWithoutAsync(t, "marked "+tc.name, auth, err)
			assertNoSettlementPolicyHeaders(t, "marked "+tc.name, last())
		}

		control, err := tc.call(context.Background())
		if err != nil || control == nil || control.sealed {
			t.Fatalf("unmarked %s = (%v, %v), want an ordinary auth", tc.name, control, err)
		}
		if got := last(); got.asyncMode != tc.mode {
			t.Errorf("unmarked %s: %s = %q, want %q", tc.name, asyncSettlementHeader, got.asyncMode, tc.mode)
		}
	}
}

// TestSealedPolicyStaleContextHeaders checks that a stale async mode already
// attached to a marked context is never sent on the wire, while unmarked
// requests continue honoring it.
func TestSealedPolicyStaleContextHeaders(t *testing.T) {
	const itemKey = "tr-batch:batch_stale:2"
	c, last := sealedPolicyGateway(t)

	for _, staleMode := range []string{"async-v1", "sync"} {
		markedStale := context.WithValue(WithSealedItem(context.Background(), "batch_stale", 2), asyncModeKey{}, staleMode)

		chatAuth, err := c.AuthorizeWithRoute(markedStale, "bearer", &qtypes.OpenAIChatRequest{
			Model:          "test/model",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, "chat.completions")
		assertSealedWithoutAsync(t, "marked stale chat authorize ("+staleMode+")", chatAuth, err)
		assertNoSettlementPolicyHeaders(t, "marked stale chat authorize ("+staleMode+")", last())

		embAuth, err := c.AuthorizeEmbeddings(markedStale, "bearer", &qtypes.EmbeddingRequest{
			Model:          "test/embed",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, 10)
		assertSealedWithoutAsync(t, "marked stale embeddings authorize ("+staleMode+")", embAuth, err)
		assertNoSettlementPolicyHeaders(t, "marked stale embeddings authorize ("+staleMode+")", last())

		if _, err := c.Settle(markedStale, chatAuth, Usage{
			RequestID:    "req_1",
			InputTokens:  10,
			OutputTokens: 5,
			RouteType:    "chat.completions",
		}); err != nil {
			t.Fatalf("markedStale(%s) Settle: %v", staleMode, err)
		}
		assertNoSettlementPolicyHeaders(t, "marked stale settle ("+staleMode+")", last())

		if _, err := c.RefundDetailed(markedStale, embAuth, 502, "provider_error", 0.25, nil); err != nil {
			t.Fatalf("markedStale(%s) RefundDetailed: %v", staleMode, err)
		}
		assertNoSettlementPolicyHeaders(t, "marked stale refund ("+staleMode+")", last())

		// Direct transport check across all 3 control-plane paths, and the same
		// posts unmarked: authorize and settle send the mode, refund never does.
		for _, path := range []string{"/internal/gateway/authorize", "/internal/gateway/settle", "/internal/gateway/refund"} {
			post := func(ctx context.Context) sealedPolicyHeaders {
				resp, _, err := c.postToControlPlane(ctx, path, []byte(`{}`), -1)
				if err != nil {
					t.Fatalf("postToControlPlane(%s, %s): %v", path, staleMode, err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				return last()
			}
			assertNoSettlementPolicyHeaders(t, "marked stale direct "+path+" ("+staleMode+")", post(markedStale))
			want := staleMode
			if path == refundPath {
				want = ""
			}
			if got := post(context.WithValue(context.Background(), asyncModeKey{}, staleMode)); got.asyncMode != want {
				t.Errorf("unmarked direct %s: %s = %q, want %q", path, asyncSettlementHeader, got.asyncMode, want)
			}
		}
	}
}

// TestSealedPolicyAuthorizationMarkWithoutContextMark checks that Settle and
// RefundDetailed detect sealed authorizations via sealedRequest(ctx, auth) even
// when the context is unmarked (e.g. a queued retry after the request context
// ends), suppressing a stale settlement mode.
func TestSealedPolicyAuthorizationMarkWithoutContextMark(t *testing.T) {
	const itemKey = "tr-batch:batch_auth_mark:9"
	c, last := sealedPolicyGateway(t)

	marked := WithSealedItem(context.Background(), "batch_auth_mark", 9)
	sealedChat, err := c.AuthorizeWithRoute(marked, "bearer", &qtypes.OpenAIChatRequest{
		Model:          "test/model",
		IdempotencyKey: itemKey,
		Provider:       anyProvider(),
	}, "chat.completions")
	assertSealedWithoutAsync(t, "marked AuthorizeWithRoute", sealedChat, err)
	assertNoSettlementPolicyHeaders(t, "marked AuthorizeWithRoute", last())
	sealedEmb, err := c.AuthorizeEmbeddings(marked, "bearer", &qtypes.EmbeddingRequest{
		Model:          "test/embed",
		IdempotencyKey: itemKey,
		Provider:       anyProvider(),
	}, 8)
	assertSealedWithoutAsync(t, "marked AuthorizeEmbeddings", sealedEmb, err)
	assertNoSettlementPolicyHeaders(t, "marked AuthorizeEmbeddings", last())

	unmarkedStale := context.WithValue(context.Background(), asyncModeKey{}, "sync")
	for _, tc := range []struct {
		name string
		auth *Authorization
	}{
		{"sealed chat auth", sealedChat},
		{"sealed chat CopyForRetry", sealedChat.CopyForRetry()},
		{"sealed embeddings auth", sealedEmb},
		{"sealed embeddings CopyForRetry", sealedEmb.CopyForRetry()},
	} {
		if _, err := c.Settle(unmarkedStale, tc.auth, Usage{
			RequestID:    "req_retry",
			InputTokens:  10,
			OutputTokens: 5,
			RouteType:    tc.auth.RouteType,
		}); err != nil {
			t.Fatalf("%s Settle: %v", tc.name, err)
		}
		assertNoSettlementPolicyHeaders(t, tc.name+" Settle", last())

		if _, err := c.RefundDetailed(unmarkedStale, tc.auth, 502, "provider_error", 0.25, nil); err != nil {
			t.Fatalf("%s RefundDetailed: %v", tc.name, err)
		}
		assertNoSettlementPolicyHeaders(t, tc.name+" RefundDetailed", last())
	}

	// Ordinary unmarked control: unmarked auth on the same context keeps
	// advertising the mode on Settle.
	if _, err := c.Settle(unmarkedStale, &Authorization{
		AuthorizationID: "auth_unmarked",
		Model:           "fixture",
		EndpointID:      "fixture@test/prepaid",
		RouteType:       "chat.completions",
	}, Usage{
		RequestID:    "req_control",
		InputTokens:  10,
		OutputTokens: 5,
		RouteType:    "chat.completions",
	}); err != nil {
		t.Fatalf("unmarked control Settle: %v", err)
	}
	if got := last(); got.asyncMode != "sync" {
		t.Fatalf("unmarked control Settle headers = %+v, want asyncMode=sync", got)
	}
}
