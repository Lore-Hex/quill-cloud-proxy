package trustedrouter

import (
	"context"
	"encoding/base64"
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
	path         string
	asyncMode    string
	shadowPolicy string
	shadowData   string
}

func assertNoSettlementPolicyHeaders(t *testing.T, label string, got sealedPolicyHeaders) {
	t.Helper()
	if got.asyncMode != "" {
		t.Errorf("%s (%s): %s = %q, want empty", label, got.path, asyncSettlementHeader, got.asyncMode)
	}
	if got.shadowPolicy != "" {
		t.Errorf("%s (%s): %s = %q, want empty", label, got.path, shadowPolicyHeader, got.shadowPolicy)
	}
	if got.shadowData != "" {
		t.Errorf("%s (%s): %s = %q, want empty", label, got.path, shadowSettlementHeader, got.shadowData)
	}
}

func assertNoShadowMetadataCaptured(t *testing.T, label string, auth *Authorization) {
	t.Helper()
	if len(auth.BillingShadowPolicy) != 0 {
		t.Errorf("%s: BillingShadowPolicy captured (%s), want empty", label, auth.BillingShadowPolicy)
	}
	if len(auth.BillingShadowExclusion) != 0 {
		t.Errorf("%s: BillingShadowExclusion captured (%s), want empty", label, auth.BillingShadowExclusion)
	}
	if auth.shadowBindingPresent {
		t.Errorf("%s: shadowBindingPresent = true, want false", label)
	}
	if auth.shadowSettlement != nil {
		t.Errorf("%s: shadowSettlement retained, want nil", label)
	}
	if auth.async != nil {
		t.Errorf("%s: async authorization bound, want nil", label)
	}
}

func sealedPolicyV2Reply(t *testing.T, route string) []byte {
	t.Helper()
	a := v2Authorization(t, shadowV2Variants(t, "authorize_excluded")[0])
	proof := v2String(t, a.BillingShadowExclusion)
	parts := strings.Split(proof, ".")
	if len(parts) < 2 {
		t.Fatalf("unexpected shadow exclusion proof format")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode exclusion claims: %v", err)
	}
	claims := v2Object(t, raw)
	claims["requested_route"], _ = json.Marshal(route)
	raw, _ = canonicalShadow(claims)
	parts[1] = base64.RawURLEncoding.EncodeToString(raw)
	a.BillingShadowExclusion, _ = json.Marshal(strings.Join(parts, "."))
	reply, err := json.Marshal(map[string]any{"data": v2WireAuthorization(a)})
	if err != nil {
		t.Fatalf("marshal v2 authorize reply: %v", err)
	}
	return reply
}

// TestSealedPolicyAuthorizeHeadersAndShadowCapture checks that marked chat and
// embeddings authorizations never advertise async settlement, shadow policy, or
// shadow data headers and never capture shadow metadata, while ordinary
// unmarked controls keep advertising headers and capturing shadow metadata.
func TestSealedPolicyAuthorizeHeadersAndShadowCapture(t *testing.T) {
	const (
		batchID = "batch_policy"
		index   = int64(5)
		itemKey = "tr-batch:batch_policy:5"
	)

	old := ShadowBuildRevision
	ShadowBuildRevision = strings.Repeat("a", 40)
	t.Cleanup(func() { ShadowBuildRevision = old })

	marked := WithSealedItem(context.Background(), batchID, index)

	t.Run("chat marked and ordinary control with shadow enabled", func(t *testing.T) {
		var mu sync.Mutex
		var seen []sealedPolicyHeaders
		var reply []byte
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = append(seen, sealedPolicyHeaders{
				path:         r.URL.Path,
				asyncMode:    r.Header.Get(asyncSettlementHeader),
				shadowPolicy: r.Header.Get(shadowPolicyHeader),
				shadowData:   r.Header.Get(shadowSettlementHeader),
			})
			body := reply
			mu.Unlock()
			_, _ = w.Write(body)
		}))
		defer server.Close()

		c := New(server.URL, "internal-token", server.Client())
		c.asyncShadow = true
		c.asyncNegotiate = false
		c.asyncTicketKeys = nil

		for _, route := range []string{"chat.completions", "responses", "messages"} {
			mu.Lock()
			reply = sealedPolicyV2Reply(t, route)
			before := len(seen)
			mu.Unlock()

			auth, err := c.AuthorizeWithRoute(marked, "bearer", &qtypes.OpenAIChatRequest{
				Model:          "fixture",
				IdempotencyKey: itemKey,
				Provider:       anyProvider(),
			}, route)
			if err != nil || auth == nil {
				t.Fatalf("marked AuthorizeWithRoute(%q) = (%v, %v), want auth", route, auth, err)
			}
			if !auth.sealed {
				t.Fatalf("marked AuthorizeWithRoute(%q): sealed = false, want true", route)
			}
			assertNoShadowMetadataCaptured(t, "marked chat "+route, auth)

			mu.Lock()
			got := seen[before]
			mu.Unlock()
			assertNoSettlementPolicyHeaders(t, "marked chat "+route, got)
		}

		// Ordinary unmarked control: advertises shadow policy and async mode,
		// and captures shadow metadata from the authorize response.
		mu.Lock()
		reply = sealedPolicyV2Reply(t, "chat.completions")
		before := len(seen)
		mu.Unlock()

		control, err := c.AuthorizeWithRoute(context.Background(), "bearer", &qtypes.OpenAIChatRequest{
			Model:          "fixture",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, "chat.completions")
		if err != nil || control == nil {
			t.Fatalf("unmarked control AuthorizeWithRoute = (%v, %v), want auth", control, err)
		}
		if control.sealed {
			t.Fatal("unmarked control AuthorizeWithRoute: sealed = true, want false")
		}
		if len(control.BillingShadowExclusion) == 0 {
			t.Fatal("unmarked chat control did not capture BillingShadowExclusion")
		}
		mu.Lock()
		gotControl := seen[before]
		mu.Unlock()
		if gotControl.shadowPolicy != shadowPolicyV2 {
			t.Fatalf("unmarked chat control %s = %q, want %q", shadowPolicyHeader, gotControl.shadowPolicy, shadowPolicyV2)
		}
		if gotControl.asyncMode != "async-v1" {
			t.Fatalf("unmarked chat control %s = %q, want %q", asyncSettlementHeader, gotControl.asyncMode, "async-v1")
		}
		if gotControl.shadowData != "" {
			t.Fatalf("unmarked chat control %s = %q, want empty", shadowSettlementHeader, gotControl.shadowData)
		}
	})

	t.Run("embeddings marked and ordinary control with shadow enabled", func(t *testing.T) {
		reply := sealedPolicyV2Reply(t, "embeddings")
		var mu sync.Mutex
		var seen []sealedPolicyHeaders
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = append(seen, sealedPolicyHeaders{
				path:         r.URL.Path,
				asyncMode:    r.Header.Get(asyncSettlementHeader),
				shadowPolicy: r.Header.Get(shadowPolicyHeader),
				shadowData:   r.Header.Get(shadowSettlementHeader),
			})
			mu.Unlock()
			_, _ = w.Write(reply)
		}))
		defer server.Close()

		c := New(server.URL, "internal-token", server.Client())
		c.asyncShadow = true
		c.asyncNegotiate = false
		c.asyncTicketKeys = nil

		embReq := &qtypes.EmbeddingRequest{Model: "fixture", IdempotencyKey: itemKey, Provider: anyProvider()}
		for _, tc := range []struct {
			name string
			fn   func() (*Authorization, error)
		}{
			{"AuthorizeEmbeddings", func() (*Authorization, error) {
				return c.AuthorizeEmbeddings(marked, "bearer", embReq, 8)
			}},
			{"AuthorizeEmbeddingsWithRoute", func() (*Authorization, error) {
				return c.AuthorizeEmbeddingsWithRoute(marked, "bearer", embReq, 8, "embeddings")
			}},
			{"AuthorizeEmbeddingsWithRouteSync", func() (*Authorization, error) {
				return c.AuthorizeEmbeddingsWithRouteSync(marked, "bearer", embReq, 8, "embeddings")
			}},
		} {
			mu.Lock()
			before := len(seen)
			mu.Unlock()

			auth, err := tc.fn()
			if err != nil || auth == nil {
				t.Fatalf("marked %s = (%v, %v), want auth", tc.name, auth, err)
			}
			if !auth.sealed {
				t.Fatalf("marked %s: sealed = false, want true", tc.name)
			}
			assertNoShadowMetadataCaptured(t, "marked "+tc.name, auth)

			mu.Lock()
			got := seen[before]
			mu.Unlock()
			assertNoSettlementPolicyHeaders(t, "marked "+tc.name, got)
		}

		// Ordinary unmarked embeddings control: advertises shadow policy and
		// captures shadow metadata.
		mu.Lock()
		before := len(seen)
		mu.Unlock()

		control, err := c.AuthorizeEmbeddings(context.Background(), "bearer", embReq, 8)
		if err != nil || control == nil {
			t.Fatalf("unmarked control AuthorizeEmbeddings = (%v, %v), want auth", control, err)
		}
		if control.sealed {
			t.Fatal("unmarked control AuthorizeEmbeddings: sealed = true, want false")
		}
		if len(control.BillingShadowExclusion) == 0 {
			t.Fatal("unmarked embeddings control did not capture BillingShadowExclusion")
		}
		if control.shadowSettlement == nil {
			t.Fatal("unmarked embeddings control did not retain shadowSettlement")
		}
		mu.Lock()
		gotControl := seen[before]
		mu.Unlock()
		if gotControl.shadowPolicy != shadowPolicyV2 {
			t.Fatalf("unmarked embeddings control %s = %q, want %q", shadowPolicyHeader, gotControl.shadowPolicy, shadowPolicyV2)
		}
		if gotControl.asyncMode != "" {
			t.Fatalf("unmarked embeddings control %s = %q, want empty", asyncSettlementHeader, gotControl.asyncMode)
		}
		if gotControl.shadowData != "" {
			t.Fatalf("unmarked embeddings control %s = %q, want empty", shadowSettlementHeader, gotControl.shadowData)
		}
	})

	t.Run("async negotiate without shadow on chat and decide controls", func(t *testing.T) {
		var mu sync.Mutex
		var seen []sealedPolicyHeaders
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = append(seen, sealedPolicyHeaders{
				path:         r.URL.Path,
				asyncMode:    r.Header.Get(asyncSettlementHeader),
				shadowPolicy: r.Header.Get(shadowPolicyHeader),
				shadowData:   r.Header.Get(shadowSettlementHeader),
			})
			mu.Unlock()
			_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_1","workspace_id":"ws_1","api_key_hash":"key_1","model":"test/model","endpoint_id":"test/model@test/prepaid","provider":"test","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		}))
		defer server.Close()

		var zeroTicketKey asyncTicketKey
		c := New(server.URL, "internal-token", server.Client())
		c.asyncShadow = false
		c.asyncNegotiate = true
		c.asyncTicketKeys = map[string]asyncTicketKey{"kid": zeroTicketKey}

		if _, err := c.AuthorizeWithRoute(marked, "bearer", &qtypes.OpenAIChatRequest{
			Model:          "test/model",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, "chat.completions"); err != nil {
			t.Fatalf("marked AuthorizeWithRoute: %v", err)
		}
		if _, err := c.AuthorizeWithRoute(context.Background(), "bearer", &qtypes.OpenAIChatRequest{
			Model:          "test/model",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, "chat.completions"); err != nil {
			t.Fatalf("unmarked control AuthorizeWithRoute: %v", err)
		}
		if _, err := c.AuthorizeEmbeddingsWithRoute(context.Background(), "bearer", &qtypes.EmbeddingRequest{
			Model:          "test/embed",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, 8, "decide"); err != nil {
			t.Fatalf("unmarked control AuthorizeEmbeddingsWithRoute(decide): %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if len(seen) != 3 {
			t.Fatalf("saw %d requests, want 3", len(seen))
		}
		assertNoSettlementPolicyHeaders(t, "marked chat negotiate", seen[0])
		if seen[1].asyncMode != "async-v1" || seen[1].shadowPolicy != "" || seen[1].shadowData != "" {
			t.Fatalf("unmarked chat negotiate headers = %+v, want async-v1 only", seen[1])
		}
		if seen[2].asyncMode != "async-v1" || seen[2].shadowPolicy != "" || seen[2].shadowData != "" {
			t.Fatalf("unmarked decide negotiate headers = %+v, want async-v1 only", seen[2])
		}
	})
}

// TestSealedPolicyStaleContextHeadersAndCapture checks that stale async mode,
// shadow settlement data, and shadow capture values already attached to a
// marked context are never sent on the wire and never capture response bytes,
// while unmarked requests continue honoring them.
func TestSealedPolicyStaleContextHeadersAndCapture(t *testing.T) {
	const (
		batchID = "batch_stale"
		index   = int64(2)
		itemKey = "tr-batch:batch_stale:2"
	)

	old := ShadowBuildRevision
	ShadowBuildRevision = strings.Repeat("a", 40)
	t.Cleanup(func() { ShadowBuildRevision = old })

	chatReply := sealedPolicyV2Reply(t, "chat.completions")
	embReply := sealedPolicyV2Reply(t, "embeddings")

	var mu sync.Mutex
	var last sealedPolicyHeaders
	var nextAuthReply []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		last = sealedPolicyHeaders{
			path:         r.URL.Path,
			asyncMode:    r.Header.Get(asyncSettlementHeader),
			shadowPolicy: r.Header.Get(shadowPolicyHeader),
			shadowData:   r.Header.Get(shadowSettlementHeader),
		}
		authReply := nextAuthReply
		mu.Unlock()
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = w.Write(authReply)
		case "/internal/gateway/settle":
			_, _ = io.WriteString(w, `{"data":{"settled":true,"generation_id":"gen_1","cost_microdollars":9,"model":"fixture","provider":"test","region":"us-central1"}}`)
		case "/internal/gateway/refund":
			_, _ = io.WriteString(w, `{"data":{"settled":false}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()

	c := New(server.URL, "internal-token", server.Client())
	c.asyncShadow = true
	c.asyncNegotiate = false
	c.asyncTicketKeys = nil

	for _, staleMode := range []string{"async-v1", "sync"} {
		staleCapture := &shadowCapture{}
		markedStale := WithSealedItem(context.Background(), batchID, index)
		markedStale = context.WithValue(markedStale, asyncModeKey{}, staleMode)
		markedStale = context.WithValue(markedStale, shadowHeaderKey{}, "v2.stale-shadow-header")
		markedStale = context.WithValue(markedStale, shadowCaptureKey{}, staleCapture)

		// Marked chat authorize with stale context values.
		mu.Lock()
		nextAuthReply = chatReply
		mu.Unlock()
		chatAuth, err := c.AuthorizeWithRoute(markedStale, "bearer", &qtypes.OpenAIChatRequest{
			Model:          "fixture",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, "chat.completions")
		if err != nil || chatAuth == nil {
			t.Fatalf("markedStale(%s) chat authorize = (%v, %v)", staleMode, chatAuth, err)
		}
		mu.Lock()
		got := last
		mu.Unlock()
		assertNoSettlementPolicyHeaders(t, "marked stale chat authorize ("+staleMode+")", got)
		assertNoShadowMetadataCaptured(t, "marked stale chat authorize ("+staleMode+")", chatAuth)
		var chatProbe Authorization
		staleCapture.finish(&chatProbe)
		assertNoShadowMetadataCaptured(t, "stale capture after chat ("+staleMode+")", &chatProbe)

		// Marked embeddings authorize with stale context values.
		staleEmbCapture := &shadowCapture{}
		markedEmbStale := context.WithValue(markedStale, shadowCaptureKey{}, staleEmbCapture)
		mu.Lock()
		nextAuthReply = embReply
		mu.Unlock()
		embAuth, err := c.AuthorizeEmbeddings(markedEmbStale, "bearer", &qtypes.EmbeddingRequest{
			Model:          "fixture",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, 10)
		if err != nil || embAuth == nil {
			t.Fatalf("markedStale(%s) embeddings authorize = (%v, %v)", staleMode, embAuth, err)
		}
		mu.Lock()
		got = last
		mu.Unlock()
		assertNoSettlementPolicyHeaders(t, "marked stale embeddings authorize ("+staleMode+")", got)
		assertNoShadowMetadataCaptured(t, "marked stale embeddings authorize ("+staleMode+")", embAuth)
		var embProbe Authorization
		staleEmbCapture.finish(&embProbe)
		assertNoShadowMetadataCaptured(t, "stale capture after embeddings ("+staleMode+")", &embProbe)

		// Marked settle with stale context values.
		if _, err := c.Settle(markedStale, chatAuth, Usage{
			RequestID:    "req_1",
			InputTokens:  10,
			OutputTokens: 5,
			RouteType:    "chat.completions",
		}); err != nil {
			t.Fatalf("markedStale(%s) Settle: %v", staleMode, err)
		}
		mu.Lock()
		got = last
		mu.Unlock()
		assertNoSettlementPolicyHeaders(t, "marked stale settle ("+staleMode+")", got)

		// Marked refund with stale context values.
		if _, err := c.RefundDetailed(markedStale, embAuth, 502, "provider_error", 0.25, nil); err != nil {
			t.Fatalf("markedStale(%s) RefundDetailed: %v", staleMode, err)
		}
		mu.Lock()
		got = last
		mu.Unlock()
		assertNoSettlementPolicyHeaders(t, "marked stale refund ("+staleMode+")", got)

		// Direct transport check across all 3 control-plane paths.
		for _, path := range []string{"/internal/gateway/authorize", "/internal/gateway/settle", "/internal/gateway/refund"} {
			resp, _, err := c.postToControlPlane(markedStale, path, []byte(`{}`), -1)
			if err != nil {
				t.Fatalf("markedStale(%s) postToControlPlane(%s): %v", staleMode, path, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			mu.Lock()
			got = last
			mu.Unlock()
			assertNoSettlementPolicyHeaders(t, "marked stale direct "+path+" ("+staleMode+")", got)
		}
	}

	// Ordinary unmarked controls on the transport and capture seam.
	t.Run("unmarked controls keep all 3 headers and capture", func(t *testing.T) {
		mu.Lock()
		nextAuthReply = embReply
		mu.Unlock()

		// 1. Unmarked authorize with asyncMode + asyncShadow + shadowCapture.
		capture := &shadowCapture{}
		authCtx := context.WithValue(context.Background(), asyncModeKey{}, "async-v1")
		authCtx = context.WithValue(authCtx, shadowCaptureKey{}, capture)
		var decoded struct {
			Data Authorization `json:"data"`
		}
		if _, err := c.postJSONBytesWithBootAuthAtEndpoint(authCtx, "/internal/gateway/authorize", []byte(`{}`), &decoded, -1, ""); err != nil {
			t.Fatalf("unmarked postJSONBytesWithBootAuthAtEndpoint: %v", err)
		}
		mu.Lock()
		gotAuth := last
		mu.Unlock()
		if gotAuth.shadowPolicy != shadowPolicyV2 || gotAuth.asyncMode != "async-v1" || gotAuth.shadowData != "" {
			t.Fatalf("unmarked authorize headers = %+v, want shadowPolicy=%q asyncMode=%q", gotAuth, shadowPolicyV2, "async-v1")
		}
		capture.finish(&decoded.Data)
		if len(decoded.Data.BillingShadowExclusion) == 0 {
			t.Fatal("unmarked direct capture did not populate BillingShadowExclusion")
		}

		// 2. Unmarked settle with asyncMode="sync" (no shadow data).
		settleAsyncCtx := context.WithValue(context.Background(), asyncModeKey{}, "sync")
		resp, _, err := c.postToControlPlane(settleAsyncCtx, "/internal/gateway/settle", []byte(`{}`), -1)
		if err != nil {
			t.Fatalf("unmarked settle async postToControlPlane: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		mu.Lock()
		gotSettleAsync := last
		mu.Unlock()
		if gotSettleAsync.asyncMode != "sync" || gotSettleAsync.shadowData != "" || gotSettleAsync.shadowPolicy != "" {
			t.Fatalf("unmarked settle async headers = %+v, want asyncMode=sync only", gotSettleAsync)
		}

		// 3. Unmarked settle with shadowHeaderKey deletes asyncMode and sets shadowSettlementHeader.
		settleShadowCtx := context.WithValue(settleAsyncCtx, shadowHeaderKey{}, "v2.control-shadow")
		resp, _, err = c.postToControlPlane(settleShadowCtx, "/internal/gateway/settle", []byte(`{}`), -1)
		if err != nil {
			t.Fatalf("unmarked settle shadow postToControlPlane: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		mu.Lock()
		gotSettleShadow := last
		mu.Unlock()
		if gotSettleShadow.shadowData != "v2.control-shadow" || gotSettleShadow.asyncMode != "" || gotSettleShadow.shadowPolicy != "" {
			t.Fatalf("unmarked settle shadow headers = %+v, want shadowData only", gotSettleShadow)
		}

		// 4. Unmarked refund with shadowHeaderKey sets shadowSettlementHeader.
		refundShadowCtx := context.WithValue(context.Background(), shadowHeaderKey{}, "v2.control-refund")
		resp, _, err = c.postToControlPlane(refundShadowCtx, "/internal/gateway/refund", []byte(`{}`), -1)
		if err != nil {
			t.Fatalf("unmarked refund shadow postToControlPlane: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		mu.Lock()
		gotRefundShadow := last
		mu.Unlock()
		if gotRefundShadow.shadowData != "v2.control-refund" || gotRefundShadow.asyncMode != "" || gotRefundShadow.shadowPolicy != "" {
			t.Fatalf("unmarked refund shadow headers = %+v, want shadowData only", gotRefundShadow)
		}
	})
}

// TestSealedPolicyAuthorizationMarkWithoutContextMark checks that Settle and
// RefundDetailed detect sealed authorizations via sealedRequest(ctx, auth) even
// when the context is unmarked (e.g. a queued retry after the request context
// ends), suppressing stale context headers and shadow/async hooks.
func TestSealedPolicyAuthorizationMarkWithoutContextMark(t *testing.T) {
	const (
		batchID = "batch_auth_mark"
		index   = int64(9)
		itemKey = "tr-batch:batch_auth_mark:9"
	)

	old := ShadowBuildRevision
	ShadowBuildRevision = strings.Repeat("a", 40)
	t.Cleanup(func() { ShadowBuildRevision = old })

	embReply := sealedPolicyV2Reply(t, "embeddings")

	var mu sync.Mutex
	var last sealedPolicyHeaders
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		last = sealedPolicyHeaders{
			path:         r.URL.Path,
			asyncMode:    r.Header.Get(asyncSettlementHeader),
			shadowPolicy: r.Header.Get(shadowPolicyHeader),
			shadowData:   r.Header.Get(shadowSettlementHeader),
		}
		mu.Unlock()
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = w.Write(embReply)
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
	defer server.Close()

	c := New(server.URL, "internal-token", server.Client())
	c.asyncShadow = true
	c.asyncNegotiate = false
	c.asyncTicketKeys = nil

	// Obtain a real shadowSettlement from an unmarked embeddings control so we
	// can verify sealedRequest(ctx, auth) suppresses even a populated shadow
	// settlement on a sealed authorization.
	controlAuth, err := c.AuthorizeEmbeddings(context.Background(), "bearer", &qtypes.EmbeddingRequest{
		Model:          "fixture",
		IdempotencyKey: itemKey,
		Provider:       anyProvider(),
	}, 8)
	if err != nil || controlAuth == nil || controlAuth.shadowSettlement == nil {
		t.Fatalf("unmarked control AuthorizeEmbeddings = (%v, %v), want retained shadowSettlement", controlAuth, err)
	}

	marked := WithSealedItem(context.Background(), batchID, index)
	sealedChat, err := c.AuthorizeWithRoute(marked, "bearer", &qtypes.OpenAIChatRequest{
		Model:          "fixture",
		IdempotencyKey: itemKey,
		Provider:       anyProvider(),
	}, "chat.completions")
	if err != nil || sealedChat == nil || !sealedChat.sealed {
		t.Fatalf("marked AuthorizeWithRoute = (%v, %v), want sealed auth", sealedChat, err)
	}
	sealedEmb, err := c.AuthorizeEmbeddings(marked, "bearer", &qtypes.EmbeddingRequest{
		Model:          "fixture",
		IdempotencyKey: itemKey,
		Provider:       anyProvider(),
	}, 8)
	if err != nil || sealedEmb == nil || !sealedEmb.sealed {
		t.Fatalf("marked AuthorizeEmbeddings = (%v, %v), want sealed auth", sealedEmb, err)
	}

	sealedWithShadow := sealedEmb.CopyForRetry()
	sealedWithShadow.shadowSettlement = controlAuth.shadowSettlement

	unmarkedStale := context.WithValue(context.Background(), asyncModeKey{}, "sync")
	unmarkedStale = context.WithValue(unmarkedStale, shadowHeaderKey{}, "v2.stale-shadow-header")

	for _, tc := range []struct {
		name string
		auth *Authorization
	}{
		{"sealed chat auth", sealedChat},
		{"sealed chat CopyForRetry", sealedChat.CopyForRetry()},
		{"sealed embeddings auth", sealedEmb},
		{"sealed embeddings CopyForRetry", sealedEmb.CopyForRetry()},
		{"sealed auth with shadowSettlement", sealedWithShadow},
	} {
		if _, err := c.Settle(unmarkedStale, tc.auth, Usage{
			RequestID:    "req_retry",
			InputTokens:  10,
			OutputTokens: 5,
			RouteType:    tc.auth.RouteType,
		}); err != nil {
			t.Fatalf("%s Settle: %v", tc.name, err)
		}
		mu.Lock()
		got := last
		mu.Unlock()
		assertNoSettlementPolicyHeaders(t, tc.name+" Settle", got)

		if _, err := c.RefundDetailed(unmarkedStale, tc.auth, 502, "provider_error", 0.25, nil); err != nil {
			t.Fatalf("%s RefundDetailed: %v", tc.name, err)
		}
		mu.Lock()
		got = last
		mu.Unlock()
		assertNoSettlementPolicyHeaders(t, tc.name+" RefundDetailed", got)
	}

	// Ordinary unmarked control: unmarked auth on unmarked context with sync
	// mode continues advertising asyncSettlementHeader on Settle.
	unmarkedAuth := &Authorization{
		AuthorizationID: "auth_unmarked",
		Model:           "fixture",
		EndpointID:      "fixture@test/prepaid",
		RouteType:       "chat.completions",
	}
	unmarkedSync := context.WithValue(context.Background(), asyncModeKey{}, "sync")
	// The ordinary shadow path clears an inherited mode even when it has no diagnostics.
	if _, err := c.Settle(unmarkedSync, unmarkedAuth, Usage{RequestID: "req_control", InputTokens: 10, OutputTokens: 5, RouteType: "chat.completions"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	controlShadow := last
	mu.Unlock()
	assertNoSettlementPolicyHeaders(t, "unmarked shadow", controlShadow)
	c.asyncShadow = false

	if _, err := c.Settle(unmarkedSync, unmarkedAuth, Usage{
		RequestID:    "req_control",
		InputTokens:  10,
		OutputTokens: 5,
		RouteType:    "chat.completions",
	}); err != nil {
		t.Fatalf("unmarked control Settle: %v", err)
	}
	mu.Lock()
	gotControl := last
	mu.Unlock()
	if gotControl.asyncMode != "sync" || gotControl.shadowPolicy != "" || gotControl.shadowData != "" {
		t.Fatalf("unmarked control Settle headers = %+v, want asyncMode=sync only", gotControl)
	}
}
