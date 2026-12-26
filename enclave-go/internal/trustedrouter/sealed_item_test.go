package trustedrouter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

func TestSealedItemContext(t *testing.T) {
	t.Run("unmarked reports nothing", func(t *testing.T) {
		batchID, index, ok := SealedItem(context.Background())
		if ok || batchID != "" || index != 0 {
			t.Fatalf("SealedItem(background) = (%q, %d, %v), want (\"\", 0, false)", batchID, index, ok)
		}
	})

	t.Run("marked reports its item", func(t *testing.T) {
		for _, tc := range []struct {
			batchID string
			index   int64
		}{
			{"batch_00112233445566778899aabbccddeeff", 0},
			{"batch_00112233445566778899aabbccddeeff", 7},
		} {
			ctx := WithSealedItem(context.Background(), tc.batchID, tc.index)
			gotID, gotIndex, ok := SealedItem(ctx)
			if !ok || gotID != tc.batchID || gotIndex != tc.index {
				t.Fatalf("SealedItem = (%q, %d, %v), want (%q, %d, true)", gotID, gotIndex, ok, tc.batchID, tc.index)
			}
		}
	})

	t.Run("derived context keeps the mark", func(t *testing.T) {
		type otherKey struct{}
		marked := WithSealedItem(context.Background(), "batch_aabbccddeeff00112233445566778899", 42)
		derived, cancel := context.WithCancel(context.WithValue(marked, otherKey{}, "value"))
		defer cancel()

		gotID, gotIndex, ok := SealedItem(derived)
		if !ok || gotID != "batch_aabbccddeeff00112233445566778899" || gotIndex != 42 {
			t.Fatalf("SealedItem(derived) = (%q, %d, %v), want (%q, 42, true)", gotID, gotIndex, ok, "batch_aabbccddeeff00112233445566778899")
		}
	})
}

// anyProvider is the routing preferences of an item that takes every provider.
// An item's request names a privacy level when it is authorized
// (SealedItemRouting), and the control planes of these tests offer providers
// that are not confidential.
func anyProvider() *qtypes.ProviderRouting {
	return &qtypes.ProviderRouting{MinPrivacy: "open"}
}

// TestSealedItemAuthorizeBackstop: every authorize entry point of the client
// refuses a marked context with a disallowed route type or an idempotency key
// other than the item's, with zero network calls, and allows the item's key on
// allowed routes.
func TestSealedItemAuthorizeBackstop(t *testing.T) {
	const (
		batchID = "batch_x"
		index   = int64(3)
		itemKey = "tr-batch:batch_x:3"
	)

	t.Run("refuses bad keys and disallowed routes with zero network", func(t *testing.T) {
		cp := newZeroCallControlPlane(t)
		client := cp.client(true)
		ctx := WithSealedItem(context.Background(), batchID, index)

		badKeys := []string{
			"",
			"   ",
			"req_unrelated",
			"tr-batch:batch_y:3",
			"tr-batch:batch_x:4",
			"tr-batch:batch_x:3:",
			"tr-batch:batch_x:30",
			"partner-top:parasail-liberty-2.0:" + itemKey,
			"partner:parasail-liberty-2.0:" + itemKey,
			"partner:other-profile:" + itemKey,
			itemKey + ":web-search:planner",
			itemKey + ":web-search:final",
			" " + itemKey,
			itemKey + " ",
		}
		for _, badKey := range badKeys {
			if auth, err := client.Authorize(ctx, "bearer", &qtypes.OpenAIChatRequest{
				Model:          "test/model",
				IdempotencyKey: badKey,
				Provider:       anyProvider(),
			}); auth != nil {
				t.Fatalf("Authorize(%q) returned auth: %#v", badKey, auth)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}

			for _, route := range []string{"chat.completions", "responses", "messages"} {
				if auth, err := client.AuthorizeWithRoute(ctx, "bearer", &qtypes.OpenAIChatRequest{
					Model:          "test/model",
					IdempotencyKey: badKey,
					Provider:       anyProvider(),
				}, route); auth != nil {
					t.Fatalf("AuthorizeWithRoute(%q, %q) returned auth: %#v", route, badKey, auth)
				} else {
					assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
				}
			}

			embReq := &qtypes.EmbeddingRequest{Model: "test/embed", IdempotencyKey: badKey, Provider: anyProvider()}
			if auth, err := client.AuthorizeEmbeddings(ctx, "bearer", embReq, 10); auth != nil {
				t.Fatalf("AuthorizeEmbeddings(%q) returned auth: %#v", badKey, auth)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}
			if auth, err := client.AuthorizeEmbeddingsWithRoute(ctx, "bearer", embReq, 10, "embeddings"); auth != nil {
				t.Fatalf("AuthorizeEmbeddingsWithRoute(%q) returned auth: %#v", badKey, auth)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}
			if auth, err := client.AuthorizeEmbeddingsWithRouteSync(ctx, "bearer", embReq, 10, "embeddings"); auth != nil {
				t.Fatalf("AuthorizeEmbeddingsWithRouteSync(%q) returned auth: %#v", badKey, auth)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}

			if plan, err := client.PrepareSpendLeaseAdmission(ctx, "bearer", &qtypes.OpenAIChatRequest{
				Model:          "test/model",
				IdempotencyKey: badKey,
				Provider:       anyProvider(),
			}, "chat.completions", time.Now()); plan != nil {
				t.Fatalf("PrepareSpendLeaseAdmission(%q) returned plan", badKey)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}
		}

		for _, badRoute := range []string{
			"",
			"images",
			"videos",
			"audio.speech",
			"audio.transcriptions",
			"tools.fetch",
			"designs",
			"responses.polyphemus.select",
			"fusion.panel",
			"advisor.worker",
			"subagent.controller",
			"batch.native.chat.completions",
			"partner.parasail.liberty-2.0.top_level",
			"chat.completions.web_search.planner",
			"chat.completions.web_search.final",
			"responses.web_search.planner",
			"responses.web_search.final",
			"responses.web_search",
		} {
			if auth, err := client.AuthorizeWithRoute(ctx, "bearer", &qtypes.OpenAIChatRequest{
				Model:          "test/model",
				IdempotencyKey: itemKey,
				Provider:       anyProvider(),
			}, badRoute); auth != nil {
				t.Fatalf("AuthorizeWithRoute(%q) returned auth: %#v", badRoute, auth)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}
			if plan, err := client.PrepareSpendLeaseAdmission(ctx, "bearer", &qtypes.OpenAIChatRequest{
				Model:          "test/model",
				IdempotencyKey: itemKey,
				Provider:       anyProvider(),
			}, badRoute, time.Now()); plan != nil {
				t.Fatalf("PrepareSpendLeaseAdmission(%q) returned plan", badRoute)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}
		}

		for _, badEmbRoute := range []string{"decide", "rerank", "batch.native.embeddings", "chat.completions"} {
			embReq := &qtypes.EmbeddingRequest{Model: "test/embed", IdempotencyKey: itemKey, Provider: anyProvider()}
			if auth, err := client.AuthorizeEmbeddingsWithRoute(ctx, "bearer", embReq, 10, badEmbRoute); auth != nil {
				t.Fatalf("AuthorizeEmbeddingsWithRoute(%q) returned auth: %#v", badEmbRoute, auth)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}
			if auth, err := client.AuthorizeEmbeddingsWithRouteSync(ctx, "bearer", embReq, 10, badEmbRoute); auth != nil {
				t.Fatalf("AuthorizeEmbeddingsWithRouteSync(%q) returned auth: %#v", badEmbRoute, auth)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}
		}

		if auth, job, err := client.AuthorizeVideo(ctx, "bearer", "test/video", "720p", itemKey, "", nil, 100); auth != nil || job != nil {
			t.Fatalf("AuthorizeVideo returned (%#v, %#v)", auth, job)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
		}
		if mediaType, data, err := client.FetchImage(ctx, "https://images.example/a.png"); mediaType != "" || data != nil {
			t.Fatalf("FetchImage returned (%q, %d bytes)", mediaType, len(data))
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
		}
		if purchase, err := client.PurchaseDesign(ctx, "bearer", itemKey, "fp"); purchase != nil {
			t.Fatalf("PurchaseDesign returned %#v", purchase)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
		}
		if plan, err := client.PrepareSpendLeaseAdmission(ctx, "bearer", &qtypes.OpenAIChatRequest{
			Model:          "test/model",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, "chat.completions", time.Now()); plan != nil || err != nil {
			t.Fatalf("PrepareSpendLeaseAdmission valid sealed = (%v, %v), want (nil, nil)", plan, err)
		}
		if auth, marked, err := client.ReserveSpendLeaseAdmission(ctx, nil, &qtypes.OpenAIChatRequest{
			Model:          "test/model",
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}); auth != nil || marked {
			t.Fatalf("ReserveSpendLeaseAdmission returned (%#v, %v)", auth, marked)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
		}

		cp.assertZeroCalls(t)
	})

	t.Run("allows the item key on the batch routes", func(t *testing.T) {
		var mu sync.Mutex
		var seenKeys []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read body: %v", err)
				return
			}
			var decoded map[string]any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Errorf("decode body: %v", err)
				return
			}
			mu.Lock()
			key, _ := decoded["idempotency_key"].(string)
			seenKeys = append(seenKeys, key)
			mu.Unlock()
			_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_ok","workspace_id":"ws_1","api_key_hash":"key_1","model":"test/model","endpoint_id":"test/model@test/prepaid","provider":"test","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		}))
		defer server.Close()

		client := New(server.URL, "internal-token", server.Client())
		ctx := WithSealedItem(context.Background(), batchID, index)

		allowedKeys := []string{itemKey}
		for _, key := range allowedKeys {
			for _, route := range []string{"chat.completions", "responses", "messages"} {
				auth, err := client.AuthorizeWithRoute(ctx, "bearer", &qtypes.OpenAIChatRequest{
					Model:          "test/model",
					IdempotencyKey: key,
					Provider:       anyProvider(),
				}, route)
				if err != nil || auth == nil {
					t.Fatalf("AuthorizeWithRoute(%q, %q) = (%v, %v), want auth", route, key, auth, err)
				}
				if !auth.sealed {
					t.Fatalf("AuthorizeWithRoute(%q, %q) did not mark authorization sealed", route, key)
				}
			}

			embReq := &qtypes.EmbeddingRequest{Model: "test/model", IdempotencyKey: key, Provider: anyProvider()}
			for _, call := range []struct {
				name string
				fn   func() (*Authorization, error)
			}{
				{"AuthorizeEmbeddings", func() (*Authorization, error) { return client.AuthorizeEmbeddings(ctx, "bearer", embReq, 12) }},
				{"AuthorizeEmbeddingsWithRoute(empty)", func() (*Authorization, error) {
					return client.AuthorizeEmbeddingsWithRoute(ctx, "bearer", embReq, 12, "")
				}},
				{"AuthorizeEmbeddingsWithRoute(embeddings)", func() (*Authorization, error) {
					return client.AuthorizeEmbeddingsWithRoute(ctx, "bearer", embReq, 12, "embeddings")
				}},
				{"AuthorizeEmbeddingsWithRouteSync(embeddings)", func() (*Authorization, error) {
					return client.AuthorizeEmbeddingsWithRouteSync(ctx, "bearer", embReq, 12, "embeddings")
				}},
			} {
				auth, err := call.fn()
				if err != nil || auth == nil {
					t.Fatalf("%s(%q) = (%v, %v), want auth", call.name, key, auth, err)
				}
				if !auth.sealed {
					t.Fatalf("%s(%q) did not mark authorization sealed", call.name, key)
				}
			}
		}

		mu.Lock()
		defer mu.Unlock()
		for _, actual := range seenKeys {
			if actual != itemKey {
				t.Fatal("different item reference on wire")
			}
		}
		wantCalls := len(allowedKeys) * (3 + 4)
		if len(seenKeys) != wantCalls {
			t.Fatalf("saw %d authorize calls, want %d", len(seenKeys), wantCalls)
		}
	})
}

func assertMapKeysEqual(t *testing.T, label string, got map[string]any, want []string) {
	t.Helper()
	wantSet := make(map[string]bool, len(want))
	for _, k := range want {
		wantSet[k] = true
	}
	for k := range got {
		if !wantSet[k] {
			t.Errorf("%s: unexpected key %q (value=%v)", label, k, got[k])
		}
	}
	for k := range wantSet {
		if _, ok := got[k]; !ok {
			t.Errorf("%s: missing expected key %q (got keys=%v)", label, k, mapKeys(got))
		}
	}
}

func mapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// TestSealedItemControlPlaneBodiesAndUnmarkedParity checks the members kept in
// every control-plane body of a sealed item (authorize, embeddings authorize,
// settle, refund, key validation, and frozen retries after context expiry), and
// that unmarked requests remain byte-for-byte identical.
func TestSealedItemControlPlaneBodiesAndUnmarkedParity(t *testing.T) {
	const (
		batchID      = "batch_bodies"
		index        = int64(7)
		itemKey      = "tr-batch:batch_bodies:7"
		requestLogID = "rlog_0123456789abcdef0123456789abcdef"
	)

	maxTokens := 64
	allowFallbacks := false
	chatReq := func() *qtypes.OpenAIChatRequest {
		return &qtypes.OpenAIChatRequest{
			Model:                                 "test/model",
			Models:                                []string{"test/model", "test/alt-model"},
			MaxTokens:                             &maxTokens,
			Stream:                                false,
			Messages:                              []qtypes.OpenAIChatMessage{{Role: "user", Content: "marker_prompt_text"}},
			IdempotencyKey:                        itemKey,
			RequestFingerprint:                    "marker_fingerprint",
			RampartApplied:                        true,
			AdditionalCostReservationMicrodollars: 5000,
			ServiceTier:                           "flex",
			AllowFallbacks:                        &allowFallbacks,
			Provider: &qtypes.ProviderRouting{
				Only:           []string{"test-provider"},
				AllowFallbacks: &allowFallbacks,
				MinPrivacy:     "no_store",
			},
			RequestedParameters: []string{"temperature"},
			User:                "marker_user",
			SessionID:           "marker_session",
			Trace:               map[string]any{"trace_id": "marker_trace"},
			Metadata:            map[string]any{"meta_key": "marker_metadata"},
			Tags:                qtypes.NewRequestTags(qtypes.TagMap{"env": "marker_tag"}),
			App:                 "TrustedRouter Batch",
			HTTPReferer:         "https://marker-referer.example",
			AppCategories:       []string{"marker_category"},
		}
	}
	embReq := func() *qtypes.EmbeddingRequest {
		return &qtypes.EmbeddingRequest{
			Model:          "test/embed",
			Input:          "marker_embed_input",
			IdempotencyKey: itemKey,
			Provider:       &qtypes.ProviderRouting{Only: []string{"test-provider"}, MinPrivacy: "no_store"},
			User:           "marker_user",
			SessionID:      "marker_session",
			Metadata:       map[string]any{"meta_key": "marker_metadata"},
			Trace:          map[string]any{"trace_id": "marker_trace"},
			Tags:           qtypes.NewRequestTags(qtypes.TagMap{"env": "marker_tag"}),
			App:            "TrustedRouter Batch",
			HTTPReferer:    "https://marker-referer.example",
			AppCategories:  []string{"marker_category"},
		}
	}
	usage := Usage{
		RequestID:                  "chatcmpl_1",
		InputTokens:                11,
		OutputTokens:               22,
		ElapsedSeconds:             0.42,
		FirstTokenSeconds:          0.11,
		UsageEstimated:             false,
		ReasoningTokens:            5,
		PriceTierInputTokens:       11,
		FinishReason:               "stop",
		Streamed:                   false,
		RouteType:                  "chat.completions",
		SelectedModel:              "test/model",
		SelectedEndpoint:           "test/model@test/prepaid",
		RouteFallbacks:             1,
		RouteFailures:              []string{"provider_a:502"},
		User:                       "marker_user",
		SessionID:                  "marker_session",
		Trace:                      map[string]any{"trace_id": "marker_trace"},
		Metadata:                   map[string]any{"meta_key": "marker_metadata"},
		App:                        "TrustedRouter Batch",
		HTTPReferer:                "https://marker-referer.example",
		AppCategories:              []string{"marker_category"},
		CacheReadInputTokens:       3,
		CacheCreationInputTokens:   2,
		CacheCreation1hInputTokens: 1,
		AdditionalCostMicrodollars: 500,
		ServiceTier:                "flex",
	}
	clientCtx := &qtypes.ClientContext{V: 1, Source: "tr", SDK: "tr-go", SDKVersion: "1.0.0"}

	var mu sync.Mutex
	captured := map[string][]byte{}
	capture := func(path string) []byte {
		mu.Lock()
		defer mu.Unlock()
		return captured[path]
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read %s: %v", r.URL.Path, err)
			return
		}
		mu.Lock()
		captured[r.URL.Path] = raw
		mu.Unlock()
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_1","workspace_id":"ws_1","api_key_hash":"key_1","model":"test/model","endpoint_id":"test/model@test/prepaid","provider":"test-provider","usage_type":"Credits","limit_usage_type":"Credits","rampart_fee_basis_points":550,"additional_cost_reservation_microdollars":5000,"request_metadata_version":1,"tags":{"env":"marker_tag"},"route_candidates":[]}}`)
		case "/internal/gateway/settle":
			_, _ = io.WriteString(w, `{"data":{"settled":true,"generation_id":"gen_1","cost_microdollars":9,"model":"test/model","provider":"test","region":"us-central1"}}`)
		case "/internal/gateway/refund":
			_, _ = io.WriteString(w, `{"data":{"settled":false}}`)
		case "/internal/gateway/validate":
			_, _ = io.WriteString(w, `{"data":{"workspace_id":"ws_1","api_key_hash":"key_1"}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			return
		}
	}))
	defer server.Close()

	client := New(server.URL, "internal-token", server.Client())
	client.region = "us-central1"

	baseCtx := WithRequestLogID(context.Background(), requestLogID)
	baseCtx = WithClientContext(baseCtx, clientCtx)
	markedCtx := WithSealedItem(baseCtx, batchID, index)

	// 1. Chat authorize (marked)
	chatAuth, err := client.AuthorizeWithRoute(markedCtx, "bearer", chatReq(), "chat.completions")
	if err != nil {
		t.Fatalf("marked AuthorizeWithRoute: %v", err)
	}
	var gotChatAuth map[string]any
	if err := json.Unmarshal(capture("/internal/gateway/authorize"), &gotChatAuth); err != nil {
		t.Fatalf("unmarshal chat auth: %v", err)
	}
	assertMapKeysEqual(t, "marked chat authorize", gotChatAuth, []string{
		"api_key_lookup_hash", "model", "estimated_input_tokens", "max_output_tokens",
		"max_tokens", "region", "route_type", "idempotency_key", "stream",
		"rampart_applied", "app", "invocation_nonce", "gateway_request_id",
		"models", "allow_fallbacks", "provider", "service_tier",
		"requested_parameters", "additional_cost_reservation_microdollars",
	})
	if strings.Contains(string(capture("/internal/gateway/authorize")), "marker_") {
		t.Fatalf("marked chat authorize leaked marker: %s", capture("/internal/gateway/authorize"))
	}
	// What prices and routes the item is sent as it is for any request.
	unmarkedChatMap := chatAuthorizeBody(client, LookupHash("bearer"), itemKey, false, chatReq(), "chat.completions")
	for _, member := range []string{"models", "allow_fallbacks", "provider", "service_tier", "requested_parameters", "additional_cost_reservation_microdollars", "rampart_applied", "max_tokens", "stream"} {
		encoded, err := json.Marshal(unmarkedChatMap[member])
		if err != nil {
			t.Fatalf("marshal %s: %v", member, err)
		}
		var want any
		if err := json.Unmarshal(encoded, &want); err != nil {
			t.Fatalf("decode %s: %v", member, err)
		}
		if !reflect.DeepEqual(gotChatAuth[member], want) {
			t.Errorf("marked chat authorize %s = %v, want %v", member, gotChatAuth[member], want)
		}
	}

	// 2. Embeddings authorize (marked)
	embAuth, err := client.AuthorizeEmbeddings(markedCtx, "bearer", embReq(), 15)
	if err != nil {
		t.Fatalf("marked AuthorizeEmbeddings: %v", err)
	}
	var gotEmbAuth map[string]any
	if err := json.Unmarshal(capture("/internal/gateway/authorize"), &gotEmbAuth); err != nil {
		t.Fatalf("unmarshal emb auth: %v", err)
	}
	assertMapKeysEqual(t, "marked embeddings authorize", gotEmbAuth, []string{
		"api_key_lookup_hash", "model", "estimated_input_tokens", "max_output_tokens",
		"region", "route_type", "idempotency_key", "app", "invocation_nonce", "gateway_request_id",
		"provider",
	})
	if strings.Contains(string(capture("/internal/gateway/authorize")), "marker_") {
		t.Fatalf("marked embeddings authorize leaked marker: %s", capture("/internal/gateway/authorize"))
	}
	if !embAuth.sealed {
		t.Fatal("embAuth.sealed = false, want true")
	}

	// 3. Settle (marked) + queued retry after request context ends
	if _, err := client.Settle(markedCtx, chatAuth, usage); err != nil {
		t.Fatalf("marked Settle: %v", err)
	}
	wantSettleKeys := []string{
		"authorization_id", "actual_input_tokens", "actual_output_tokens", "request_id",
		"finish_reason", "status", "streamed", "usage_estimated", "elapsed_seconds",
		"selected_model", "selected_endpoint", "app", "gateway_request_id",
		"additional_cost_microdollars", "route_type", "reasoning_tokens",
		"price_tier_input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens",
		"cache_creation_1h_input_tokens", "service_tier",
	}
	var gotSettle map[string]any
	if err := json.Unmarshal(capture("/internal/gateway/settle"), &gotSettle); err != nil {
		t.Fatalf("unmarshal settle: %v", err)
	}
	assertMapKeysEqual(t, "marked settle", gotSettle, wantSettleKeys)
	if strings.Contains(string(capture("/internal/gateway/settle")), "marker_") {
		t.Fatalf("marked settle leaked marker: %s", capture("/internal/gateway/settle"))
	}

	// Queued retry: bare context (no SealedItem in ctx) + CopyForRetry preserves sealed.
	retryCtx := WithClientContext(WithRequestLogID(context.Background(), requestLogID), clientCtx)
	frozenSettle, err := client.FreezeSettle(retryCtx, chatAuth.CopyForRetry(), usage)
	if err != nil {
		t.Fatalf("FreezeSettle(CopyForRetry): %v", err)
	}
	if !bytes.Equal(frozenSettle.Body, capture("/internal/gateway/settle")) {
		t.Fatalf("frozen settle mismatch:\n got %s\nwant %s", frozenSettle.Body, capture("/internal/gateway/settle"))
	}

	// 4. Refund (marked) + queued retry after request context ends
	if _, err := client.RefundDetailedAttributed(
		markedCtx, chatAuth, 502, "provider_error", 0.5,
		map[string]any{"meta_key": "marker_metadata"},
		RefundAttribution{User: "marker_user", SessionID: "marker_session", Trace: map[string]any{"id": "marker_trace"}},
	); err != nil {
		t.Fatalf("marked Refund: %v", err)
	}
	wantRefundKeys := []string{
		"authorization_id", "error_status", "error_type", "elapsed_seconds",
		"streamed", "selected_model", "selected_endpoint", "app",
		"gateway_request_id", "route_type",
	}
	var gotRefund map[string]any
	if err := json.Unmarshal(capture("/internal/gateway/refund"), &gotRefund); err != nil {
		t.Fatalf("unmarshal refund: %v", err)
	}
	assertMapKeysEqual(t, "marked refund", gotRefund, wantRefundKeys)
	if strings.Contains(string(capture("/internal/gateway/refund")), "marker_") {
		t.Fatalf("marked refund leaked marker: %s", capture("/internal/gateway/refund"))
	}

	frozenRefund, err := client.FreezeRefund(retryCtx, chatAuth.CopyForRetry(), 502, "provider_error", 0.5, map[string]any{"meta_key": "marker_metadata"})
	if err != nil {
		t.Fatalf("FreezeRefund(CopyForRetry): %v", err)
	}
	if !bytes.Equal(frozenRefund.Body, capture("/internal/gateway/refund")) {
		t.Fatalf("frozen refund mismatch:\n got %s\nwant %s", frozenRefund.Body, capture("/internal/gateway/refund"))
	}

	// 5. Key validation (marked) drops contract_rejection and lenience_probe
	valCtx := WithLenienceProbe(WithContractRejection(markedCtx, 400, "marker_param", "marker_preview", false))
	if _, err := client.ValidateKeyInfo(valCtx, "bearer", "/v1/chat/completions"); err != nil {
		t.Fatalf("marked ValidateKeyInfo: %v", err)
	}
	var gotValidate map[string]any
	if err := json.Unmarshal(capture("/internal/gateway/validate"), &gotValidate); err != nil {
		t.Fatalf("unmarshal validate: %v", err)
	}
	assertMapKeysEqual(t, "marked validate", gotValidate, []string{"api_key_lookup_hash", "route_type"})
	if strings.Contains(string(capture("/internal/gateway/validate")), "marker_") {
		t.Fatalf("marked validate leaked marker: %s", capture("/internal/gateway/validate"))
	}

	// 6. Unmarked parity: all dropped fields are preserved as today.
	unmarkedAuth, err := client.AuthorizeWithRoute(baseCtx, "bearer", chatReq(), "chat.completions")
	if err != nil {
		t.Fatalf("unmarked AuthorizeWithRoute: %v", err)
	}
	var gotUnmarkedAuth map[string]any
	if err := json.Unmarshal(capture("/internal/gateway/authorize"), &gotUnmarkedAuth); err != nil {
		t.Fatalf("unmarshal unmarked chat auth: %v", err)
	}
	for _, kept := range []string{
		"request_fingerprint", "cache_affinity_key", "cache_affinity_explicit",
		"additional_cost_reservation_microdollars", "service_tier", "models",
		"allow_fallbacks", "provider", "requested_parameters", "user",
		"session_id", "trace", "metadata", "tags", "http_referer", "app_categories",
	} {
		if _, ok := gotUnmarkedAuth[kept]; !ok {
			t.Errorf("unmarked chat authorize missing %q", kept)
		}
	}
	// Exact byte-for-byte check of chatAuthorizeBody vs unmarked authorize wire body (excluding decode-seam fields).
	wantChatMap := chatAuthorizeBody(client, LookupHash("bearer"), itemKey, false, chatReq(), "chat.completions")
	wantChatMap["gateway_request_id"] = requestLogID
	wantChatMap["invocation_nonce"] = gotUnmarkedAuth["invocation_nonce"]
	wantChatBytes, err := json.Marshal(wantChatMap)
	if err != nil {
		t.Fatalf("marshal wantChatMap: %v", err)
	}
	if !bytes.Equal(capture("/internal/gateway/authorize"), wantChatBytes) {
		t.Fatalf("unmarked chat authorize bytes drifted:\n got %s\nwant %s", capture("/internal/gateway/authorize"), wantChatBytes)
	}

	if _, err := client.Settle(baseCtx, unmarkedAuth, usage); err != nil {
		t.Fatalf("unmarked Settle: %v", err)
	}
	var gotUnmarkedSettle map[string]any
	if err := json.Unmarshal(capture("/internal/gateway/settle"), &gotUnmarkedSettle); err != nil {
		t.Fatalf("unmarshal unmarked settle: %v", err)
	}
	for _, kept := range []string{
		"cache_affinity_key", "cache_affinity_explicit", "client",
		"route_fallbacks", "route_failures", "user", "session_id",
		"trace", "metadata", "http_referer", "app_categories",
		"first_token_seconds", "service_tier",
	} {
		if _, ok := gotUnmarkedSettle[kept]; !ok {
			t.Errorf("unmarked settle missing %q", kept)
		}
	}

	if _, err := client.RefundDetailedAttributed(
		baseCtx, unmarkedAuth, 502, "provider_error", 0.5,
		map[string]any{"meta_key": "marker_metadata"},
		RefundAttribution{User: "marker_user", SessionID: "marker_session", Trace: map[string]any{"id": "marker_trace"}},
	); err != nil {
		t.Fatalf("unmarked Refund: %v", err)
	}
	var gotUnmarkedRefund map[string]any
	if err := json.Unmarshal(capture("/internal/gateway/refund"), &gotUnmarkedRefund); err != nil {
		t.Fatalf("unmarshal unmarked refund: %v", err)
	}
	for _, kept := range []string{"client", "metadata", "user", "session_id", "trace"} {
		if _, ok := gotUnmarkedRefund[kept]; !ok {
			t.Errorf("unmarked refund missing %q", kept)
		}
	}

	unmarkedValCtx := WithLenienceProbe(WithContractRejection(baseCtx, 400, "unknown_field", "val", false))
	if _, err := client.ValidateKeyInfo(unmarkedValCtx, "bearer", "/v1/chat/completions"); err != nil {
		t.Fatalf("unmarked ValidateKeyInfo: %v", err)
	}
	var gotUnmarkedValidate map[string]any
	if err := json.Unmarshal(capture("/internal/gateway/validate"), &gotUnmarkedValidate); err != nil {
		t.Fatalf("unmarshal unmarked validate: %v", err)
	}
	if _, ok := gotUnmarkedValidate["contract_rejection"]; !ok {
		t.Error("unmarked validate missing contract_rejection")
	}
	if !reflect.DeepEqual(gotUnmarkedValidate["lenience_probe"], true) {
		t.Errorf("unmarked validate lenience_probe = %v, want true", gotUnmarkedValidate["lenience_probe"])
	}
}

// TestSealedItemAuthorizeRefusesAMalformedMark: a mark without a batch id or
// with a negative index has no key of its own, a marked call without a
// request is refused before the request is read, and a marked video
// authorize is refused before its quote is checked, all with zero network.
func TestSealedItemAuthorizeRefusesAMalformedMark(t *testing.T) {
	cp := newZeroCallControlPlane(t)
	client := cp.client(true)
	now := time.Now()

	for _, tc := range []struct {
		name    string
		batchID string
		index   int64
		key     string
	}{
		{"without a batch id", "", 0, "tr-batch::0"},
		{"with a negative index", "batch_x", -1, "tr-batch:batch_x:-1"},
	} {
		ctx := WithSealedItem(context.Background(), tc.batchID, tc.index)
		for _, route := range []string{"chat.completions", "responses", "messages"} {
			if auth, err := client.AuthorizeWithRoute(ctx, "bearer", &qtypes.OpenAIChatRequest{
				Model:          "test/model",
				IdempotencyKey: tc.key,
				Provider:       anyProvider(),
			}, route); auth != nil {
				t.Fatalf("%s: AuthorizeWithRoute(%q) returned auth: %#v", tc.name, route, auth)
			} else {
				assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
			}
		}
		embReq := &qtypes.EmbeddingRequest{Model: "test/embed", IdempotencyKey: tc.key, Provider: anyProvider()}
		if auth, err := client.AuthorizeEmbeddingsWithRoute(ctx, "bearer", embReq, 10, "embeddings"); auth != nil {
			t.Fatalf("%s: AuthorizeEmbeddingsWithRoute returned auth: %#v", tc.name, auth)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
		}
		if plan, err := client.PrepareSpendLeaseAdmission(ctx, "bearer", &qtypes.OpenAIChatRequest{
			Model:          "test/model",
			IdempotencyKey: tc.key,
			Provider:       anyProvider(),
		}, "chat.completions", now); plan != nil {
			t.Fatalf("%s: PrepareSpendLeaseAdmission returned plan", tc.name)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
		}
	}

	ctx := WithSealedItem(context.Background(), "batch_x", 3)
	if auth, err := client.AuthorizeWithRoute(ctx, "bearer", nil, "chat.completions"); auth != nil {
		t.Fatalf("AuthorizeWithRoute(nil request) returned auth: %#v", auth)
	} else {
		assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
	}
	if auth, err := client.AuthorizeEmbeddingsWithRoute(ctx, "bearer", nil, 10, "embeddings"); auth != nil {
		t.Fatalf("AuthorizeEmbeddingsWithRoute(nil request) returned auth: %#v", auth)
	} else {
		assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
	}
	if plan, err := client.PrepareSpendLeaseAdmission(ctx, "bearer", nil, "chat.completions", now); plan != nil {
		t.Fatal("PrepareSpendLeaseAdmission(nil request) returned plan")
	} else {
		assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
	}
	for _, limits := range [][]int{nil, {0}, {1, 2}, {-1}} {
		if auth, job, err := client.AuthorizeVideo(ctx, "bearer", "test/video", "720p", "tr-batch:batch_x:3", "", nil, 0, limits...); auth != nil || job != nil {
			t.Fatalf("AuthorizeVideo(no quote, limits %v) returned (%#v, %#v)", limits, auth, job)
		} else {
			assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
		}
	}
	cp.assertZeroCalls(t)
}

// TestSealedItemAuthorizeKeepsModalitiesAndReceipt: an image in a sealed
// item's messages is priced by its input modalities and a receipt it asks
// for is kept, as for any request, while the image's address and the text
// are not sent.
func TestSealedItemAuthorizeKeepsModalitiesAndReceipt(t *testing.T) {
	var mu sync.Mutex
	var captured []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		mu.Lock()
		captured = raw
		mu.Unlock()
		_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_ok","workspace_id":"ws_1","api_key_hash":"key_1","model":"test/model","endpoint_id":"test/model@test/prepaid","provider":"test","usage_type":"Credits","limit_usage_type":"Credits","receipt_fee_basis_points":1200,"route_candidates":[]}}`)
	}))
	defer server.Close()

	client := New(server.URL, "internal-token", server.Client())
	ctx := WithSealedItem(context.Background(), "batch_x", 3)
	req := &qtypes.OpenAIChatRequest{
		Model:          "test/model",
		IdempotencyKey: "tr-batch:batch_x:3",
		Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: []qtypes.ChatContentPart{
			{Type: "text", Text: "marker_text"},
			{Type: "image_url", ImageURL: &qtypes.ChatImageURL{URL: "https://images.example/marker_image.png"}},
		}}},
		Provider: anyProvider(),
	}
	req.InferenceReceipt.Requested = true
	if _, err := client.AuthorizeWithRoute(ctx, "bearer", req, "chat.completions"); err != nil {
		t.Fatalf("marked AuthorizeWithRoute: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	var body map[string]any
	if err := json.Unmarshal(captured, &body); err != nil {
		t.Fatalf("unmarshal authorize body: %v", err)
	}
	if !reflect.DeepEqual(body["input_modalities"], []any{"text", "image"}) {
		t.Errorf("marked authorize input_modalities = %v, want [text image]: %s", body["input_modalities"], captured)
	}
	if body["inference_receipt"] != true {
		t.Errorf("marked authorize inference_receipt = %v, want true: %s", body["inference_receipt"], captured)
	}
	if strings.Contains(string(captured), "marker_") {
		t.Fatalf("marked authorize leaked marker: %s", captured)
	}
}

// TestSealedItemCopyForRetryKeepsTheMark: the copy a queued settlement retry
// keeps holds the authorization's identity, its pinned control-plane
// endpoint and the sealed mark, and nothing else.
func TestSealedItemCopyForRetryKeepsTheMark(t *testing.T) {
	var none *Authorization
	if got := none.CopyForRetry(); got != nil {
		t.Fatalf("nil CopyForRetry = %#v, want nil", got)
	}
	auth := &Authorization{
		AuthorizationID:         "auth_retry",
		Model:                   "test/model",
		EndpointID:              "test/model@test/prepaid",
		RouteType:               "chat.completions",
		ControlPlaneEndpoint:    2,
		ControlPlaneEndpointSet: true,
		WorkspaceID:             "ws_1",
		Provider:                "test",
		cacheAffinityKey:        "affinity",
		sealed:                  true,
	}
	want := &Authorization{
		AuthorizationID:         "auth_retry",
		Model:                   "test/model",
		EndpointID:              "test/model@test/prepaid",
		RouteType:               "chat.completions",
		ControlPlaneEndpoint:    2,
		ControlPlaneEndpointSet: true,
		sealed:                  true,
	}
	if got := auth.CopyForRetry(); !reflect.DeepEqual(got, want) {
		t.Fatalf("CopyForRetry = %#v, want %#v", got, want)
	}
}

// TestSealedItemAuthorizeNegotiatesNoAsyncOrShadowSettlement: a sealed
// authorize asks for neither the asynchronous nor the shadow settlement, and
// its authorization binds no settlement ticket and retains no shadow
// settlement even when the control plane offers them; the same calls
// unmarked ask, bind and retain.
func TestSealedItemAuthorizeNegotiatesNoAsyncOrShadowSettlement(t *testing.T) {
	const itemKey = "tr-batch:batch_x:3"
	marked := WithSealedItem(context.Background(), "batch_x", 3)

	t.Run("asynchronous settlement", func(t *testing.T) {
		t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", fixtureKeyring)
		a := fixtureAuthorization(t, true)
		var mu sync.Mutex
		var modes []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			modes = append(modes, r.Header.Get(asyncSettlementHeader))
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": a})
		}))
		defer server.Close()
		c := New(server.URL, "internal", server.Client())
		c.asyncNegotiate = true
		c.asyncClock = fixtureClient().asyncClock

		sealedAuth, err := c.AuthorizeWithRoute(marked, "key", &qtypes.OpenAIChatRequest{IdempotencyKey: itemKey, Model: a.Model, Provider: anyProvider()}, "chat.completions")
		if err != nil {
			t.Fatalf("marked AuthorizeWithRoute: %v", err)
		}
		if sealedAuth.async != nil || c.AsyncSettlementNegotiated(sealedAuth) {
			t.Fatal("a sealed authorization bound an asynchronous settlement")
		}
		control, err := c.AuthorizeWithRoute(context.Background(), "key", &qtypes.OpenAIChatRequest{IdempotencyKey: itemKey, Model: a.Model, Provider: anyProvider()}, "chat.completions")
		if err != nil {
			t.Fatalf("unmarked AuthorizeWithRoute: %v", err)
		}
		if !c.AsyncSettlementNegotiated(control) {
			t.Fatal("control: the unmarked authorization did not bind the offered settlement")
		}
		mu.Lock()
		defer mu.Unlock()
		if !reflect.DeepEqual(modes, []string{"", "async-v1"}) {
			t.Fatalf("settlement mode headers = %q, want none for the sealed authorize and async-v1 for the control", modes)
		}
	})

	t.Run("shadow settlement", func(t *testing.T) {
		setShadowRevision(t)
		t.Setenv("TR_ASYNC_SETTLE_SHADOW", "on")
		t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", "on")
		t.Setenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS", fixtureKeyring)
		_, source := shadowAuth(t)
		source.RouteType = "chat.completions"
		var mu sync.Mutex
		var modes []string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			modes = append(modes, r.Header.Get(asyncSettlementHeader))
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": source})
		}))
		defer server.Close()
		c := New(server.URL, "test", server.Client())

		sealedAuth, err := c.AuthorizeWithRoute(marked, "test", &qtypes.OpenAIChatRequest{Model: source.Model, IdempotencyKey: itemKey, Provider: anyProvider()}, "chat.completions")
		if err != nil {
			t.Fatalf("marked AuthorizeWithRoute: %v", err)
		}
		if sealedAuth.shadowSettlement != nil || sealedAuth.async != nil {
			t.Fatal("a sealed authorization retained a shadow settlement")
		}
		control, err := c.AuthorizeWithRoute(context.Background(), "test", &qtypes.OpenAIChatRequest{Model: source.Model, IdempotencyKey: itemKey, Provider: anyProvider()}, "chat.completions")
		if err != nil {
			t.Fatalf("unmarked AuthorizeWithRoute: %v", err)
		}
		if control.shadowSettlement == nil {
			t.Fatal("control: the unmarked authorization did not retain the offered shadow settlement")
		}
		mu.Lock()
		defer mu.Unlock()
		if !reflect.DeepEqual(modes, []string{"", "async-v1"}) {
			t.Fatalf("settlement mode headers = %q, want none for the sealed authorize and async-v1 for the control", modes)
		}
	})

	t.Run("shadow settlement of an embeddings item", func(t *testing.T) {
		old := ShadowBuildRevision
		ShadowBuildRevision = strings.Repeat("a", 40)
		t.Cleanup(func() { ShadowBuildRevision = old })
		t.Setenv("TR_ASYNC_SETTLE_SHADOW", "on")
		t.Setenv("TR_ASYNC_SETTLE_NEGOTIATE", "off")
		a := v2Authorization(t, shadowV2Variants(t, "authorize_excluded")[0])
		proof := v2String(t, a.BillingShadowExclusion)
		parts := strings.Split(proof, ".")
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatalf("decode exclusion claims: %v", err)
		}
		claims := v2Object(t, raw)
		claims["requested_route"], _ = json.Marshal("embeddings")
		raw, _ = canonicalShadow(claims)
		parts[1] = base64.RawURLEncoding.EncodeToString(raw)
		a.BillingShadowExclusion, _ = json.Marshal(strings.Join(parts, "."))
		reply, _ := json.Marshal(map[string]any{"data": v2WireAuthorization(a)})
		c := New("https://trustedrouter.com", "test", &http.Client{Transport: shadowV2Transport(func(*http.Request) (*http.Response, error) {
			return v2Reply(string(reply)), nil
		})})

		sealedAuth, err := c.AuthorizeEmbeddings(marked, "key", &qtypes.EmbeddingRequest{Model: "fixture", IdempotencyKey: itemKey, Provider: anyProvider()}, 1)
		if err != nil {
			t.Fatalf("marked AuthorizeEmbeddings: %v", err)
		}
		if sealedAuth.shadowSettlement != nil {
			t.Fatal("a sealed embeddings authorization retained a shadow settlement")
		}
		control, err := c.AuthorizeEmbeddings(context.Background(), "key", &qtypes.EmbeddingRequest{Model: "fixture", IdempotencyKey: itemKey, Provider: anyProvider()}, 1)
		if err != nil {
			t.Fatalf("unmarked AuthorizeEmbeddings: %v", err)
		}
		if control.shadowSettlement == nil {
			t.Fatal("control: the unmarked embeddings authorization did not retain the offered shadow settlement")
		}
	})
}

// TestSealedItemTagsAreNeitherRequiredNorAdopted: a sealed item's tags are
// not sent, so its authorization is neither refused by a control plane that
// cannot tag nor given the control plane's tags; the same calls unmarked
// are.
func TestSealedItemTagsAreNeitherRequiredNorAdopted(t *testing.T) {
	const itemKey = "tr-batch:batch_x:3"
	var mu sync.Mutex
	version := 0
	var refunds int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			encoded, _ := json.Marshal(map[string]any{"data": map[string]any{
				"authorization_id": "auth_tags", "workspace_id": "ws_1", "api_key_hash": "key_1",
				"model": "test/model", "endpoint_id": "test/model@test/prepaid", "provider": "test",
				"usage_type": "Credits", "limit_usage_type": "Credits", "route_candidates": []any{},
				"request_metadata_version": version, "tags": map[string]string{"env": "control_plane_tag"},
			}})
			_, _ = w.Write(encoded)
		case "/internal/gateway/refund":
			refunds++
			_, _ = io.WriteString(w, `{"data":{"settled":false}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer server.Close()
	client := New(server.URL, "internal-token", server.Client())
	marked := WithSealedItem(context.Background(), "batch_x", 3)
	setVersion := func(v int) {
		mu.Lock()
		version = v
		mu.Unlock()
	}
	tagsJSON := func(tags *qtypes.RequestTags) string {
		encoded, err := json.Marshal(tags)
		if err != nil {
			t.Fatalf("marshal tags: %v", err)
		}
		return string(encoded)
	}
	authorize := map[string]func(context.Context, *qtypes.RequestTags) (*Authorization, *qtypes.RequestTags, error){
		"chat": func(ctx context.Context, tags *qtypes.RequestTags) (*Authorization, *qtypes.RequestTags, error) {
			req := &qtypes.OpenAIChatRequest{Model: "test/model", IdempotencyKey: itemKey, Tags: tags, Provider: anyProvider()}
			auth, err := client.AuthorizeWithRoute(ctx, "bearer", req, "chat.completions")
			return auth, req.Tags, err
		},
		"embeddings": func(ctx context.Context, tags *qtypes.RequestTags) (*Authorization, *qtypes.RequestTags, error) {
			req := &qtypes.EmbeddingRequest{Model: "test/model", IdempotencyKey: itemKey, Tags: tags, Provider: anyProvider()}
			auth, err := client.AuthorizeEmbeddings(ctx, "bearer", req, 10)
			return auth, req.Tags, err
		},
	}
	for _, name := range []string{"chat", "embeddings"} {
		call := authorize[name]

		setVersion(0)
		itemTags := qtypes.NewRequestTags(qtypes.TagMap{"env": "item_tag"})
		if auth, tags, err := call(marked, itemTags); err != nil || auth == nil || tags != itemTags {
			t.Fatalf("%s: marked authorize from a control plane that cannot tag = (%v, %s, %v), want the authorization and the item's own tags", name, auth, tagsJSON(tags), err)
		}
		if auth, _, err := call(context.Background(), qtypes.NewRequestTags(qtypes.TagMap{"env": "item_tag"})); auth != nil {
			t.Fatalf("%s: control: unmarked authorize with tags from a control plane that cannot tag returned auth", name)
		} else {
			assertControlPlaneError(t, err, http.StatusServiceUnavailable, "request_metadata_unavailable")
		}

		setVersion(1)
		itemTags = qtypes.NewRequestTags(qtypes.TagMap{"env": "item_tag"})
		if auth, tags, err := call(marked, itemTags); err != nil || auth == nil || tags != itemTags {
			t.Fatalf("%s: marked authorize from a control plane that tags = (%v, %s, %v), want the authorization and the item's own tags", name, auth, tagsJSON(tags), err)
		}
		if _, tags, err := call(context.Background(), qtypes.NewRequestTags(qtypes.TagMap{"env": "item_tag"})); err != nil || tagsJSON(tags) != `{"env":"control_plane_tag"}` {
			t.Fatalf("%s: control: unmarked authorize took tags %s (%v), want the control plane's", name, tagsJSON(tags), err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if refunds != 2 {
		t.Fatalf("refunds = %d, want 2 (one per unmarked call refused for its tags)", refunds)
	}
}

// TestSealedItemTakesNoLocalAdmission: a sealed item is never admitted locally
// ahead of its authorization. An item of a batch that was created before items
// had a level shows it: its request is the one that is admitted unmarked. One
// that names its level goes on to the authorization too, and local admission is
// not even asked: a host for confidential providers alone would refuse the lower
// level there. One without a level, as SealedItemRouting never leaves it, is
// refused here as it is there.
func TestSealedItemTakesNoLocalAdmission(t *testing.T) {
	const itemKey = "tr-batch:batch_x:3"
	ctx := fixedStageCContext()
	item := WithSealedItem(ctx, "batch_x", 3)
	client, _, _ := stageCAdmissionClient(t, "admission_accepted_response.json", http.StatusOK, nil)
	prepare := func(ctx context.Context, level string) (*SpendLeaseAdmissionPlan, error) {
		req := stageCFixtureRequest()
		req.IdempotencyKey = itemKey
		req.Provider.MinPrivacy = level
		return client.PrepareSpendLeaseAdmission(ctx, "stage-c-fixture-bearer", req, "chat.completions", time.UnixMilli(2_000_000_005_000))
	}
	for _, tc := range []struct {
		name, level string
		ctx         context.Context
	}{
		{"an earlier batch", "", WithSealedItemJob(item, [sha256.Size]byte{3}, sealedLevelFrom-1)},
		{"open", "open", item},
		{"confidential", "confidential", item},
		{"open on a confidential host", "open", WithSealedItem(WithConfidentialOnly(ctx), "batch_x", 3)},
	} {
		if plan, err := prepare(tc.ctx, tc.level); plan != nil || err != nil {
			t.Fatalf("%s: marked PrepareSpendLeaseAdmission = (%#v, %v), want (nil, nil)", tc.name, plan, err)
		}
	}
	if plan, err := prepare(WithConfidentialOnly(ctx), "open"); plan != nil || err == nil {
		t.Fatalf("control: unmarked PrepareSpendLeaseAdmission on a confidential host = (%#v, %v), want a refusal", plan, err)
	}
	if plan, err := prepare(item, ""); plan != nil {
		t.Fatalf("marked PrepareSpendLeaseAdmission without a level = %#v, want none", plan)
	} else {
		assertControlPlaneError(t, err, http.StatusBadRequest, "sealed_route_unavailable")
	}
	if plan, err := prepare(ctx, ""); err != nil || plan == nil || plan.Local == nil {
		t.Fatalf("control: unmarked PrepareSpendLeaseAdmission = (%#v, %v), want a local plan", plan, err)
	}
}

// TestSealedItemOfANilContext: a nil context carries no sealed item.
func TestSealedItemOfANilContext(t *testing.T) {
	var ctx context.Context
	if batchID, index, ok := SealedItem(ctx); ok || batchID != "" || index != 0 {
		t.Fatalf("SealedItem(nil) = (%q, %d, %v), want (\"\", 0, false)", batchID, index, ok)
	}
}

// TestRecordSealedItemChargeKeepsAKnownCost: the charge the gateway reports
// for a sealed item once it has priced the settlement is kept under the
// item's mark: the token counts settled and the reported cost, which is then
// known, beside what the control plane answered for the settlement. A report
// without a cost changes nothing, a known cost included, and an explicit zero
// is a known cost. An unmarked context keeps nothing.
func TestRecordSealedItemChargeKeepsAKnownCost(t *testing.T) {
	usage := Usage{InputTokens: 12, OutputTokens: 4}
	unmarked := context.Background()
	RecordSealedItemCharge(unmarked, usage, &SettleResult{CostMicrodollars: 31, CostMicrodollarsKnown: true})
	if got, ok := SealedItemSettlement(unmarked); ok {
		t.Fatalf("an unmarked context keeps %+v", got)
	}

	marked := WithSealedItem(context.Background(), "batch_charge", 1)
	RecordSealedItemCharge(marked, usage, &SettleResult{GenerationID: "gen_1"})
	if got, ok := SealedItemSettlement(marked); ok {
		t.Fatalf("a report without a cost was kept: %+v", got)
	}
	recordSealedSettlement(marked, usage, &SettleResult{FinalizationOutcome: "pending", UsageType: "Credits", GenerationID: "gen_1", Provider: "test", Region: "us-central1"})
	answered := SealedSettlement{InputTokens: 12, OutputTokens: 4, UsageType: "Credits", GenerationID: "gen_1", Provider: "test", Region: "us-central1"}
	if got, ok := SealedItemSettlement(marked); !ok || got != answered {
		t.Fatalf("the control plane's answer kept = (%+v, %v), want %+v", got, ok, answered)
	}
	priced, zero := answered, answered
	priced.CostMicrodollars, priced.CostKnown = 31, true
	zero.CostKnown = true
	steps := []struct {
		name   string
		usage  Usage
		report *SettleResult
		want   SealedSettlement
	}{
		{"a report with a cost", usage, &SettleResult{CostMicrodollars: 31, CostMicrodollarsKnown: true}, priced},
		{"a later report without a cost", Usage{InputTokens: 12, OutputTokens: 5}, &SettleResult{Region: "europe-west4"}, priced},
		{"a report of an explicit zero", usage, &SettleResult{CostMicrodollarsKnown: true}, zero},
	}
	for _, step := range steps {
		RecordSealedItemCharge(marked, step.usage, step.report)
		if got, ok := SealedItemSettlement(marked); !ok || got != step.want {
			t.Fatalf("after %s: SealedItemSettlement = (%+v, %v), want %+v", step.name, got, ok, step.want)
		}
	}
}
