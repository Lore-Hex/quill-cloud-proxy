package trustedrouter

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// sealedBodiesServer records every body sent to it, by path, and answers as
// the control plane does.
type sealedBodiesServer struct {
	server *httptest.Server
	mu     sync.Mutex
	bodies map[string][][]byte
}

func newSealedBodiesServer(t *testing.T) *sealedBodiesServer {
	t.Helper()
	s := &sealedBodiesServer{bodies: map[string][][]byte{}}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read %s: %v", r.URL.Path, err)
		}
		s.mu.Lock()
		s.bodies[r.URL.Path] = append(s.bodies[r.URL.Path], raw)
		s.mu.Unlock()
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			_, _ = io.WriteString(w, `{"data":{"authorization_id":"auth_1","workspace_id":"ws_1","api_key_hash":"key_1","model":"test/model","endpoint_id":"test/model@test/prepaid","provider":"test-provider","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`)
		case "/internal/gateway/settle":
			_, _ = io.WriteString(w, `{"data":{"settled":true,"authorization_id":"auth_1","disposition":"finalized","finalization_outcome":"settled","generation_id":"gen_1","cost_microdollars":9,"usage_type":"Credits","model":"test/model","provider":"test","region":"us-central1"}}`)
		case "/internal/gateway/refund":
			_, _ = io.WriteString(w, `{"data":{"settled":false}}`)
		case "/internal/gateway/validate":
			_, _ = io.WriteString(w, `{"data":{"workspace_id":"ws_1","api_key_hash":"key_1"}}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.server.Close)
	return s
}

func (s *sealedBodiesServer) client() *Client {
	client := New(s.server.URL, "internal-token", s.server.Client())
	client.region = "us-central1"
	return client
}

func (s *sealedBodiesServer) sent(path string) [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][]byte(nil), s.bodies[path]...)
}

func (s *sealedBodiesServer) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	total := 0
	for _, bodies := range s.bodies {
		total += len(bodies)
	}
	return total
}

// markedProvider is a provider object with every routing preference the
// control plane defines, and a label in every place one could be written: a
// member the control plane does not define, members nested in one, and an
// unlisted member of each object it does define.
func markedProvider() *qtypes.ProviderRouting {
	allow, require, zdr := false, true, true
	return &qtypes.ProviderRouting{
		Order:                  []string{"test-provider", "other-provider"},
		AllowFallbacks:         &allow,
		RequireParameters:      &require,
		DataCollection:         "deny",
		MinPrivacy:             "no_store",
		Jurisdiction:           "us",
		Country:                "US",
		HeadquartersCountry:    "US",
		ProviderCountry:        "US",
		Usage:                  "credits",
		UsageType:              "Credits",
		Billing:                "prepaid",
		Only:                   []string{"test-provider"},
		Ignore:                 []string{"ignored-provider"},
		ZDR:                    &zdr,
		Options:                map[string]any{"user": "marker_options_user"},
		PreferredMaxLatency:    map[string]any{"p50": 2, "metadata": map[string]any{"user": "marker_latency_metadata"}},
		PreferredMinThroughput: map[string]any{"p90": 10, "label": "marker_throughput"},
		Quantizations:          []string{"marker_quantization"},
		MaxPrice:               map[string]any{"prompt": "0.5", "completion": 1, "label": "marker_price"},
		Sort:                   map[string]any{"by": "price", "partition": "none", "label": "marker_sort"},
	}
}

// markedProviderKept is what a sealed item's authorization keeps of
// markedProvider: every routing preference the control plane defines, as it
// was written, and nothing else.
var markedProviderKept = map[string]any{
	"preferred_max_latency":    map[string]any{"p50": float64(2)},
	"preferred_min_throughput": map[string]any{"p90": float64(10)},
	"order":                    []any{"test-provider", "other-provider"},
	"allow_fallbacks":          false,
	"require_parameters":       true,
	"data_collection":          "deny",
	"min_privacy":              "no_store",
	"jurisdiction":             "us",
	"country":                  "US",
	"headquarters_country":     "US",
	"provider_country":         "US",
	"usage":                    "credits",
	"usage_type":               "Credits",
	"billing":                  "prepaid",
	"only":                     []any{"test-provider"},
	"ignore":                   []any{"ignored-provider"},
	"zdr":                      true,
	"max_price":                map[string]any{"prompt": "0.5", "completion": float64(1)},
	"sort":                     map[string]any{"by": "price", "partition": "none"},
}

// sealedBodyPaths are the member paths a sealed item's control-plane bodies
// may hold, written out here as literals: an element of a list is "[]".
var sealedBodyPaths = map[string]map[string]bool{
	"/internal/gateway/validate": setOf("api_key_lookup_hash", "route_type"),
	"/internal/gateway/authorize": setOf(
		"api_key_lookup_hash", "model", "models", "models[]", "estimated_input_tokens",
		"max_output_tokens", "max_tokens", "region", "route_type", "idempotency_key",
		"idempotency_key_source", "stream", "allow_fallbacks", "service_tier",
		"requested_parameters", "requested_parameters[]", "input_modalities", "input_modalities[]",
		"inference_receipt", "rampart_applied", "additional_cost_reservation_microdollars", "app",
		"invocation_nonce", "gateway_request_id",
		"spend_lease_echo", "spend_lease_echo.lease_id", "spend_lease_echo.state",
		"spend_lease_echo.remaining_micro", "spend_lease_echo.enclave_estimate_micro",
		"spend_lease_echo.catalog_version", "spend_lease_echo.would_admit",
		"provider.preferred_max_latency", "provider.preferred_max_latency.p50",
		"provider.preferred_min_throughput", "provider.preferred_min_throughput.p90",
		"provider", "provider.allow_fallbacks", "provider.billing", "provider.country",
		"provider.data_collection", "provider.headquarters_country", "provider.ignore", "provider.ignore[]",
		"provider.jurisdiction", "provider.max_price", "provider.max_price.prompt", "provider.max_price.completion",
		"provider.min_privacy", "provider.only", "provider.only[]", "provider.order", "provider.order[]",
		"provider.provider_country", "provider.require_parameters", "provider.sort", "provider.sort.sort",
		"provider.sort.strategy", "provider.sort.by", "provider.sort.partition", "provider.usage",
		"provider.usage_type", "provider.zdr",
	),
	"/internal/gateway/settle": setOf(
		"authorization_id", "gateway_request_id", "request_id", "status", "finish_reason", "streamed",
		"usage_estimated", "elapsed_seconds", "selected_model", "selected_endpoint", "route_type", "app",
		"actual_input_tokens", "actual_output_tokens", "reasoning_tokens", "price_tier_input_tokens",
		"cache_read_input_tokens", "cache_creation_input_tokens", "cache_creation_1h_input_tokens",
		"additional_cost_microdollars", "service_tier",
	),
	"/internal/gateway/refund": setOf(
		"authorization_id", "gateway_request_id", "error_status", "error_type", "elapsed_seconds",
		"streamed", "selected_model", "selected_endpoint", "route_type", "app",
	),
}

func setOf(paths ...string) map[string]bool {
	set := make(map[string]bool, len(paths))
	for _, path := range paths {
		set[path] = true
	}
	return set
}

// bodyMemberPaths walks a decoded JSON value and returns the path of every
// member in it, at every depth.
func bodyMemberPaths(prefix string, value any, out map[string]bool) {
	switch typed := value.(type) {
	case map[string]any:
		for name, member := range typed {
			path := name
			if prefix != "" {
				path = prefix + "." + name
			}
			out[path] = true
			bodyMemberPaths(path, member, out)
		}
	case []any:
		for _, element := range typed {
			out[prefix+"[]"] = true
			bodyMemberPaths(prefix+"[]", element, out)
		}
	}
}

// TestSealedItemBodiesHoldOnlyListedMembersAtEveryDepth: every body a sealed
// item sends to the control plane (key validation, chat, messages and
// embeddings authorizations, settlement, refund) holds, at every depth, only
// members on the literal list above, and no label written anywhere in the
// request. The provider object keeps the routing preferences the control
// plane defines and drops the rest, nested members included.
func TestSealedItemBodiesHoldOnlyListedMembersAtEveryDepth(t *testing.T) {
	const itemKey = "tr-batch:batch_depth:3"
	maxTokens := 32
	server := newSealedBodiesServer(t)
	client := server.client()
	ctx := WithSealedItem(WithRequestLogID(context.Background(), "rlog_0123456789abcdef0123456789abcdef"), "batch_depth", 3)

	if _, err := client.ValidateKeyInfo(ctx, "bearer", "/v1/chat/completions"); err != nil {
		t.Fatalf("ValidateKeyInfo: %v", err)
	}
	var auths []*Authorization
	for _, route := range []string{"chat.completions", "messages"} {
		auth, err := client.AuthorizeWithRoute(ctx, "bearer", &qtypes.OpenAIChatRequest{
			Model:          "test/model",
			MaxTokens:      &maxTokens,
			Messages:       []qtypes.OpenAIChatMessage{{Role: "user", Content: "marker_prompt"}},
			IdempotencyKey: itemKey,
			Provider:       markedProvider(),
			User:           "marker_user",
			Metadata:       map[string]any{"marker_metadata": "marker_metadata"},
		}, route)
		if err != nil {
			t.Fatalf("AuthorizeWithRoute(%s): %v", route, err)
		}
		auths = append(auths, auth)
	}
	if _, err := client.AuthorizeEmbeddingsWithRoute(ctx, "bearer", &qtypes.EmbeddingRequest{
		Model:          "test/embed",
		Input:          "marker_embed_input",
		IdempotencyKey: itemKey,
		Provider:       markedProvider(),
		User:           "marker_user",
	}, 4, "embeddings"); err != nil {
		t.Fatalf("AuthorizeEmbeddingsWithRoute: %v", err)
	}
	if _, err := client.Settle(ctx, auths[0], Usage{
		RequestID: "req_1", InputTokens: 4, OutputTokens: 2, RouteType: "chat.completions",
		User: "marker_user", Metadata: map[string]any{"marker_metadata": "marker_metadata"},
		Trace: map[string]any{"marker_trace": "marker_trace"},
	}); err != nil {
		t.Fatalf("Settle: %v", err)
	}
	if err := client.Refund(ctx, auths[1], 502, "provider_error", 0.5, map[string]any{"marker_metadata": "marker_metadata"}); err != nil {
		t.Fatalf("Refund: %v", err)
	}

	for path, allowed := range sealedBodyPaths {
		bodies := server.sent(path)
		if len(bodies) == 0 {
			t.Fatalf("no body was sent to %s", path)
		}
		for _, raw := range bodies {
			if strings.Contains(string(raw), "marker_") {
				t.Errorf("%s body holds a label: %s", path, raw)
			}
			var decoded any
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatalf("%s body: %v", path, err)
			}
			found := map[string]bool{}
			bodyMemberPaths("", decoded, found)
			var unlisted []string
			for member := range found {
				if !allowed[member] {
					unlisted = append(unlisted, member)
				}
			}
			sort.Strings(unlisted)
			if len(unlisted) > 0 {
				t.Errorf("%s body holds members not on the list: %v", path, unlisted)
			}
		}
	}

	// Every routing preference the control plane defines is kept, each as it
	// was written; a sort written as a string is kept as one.
	encodedWant, _ := json.Marshal(markedProviderKept)
	for i, raw := range server.sent("/internal/gateway/authorize") {
		var authorize map[string]any
		if err := json.Unmarshal(raw, &authorize); err != nil {
			t.Fatal(err)
		}
		encodedGot, _ := json.Marshal(authorize["provider"])
		if string(encodedGot) != string(encodedWant) {
			t.Fatalf("authorization %d: provider = %s, want %s", i, encodedGot, encodedWant)
		}
	}
	server = newSealedBodiesServer(t)
	if _, err := server.client().AuthorizeWithRoute(ctx, "bearer", &qtypes.OpenAIChatRequest{
		Model:          "test/model",
		Messages:       []qtypes.OpenAIChatMessage{{Role: "user", Content: "hello"}},
		IdempotencyKey: itemKey,
		Provider:       &qtypes.ProviderRouting{MinPrivacy: "open", Sort: "price"},
	}, "chat.completions"); err != nil {
		t.Fatalf("AuthorizeWithRoute with a sort string: %v", err)
	}
	if bodies := server.sent("/internal/gateway/authorize"); len(bodies) != 1 || !strings.Contains(string(bodies[0]), `"provider":{"min_privacy":"open","sort":"price"}`) {
		t.Fatalf("authorize bodies = %q, want the sort string kept", bodies)
	}
}

// TestSealedItemBodyRefusesARoutingPreferenceOfAnotherType: a routing
// preference the control plane defines, whose value has another type, is
// not dropped, which could widen the request: the authorization is refused
// before anything is sent. The same request unmarked is sent as it is.
func TestSealedItemBodyRefusesARoutingPreferenceOfAnotherType(t *testing.T) {
	request := func() *qtypes.OpenAIChatRequest {
		return &qtypes.OpenAIChatRequest{
			Model:          "test/model",
			Messages:       []qtypes.OpenAIChatMessage{{Role: "user", Content: "hello"}},
			IdempotencyKey: "tr-batch:batch_typed:0",
			Provider: &qtypes.ProviderRouting{
				Only:       []string{"test-provider"},
				MinPrivacy: "open",
				MaxPrice:   map[string]any{"prompt": map[string]any{"amount": "0.5"}},
			},
		}
	}
	server := newSealedBodiesServer(t)
	marked := WithSealedItem(context.Background(), "batch_typed", 0)
	_, err := server.client().AuthorizeWithRoute(marked, "bearer", request(), "chat.completions")
	var refused *ControlPlaneError
	if !errors.As(err, &refused) || refused.StatusCode != http.StatusBadRequest || refused.Path != "/internal/gateway/authorize" {
		t.Fatalf("marked authorization = %v, want a 400 refusal before the call", err)
	}
	if calls := server.calls(); calls != 0 {
		t.Fatalf("control-plane calls = %d, want none", calls)
	}
	if _, err := server.client().AuthorizeWithRoute(context.Background(), "bearer", request(), "chat.completions"); err != nil {
		t.Fatalf("unmarked authorization: %v", err)
	}
	if bodies := server.sent("/internal/gateway/authorize"); len(bodies) != 1 || !strings.Contains(string(bodies[0]), `"amount":"0.5"`) {
		t.Fatalf("unmarked authorize bodies = %q, want the price as written", bodies)
	}
}

// TestSealedItemRouteSentIsTheRouteChecked: the client checks a sealed
// item's route exactly as it puts it on the wire, and a sealed item settles
// and refunds under the route it was authorized for.
func TestSealedItemRouteSentIsTheRouteChecked(t *testing.T) {
	const itemKey = "tr-batch:batch_route:1"
	marked := WithSealedItem(context.Background(), "batch_route", 1)
	embeddings := func() *qtypes.EmbeddingRequest {
		return &qtypes.EmbeddingRequest{Model: "test/embed", Input: "hello", IdempotencyKey: itemKey, Provider: anyProvider()}
	}

	t.Run("an embeddings route with spaces is refused", func(t *testing.T) {
		server := newSealedBodiesServer(t)
		_, err := server.client().AuthorizeEmbeddingsWithRoute(marked, "bearer", embeddings(), 2, " embeddings ")
		var refused *ControlPlaneError
		if !errors.As(err, &refused) || refused.Type != "sealed_route_unavailable" {
			t.Fatalf("padded route = %v, want sealed_route_unavailable", err)
		}
		if calls := server.calls(); calls != 0 {
			t.Fatalf("control-plane calls = %d, want none", calls)
		}
	})

	t.Run("an embeddings item without a route is authorized as embeddings", func(t *testing.T) {
		server := newSealedBodiesServer(t)
		if _, err := server.client().AuthorizeEmbeddingsWithRoute(marked, "bearer", embeddings(), 2, ""); err != nil {
			t.Fatalf("AuthorizeEmbeddingsWithRoute: %v", err)
		}
		var body map[string]any
		if err := json.Unmarshal(server.sent("/internal/gateway/authorize")[0], &body); err != nil {
			t.Fatal(err)
		}
		if body["route_type"] != "embeddings" {
			t.Fatalf("route_type = %v, want embeddings", body["route_type"])
		}
	})

	t.Run("key validation under another route is refused", func(t *testing.T) {
		server := newSealedBodiesServer(t)
		for _, route := range []string{"designs", " /v1/chat/completions", "/v1/messages", ""} {
			_, err := server.client().ValidateKeyInfo(marked, "bearer", route)
			var refused *ControlPlaneError
			if !errors.As(err, &refused) || refused.Type != "sealed_route_unavailable" {
				t.Fatalf("ValidateKeyInfo(%q) = %v, want sealed_route_unavailable", route, err)
			}
		}
		if calls := server.calls(); calls != 0 {
			t.Fatalf("control-plane calls = %d, want none", calls)
		}
		for _, route := range []string{"/v1/chat/completions", "/v1/responses"} {
			if _, err := server.client().ValidateKeyInfo(marked, "bearer", route); err != nil {
				t.Fatalf("ValidateKeyInfo(%q): %v", route, err)
			}
		}
	})

	t.Run("a chat authorization settles and refunds as chat", func(t *testing.T) {
		server := newSealedBodiesServer(t)
		client := server.client()
		auth, err := client.AuthorizeWithRoute(marked, "bearer", &qtypes.OpenAIChatRequest{
			Model:          "test/model",
			Messages:       []qtypes.OpenAIChatMessage{{Role: "user", Content: "hello"}},
			IdempotencyKey: itemKey,
			Provider:       anyProvider(),
		}, "chat.completions")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Settle(marked, auth, Usage{RequestID: "req_1", InputTokens: 1, OutputTokens: 1, RouteType: "designs"}); err != nil {
			t.Fatalf("Settle: %v", err)
		}
		// A settlement retried after the request's context is gone is
		// still the item's: its authorization carries the mark.
		if _, err := client.Settle(context.Background(), auth, Usage{RequestID: "req_1", InputTokens: 1, OutputTokens: 1, RouteType: "designs"}); err != nil {
			t.Fatalf("Settle without the mark: %v", err)
		}
		auth.RouteType = "chat.completions"
		if err := client.Refund(marked, auth, 502, "provider_error", 0.1, nil); err != nil {
			t.Fatalf("Refund: %v", err)
		}
		for _, path := range []string{"/internal/gateway/settle", "/internal/gateway/refund"} {
			for _, raw := range server.sent(path) {
				var body map[string]any
				if err := json.Unmarshal(raw, &body); err != nil {
					t.Fatal(err)
				}
				if body["route_type"] != "chat.completions" {
					t.Fatalf("%s route_type = %v, want chat.completions", path, body["route_type"])
				}
			}
		}
		if got := len(server.sent("/internal/gateway/settle")); got != 2 {
			t.Fatalf("settlements = %d, want 2", got)
		}
	})
}

// TestSealedItemSettlementIsKeptUnderItsMark: a settlement made under a
// sealed item's mark is kept there, with the token counts it was sent and
// what the control plane answered it charged; an unmarked settlement and a
// failed one keep nothing.
func TestSealedItemSettlementIsKeptUnderItsMark(t *testing.T) {
	server := newSealedBodiesServer(t)
	client := server.client()
	marked := WithSealedItem(context.Background(), "batch_kept", 2)
	if _, ok := SealedItemSettlement(marked); ok {
		t.Fatal("a mark without a settlement reports one")
	}
	auth := &Authorization{AuthorizationID: "auth_kept", RouteType: "chat.completions"}
	if _, err := client.Settle(context.Background(), auth, Usage{RequestID: "req_0", InputTokens: 1, OutputTokens: 1}); err != nil {
		t.Fatal(err)
	}
	if _, ok := SealedItemSettlement(context.Background()); ok {
		t.Fatal("an unmarked context reports a settlement")
	}
	if _, err := client.Settle(marked, auth, Usage{RequestID: "req_1", InputTokens: 12, OutputTokens: 4}); err == nil {
		t.Fatal("ordinary authorization under item mark")
	}
	markedAuth, err := client.AuthorizeWithRoute(marked, "fixture", &qtypes.OpenAIChatRequest{Model: "example", IdempotencyKey: "tr-batch:batch_kept:2", Provider: anyProvider()}, "chat.completions")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Settle(marked, markedAuth, Usage{RequestID: "req_1", InputTokens: 12, OutputTokens: 4}); err != nil {
		t.Fatal(err)
	}
	want := SealedSettlement{InputTokens: 12, OutputTokens: 4, CostMicrodollars: 9, CostKnown: true, UsageType: "Credits", GenerationID: "gen_1", Provider: "test", Region: "us-central1"}
	if got, ok := SealedItemSettlement(marked); !ok || got != want {
		t.Fatalf("SealedItemSettlement = (%+v, %v), want %+v", got, ok, want)
	}

	failing := New("http://127.0.0.1:1", "internal-token", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"refused"}}`)), Header: http.Header{}}, nil
	})})
	other := WithSealedItem(context.Background(), "batch_kept", 3)
	otherAuth, err := client.AuthorizeWithRoute(other, "fixture", &qtypes.OpenAIChatRequest{Model: "example", IdempotencyKey: "tr-batch:batch_kept:3", Provider: anyProvider()}, "chat.completions")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failing.Settle(other, otherAuth, Usage{RequestID: "req_2", InputTokens: 1}); err == nil {
		t.Fatal("a refused settlement succeeded")
	}
	if got, ok := SealedItemSettlement(other); ok {
		t.Fatalf("a refused settlement was kept: %+v", got)
	}
}

// TestSealedItemMembersKeepOnlyValuesOfTheirType: each member of a sealed
// item's body is kept only with a value of its declared type, as a JSON
// decoder with numbers kept as written gives it; an object keeps its listed
// members and drops the rest, and refuses a listed member of another type.
func TestSealedItemMembersKeepOnlyValuesOfTheirType(t *testing.T) {
	object := keepSealedObject(map[string]sealedKeep{"listed": keepSealedString})
	either := keepSealedEither(keepSealedString, keepSealedBool)
	for _, tc := range []struct {
		name  string
		keep  sealedKeep
		value any
		want  any // nil: refused
	}{
		{"a string", keepSealedString, "text", "text"},
		{"a string given a number", keepSealedString, json.Number("1"), nil},
		{"a string given a list", keepSealedString, []any{"text"}, nil},
		{"a bool", keepSealedBool, true, true},
		{"a bool given a string", keepSealedBool, "true", nil},
		{"an integer", keepSealedInteger, json.Number("42"), json.Number("42")},
		{"an integer given a fraction", keepSealedInteger, json.Number("4.2"), nil},
		{"an integer given a string", keepSealedInteger, "42", nil},
		{"a number", keepSealedNumber, json.Number("4.2"), json.Number("4.2")},
		{"a number given a string", keepSealedNumber, "4.2", nil},
		{"a decimal as a number", keepSealedDecimal, json.Number("0.5"), json.Number("0.5")},
		{"a decimal as a string", keepSealedDecimal, "0.5", "0.5"},
		{"a decimal given words", keepSealedDecimal, "half", nil},
		{"a decimal given NaN", keepSealedDecimal, "NaN", nil},
		{"a decimal given infinity", keepSealedDecimal, "Inf", nil},
		{"a decimal given a bool", keepSealedDecimal, true, nil},
		{"a string list", keepSealedStringList, []any{"a", "b"}, []any{"a", "b"}},
		{"a string list given a number in it", keepSealedStringList, []any{"a", json.Number("1")}, nil},
		{"a string list given an object in it", keepSealedStringList, []any{map[string]any{"label": "x"}}, nil},
		{"a string list given a string", keepSealedStringList, "a", nil},
		{"an object", object, map[string]any{"listed": "x", "unlisted": "y"}, map[string]any{"listed": "x"}},
		{"an object with null", object, map[string]any{"listed": nil}, map[string]any{"listed": nil}},
		{"an object given a listed member of another type", object, map[string]any{"listed": json.Number("1")}, nil},
		{"an object given a string", object, "x", nil},
		{"either, the first", either, "x", "x"},
		{"either, the second", either, false, false},
		{"either given neither", either, json.Number("1"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.keep(tc.value)
			if tc.want == nil {
				if ok {
					t.Fatalf("kept %#v as %#v, want it refused", tc.value, got)
				}
				return
			}
			encodedGot, _ := json.Marshal(got)
			encodedWant, _ := json.Marshal(tc.want)
			if !ok || string(encodedGot) != string(encodedWant) {
				t.Fatalf("keep(%#v) = %s, %v; want %s", tc.value, encodedGot, ok, encodedWant)
			}
		})
	}
}
