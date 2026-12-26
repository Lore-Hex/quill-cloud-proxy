package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// routesFakeLLM keeps the providers that each call was given, in their order.
type routesFakeLLM struct {
	sealedFakeLLM
	given [][]string
	// told says of each call whether it was for confidential providers alone.
	told []bool
}

func (f *routesFakeLLM) note(ctx context.Context, options []llm.InvokeOptions) {
	providers := []string{}
	for _, option := range options {
		providers = append(providers, option.Provider)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.given = append(f.given, providers)
	f.told = append(f.told, trustedrouter.ConfidentialOnly(ctx))
}

func (f *routesFakeLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	f.note(ctx, options)
	return f.sealedFakeLLM.InvokeStreaming(ctx, req, body, out, options...)
}

func (f *routesFakeLLM) InvokeEmbedding(ctx context.Context, req *types.EmbeddingRequest, options ...llm.InvokeOptions) (*types.EmbeddingResponse, error) {
	f.note(ctx, options)
	return f.sealedFakeLLM.InvokeEmbedding(ctx, req, options...)
}

func offeredRoutes(providers ...string) []any {
	routes := []any{}
	for _, provider := range providers {
		routes = append(routes, map[string]any{
			"endpoint_id": "test/model@" + provider + "/prepaid", "model": "test/model", "upstream_model": "upstream-of-" + provider,
			"provider": provider, "usage_type": "Credits",
		})
	}
	return routes
}

// nearHelperRoute is a candidate for the one model of near-ai that is reached
// through a separate process.
func nearHelperRoute() []any {
	routes := offeredRoutes("near-ai")
	routes[0].(map[string]any)["upstream_model"] = "z-ai/glm-5.3-flash"
	return routes
}

// anyProviderMember lets a request go to every provider. An item that names no
// privacy level goes to confidential ones alone.
const anyProviderMember = `,"provider":{"min_privacy":"open"}`

// itemRequests has a request to each endpoint that an item can ask, with a place
// for more members.
var itemRequests = []struct{ endpoint, body string }{
	{"/v1/chat/completions", `{"model":"test/model","stream":false,"max_tokens":32,"messages":[{"role":"user","content":"hello"}]%s}`},
	{"/v1/responses", `{"model":"test/model","stream":false,"max_output_tokens":32,"input":"hello"%s}`},
	{"/v1/messages", `{"model":"test/model","stream":false,"max_tokens":32,"messages":[{"role":"user","content":"hello"}]%s}`},
	{"/v1/embeddings", `{"model":"test/model","input":"hello"%s}`},
}

// TestSealedItemIsSentOnlyWhereItCanGo: on every endpoint an item goes to the
// first provider of the control plane's list where the batch's check can be
// asked, and is settled as that provider's. When providers fail, it goes on with
// the others of that kind, in their order. An ordinary request has the whole
// list.
func TestSealedItemIsSentOnlyWhereItCanGo(t *testing.T) {
	const itemKey = "tr-batch:batch_routes:3"
	lookupHash := trustedrouter.LookupHash("sealed-routes-bearer")
	marked := trustedrouter.WithSealedItem(context.Background(), "batch_routes", 3)
	pause := sleepBeforeTransientRetry
	t.Cleanup(func() { sleepBeforeTransientRetry = pause })
	sleepBeforeTransientRetry = func(context.Context, time.Duration) error { return nil }
	for _, item := range itemRequests {
		run := func(t *testing.T, ctx context.Context, providerErr error) (given []string, settled string) {
			t.Helper()
			isolateProviderCircuits(t)
			cp := newSealedRecordingControlPlane(t, "privatemode", "test/model", false)
			cp.answerRouteCandidates(slices.Concat(offeredRoutes("privatemode", "test"), nearHelperRoute(), offeredRoutes("maple", "tinfoil")))
			backend := &routesFakeLLM{sealedFakeLLM: sealedFakeLLM{auctionFakeLLM: auctionFakeLLM{inputTokens: 11, outputTokens: 13, text: "fine", err: providerErr}}}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
			status, _, body, err := executor.Execute(ctx, lookupHash, item.endpoint, []byte(strings.Replace(item.body, "%s", anyProviderMember, 1)), itemKey)
			if err != nil || (providerErr == nil) != (status == http.StatusOK) {
				t.Fatalf("Execute = (%d, %s, %v)", status, body, err)
			}
			for _, call := range cp.snapshot() {
				if call.path == "/internal/gateway/settle" {
					settled += call.body["selected_endpoint"].(string)
				}
			}
			return slices.Concat(backend.given...), settled
		}
		t.Run(item.endpoint, func(t *testing.T) {
			// The embeddings client is given the list as a whole; the others
			// are asked one after the other.
			first := func(list []string) []string {
				if item.endpoint == "/v1/embeddings" {
					return list
				}
				return list[:1]
			}
			open, all := []string{"test", "maple", "tinfoil"}, []string{"privatemode", "test", "near-ai", "maple", "tinfoil"}
			if given, settled := run(t, marked, nil); !slices.Equal(given, first(open)) || settled != "test/model@test/prepaid" {
				t.Fatalf("the item was given to %v and settled as %q, want %v and test's", given, settled, first(open))
			}
			if given, settled := run(t, context.Background(), nil); !slices.Equal(given, first(all)) || settled != "test/model@privatemode/prepaid" {
				t.Fatalf("an ordinary request was given to %v and settled as %q, want %v and privatemode's", given, settled, first(all))
			}
			if item.endpoint == "/v1/embeddings" {
				return
			}
			failed := &upstreamerror.Error{Status: 529, Body: `{"error":{"message":"overloaded"}}`}
			if given, _ := run(t, marked, failed); !slices.Equal(slices.Compact(given), open) {
				t.Fatalf("an item whose providers fail was given to %v, want %v", given, open)
			}
			if given, _ := run(t, context.Background(), failed); !slices.Equal(slices.Compact(given), all) {
				t.Fatalf("an ordinary request whose providers fail was given to %v, want %v", given, all)
			}
		})
	}
}

// TestSealedItemThatCanGoNowhereIsAnswered: an item whose model is offered only
// by providers where the batch's check cannot be asked gets an answer that says
// so, on every endpoint, at no charge and without a call to a provider.
// It does not come back as a failure of the job (sendcheck.RefuseHelper).
func TestSealedItemThatCanGoNowhereIsAnswered(t *testing.T) {
	const itemKey = "tr-batch:batch_routes:3"
	lookupHash := trustedrouter.LookupHash("sealed-routes-bearer")
	for _, item := range itemRequests {
		for _, listed := range []bool{true, false} {
			isolateProviderCircuits(t)
			cp := newSealedRecordingControlPlane(t, "privatemode", "test/model", false)
			if listed {
				cp.answerRouteCandidates(append(offeredRoutes("privatemode"), nearHelperRoute()...))
			}
			backend := &routesFakeLLM{}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
			status, _, body, err := executor.Execute(trustedrouter.WithSealedItem(context.Background(), "batch_routes", 3), lookupHash, item.endpoint, []byte(strings.Replace(item.body, "%s", anyProviderMember, 1)), itemKey)
			if err != nil {
				t.Fatalf("%s: Execute: %v", item.endpoint, err)
			}
			var decoded struct {
				Error struct {
					Message, Type, Code, Source string
				}
			}
			if status != http.StatusBadRequest || json.Unmarshal(body, &decoded) != nil ||
				decoded.Error.Code != "sealed_route_unavailable" || decoded.Error.Type != "invalid_request_error" || decoded.Error.Source != "router" ||
				decoded.Error.Message != "no provider that takes sealed batch items offers this model under the request's routing preferences" {
				t.Fatalf("%s: status = %d body = %s, want 400 sealed_route_unavailable and why", item.endpoint, status, body)
			}
			if len(backend.given) != 0 {
				t.Fatalf("%s: a provider was called: %v", item.endpoint, backend.given)
			}
			var paths []string
			for _, call := range cp.snapshot() {
				paths = append(paths, call.path)
				if call.path == "/internal/gateway/refund" && (call.body["authorization_id"] != "auth_sealed_1" || call.body["error_type"] != "sealed_route_unavailable") {
					t.Fatalf("%s: refund = %s", item.endpoint, call.raw)
				}
			}
			if want := []string{"/internal/gateway/authorize", "/internal/gateway/refund"}; !slices.Equal(paths, want) {
				t.Fatalf("%s: control-plane calls = %v, want %v", item.endpoint, paths, want)
			}
		}
	}
}

// TestSealedItemWithoutFallbacksNeedsOneRoute: a list of several routes for a
// request that allows no fallbacks is a fault of the control plane. An item is
// refused then on every endpoint, whatever it could not take of the list, the
// hold is given back, and no provider is called.
func TestSealedItemWithoutFallbacksNeedsOneRoute(t *testing.T) {
	const itemKey = "tr-batch:batch_routes:3"
	lookupHash := trustedrouter.LookupHash("sealed-routes-bearer")
	for _, item := range itemRequests {
		isolateProviderCircuits(t)
		cp := newSealedRecordingControlPlane(t, "privatemode", "test/model", false)
		cp.answerRouteCandidates(offeredRoutes("privatemode", "test"))
		backend := &routesFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
		status, _, body, err := executor.Execute(trustedrouter.WithSealedItem(context.Background(), "batch_routes", 3), lookupHash, item.endpoint,
			[]byte(strings.Replace(item.body, "%s", `,"provider":{"allow_fallbacks":false,"min_privacy":"open"}`, 1)), itemKey)
		if err != nil || status != http.StatusBadGateway || !strings.Contains(string(body), "routing integrity check failed") || len(backend.given) != 0 {
			t.Fatalf("%s: Execute = (%d, %s, %v) with %d provider calls, want 502 and none", item.endpoint, status, body, err, len(backend.given))
		}
		var paths []string
		for _, call := range cp.snapshot() {
			paths = append(paths, call.path)
		}
		if want := []string{"/internal/gateway/authorize", "/internal/gateway/refund"}; !slices.Equal(paths, want) {
			t.Fatalf("%s: control-plane calls = %v, want %v", item.endpoint, paths, want)
		}
	}
}

// TestSealedEmbeddingsSettleWhereTheyWereInvoked: a route that needs a key of
// the caller's own is left out when that key cannot be read, and the embeddings
// client asks the next one. An item's settlement names that one. An ordinary
// request's still names the authorization's own, unless it asked for confidential
// providers alone (TestAConfidentialRequestGoesToTheAdmittedRoutes).
func TestSealedEmbeddingsSettleWhereTheyWereInvoked(t *testing.T) {
	unreadable := map[string]any{
		"endpoint_id": "test/model@tinfoil/prepaid", "model": "test/model", "upstream_model": "upstream-of-tinfoil", "provider": "tinfoil",
		"usage_type": "BYOK", "byok_provider": "tinfoil", "byok_secret_ref": "ref",
		"byok_encrypted_secret": map[string]any{"algorithm": byokcache.AlgorithmV2},
	}
	for _, tc := range []struct {
		name    string
		ctx     context.Context
		routes  []any
		settled string
	}{
		{"an ordinary request", context.Background(), append([]any{unreadable}, offeredRoutes("test")...), "test/model@tinfoil/prepaid"},
		{"an item", trustedrouter.WithSealedItem(context.Background(), "batch_routes", 3), append([]any{unreadable}, offeredRoutes("test")...), "test/model@test/prepaid"},
		{"an item after a route that it cannot take", trustedrouter.WithSealedItem(context.Background(), "batch_routes", 3), append(append(offeredRoutes("privatemode"), unreadable), offeredRoutes("test")...), "test/model@test/prepaid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateProviderCircuits(t)
			cp := newSealedRecordingControlPlane(t, tc.routes[0].(map[string]any)["provider"].(string), "test/model", false)
			cp.answerRouteCandidates(tc.routes)
			backend := &routesFakeLLM{}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
			status, _, body, err := executor.Execute(tc.ctx, trustedrouter.LookupHash("sealed-routes-bearer"), "/v1/embeddings", []byte(`{"model":"test/model","input":"hello"`+anyProviderMember+`}`), "tr-batch:batch_routes:3")
			if err != nil || status != http.StatusOK || len(backend.given) != 1 || !slices.Equal(backend.given[0], []string{"test"}) {
				t.Fatalf("Execute = (%d, %s, %v), given to %v; want 200 from test alone", status, body, err, backend.given)
			}
			settled := []any{}
			for _, call := range cp.snapshot() {
				if call.path == "/internal/gateway/settle" {
					settled = append(settled, call.body["selected_endpoint"], call.body["selected_model"])
				}
			}
			if want := []any{tc.settled, "test/model"}; !slices.Equal(settled, want) {
				t.Fatalf("settled as %v, want %v", settled, want)
			}
		})
	}
}

// TestControlPlanesRefusalKeepsItsShape: a refusal by the control plane that
// has the type of an item's own refusal is answered like every other one, for
// an ordinary request and for an item.
func TestControlPlanesRefusalKeepsItsShape(t *testing.T) {
	control := func(errorType string) string {
		return `{"error":{"type":"` + errorType + `","message":"as the control plane says it"}}`
	}
	for _, item := range itemRequests {
		for _, ctx := range []context.Context{context.Background(), trustedrouter.WithSealedItem(context.Background(), "batch_routes", 3)} {
			var answers []string
			for _, errorType := range []string{"bad_request", "sealed_route_unavailable"} {
				isolateProviderCircuits(t)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Retry-After", "7")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, control(errorType))
				}))
				defer server.Close()
				executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: &routesFakeLLM{}, gateway: trustedrouter.New(server.URL, "internal-token", server.Client())}
				status, _, body, err := executor.Execute(ctx, trustedrouter.LookupHash("sealed-routes-bearer"), item.endpoint, []byte(strings.Replace(item.body, "%s", anyProviderMember, 1)), "tr-batch:batch_routes:3")
				if err != nil || status != http.StatusBadRequest {
					t.Fatalf("%s: Execute = (%d, %s, %v), want 400", item.endpoint, status, body, err)
				}
				answers = append(answers, string(body))
			}
			if answers[0] != answers[1] || strings.Contains(answers[1], "sealed_route_unavailable") {
				t.Fatalf("%s: the control plane's refusals were answered %s and %s, want the same", item.endpoint, answers[0], answers[1])
			}
		}
	}
}

// TestSealedItemsRouteMemoryIsItsOwn: what the gateway remembers about the
// routes of a policy is kept apart for sealed items, which are offered fewer
// of them. The key of an ordinary request is the one it always was.
func TestSealedItemsRouteMemoryIsItsOwn(t *testing.T) {
	for _, name := range []string{"TR_REGION", "GCP_REGION", "AWS_REGION"} {
		t.Setenv(name, "")
	}
	req := &types.OpenAIChatRequest{Model: "test/model", Provider: &types.ProviderRouting{MinPrivacy: "confidential"}}
	ordinary := providerRouteMemoryKey(context.Background(), "sk-test", "chat.completions", req)
	if ordinary != "fa51bf3d51026d6f53fef79ca533318ceb58548e650b00c763276f67a497ff12" {
		t.Fatalf("the key of an ordinary request changed: %s", ordinary)
	}
	first := providerRouteMemoryKey(trustedrouter.WithSealedItem(context.Background(), "batch_a", 1), "sk-test", "chat.completions", req)
	second := providerRouteMemoryKey(trustedrouter.WithSealedItem(context.Background(), "batch_b", 2), "sk-test", "chat.completions", req)
	if first == "" || first == ordinary || first != second {
		t.Fatalf("keys of two items = %s and %s, want one of their own", first, second)
	}
}
