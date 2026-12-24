package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// routesFakeLLM keeps the providers that each call was given, in their order.
type routesFakeLLM struct {
	sealedFakeLLM
	given [][]string
}

func (f *routesFakeLLM) note(options []llm.InvokeOptions) {
	providers := []string{}
	for _, option := range options {
		providers = append(providers, option.Provider)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.given = append(f.given, providers)
}

func (f *routesFakeLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	f.note(options)
	return f.sealedFakeLLM.InvokeStreaming(ctx, req, body, out, options...)
}

func (f *routesFakeLLM) InvokeEmbedding(ctx context.Context, req *types.EmbeddingRequest, options ...llm.InvokeOptions) (*types.EmbeddingResponse, error) {
	f.note(options)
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

var itemRequests = []struct{ endpoint, body string }{
	{"/v1/chat/completions", `{"model":"test/model","stream":false,"max_tokens":32,"messages":[{"role":"user","content":"hello"}]%s}`},
	{"/v1/responses", `{"model":"test/model","stream":false,"max_output_tokens":32,"input":"hello"%s}`},
	{"/v1/messages", `{"model":"test/model","stream":false,"max_tokens":32,"messages":[{"role":"user","content":"hello"}]%s}`},
	{"/v1/embeddings", `{"model":"test/model","input":"hello"%s}`},
}

// TestSealedItemIsSentOnlyWhereItCanGo: on every endpoint an item goes to the
// first provider of the control plane's list that is not reached through a
// separate process, and is settled as that provider's. When providers fail, it
// goes on with the others that are not, in their order. An ordinary request
// has the whole list.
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
			cp := newSealedRecordingControlPlane(t, "maple", "test/model", false)
			cp.answerRouteCandidates(offeredRoutes("maple", "test", "privatemode", "tinfoil"))
			backend := &routesFakeLLM{sealedFakeLLM: sealedFakeLLM{auctionFakeLLM: auctionFakeLLM{inputTokens: 11, outputTokens: 13, text: "fine", err: providerErr}}}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
			status, _, body, err := executor.Execute(ctx, lookupHash, item.endpoint, []byte(strings.Replace(item.body, "%s", "", 1)), itemKey)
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
			open, all := []string{"test", "tinfoil"}, []string{"maple", "test", "privatemode", "tinfoil"}
			if given, settled := run(t, marked, nil); !slices.Equal(given, first(open)) || settled != "test/model@test/prepaid" {
				t.Fatalf("the item was given to %v and settled as %q, want %v and test's", given, settled, first(open))
			}
			if given, settled := run(t, context.Background(), nil); !slices.Equal(given, first(all)) || settled != "test/model@maple/prepaid" {
				t.Fatalf("an ordinary request was given to %v and settled as %q, want %v and maple's", given, settled, first(all))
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
// by providers that are reached through a separate process gets an answer that
// says so, on every endpoint, at no charge and without a call to a provider.
// It does not come back as a failure of the job (sendcheck.RefuseHelper).
func TestSealedItemThatCanGoNowhereIsAnswered(t *testing.T) {
	const itemKey = "tr-batch:batch_routes:3"
	lookupHash := trustedrouter.LookupHash("sealed-routes-bearer")
	for _, item := range itemRequests {
		for _, listed := range []bool{true, false} {
			isolateProviderCircuits(t)
			cp := newSealedRecordingControlPlane(t, "privatemode", "test/model", false)
			if listed {
				cp.answerRouteCandidates(offeredRoutes("privatemode", "maple"))
			}
			backend := &routesFakeLLM{}
			executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
			status, _, body, err := executor.Execute(trustedrouter.WithSealedItem(context.Background(), "batch_routes", 3), lookupHash, item.endpoint, []byte(strings.Replace(item.body, "%s", "", 1)), itemKey)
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

// TestSealedItemWithoutFallbacksStillNeedsOneRoute: a list of several routes
// for a request that allows no fallbacks is a fault of the control plane, and
// stays one for an item, whatever the item could not take of the list.
func TestSealedItemWithoutFallbacksStillNeedsOneRoute(t *testing.T) {
	const itemKey = "tr-batch:batch_routes:3"
	lookupHash := trustedrouter.LookupHash("sealed-routes-bearer")
	for _, item := range itemRequests[:2] {
		isolateProviderCircuits(t)
		cp := newSealedRecordingControlPlane(t, "maple", "test/model", false)
		cp.answerRouteCandidates(offeredRoutes("maple", "test"))
		backend := &routesFakeLLM{}
		executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: cp.gateway()}
		status, _, body, err := executor.Execute(trustedrouter.WithSealedItem(context.Background(), "batch_routes", 3), lookupHash, item.endpoint,
			[]byte(strings.Replace(item.body, "%s", `,"provider":{"allow_fallbacks":false}`, 1)), itemKey)
		if err != nil || status != http.StatusBadGateway || len(backend.given) != 0 {
			t.Fatalf("%s: Execute = (%d, %s, %v) with %d provider calls, want 502 and none", item.endpoint, status, body, err, len(backend.given))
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
