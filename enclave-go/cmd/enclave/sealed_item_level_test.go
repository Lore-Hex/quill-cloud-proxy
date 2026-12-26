package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// levelRequests has a request to each endpoint that an item can ask, with a
// place for more members, and the routes that the control plane offers for its
// model: a provider that is not confidential comes first.
var levelRequests = []struct {
	endpoint, model, body string
	offered               []string
}{
	{"/v1/chat/completions", levelChatModel, `{"model":"` + levelChatModel + `","stream":false,"max_tokens":32,"messages":[{"role":"user","content":"hello"}]%s}`, levelChatRoutes},
	{"/v1/responses", levelChatModel, `{"model":"` + levelChatModel + `","stream":false,"max_output_tokens":32,"input":"hello"%s}`, levelChatRoutes},
	{"/v1/messages", levelChatModel, `{"model":"` + levelChatModel + `","stream":false,"max_tokens":32,"messages":[{"role":"user","content":"hello"}]%s}`, levelChatRoutes},
	{"/v1/embeddings", "nomic-ai/nomic-embed-text", `{"model":"nomic-ai/nomic-embed-text","input":"hello"%s}`, []string{"parasail parasail-nomic", "tinfoil nomic-embed-text"}},
}

const (
	levelChatModel = "deepseek/deepseek-v4.1-flash-1214"
	levelSentence  = "A request of a sealed batch goes to confidential providers alone unless it names another provider.min_privacy."
	// levelFrom is 2026-12-27T00:00:00Z. The items of a batch that was created
	// before it have no level when they name none.
	levelFrom = 1_798_329_600
)

var levelChatRoutes = []string{"parasail parasail-deepseek", "tinfoil deepseek-v4-1-flash-1214", "maple deepseek-v4-1-flash-1214"}

// levelItem marks a context with an item of a managed sealed batch that was
// created when items without a level began to have one.
func levelItem() context.Context {
	return levelItemOf(levelFrom)
}

// levelItemOf is levelItem for a batch created at that time.
func levelItemOf(createdAt int64) context.Context {
	return trustedrouter.WithSealedItemJob(trustedrouter.WithSealedItem(context.Background(), "batch_level", 3), [32]byte{3}, createdAt)
}

// runForLevel runs one batch request with members added to its body. given are
// the providers that it was given to, and told is whether the provider layer
// knew that they had to be confidential ones, for each time it was asked.
func runForLevel(t *testing.T, ctx context.Context, gateway *trustedrouter.Client, endpoint, body, members string) (status int, answer []byte, given []string, told []bool) {
	t.Helper()
	isolateProviderCircuits(t)
	backend := &routesFakeLLM{}
	backend.inputTokens, backend.outputTokens, backend.text = 11, 13, "fine"
	executor := &batchEnclaveExecutor{registry: auth.New(nil), backend: backend, gateway: gateway}
	status, _, answer, err := executor.Execute(ctx, trustedrouter.LookupHash("sealed-level-bearer"), endpoint, []byte(strings.Replace(body, "%s", members, 1)), "tr-batch:batch_level:3")
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return status, answer, slices.Concat(backend.given...), backend.told
}

// TestSealedItemGoesToConfidentialProvidersUnlessItNamesAnotherLevel: on every
// endpoint the control plane is asked for confidential providers for an item
// that names no privacy level, whatever other preferences it has, and the item is
// given to one of them although another provider is offered first. The provider
// layer is told of the level as well, for its own check. A level that the item
// names is asked for instead, a lower one too. An ordinary batch's
// request is asked for with what it says and goes to the first provider. So does
// an item of a batch that was created before the rule: a gateway without the rule
// can have asked for it like that, and the control plane refuses another request
// for the same item.
func TestSealedItemGoesToConfidentialProvidersUnlessItNamesAnotherLevel(t *testing.T) {
	confidential := map[string]any{"min_privacy": "confidential"}
	for _, request := range levelRequests {
		for _, tc := range []struct {
			name, members string
			item          map[string]any // the preferences that an item is asked for with
			ordinary      map[string]any // and those of an ordinary batch's request
			first         string         // the item's first provider
		}{
			{"no preferences", ``, confidential, nil, "tinfoil"},
			{"preferences that are null", `,"provider":null`, confidential, nil, "tinfoil"},
			{"empty preferences", `,"provider":{}`, confidential, map[string]any{}, "tinfoil"},
			{"an empty level", `,"provider":{"min_privacy":""}`, confidential, map[string]any{}, "tinfoil"},
			{"another preference", `,"provider":{"data_collection":"deny"}`, map[string]any{"min_privacy": "confidential", "data_collection": "deny"}, map[string]any{"data_collection": "deny"}, "tinfoil"},
			{"open", `,"provider":{"min_privacy":"open"}`, map[string]any{"min_privacy": "open"}, map[string]any{"min_privacy": "open"}, "parasail"},
			{"zdr", `,"provider":{"min_privacy":"zdr"}`, map[string]any{"min_privacy": "zdr"}, map[string]any{"min_privacy": "zdr"}, "parasail"},
			{"confidential", `,"provider":{"min_privacy":"confidential"}`, confidential, confidential, "tinfoil"},
			{"trusted", `,"provider":{"min_privacy":"trusted"}`, map[string]any{"min_privacy": "trusted"}, map[string]any{"min_privacy": "trusted"}, "tinfoil"},
		} {
			t.Run(request.endpoint+", "+tc.name, func(t *testing.T) {
				send := func(ctx context.Context) (asked any, given []string, told []bool) {
					t.Helper()
					cp := newSealedRecordingControlPlane(t, "parasail", request.model, false)
					cp.answerRouteCandidates(offeredFor(request.model, request.offered...))
					status, answer, given, told := runForLevel(t, ctx, cp.gateway(), request.endpoint, request.body, tc.members)
					calls := cp.snapshot()
					if status != http.StatusOK || len(calls) != 2 || len(given) == 0 {
						t.Fatalf("status = %d after %d control-plane calls, given to %v: %s", status, len(calls), given, answer)
					}
					return calls[0].body["provider"], given, told
				}
				confidentialAlone := func(preferences map[string]any) []bool {
					level := preferences["min_privacy"]
					return []bool{level == "confidential" || level == "trusted"}
				}
				asked, given, told := send(levelItem())
				if !reflect.DeepEqual(asked, any(tc.item)) || given[0] != tc.first {
					t.Errorf("an item was asked for with %v and given to %v, want %v and first %s", asked, given, tc.item, tc.first)
				}
				if tc.first != "parasail" && slices.Contains(given, "parasail") {
					t.Errorf("an item was given to %v, want no provider without that level", given)
				}
				if want := confidentialAlone(tc.item); !slices.Equal(told, want) {
					t.Errorf("an item's provider layer was told %v of confidential providers alone, want %v", told, want)
				}
				for name, ctx := range map[string]context.Context{"an ordinary request": context.Background(), "an item of an earlier batch": levelItemOf(levelFrom - 1)} {
					asked, given, told = send(ctx)
					if tc.ordinary == nil && asked != nil || tc.ordinary != nil && !reflect.DeepEqual(asked, any(tc.ordinary)) {
						t.Errorf("%s was asked for with %v, want %v", name, asked, tc.ordinary)
					}
					if _, named := tc.ordinary["min_privacy"]; !named && given[0] != "parasail" {
						t.Errorf("%s was given to %v, want the first provider", name, given)
					}
					if want := confidentialAlone(tc.ordinary); !slices.Equal(told, want) {
						t.Errorf("the provider layer of %s was told %v of confidential providers alone, want %v", name, told, want)
					}
				}
			})
		}
	}
}

// TestSealedItemWithoutAConfidentialProviderIsRefused: an item that names no
// privacy level is refused, on every endpoint and without a charge, when no
// confidential provider has its model. No provider is asked, and the answer says
// that the item can name another level. It is the same whether the control plane
// finds none or offers one that this build does not know as confidential.
func TestSealedItemWithoutAConfidentialProviderIsRefused(t *testing.T) {
	message := func(t *testing.T, answer []byte) string {
		t.Helper()
		var decoded struct{ Error struct{ Message string } }
		if err := json.Unmarshal(answer, &decoded); err != nil {
			t.Fatalf("answer %s: %v", answer, err)
		}
		return decoded.Error.Message
	}
	for _, request := range levelRequests {
		t.Run(request.endpoint+", the control plane finds none", func(t *testing.T) {
			var asked []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				asked = append(asked, r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":{"type":"model_not_supported","message":"No route candidates match the requested provider filters"}}`)
			}))
			defer server.Close()
			status, answer, given, _ := runForLevel(t, levelItem(), trustedrouter.New(server.URL, "internal-token", server.Client()), request.endpoint, request.body, "")
			if want := "No route candidates match the requested provider filters. " + levelSentence; status != http.StatusBadRequest || message(t, answer) != want {
				t.Fatalf("answered %d %s, want 400 and %q", status, answer, want)
			}
			if len(given) != 0 || !slices.Equal(asked, []string{"/internal/gateway/authorize"}) {
				t.Fatalf("given to %v after %v, want one authorization alone", given, asked)
			}
		})
		t.Run(request.endpoint+", the control plane offers another", func(t *testing.T) {
			cp := newSealedRecordingControlPlane(t, "parasail", request.model, false)
			cp.answerRouteCandidates(offeredFor(request.model, request.offered[0]))
			status, answer, given, _ := runForLevel(t, levelItem(), cp.gateway(), request.endpoint, request.body, "")
			if want := "No verified Confidential route is available. " + levelSentence; status != http.StatusServiceUnavailable || message(t, answer) != want {
				t.Fatalf("answered %d %s, want 503 and %q", status, answer, want)
			}
			var paths []string
			for _, call := range cp.snapshot() {
				paths = append(paths, call.path)
			}
			if want := []string{"/internal/gateway/authorize", "/internal/gateway/refund"}; len(given) != 0 || !slices.Equal(paths, want) {
				t.Fatalf("given to %v after %v, want nobody after %v", given, paths, want)
			}
		})
	}
}

// TestSealedItemThatAsksForDeidentificationNamesItsLevel: chat and responses
// de-identify no request that asks for confidential providers. An item that asks
// for it and names no level is refused before it is authorized, and told of the
// level. One that names a lower level is de-identified and goes on with that
// level. Messages are de-identified at every level, so there an item without one
// goes on to confidential providers.
func TestSealedItemThatAsksForDeidentificationNamesItsLevel(t *testing.T) {
	detector := rampartRunner
	t.Cleanup(func() { rampartRunner = detector })
	for _, request := range levelRequests[:3] {
		for _, tc := range []struct {
			name, members, level, first string
		}{
			{"no level", `,"deidentify":true`, "confidential", "tinfoil"},
			{"a lower level", `,"deidentify":true,"provider":{"min_privacy":"open"}`, "open", "parasail"},
		} {
			t.Run(request.endpoint+", "+tc.name, func(t *testing.T) {
				runner := &privacyTestRunner{}
				rampartRunner = runner
				cp := newSealedRecordingControlPlane(t, "parasail", request.model, false)
				cp.answerRouteCandidates(offeredFor(request.model, request.offered...))
				status, answer, given, told := runForLevel(t, levelItem(), cp.gateway(), request.endpoint, request.body, tc.members)
				calls := cp.snapshot()
				if tc.level == "confidential" && request.endpoint != "/v1/messages" {
					if status != http.StatusBadRequest || !strings.Contains(string(answer), "No verified private path for this operation. "+levelSentence) ||
						!strings.Contains(string(answer), `"private_route_unsupported"`) {
						t.Fatalf("answered %d %s, want 400 private_route_unsupported and why", status, answer)
					}
					if len(given) != 0 || len(calls) != 0 || runner.calls != 0 {
						t.Fatalf("given to %v after %d control-plane calls and %d of the detector, want none", given, len(calls), runner.calls)
					}
					return
				}
				if status != http.StatusOK || runner.calls != 1 || len(calls) != 2 || len(given) == 0 {
					t.Fatalf("status = %d after %d calls of the detector and %d of the control plane, given to %v: %s", status, runner.calls, len(calls), given, answer)
				}
				if asked := calls[0].body["provider"]; !reflect.DeepEqual(asked, any(map[string]any{"min_privacy": tc.level})) || given[0] != tc.first {
					t.Errorf("asked for with %v and given to %v, want the level %s and first %s", asked, given, tc.level, tc.first)
				}
				if want := []bool{tc.level == "confidential"}; !slices.Equal(told, want) {
					t.Errorf("the provider layer was told %v of confidential providers alone, want %v", told, want)
				}
			})
		}
	}
}
