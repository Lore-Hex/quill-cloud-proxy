package trustedrouter

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// everyPreference is a provider object with every preference but a level.
func everyPreference() *qtypes.ProviderRouting {
	provider := markedProvider()
	provider.MinPrivacy = ""
	return provider
}

// itemCreatedAt marks ctx with an item of a managed sealed batch that was created
// at that time.
func itemCreatedAt(ctx context.Context, createdAt int64) context.Context {
	return WithSealedItemJob(WithSealedItem(ctx, admissionBatch, 4), sha256.Sum256([]byte("the job")), createdAt)
}

// TestSealedItemRouting: the request of an item of a managed sealed batch that
// names no privacy level asks for confidential providers. A level that it names
// stays as it was written, a lower one and one that nobody knows too, and so
// does every other preference. The preferences of an ordinary request, those of
// an item that runs under a grant, and those of an item of a batch that was
// created before 2026-12-27T00:00:00Z are the ones it came with. What was handed
// in is never changed.
func TestSealedItemRouting(t *testing.T) {
	yes := true
	granted, _ := sealedPoolContext(t, sealedPoolTestGrant())
	from := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC).Unix()
	for _, tc := range []struct {
		name     string
		provider *qtypes.ProviderRouting
		level    string // of an item's request
	}{
		{"no preferences", nil, "confidential"},
		{"empty preferences", &qtypes.ProviderRouting{}, "confidential"},
		{"a blank level", &qtypes.ProviderRouting{MinPrivacy: " \t"}, "confidential"},
		{"every other preference", everyPreference(), "confidential"},
		{"zero retention, which is no level", &qtypes.ProviderRouting{ZDR: &yes}, "confidential"},
		{"open", &qtypes.ProviderRouting{MinPrivacy: "open"}, "open"},
		{"any", &qtypes.ProviderRouting{MinPrivacy: "any"}, "any"},
		{"standard", &qtypes.ProviderRouting{MinPrivacy: "standard"}, "standard"},
		{"no_store among every other preference", markedProvider(), "no_store"},
		{"zdr", &qtypes.ProviderRouting{MinPrivacy: "zdr"}, "zdr"},
		{"confidential", &qtypes.ProviderRouting{MinPrivacy: "confidential"}, "confidential"},
		{"confidential by another name", &qtypes.ProviderRouting{MinPrivacy: "E2EE"}, "E2EE"},
		{"trusted", &qtypes.ProviderRouting{MinPrivacy: "trusted"}, "trusted"},
		{"a level that nobody knows", &qtypes.ProviderRouting{MinPrivacy: "opne"}, "opne"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := json.Marshal(tc.provider)
			if err != nil {
				t.Fatal(err)
			}
			for name, ctx := range map[string]context.Context{
				"an ordinary request": t.Context(), "an item under a grant": granted, "an item of an earlier batch": itemCreatedAt(t.Context(), from-1),
			} {
				if got := SealedItemRouting(ctx, tc.provider); got != tc.provider {
					t.Errorf("%s has %+v, want what it came with", name, got)
				}
			}
			got := SealedItemRouting(itemCreatedAt(t.Context(), from), tc.provider)
			if got == nil || got.MinPrivacy != tc.level {
				t.Fatalf("an item's preferences = %+v, want the level %q", got, tc.level)
			}
			want := qtypes.ProviderRouting{}
			if tc.provider != nil {
				want = *tc.provider
			}
			want.MinPrivacy = tc.level
			if !reflect.DeepEqual(*got, want) {
				t.Errorf("an item's preferences = %+v, want every other one kept: %+v", *got, want)
			}
			if after, err := json.Marshal(tc.provider); err != nil || string(after) != string(before) {
				t.Errorf("the preferences handed in became %s (%v), want them unchanged: %s", after, err, before)
			}
		})
	}
}

// authorizeKinds authorizes one request of each kind that an item can be, with
// provider as its routing preferences.
var authorizeKinds = map[string]func(context.Context, *Client, *qtypes.ProviderRouting) (*Authorization, error){
	"chat":      chatOfKind("chat.completions"),
	"responses": chatOfKind("responses"),
	"messages":  chatOfKind("messages"),
	"embeddings": func(ctx context.Context, c *Client, provider *qtypes.ProviderRouting) (*Authorization, error) {
		return c.AuthorizeEmbeddings(ctx, "sk-test", &qtypes.EmbeddingRequest{Model: "test/embed", IdempotencyKey: admissionKey, Provider: provider}, 10)
	},
}

func chatOfKind(route string) func(context.Context, *Client, *qtypes.ProviderRouting) (*Authorization, error) {
	return func(ctx context.Context, c *Client, provider *qtypes.ProviderRouting) (*Authorization, error) {
		return c.AuthorizeWithRoute(ctx, "sk-test", &qtypes.OpenAIChatRequest{Model: "test/model", IdempotencyKey: admissionKey, Provider: provider}, route)
	}
}

// TestSealedItemWithoutALevelIsNotAuthorized: a request of a managed sealed
// batch that names no privacy level has not been through SealedItemRouting. It
// is refused before the control plane is asked, which could choose any provider
// for it. With a level it is asked for with exactly that one. An ordinary request
// needs none, and neither does an item of a batch that was created before the
// rule: it is asked for as it came.
func TestSealedItemWithoutALevelIsNotAuthorized(t *testing.T) {
	item := itemCreatedAt(t.Context(), sealedLevelFrom)
	for kind, authorize := range authorizeKinds {
		t.Run(kind, func(t *testing.T) {
			ask := func(ctx context.Context, provider *qtypes.ProviderRouting) (*Authorization, error, []string) {
				cp := &admissionControlPlane{answer: func(int, *http.Request) (int, string, error) { return http.StatusOK, admittedAnswer, nil }}
				auth, err := authorize(ctx, cp.client("http://127.0.0.1:18081", false), provider)
				return auth, err, cp.bodies
			}
			for name, provider := range map[string]*qtypes.ProviderRouting{
				"none": nil, "empty": {}, "a blank level": {MinPrivacy: " "}, "every other preference": everyPreference(),
			} {
				auth, err, bodies := ask(item, provider)
				wantRefusal(t, auth, err, http.StatusBadRequest, "sealed_route_unavailable")
				if len(bodies) != 0 {
					t.Fatalf("%s: the control plane was asked: %s", name, bodies)
				}
			}
			for _, level := range []string{"open", "no_store", "zdr"} {
				auth, err, bodies := ask(item, &qtypes.ProviderRouting{MinPrivacy: level})
				if err != nil || !auth.ForSealedItem() || len(bodies) != 1 || !strings.Contains(bodies[0], `"provider":{"min_privacy":"`+level+`"}`) {
					t.Fatalf("%s: authorize = (%+v, %v) after %s, want it asked for with that level", level, auth, err, bodies)
				}
			}
			for name, ctx := range map[string]context.Context{"an ordinary request": t.Context(), "an item of an earlier batch": itemCreatedAt(t.Context(), sealedLevelFrom-1)} {
				if auth, err, bodies := ask(ctx, nil); err != nil || auth == nil || len(bodies) != 1 || strings.Contains(bodies[0], "min_privacy") {
					t.Fatalf("%s = (%+v, %v) after %s, want it asked for as it came", name, auth, err, bodies)
				}
			}
		})
	}
}

// TestSealedRefusalNamesTheLevel: when the control plane finds no provider for
// an item that asks for confidential ones, the refusal also says that an item
// does so unless it names another level. Every other refusal is passed on as it
// came: for another level, for an ordinary request, for an item of a batch that
// was created before the rule, and with another status or type.
func TestSealedRefusalNamesTheLevel(t *testing.T) {
	const (
		noCandidates = "No route candidates match the requested provider filters"
		level        = "A request of a sealed batch goes to confidential providers alone unless it names another provider.min_privacy."
	)
	item := WithSealedItem(t.Context(), admissionBatch, 4)
	for _, tc := range []struct {
		name   string
		ctx    context.Context
		level  string
		status int
		kind   string
		said   string
		want   string
	}{
		{"an item that asks for confidential providers", item, "confidential", 400, "model_not_supported", noCandidates, noCandidates + ". " + level},
		{"the same by another name", item, "verified", 400, "model_not_supported", noCandidates, noCandidates + ". " + level},
		{"a sentence that has its full stop", item, "confidential", 400, "model_not_supported", noCandidates + ". ", noCandidates + ". " + level},
		{"an item that asks for trusted providers", item, "trusted", 400, "model_not_supported", noCandidates, noCandidates},
		{"an item that takes every provider", item, "open", 400, "model_not_supported", noCandidates, noCandidates},
		{"an ordinary request", t.Context(), "confidential", 400, "model_not_supported", noCandidates, noCandidates},
		{"an item of an earlier batch", itemCreatedAt(t.Context(), sealedLevelFrom-1), "confidential", 400, "model_not_supported", noCandidates, noCandidates},
		{"another type", item, "confidential", 400, "bad_request", noCandidates, noCandidates},
		{"another status", item, "confidential", 402, "model_not_supported", noCandidates, noCandidates},
	} {
		for kind, authorize := range authorizeKinds {
			t.Run(tc.name+", "+kind, func(t *testing.T) {
				body, err := json.Marshal(map[string]any{"error": map[string]any{"type": tc.kind, "message": tc.said}})
				if err != nil {
					t.Fatal(err)
				}
				cp := &admissionControlPlane{answer: func(int, *http.Request) (int, string, error) { return tc.status, string(body), nil }}
				auth, err := authorize(tc.ctx, cp.client("http://127.0.0.1:18081", false), &qtypes.ProviderRouting{MinPrivacy: tc.level})
				got := wantRefusal(t, auth, err, tc.status, tc.kind)
				if strings.TrimSpace(got.Message) != tc.want {
					t.Fatalf("message = %q, want %q", got.Message, tc.want)
				}
				if got.Path != "/internal/gateway/authorize" || got.Body != string(body) {
					t.Fatalf("the refusal lost something else: %+v", got)
				}
				if _, none := SealedItemHasNoRoute(err); none {
					t.Fatal("the control plane's refusal counts as the client's own")
				}
			})
		}
	}
}

// TestExplainSealedLevel: the sentence about the level is added for an item of a
// managed sealed batch that asks for confidential providers, and for nobody else.
// It would not be true for an item of a batch that was created before the rule.
func TestExplainSealedLevel(t *testing.T) {
	const level = "A request of a sealed batch goes to confidential providers alone unless it names another provider.min_privacy."
	at := func(ctx context.Context, name string) context.Context {
		return WithRequestPrivacy(ctx, "test/model", nil, &qtypes.ProviderRouting{MinPrivacy: name})
	}
	item := WithSealedItem(t.Context(), admissionBatch, 4)
	granted, _ := sealedPoolContext(t, sealedPoolTestGrant())
	for _, tc := range []struct {
		name, message, want string
		ctx                 context.Context
	}{
		{"an item", "No route.", "No route. " + level, at(item, "confidential")},
		{"an item, without a full stop", "No route", "No route. " + level, at(item, "confidential")},
		{"an item, without a message", " ", level, at(item, "confidential")},
		{"an item that takes every provider", "No route.", "No route.", at(item, "open")},
		{"an item that asks for trusted providers", "No route.", "No route.", at(item, "trusted")},
		{"an item under a grant", "No route.", "No route.", granted},
		{"an ordinary request", "No route.", "No route.", at(t.Context(), "confidential")},
		{"an item of an earlier batch", "No route.", "No route.", at(itemCreatedAt(t.Context(), sealedLevelFrom-1), "confidential")},
	} {
		if got := ExplainSealedLevel(tc.ctx, tc.message); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if !ConfidentialOnly(granted) {
		t.Fatal("control: the item under a grant asks for no confidential provider")
	}
	if got := ExplainSealedLevel(nil, "No route."); got != "No route." { //nolint:staticcheck // a caller without a context has no item
		t.Errorf("without a context: %q", got)
	}
	wrapped := errors.Join(errors.New("around it"), &ControlPlaneError{StatusCode: http.StatusBadRequest, Type: "model_not_supported", Message: "No route"})
	if got := explainSealedRefusal(at(t.Context(), "confidential"), wrapped); got != wrapped {
		t.Fatalf("an ordinary request's error became %v, want the same one", got)
	}
}
