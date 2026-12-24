package trustedrouter

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	routesModel = "deepseek/deepseek-v4.1-flash-1214"
	glmModel    = "z-ai/glm-5.3-flash"
	noItemRoute = "no provider that takes sealed batch items offers this model under the request's routing preferences"
)

// itemRoute is the control plane's candidate for model at provider.
func itemRoute(provider, model, upstream string) RouteCandidate {
	return RouteCandidate{
		EndpointID: model + "@" + provider + "/prepaid", Model: model, UpstreamModel: upstream,
		Provider: provider, ProviderName: "the name of " + provider, UsageType: "Credits",
	}
}

var (
	mapleRoute       = itemRoute("maple", routesModel, "deepseek-v4-1-flash-1214")
	tinfoilRoute     = itemRoute("tinfoil", routesModel, "deepseek-v4-1-flash-1214")
	unadmittedRoute  = itemRoute("chutes", routesModel, "a-route/this-build-does-not-admit")
	openRoute        = itemRoute("parasail", routesModel, "parasail-deepseek")
	privatemodeRoute = itemRoute("privatemode", glmModel, "glm-5.3-flash")
	nearRoute        = itemRoute("near-ai", glmModel, glmModel)
	nearDirectRoute  = itemRoute("near-ai", "levanto/sage2", "levanto/sage2")
	otherGLMRoute    = itemRoute("nebius", glmModel, "nebius-glm")
)

// authorizeOffered authorizes one request of kind in ctx against a control
// plane that offers routes, the first as the authorization's own, and returns
// what came of it and the refunds that were sent.
func authorizeOffered(t *testing.T, ctx context.Context, kind, floor string, routes []RouteCandidate, listed bool) (*Authorization, error, []map[string]any) {
	t.Helper()
	offered := Authorization{AuthorizationID: "auth_routes", WorkspaceID: "ws_1", LimitUsageType: "Credits"}
	offered.setOwnRoute(routes[0])
	if listed {
		offered.RouteCandidates = routes
	}
	encoded, err := json.Marshal(map[string]any{"data": offered})
	if err != nil {
		t.Fatal(err)
	}
	cp := &admissionControlPlane{answer: func(_ int, r *http.Request) (int, string, error) {
		if r.URL.Path == refundPath {
			return http.StatusOK, `{"data":{"settled":false}}`, nil
		}
		return http.StatusOK, string(encoded), nil
	}}
	client := cp.client("http://127.0.0.1:18081", false)
	var routing *qtypes.ProviderRouting
	if floor != "" {
		routing = &qtypes.ProviderRouting{MinPrivacy: floor}
	}
	var auth *Authorization
	if kind == "embeddings" {
		auth, err = client.AuthorizeEmbeddings(ctx, "sk-test", &qtypes.EmbeddingRequest{Model: routes[0].Model, Provider: routing, IdempotencyKey: admissionKey}, 10)
	} else {
		auth, err = client.AuthorizeWithRoute(ctx, "sk-test", &qtypes.OpenAIChatRequest{Model: routes[0].Model, Provider: routing, IdempotencyKey: admissionKey}, kind)
	}
	var refunds []map[string]any
	for _, sent := range cp.bodies {
		var body map[string]any
		if json.Unmarshal([]byte(sent), &body) != nil {
			t.Fatalf("a body does not parse: %s", sent)
		}
		if body["error_type"] != nil {
			refunds = append(refunds, body)
		}
	}
	return auth, err, refunds
}

func endpoints(routes []RouteCandidate) []string {
	ids := []string{}
	for _, route := range routes {
		ids = append(ids, route.EndpointID)
	}
	return ids
}

// TestSealedItemKeepsOnlyTheRoutesItCanTake: of the routes that the control
// plane offers, an item keeps those that are not reached through a separate
// process and, when the request asks for confidential or trusted providers
// alone, that this build admits, in their order; the first of them is the
// authorization's own. When there is none the hold is given back once and the
// item is refused. An ordinary request keeps every route, and is refused, as
// before, when one of them is not admitted.
func TestSealedItemKeepsOnlyTheRoutesItCanTake(t *testing.T) {
	type refusal struct {
		status  int
		kind    string
		message string
	}
	noRoute := &refusal{http.StatusBadRequest, "sealed_route_unavailable", noItemRoute}
	notAdmitted := &refusal{http.StatusServiceUnavailable, "confidential_route_unavailable", "No verified Confidential route is available."}
	bare := func(route RouteCandidate) RouteCandidate {
		return RouteCandidate{EndpointID: route.EndpointID, UsageType: "Credits"}
	}
	for _, tc := range []struct {
		name     string
		floor    string
		routes   []RouteCandidate
		unlisted bool // the answer has no list, only its own route
		want     []RouteCandidate
		refused  *refusal
		ordinary *refusal // what an ordinary request gets; nil when it is let in
	}{
		{name: "a separate process comes first", routes: []RouteCandidate{mapleRoute, tinfoilRoute, openRoute}, want: []RouteCandidate{tinfoilRoute, openRoute}},
		{name: "a separate process comes between", routes: []RouteCandidate{otherGLMRoute, privatemodeRoute, itemRoute("wafer", glmModel, "wafer-glm")}, want: []RouteCandidate{otherGLMRoute, itemRoute("wafer", glmModel, "wafer-glm")}},
		{name: "a separate process comes last", routes: []RouteCandidate{openRoute, mapleRoute}, want: []RouteCandidate{openRoute}},
		{name: "near-ai's one model behind a separate process", routes: []RouteCandidate{nearRoute, otherGLMRoute}, want: []RouteCandidate{otherGLMRoute}},
		{name: "near-ai's other models", routes: []RouteCandidate{nearDirectRoute}, want: []RouteCandidate{nearDirectRoute}},
		{name: "nothing to leave out", routes: []RouteCandidate{openRoute, tinfoilRoute}, want: []RouteCandidate{openRoute, tinfoilRoute}},
		{name: "nothing to leave out and no list", routes: []RouteCandidate{openRoute}, unlisted: true, want: []RouteCandidate{}},
		{name: "only a separate process", routes: []RouteCandidate{mapleRoute}, refused: noRoute},
		{name: "only a separate process and no list", routes: []RouteCandidate{privatemodeRoute}, unlisted: true, refused: noRoute},
		{name: "only separate processes", routes: []RouteCandidate{privatemodeRoute, nearRoute}, refused: noRoute},
		{name: "a candidate that leaves out what the authorization says", routes: []RouteCandidate{mapleRoute, bare(mapleRoute)}, refused: noRoute},
		{name: "a candidate that leaves out its upstream model", routes: []RouteCandidate{nearRoute, {EndpointID: "e", Model: glmModel, Provider: "near-ai", UsageType: "Credits"}}, refused: noRoute},
		{name: "confidential, a route not admitted first", floor: "confidential", routes: []RouteCandidate{unadmittedRoute, tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}, ordinary: notAdmitted},
		{name: "confidential, a route not admitted and a separate process after", floor: "confidential", routes: []RouteCandidate{tinfoilRoute, unadmittedRoute, mapleRoute}, want: []RouteCandidate{tinfoilRoute}, ordinary: notAdmitted},
		{name: "confidential, an open provider among them", floor: "confidential", routes: []RouteCandidate{openRoute, tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}, ordinary: notAdmitted},
		{name: "confidential, all admitted", floor: "confidential", routes: []RouteCandidate{tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}},
		{name: "confidential, a separate process first", floor: "confidential", routes: []RouteCandidate{mapleRoute, tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}},
		{name: "confidential, only a separate process admitted", floor: "confidential", routes: []RouteCandidate{unadmittedRoute, mapleRoute}, refused: noRoute, ordinary: notAdmitted},
		{name: "confidential, none admitted", floor: "confidential", routes: []RouteCandidate{unadmittedRoute, openRoute}, refused: notAdmitted, ordinary: notAdmitted},
		{name: "trusted, a separate process first", floor: "trusted", routes: []RouteCandidate{mapleRoute, tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}},
	} {
		for _, kind := range []string{"chat.completions", "responses", "messages", "embeddings"} {
			t.Run(tc.name+", "+kind, func(t *testing.T) {
				check := func(auth *Authorization, err error, refunds []map[string]any, want []RouteCandidate, refused *refusal) {
					t.Helper()
					if refused != nil {
						got := wantRefusal(t, auth, err, refused.status, refused.kind)
						if got.Message != refused.message {
							t.Fatalf("message = %q, want %q", got.Message, refused.message)
						}
						if len(refunds) != 1 || refunds[0]["authorization_id"] != "auth_routes" || refunds[0]["error_type"] != refused.kind ||
							refunds[0]["selected_endpoint"] != tc.routes[0].EndpointID {
							t.Fatalf("refunds = %v, want one of the authorization as it came", refunds)
						}
						return
					}
					if err != nil || len(refunds) != 0 {
						t.Fatalf("authorize = %v with %d refunds, want it let in", err, len(refunds))
					}
					own := tc.routes[0]
					if len(want) > 0 {
						own = want[0]
					}
					if got := endpoints(auth.RouteCandidates); !slices.Equal(got, endpoints(want)) {
						t.Fatalf("routes = %v, want %v", got, endpoints(want))
					}
					if got := auth.ownRoute(); got != own {
						t.Fatalf("the authorization's own route = %+v, want %+v", got, own)
					}
				}
				auth, err, refunds := authorizeOffered(t, WithSealedItem(t.Context(), admissionBatch, 4), kind, tc.floor, tc.routes, !tc.unlisted)
				check(auth, err, refunds, tc.want, tc.refused)

				// The same answer to an ordinary request.
				all := tc.routes
				if tc.unlisted {
					all = nil
				}
				auth, err, refunds = authorizeOffered(t, t.Context(), kind, tc.floor, tc.routes, !tc.unlisted)
				check(auth, err, refunds, all, tc.ordinary)
			})
		}
	}
}

// TestSealedItemsKeptRouteBringsItsOwnKey: the route that becomes the
// authorization's own brings everything that belongs to it, a caller's own key
// included, and nothing of the route before it stays.
func TestSealedItemsKeptRouteBringsItsOwnKey(t *testing.T) {
	first := mapleRoute
	first.WaferZDRRequired = true
	first.BYOKSecretRef, first.BYOKCacheKey, first.BYOKProvider = "ref of maple", "cache of maple", "maple"
	second := openRoute
	second.UsageType, second.BYOKSecretRef, second.BYOKCacheKey, second.BYOKProvider = "BYOK", "ref", "cache", "parasail"
	auth, err, _ := authorizeOffered(t, WithSealedItem(t.Context(), admissionBatch, 4), "chat.completions", "", []RouteCandidate{first, second, tinfoilRoute}, true)
	if err != nil || auth.ownRoute() != second {
		t.Fatalf("authorize = (%+v, %v), want the second route as it came", auth, err)
	}
	auth, err, _ = authorizeOffered(t, WithSealedItem(t.Context(), admissionBatch, 4), "chat.completions", "", []RouteCandidate{first, tinfoilRoute, second}, true)
	if err != nil || auth.ownRoute() != tinfoilRoute {
		t.Fatalf("authorize = (%+v, %v), want nothing of the first route left", auth, err)
	}
}

// TestHelperRoutesAreTheClientsThatRefuseTheCheck: a client that refuses a
// request with the batch's check (sendcheck.RefuseHelper) stops a sealed job
// that is sent there, so HelperRoute has to know its routes. A client that is
// added here needs a line there first.
func TestHelperRoutesAreTheClientsThatRefuseTheCheck(t *testing.T) {
	var found []string
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(source), "sendcheck.RefuseHelper(") {
			name, err := filepath.Rel(root, path)
			found = append(found, filepath.ToSlash(name))
			return err
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"internal/llm/near_ai_gateway.go", "internal/maple/client.go", "internal/privatemode/client.go"}
	if slices.Sort(found); !slices.Equal(found, want) {
		t.Fatalf("clients that refuse the check: %v, want %v", found, want)
	}
	for _, route := range []RouteCandidate{mapleRoute, privatemodeRoute, nearRoute} {
		if !HelperRoute(route.Provider, route.UpstreamModel) {
			t.Errorf("%s at %s is not known as a route through a separate process", route.UpstreamModel, route.Provider)
		}
	}
	for _, route := range []RouteCandidate{tinfoilRoute, unadmittedRoute, openRoute, otherGLMRoute, nearDirectRoute} {
		if HelperRoute(route.Provider, route.UpstreamModel) {
			t.Errorf("%s at %s is said to go through a separate process", route.UpstreamModel, route.Provider)
		}
	}
}
