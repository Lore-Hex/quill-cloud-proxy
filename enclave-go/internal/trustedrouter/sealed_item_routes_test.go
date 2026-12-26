package trustedrouter

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	routesModel = "openai/gpt-oss-120b"
	glmModel    = "z-ai/glm-5.3-flash"
	flashModel  = "deepseek/deepseek-v4.1-flash-1214"
	noItemRoute = "no provider that takes sealed batch items offers this model under the request's routing preferences"
	itemLevel   = ". A request of a sealed batch goes to confidential providers alone unless it names another provider.min_privacy."
)

// itemRoute is the control plane's candidate for model at provider.
func itemRoute(provider, model, upstream string) RouteCandidate {
	return RouteCandidate{
		EndpointID: model + "@" + provider + "/prepaid", Model: model, UpstreamModel: upstream,
		Provider: provider, ProviderName: "the name of " + provider, UsageType: "Credits",
	}
}

var (
	helperRoute      = itemRoute("privatemode", routesModel, "gpt-oss-120b")
	tinfoilRoute     = itemRoute("tinfoil", routesModel, "gpt-oss-120b")
	unadmittedRoute  = itemRoute("chutes", routesModel, "a-route/this-build-does-not-admit")
	openRoute        = itemRoute("parasail", routesModel, "parasail-gpt-oss")
	privatemodeRoute = itemRoute("privatemode", glmModel, "glm-5.3-flash")
	mapleRoute       = itemRoute("maple", flashModel, "deepseek-v4-1-flash-1214")
	flashRoute       = itemRoute("tinfoil", flashModel, "deepseek-v4-1-flash-1214")
	newFlashRoute    = itemRoute("chutes", flashModel, "deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE")
	chutesRoute      = itemRoute("chutes", "moonshotai/kimi-k3", "moonshotai/Kimi-K3-TEE")
	nearRoute        = itemRoute("near-ai", glmModel, glmModel)
	nearDirectRoute  = itemRoute("near-ai", "levanto/sage2", "levanto/sage2")
	otherGLMRoute    = itemRoute("nebius", glmModel, "nebius-glm")
)

// authorizeOffered authorizes one request of kind in ctx against a control
// plane that offers routes, the first as the authorization's own, and returns
// what came of it and the refunds that were sent. An empty floor is a request
// that takes every provider, which an item has to say.
func authorizeOffered(t *testing.T, ctx context.Context, kind, floor string, routes []RouteCandidate, listed bool) (*Authorization, error, []map[string]any) {
	t.Helper()
	var routing *qtypes.ProviderRouting
	if _, _, item := SealedItem(ctx); item && floor == "" {
		routing = anyProvider()
	} else if floor != "" {
		routing = &qtypes.ProviderRouting{MinPrivacy: floor}
	}
	return authorizeOfferedFor(t, ctx, kind, routing, routes, listed)
}

func authorizeOfferedFor(t *testing.T, ctx context.Context, kind string, routing *qtypes.ProviderRouting, routes []RouteCandidate, listed bool) (*Authorization, error, []map[string]any) {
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

// TestARequestKeepsOnlyTheRoutesItCanUse: of the routes that the control plane
// offers, a request that asks for confidential or trusted providers alone keeps
// those that this build admits as such. A sealed item, whatever it asks for, also
// leaves out those that are reached through a separate process where the batch's
// check cannot be asked. The order stays, and the first route that is kept is the
// authorization's own. When none is left the hold is given back once and the
// request is refused.
func TestARequestKeepsOnlyTheRoutesItCanUse(t *testing.T) {
	type refusal struct {
		status  int
		kind    string
		message string
	}
	noRoute := &refusal{http.StatusBadRequest, "sealed_route_unavailable", noItemRoute}
	notAdmitted := &refusal{http.StatusServiceUnavailable, "confidential_route_unavailable", "No verified Confidential route is available."}
	notTrusted := &refusal{http.StatusServiceUnavailable, "trusted_route_unavailable", "No verified Trusted route is available."}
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
		// An ordinary request keeps every route, or these alone, or is refused.
		others   []RouteCandidate
		ordinary *refusal
	}{
		{name: "a separate process comes first", routes: []RouteCandidate{helperRoute, tinfoilRoute, openRoute}, want: []RouteCandidate{tinfoilRoute, openRoute}},
		{name: "a separate process comes between", routes: []RouteCandidate{otherGLMRoute, privatemodeRoute, itemRoute("wafer", glmModel, "wafer-glm")}, want: []RouteCandidate{otherGLMRoute, itemRoute("wafer", glmModel, "wafer-glm")}},
		{name: "a separate process comes last", routes: []RouteCandidate{openRoute, helperRoute}, want: []RouteCandidate{openRoute}},
		{name: "near-ai's one model behind a separate process", routes: []RouteCandidate{nearRoute, otherGLMRoute}, want: []RouteCandidate{otherGLMRoute}},
		{name: "near-ai's one model under its bare upstream name", routes: []RouteCandidate{itemRoute("near-ai", glmModel, "glm-5.3-flash"), otherGLMRoute}, want: []RouteCandidate{otherGLMRoute}},
		{name: "near-ai's one model known by its upstream name alone", routes: []RouteCandidate{itemRoute("near", "another/name", glmModel), otherGLMRoute}, want: []RouteCandidate{otherGLMRoute}},
		{name: "near-ai's other models", routes: []RouteCandidate{nearDirectRoute}, want: []RouteCandidate{nearDirectRoute}},
		{name: "nothing to leave out", routes: []RouteCandidate{openRoute, tinfoilRoute}, want: []RouteCandidate{openRoute, tinfoilRoute}},
		{name: "nothing to leave out and no list", routes: []RouteCandidate{openRoute}, unlisted: true, want: []RouteCandidate{}},
		{name: "only a separate process", routes: []RouteCandidate{helperRoute}, refused: noRoute},
		{name: "only a separate process and no list", routes: []RouteCandidate{privatemodeRoute}, unlisted: true, refused: noRoute},
		{name: "only separate processes", routes: []RouteCandidate{privatemodeRoute, nearRoute}, refused: noRoute},
		{name: "a candidate that leaves out what the authorization says", routes: []RouteCandidate{helperRoute, bare(helperRoute)}, refused: noRoute},
		{name: "a candidate that leaves out its upstream model", routes: []RouteCandidate{nearRoute, {EndpointID: "e", Model: glmModel, Provider: "near-ai", UsageType: "Credits"}}, refused: noRoute},
		{name: "confidential, a route not admitted first", floor: "confidential", routes: []RouteCandidate{unadmittedRoute, tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}, others: []RouteCandidate{tinfoilRoute}},
		{name: "confidential, a route not admitted and a separate process after", floor: "confidential", routes: []RouteCandidate{tinfoilRoute, unadmittedRoute, helperRoute}, want: []RouteCandidate{tinfoilRoute}, others: []RouteCandidate{tinfoilRoute, helperRoute}},
		{name: "confidential, an open provider among them", floor: "confidential", routes: []RouteCandidate{openRoute, tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}, others: []RouteCandidate{tinfoilRoute}},
		{name: "confidential, all admitted", floor: "confidential", routes: []RouteCandidate{tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}},
		{name: "confidential, a separate process first", floor: "confidential", routes: []RouteCandidate{helperRoute, tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}},
		{name: "confidential, only a separate process admitted", floor: "confidential", routes: []RouteCandidate{unadmittedRoute, helperRoute}, refused: noRoute, others: []RouteCandidate{helperRoute}},
		{name: "confidential, none admitted", floor: "confidential", routes: []RouteCandidate{unadmittedRoute, openRoute}, refused: notAdmitted, ordinary: notAdmitted},
		{name: "trusted, a separate process first", floor: "trusted", routes: []RouteCandidate{helperRoute, tinfoilRoute}, want: []RouteCandidate{tinfoilRoute}},
		{name: "maple, whose process is asked for", routes: []RouteCandidate{mapleRoute, flashRoute}, want: []RouteCandidate{mapleRoute, flashRoute}},
		{name: "maple alone and no list", routes: []RouteCandidate{mapleRoute}, unlisted: true, want: []RouteCandidate{}},
		{name: "confidential, a route not admitted before maple's", floor: "confidential", routes: []RouteCandidate{flashRoute, newFlashRoute, mapleRoute}, want: []RouteCandidate{flashRoute, mapleRoute}, others: []RouteCandidate{flashRoute, mapleRoute}},
		{name: "confidential, maple first", floor: "confidential", routes: []RouteCandidate{mapleRoute, flashRoute}, want: []RouteCandidate{mapleRoute, flashRoute}},
		{name: "trusted, a route that is confidential alone", floor: "trusted", routes: []RouteCandidate{chutesRoute, mapleRoute, tinfoilRoute}, want: []RouteCandidate{mapleRoute, tinfoilRoute}, others: []RouteCandidate{mapleRoute, tinfoilRoute}},
		{name: "trusted, only a route that is confidential alone", floor: "trusted", routes: []RouteCandidate{chutesRoute}, refused: notTrusted, ordinary: notTrusted},
		{name: "confidential, routes of several models", floor: "confidential", routes: []RouteCandidate{chutesRoute, helperRoute, flashRoute}, want: []RouteCandidate{chutesRoute, flashRoute}},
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
						if message, none := SealedItemHasNoRoute(err); none != (refused.kind == noRoute.kind) || none && message != refused.message {
							t.Fatalf("SealedItemHasNoRoute = (%q, %v) for %v", message, none, err)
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
				refused := tc.refused
				if refused != nil && tc.floor == "confidential" {
					// An item can have this level without having asked for it.
					refused = &refusal{refused.status, refused.kind, strings.TrimSuffix(refused.message, ".") + itemLevel}
				}
				check(auth, err, refunds, tc.want, refused)

				// The same answer to an ordinary request.
				others := tc.others
				if others == nil && !tc.unlisted {
					others = tc.routes
				}
				auth, err, refunds = authorizeOffered(t, t.Context(), kind, tc.floor, tc.routes, !tc.unlisted)
				check(auth, err, refunds, others, tc.ordinary)
			})
		}
	}
}

// TestAKeptRouteBringsAllThatIsItsOwn: the route that becomes the
// authorization's own brings everything that belongs to it, a caller's own key
// included, and nothing of the route before it stays.
func TestAKeptRouteBringsAllThatIsItsOwn(t *testing.T) {
	first := helperRoute
	first.WaferZDRRequired = true
	first.InferenceLocation = &InferenceLocationMetadata{AdvertisedRegionScope: "of the helper"}
	first.BYOKEncryptedSecret = &byokcache.EncryptedSecretEnvelope{Ciphertext: "of the helper"}
	first.BYOKSecretRef, first.BYOKCacheKey, first.BYOKProvider = "ref of the helper", "cache of the helper", "privatemode"
	second := openRoute
	second.InferenceLocation = &InferenceLocationMetadata{AdvertisedRegionScope: "of parasail"}
	second.BYOKEncryptedSecret = &byokcache.EncryptedSecretEnvelope{Ciphertext: "of parasail"}
	second.UsageType, second.BYOKSecretRef, second.BYOKCacheKey, second.BYOKProvider = "BYOK", "ref", "cache", "parasail"
	// The same key at a provider that this build admits with one, for a request
	// that asks for confidential providers alone, after a route that is not.
	unadmitted := first
	unadmitted.Provider, unadmitted.UpstreamModel = unadmittedRoute.Provider, unadmittedRoute.UpstreamModel
	admitted := second
	admitted.EndpointID, admitted.Provider, admitted.ProviderName, admitted.UpstreamModel = tinfoilRoute.EndpointID, "tinfoil", tinfoilRoute.ProviderName, tinfoilRoute.UpstreamModel
	admitted.BYOKProvider = "tinfoil"
	item := WithSealedItem(t.Context(), admissionBatch, 4)
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		floor string
		left  RouteCandidate
		kept  []RouteCandidate
	}{
		{"an item, a route with a key of the caller's own", item, "", first, []RouteCandidate{second, tinfoilRoute}},
		{"an item, a route without one", item, "", first, []RouteCandidate{tinfoilRoute, second}},
		{"a confidential request, a route with a key of the caller's own", t.Context(), "confidential", unadmitted, []RouteCandidate{admitted, tinfoilRoute}},
		{"a confidential request, a route without one", t.Context(), "confidential", unadmitted, []RouteCandidate{tinfoilRoute, admitted}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth, err, _ := authorizeOffered(t, tc.ctx, "chat.completions", tc.floor, append([]RouteCandidate{tc.left}, tc.kept...), true)
			if err != nil || !reflect.DeepEqual(auth.RouteCandidates, tc.kept) || !reflect.DeepEqual(auth.ownRoute(), tc.kept[0]) {
				t.Fatalf("authorize = (%+v, %v), want the two routes after the first, and the first of them as it came", auth, err)
			}
		})
	}
}

// TestSealedItemWithoutFallbacksIsGivenOneRoute: a request that allows no
// fallbacks gets one route from the control plane. With several an item is
// refused on every endpoint, whichever of them it could take, and the hold is
// given back. An ordinary request keeps the list, for the gateway's own check. One
// that asks for confidential providers alone is refused when a route of the list
// is not admitted: nothing is left out for it.
func TestSealedItemWithoutFallbacksIsGivenOneRoute(t *testing.T) {
	no, yes := false, true
	for _, kind := range []string{"chat.completions", "responses", "messages", "embeddings"} {
		t.Run(kind, func(t *testing.T) {
			alone := &qtypes.ProviderRouting{AllowFallbacks: &no, MinPrivacy: "open"}
			marked := WithSealedItem(t.Context(), admissionBatch, 4)
			for _, routes := range [][]RouteCandidate{{helperRoute, tinfoilRoute}, {tinfoilRoute, openRoute}, {helperRoute, privatemodeRoute}} {
				auth, err, refunds := authorizeOfferedFor(t, marked, kind, alone, routes, true)
				if got := wantRefusal(t, auth, err, http.StatusBadGateway, "routing_integrity_error"); got.Message != "routing integrity check failed" {
					t.Fatalf("message = %q", got.Message)
				}
				if _, none := SealedItemHasNoRoute(err); none {
					t.Fatal("the refusal says that no route was left")
				}
				if len(refunds) != 1 || refunds[0]["selected_endpoint"] != routes[0].EndpointID || refunds[0]["error_type"] != "routing_integrity_error" {
					t.Fatalf("refunds = %v, want one of the authorization as it came", refunds)
				}
				auth, err, refunds = authorizeOfferedFor(t, t.Context(), kind, alone, routes, true)
				if err != nil || len(refunds) != 0 || !slices.Equal(endpoints(auth.RouteCandidates), endpoints(routes)) {
					t.Fatalf("an ordinary request: (%+v, %v) with %d refunds, want the whole list", auth, err, len(refunds))
				}
			}
			confidential := &qtypes.ProviderRouting{AllowFallbacks: &no, MinPrivacy: "confidential"}
			for _, routes := range [][]RouteCandidate{{unadmittedRoute, tinfoilRoute}, {tinfoilRoute, unadmittedRoute}} {
				auth, err, refunds := authorizeOfferedFor(t, t.Context(), kind, confidential, routes, true)
				if wantRefusal(t, auth, err, http.StatusServiceUnavailable, "confidential_route_unavailable"); len(refunds) != 1 || refunds[0]["selected_endpoint"] != routes[0].EndpointID {
					t.Fatalf("refunds = %v, want one of the authorization as it came", refunds)
				}
			}
			if auth, err, _ := authorizeOfferedFor(t, t.Context(), kind, confidential, []RouteCandidate{tinfoilRoute, helperRoute}, true); err != nil || len(auth.RouteCandidates) != 2 {
				t.Fatalf("an ordinary request with admitted routes: (%+v, %v), want the whole list", auth, err)
			}
			for _, listed := range []bool{true, false} {
				auth, err, _ := authorizeOfferedFor(t, marked, kind, alone, []RouteCandidate{tinfoilRoute}, listed)
				if err != nil || auth.ownRoute() != tinfoilRoute {
					t.Fatalf("one route: (%+v, %v), want it let in", auth, err)
				}
				auth, err, refunds := authorizeOfferedFor(t, marked, kind, alone, []RouteCandidate{helperRoute}, listed)
				if wantRefusal(t, auth, err, http.StatusBadRequest, "sealed_route_unavailable"); len(refunds) != 1 {
					t.Fatalf("one route through a separate process: %d refunds, want one", len(refunds))
				}
			}
			auth, err, _ := authorizeOfferedFor(t, marked, kind, &qtypes.ProviderRouting{AllowFallbacks: &yes, MinPrivacy: "open"}, []RouteCandidate{helperRoute, tinfoilRoute}, true)
			if err != nil || auth.ownRoute() != tinfoilRoute {
				t.Fatalf("fallbacks allowed: (%+v, %v), want tinfoil", auth, err)
			}
		})
	}
}

// TestControlPlanesReplyIsNotTheItemsRefusal: a refusal by the control plane
// with the same status, type and message is not the client's own, for an item
// neither.
func TestControlPlanesReplyIsNotTheItemsRefusal(t *testing.T) {
	cp := &admissionControlPlane{answer: func(int, *http.Request) (int, string, error) {
		return http.StatusBadRequest, `{"error":{"type":"sealed_route_unavailable","message":"` + noItemRoute + `"}}`, nil
	}}
	for _, ctx := range []context.Context{t.Context(), WithSealedItem(t.Context(), admissionBatch, 4)} {
		auth, err := cp.client("http://127.0.0.1:18081", false).AuthorizeWithRoute(ctx, "sk-test",
			&qtypes.OpenAIChatRequest{Model: routesModel, IdempotencyKey: admissionKey, Provider: anyProvider()}, "chat.completions")
		wantRefusal(t, auth, err, http.StatusBadRequest, "sealed_route_unavailable")
		if message, none := SealedItemHasNoRoute(err); none {
			t.Fatalf("the control plane's reply was taken for the client's own refusal: %q", message)
		}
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
	want := []string{"internal/llm/near_ai_gateway.go", "internal/privatemode/client.go"}
	if slices.Sort(found); !slices.Equal(found, want) {
		t.Fatalf("clients that refuse the check: %v, want %v", found, want)
	}
	for _, route := range []RouteCandidate{helperRoute, privatemodeRoute, nearRoute} {
		if !HelperRoute(route.Provider, route.Model, route.UpstreamModel) {
			t.Errorf("%s at %s is not known as a route through a separate process", route.UpstreamModel, route.Provider)
		}
	}
	for _, route := range []RouteCandidate{tinfoilRoute, unadmittedRoute, openRoute, otherGLMRoute, nearDirectRoute, mapleRoute} {
		if HelperRoute(route.Provider, route.Model, route.UpstreamModel) {
			t.Errorf("%s at %s is said to go through a separate process", route.UpstreamModel, route.Provider)
		}
	}
}
