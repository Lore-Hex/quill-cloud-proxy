package trustedrouter

import (
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestPeanutPublicProviderPin(t *testing.T) {
	c := RouteCandidate{Provider: "trustedrouter", Model: PeanutModel, UpstreamModel: PeanutNative, EndpointID: PeanutEndpoint, UsageType: "Credits"}
	a := Authorization{Provider: c.Provider, RequestedModel: PeanutModel, Model: c.Model, UpstreamModel: c.UpstreamModel, EndpointID: c.EndpointID, UsageType: c.UsageType, RouteCandidates: []RouteCandidate{c}}
	pin := &qtypes.ProviderRouting{Only: []string{"hixtube"}}
	ctx := WithRequestPrivacy(t.Context(), PeanutModel, nil, pin)
	ctx = WithRequestPrivacy(ctx, PeanutModel, nil, pin)
	if err := validateConfidentialAuthorization(ctx, &a); err != nil {
		t.Fatalf("exact local authorization: %v", err)
	}
	if ProviderPinAllows(ctx, "trustedrouter") || ProviderPinAllows(ctx, "hixtube") {
		t.Fatal("local pin granted an entire provider")
	}
	dispatch := func(route RouteCandidate, key bool) bool {
		return PrivateEndpointDispatchAllowed(ctx, route.Provider, route.Model, route.UpstreamModel, route.EndpointID, route.UsageType, key)
	}
	if !dispatch(c, false) || dispatch(c, true) || PrivateDispatchAllowed(ctx, c.Provider, c.Model, c.UpstreamModel, c.UsageType, false) {
		t.Fatal("expected only an exact, keyless endpoint dispatch")
	}
	for _, mutate := range []func(*RouteCandidate){
		func(r *RouteCandidate) { r.Provider = "hixtube" },
		func(r *RouteCandidate) { r.EndpointID = "hixtube/peanut@hixtube/prepaid" },
		func(r *RouteCandidate) { r.Model = "other" },
		func(r *RouteCandidate) { r.UpstreamModel = "other" },
		func(r *RouteCandidate) { r.UsageType = "BYOK" },
	} {
		bad := c
		mutate(&bad)
		b := a
		b.RouteCandidates = []RouteCandidate{bad}
		if dispatch(bad, false) || validateConfidentialAuthorization(ctx, &b) == nil {
			t.Fatal("accepted a different endpoint or credential")
		}
	}
	trusted := WithTrustedOnly(ctx)
	enabled := trustedManagedRoutes[[3]string{c.Provider, c.Model, c.UpstreamModel}]
	if PrivateEndpointDispatchAllowed(trusted, c.Provider, c.Model, c.UpstreamModel, c.EndpointID, c.UsageType, false) != enabled {
		t.Fatal("pin changed Trusted dispatch eligibility")
	}
	if err := validateConfidentialAuthorization(trusted, &a); (err == nil) != enabled ||
		(!enabled && err.Type != "trusted_route_unavailable") {
		t.Fatalf("pin changed this build's Trusted eligibility: %v", err)
	}
	for _, id := range []string{"trustedrouter", "maple", PeanutEndpoint} {
		denied := WithRequestPrivacy(ctx, PeanutModel, nil, &qtypes.ProviderRouting{Only: []string{id}})
		if err := validateConfidentialAuthorization(denied, &a); err == nil {
			t.Fatalf("accepted conflicting nested pin %q", id)
		}
	}
	for _, model := range []string{"other", "trustedrouter/auto"} {
		unrelated := WithRequestPrivacy(t.Context(), model, nil, pin)
		if !ProviderPinAllows(unrelated, "hixtube") || validateConfidentialAuthorization(unrelated, &a) == nil {
			t.Fatal("unrelated request authorized local Peanut")
		}
	}
	multi := WithRequestPrivacy(t.Context(), PeanutModel, []string{"other"}, pin)
	if validateConfidentialAuthorization(multi, &a) == nil {
		t.Fatal("local pin escaped into a model fallback list")
	}
	for _, provider := range []string{"trustedrouter", "hixtube"} {
		remote := Authorization{Provider: provider, Model: "other", UpstreamModel: "other", UsageType: "Credits"}
		if err := validateConfidentialAuthorization(ctx, &remote); err == nil {
			t.Fatal("local pin allowed an unrelated route")
		}
	}
}

func TestPeanutExactAuthorization(t *testing.T) {
	c := RouteCandidate{Provider: "trustedrouter", Model: PeanutModel, UpstreamModel: PeanutNative, EndpointID: PeanutEndpoint, UsageType: "Credits"}
	a := Authorization{Provider: c.Provider, Model: c.Model, UpstreamModel: c.UpstreamModel, EndpointID: c.EndpointID, UsageType: c.UsageType, RouteCandidates: []RouteCandidate{c}}
	if !validPeanutAuthorization(&a) {
		t.Fatal("local identity rejected")
	}
	for _, change := range []func(*Authorization){
		func(b *Authorization) { b.Provider = "hixtube" },
		func(b *Authorization) { b.BYOKSecretRef = "key" },
		func(b *Authorization) { b.RouteCandidates[0].BYOKCacheKey = "key" },
		func(b *Authorization) { b.RouteCandidates[0].EndpointID = "" },
		func(b *Authorization) { b.RouteCandidates[0].UsageType = "BYOK" },
		func(b *Authorization) { b.RouteCandidates = append(b.RouteCandidates, c) },
		func(b *Authorization) { b.UpstreamModel += "latest" },
		func(b *Authorization) { b.Model = "other" },
	} {
		b := a
		b.RouteCandidates = []RouteCandidate{c}
		change(&b)
		if validateConfidentialAuthorization(t.Context(), &b) == nil {
			t.Fatal("admitted mutated identity")
		}
	}
	if validPeanutAuthorization(&Authorization{Model: "other", RouteCandidates: []RouteCandidate{c}}) {
		t.Fatal("admitted implicit Peanut fallback")
	}
}
