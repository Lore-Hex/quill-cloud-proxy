package trustedrouter

import "testing"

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
