package trustedrouter

import (
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"testing"
)

func TestWalnutIdentity(t *testing.T) {
	c := RouteCandidate{Provider: "trustedrouter", Model: WalnutModel, UpstreamModel: WalnutNative, EndpointID: WalnutEndpoint, UsageType: "Credits"}
	a := Authorization{Provider: c.Provider, RequestedModel: c.Model, Model: c.Model, UpstreamModel: c.UpstreamModel, EndpointID: c.EndpointID, UsageType: c.UsageType, RouteCandidates: []RouteCandidate{c}}
	ctx := WithRequestPrivacy(t.Context(), WalnutModel, nil, &qtypes.ProviderRouting{Only: []string{"hixtube"}})
	if err := validateConfidentialAuthorization(ctx, &a); err != nil {
		t.Fatal(err)
	}
	if !PrivateEndpointDispatchAllowed(ctx, c.Provider, c.Model, c.UpstreamModel, c.EndpointID, c.UsageType, false) ||
		PrivateEndpointDispatchAllowed(ctx, c.Provider, PeanutModel, PeanutNative, PeanutEndpoint, c.UsageType, false) ||
		PrivateEndpointDispatchAllowed(ctx, c.Provider, c.Model, c.UpstreamModel, c.EndpointID, c.UsageType, true) {
		t.Fatal("local pin scope")
	}
	a.RequestedModel = PeanutModel
	if validLocalAuthorization(&a) {
		t.Fatal("substituted request")
	}
	a.RequestedModel = c.Model
	a.RouteCandidates[0].UpstreamModel = PeanutNative
	if validLocalAuthorization(&a) {
		t.Fatal("mixed native")
	}
	a.RouteCandidates[0] = RouteCandidate{Provider: "trustedrouter", Model: PeanutModel, UpstreamModel: PeanutNative, EndpointID: PeanutEndpoint, UsageType: "Credits"}
	if validLocalAuthorization(&a) {
		t.Fatal("other local model")
	}
}
