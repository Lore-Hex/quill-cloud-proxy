package trustedrouter

import (
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestNearConfidentialGLM(t *testing.T) {
	const provider, model = "near-ai", "z-ai/glm-5.3-flash"
	noFallback := false
	for _, tc := range []struct {
		name, floor, model, upstream, usage string
		want                                bool
	}{
		{"managed", "confidential", model, model, "Credits", wantNearGLM},
		{"trusted", "trusted", model, model, "Credits", false},
		{"byok", "confidential", model, model, "BYOK", false},
		{"unfunded", "confidential", model, model, "", false},
		{"wrong upstream", "confidential", model, "glm-5.3-flash", "Credits", false},
		{"wrong model", "confidential", "z-ai/glm-5.3", model, "Credits", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := WithRequestPrivacy(t.Context(), tc.model, nil, &qtypes.ProviderRouting{
				Only: qtypes.StringList{provider}, MinPrivacy: tc.floor, AllowFallbacks: &noFallback,
			})
			a := &Authorization{Provider: provider, Model: tc.model, UpstreamModel: tc.upstream, UsageType: tc.usage}
			if tc.usage == "BYOK" {
				a.BYOKProvider, a.BYOKSecretRef = provider, "fixture"
			}
			if err := validateConfidentialAuthorization(ctx, a); (err == nil) != tc.want {
				t.Errorf("authorization: want allowed=%v, got %v", tc.want, err)
			}
			if got := PrivateDispatchAllowed(ctx, provider, tc.model, tc.upstream, tc.usage, tc.usage == "BYOK"); got != tc.want {
				t.Errorf("dispatch: want allowed=%v, got %v", tc.want, got)
			}
			if PrivateDispatchAllowed(ctx, provider, tc.model, tc.upstream, tc.usage, true) {
				t.Error("accepted a customer key")
			}
			a.RouteCandidates = []RouteCandidate{{Provider: provider, Model: model, UpstreamModel: "z-ai/glm-5.2", UsageType: "Credits"}}
			if validateConfidentialAuthorization(ctx, a) == nil {
				t.Error("accepted an unreviewed candidate")
			}
		})
	}
	if _, ok := ConfidentialAuctionRoute(provider, model); ok {
		t.Fatal("helper route must not enter pool auctions")
	}
}
