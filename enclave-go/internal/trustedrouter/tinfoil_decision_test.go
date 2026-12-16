package trustedrouter

import "testing"

func TestPrivateTinfoilDecisionsArePrepaidAndDecisionOnly(t *testing.T) {
	ctx := WithTrustedOnly(t.Context())
	for _, native := range []string{"decision-small", "decision-medium", "decision-large"} {
		model := "tinfoil/" + native
		a := Authorization{Provider: "tinfoil", Model: model, UpstreamModel: native, UsageType: "Credits", RouteType: "decide"}
		if err := validateConfidentialAuthorization(ctx, &a); err != nil {
			t.Fatal(err)
		}
		if _, ok := ConfidentialAuctionRoute("tinfoil", model); ok {
			t.Fatal("decision route entered auction")
		}
		for _, change := range []func(*Authorization){
			func(a *Authorization) { a.RouteType = "chat.completions" },
			func(a *Authorization) { a.RouteType = "embeddings" },
			func(a *Authorization) { a.UpstreamModel = "other" },
			func(a *Authorization) { a.UsageType = "BYOK" },
			func(a *Authorization) { a.BYOKCacheKey = "unapproved" },
		} {
			invalid := a
			change(&invalid)
			if validateConfidentialAuthorization(ctx, &invalid) == nil {
				t.Fatal("accepted invalid private decision authorization")
			}
		}
	}
}
