package trustedrouter

import (
	"context"
	"fmt"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestTrustedHostGuardsPrimaryAndEveryFallback(t *testing.T) {
	ctx := WithConfidentialOnly(WithTrustedOnly(context.Background()))
	if !TrustedOnly(ctx) || !ConfidentialOnly(ctx) || ValidateHostRouting(ctx, nil) == nil || ValidateHostRouting(ctx, &qtypes.ProviderRouting{MinPrivacy: "confidential"}) == nil {
		t.Fatal("lost Trusted floor")
	}
	a := &Authorization{Provider: "tinfoil", Model: "openai/gpt-oss-120b", UpstreamModel: "gpt-oss-120b", UsageType: "Credits"}
	good := RouteCandidate{Provider: "privatemode", Model: "z-ai/glm-5.3", UpstreamModel: "glm-5.3", UsageType: "Credits"}
	a.RouteCandidates = []RouteCandidate{good}
	if err := validateConfidentialAuthorization(ctx, a); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*RouteCandidate){
		func(c *RouteCandidate) { c.Provider = "other" },
		func(c *RouteCandidate) { c.Model = "" },
		func(c *RouteCandidate) { c.UpstreamModel = "" },
	} {
		bad := good
		change(&bad)
		a.RouteCandidates = []RouteCandidate{good, bad}
		if err := validateConfidentialAuthorization(ctx, a); err == nil {
			t.Fatal("accepted unqualified fallback")
		}
	}
	a.RouteCandidates = []RouteCandidate{good}
	a.Provider = "unknown"
	if err := validateConfidentialAuthorization(ctx, a); err == nil {
		t.Fatal("accepted unqualified primary")
	}
}

func TestTrustedManagedFallbackRequiresReviewedIdentity(t *testing.T) {
	ctx := WithTrustedOnly(t.Context())
	for route := range trustedManagedRoutes {
		c := RouteCandidate{Provider: route[0], Model: route[1], UpstreamModel: route[2], UsageType: "Credits"}
		c.EndpointID = c.Model + "@" + c.Provider + "/prepaid"
		a := &Authorization{Provider: c.Provider, Model: c.Model, UpstreamModel: c.UpstreamModel, EndpointID: c.EndpointID, UsageType: "Credits", RouteCandidates: []RouteCandidate{c}}
		if err := validateConfidentialAuthorization(ctx, a); err != nil {
			t.Fatal(err)
		}
		for _, change := range []func(*RouteCandidate){
			func(c *RouteCandidate) { c.UpstreamModel += "-latest" },
			func(c *RouteCandidate) { c.UsageType = "BYOK" },
			func(c *RouteCandidate) { c.BYOKSecretRef = "test-ref" },
			func(c *RouteCandidate) {
				c.Provider = "confidential-ai"
				c.Model = "deepseek/deepseek-v4.1-flash-1017"
				c.UpstreamModel = "deepseek-ai/DeepSeek-V4.1-Flash-1017"
			},
		} {
			bad := c
			change(&bad)
			a.RouteCandidates = []RouteCandidate{c, bad}
			if validateConfidentialAuthorization(ctx, a) == nil {
				t.Fatal("unqualified fallback accepted")
			}
		}
	}
}

func TestRetiredMapleWorkloadIsNotTrusted(t *testing.T) {
	maple := RouteCandidate{Provider: "maple", Model: "dealignai/deepseek-v4.1-flash-1017-uncensored", UpstreamModel: "deepseek-v4-1-flash-1017-uncensored", UsageType: "Credits"}
	for _, a := range []*Authorization{
		{Provider: maple.Provider, Model: maple.Model, UpstreamModel: maple.UpstreamModel, UsageType: maple.UsageType},
		{Provider: "tinfoil", Model: "openai/gpt-oss-120b", UpstreamModel: "gpt-oss-120b", UsageType: "Credits", RouteCandidates: []RouteCandidate{maple}},
	} {
		if err := validateConfidentialAuthorization(WithTrustedOnly(t.Context()), a); err == nil || err.Type != "trusted_route_unavailable" {
			t.Fatal("retired Maple model must not be a Trusted primary or fallback")
		}
	}
}

// TestRequestPrivacyKnowsEveryNameOfAFloor: these are the names that the
// control plane takes in provider.min_privacy, and the models that stand for a
// floor. One that asks for less than Confidential is the control plane's alone.
func TestRequestPrivacyKnowsEveryNameOfAFloor(t *testing.T) {
	names := map[string][]string{
		"trusted":      {"trusted"},
		"confidential": {"verified", "confidential", "e2e", "e2ee", "max", "maximum"},
		"":             {"", "open", "standard", "any", "no_store", "no-store", "nostore", "zdr", "zero_retention", "zero-retention"},
	}
	models := map[string][]string{
		"trusted":      {"trustedrouter/trusted"},
		"confidential": {"trustedrouter/verified", "trustedrouter/e2e", "trustedrouter/confidential"},
		"":             {"trustedrouter/zdr", "trustedrouter/auto", "openai/gpt-oss-120b"},
	}
	want := func(floor, asked string, ctx context.Context) {
		t.Helper()
		if ConfidentialOnly(ctx) != (floor != "") || TrustedOnly(ctx) != (floor == "trusted") {
			t.Errorf("%s: confidential %v, trusted %v, want the floor %q", asked, ConfidentialOnly(ctx), TrustedOnly(ctx), floor)
		}
	}
	for floor, all := range names {
		for _, name := range all {
			for _, written := range []string{name, " " + strings.ToUpper(name)} {
				want(floor, fmt.Sprintf("min_privacy %q", written), WithRequestPrivacy(t.Context(), "openai/gpt-oss-120b", nil, &qtypes.ProviderRouting{MinPrivacy: written}))
			}
		}
	}
	for floor, all := range models {
		for _, model := range all {
			own := strings.Replace(model, "trustedrouter/", "nyte/", 1)
			for _, written := range []string{model, own, " " + strings.ToUpper(model), model + ":online"} {
				want(floor, "the model "+written, WithRequestPrivacy(t.Context(), written, nil, nil))
				want(floor, "the fallback "+written, WithRequestPrivacy(t.Context(), "openai/gpt-oss-120b", []string{written}, nil))
			}
		}
	}
}

func TestRequestPrivacyAppliesToEveryCandidateAndInheritedCalls(t *testing.T) {
	maple := RouteCandidate{Provider: "maple", Model: "dealignai/deepseek-v4.1-flash-1017-uncensored", UpstreamModel: "deepseek-v4-1-flash-1017-uncensored", UsageType: "Credits"}
	for _, ctx := range []context.Context{
		WithConfidentialOnly(t.Context()),
		WithRequestPrivacy(t.Context(), "nyte/e2e", nil, nil),
		WithRequestPrivacy(t.Context(), "nyte/verified", nil, nil),
		WithRequestPrivacy(t.Context(), "other", []string{"nyte/confidential"}, nil),
		WithRequestPrivacy(t.Context(), "other", nil, &qtypes.ProviderRouting{MinPrivacy: "maximum"}),
		WithRequestPrivacy(t.Context(), "other", nil, &qtypes.ProviderRouting{MinPrivacy: "verified"}),
	} {
		a := &Authorization{Provider: maple.Provider, Model: maple.Model, UpstreamModel: maple.UpstreamModel, UsageType: "Credits"}
		child := WithRequestPrivacy(ctx, "other", nil, nil)
		if err := validateConfidentialAuthorization(child, a); err != nil {
			t.Fatal(err)
		}
		for _, modify := range []func(*RouteCandidate){
			func(c *RouteCandidate) { c.Provider = "other" },
			func(c *RouteCandidate) { c.Model = "other" },
			func(c *RouteCandidate) { c.UpstreamModel = "other" },
			func(c *RouteCandidate) { c.UsageType = "BYOK" },
			func(c *RouteCandidate) { c.BYOKSecretRef = "unexpected" },
		} {
			bad := maple
			modify(&bad)
			a.RouteCandidates = []RouteCandidate{maple, bad}
			if validateConfidentialAuthorization(child, a) == nil {
				t.Fatal("accepted unreviewed candidate")
			}
			if err := validateConfidentialAuthorization(t.Context(), a); err != nil {
				t.Fatal("ordinary routing changed", err)
			}
		}
		a.RouteCandidates = nil
		a.BroadcastDestinations = []BroadcastDestination{{IncludeContent: true}}
		if validateConfidentialAuthorization(child, a) == nil {
			t.Fatal("authorized content export")
		}
	}
	if !TrustedOnly(WithRequestPrivacy(WithConfidentialOnly(t.Context()), "other", []string{"nyte/trusted:online"}, nil)) {
		t.Fatal("fallback alias failed to raise the outer request floor")
	}
}
