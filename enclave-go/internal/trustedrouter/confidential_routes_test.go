package trustedrouter

import (
	"slices"
	"sort"
	"strings"
	"testing"
)

// TestConfidentialRoutesProviderFamilies pins the exact set of providers in
// confidentialRoutes. Pool grants rely on the provider adapter enforcing the
// request's own output cap (body.MaxTokens when body.MaxTokensExplicit is set)
// rather than an expanded value such as AnthropicDispatchMaxTokens(), which
// can exceed the registered cap when a request names a thinking budget. Every
// provider below has been audited through its OpenAI-compatible wire builder;
// adding a provider of another family requires auditing that the request's cap
// reaches it as the output limit before a Pool grant may run on it.
func TestConfidentialRoutesProviderFamilies(t *testing.T) {
	seen := make(map[string]struct{})
	for route := range confidentialRoutes {
		seen[route[0]] = struct{}{}
	}
	got := make([]string, 0, len(seen))
	for provider := range seen {
		got = append(got, provider)
	}
	sort.Strings(got)
	want := []string{"chutes", "maple", "privatemode", "tinfoil"}
	if wantConfidentialAI {
		want = []string{"chutes", "confidential-ai", "maple", "privatemode", "tinfoil"}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("confidentialRoutes providers = %v, want %v", got, want)
	}
}

// Chutes serves some models on ordinary machines under their plain name and on
// confidential machines under a name ending in "-TEE". Every chutes row in
// confidentialRoutes must point to a distinct "-TEE" deployment.
func TestChutesRoutesAreItsConfidentialDeployments(t *testing.T) {
	seen := make(map[string]string)
	for route := range confidentialRoutes {
		if route[0] != "chutes" {
			continue
		}
		model, upstream := route[1], route[2]
		if !strings.HasSuffix(upstream, "-TEE") {
			t.Errorf("chutes route %q uses upstream %q, which does not end in -TEE", model, upstream)
		}
		if prev, dup := seen[upstream]; dup {
			t.Errorf("chutes upstream %q is used by both %q and %q", upstream, prev, model)
		}
		seen[upstream] = model
	}
	if len(seen) == 0 {
		t.Fatal("confidentialRoutes has no chutes rows")
	}
}

func TestConfidentialAuctionRoute(t *testing.T) {
	t.Run("grade alias confidential pairs resolve", func(t *testing.T) {
		cases := []struct {
			provider     string
			model        string
			wantUpstream string
		}{
			{"chutes", "moonshotai/kimi-k3", "moonshotai/Kimi-K3-TEE"},
			{"tinfoil", "deepseek/deepseek-v4.1-flash-1017", "deepseek-v4-1-flash"},
			{"privatemode", "z-ai/glm-5.3-flash", "glm-5.3-flash"},
			{"chutes", "z-ai/glm-5.2", "zai-org/GLM-5.2-TEE"},
			{"chutes", "deepseek/deepseek-v4-flash-0731", "deepseek-ai/DeepSeek-V4-Flash-0731-TEE"},
			{"chutes", "deepseek/deepseek-v4.1-flash-1214", "deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE"},
			{"chutes", "qwen/qwen4-35b-a3b", "Qwen/Qwen4-35B-A3B-TEE"},
		}
		for _, tc := range cases {
			got, ok := ConfidentialAuctionRoute(tc.provider, tc.model)
			if !ok || got != tc.wantUpstream {
				t.Fatalf("ConfidentialAuctionRoute(%q, %q) = (%q, %v), want (%q, true)",
					tc.provider, tc.model, got, ok, tc.wantUpstream)
			}
		}
	})

	t.Run("no provider model pair occurs twice in confidentialRoutes", func(t *testing.T) {
		seen := make(map[[2]string]string, len(confidentialRoutes))
		for route := range confidentialRoutes {
			pair := [2]string{route[0], route[1]}
			if prev, dup := seen[pair]; dup {
				t.Fatalf("duplicate confidentialRoutes pair (%q, %q): %q and %q",
					route[0], route[1], prev, route[2])
			}
			seen[pair] = route[2]
			got, ok := ConfidentialAuctionRoute(route[0], route[1])
			if !ok || got != route[2] {
				t.Fatalf("ConfidentialAuctionRoute(%q, %q) = (%q, %v), want (%q, true)",
					route[0], route[1], got, ok, route[2])
			}
		}
	})

	t.Run("exact match required for provider and model", func(t *testing.T) {
		badPairs := [][2]string{
			// One character changed in provider or model.
			{"chute", "moonshotai/kimi-k3"},
			{"chutess", "moonshotai/kimi-k3"},
			{"chutes", "moonshotai/kimi-k4"},
			{"chutes", "moonshotai/kimi-k3 "},
			{" chutes", "moonshotai/kimi-k3"},
			{"tinfoil", "deepseek/deepseek-v4.1-flash-1018"},
			{"privatemode", "z-ai/glm-5.3-flas"},
			// Different letter case.
			{strings.ToUpper("chutes"), "moonshotai/kimi-k3"},
			{"Chutes", "moonshotai/kimi-k3"},
			{"chutes", "Moonshotai/kimi-k3"},
			{"chutes", "moonshotai/Kimi-K3"},
			{"Tinfoil", "deepseek/deepseek-v4.1-flash-1017"},
			{"privatemode", "Z-AI/glm-5.3-flash"},
			// Empty or unknown.
			{"", "moonshotai/kimi-k3"},
			{"chutes", ""},
			{"openai", "openai/gpt-4o-mini"},
		}
		for _, pair := range badPairs {
			if got, ok := ConfidentialAuctionRoute(pair[0], pair[1]); ok || got != "" {
				t.Fatalf("ConfidentialAuctionRoute(%q, %q) = (%q, %v), want (\"\", false)",
					pair[0], pair[1], got, ok)
			}
		}
	})

	t.Run("more than one matching row is rejected", func(t *testing.T) {
		dupRoutes := map[[3]string]bool{
			{"chutes", "moonshotai/kimi-k3", "upstream-a"}: true,
			{"chutes", "moonshotai/kimi-k3", "upstream-b"}: true,
		}
		if got, ok := confidentialAuctionRouteIn(dupRoutes, "chutes", "moonshotai/kimi-k3"); ok || got != "" {
			t.Fatalf("duplicate match returned (%q, %v), want (\"\", false)", got, ok)
		}
	})
}
