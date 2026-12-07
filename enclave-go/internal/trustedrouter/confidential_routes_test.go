package trustedrouter

import (
	"slices"
	"sort"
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
	if !slices.Equal(got, want) {
		t.Fatalf("confidentialRoutes providers = %v, want %v", got, want)
	}
}
