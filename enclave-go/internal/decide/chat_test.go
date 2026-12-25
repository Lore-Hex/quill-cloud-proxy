package decide

import "testing"

func TestEveryModelAliasNamesAHostedModel(t *testing.T) {
	for alias, canonical := range ModelAliases {
		if !IsHostedModel(canonical) || IsHostedModel(alias) {
			t.Errorf("%s -> %s: an alias must name a hosted model and not be one", alias, canonical)
		}
		if CanonicalModel(alias) != canonical || CanonicalModel(canonical) != canonical {
			t.Errorf("CanonicalModel(%s) = %s", alias, CanonicalModel(alias))
		}
	}
	if CanonicalModel("openai/gpt-oss-20b") != "openai/gpt-oss-20b" {
		t.Error("a chat model must pass through unchanged")
	}
}

func TestSubquadraticSnapManagedDecision(t *testing.T) {
	host, native := ManagedDecision("subquadratic/subq-snap-1.3")
	if host != "subquadratic" || native != "subq-snap-1.3" || !IsHostedModel("subquadratic/subq-snap-1.3") {
		t.Fatalf("ManagedDecision(subq-snap-1.3) = (%q, %q)", host, native)
	}
	for _, other := range []string{"subquadratic/subq-snap-latest", "subquadratic/subq-savant-1.4", "subquadratic/subq-savant-1.5", "subq-snap-1.3"} {
		if h, n := ManagedDecision(other); h != "" || n != "" {
			t.Errorf("unexpected ManagedDecision(%q) = (%q, %q)", other, h, n)
		}
	}
}
