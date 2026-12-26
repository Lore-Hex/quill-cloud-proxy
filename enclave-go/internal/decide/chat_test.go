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

func TestDecisionModelsNamespaceIsHosted(t *testing.T) {
	for model, want := range map[string]bool{
		"decisionmodelsio-eu/reax-1.5":            true,
		"decisionmodelsio-eu/s1-fast":             true,
		"decisionmodelsio/another-lab/model-4b":   true,
		"system1models/s1-fast":                   true,
		"system1models-eu/s1-pro":                 true,
		"decisionmodelsio-eu/":                    false,
		"decisionmodelsio-eu":                     false,
		"decisionmodelsio-us/reax-1.5":            false,
		"other/decisionmodelsio-eu/reax-1.5":      false,
		"reax-1.5":                                false,
		"decision-models/baseten-joey-2b-latest-": false,
	} {
		if IsSystem1Model(model) != want || (want && !IsHostedModel(model)) {
			t.Errorf("IsSystem1Model(%q) = %v, want %v", model, !want, want)
		}
	}
}
