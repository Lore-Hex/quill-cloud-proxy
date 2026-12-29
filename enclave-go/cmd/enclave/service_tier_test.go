package main

import (
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Settlement happens AFTER the upstream generation has been made and paid for,
// so a tier word the control plane refuses costs us the provider spend AND
// fails the caller's request. Anthropic reports "standard" where OpenAI reports
// "default"; forwarding that verbatim 502'd every anthropic/* request in
// production with "settlement service_tier must be the actual default or
// priority tier".
func TestCanonicalServiceTier(t *testing.T) {
	cases := []struct {
		reported string
		want     string
		ok       bool
	}{
		{"standard", "default", true},     // Anthropic's word for the ordinary tier
		{"STANDARD", "default", true},     // providers are inconsistent about case
		{"  standard  ", "default", true}, // ...and about whitespace
		{"default", "default", true},      // OpenAI's word
		{"priority", "priority", true},
		// Cheaper tiers must NOT become "default": settling one of those at the
		// default rate would overcharge the customer.
		{"batch", "", false},
		{"flex", "", false},
		{"scale", "", false},
		// Unknown or absent: drop it, keeping the requested tier that was
		// already validated before the request went upstream.
		{"turbo-supreme", "", false},
		{"", "", false},
	}

	for _, tc := range cases {
		got, ok := canonicalServiceTier(tc.reported)
		if got != tc.want || ok != tc.ok {
			t.Errorf("canonicalServiceTier(%q) = (%q, %v), want (%q, %v)",
				tc.reported, got, ok, tc.want, tc.ok)
		}
	}
}

func TestApplyCacheUsageNormalizesAnthropicStandard(t *testing.T) {
	usage := trustedrouter.Usage{ServiceTier: "default"}
	applyCacheUsage(&usage, adapter.StreamResult{
		Usage: &adapter.StreamUsage{ServiceTier: "standard"},
	})
	if usage.ServiceTier != "default" {
		t.Errorf("anthropic %q settled as %q, want default", "standard", usage.ServiceTier)
	}
}

// An unusable provider report must leave the requested tier untouched rather
// than overwriting it with a word settlement will reject.
func TestApplyCacheUsageKeepsRequestedTierWhenReportIsUnusable(t *testing.T) {
	for _, reported := range []string{"", "batch", "nonsense"} {
		usage := trustedrouter.Usage{ServiceTier: "priority"}
		applyCacheUsage(&usage, adapter.StreamResult{
			Usage: &adapter.StreamUsage{ServiceTier: reported},
		})
		if usage.ServiceTier != "priority" {
			t.Errorf("reported %q overwrote the requested tier with %q", reported, usage.ServiceTier)
		}
	}
}

// An Ultrafast route's own price is the Ultrafast price. Settlement names a
// tier only when OpenAI served the request at another one, so that the control
// plane charges the model's standard price; what the caller asked for never
// does, also when a fallback chose the route.
func TestUltrafastRouteSettlesTheTierThatServed(t *testing.T) {
	const route = "openai/gpt-6.2-astra-ultrafast@openai/prepaid"
	for _, requested := range []string{"", "default", "priority", "auto"} {
		for reported, want := range map[string]string{"ultrafast": "", "": "", "default": "default", "priority": "priority"} {
			usage := trustedrouter.Usage{SelectedEndpoint: route,
				ServiceTier: requestedServiceTierForSettlement(&types.OpenAIChatRequest{ServiceTier: requested})}
			applyCacheUsage(&usage, adapter.StreamResult{Usage: &adapter.StreamUsage{InputTokens: 1, OutputTokens: 1, ServiceTier: reported}})
			if usage.ServiceTier != want {
				t.Errorf("requested %q reported %q settles %q, want %q", requested, reported, usage.ServiceTier, want)
			}
		}
	}
	noUsage := trustedrouter.Usage{SelectedEndpoint: route, ServiceTier: "default"}
	applyCacheUsage(&noUsage, adapter.StreamResult{})
	if noUsage.ServiceTier != "" {
		t.Errorf("a stream without usage settles %q", noUsage.ServiceTier)
	}
	// Any other route keeps the tier its caller asked for, as before.
	other := trustedrouter.Usage{SelectedEndpoint: "openai/gpt-6.2-astra@openai/prepaid", ServiceTier: "priority"}
	applyCacheUsage(&other, adapter.StreamResult{Usage: &adapter.StreamUsage{ServiceTier: "ultrafast"}})
	if other.ServiceTier != "priority" {
		t.Errorf("another route settles %q", other.ServiceTier)
	}
}

func TestWebSearchReportsTheTierThatServed(t *testing.T) {
	const fast, plain, claude = "openai/gpt-6.2-astra-ultrafast@openai/prepaid", "openai/gpt-6.2-astra@openai/prepaid", "anthropic/claude-opus-5.6@anthropic/prepaid"
	for _, tc := range []struct {
		model, endpoint string
		hidden          bool
		reported, want  string
	}{
		{"openai/gpt-6.2-astra-ultrafast", fast, false, "ultrafast", "ultrafast"},
		{"gpt-6.2-astra-ultrafast", fast, false, "default", "default"},
		{"openai/gpt-6.2-astra-ultrafast", fast, false, "", ""},
		{"openai/gpt-6-astra-ultrafast:nitro", fast, false, "default", "default"},
		// Its fallbacks: a public one, and one that hides what serves it.
		{"openai/gpt-6.2-astra-ultrafast", claude, false, "standard", "default"},
		{"openai/gpt-6.2-astra-ultrafast", claude, false, "secret-host-tier", ""},
		{"openai/gpt-6.2-astra-ultrafast", fast, true, "ultrafast", ""},
		{"openai/gpt-6.2-astra-ultrafast", claude, true, "standard", "default"},
		// Another model's fallback to it.
		{"openai/gpt-6.2-astra", fast, false, "ultrafast", "ultrafast"},
		{"openai/gpt-6.2-astra", fast, true, "ultrafast", ""},
		{"private/proxy", fast, true, "default", ""},
		// Other models answer as before.
		{"openai/gpt-6.2-astra", plain, false, "default", ""},
		{"anthropic/claude-opus-5.6", claude, false, "standard", ""},
	} {
		req := &types.OpenAIChatRequest{Model: tc.model, Response: &types.ResponseRequestMeta{ServiceTier: "default"}}
		final := fusionCallResult{Endpoint: tc.endpoint, Authorization: &trustedrouter.Authorization{HidePublicMetadata: tc.hidden},
			Result: adapter.StreamResult{Usage: &adapter.StreamUsage{ServiceTier: tc.reported}}}
		setWebSearchServiceTier(req, final)
		if got := req.Response.ActualServiceTier; got != tc.want {
			t.Errorf("%+v: answer says %q", tc, got)
		}
		setWebSearchServiceTier(req, fusionCallResult{Endpoint: tc.endpoint})
	}
}

func TestALongContextComboTakesUltrafastWhereItTakesItsModel(t *testing.T) {
	for _, model := range []string{"openai/gpt-6-astra", "openai/gpt-6-astra-ultrafast"} {
		req := &types.OpenAIChatRequest{Model: model, InternalLongContextCombo: true}
		if err := constrainLongContextComboRoute(req); err != nil || len(req.Provider.Only) != 1 || req.Provider.Only[0] != "openai" {
			t.Errorf("%s: %+v %v", model, req.Provider, err)
		}
	}
}

func TestAdvisorGivesUltrafastItsModelsOwnContext(t *testing.T) {
	for _, model := range []string{"openai/gpt-6-astra-ultrafast", "gpt-6-astra-ultrafast"} {
		if got, want := advisorContextLimitTokens(model), advisorContextLimitTokens("openai/gpt-6-astra"); got != want {
			t.Errorf("%s: limit %d, want %d", model, got, want)
		}
	}
}
