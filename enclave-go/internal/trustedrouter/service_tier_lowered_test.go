package trustedrouter

import (
	"errors"
	"testing"
)

// The frozen candidate of an Ultrafast route holds the Ultrafast price. When
// OpenAI served the request at another tier, only the synchronous settle can
// charge the standard one.
func TestAsyncBuilderRefusesALoweredUltrafastTier(t *testing.T) {
	const route = "openai/gpt-6.2-astra-ultrafast@openai/prepaid"
	for _, tc := range []struct {
		endpoint, tier string
		lowered        bool
	}{
		{route, "default", true}, {route, "priority", true}, {route, "", false},
		{"openai/gpt-6.2-astra@openai/prepaid", "default", false},
		{"z-ai/glm-5.3-flash-ultrafast@fireworks/prepaid", "default", false},
	} {
		for _, c := range mergedBillingCases(t) {
			if c.Charge == nil || len(c.Snapshot) == 0 || len(c.Raw) == 0 {
				continue
			}
			a, usage := bindBillingCase(t, c)
			usage.SelectedEndpoint, usage.ServiceTier = tc.endpoint, tc.tier
			usage.InputExcludesCache = false
			if _, err := buildAsyncSettlement(a.async, usage); errors.Is(err, errServiceTierLowered) != tc.lowered {
				t.Fatalf("%s tier %q: err = %v", tc.endpoint, tc.tier, err)
			}
			break
		}
	}
}
