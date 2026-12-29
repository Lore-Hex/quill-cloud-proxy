package trustedrouter

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/billingv1"
)

// The frozen candidate of an Ultrafast route holds the Ultrafast price. It
// settles asynchronously at that price, whatever tier the caller named; when
// OpenAI served the request at another tier, only the synchronous settle can
// charge the standard price.
func TestAsyncBuilderRefusesALoweredUltrafastTier(t *testing.T) {
	const ultrafast = "openai/gpt-6.2-astra-ultrafast@openai/prepaid"
	checked := 0
	for _, tc := range mergedBillingCases(t) {
		if tc.Charge == nil || len(tc.Raw) == 0 || !bytes.Contains(tc.Snapshot, []byte(tc.Endpoint)) {
			continue
		}
		if parsed, err := billingv1.ParseSnapshot(tc.Snapshot); err != nil || len(parsed.Candidates()) != 1 {
			continue // renaming one of several would leave them out of order
		}
		for _, endpoint := range []string{tc.Endpoint, ultrafast} {
			c := tc
			c.Endpoint = endpoint
			c.Snapshot = bytes.ReplaceAll(tc.Snapshot, []byte(tc.Endpoint), []byte(endpoint))
			for _, named := range []string{"", "default"} {
				a, usage := bindBillingCase(t, c)
				if named != "" {
					a.async.requested.ServiceTier = &named
				}
				body, err := buildAsyncSettlement(a.async, usage)
				if err != nil || body.Terminal.ChargeMicro != *tc.Charge {
					t.Fatalf("%s on %s, caller named %q: charge %d err %v, want %d", tc.Name, endpoint, named, body.Terminal.ChargeMicro, err, *tc.Charge)
				}
				if endpoint == ultrafast && body.Observed.ServiceTier != nil {
					t.Fatalf("%s: the envelope says tier %q served", tc.Name, *body.Observed.ServiceTier)
				}
				usage.ServiceTier = "default"
				_, err = buildAsyncSettlement(a.async, usage)
				if want := endpoint == ultrafast; errors.Is(err, errServiceTierLowered) != want || (!want && err != nil) {
					t.Fatalf("%s on %s served at default: err = %v", tc.Name, endpoint, err)
				}
			}
			checked++
		}
	}
	if checked < 20 {
		t.Fatalf("only %d cases", checked)
	}
}
