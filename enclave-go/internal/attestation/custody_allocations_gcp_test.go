//go:build cloud_gcp && !race

package attestation

import (
	"testing"
	"time"
)

// Race instrumentation changes entry allocations of the full mint function
// versus the small main-path helper. Measure the production build here; the
// lock-held/nil-state test checks the bypass structurally in every build.
func TestPublicRefusalAllocationsMatchMain(t *testing.T) {
	quietLog(t)
	for _, enabled := range []bool{false, true} {
		q := newPublicTokenQueue(4, time.Second, time.Second)
		if enabled {
			q.enableCustody()
		}
		for range cap(q.admitted) {
			q.admitted <- struct{}{}
		}
		ctx := t.Context()
		baseline := testing.AllocsPerRun(1000, func() { _ = refuseLikeMain(ctx, q.admitted) })
		got := testing.AllocsPerRun(1000, func() { _, _ = q.mint(ctx, nil) })
		if got != baseline {
			t.Fatalf("refusal allocations=%g, main=%g", got, baseline)
		}
		t.Logf("refusal allocations: main=%g repaired=%g", baseline, got)
	}
}
