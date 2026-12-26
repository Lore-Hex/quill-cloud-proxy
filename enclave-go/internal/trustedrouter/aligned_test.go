package trustedrouter

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestAlignedAuthorizationNeedsTheControlPlanesAnswer(t *testing.T) {
	plain, aligned := context.Background(), WithAlignedOnly(context.Background())
	if err := validateAlignedAuthorization(plain, nil); err != nil {
		t.Fatal(err)
	}
	for _, authorization := range []*Authorization{nil, {Model: "lab/good"}} {
		if err := validateAlignedAuthorization(aligned, authorization); err == nil || err.StatusCode != 503 {
			t.Fatalf("unanswered rule accepted: %v", err)
		}
	}
	if err := validateAlignedAuthorization(aligned, &Authorization{AlignedOnly: true}); err != nil {
		t.Fatal(err)
	}
}

func TestAlignedOnlySkipsLocalAdmission(t *testing.T) {
	client, _, _ := stageCAdmissionClient(t, "admission_accepted_response.json", http.StatusOK, nil)
	prepare := func(ctx context.Context) *SpendLeaseAdmissionPlan {
		plan, err := client.PrepareSpendLeaseAdmission(ctx, "sk-stage-c-fixture", stageCFixtureRequest(), "chat.completions", time.UnixMilli(2_000_000_005_000))
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	if prepare(WithAlignedOnly(fixedStageCContext())) != nil {
		t.Fatal("an aligned-only request was admitted without the control plane")
	}
	if prepare(fixedStageCContext()) == nil {
		t.Fatal("the fixture no longer admits an ordinary request, so this test proves nothing")
	}
}
