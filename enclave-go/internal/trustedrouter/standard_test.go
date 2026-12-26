package trustedrouter

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestStandardAuthorizationNeedsTheControlPlanesAnswer(t *testing.T) {
	plain, standard := context.Background(), WithStandardOnly(context.Background())
	if err := validateStandardAuthorization(plain, nil); err != nil {
		t.Fatal(err)
	}
	for _, authorization := range []*Authorization{nil, {Model: "lab/good"}} {
		if err := validateStandardAuthorization(standard, authorization); err == nil || err.StatusCode != 503 {
			t.Fatalf("unanswered rule accepted: %v", err)
		}
	}
	if err := validateStandardAuthorization(standard, &Authorization{StandardOnly: true}); err != nil {
		t.Fatal(err)
	}
}

func TestStandardOnlySkipsLocalAdmission(t *testing.T) {
	client, _, _ := stageCAdmissionClient(t, "admission_accepted_response.json", http.StatusOK, nil)
	prepare := func(ctx context.Context) *SpendLeaseAdmissionPlan {
		plan, err := client.PrepareSpendLeaseAdmission(ctx, "sk-stage-c-fixture", stageCFixtureRequest(), "chat.completions", time.UnixMilli(2_000_000_005_000))
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}
	if prepare(WithStandardOnly(fixedStageCContext())) != nil {
		t.Fatal("a standard-only request was admitted without the control plane")
	}
	if prepare(fixedStageCContext()) == nil {
		t.Fatal("the fixture no longer admits an ordinary request, so this test proves nothing")
	}
}
