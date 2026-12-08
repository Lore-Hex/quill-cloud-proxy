//go:build cloud_gcp && !cloud_aws && !cloud_azure

package llm

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/design"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
)

func TestJuiceCreatePassesGCPProviderEgress(t *testing.T) {
	const reference = "design_synthetic_egress_check"
	client, err := NewProviderHTTPClientFor(directproviders.JuiceBaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	calls := 0
	rt, ok := client.Transport.(*providerEgressTransport)
	if !ok {
		t.Fatal("Juice client does not enforce the production egress policy")
	}
	rt.base = byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://api.tryjuice.ai/v1/generations" || r.Method != http.MethodPost || r.Header.Get("Idempotency-Key") != reference {
			t.Fatalf("unexpected create destination or idempotency key")
		}
		return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(
			`{"id":"gen_fixture","object":"generation","model":"juice-1","client_user_id":"` + reference + `","external_reference":"` + reference + `","status":"processing"}`,
		))}, nil
	})
	j, err := design.NewJuice("fixture", client.Transport)
	if err != nil {
		t.Fatal(err)
	}
	got, err := j.Create(context.Background(), reference, "fixture")
	if err != nil || got == nil || got.Status != "processing" || calls != 1 {
		t.Fatalf("create through GCP egress: calls=%d err=%v", calls, err)
	}
}
