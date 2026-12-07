//go:build !cloud_gcp || cloud_aws || cloud_azure

package llm

import (
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
	"testing"
)

func TestJuiceIsNotInNonGCPEgress(t *testing.T) {
	if approvedProviderHost("api.tryjuice.ai") {
		t.Fatal("Juice egress must be GCP-only")
	}
	if client, err := NewProviderHTTPClientFor(directproviders.JuiceBaseURL); client != nil || err == nil {
		t.Fatal("would enable an unusable paid route")
	}
}
