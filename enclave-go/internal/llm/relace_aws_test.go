//go:build cloud_aws && llm_multi

package llm

import (
	"encoding/json"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestAWSRelaceManagedEndpointHasTunnel(t *testing.T) {
	t.Parallel()

	// Relace uses a named bootstrap field, not the direct-provider table
	// covered by the parent/enclave tunnel parity check.
	var boot qtypes.BootstrapData
	if err := json.Unmarshal([]byte(`{"relace_api_key":"test-relace"}`), &boot); err != nil {
		t.Fatal(err)
	}
	client := New(&boot).(*multiClient).relace
	const host = "models.relace.ai"
	if client == nil || client.apiKey != "test-relace" || client.baseURL != "https://"+host+"/v1" {
		t.Fatal("Relace bootstrap and managed endpoint must agree")
	}
	matches := 0
	for _, tunnel := range AWSProviderTunnels() {
		if tunnel.Host == host {
			matches++
			if tunnel.CID != 3 || tunnel.Port != 8147 {
				t.Fatalf("unexpected Relace tunnel: %+v", tunnel)
			}
		}
	}
	if matches != 1 {
		t.Fatalf("got %d Relace tunnels, want exactly one", matches)
	}
}
