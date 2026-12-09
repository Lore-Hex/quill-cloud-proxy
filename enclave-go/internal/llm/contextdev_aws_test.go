//go:build cloud_aws

package llm

import "testing"

func TestContextDevAWSTunnel(t *testing.T) {
	checkSearchTunnel(t, "api.context.dev", 8138)
}

func TestNimblewayAWSTunnel(t *testing.T) {
	checkSearchTunnel(t, "api.nimbleway.com", 8144)
}

func checkSearchTunnel(t *testing.T, host string, port int) {
	t.Helper()
	matches := 0
	for _, tunnel := range AWSProviderTunnels() {
		if tunnel.Host != host {
			continue
		}
		matches++
		if tunnel.CID != 3 || int(tunnel.Port) != port {
			t.Fatalf("%s tunnel = %+v, want parent CID 3 port %d", host, tunnel, port)
		}
	}
	if matches != 1 {
		t.Fatalf("%s tunnel count = %d, want one", host, matches)
	}
}
