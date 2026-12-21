//go:build cloud_aws

package main

import (
	"context"
	"errors"
	"net/http"
	"testing"
)

func TestAWSBuildInstallsVsockTransport(t *testing.T) {
	before := http.DefaultTransport
	if got := installPlatformTransport(); got != "vsock" {
		t.Fatalf("installPlatformTransport() = %q, want vsock", got)
	}
	if http.DefaultTransport == before {
		t.Fatal("AWS transport did not replace the direct network transport")
	}
	if _, ok := vsockTunnels["inference.tinfoil.sh"]; !ok {
		t.Fatal("AWS sidecar is missing the Tinfoil verification tunnel")
	}
	for host, wantPort := range map[string]uint32{
		"cdn.confidential.cloud": 8148,
		"api.github.com":         8149,
		"tuf-repo.github.com":    8150,
	} {
		if got := vsockTunnels[host]; got != wantPort {
			t.Errorf("AWS sidecar tunnel %s = %d, want %d", host, got, wantPort)
		}
	}
	transport := newPrivatemodeReleaseTransport()
	if transport.DialContext == nil || transport.Proxy != nil {
		t.Fatal("Privatemode release transport must dial over vsock with no HTTP proxy")
	}
	_, err := transport.DialContext(context.Background(), "tcp", "unlisted.invalid:443")
	var unconfigured *unconfiguredHostError
	if !errors.As(err, &unconfigured) {
		t.Fatalf("unlisted host did not fail closed via vsock: %v", err)
	}
}
