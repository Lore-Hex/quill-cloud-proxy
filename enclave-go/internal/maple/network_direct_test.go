//go:build !cloud_aws

package maple

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

// TestDirectHelperEnvironment: the shared helper connects by itself. That of a
// single request, with a check or without, is told to use the tunnel, which ends
// with the request.
func TestDirectHelperEnvironment(t *testing.T) {
	const certificates = "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
	env, stop, err := platformEnvironment(t.Context(), true)
	if err != nil || !slices.Equal(env, []string{certificates}) {
		t.Fatalf("the shared helper: %q, %v", env, err)
	}
	stop()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	checked, _ := withSendGuard(sendcheck.With(ctx, func() error { return nil }), cancel)
	for name, ctx := range map[string]context.Context{"a request": ctx, "a request with a check": checked} {
		env, stop, err = platformEnvironment(ctx, false)
		if err != nil || len(env) != 2 || env[0] != certificates || !strings.HasPrefix(env[1], "HTTPS_PROXY=http://127.0.0.1:") {
			t.Fatalf("%s: %q, %v", name, env, err)
		}
		stop()
	}
}

// TestDialDirectKnowsTheTunnelsDestinations: each destination of the tunnel is
// dialed by its name, and nothing else is. The context has ended, so nothing
// leaves this machine.
func TestDialDirectKnowsTheTunnelsDestinations(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for destination, port := range tunnelPorts {
		if conn, err := dialDirect(ctx, port); conn != nil || err == nil || !strings.Contains(err.Error(), "cancel") {
			t.Errorf("%s: %v, %v", destination, conn, err)
		}
	}
	if conn, err := dialDirect(ctx, 443); conn != nil || err == nil || err.Error() != "maple: unknown tunnel destination" {
		t.Errorf("another port: %v, %v", conn, err)
	}
}
