//go:build !cloud_aws

package llm

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestImageDialRejectsNonPublicLiteralBeforeConnect(t *testing.T) {
	// Invalid network makes actual I/O impossible even if a check regresses.
	for _, host := range []string{
		"100.64.0.0", "100.127.255.255", "168.63.129.16", "::ffff:168.63.129.16",
		"::ffff:100.64.1.2", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "fc00::1",
	} {
		_, err := safeImageDialContext(context.Background(), "no-network", net.JoinHostPort(host, "443"))
		if err == nil || !strings.Contains(err.Error(), "private address") {
			t.Errorf("%s: expected rejection before dial, got %v", host, err)
		}
	}
}
