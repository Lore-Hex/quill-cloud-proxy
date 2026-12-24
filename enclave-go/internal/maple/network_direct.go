//go:build !cloud_aws

package maple

import (
	"context"
	"errors"
	"net"
)

// platformEnvironment lets the helper connect by itself. The helper of a
// request with a check (sendGuard) is given the tunnel, where the check is asked.
func platformEnvironment(ctx context.Context) ([]string, func(), error) {
	env := []string{"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"}
	if sendGuardOf(ctx) == nil {
		return env, func() {}, nil
	}
	tunnel, stop, err := startTunnel(ctx, func(port uint32) (net.Conn, error) { return dialDirect(ctx, port) })
	if err != nil {
		return nil, nil, err
	}
	return append(env, tunnel), stop, nil
}

// dialDirect connects to the destination that has port in tunnelPorts.
func dialDirect(ctx context.Context, port uint32) (net.Conn, error) {
	for destination, its := range tunnelPorts {
		if its == port {
			return (&net.Dialer{}).DialContext(ctx, "tcp", destination)
		}
	}
	return nil, errors.New("maple: unknown tunnel destination")
}
