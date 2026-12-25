//go:build !cloud_aws

package maple

import (
	"context"
	"errors"
	"net"
)

// platformEnvironment is how a helper reaches Maple. One that serves a single
// request goes through a tunnel that ends with ctx. So nothing is sent for a
// request that has ended, even where this process may not kill the helper, which
// has a user id of its own. If the request has a check (sendGuard), it is asked
// in the tunnel. The shared helper connects by itself.
func platformEnvironment(ctx context.Context, shared bool) ([]string, func(), error) {
	env := []string{"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"}
	if shared {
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
