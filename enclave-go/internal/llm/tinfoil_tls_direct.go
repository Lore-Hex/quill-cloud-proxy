//go:build !cloud_aws

package llm

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

func dialTinfoilTLS(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
	return dialTinfoilTLSWith(ctx, network, addr, cfg, (&net.Dialer{KeepAlive: 30 * time.Second}).DialContext)
}

// dialTinfoilTLSWith has one limit for the connection and its handshake together.
func dialTinfoilTLSWith(ctx context.Context, network, addr string, cfg *tls.Config, dial func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	rawConn, err := dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return tinfoilHandshake(ctx, rawConn, cfg)
}
