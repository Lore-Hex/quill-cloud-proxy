//go:build !cloud_aws

package llm

import (
	"context"
	"crypto/tls"
	"net"
	"time"
)

func dialTinfoilTLS(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
	// one limit for the connection and its handshake
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	dialer := &net.Dialer{KeepAlive: 30 * time.Second}
	rawConn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return tinfoilHandshake(ctx, rawConn, cfg)
}
