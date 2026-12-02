//go:build !cloud_gcp

package main

import (
	"context"
	"net"
)

// Only the GCP fleet can sit behind a load balancer that states the caller's
// address (proxy_line_gcp.go). On every other platform nothing a peer sends
// is read as a PROXY line, and the failed sign-in limiter keeps counting
// against the socket's peer.
func withProxyLineCaller(ctx context.Context, _ net.Conn) context.Context {
	return ctx
}
