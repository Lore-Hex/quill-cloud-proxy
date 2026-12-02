//go:build !cloud_gcp

package main

import (
	"context"
	"net/http"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
)

// Only the GCP build reads a load balancer's PROXY line. Everywhere else a
// line is ordinary request bytes whoever sends it, including a peer whose
// address is inside Google's proxy ranges, and the failed sign-in limiter
// keeps counting against the socket's peer.
func TestProxyLineIsNeverReadOutsideGCP(t *testing.T) {
	for _, ip := range []string{proxyPeerIP, directPeerIP} {
		t.Run(ip, func(t *testing.T) {
			gateway, limiter := newSignInLimiter(t)
			scripted := newScriptedConn(lineNamingCaller+wrongKeyRequest("Connection: close\r\n"), nil)
			conn := scriptedPeerConn{scriptedConn: scripted, peer: peerAddr(ip)}
			serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
			if status := parseHTTPStatus(scripted.writes.Bytes()); status != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400 for a request that starts with a PROXY line: %s", status, scripted.writes.String())
			}
			assertCharged(t, limiter)

			scripted = newScriptedConn(wrongKeyRequest("Connection: close\r\n"), nil)
			conn = scriptedPeerConn{scriptedConn: scripted, peer: peerAddr(ip)}
			serveOne(context.Background(), conn, auth.New(nil), &fakeStreamingLLM{}, nil, nil, gateway, nil)
			if status := parseHTTPStatus(scripted.writes.Bytes()); status != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401: %s", status, scripted.writes.String())
			}
			assertCharged(t, limiter, direct(ip))

			ctx := context.Background()
			if withProxyLineCaller(ctx, conn) != ctx {
				t.Fatal("a caller address was taken from somewhere other than the socket's peer")
			}
		})
	}
}
