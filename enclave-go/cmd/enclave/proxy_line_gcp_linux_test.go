//go:build linux && cloud_gcp

package main

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
)

// The client disconnect watcher polls the TCP socket itself. A connection
// from a Google proxy has one more wrapper under TLS, and the watcher must
// still reach the socket through it.
func TestDisconnectWatcherReachesTheSocketThroughProxyLineConn(t *testing.T) {
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()
	tlsServer, err := enclavetls.NewSelfSigned("localhost")
	if err != nil {
		t.Fatal(err)
	}
	wrapper := tlsServer.Wrap(proxyLineListener{Listener: peerListener{Listener: tcpListener, peer: peerAddr(proxyPeerIP)}})
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := wrapper.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	peer, err := net.Dial("tcp", tcpListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	serverConn := <-accepted
	defer serverConn.Close()

	// The chain under test really contains the PROXY line wrapper.
	var current net.Conn = serverConn
	found := false
	for range 4 {
		if _, ok := current.(*proxyLineConn); ok {
			found = true
			break
		}
		layer, ok := current.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		current = layer.NetConn()
	}
	if !found {
		t.Fatal("the accepted connection has no proxyLineConn under TLS")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disconnected := clientDisconnect(ctx, &responseStatsConn{Conn: serverConn})
	if disconnected == nil || !canWatchClient(&responseStatsConn{Conn: serverConn}) {
		t.Fatal("the chain with a proxyLineConn did not expose its TCP syscall connection")
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-disconnected:
	case <-time.After(hang):
		t.Fatal("disconnect watcher did not fire after peer close")
	}
}
