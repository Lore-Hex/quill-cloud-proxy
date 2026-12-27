//go:build linux

package main

import (
	"context"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
)

func TestUserModelDisconnectWatcherUnwrapsProductionTLSChain(t *testing.T) {
	tcpListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpListener.Close()
	tlsServer, err := enclavetls.NewSelfSigned("localhost")
	if err != nil {
		t.Fatal(err)
	}
	wrapper := tlsServer.Wrap(tcpListener)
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	disconnected := clientDisconnect(ctx, &responseStatsConn{Conn: serverConn})
	if disconnected == nil {
		t.Fatal("production tracked TLS chain did not expose its TCP syscall connection")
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

func TestClientConnected(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	socket, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	server := &responseStatsConn{Conn: socket}

	if connected, err := clientConnected(server); err != nil || !connected {
		t.Errorf("a silent client: %t, %v", connected, err)
	}
	if _, err := io.WriteString(client, "next"); err != nil {
		t.Fatal(err)
	}
	next := make([]byte, 4)
	if _, err := io.ReadFull(server, next[:1]); err != nil { // the rest is there
		t.Fatal(err)
	}
	if connected, err := clientConnected(server); err != nil || !connected {
		t.Errorf("a client with a next request: %t, %v", connected, err)
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	// The kernel hands the end over on its own time.
	for deadline := time.Now().Add(hang); ; time.Sleep(time.Millisecond) {
		connected, err := clientConnected(server)
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("a client that left: %t, %v", connected, err)
		}
		if !connected {
			break
		}
	}
	if _, err := io.ReadFull(server, next[1:]); err != nil || string(next) != "next" {
		t.Errorf("the next request became %q, %v", next, err)
	}
	_ = socket.Close()
	if _, err := clientConnected(server); err == nil {
		t.Error("looked at a socket that is closed here")
	}
	pipe, other := net.Pipe()
	defer pipe.Close()
	defer other.Close()
	if _, err := clientConnected(&responseStatsConn{Conn: pipe}); err == nil {
		t.Error("looked at a connection without a socket")
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if _, err := clientConnected(writer); err == nil {
		t.Error("took a pipe for a socket")
	}
}
