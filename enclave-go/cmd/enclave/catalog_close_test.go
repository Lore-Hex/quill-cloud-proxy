package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

// A TLS peer can have read the response into a proxy buffer without the
// downstream client having consumed it. Observe when the gateway gives the
// peer the chance to signal completion before it destroys the transport.
type catalogCloseObserver struct {
	*tls.Conn
	sentNotify bool
	waiting    chan struct{}
	ended      error // what ended the wait for the peer
}

func (c *catalogCloseObserver) CloseWrite() error {
	err := c.Conn.CloseWrite()
	c.sentNotify = err == nil
	return err
}

func (c *catalogCloseObserver) Read(p []byte) (int, error) {
	waits := c.sentNotify
	if waits {
		c.sentNotify = false
		close(c.waiting)
	}
	n, err := c.Conn.Read(p)
	if waits {
		c.ended = err
	}
	return n, err
}

func TestCatalogCloseDeliversBodyBeforeTransportTeardown(t *testing.T) {
	body := []byte(`{"data":[{"id":"test/model","description":"` + strings.Repeat("a", 5<<20) + `"}]}`)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	defer origin.Close()
	gateway := trustedrouter.New(origin.URL, "internal", origin.Client())
	for _, tc := range []struct{ target, encoding string }{
		{"/v1/models?include=endpoints", "identity"},
		{"/v1/models", "gzip"},
	} {
		t.Run(tc.encoding, func(t *testing.T) {
			rawClient, rawServer := net.Pipe()
			defer rawClient.Close()
			defer rawServer.Close()
			_ = rawClient.SetDeadline(time.Now().Add(hang))
			server := &catalogCloseObserver{Conn: tls.Server(rawServer, origin.TLS), waiting: make(chan struct{})}
			done := make(chan struct{})
			go func() {
				defer close(done)
				serveOne(context.Background(), server, nil, nil, nil, nil, gateway, nil)
			}()
			cfg := origin.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			cfg.ServerName = "127.0.0.1"
			client := tls.Client(rawClient, cfg)
			if _, err := fmt.Fprintf(client, "GET %s HTTP/1.1\r\nHost: api.trustedrouter.com\r\nConnection: close\r\nAccept-Encoding: %s\r\n\r\n", tc.target, tc.encoding); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(client)
			res, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			wire, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != http.StatusOK || !res.Close || int64(len(wire)) != res.ContentLength {
				t.Fatalf("status=%d close=%v received=%d declared=%d err=%v", res.StatusCode, res.Close, len(wire), res.ContentLength, err)
			}
			if tc.encoding == "gzip" {
				z, err := gzip.NewReader(bytes.NewReader(wire))
				if err != nil {
					t.Fatal(err)
				}
				defer z.Close()
				wire, err = io.ReadAll(z)
				if err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(wire, body) {
				t.Fatal("catalog body differs from origin")
			}
			if _, err := reader.ReadByte(); err != io.EOF {
				t.Fatalf("expected end of TLS response, got %v", err)
			}
			select {
			case <-done:
				t.Fatal("gateway closed the transport without waiting for the peer")
			case <-server.waiting:
			case <-time.After(hang):
				t.Fatal("gateway did not initiate graceful close")
			}
			_ = rawClient.Close()
			select {
			case <-done:
			case <-time.After(hang):
				t.Fatal("gateway retained transport after peer disconnected")
			}
			if server.ended == nil || errors.Is(server.ended, os.ErrDeadlineExceeded) {
				t.Fatalf("the wait for the peer ended with %v, want its disconnection and not the grace", server.ended)
			}
		})
	}
}

type catalogWaitConn struct{ net.Conn }

func (catalogWaitConn) CloseWrite() error { return nil }

func TestCatalogCloseWaitIsBounded(t *testing.T) {
	onTestClock(func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		start := time.Now()
		drainCatalogClose(catalogWaitConn{server}, 20*time.Millisecond) // The peer stays silent.
		if waited := time.Since(start); waited != 20*time.Millisecond {
			t.Fatalf("a silent peer kept the closing connection open for %s, want 20ms", waited)
		}
	})(t)
}

func TestKeepAliveCatalogDoesNotDrain(t *testing.T) {
	conn := &responseStatsConn{Conn: newScriptedConn("", nil)}
	conn.SetResponseKeepAlive(true)
	writePublicModelsResponse(conn, []byte(`{"data":[]}`), false)
	if conn.drainCatalogOnClose || !conn.ResponseReusable() {
		t.Fatal("successful keep-alive response must remain reusable")
	}
}
