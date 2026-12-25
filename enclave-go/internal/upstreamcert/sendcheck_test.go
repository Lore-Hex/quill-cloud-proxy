package upstreamcert

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestCheckedCertificateTransport(t *testing.T) {
	for _, tracked := range []bool{false, true} {
		for _, expire := range []bool{false, true} {
			cert, leaf := newTestCertificate(t, 1)
			roots := x509.NewCertPool()
			roots.AddCert(leaf)
			cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
			registry := &Registry{}
			var ended atomic.Bool
			var sends atomic.Int32
			selected := make(chan string, 1)
			dial := func(context.Context, string, string) (net.Conn, error) {
				local, remote := net.Pipe()
				if expire {
					ended.Store(true)
				}
				go func() {
					server := tls.Server(remote, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}})
					defer server.Close()
					if err := server.Handshake(); err != nil {
						return
					}
					selected <- server.ConnectionState().NegotiatedProtocol
					req, err := http.ReadRequest(bufio.NewReader(server))
					if err != nil {
						return
					}
					_ = req.Body.Close()
					sends.Add(1)
					_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
					_, _ = io.Copy(io.Discard, server)
				}()
				return local, nil
			}
			base := &http.Transport{TLSClientConfig: cfg, DialTLSContext: registry.DialTLSContext(dial, cfg, 2*time.Minute), ForceAttemptHTTP2: true}
			tr := &Transport{Base: base, Registry: registry}
			refused := errors.New("permission ended")
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
			defer cancel()
			if tracked {
				ctx = WithCarrier(ctx)
			}
			ctx = sendcheck.With(ctx, func() error {
				if ended.Load() {
					return refused
				}
				return nil
			})
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
			resp, err := tr.RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			if expire {
				if !errors.Is(err, refused) || sends.Load() != 0 {
					t.Fatalf("expired: sends=%d err=%v", sends.Load(), err)
				}
			} else {
				if err != nil || sends.Load() != 1 {
					t.Fatalf("send: sends=%d err=%v", sends.Load(), err)
				}
				if tracked {
					if _, ok := FromContext(ctx); !ok {
						t.Fatal("certificate attribution missing")
					}
				}
			}
			select {
			case proto := <-selected:
				if proto != "http/1.1" {
					t.Fatalf("protocol=%s", proto)
				}
			case <-ctx.Done():
				t.Fatal("TLS did not finish")
			}
			if cfg.NextProtos[0] != "h2" || !base.ForceAttemptHTTP2 {
				t.Fatal("original TLS policy changed")
			}
		}
	}
}
