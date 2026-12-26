//go:build pq_required

package enclavetls

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
)

// Named TestPQ so CI's pq_required job runs it.
func TestPQRequiredRefusesTLS12(t *testing.T) {
	const host = "api.trustedrouter.com"
	srv, err := NewACME(host, "", "", "http://127.0.0.1:1", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"http/1.1", pqtransport.Protocol} {
		a, b := net.Pipe()
		_ = a.SetDeadline(time.Now().Add(2 * time.Minute))
		_ = b.SetDeadline(time.Now().Add(2 * time.Minute))
		done := make(chan error, 1)
		go func() { done <- tls.Server(a, withPQProtocol(srv.tlsConfig)).Handshake() }()
		client := tls.Client(b, &tls.Config{ServerName: host, NextProtos: []string{protocol}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}) //nolint:gosec // the old client under test
		if err := client.Handshake(); err == nil {
			t.Errorf("%s: accepted TLS 1.2", protocol)
		}
		if err := <-done; err == nil {
			t.Errorf("%s: server completed TLS 1.2", protocol)
		}
		_, _ = a.Close(), b.Close()
	}
}
