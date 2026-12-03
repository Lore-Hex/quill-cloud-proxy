package enclavetls

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
)

func TestPQHandshake(t *testing.T) {
	s, err := NewSelfSigned("pq.test")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate.Leaf)
	config := withPQProtocol(s.tlsConfig)
	for _, tc := range []struct {
		name      string
		protocols []string
		group     tls.CurveID
		ok        bool
	}{
		{"strict", []string{pqtransport.Protocol}, tls.X25519MLKEM768, true},
		{"strict classical", []string{pqtransport.Protocol}, tls.X25519, false},
		{"mixed opt-in", []string{"http/1.1", pqtransport.Protocol}, tls.X25519MLKEM768, false},
		{"ordinary classical", []string{"http/1.1"}, tls.X25519, !pqtransport.Required},
		{"ordinary hybrid", []string{"http/1.1"}, tls.X25519MLKEM768, !pqtransport.Required},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			_ = a.SetDeadline(time.Now().Add(3 * time.Second))
			_ = b.SetDeadline(time.Now().Add(3 * time.Second))
			done := make(chan error, 1)
			go func() { done <- tls.Server(a, config).Handshake() }()
			c := tls.Client(b, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "pq.test", NextProtos: tc.protocols, CurvePreferences: []tls.CurveID{tc.group}})
			err := c.Handshake()
			if serverErr := <-done; (serverErr == nil) != tc.ok || (err == nil) != tc.ok {
				t.Fatalf("client %v server %v", err, serverErr)
			}
			if tc.ok && (c.ConnectionState().CurveID != tc.group || c.ConnectionState().NegotiatedProtocol != tc.protocols[0]) {
				t.Fatal("wrong negotiated transport")
			}
		})
	}
}
