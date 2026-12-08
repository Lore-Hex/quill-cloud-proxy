package enclavetls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

func requireP384(t *testing.T, what string, pub any) {
	t.Helper()
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("%s: want an ECDSA key, got %T", what, pub)
	}
	if key.Curve != elliptic.P384() {
		t.Fatalf("%s: want P-384, got %s", what, key.Curve.Params().Name)
	}
}

func TestSelfSignedLeafIsP384(t *testing.T) {
	srv, err := NewSelfSigned("api.example.test")
	if err != nil {
		t.Fatal(err)
	}
	requireP384(t, "self-signed leaf", srv.Certificate.Leaf.PublicKey)
}

// The CSR is the only thing that decides the issued curve: the CA signs
// whatever public key it carries. Capture it at finalize and check it there,
// on the real order path rather than on the helper alone.
func TestDNS01OrderSubmitsP384CSR(t *testing.T) {
	csrs := make(chan *x509.CertificateRequest, 1)
	server := fakeACMEWith(t, func(w http.ResponseWriter, r *http.Request, _ string) bool {
		switch r.URL.Path {
		case "/authz/1":
			fmt.Fprint(w, `{"status":"valid","identifier":{"type":"dns","value":"api-aws.trustedrouter.com"}}`)
		case "/order/1":
			fmt.Fprint(w, `{"status":"ready"}`)
		case "/finalize/1":
			csr, err := csrFromFinalize(r.Body)
			if err != nil {
				t.Errorf("finalize body: %v", err)
			} else {
				csrs <- csr
			}
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"type":"urn:ietf:params:acme:error:unauthorized","detail":"test stops at finalize"}`)
		default:
			return false
		}
		return true
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := runDNS01Order(ctx, DNS01Config{
		DNSName: "api-aws.trustedrouter.com", Email: "ops@example.test",
		Cache: autocert.DirCache(t.TempDir()), HTTPClient: server.Client(), Provider: &recordingProvider{},
	}, DNS01CA{DirectoryURL: server.URL + "/directory"})
	if err == nil || !strings.Contains(err.Error(), "test stops at finalize") {
		t.Fatalf("order did not reach finalize: %v", err)
	}
	select {
	case csr := <-csrs:
		requireP384(t, "DNS-01 CSR", csr.PublicKey)
		if !slices.Equal(csr.DNSNames, []string{"api-aws.trustedrouter.com"}) {
			t.Fatalf("CSR names: %v", csr.DNSNames)
		}
	default:
		t.Fatal("finalize was never called")
	}
}

func csrFromFinalize(body io.Reader) (*x509.CertificateRequest, error) {
	var jws struct{ Payload string }
	if err := json.NewDecoder(body).Decode(&jws); err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		return nil, err
	}
	var payload struct{ CSR string }
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	der, err := base64.RawURLEncoding.DecodeString(payload.CSR)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificateRequest(der)
}

// End to end through crypto/tls: a P-384 leaf in the shared cache is served
// by the autocert-backed listener, including to a client that leads with
// X25519 and omits P-256 from its groups (the 2026-08-07 OpenSSL 3.5 case).
func TestACMEListenerServesCachedP384Leaf(t *testing.T) {
	const host = "primary.gateway.test"
	issued, err := NewSelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := encodeAutocertEntry(issued.Certificate.PrivateKey.(*ecdsa.PrivateKey), issued.Certificate.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	cache := autocert.DirCache(t.TempDir())
	if err := cache.Put(context.Background(), host, blob); err != nil {
		t.Fatal(err)
	}
	srv, err := NewACMEWithCache(host, "", "http://127.0.0.1:1", cache, nil)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(issued.Certificate.Leaf)

	for _, groups := range [][]tls.CurveID{nil, {tls.X25519}, {tls.X25519MLKEM768}} {
		t.Run(fmt.Sprint(groups), func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			defer clientConn.Close()
			done := make(chan error, 1)
			go func() {
				defer serverConn.Close()
				done <- tls.Server(serverConn, srv.tlsConfig).Handshake()
			}()
			client := tls.Client(clientConn, &tls.Config{
				ServerName: host, RootCAs: roots, CurvePreferences: groups,
				MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
			})
			if err := client.Handshake(); err != nil {
				t.Fatalf("client handshake: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatalf("server handshake: %v", err)
			}
			requireP384(t, "served leaf", client.ConnectionState().PeerCertificates[0].PublicKey)
		})
	}
}

// A TLS 1.3 client whose signature_algorithms list only the P-384 scheme must
// still be steered to the ECDSA entry. autocert's supportsECDSA() also wants
// an ECDHE_ECDSA suite, which a 1.3-only hello never carries.
func TestP384OnlySignatureSchemeIsSteeredToECDSA(t *testing.T) {
	hello := &tls.ClientHelloInfo{
		ServerName:        "api.example.test",
		SupportedVersions: []uint16{tls.VersionTLS13},
		SupportedCurves:   []tls.CurveID{tls.X25519},
		SignatureSchemes:  []tls.SignatureScheme{tls.ECDSAWithP384AndSHA384, tls.PSSWithSHA256},
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
	}
	got := autocertECDSALookup(hello)
	if !slices.Contains(got.CipherSuites, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) {
		t.Fatalf("no ECDSA suite hint added: %v", got.CipherSuites)
	}
	if !slices.Contains(got.SupportedCurves, tls.CurveP256) {
		t.Fatalf("no P-256 group hint added: %v", got.SupportedCurves)
	}
	if len(hello.CipherSuites) != 1 || len(hello.SupportedCurves) != 1 {
		t.Fatal("caller's hello was mutated")
	}
}
