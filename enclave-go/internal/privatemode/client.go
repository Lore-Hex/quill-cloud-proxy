// Package privatemode supervises the vendor's attestation/encryption proxy
// inside the enclave. No provider inference request uses ordinary HTTPS.
package privatemode

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

const (
	BaseURL            = "https://privatemode.internal:18489/v1"
	primaryProxyPort   = 18489
	secondaryProxyPort = 18490
	proxyAuthority     = "privatemode.internal:18489"
	proxyBinary        = "/privatemode-proxy"

	// CompiledManifestVersion is the release version of the embedded manifest.json.
	// Runtime signed releases must be >= this version.
	CompiledManifestVersion = "v1.69.0"
)

// The compiled manifest is part of our attested image and serves as both the
// boot manifest and the baseline for runtime release limits.
//
//go:embed manifest.json
var manifest []byte

func compiledManifestSHA256() string {
	sum := sha256.Sum256(manifest)
	return hex.EncodeToString(sum[:])
}

func validProxyPort(port int) bool {
	return port == primaryProxyPort || port == secondaryProxyPort
}

func otherProxyPort(port int) int {
	if port == primaryProxyPort {
		return secondaryProxyPort
	}
	return primaryProxyPort
}

// AllowedModel deliberately excludes rolling and deprecated upstream aliases.
func AllowedModel(model string) bool {
	switch model {
	case "glm-5.3", "glm-5.3-flash", "gpt-oss-120b", "deepseek-ocr-2":
		return true
	}
	return false
}

func AllowedEmbeddingModel(model string) bool { return model == "qwen3-embedding-4b" }

func localIdentity(now time.Time) (certPEM, keyPEM []byte, cert *x509.Certificate, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "privatemode.internal"},
		DNSNames:  []string{"privatemode.internal"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err = x509.ParseCertificate(der)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), cert, err
}

// A rogue loopback listener cannot receive a key or prompt: it cannot present
// the ephemeral certificate handed only to our child through sealed memfds.
func localClient(cert *x509.Certificate) *http.Client {
	return localClientForPort(cert, primaryProxyPort)
}

func localClientForPort(cert *x509.Certificate, port int) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	dialAddr := "127.0.0.1:" + strconv.Itoa(port)
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != proxyAuthority {
				return nil, errors.New("privatemode: unexpected local authority")
			}
			if !validProxyPort(port) {
				return nil, errors.New("privatemode: unexpected local port")
			}
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", dialAddr)
		},
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 180 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   64,
	}
	return &http.Client{
		Transport: restrictedTransport{transport}, Timeout: 15 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("privatemode: redirect refused") },
	}
}

type restrictedTransport struct{ base *http.Transport }

func (t restrictedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.Host != proxyAuthority || r.URL.User != nil || r.URL.RawQuery != "" ||
		!((r.Method == http.MethodPost && (r.URL.Path == "/v1/chat/completions" || r.URL.Path == "/v1/embeddings" || r.URL.Path == "/v1/audio/transcriptions")) ||
			(r.Method == http.MethodGet && r.URL.Path == "/readyz")) {
		return nil, errors.New("privatemode: request outside encrypted inference interface")
	}
	// Format 3 needs a reviewed cross-process permission and clearance protocol.
	// Refuse before dispatch and retain the refusal in the batch operation.
	if err := sendcheck.RefuseHelper(r.Context()); err != nil {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, err
	}
	return t.base.RoundTrip(r)
}
