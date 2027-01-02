package llm

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamcert"
)

// defaultStreamingHTTPTimeout is how long a provider call may take in all. A
// model's answer may have longer: see streamhttp.WithAnswerLimit.
const defaultStreamingHTTPTimeout = 10 * time.Minute

func pooledHTTPClient(timeout time.Duration) *http.Client {
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
	}
	return providerClientWithTLS(timeout, tlsConfig, providerDialContext)
}

func providerClientWithTLS(timeout time.Duration, tlsConfig *tls.Config, dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	registry := &upstreamcert.Registry{}
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           panicguard.Dial(dial),
		DialTLSContext:        registry.DialTLSContext(dial, tlsConfig, 10*time.Second),
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return lockProviderHTTPClient(&http.Client{
		Timeout:   timeout,
		Transport: &upstreamcert.Transport{Base: transport, Registry: registry},
	})
}
