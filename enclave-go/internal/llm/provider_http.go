package llm

import (
	"net/http"
	"net/url"
)

// NewProviderHTTPClient returns the build-specific upstream transport used by
// provider adapters. Every cloud enforces the compiled HTTPS host allowlist;
// Nitro additionally crosses the parent only through fixed vsock tunnels.
func NewProviderHTTPClient() *http.Client {
	return defaultHTTPClient()
}

// Check the fixed provider destination before enabling a route that reserves credit.
// The transport still checks each request and the addresses it dials.
func NewProviderHTTPClientFor(endpoint string) (*http.Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || !approvedProviderURL(u) {
		return nil, errProviderEgress
	}
	return NewProviderHTTPClient(), nil
}
