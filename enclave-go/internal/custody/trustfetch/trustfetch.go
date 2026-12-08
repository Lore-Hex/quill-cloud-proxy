// Package trustfetch fetches the custody list and its Sigstore bundle from the
// trust hosts.
//
// It verifies nothing. Where a list comes from does not matter, only its
// signature does, and the caller has that checked before it uses the list.
// What this package guarantees is narrower: fixed hosts and paths over HTTPS,
// GET only, no redirect followed, no proxy, a time limit per request, a size
// limit per file, and a document and a bundle that came from the same host.
// Fetch stops at the first host that serves both files; FetchAll asks every
// host.
package trustfetch

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	documentPath = "/gcp/custody-accepted.json"
	bundlePath   = "/gcp/custody-accepted.json.bundle"

	// The limits the sidecar puts on the list and its bundle.
	maxDocumentBytes = 16 << 10
	maxBundleBytes   = 64 << 10

	// requestLimit bounds one request from dialing to the last byte read.
	requestLimit = 10 * time.Second

	// How long the text of one transport failure may be.
	maxFailureBytes = 256
)

// productionHosts are tried in this order. Each is reached as
// https://<host><path>, on port 443.
var productionHosts = [...]string{"trust.trustedrouter.com", "trust.quill.lorehex.co"}

// errNoHosts cannot happen with the compiled hosts. It keeps a Fetcher that
// has none from ending without a reason.
var errNoHosts = errors.New("trustfetch: no trust host is configured")

// Result is a custody list and its bundle as one host served them.
type Result struct {
	Document []byte
	Bundle   []byte
	// Host is the trust host both files came from.
	Host string
}

// Fetcher fetches the custody list. It is safe for concurrent use.
type Fetcher struct {
	hosts  []string
	client *http.Client
	limit  time.Duration
}

// New returns a Fetcher for the production trust hosts. Its hosts, paths and
// limits are compiled in; nothing from the environment changes them.
func New() *Fetcher {
	return newFetcher(productionHosts[:], newTransport(), requestLimit)
}

// newFetcher is New with the hosts, the transport and the time limit given, for
// tests. A host may carry a port.
func newFetcher(hosts []string, transport http.RoundTripper, limit time.Duration) *Fetcher {
	return &Fetcher{
		hosts: slices.Clone(hosts),
		limit: limit,
		client: &http.Client{
			Transport: transport,
			// A redirect is handed back as the answer it is, and its status is
			// then refused like any other that is not 200.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// newTransport returns a transport of its own, so that nothing set on the
// process-wide default one applies. It takes no proxy from the environment and
// asks for no compression, so the bytes read are the bytes the host stored.
func newTransport() *http.Transport {
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: requestLimit}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    requestLimit,
		ResponseHeaderTimeout:  requestLimit,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 16 << 10,
		MaxIdleConnsPerHost:    1,
		IdleConnTimeout:        30 * time.Second,
	}
}

// Fetch returns the list and bundle of the first host that serves both. A host
// that fails at either file is left behind whole: a document from one host is
// never paired with a bundle from another. If no host serves both, the error
// names each host and the step that failed there.
func (f *Fetcher) Fetch(ctx context.Context) (Result, error) {
	var failures hostFailures
	for _, host := range f.hosts {
		result, err := f.pair(ctx, host)
		if err == nil {
			return result, nil
		}
		failures = append(failures, err)
		if ctx.Err() != nil {
			break
		}
	}
	if len(failures) == 0 {
		return Result{}, errNoHosts
	}
	return Result{}, failures
}

// FetchAll asks every host and returns the pair of each host that served both
// files, in host order. A caller that offers every pair for acceptance is then
// not kept from a good pair on one host by an outdated or unusable pair on
// another.
//
// failures holds one entry for each host that did not serve both files, with
// the host and the step in its text; such a host is left out of pairs whole,
// and its files are never combined with another host's. A host that fails is
// not an error as long as some host served a pair: err is nil then. When no
// host served a pair, err is not nil and holds the same failures.
func (f *Fetcher) FetchAll(ctx context.Context) (pairs []Result, failures []error, err error) {
	for _, host := range f.hosts {
		result, hostErr := f.pair(ctx, host)
		if hostErr != nil {
			failures = append(failures, hostErr)
			continue
		}
		pairs = append(pairs, result)
	}
	if len(pairs) > 0 {
		return pairs, failures, nil
	}
	if len(failures) == 0 {
		return nil, nil, errNoHosts
	}
	return nil, failures, hostFailures(failures)
}

// pair fetches the document and the bundle from one host. Both files of the
// Result it returns come from that host.
func (f *Fetcher) pair(ctx context.Context, host string) (Result, error) {
	document, err := f.get(ctx, host, "document", documentPath, maxDocumentBytes)
	if err != nil {
		return Result{}, err
	}
	bundle, err := f.get(ctx, host, "bundle", bundlePath, maxBundleBytes)
	if err != nil {
		return Result{}, err
	}
	return Result{Document: document, Bundle: bundle, Host: host}, nil
}

// get fetches one file. Its errors never hold any part of a response body.
func (f *Fetcher) get(ctx context.Context, host, step, path string, limit int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, f.limit)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return nil, &stepFailure{host: host, step: step, reason: "the request could not be built", cause: err}
	}
	response, err := f.client.Do(request)
	if err != nil {
		return nil, &stepFailure{host: host, step: step, reason: printable(err.Error()), cause: err}
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, &stepFailure{host: host, step: step, reason: fmt.Sprintf("HTTP status %d", response.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return nil, &stepFailure{host: host, step: step, reason: printable(err.Error()), cause: err}
	}
	if len(body) > limit {
		return nil, &stepFailure{host: host, step: step, reason: fmt.Sprintf("larger than %d bytes", limit)}
	}
	if len(body) == 0 {
		return nil, &stepFailure{host: host, step: step, reason: "empty"}
	}
	return body, nil
}

// stepFailure says which step failed at which host. The cause stays reachable
// for errors.Is, but only its cleaned text is shown.
type stepFailure struct {
	host   string
	step   string
	reason string
	cause  error
}

func (e *stepFailure) Error() string { return e.host + ": " + e.step + ": " + e.reason }
func (e *stepFailure) Unwrap() error { return e.cause }

// hostFailures holds one failure per host that was tried.
type hostFailures []error

func (e hostFailures) Error() string {
	parts := make([]string, len(e))
	for index, failure := range e {
		parts[index] = failure.Error()
	}
	return "trustfetch: no host served the custody list and its bundle: " + strings.Join(parts, "; ")
}

func (e hostFailures) Unwrap() []error { return e }

// printable keeps the text of a transport failure to one short line of
// printable ASCII. Such a text can quote bytes that the other end chose.
func printable(text string) string {
	if len(text) > maxFailureBytes {
		text = text[:maxFailureBytes]
	}
	clean := []byte(text)
	for index, character := range clean {
		if character < 0x20 || character > 0x7e {
			clean[index] = '?'
		}
	}
	return string(clean)
}
