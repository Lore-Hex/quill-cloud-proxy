package cstoken

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The rules for fetching the issuer's key set. They are constants: no caller
// and no test changes them.
const (
	// openIDConfigurationPath is appended to the issuer to find its
	// configuration document, which names the key set.
	openIDConfigurationPath = "/.well-known/openid-configuration"
	// googleAPIHost is the only host, with the hosts under it, that the
	// configuration and the key set are fetched from.
	googleAPIHost = "googleapis.com"
	// maxKeyAnswerBytes bounds each of the two answers.
	maxKeyAnswerBytes = 256 << 10
	// keyRequestLimit bounds each of the two requests, body included.
	keyRequestLimit = 10 * time.Second
	// keyCacheLifetime is how long a fetched key set is used. After it, a key
	// is unavailable until a fetch succeeds: a set that could not be renewed
	// is not trusted beyond this.
	keyCacheLifetime = time.Hour
	// keyRefetchPause is the least time between the starts of two fetches,
	// whatever their outcome and whatever asked for them.
	keyRefetchPause = time.Minute
)

var (
	errKeyUnknown    = errors.New("cstoken: the issuer's key set has no usable key with this id")
	errKeyFetchPause = errors.New("cstoken: the issuer's key set may not be fetched again yet")
	errKeyFetchPanic = errors.New("cstoken: fetching the issuer's key set failed unexpectedly")
	errNoKeyClient   = errors.New("cstoken: GoogleKeys was not made by NewGoogleKeys")
)

// GoogleKeys is the KeySource for production: the signing keys of
// https://confidentialcomputing.googleapis.com, found through that issuer's
// OpenID configuration and cached for an hour.
//
// A key id that the cached set does not have starts a new fetch, but no fetch
// starts within a minute of the previous one. Until then Key answers that the
// key is unavailable without touching the network, so a sender of tokens with
// made-up key ids cannot make this instance call Google more than once a
// minute. One fetch runs at a time; callers that need it wait for it or for
// their own context, whichever ends first. The fetch itself does not depend
// on any caller's context.
type GoogleKeys struct {
	client *http.Client
	now    func() time.Time // time.Now; tests in this package set a fake clock

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey // nil until a fetch has succeeded
	fetchedAt time.Time                 // start of the fetch that produced keys
	lastStart time.Time                 // start of the latest fetch; zero before the first
	inFlight  *keyFetch
}

// keyFetch is one fetch that callers wait for. err is written before done is
// closed and read only after.
type keyFetch struct {
	done chan struct{}
	err  error
}

var _ KeySource = (*GoogleKeys)(nil)

// NewGoogleKeys returns a key source for the production issuer. Production
// code passes nil and gets a dedicated client: system roots, no proxy from
// the environment, no connection reuse.
//
// A non-nil client contributes only its Transport (tests use that to reach a
// local server). Whatever the client, redirects are refused, both URLs must
// be https on googleapis.com or a host under it, each answer is limited to
// 256 KiB and each request to 10 seconds.
func NewGoogleKeys(httpClient *http.Client) *GoogleKeys {
	var transport http.RoundTripper
	if httpClient != nil {
		transport = httpClient.Transport
	}
	if transport == nil {
		transport = newKeyTransport()
	}
	return &GoogleKeys{
		client: &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now: time.Now,
	}
}

func newKeyTransport() *http.Transport {
	dialer := &net.Dialer{Timeout: keyRequestLimit}
	return &http.Transport{
		Proxy:                  nil,
		DialContext:            dialer.DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    keyRequestLimit,
		ResponseHeaderTimeout:  keyRequestLimit,
		MaxResponseHeaderBytes: 64 << 10,
		ForceAttemptHTTP2:      true,
		// Fetches are a minute to an hour apart. Nothing is gained by
		// keeping a connection, and nothing by compressed answers this small.
		DisableKeepAlives:  true,
		DisableCompression: true,
	}
}

// Key returns the issuer's key with the given id. Every error means the key
// is unavailable for now; none carries the key id.
func (g *GoogleKeys) Key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if g == nil || g.client == nil {
		return nil, errNoKeyClient
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if kid == "" {
		return nil, errKeyUnknown
	}

	g.mu.Lock()
	now := g.now()
	if key := g.cachedLocked(kid, now); key != nil {
		g.mu.Unlock()
		return key, nil
	}
	fetch := g.inFlight
	if fetch == nil {
		// Before the first fetch lastStart is the zero time, which is longer
		// ago than any pause.
		if since := now.Sub(g.lastStart); since >= 0 && since < keyRefetchPause {
			g.mu.Unlock()
			return nil, errKeyFetchPause
		}
		fetch = &keyFetch{done: make(chan struct{})}
		g.inFlight, g.lastStart = fetch, now
		go g.run(fetch, now)
	}
	g.mu.Unlock()

	select {
	case <-fetch.done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if key := g.cachedLocked(kid, g.now()); key != nil {
		return key, nil
	}
	if fetch.err != nil {
		return nil, fetch.err
	}
	return nil, errKeyUnknown
}

// cachedLocked returns the key with this id from a key set that is less than
// keyCacheLifetime old, or nil. The caller holds g.mu.
func (g *GoogleKeys) cachedLocked(kid string, now time.Time) *rsa.PublicKey {
	if age := now.Sub(g.fetchedAt); age < 0 || age >= keyCacheLifetime {
		return nil
	}
	return g.keys[kid]
}

// run performs one fetch in its own goroutine and publishes the outcome.
func (g *GoogleKeys) run(fetch *keyFetch, started time.Time) {
	keys, err := g.fetchRecovering()
	g.mu.Lock()
	if err == nil {
		g.keys, g.fetchedAt = keys, started
	}
	fetch.err = err
	g.inFlight = nil
	g.mu.Unlock()
	close(fetch.done)
}

// fetchRecovering turns a panic below it into an error. The fetch runs in a
// goroutine of its own, where a panic would otherwise end the process.
func (g *GoogleKeys) fetchRecovering() (keys map[string]*rsa.PublicKey, err error) {
	defer func() {
		if recover() != nil {
			keys, err = nil, errKeyFetchPanic
		}
	}()
	return g.fetch()
}

func (g *GoogleKeys) fetch() (map[string]*rsa.PublicKey, error) {
	configuration, err := g.get(productionIssuer + openIDConfigurationPath)
	if err != nil {
		return nil, fmt.Errorf("cstoken: issuer configuration: %w", err)
	}
	keySetAddress, err := keySetURL(configuration)
	if err != nil {
		return nil, fmt.Errorf("cstoken: issuer configuration: %w", err)
	}
	keySet, err := g.get(keySetAddress)
	if err != nil {
		return nil, fmt.Errorf("cstoken: issuer key set: %w", err)
	}
	keys, err := parseKeySet(keySet)
	if err != nil {
		return nil, fmt.Errorf("cstoken: issuer key set: %w", err)
	}
	return keys, nil
}

// get fetches one document. Every request this type makes goes through it,
// so the address rule is applied here and nowhere else. The time limit is the
// fetch's own: it is not derived from the context of whichever caller
// happened to start the fetch.
func (g *GoogleKeys) get(address string) ([]byte, error) {
	if !allowedKeyURL(address) {
		return nil, errors.New("address is not https on an allowed host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), keyRequestLimit)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, errors.New("request could not be built")
	}
	request.Header.Set("Accept", "application/json")
	response, err := g.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("answered with status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxKeyAnswerBytes+1))
	if err != nil {
		return nil, fmt.Errorf("answer could not be read: %w", err)
	}
	if len(body) > maxKeyAnswerBytes {
		return nil, errors.New("answer is over the size limit")
	}
	return body, nil
}

// allowedKeyURL reports whether address is an https URL whose host is
// googleapis.com or a host under it, written without a user part and without
// a port. The host is compared as url.Parse gives it, port included, so an
// address with a port never matches.
func allowedKeyURL(address string) bool {
	parsed, err := url.Parse(address)
	if err != nil {
		return false
	}
	if parsed.Scheme != "https" || parsed.User != nil {
		return false
	}
	return parsed.Host == googleAPIHost || strings.HasSuffix(parsed.Host, "."+googleAPIHost)
}

// keySetURL reads the issuer's OpenID configuration and returns its jwks_uri,
// or "" when it has none. The document must say it belongs to the production
// issuer. Whether the address may be fetched is for get to decide.
func keySetURL(configuration []byte) (string, error) {
	document, err := decodeObject(configuration)
	if err != nil {
		return "", err
	}
	if text(document, "issuer") != productionIssuer {
		return "", errors.New("document is for another issuer")
	}
	return text(document, "jwks_uri"), nil
}

// parseKeySet reads a JWK set and returns its usable RSA signing keys by key
// id.
//
// An entry is used only if its kty is RSA, it has a key id, a modulus n and an
// exponent e, its use (if given) is sig and its alg (if given) is RS256. The
// modulus must be 2048 to 8192 bits. The exponent must be odd, at least 3 and
// fit in 31 bits. Every other entry is passed over, which leaves its key id
// unknown. A set that names one key id on two usable entries, or that has no
// usable entry at all, is refused whole.
func parseKeySet(keySet []byte) (map[string]*rsa.PublicKey, error) {
	document, err := decodeObject(keySet)
	if err != nil {
		return nil, err
	}
	entries, _ := document["keys"].([]any)
	keys := make(map[string]*rsa.PublicKey, len(entries))
	for _, entry := range entries {
		member, _ := entry.(map[string]any)
		kid, key := signingKey(member)
		if key == nil {
			continue
		}
		if _, twice := keys[kid]; twice {
			return nil, errors.New("two usable keys share one key id")
		}
		keys[kid] = key
	}
	if len(keys) == 0 {
		return nil, errors.New("document has no usable key")
	}
	return keys, nil
}

// signingKey returns the key id and RSA key of one JWK set entry, or a nil
// key when the entry is not a usable RS256 signing key.
func signingKey(entry map[string]any) (string, *rsa.PublicKey) {
	if text(entry, "kty") != "RSA" {
		return "", nil
	}
	if _, present := entry["use"]; present && text(entry, "use") != "sig" {
		return "", nil
	}
	if _, present := entry["alg"]; present && text(entry, "alg") != "RS256" {
		return "", nil
	}
	kid := text(entry, "kid")
	if kid == "" {
		return "", nil
	}
	// A member that is missing or is not a string reads as empty, which is
	// the number zero, and zero passes neither rule below.
	modulusBytes, err := decodeSegment([]byte(text(entry, "n")))
	if err != nil {
		return "", nil
	}
	exponentBytes, err := decodeSegment([]byte(text(entry, "e")))
	if err != nil {
		return "", nil
	}
	modulus := new(big.Int).SetBytes(modulusBytes)
	if !acceptableModulus(modulus) {
		return "", nil
	}
	exponent := new(big.Int).SetBytes(exponentBytes)
	if exponent.BitLen() > 31 || exponent.Cmp(big.NewInt(3)) < 0 || exponent.Bit(0) == 0 {
		return "", nil
	}
	publicExponent := 0
	for _, b := range exponent.Bytes() { // at most four bytes: it fits in 31 bits
		publicExponent = publicExponent<<8 | int(b)
	}
	return kid, &rsa.PublicKey{N: modulus, E: publicExponent}
}
