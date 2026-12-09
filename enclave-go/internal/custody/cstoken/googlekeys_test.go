package cstoken

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var _ KeySource = (*GoogleKeys)(nil)

// The two addresses a fetch goes to. The first is fixed by the issuer; the
// second is whatever the issuer's configuration names, and the fake names
// this one.
const (
	configurationRequest = "GET confidentialcomputing.googleapis.com/.well-known/openid-configuration"
	fakeKeySetURL        = "https://www.googleapis.com/test/key-set"
	keySetRequest        = "GET www.googleapis.com/test/key-set"
)

// fakeGoogle is a local TLS server standing in for every host a fetch might
// go to. The client it hands out dials this server whatever host a URL names,
// so the code under test runs with the real host names, the real https rule
// and real certificate checking; only the route is different.
type fakeGoogle struct {
	server *httptest.Server

	mu       sync.Mutex
	handlers map[string]http.HandlerFunc // by "METHOD host/path"
	requests []string
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	t.Helper()
	fake := &fakeGoogle{handlers: map[string]http.HandlerFunc{}}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		what := r.Method + " " + r.Host + r.URL.Path
		fake.mu.Lock()
		fake.requests = append(fake.requests, what)
		handler := fake.handlers[what]
		fake.mu.Unlock()
		if handler == nil {
			http.NotFound(w, r)
			return
		}
		handler(w, r)
	}))
	t.Cleanup(fake.server.Close)
	fake.serve(configurationRequest, configuration(t, productionIssuer, fakeKeySetURL))
	return fake
}

// client dials the fake for every host and trusts only the fake's
// certificate, under the one DNS name that certificate has.
func (f *fakeGoogle) client() *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(f.server.Certificate())
	address := f.server.Listener.Addr().String()
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, address)
		},
		TLSClientConfig:   &tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}}
}

func (f *fakeGoogle) handle(what string, handler http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.handlers[what] = handler
}

// serve answers a request with 200 and this body. The issuer's real
// configuration is served as text/html, so no content type is promised here.
func (f *fakeGoogle) serve(what string, body []byte) {
	f.handle(what, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(body)
	})
}

func (f *fakeGoogle) serveKeys(t *testing.T, entries ...map[string]any) {
	t.Helper()
	f.serve(keySetRequest, keySet(t, entries...))
}

func (f *fakeGoogle) seen() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// wantRequests fails the test unless exactly these requests have arrived, in
// this order, since the fake was made.
func (f *fakeGoogle) wantRequests(t *testing.T, want ...string) {
	t.Helper()
	if got := f.seen(); !slices.Equal(got, want) {
		t.Fatalf("requests = %q\nwant %q", got, want)
	}
}

// keys returns a GoogleKeys that fetches from the fake and reads a clock the
// test moves.
func (f *fakeGoogle) keys() (*GoogleKeys, *fakeClock) {
	clock := &fakeClock{now: testNow}
	source := NewGoogleKeys(f.client())
	source.now = clock.Now
	return source, clock
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// configuration is shaped like the issuer's real document.
func configuration(t *testing.T, issuer, keySetAddress any) []byte {
	t.Helper()
	return marshal(t, map[string]any{
		"issuer":                                issuer,
		"jwks_uri":                              keySetAddress,
		"subject_types_supported":               []string{"public"},
		"response_types_supported":              []string{"id_token"},
		"claims_supported":                      []string{"sub", "aud", "exp", "iat", "iss", "eat_nonce", "submods"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid"},
	})
}

// jwk is a key set entry shaped like the issuer's real ones.
func jwk(kid string, key *rsa.PublicKey) map[string]any {
	return map[string]any{
		"alg": "RS256",
		"e":   segment(big.NewInt(int64(key.E)).Bytes()),
		"kid": kid,
		"kty": "RSA",
		"n":   segment(key.N.Bytes()),
		"use": "sig",
	}
}

func keySet(t *testing.T, entries ...map[string]any) []byte {
	t.Helper()
	return marshal(t, map[string]any{"keys": entries})
}

func wantKey(t *testing.T, source *GoogleKeys, kid string, want *rsa.PublicKey) {
	t.Helper()
	got, err := source.Key(t.Context(), kid)
	if err != nil {
		t.Fatalf("Key(%q): %v", kid, err)
	}
	if got.N.Cmp(want.N) != 0 || got.E != want.E {
		t.Fatalf("Key(%q) returned another key", kid)
	}
}

func wantNoKey(t *testing.T, source *GoogleKeys, kid string) error {
	t.Helper()
	got, err := source.Key(t.Context(), kid)
	if err == nil {
		t.Fatalf("Key(%q) returned a key, want it unavailable", kid)
	}
	if got != nil {
		t.Fatalf("Key(%q) returned a key beside its error", kid)
	}
	if kid != "" && strings.Contains(err.Error(), kid) {
		t.Fatalf("error %q repeats the key id", err)
	}
	return err
}

func TestGoogleKeysFindsTheKeySetThroughTheIssuerConfiguration(t *testing.T) {
	fake := newFakeGoogle(t)
	fake.serveKeys(t, jwk("key-one", &issuerKey(t).PublicKey), jwk("key-two", &otherKey(t).PublicKey))
	source, _ := fake.keys()

	wantKey(t, source, "key-one", &issuerKey(t).PublicKey)
	fake.wantRequests(t, configurationRequest, keySetRequest)
	// Both keys came with that one fetch.
	wantKey(t, source, "key-two", &otherKey(t).PublicKey)
	wantKey(t, source, "key-one", &issuerKey(t).PublicKey)
	fake.wantRequests(t, configurationRequest, keySetRequest)
}

func TestVerifyWithGoogleKeysAndTheProductionPolicy(t *testing.T) {
	fake := newFakeGoogle(t)
	fake.serveKeys(t, jwk(testKeyID, &issuerKey(t).PublicKey))
	source, _ := fake.keys()
	policy := ProductionPolicy()
	verifier := &Verifier{Keys: source, Policy: policy, Now: func() time.Time { return testNow }}

	claims := goodClaims()
	claims["iss"] = "https://confidentialcomputing.googleapis.com"
	submod(claims, "gce")["project_number"] = "44325983244"
	claims["google_service_accounts"] = []any{"quill-workload@quill-cloud-proxy.iam.gserviceaccount.com"}
	got, err := verifier.Verify(t.Context(), mint(t, issuerKey(t), goodHeader(), claims), testAudience)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if got.ImageDigest != testDigest || got.Nonce != testNonce || got.ProjectNumber != "44325983244" {
		t.Fatalf("claims = %+v", got)
	}

	// The same claims under a key id the issuer does not publish, and under
	// the right key id but signed by another key.
	header := goodHeader()
	header["kid"] = "not-published"
	got, err = verifier.Verify(t.Context(), mint(t, issuerKey(t), header, claims), testAudience)
	wantRefusal(t, got, err, ReasonKeyUnavailable)
	got, err = verifier.Verify(t.Context(), mint(t, otherKey(t), goodHeader(), claims), testAudience)
	wantRefusal(t, got, err, ReasonSignature)
	// A token for the test policy is not one for production.
	got, err = verifier.Verify(t.Context(), goodToken(t), testAudience)
	wantRefusal(t, got, err, ReasonIssuer)
}

func TestGoogleKeysUsesAKeySetForOneHour(t *testing.T) {
	old, renewed := &issuerKey(t).PublicKey, &otherKey(t).PublicKey

	t.Run("a key the issuer withdrew is gone after the hour", func(t *testing.T) {
		fake := newFakeGoogle(t)
		fake.serveKeys(t, jwk("withdrawn", old))
		source, clock := fake.keys()
		wantKey(t, source, "withdrawn", old)

		fake.serveKeys(t, jwk("renewed", renewed))
		clock.Advance(keyCacheLifetime - time.Second)
		wantKey(t, source, "withdrawn", old)
		fake.wantRequests(t, configurationRequest, keySetRequest)

		clock.Advance(time.Second)
		wantNoKey(t, source, "withdrawn")
		fake.wantRequests(t, configurationRequest, keySetRequest, configurationRequest, keySetRequest)
		wantKey(t, source, "renewed", renewed)
	})

	t.Run("a key set that cannot be renewed is not used past the hour", func(t *testing.T) {
		fake := newFakeGoogle(t)
		fake.serveKeys(t, jwk("withdrawn", old))
		source, clock := fake.keys()
		wantKey(t, source, "withdrawn", old)

		fake.handle(keySetRequest, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		})
		clock.Advance(keyCacheLifetime)
		wantNoKey(t, source, "withdrawn")
		fake.wantRequests(t, configurationRequest, keySetRequest, configurationRequest, keySetRequest)
		// Still unavailable, and inside the pause not even asked for.
		clock.Advance(keyRefetchPause - time.Second)
		wantNoKey(t, source, "withdrawn")
		fake.wantRequests(t, configurationRequest, keySetRequest, configurationRequest, keySetRequest)

		// Once the issuer answers again the key is back.
		fake.serveKeys(t, jwk("withdrawn", old))
		clock.Advance(time.Second)
		wantKey(t, source, "withdrawn", old)
	})

	t.Run("a clock that went backwards does not keep a key set alive", func(t *testing.T) {
		fake := newFakeGoogle(t)
		fake.serveKeys(t, jwk("withdrawn", old))
		source, clock := fake.keys()
		wantKey(t, source, "withdrawn", old)
		fake.serveKeys(t, jwk("renewed", renewed))
		clock.Advance(-time.Second)
		wantNoKey(t, source, "withdrawn")
		wantKey(t, source, "renewed", renewed)
	})
}

func TestGoogleKeysFindsANewKeyAfterRotation(t *testing.T) {
	first, second := &issuerKey(t).PublicKey, &otherKey(t).PublicKey
	fake := newFakeGoogle(t)
	fake.serveKeys(t, jwk("key-one", first))
	source, clock := fake.keys()
	wantKey(t, source, "key-one", first)

	// The issuer starts signing with a second key.
	fake.serveKeys(t, jwk("key-one", first), jwk("key-two", second))
	clock.Advance(keyRefetchPause)
	wantKey(t, source, "key-two", second)
	fake.wantRequests(t, configurationRequest, keySetRequest, configurationRequest, keySetRequest)
	wantKey(t, source, "key-one", first)
	fake.wantRequests(t, configurationRequest, keySetRequest, configurationRequest, keySetRequest)
}

func TestGoogleKeysDoesNotRefetchInsideThePause(t *testing.T) {
	known := &issuerKey(t).PublicKey
	fetch := []string{configurationRequest, keySetRequest}

	t.Run("after a fetch that worked", func(t *testing.T) {
		fake := newFakeGoogle(t)
		fake.serveKeys(t, jwk("published", known))
		source, clock := fake.keys()
		wantKey(t, source, "published", known)
		fake.serveKeys(t, jwk("published", known), jwk("added", &otherKey(t).PublicKey))

		// An unknown key id, again and again, inside the minute: no request.
		for _, wait := range []time.Duration{0, time.Second, keyRefetchPause - 2*time.Second} {
			clock.Advance(wait)
			if err := wantNoKey(t, source, "added"); !errors.Is(err, errKeyFetchPause) {
				t.Fatalf("error = %v, want the pause", err)
			}
			wantNoKey(t, source, "made-up")
			fake.wantRequests(t, fetch...)
		}
		// At the minute, exactly one more fetch, whatever is asked for.
		clock.Advance(time.Second)
		wantNoKey(t, source, "made-up")
		fake.wantRequests(t, slices.Concat(fetch, fetch)...)
		wantNoKey(t, source, "also-made-up")
		wantKey(t, source, "added", &otherKey(t).PublicKey)
		wantKey(t, source, "published", known)
		fake.wantRequests(t, slices.Concat(fetch, fetch)...)
	})

	t.Run("after a fetch that failed", func(t *testing.T) {
		fake := newFakeGoogle(t)
		fake.handle(configurationRequest, func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		})
		fake.serveKeys(t, jwk("published", known))
		source, clock := fake.keys()
		wantNoKey(t, source, "published")
		fake.wantRequests(t, configurationRequest)

		fake.serve(configurationRequest, configuration(t, productionIssuer, fakeKeySetURL))
		clock.Advance(keyRefetchPause - time.Second)
		if err := wantNoKey(t, source, "published"); !errors.Is(err, errKeyFetchPause) {
			t.Fatalf("error = %v, want the pause", err)
		}
		fake.wantRequests(t, configurationRequest)
		clock.Advance(time.Second)
		wantKey(t, source, "published", known)
		fake.wantRequests(t, configurationRequest, configurationRequest, keySetRequest)
	})
}

func TestGoogleKeysRefusesRedirects(t *testing.T) {
	// The client handed to NewGoogleKeys would follow these. Each target
	// serves a document that would be accepted, so only the refusal to follow
	// stands between the redirect and a key.
	key := &issuerKey(t).PublicKey
	const movedConfiguration = "GET confidentialcomputing.googleapis.com/moved/configuration"
	const movedKeySet = "GET www.googleapis.com/moved/key-set"
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(fmt.Sprintf("configuration answers %d", status), func(t *testing.T) {
			fake := newFakeGoogle(t)
			fake.serveKeys(t, jwk("published", key))
			fake.serve(movedConfiguration, configuration(t, productionIssuer, fakeKeySetURL))
			fake.handle(configurationRequest, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://confidentialcomputing.googleapis.com/moved/configuration", status)
			})
			source, _ := fake.keys()
			wantNoKey(t, source, "published")
			fake.wantRequests(t, configurationRequest)
		})
		t.Run(fmt.Sprintf("key set answers %d", status), func(t *testing.T) {
			fake := newFakeGoogle(t)
			fake.serve(movedKeySet, keySet(t, jwk("published", key)))
			fake.handle(keySetRequest, func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/moved/key-set", status)
			})
			source, _ := fake.keys()
			wantNoKey(t, source, "published")
			fake.wantRequests(t, configurationRequest, keySetRequest)
		})
	}
}

func TestGoogleKeysRefusesAnswersOtherThan200(t *testing.T) {
	key := &issuerKey(t).PublicKey
	for _, status := range []int{http.StatusCreated, http.StatusAccepted, http.StatusNonAuthoritativeInfo, http.StatusPartialContent, http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("configuration answers %d", status), func(t *testing.T) {
			fake := newFakeGoogle(t)
			fake.serveKeys(t, jwk("published", key))
			fake.handle(configurationRequest, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write(configuration(t, productionIssuer, fakeKeySetURL))
			})
			source, _ := fake.keys()
			wantNoKey(t, source, "published")
			fake.wantRequests(t, configurationRequest)
		})
		t.Run(fmt.Sprintf("key set answers %d", status), func(t *testing.T) {
			fake := newFakeGoogle(t)
			fake.handle(keySetRequest, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write(keySet(t, jwk("published", key)))
			})
			source, _ := fake.keys()
			wantNoKey(t, source, "published")
		})
	}
}

func TestGoogleKeysLimitsEachAnswerTo256KiB(t *testing.T) {
	key := &issuerKey(t).PublicKey
	// Spaces after a JSON document are not data, so a padded answer is still
	// a valid one: its size is the only thing wrong with it.
	padded := func(document []byte, size int) []byte {
		return append(document, bytes.Repeat([]byte{' '}, size-len(document))...)
	}
	if maxKeyAnswerBytes != 256<<10 {
		t.Fatalf("the limit is %d bytes, want 256 KiB", maxKeyAnswerBytes)
	}
	for _, tc := range []struct {
		name          string
		configuration int
		keySet        int
		accepted      bool
	}{
		{"both exactly at the limit", maxKeyAnswerBytes, maxKeyAnswerBytes, true},
		{"configuration one byte over", maxKeyAnswerBytes + 1, 0, false},
		{"key set one byte over", 0, maxKeyAnswerBytes + 1, false},
		{"configuration far over", 8 * maxKeyAnswerBytes, 0, false},
		{"key set far over", 0, 8 * maxKeyAnswerBytes, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeGoogle(t)
			configurationBody := configuration(t, productionIssuer, fakeKeySetURL)
			keySetBody := keySet(t, jwk("published", key))
			if tc.configuration > 0 {
				configurationBody = padded(configurationBody, tc.configuration)
			}
			if tc.keySet > 0 {
				keySetBody = padded(keySetBody, tc.keySet)
			}
			fake.serve(configurationRequest, configurationBody)
			fake.serve(keySetRequest, keySetBody)
			source, _ := fake.keys()
			if tc.accepted {
				wantKey(t, source, "published", key)
				return
			}
			wantNoKey(t, source, "published")
		})
	}
}

func TestGoogleKeysRefusesAMalformedConfiguration(t *testing.T) {
	key := &issuerKey(t).PublicKey
	good := string(configuration(t, productionIssuer, fakeKeySetURL))
	const elsewhere = "GET keys.example.com/key-set"
	for _, tc := range []struct {
		name string
		body string
	}{
		{"not JSON", "<html>not found</html>"},
		{"empty", ""},
		{"a list", "[" + good + "]"},
		{"data after the document", good + "{}"},
		{"the document twice", good + good},
		{"key set address twice, the allowed one last", `{"jwks_uri":"https://keys.example.com/key-set",` + good[1:]},
		{"key set address twice, the allowed one first", good[:len(good)-1] + `,"jwks_uri":"https://keys.example.com/key-set"}`},
		{"issuer twice", `{"issuer":"https://accounts.google.com",` + good[1:]},
		{"no key set address", string(marshal(t, map[string]any{"issuer": productionIssuer}))},
		{"key set address as a list", string(configuration(t, productionIssuer, []string{fakeKeySetURL}))},
		{"key set address under another name", strings.Replace(good, `"jwks_uri"`, `"JWKS_URI"`, 1)},
		{"another issuer", string(configuration(t, "https://accounts.google.com", fakeKeySetURL))},
		{"the issuer with a trailing slash", string(configuration(t, productionIssuer+"/", fakeKeySetURL))},
		{"the issuer as a list", string(configuration(t, []string{productionIssuer}, fakeKeySetURL))},
		{"no issuer", string(marshal(t, map[string]any{"jwks_uri": fakeKeySetURL}))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeGoogle(t)
			fake.serveKeys(t, jwk("published", key))
			fake.serve(elsewhere, keySet(t, jwk("published", key)))
			fake.serve(configurationRequest, []byte(tc.body))
			source, _ := fake.keys()
			wantNoKey(t, source, "published")
			fake.wantRequests(t, configurationRequest)
		})
	}
}

func TestAllowedKeyURL(t *testing.T) {
	for _, address := range []string{
		"https://googleapis.com/key-set",
		"https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com",
		"https://confidentialcomputing.googleapis.com/.well-known/openid-configuration",
		"https://a.b.googleapis.com/key-set?alt=json",
	} {
		if !allowedKeyURL(address) {
			t.Errorf("allowedKeyURL(%q) = false, want true", address)
		}
	}
	for _, tc := range []struct {
		name    string
		address string
	}{
		{"http", "http://www.googleapis.com/key-set"},
		{"no scheme", "//www.googleapis.com/key-set"},
		{"no scheme and no slashes", "www.googleapis.com/key-set"},
		{"another scheme", "ftp://www.googleapis.com/key-set"},
		{"https without slashes", "https:www.googleapis.com/key-set"},
		{"another host", "https://keys.example.com/key-set"},
		{"the host name as a prefix", "https://www.googleapis.com.example.com/key-set"},
		{"the host name without its dot", "https://wwwgoogleapis.com.example/key-set"},
		{"a longer second-level name", "https://examplegoogleapis.com/key-set"},
		{"another top-level name", "https://www.googleapis.co/key-set"},
		{"a trailing dot", "https://www.googleapis.com./key-set"},
		{"upper case", "https://WWW.GOOGLEAPIS.COM/key-set"},
		{"a user part", "https://www.googleapis.com@keys.example.com/key-set"},
		{"a user part on the allowed host", "https://user@www.googleapis.com/key-set"},
		{"a port", "https://www.googleapis.com:8443/key-set"},
		{"the default port written out", "https://www.googleapis.com:443/key-set"},
		{"an empty port", "https://www.googleapis.com:/key-set"},
		{"the host name in the path", "https://keys.example.com/www.googleapis.com/key-set"},
		{"the host name in the query", "https://keys.example.com/?host=www.googleapis.com"},
		{"the host name in the fragment", "https://keys.example.com/#.googleapis.com"},
		{"a backslash before another host", `https://www.googleapis.com\@keys.example.com/key-set`},
		{"an address literal", "https://[::1]/key-set"},
		{"no host", "https:///key-set"},
		{"a space in the host", "https://www.googleapis.com /key-set"},
		{"nothing", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if allowedKeyURL(tc.address) {
				t.Fatalf("allowedKeyURL(%q) = true", tc.address)
			}
		})
	}
}

func TestGoogleKeysFetchesTheKeySetOnlyFromGoogleAPIHosts(t *testing.T) {
	// The fake answers for any host, so a fetch that went where it should
	// not would find a valid key set there, and would be recorded.
	key := &issuerKey(t).PublicKey
	for _, tc := range []struct {
		name    string
		address string
		request string
	}{
		{"another host", "https://keys.example.com/key-set", "GET keys.example.com/key-set"},
		{"the host name as a prefix", "https://www.googleapis.com.example.com/key-set", "GET www.googleapis.com.example.com/key-set"},
		{"a longer second-level name", "https://examplegoogleapis.com/key-set", "GET examplegoogleapis.com/key-set"},
		{"a user part", "https://www.googleapis.com@keys.example.com/key-set", "GET keys.example.com/key-set"},
		{"a port", "https://www.googleapis.com:8443/key-set", "GET www.googleapis.com:8443/key-set"},
		{"upper case", "https://WWW.GOOGLEAPIS.COM/key-set", "GET WWW.GOOGLEAPIS.COM/key-set"},
		{"http", "http://www.googleapis.com/key-set", "GET www.googleapis.com/key-set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeGoogle(t)
			fake.serve(tc.request, keySet(t, jwk("published", key)))
			fake.serve(configurationRequest, configuration(t, productionIssuer, tc.address))
			source, _ := fake.keys()
			wantNoKey(t, source, "published")
			fake.wantRequests(t, configurationRequest)
		})
	}

	t.Run("a host under googleapis.com is fetched", func(t *testing.T) {
		fake := newFakeGoogle(t)
		fake.serve("GET keys.internal.googleapis.com/key-set", keySet(t, jwk("published", key)))
		fake.serve(configurationRequest, configuration(t, productionIssuer, "https://keys.internal.googleapis.com/key-set"))
		source, _ := fake.keys()
		wantKey(t, source, "published", key)
		fake.wantRequests(t, configurationRequest, "GET keys.internal.googleapis.com/key-set")
	})
}

func TestGoogleKeysRefusesAMalformedKeySet(t *testing.T) {
	key := &issuerKey(t).PublicKey
	entry := string(marshal(t, jwk("published", key)))
	good := `{"keys":[` + entry + `]}`
	ec := `{"kty":"EC","crv":"P-256","kid":"curve","x":"AA","y":"AA","use":"sig"}`
	for _, tc := range []struct {
		name string
		body string
	}{
		{"not JSON", "not json"},
		{"empty", ""},
		{"a list of keys without the object around it", "[" + entry + "]"},
		{"data after the document", good + "{}"},
		{"keys twice", `{"keys":[],"keys":[` + entry + `]}`},
		{"a member twice inside an entry", `{"keys":[{"kid":"other",` + entry[1:] + `]}`},
		{"no keys", `{"key":[` + entry + `]}`},
		{"keys as an object", `{"keys":` + entry + `}`},
		{"keys as null", `{"keys":null}`},
		{"the key inside a second list", `{"keys":[[` + entry + `]]}`},
		{"entries that are no objects", `{"keys":["x",7,null,true]}`},
		{"an empty list of keys", `{"keys":[]}`},
		{"no RSA key", `{"keys":[` + ec + `]}`},
		{"one key id on two keys", `{"keys":[` + entry + `,` + string(marshal(t, jwk("published", &otherKey(t).PublicKey))) + `]}`},
		{"one key twice", `{"keys":[` + entry + `,` + entry + `]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeGoogle(t)
			fake.serve(keySetRequest, []byte(tc.body))
			source, _ := fake.keys()
			wantNoKey(t, source, "published")
			fake.wantRequests(t, configurationRequest, keySetRequest)
		})
	}

	t.Run("entries that are no objects are passed over", func(t *testing.T) {
		fake := newFakeGoogle(t)
		fake.serve(keySetRequest, []byte(`{"keys":["x",7,null,[`+entry+`],`+entry+`,{}]}`))
		source, _ := fake.keys()
		wantKey(t, source, "published", key)
		if got := len(source.keys); got != 1 {
			t.Fatalf("the cache holds %d keys, want 1", got)
		}
	})

	t.Run("a malformed answer does not replace a good key set", func(t *testing.T) {
		fake := newFakeGoogle(t)
		fake.serveKeys(t, jwk("published", key))
		source, clock := fake.keys()
		wantKey(t, source, "published", key)
		fake.serve(keySetRequest, []byte(`{"keys":[]}`))
		clock.Advance(keyRefetchPause)
		wantNoKey(t, source, "made-up")
		fake.wantRequests(t, configurationRequest, keySetRequest, configurationRequest, keySetRequest)
		wantKey(t, source, "published", key)
	})
}

func TestGoogleKeysUsesOnlyRS256SigningKeysOfAnAllowedSize(t *testing.T) {
	good := &issuerKey(t).PublicKey
	exponent := func(e *big.Int) string { return segment(e.Bytes()) }
	odd := func(bits uint) *big.Int { // the largest odd number of this many bits
		n := new(big.Int).Lsh(big.NewInt(1), bits)
		return n.Sub(n, big.NewInt(1))
	}
	twoTo := func(power uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), power) }
	change := func(kid string, changes map[string]any) map[string]any {
		entry := jwk(kid, good)
		for name, value := range changes {
			if value == nil {
				delete(entry, name)
			} else {
				entry[name] = value
			}
		}
		return entry
	}

	passedOver := map[string]map[string]any{
		"kty EC":                  change("", map[string]any{"kty": "EC"}),
		"kty in lower case":       change("", map[string]any{"kty": "rsa"}),
		"no kty":                  change("", map[string]any{"kty": nil}),
		"kty as a list":           change("", map[string]any{"kty": []string{"RSA"}}),
		"use enc":                 change("", map[string]any{"use": "enc"}),
		"use as a list":           change("", map[string]any{"use": []string{"sig"}}),
		"alg RS512":               change("", map[string]any{"alg": "RS512"}),
		"alg PS256":               change("", map[string]any{"alg": "PS256"}),
		"alg as a number":         change("", map[string]any{"alg": 256}),
		"no modulus":              change("", map[string]any{"n": nil}),
		"modulus as a number":     change("", map[string]any{"n": 7}),
		"modulus with padding":    change("", map[string]any{"n": segment(good.N.Bytes()) + "=="}),
		"modulus not base64url":   change("", map[string]any{"n": "!" + segment(good.N.Bytes())}),
		"modulus of 1024 bits":    change("", map[string]any{"n": segment(testKey(t, "1024 bits", 1024).N.Bytes())}),
		"modulus of 2047 bits":    change("", map[string]any{"n": segment(odd(2047).Bytes())}),
		"modulus of 8193 bits":    change("", map[string]any{"n": segment(odd(8193).Bytes())}),
		"no exponent":             change("", map[string]any{"e": nil}),
		"exponent as a number":    change("", map[string]any{"e": 65537}),
		"exponent with padding":   change("", map[string]any{"e": "AQAB=="}),
		"exponent 0":              change("", map[string]any{"e": "AA"}),
		"an empty exponent":       change("", map[string]any{"e": ""}),
		"exponent 1":              change("", map[string]any{"e": exponent(big.NewInt(1))}),
		"exponent 2":              change("", map[string]any{"e": exponent(big.NewInt(2))}),
		"exponent 65536":          change("", map[string]any{"e": exponent(big.NewInt(65536))}),
		"exponent 2^31":           change("", map[string]any{"e": exponent(twoTo(31))}),
		"exponent 2^31+1":         change("", map[string]any{"e": exponent(new(big.Int).Add(twoTo(31), big.NewInt(1)))}),
		"exponent 2^32+65537":     change("", map[string]any{"e": exponent(new(big.Int).Add(twoTo(32), big.NewInt(65537)))}),
		"exponent 2^64+65537":     change("", map[string]any{"e": exponent(new(big.Int).Add(twoTo(64), big.NewInt(65537)))}),
		"exponent of 4096 bits":   change("", map[string]any{"e": exponent(odd(4096))}),
		"key id as a number":      change("", map[string]any{"kid": 7}),
		"key id inside two lists": change("", map[string]any{"kid": []string{"x"}}),
	}
	used := map[string]map[string]any{
		"as the issuer publishes it": jwk("", good),
		"no use":                     change("", map[string]any{"use": nil}),
		"no alg":                     change("", map[string]any{"alg": nil}),
		"members nobody defined":     change("", map[string]any{"x5t": "abc", "note": []int{1}}),
		"exponent 3":                 change("", map[string]any{"e": exponent(big.NewInt(3))}),
		"exponent 2^31-1":            change("", map[string]any{"e": exponent(new(big.Int).Sub(twoTo(31), big.NewInt(1)))}),
		"modulus of 2048 bits":       change("", map[string]any{"n": segment(odd(2048).Bytes())}),
		"modulus of 8192 bits":       change("", map[string]any{"n": segment(odd(8192).Bytes())}),
	}

	var entries []map[string]any
	for name, entry := range passedOver {
		if _, isText := entry["kid"].(string); isText {
			entry["kid"] = name
		}
		entries = append(entries, entry)
	}
	for name, entry := range used {
		entry["kid"] = name
		entries = append(entries, entry)
	}
	// Two more that cannot be asked for by a name of their own.
	entries = append(entries, change("", map[string]any{"kid": nil}), change("", map[string]any{"kid": ""}))

	fake := newFakeGoogle(t)
	fake.serveKeys(t, entries...)
	source, _ := fake.keys()
	for name, entry := range used {
		got, err := source.Key(t.Context(), name)
		if err != nil {
			t.Errorf("%s: Key: %v", name, err)
			continue
		}
		wantModulus, _ := decodeSegment([]byte(entry["n"].(string)))
		wantExponent, _ := decodeSegment([]byte(entry["e"].(string)))
		if got.N.Cmp(new(big.Int).SetBytes(wantModulus)) != 0 || big.NewInt(int64(got.E)).Cmp(new(big.Int).SetBytes(wantExponent)) != 0 {
			t.Errorf("%s: Key returned other numbers than the entry has", name)
		}
	}
	for name := range passedOver {
		if got, err := source.Key(t.Context(), name); err == nil {
			t.Errorf("%s: Key returned a key (%d bits, exponent %d)", name, got.N.BitLen(), got.E)
		}
	}
	if got, err := source.Key(t.Context(), ""); err == nil {
		t.Errorf("Key returned a key (%d bits) for an empty key id", got.N.BitLen())
	}
	if got := len(source.keys); got != len(used) {
		t.Errorf("the cache holds %d keys, want the %d usable ones", got, len(used))
	}
	fake.wantRequests(t, configurationRequest, keySetRequest)
}

func TestGoogleKeysNeedsAKeyIDAndAClient(t *testing.T) {
	fake := newFakeGoogle(t)
	fake.serveKeys(t, jwk("published", &issuerKey(t).PublicKey))
	source, _ := fake.keys()
	wantNoKey(t, source, "")
	fake.wantRequests(t)

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source.Key(canceled, "published"); !errors.Is(err, context.Canceled) {
		t.Fatalf("Key with a canceled context: %v", err)
	}
	source.mu.Lock()
	fetched := !source.lastStart.IsZero() || source.inFlight != nil
	source.mu.Unlock()
	if fetched {
		t.Fatal("a caller whose context had ended started a fetch")
	}
	fake.wantRequests(t)

	var none *GoogleKeys
	if _, err := none.Key(t.Context(), "published"); err == nil {
		t.Fatal("a nil GoogleKeys returned a key")
	}
	if _, err := new(GoogleKeys).Key(t.Context(), "published"); err == nil {
		t.Fatal("a GoogleKeys that NewGoogleKeys did not make returned a key")
	}
}

func TestNewGoogleKeysBuildsItsOwnClient(t *testing.T) {
	following := &http.Client{
		Timeout:       time.Hour,
		CheckRedirect: func(*http.Request, []*http.Request) error { return nil },
	}
	for name, source := range map[string]*GoogleKeys{
		"no client":                    NewGoogleKeys(nil),
		"a client without a transport": NewGoogleKeys(following),
	} {
		t.Run(name, func(t *testing.T) {
			transport, dedicated := source.client.Transport.(*http.Transport)
			if !dedicated || transport == http.DefaultTransport {
				t.Fatalf("transport is %T, want one built for the key fetch", source.client.Transport)
			}
			if transport.Proxy != nil {
				t.Fatal("the transport takes a proxy, and so would read the environment")
			}
			if config := transport.TLSClientConfig; config == nil || config.RootCAs != nil || config.InsecureSkipVerify || config.MinVersion < tls.VersionTLS12 {
				t.Fatalf("TLS configuration %+v is not system roots with TLS 1.2 or later", config)
			}
			if err := source.client.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
				t.Fatalf("CheckRedirect = %v, want redirects refused", err)
			}
			if source.client.Jar != nil {
				t.Fatal("the client keeps cookies")
			}
		})
	}

	// A caller's transport is used, and nothing else of the caller's client.
	fake := newFakeGoogle(t)
	client := fake.client()
	client.CheckRedirect = following.CheckRedirect
	source := NewGoogleKeys(client)
	if source.client == client || source.client.Transport != client.Transport {
		t.Fatal("the caller's client was used as it is, or its transport was not used")
	}
	if err := source.client.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect = %v, want redirects refused", err)
	}
}

// inBubble runs body in a synctest bubble, where time is a clock that moves
// only when every goroutine waits, so each wait below is exact. A body that
// stops at a failed check may leave a fetch waiting on that clock; an hour of
// it lets every such wait run out, so that the failure is reported as a
// failure and not as goroutines left behind.
func inBubble(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		defer time.Sleep(time.Hour)
		body(t)
	})
}

// transportFunc is an in-memory http.RoundTripper for the tests that need
// the clock of a synctest bubble: no socket is involved.
type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answer(body []byte) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}
}

// untilDone is a request that never gets an answer.
func untilDone(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestGoogleKeysLimitsEachRequestToTenSeconds(t *testing.T) {
	key := &issuerKey(t).PublicKey
	configurationBody := configuration(t, productionIssuer, fakeKeySetURL)
	keySetBody := keySet(t, jwk("published", key))
	if keyRequestLimit != 10*time.Second {
		t.Fatalf("the limit is %s, want 10 seconds", keyRequestLimit)
	}

	t.Run("a configuration that never answers", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			source := NewGoogleKeys(&http.Client{Transport: transportFunc(untilDone)})
			start := time.Now()
			if _, err := source.Key(t.Context(), "published"); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Key: %v, want the request's own deadline", err)
			}
			if waited := time.Since(start); waited != keyRequestLimit {
				t.Fatalf("gave up after %s, want %s", waited, keyRequestLimit)
			}
		})
	})

	t.Run("a key set that never answers", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			source := NewGoogleKeys(&http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == openIDConfigurationPath {
					time.Sleep(keyRequestLimit - time.Second) // slow, but inside its own limit
					return answer(configurationBody), nil
				}
				return untilDone(r)
			})})
			start := time.Now()
			if _, err := source.Key(t.Context(), "published"); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Key: %v, want the request's own deadline", err)
			}
			if waited := time.Since(start); waited != 2*keyRequestLimit-time.Second {
				t.Fatalf("gave up after %s, want %s", waited, 2*keyRequestLimit-time.Second)
			}
		})
	})

	t.Run("a body that never ends", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			source := NewGoogleKeys(&http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: stalledBody{r.Context()}}, nil
			})})
			start := time.Now()
			if _, err := source.Key(t.Context(), "published"); err == nil {
				t.Fatal("Key returned a key from a body that never ended")
			}
			if waited := time.Since(start); waited != keyRequestLimit {
				t.Fatalf("gave up after %s, want %s", waited, keyRequestLimit)
			}
		})
	})

	t.Run("two slow answers inside their limits are both waited for", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			source := NewGoogleKeys(&http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				time.Sleep(keyRequestLimit - time.Second)
				if r.URL.Path == openIDConfigurationPath {
					return answer(configurationBody), nil
				}
				return answer(keySetBody), nil
			})})
			wantKey(t, source, "published", key)
		})
	})
}

// stalledBody is a response body that gives nothing until the request ends.
type stalledBody struct{ ctx context.Context }

func (b stalledBody) Read([]byte) (int, error) {
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (stalledBody) Close() error { return nil }

func TestGoogleKeysRunsOneFetchAtATime(t *testing.T) {
	key := &issuerKey(t).PublicKey
	configurationBody := configuration(t, productionIssuer, fakeKeySetURL)
	keySetBody := keySet(t, jwk("published", key))

	inBubble(t, func(t *testing.T) {
		var mu sync.Mutex
		requests := 0
		release := make(chan struct{})
		source := NewGoogleKeys(&http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			mu.Lock()
			requests++
			mu.Unlock()
			if r.URL.Path == openIDConfigurationPath {
				select {
				case <-release:
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
				return answer(configurationBody), nil
			}
			return answer(keySetBody), nil
		})})
		seen := func() int {
			mu.Lock()
			defer mu.Unlock()
			return requests
		}

		type result struct {
			key *rsa.PublicKey
			err error
		}
		ask := func(ctx context.Context, kid string) chan result {
			done := make(chan result, 1)
			go func() {
				key, err := source.Key(ctx, kid)
				done <- result{key, err}
			}()
			return done
		}

		// One caller starts the fetch; it hangs on the configuration.
		first := ask(t.Context(), "published")
		synctest.Wait()
		// More callers, for the same key and for others, while it runs.
		impatient, giveUp := context.WithTimeout(t.Context(), 3*time.Second)
		defer giveUp()
		waiting := []chan result{ask(t.Context(), "published"), ask(t.Context(), "published"), ask(t.Context(), "made-up")}
		leaving := ask(impatient, "published")
		synctest.Wait()
		if got := seen(); got != 1 {
			t.Fatalf("%d requests were made while one fetch was running, want 1", got)
		}

		// A caller whose context ends leaves alone; the fetch goes on.
		start := time.Now()
		if got := <-leaving; !errors.Is(got.err, context.DeadlineExceeded) || got.key != nil {
			t.Fatalf("the caller with a deadline got %v, %v", got.key, got.err)
		}
		if waited := time.Since(start); waited != 3*time.Second {
			t.Fatalf("the caller with a deadline left after %s, want 3s", waited)
		}
		synctest.Wait()
		select {
		case got := <-first:
			t.Fatalf("the fetch ended with its caller's neighbour: %v, %v", got.key, got.err)
		default:
		}

		// The fetch finishes; everyone who waited has an answer from it.
		close(release)
		for _, done := range []chan result{waiting[0], waiting[1], first} {
			if got := <-done; got.err != nil || got.key.N.Cmp(key.N) != 0 {
				t.Fatalf("a waiting caller got %v, %v", got.key, got.err)
			}
		}
		if got := <-waiting[2]; got.err == nil {
			t.Fatal("a caller got a key for a key id the set does not have")
		}
		if got := seen(); got != 2 {
			t.Fatalf("%d requests in all, want the one fetch's two", got)
		}
	})

	t.Run("the fetch does not end with the caller that started it", func(t *testing.T) {
		inBubble(t, func(t *testing.T) {
			source := NewGoogleKeys(&http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				select {
				case <-time.After(5 * time.Second):
				case <-r.Context().Done():
					return nil, r.Context().Err()
				}
				if r.URL.Path == openIDConfigurationPath {
					return answer(configurationBody), nil
				}
				return answer(keySetBody), nil
			})})
			starter, cancel := context.WithCancel(t.Context())
			started := make(chan error, 1)
			go func() {
				_, err := source.Key(starter, "published")
				started <- err
			}()
			synctest.Wait()
			cancel()
			if err := <-started; !errors.Is(err, context.Canceled) {
				t.Fatalf("the canceled caller got %v", err)
			}
			// Another caller joins the same fetch and gets its result.
			start := time.Now()
			wantKey(t, source, "published", key)
			if waited := time.Since(start); waited != 10*time.Second {
				t.Fatalf("the second caller waited %s, want the 10s the one fetch takes", waited)
			}
		})
	})
}

func TestGoogleKeysSurvivesAPanicInTheTransport(t *testing.T) {
	key := &issuerKey(t).PublicKey
	configurationBody := configuration(t, productionIssuer, fakeKeySetURL)
	keySetBody := keySet(t, jwk("published", key))
	inBubble(t, func(t *testing.T) {
		broken := true
		source := NewGoogleKeys(&http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			if broken {
				panic("test transport: broken")
			}
			if r.URL.Path == openIDConfigurationPath {
				return answer(configurationBody), nil
			}
			return answer(keySetBody), nil
		})})
		if _, err := source.Key(t.Context(), "published"); !errors.Is(err, errKeyFetchPanic) {
			t.Fatalf("Key: %v, want the fetch reported as failed", err)
		}
		// The next fetch, a minute later, is an ordinary one.
		broken = false
		time.Sleep(keyRefetchPause)
		wantKey(t, source, "published", key)
	})
}
