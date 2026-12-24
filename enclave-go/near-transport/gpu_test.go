package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	near "github.com/nearai/inference-sdk/go"
)

// nvidiaStub plays NVIDIA. Any request it does not expect fails the test, and a
// followed redirect would reach it as one.
type nvidiaStub struct {
	t             *testing.T
	verdict, keys string
	status        int
}

func (s nvidiaStub) RoundTrip(r *http.Request) (*http.Response, error) {
	body, status := s.verdict, s.status
	switch r.Method + " " + r.URL.String() {
	case "POST " + nvidiaAttest:
	case "GET " + nvidiaKeys:
		body, status = s.keys, http.StatusOK
	default:
		s.t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		return nil, errors.New("unexpected request")
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Location": {"https://example.com/"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func b64(n interface{ FillBytes([]byte) []byte }) string {
	return base64.RawURLEncoding.EncodeToString(n.FillBytes(make([]byte, 48)))
}

func TestNVIDIAVerdict(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]string{"kty": "EC", "crv": "P-384", "kid": "k1", "alg": "ES384", "use": "sig", "x": b64(key.X), "y": b64(key.Y)}
	with := func(name, value string) map[string]string {
		changed := maps.Clone(jwk)
		changed[name] = value
		return changed
	}
	signed := time.Unix(1_800_000_000, 0)

	for _, tc := range []struct {
		name   string
		clock  time.Duration // the gateway's clock, relative to NVIDIA's
		claims map[string]any
		signer *ecdsa.PrivateKey
		method jwt.SigningMethod
		keys   []map[string]string
		raw    string
		status int
		code   string // "" means accepted
	}{
		{name: "clocks agree"},
		{name: "gateway 9 seconds slow", clock: -9 * time.Second},
		{name: "gateway a minute slow", clock: -time.Minute},
		{name: "gateway over a minute slow", clock: -61 * time.Second, code: "gpu.jwt_verification_failed"},
		{name: "not valid for two minutes", claims: map[string]any{"nbf": signed.Add(2 * time.Minute).Unix()}, code: "gpu.jwt_verification_failed"},
		{name: "issued over a minute ahead", claims: map[string]any{"iat": signed.Add(61 * time.Second).Unix()}, code: "gpu.jwt_verification_failed"},
		{name: "a second before expiry", clock: time.Hour - time.Second},
		{name: "expired", clock: time.Hour, code: "gpu.jwt_verification_failed"},
		{name: "fractional issue time", claims: map[string]any{"iat": float64(signed.Unix()) + 0.5}, code: "gpu.jwt_verification_failed"},
		{name: "issue time as text", claims: map[string]any{"iat": "1800000000"}, code: "gpu.jwt_verification_failed"},
		{name: "expiry as text", claims: map[string]any{"exp": "1800003600"}, code: "gpu.jwt_verification_failed"},
		{name: "no expiry", claims: map[string]any{"exp": nil}, code: "gpu.jwt_verification_failed"},
		{name: "no issue time", claims: map[string]any{"iat": nil}, code: "gpu.jwt_verification_failed"},
		{name: "no start time", claims: map[string]any{"nbf": nil}, code: "gpu.jwt_verification_failed"},
		{name: "other issuer", claims: map[string]any{"iss": "https://example.com"}, code: "gpu.jwt_verification_failed"},
		{name: "other nonce", claims: map[string]any{"eat_nonce": strings.Repeat("ab", 32)}, code: "gpu.jwt_verification_failed"},
		{name: "no nonce", claims: map[string]any{"eat_nonce": nil}, code: "gpu.jwt_verification_failed"},
		{name: "nonce under another name", claims: map[string]any{"eat_nonce": nil, "EAT_NONCE": salt}, code: "gpu.jwt_verification_failed"},
		{name: "verdict under another name", claims: map[string]any{"x-nvidia-overall-att-result": nil, "X-NVIDIA-OVERALL-ATT-RESULT": true}, code: "gpu.attestation_rejected"},
		{name: "nonce with a prefix", claims: map[string]any{"eat_nonce": "0x" + strings.ToUpper(salt)}},
		{name: "GPU failed", claims: map[string]any{"x-nvidia-overall-att-result": false}, code: "gpu.attestation_rejected"},
		{name: "no verdict", claims: map[string]any{"x-nvidia-overall-att-result": nil}, code: "gpu.attestation_rejected"},
		{name: "other signer", signer: other, code: "gpu.jwt_verification_failed"},
		{name: "unsigned", method: jwt.SigningMethodNone, code: "gpu.jwt_verification_failed"},
		{name: "unknown key", keys: []map[string]string{}, code: "gpu.jwt_verification_failed"},
		{name: "right key under another ID", keys: []map[string]string{with("kid", "k2")}, code: "gpu.jwt_verification_failed"},
		{name: "right key for encryption", keys: []map[string]string{with("use", "enc")}, code: "gpu.jwt_verification_failed"},
		{name: "right key for another algorithm", keys: []map[string]string{with("alg", "ES256")}, code: "gpu.jwt_verification_failed"},
		{name: "right key as another type", keys: []map[string]string{with("kty", "RSA")}, code: "gpu.jwt_verification_failed"},
		{name: "right key on another curve", keys: []map[string]string{with("crv", "P-256")}, code: "gpu.jwt_verification_failed"},
		{name: "ambiguous key", keys: []map[string]string{jwk, jwk}, code: "gpu.jwt_verification_failed"},
		{name: "key off the curve", keys: []map[string]string{{"kty": "EC", "crv": "P-384", "kid": "k1", "x": b64(key.X), "y": b64(key.X)}}, code: "gpu.jwt_verification_failed"},
		{name: "not a verdict", raw: `[["JWT"]]`, code: "gpu.nras_response_invalid"},
		{name: "refused by NVIDIA", status: http.StatusTooManyRequests, code: "gpu.nras_request_failed"},
		{name: "redirected", status: http.StatusFound, code: "gpu.nras_request_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := jwt.MapClaims{"iss": nvidiaIssuer, "iat": signed.Unix(), "nbf": signed.Unix(), "exp": signed.Add(time.Hour).Unix(), "eat_nonce": salt, "x-nvidia-overall-att-result": true}
			for name, value := range tc.claims {
				if claims[name] = value; value == nil {
					delete(claims, name)
				}
			}
			var signer any = key
			if tc.signer != nil {
				signer = tc.signer
			}
			var method jwt.SigningMethod = jwt.SigningMethodES384
			if tc.method != nil {
				method, signer = tc.method, jwt.UnsafeAllowNoneSignatureType
			}
			token := jwt.NewWithClaims(method, claims)
			token.Header["kid"] = "k1"
			text, err := token.SignedString(signer)
			if err != nil {
				t.Fatal(err)
			}
			keys := tc.keys
			if keys == nil {
				keys = []map[string]string{jwk}
			}
			set, err := json.Marshal(map[string]any{"keys": keys})
			if err != nil {
				t.Fatal(err)
			}
			stub := nvidiaStub{t: t, verdict: `[["JWT","` + text + `"],{}]`, keys: string(set), status: http.StatusOK}
			if tc.raw != "" {
				stub.verdict = tc.raw
			}
			if tc.status != 0 {
				stub.status = tc.status
			}
			err = nvidiaVerifier(stub, func() time.Time { return signed.Add(tc.clock) })(t.Context(), `{"nonce":"`+salt+`"}`)
			var refusal *near.Error
			if errors.As(err, &refusal); (err == nil) != (tc.code == "") || (refusal != nil && refusal.Code != tc.code) {
				t.Fatalf("want %q, got %v (%v)", tc.code, err, errors.Unwrap(err))
			}
			if err != nil && dispatchFailure(err) != stageVerification {
				t.Fatalf("stage %d", dispatchFailure(err))
			}
		})
	}
}

type noRequests struct{ t *testing.T }

func (n noRequests) RoundTrip(r *http.Request) (*http.Response, error) {
	n.t.Errorf("unexpected request: %s %s", r.Method, r.URL)
	return nil, errors.New("unexpected request")
}

func TestNVIDIAEvidenceNeedsANonce(t *testing.T) {
	for _, payload := range []string{"", "{}", `{"nonce":"ab"}`, `{"nonce":"` + strings.Repeat("x", 64) + `"}`, `{"nonce":"` + strings.Repeat("a", 65) + `"}`} {
		if nvidiaVerifier(noRequests{t}, time.Now)(t.Context(), payload) == nil {
			t.Fatalf("accepted %q", payload)
		}
	}
}

func TestModelPolicyUsesTheClockAllowance(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed := time.Unix(1_800_000_000, 0)
	token := jwt.NewWithClaims(jwt.SigningMethodES384, jwt.MapClaims{"iss": nvidiaIssuer, "iat": signed.Unix(), "nbf": signed.Unix(), "exp": signed.Add(time.Hour).Unix(), "eat_nonce": salt, "x-nvidia-overall-att-result": true})
	token.Header["kid"] = "k1"
	text, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	usual := http.DefaultTransport
	defer func() { http.DefaultTransport = usual }()
	http.DefaultTransport = nvidiaStub{t: t, status: http.StatusOK, verdict: `[["JWT","` + text + `"],{}]`,
		keys: `{"keys":[{"kty":"EC","crv":"P-384","kid":"k1","alg":"ES384","use":"sig","x":"` + b64(key.X) + `","y":"` + b64(key.Y) + `"}]}`}
	// The verifier that the options carry, not only one built here.
	for behind, pass := range map[time.Duration]bool{9 * time.Second: true, 61 * time.Second: false} {
		verify := options("synthetic", nil, func() time.Time { return signed.Add(-behind) }).ModelVerification.GPU.NVIDIA
		if err := verify(t.Context(), `{"nonce":"`+salt+`"}`); (err == nil) != pass {
			t.Errorf("a clock %s behind NVIDIA's: %v", behind, err)
		}
	}
}
