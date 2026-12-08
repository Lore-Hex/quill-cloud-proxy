package cstoken

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Fixed inputs for the verifier tests. The policy is deliberately not the
// production one: a verifier that compared with compiled constants instead of
// its Policy would refuse every token minted here.
const (
	testKeyID    = "issuer-key-1"
	testAudience = "trustedrouter-custody-peer-v1"
	testInstance = "4242424242424242424"
	testZone     = "us-central1-a"
)

var (
	testPolicy = Policy{
		Issuer:         "https://issuer.cstoken.test",
		ProjectNumber:  "100000000001",
		ServiceAccount: "workload@example-project.iam.gserviceaccount.com",
	}
	testNow    = time.Date(2026, time.December, 1, 12, 0, 0, 0, time.UTC)
	testDigest = "sha256:" + strings.Repeat("5a", 32)
	testNonce  = func() (nonce [32]byte) {
		for i := range nonce {
			nonce[i] = byte(0xa0 + i)
		}
		return nonce
	}()
)

// Keys are made once per test run; a 2048-bit key takes a while under the
// race detector.
var (
	testKeysMu sync.Mutex
	testKeys   = map[string]*rsa.PrivateKey{}
)

func testKey(t *testing.T, name string, bits int) *rsa.PrivateKey {
	t.Helper()
	testKeysMu.Lock()
	defer testKeysMu.Unlock()
	if key, made := testKeys[name]; made {
		return key
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("generate a %d-bit key: %v", bits, err)
	}
	if key.N.BitLen() != bits {
		t.Fatalf("generated key has %d bits, want %d", key.N.BitLen(), bits)
	}
	testKeys[name] = key
	return key
}

// issuerKey is the key the test issuer signs with. otherKey is a second key
// of the same size that the issuer never published.
func issuerKey(t *testing.T) *rsa.PrivateKey { return testKey(t, "issuer", 2048) }
func otherKey(t *testing.T) *rsa.PrivateKey  { return testKey(t, "other", 2048) }

// fixedKeys is a KeySource with a fixed set of keys. It counts lookups, so a
// test can show that a token was refused before any key was asked for.
type fixedKeys struct {
	keys    map[string]*rsa.PublicKey
	lookups atomic.Int32
}

func (f *fixedKeys) Key(_ context.Context, kid string) (*rsa.PublicKey, error) {
	f.lookups.Add(1)
	key, known := f.keys[kid]
	if !known {
		return nil, errors.New("test key source: no such key id")
	}
	return key, nil
}

// issuerKeys publishes the issuer key under testKeyID.
func issuerKeys(t *testing.T) *fixedKeys {
	t.Helper()
	return &fixedKeys{keys: map[string]*rsa.PublicKey{testKeyID: &issuerKey(t).PublicKey}}
}

func testVerifier(t *testing.T) (*Verifier, *fixedKeys) {
	t.Helper()
	keys := issuerKeys(t)
	return &Verifier{Keys: keys, Policy: testPolicy, Now: func() time.Time { return testNow }}, keys
}

func segment(decoded []byte) string { return base64.RawURLEncoding.EncodeToString(decoded) }

// signRS256 returns the RS256 signature of signingInput.
func signRS256(t *testing.T, key *rsa.PrivateKey, signingInput string) []byte {
	t.Helper()
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signature
}

// signedParts returns headerPart.payloadPart.signature. The two parts are
// taken as they are, so a test can sign a spelling that is not canonical.
func signedParts(t *testing.T, key *rsa.PrivateKey, headerPart, payloadPart string) []byte {
	t.Helper()
	signingInput := headerPart + "." + payloadPart
	return []byte(signingInput + "." + segment(signRS256(t, key, signingInput)))
}

// signedJSON signs a token whose header and payload are these exact bytes.
func signedJSON(t *testing.T, key *rsa.PrivateKey, header, payload []byte) []byte {
	t.Helper()
	return signedParts(t, key, segment(header), segment(payload))
}

func marshal(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return encoded
}

// mint signs a token with the given header and claims.
func mint(t *testing.T, key *rsa.PrivateKey, header, claims map[string]any) []byte {
	t.Helper()
	return signedJSON(t, key, marshal(t, header), marshal(t, claims))
}

// goodHeader is the header the launcher's tokens carry.
func goodHeader() map[string]any {
	return map[string]any{"alg": "RS256", "kid": testKeyID, "typ": "JWT"}
}

// goodClaims is a payload shaped like a production launcher token, with every
// rule satisfied for testPolicy, testAudience and testNow. Each call returns
// fresh maps, so a test may change them freely.
func goodClaims() map[string]any {
	issued := testNow.Add(-10 * time.Second).Unix()
	return map[string]any{
		"aud":                     testAudience,
		"dbgstat":                 "disabled-since-boot",
		"eat_nonce":               hex.EncodeToString(testNonce[:]),
		"eat_profile":             "https://cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims",
		"exp":                     issued + 3600,
		"google_service_accounts": []any{testPolicy.ServiceAccount},
		"hwmodel":                 "GCP_INTEL_TDX",
		"iat":                     issued,
		"iss":                     testPolicy.Issuer,
		"nbf":                     issued,
		"oemid":                   11129,
		"secboot":                 true,
		"sub":                     "https://www.googleapis.com/compute/v1/projects/example-project/zones/" + testZone + "/instances/gateway-1",
		"submods": map[string]any{
			"confidential_space": map[string]any{
				"monitoring_enabled": map[string]any{"memory": false},
				"support_attributes": []any{"LATEST", "STABLE", "USABLE"},
			},
			"container": map[string]any{
				"args":            []any{"/enclave"},
				"env":             map[string]any{"QUILL_API_HOST": "api.example.test"},
				"image_digest":    testDigest,
				"image_id":        "sha256:" + strings.Repeat("3c", 32),
				"image_reference": "us-central1-docker.pkg.dev/example-project/gateway/enclave@" + testDigest,
				"restart_policy":  "Always",
			},
			"gce": map[string]any{
				"instance_id":    testInstance,
				"instance_name":  "gateway-1",
				"project_id":     "example-project",
				"project_number": testPolicy.ProjectNumber,
				"zone":           testZone,
			},
		},
		"swname":    "CONFIDENTIAL_SPACE",
		"swversion": []any{"250301"},
	}
}

// submod returns one object under submods, for a test to change.
func submod(claims map[string]any, name string) map[string]any {
	return claims["submods"].(map[string]any)[name].(map[string]any)
}

// goodToken is a token every rule accepts.
func goodToken(t *testing.T) []byte {
	t.Helper()
	return mint(t, issuerKey(t), goodHeader(), goodClaims())
}

// wantRefusal fails the test unless err is a Refusal with this reason and no
// claims came back with it.
func wantRefusal(t *testing.T, got Claims, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("token accepted, want it refused as %q", reason)
	}
	var refusal *Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("error %v is not a Refusal", err)
	}
	if refusal.Reason != reason {
		t.Fatalf("refused as %q, want %q", refusal.Reason, reason)
	}
	if got != (Claims{}) {
		t.Fatalf("a refusal came with claims: %+v", got)
	}
}
