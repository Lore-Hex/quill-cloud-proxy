//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package attestation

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
	"io"
	"net"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

func TestPhalaTimeChallenge(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	jwk := `{"kty":"RSA","kid":"test","alg":"RS256","use":"sig","e":"AQAB","n":"` + b64(key.N.Bytes()) + `"}`
	jwks := []byte(`{"keys":[` + jwk + `]}`)
	keys := func(context.Context) ([]byte, error) { return jwks, nil }
	stamp := time.Now().Truncate(time.Second)
	claims := map[string]any{
		"iss": "https://confidentialcomputing.googleapis.com", "aud": receiptTimeAudience,
		"iat": stamp.Unix(), "nbf": stamp.Unix(), "exp": stamp.Unix() + 3600,
		"swname": "CONFIDENTIAL_SPACE", "hwmodel": "GCP_INTEL_TDX", "dbgstat": "disabled-since-boot",
		"google_service_accounts": []string{"quill-workload@quill-cloud-proxy.iam.gserviceaccount.com"},
		"submods": map[string]any{"gce": map[string]string{"project_number": "44325983244"},
			"confidential_space": map[string]any{"support_attributes": []string{"STABLE"}}},
	}
	sign := func() []byte {
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		in := b64([]byte(`{"alg":"RS256","kid":"test","typ":"JWT"}`)) + "." + b64(payload)
		hash := sha256.Sum256([]byte(in))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		return []byte(in + "." + b64(sig))
	}
	var previous, challenge [32]byte
	mint := func(_ context.Context, body []byte) ([]byte, error) {
		var r tokenRequest
		if json.Unmarshal(body, &r) != nil || r.Audience != "trustedrouter-phala-receipt-time-v1" ||
			r.TokenType != "OIDC" || len(r.Nonces) != 1 || len(r.Nonces[0]) != 64 {
			t.Fatal("wrong time request scope")
		}
		if _, err := hex.Decode(challenge[:], []byte(r.Nonces[0])); err != nil || challenge == previous {
			t.Fatal("invalid or repeated challenge")
		}
		if previous == [32]byte{} {
			claims["eat_nonce"] = r.Nonces
		}
		return sign(), nil
	}
	before, after, got, err := receiptTime(t.Context(), mint, keys)
	if err != nil || !got.Equal(stamp) || before.After(after) {
		t.Fatal("fresh signed time not returned")
	}
	previous = challenge
	if _, _, got, err := receiptTime(t.Context(), mint, keys); err == nil || !got.IsZero() {
		t.Fatal("replayed signed time accepted")
	}
	nonce := hex.EncodeToString(previous[:])
	// A single challenge on the production launcher is a scalar, unlike
	// the multi-nonce /attestation response. The guest clock lags Google's.
	claims["eat_nonce"] = nonce
	if got, err := verifyReceiptTime(sign(), jwks, nonce, stamp.Add(-8*time.Second)); err != nil || !got.Equal(stamp) {
		t.Fatal("rejected signed single-challenge time on a slow guest")
	}
	for _, bad := range []any{nil, "", "wrong", 123, []string{}, []string{"wrong"}, []any{nil},
		[]any{[]string{nonce}}, []any{nonce, nil}, map[string]any{"nonce": nonce}} {
		claims["eat_nonce"] = bad
		if _, err := verifyReceiptTime(sign(), jwks, nonce, stamp); err == nil {
			t.Errorf("accepted invalid nonce claim of type %T", bad)
		}
	}
	claims["eat_nonce"] = nonce
	for k, bad := range map[string]any{
		"iss": "wrong", "aud": "wrong", "nbf": stamp.Unix() + 100, "exp": stamp.Unix(),
		"swname": "unknown", "hwmodel": "GCP_SHIELDED_VM", "dbgstat": "debug", "submods": nil,
		"google_service_accounts": []string{"other"}, "eat_nonce": []string{nonce, nonce},
	} {
		old := claims[k]
		claims[k] = bad
		if _, err := verifyReceiptTime(sign(), jwks, nonce, stamp); err == nil {
			t.Errorf("accepted wrong %s", k)
		}
		claims[k] = old
	}
	tampered := sign()
	tampered[len(tampered)-9] ^= 1
	if _, err := verifyReceiptTime(tampered, jwks, nonce, stamp); err == nil {
		t.Fatal("invalid signature accepted")
	}
	if receiptTimeKey([]byte(`{"keys":[`+jwk+","+jwk+`]}`), "test") != nil {
		t.Fatal("ambiguous key accepted")
	}
}

// A server of the keys that accepts a connection and then says nothing does not keep it.
func TestTheReceiptTimeKeysLeaveASilentServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := net.Pipe()
		defer far.Close()
		go func() { _, _ = io.Copy(io.Discard, far) }()
		transport := receiptTimeTransport()
		transport.DialContext = func(context.Context, string, string) (net.Conn, error) { return near, nil }
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://a.example/keys", nil)
		if err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		response, err := transport.RoundTrip(request)
		if err == nil {
			_ = response.Body.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(began) != 5*time.Second {
			t.Errorf("err=%v after %v", err, time.Since(began))
		}
		time.Sleep(5*time.Second + time.Millisecond) // until just after the limit of the handshake
		if near.SetDeadline(time.Time{}) != io.ErrClosedPipe {
			t.Error("the connection is still open after its request")
		}
	})
}
