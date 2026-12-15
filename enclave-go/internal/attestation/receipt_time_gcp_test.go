//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package attestation

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
)

func TestPhalaTimeChallenge(t *testing.T) {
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
		return []byte("test-token"), nil
	}
	stamp := time.Now().Truncate(time.Second)
	verify := func(_ context.Context, token []byte, aud string) (cstoken.Claims, error) {
		if string(token) != "test-token" || aud != receiptTimeAudience {
			t.Fatal("wrong verification scope")
		}
		return cstoken.Claims{Nonce: challenge, IssuedAt: stamp}, nil
	}
	before, after, got, err := receiptTime(t.Context(), mint, verify)
	if err != nil || !got.Equal(stamp) || before.After(after) {
		t.Fatal("fresh signed time not returned")
	}
	previous = challenge
	for _, result := range []error{nil, errors.New("verification failed")} {
		reject := func(context.Context, []byte, string) (cstoken.Claims, error) {
			nonce := previous
			if result != nil {
				nonce = challenge
			}
			return cstoken.Claims{Nonce: nonce, IssuedAt: stamp}, result
		}
		if _, _, got, err := receiptTime(t.Context(), mint, reject); err == nil || !got.IsZero() {
			t.Fatal("replayed or unverified time accepted")
		}
		previous = challenge
	}
}
