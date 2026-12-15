//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package attestation

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/custody/cstoken"
)

const receiptTimeAudience = "trustedrouter-phala-receipt-time-v1"

var receiptTimeVerifier = cstoken.Verifier{
	Keys: cstoken.NewGoogleKeys(nil), Policy: cstoken.ProductionPolicy(),
}

// ReceiptTime brackets Google's whole-second iat with local monotonic readings.
// Use the ordinary queue, never the reserved custody lane. No request data
// enters the challenge, and neither the challenge nor the token leaves here.
func ReceiptTime(ctx context.Context) (before, after, issued time.Time, err error) {
	return receiptTime(ctx, launcherTokens.mint, receiptTimeVerifier.Verify)
}

func receiptTime(ctx context.Context, mint func(context.Context, []byte) ([]byte, error),
	verify func(context.Context, []byte, string) (cstoken.Claims, error)) (before, after, issued time.Time, err error) {
	var nonce [32]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return
	}
	body, err := json.Marshal(tokenRequest{
		Audience: receiptTimeAudience, TokenType: "OIDC", Nonces: []string{hex.EncodeToString(nonce[:])},
	})
	if err != nil {
		return
	}
	before = time.Now()
	token, err := mint(ctx, body)
	after = time.Now()
	if err != nil {
		return
	}
	claims, err := verify(ctx, token, receiptTimeAudience)
	if err != nil || claims.Nonce != nonce || ctx.Err() != nil {
		return before, after, time.Time{}, errors.New("attestation: receipt time unavailable")
	}
	return before, after, claims.IssuedAt, nil
}
