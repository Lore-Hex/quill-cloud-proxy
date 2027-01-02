//go:build cloud_gcp && llm_multi && !cloud_aws && !cloud_azure

package attestation

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"slices"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
)

const receiptTimeAudience = "trustedrouter-phala-receipt-time-v1"

var errReceiptTime = errors.New("attestation: receipt time unavailable")

// ReceiptTime brackets Google's whole-second iat with local monotonic readings.
// Use the ordinary queue, never the reserved custody lane. No request data
// enters the challenge, and neither the challenge nor the token leaves here.
func ReceiptTime(ctx context.Context) (before, after, issued time.Time, err error) {
	return receiptTime(ctx, launcherTokens.mint, receiptTimeKeys)
}

func receiptTime(ctx context.Context, mint func(context.Context, []byte) ([]byte, error),
	keys func(context.Context) ([]byte, error)) (before, after, issued time.Time, err error) {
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
	jwks, err := keys(ctx)
	if err != nil || ctx.Err() != nil {
		return before, after, time.Time{}, errReceiptTime
	}
	issued, err = verifyReceiptTime(token, jwks, hex.EncodeToString(nonce[:]), after)
	return before, after, issued, err
}

// Fixed jwks_uri of https://confidentialcomputing.googleapis.com/.well-known/openid-configuration.
// No token-selected URLs, redirects, proxies, ambient credentials or request body.
func receiptTimeKeys(ctx context.Context) ([]byte, error) {
	const url = "https://www.googleapis.com/service_accounts/v1/metadata/jwk/signer@confidentialspace-sign.iam.gserviceaccount.com"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, errReceiptTime
	}
	resp, err := receiptTimeTransport().RoundTrip(req)
	if err != nil {
		return nil, errReceiptTime
	}
	defer resp.Body.Close()
	const limit = 256 << 10
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(b) > limit {
		return nil, errReceiptTime
	}
	return b, nil
}

// receiptTimeTransport ends a handshake that goes on after its request. Go has no limit of
// its own for that, and the clock waits five seconds for a whole reading.
func receiptTimeTransport() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10}
}

// This token is a time witness only. It cannot authorize a workload, release
// keys or stand in for the separate provider attestation and receipt.
func verifyReceiptTime(token, jwks []byte, challenge string, now time.Time) (time.Time, error) {
	if len(token) == 0 || len(token) > 64<<10 || bytes.ContainsAny(token, "{ \t\n\r") {
		return time.Time{}, errReceiptTime
	}
	jws, err := receipt.ParseJWS(token)
	var header map[string]any
	if err != nil || decide.CheckNoDuplicateKeys(jws.ProtectedJSON) != nil ||
		json.Unmarshal(jws.ProtectedJSON, &header) != nil || header["alg"] != "RS256" {
		return time.Time{}, errReceiptTime
	}
	for field := range header {
		if field != "alg" && field != "kid" && field != "typ" {
			return time.Time{}, errReceiptTime
		}
	}
	kid, _ := header["kid"].(string)
	key := receiptTimeKey(jwks, kid)
	hash := sha256.Sum256(jws.SigningInput)
	if key == nil || rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], jws.Signature) != nil {
		return time.Time{}, errReceiptTime
	}
	var c struct {
		Iss, Aud, Swname, Dbgstat, Hwmodel string
		Iat, Nbf, Exp                      int64
		Nonce                              any      `json:"eat_nonce"`
		Accounts                           []string `json:"google_service_accounts"`
		Submods                            struct {
			GCE struct {
				Project string `json:"project_number"`
			}
			Space struct {
				Support []string `json:"support_attributes"`
			} `json:"confidential_space"`
		}
	}
	if decide.CheckNoDuplicateKeys(jws.PayloadJSON) != nil || json.Unmarshal(jws.PayloadJSON, &c) != nil ||
		c.Iss != "https://confidentialcomputing.googleapis.com" || c.Aud != receiptTimeAudience ||
		!matchesReceiptTimeNonce(c.Nonce, challenge) || c.Iat <= 0 || c.Nbf > c.Iat ||
		c.Exp <= c.Iat || c.Exp <= now.Unix() || c.Swname != "CONFIDENTIAL_SPACE" ||
		c.Dbgstat != "disabled-since-boot" || c.Hwmodel != "GCP_INTEL_TDX" ||
		c.Submods.GCE.Project != "44325983244" || !slices.Contains(c.Submods.Space.Support, "STABLE") ||
		!slices.Contains(c.Accounts, "quill-workload@quill-cloud-proxy.iam.gserviceaccount.com") {
		return time.Time{}, errReceiptTime
	}
	return time.Unix(c.Iat, 0), nil
}

// Confidential Space can encode one challenge as a scalar or a singleton
// array. Only a sole, direct string can bind this time sample to our mint.
func matchesReceiptTimeNonce(claim any, challenge string) bool {
	if values, ok := claim.([]any); ok {
		if len(values) != 1 {
			return false
		}
		claim = values[0]
	}
	value, ok := claim.(string)
	return ok && len(challenge) == 64 && value == challenge
}

func receiptTimeKey(jwks []byte, kid string) *rsa.PublicKey {
	var doc struct {
		Keys []struct{ Kid, Kty, Alg, Use, N, E string }
	}
	if kid == "" || decide.CheckNoDuplicateKeys(jwks) != nil || json.Unmarshal(jwks, &doc) != nil {
		return nil
	}
	var key *rsa.PublicKey
	for _, k := range doc.Keys {
		if k.Kid != kid {
			continue
		}
		if key != nil || k.Alg != "RS256" || k.Use != "sig" || k.Kty != "RSA" || k.E != "AQAB" || len(k.N) > 1366 {
			return nil
		}
		n, err := base64.RawURLEncoding.Strict().DecodeString(k.N)
		mod := new(big.Int).SetBytes(n)
		if err != nil || mod.BitLen() < 2048 || mod.BitLen() > 8192 {
			return nil
		}
		key = &rsa.PublicKey{N: mod, E: 65537}
	}
	return key
}
