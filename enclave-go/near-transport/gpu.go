package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
	near "github.com/nearai/inference-sdk/go"
)

const (
	nvidiaIssuer = "https://nras.attestation.nvidia.com"
	nvidiaAttest = nvidiaIssuer + "/v3/attest/gpu"
	nvidiaKeys   = nvidiaIssuer + "/.well-known/jwks.json"

	// A Confidential Space clock can start several seconds slow and stay there;
	// 8 to 11 seconds was measured across the fleet. The SDK allows none, so it
	// refuses every verdict NVIDIA signed "now" as issued in the future. The
	// other NVIDIA and Google token checks in this repository allow 1-2 minutes.
	clockAllowance = time.Minute
)

func gpuRefused(cause error) error {
	return &near.Error{Code: "gpu.jwt_verification_failed", Cause: cause}
}

// nvidiaVerifier is the SDK's NVIDIA check with clockAllowance added. The
// signature, algorithm, issuer, nonce, expiry and verdict are still required,
// and the caller's fresh nonce is what stops an old verdict being replayed.
func nvidiaVerifier(transport http.RoundTripper, now func() time.Time) near.NVIDIAGPUVerifier {
	client := &http.Client{Transport: transport, Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(ctx context.Context, payload string) error {
		var evidence struct{ Nonce string }
		if json.Unmarshal([]byte(payload), &evidence) != nil {
			return gpuRefused(nil)
		}
		nonce, err := hex.DecodeString(evidence.Nonce)
		if err != nil || len(nonce) != 32 {
			return gpuRefused(err)
		}
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		type answer struct {
			data []byte
			err  error
		}
		keys := make(chan answer, 1)
		go func() {
			data, err := nvidiaFetch(ctx, client, http.MethodGet, nvidiaKeys, "")
			keys <- answer{data, err}
		}()
		verdict, err := nvidiaFetch(ctx, client, http.MethodPost, nvidiaAttest, payload)
		if err != nil {
			return err
		}
		signers := <-keys
		if signers.err != nil {
			return signers.err
		}
		return verifyVerdict(verdict, signers.data, nonce, now)
	}
}

func nvidiaFetch(ctx context.Context, client *http.Client, method, url, body string) ([]byte, error) {
	const limit = 8 << 20
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader([]byte(body)))
	if err != nil {
		return nil, gpuRefused(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, &near.Error{Code: "gpu.nras_request_failed", Cause: err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(data) > limit {
		return nil, &near.Error{Code: "gpu.nras_request_failed", Cause: err}
	}
	return data, nil
}

// verifyVerdict checks NVIDIA's overall result: [["JWT", "<token>"], {...}].
func verifyVerdict(verdict, signers, nonce []byte, now func() time.Time) error {
	var parts, overall []json.RawMessage
	var label, token string
	if json.Unmarshal(verdict, &parts) != nil || len(parts) < 1 || json.Unmarshal(parts[0], &overall) != nil || len(overall) != 2 ||
		json.Unmarshal(overall[0], &label) != nil || label != "JWT" || json.Unmarshal(overall[1], &token) != nil {
		return &near.Error{Code: "gpu.nras_response_invalid"}
	}
	var claims struct {
		jwt.RegisteredClaims
		Nonce  string `json:"eat_nonce"`
		Passed *bool  `json:"x-nvidia-overall-att-result"`
	}
	// Moving the parser's clock forward admits a token dated up to
	// clockAllowance ahead. It can only shorten the accepted expiry.
	ahead := func() time.Time { return now().Add(clockAllowance) }
	_, err := jwt.ParseWithClaims(token, &claims, func(t *jwt.Token) (any, error) { return signingKey(signers, t.Header["kid"]) },
		jwt.WithValidMethods([]string{"ES384"}), jwt.WithIssuer(nvidiaIssuer), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(ahead))
	if err != nil {
		return gpuRefused(err)
	}
	if got, err := hex.DecodeString(claims.Nonce); err != nil || !bytes.Equal(got, nonce) || claims.IssuedAt == nil || claims.NotBefore == nil {
		return gpuRefused(err)
	}
	if claims.Passed == nil || !*claims.Passed {
		return &near.Error{Code: "gpu.attestation_rejected"}
	}
	return nil
}

// signingKey returns the only P-384 signing key with this ID.
func signingKey(signers []byte, id any) (*ecdsa.PublicKey, error) {
	var set struct {
		Keys []struct{ Kty, Crv, X, Y, Kid, Alg, Use string }
	}
	kid, _ := id.(string)
	if kid == "" || json.Unmarshal(signers, &set) != nil {
		return nil, gpuRefused(nil)
	}
	var found *ecdsa.PublicKey
	for _, k := range set.Keys {
		if k.Kid != kid || k.Kty != "EC" || k.Crv != "P-384" || (k.Alg != "" && k.Alg != "ES384") || (k.Use != "" && k.Use != "sig") {
			continue
		}
		x, errX := base64.RawURLEncoding.DecodeString(k.X)
		y, errY := base64.RawURLEncoding.DecodeString(k.Y)
		if errX != nil || errY != nil || len(x) != 48 || len(y) != 48 || found != nil {
			return nil, gpuRefused(nil)
		}
		found = &ecdsa.PublicKey{Curve: elliptic.P384(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		// ECDH rejects a point that is not on the curve.
		if _, err := found.ECDH(); err != nil {
			return nil, gpuRefused(err)
		}
	}
	if found == nil {
		return nil, gpuRefused(nil)
	}
	return found, nil
}
