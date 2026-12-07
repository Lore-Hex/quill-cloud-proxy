//go:build cloud_gcp

// Package attestation: GCP Confidential Space variant.
//
// Confidential Space exposes an attestation-token issuer at the
// container-side address `http://localhost/v1/token` (a privileged Unix
// socket inside the container; not the metadata server). It returns a
// Google-signed OIDC JWT whose claims include:
//
//	image_digest         OCI digest of the workload image — analogue of PCR0
//	image_reference      "us-central1-docker.pkg.dev/.../enclave:latest" or
//	                     whatever tag/digest was set on the VM
//	image_signatures     cosign signatures attached to the image (if any)
//	submods.confidential_space.support_attributes  whether the launcher
//	                     is in a supported config
//	nonces[]             caller-supplied freshness tokens
//
// We bind the workload's TLS leaf and live TLS session into the JWT by putting
// the leaf fingerprint and RFC 9266 tls-exporter channel binding in the
// Confidential Space nonce list, alongside the device-key blob hash, optional
// receipt-key fingerprint, and caller-supplied freshness nonce. Server-derived
// commitments precede the caller-controlled slot, with one exception: a
// receipt-key request ends with the labelled receipt-key entry (see
// receiptKeyNoncePrefix), after that slot. Clients verify the JWT
// against Google's public keys, check `image_digest` matches the published
// digest, and check the live TLS cert's SHA-256 and SAME-session exporter
// appear in `nonces[]`.
// Nothing binds a relay's separate client-facing TLS session to the enclave's
// exporter value, closing G6 while keeping the leaf binding as defense in depth.
// Same binding chain as the AWS COSE document, with JWT signatures instead of
// COSE_Sign1.
//
// We hand-roll the HTTP call (no Google SDK) for the same reason as
// elsewhere — keeps the binary small and the auditable surface tight.
package attestation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

// teeserverSocket is the Unix socket the Confidential Space launcher
// exposes inside the workload container for on-demand attestation
// tokens. URL goes through `http://teeserver/...` — the host portion
// is ignored since the http.Client below uses a custom DialContext
// that always dials the Unix socket.
//
// Earlier draft used `http://localhost/v1/token` which gave a connect
// refused because there's nothing on TCP localhost:80; CSP exposes the
// launcher API only via this Unix socket.
const teeserverSocketPath = "/run/container_launcher/teeserver.sock"
const attestationTokenURL = "http://teeserver/v1/token" // #nosec G101 -- URL, not a secret.
// Kind names the receipt wire format of documents minted by this backend.
const Kind = "gcp-cs-jwt"

// receiptKeyNoncePrefix labels the Confidential Space eat_nonce entry that
// carries the gateway's own receipt-key commitment ("rkv1" + lowercase hex(C)).
// On GCP both receipt-key tokens and live GET /attestation?nonce=... tokens
// share the same "quill-cloud" audience and eat_nonce list, so plain hex
// membership cannot distinguish a gateway-placed receipt key from a caller's
// nonce. Every other entry buildTokenRequest produces — including the caller
// nonce, which is hex-encoded here — consists solely of lowercase hex digits
// ([0-9a-f]), and 'r', 'k', and 'v' are not hex digits, so no caller-supplied
// value can ever equal or begin with this prefix.
const receiptKeyNoncePrefix = "rkv1"

var requestToken = requestTokenFromLauncher
var launcherTokens = newTokenQueue(4, launcherQueueWait, 30*time.Second)

// launcherQueueWait bounds how long a caller waits for the launcher while
// another token is being minted. Google's issuer occasionally takes 8 to 15 s
// in some regions; with a 5 s wait, every caller queued behind one such mint
// answered 503 even though that mint succeeded. 15 s lets a waiter ride out
// most of that tail. It is a best-effort improvement, not a guarantee: the
// caller's own mint still follows, and consecutive slow mints can exhaust it.
// Callers bound their total time with their own deadline, which both the wait
// and the mint honor (public /attestation: attestationResponseBudget).
const launcherQueueWait = 15 * time.Second

// The launcher serializes issuance and can finish after a caller times out.
// Bound both waiting callers and queue time; never retry or share nonce-bound tokens.
type tokenQueue struct {
	admitted    chan struct{}
	active      chan struct{}
	waitTimeout time.Duration
	mintTimeout time.Duration
}

func newTokenQueue(waiters int, waitTimeout, mintTimeout time.Duration) *tokenQueue {
	return &tokenQueue{make(chan struct{}, waiters+1), make(chan struct{}, 1), waitTimeout, mintTimeout}
}

func (q *tokenQueue) mint(ctx context.Context, body []byte) ([]byte, error) {
	started := time.Now()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case q.admitted <- struct{}{}:
		defer func() { <-q.admitted }()
	default:
		log.Printf("attestation.gcp_issuer outcome=queue_full")
		return nil, fmt.Errorf("%w: queue full", ErrIssuerUnavailable)
	}
	waitCtx, cancelWait := context.WithTimeout(ctx, q.waitTimeout)
	defer cancelWait()
	select {
	case q.active <- struct{}{}:
		defer func() { <-q.active }()
	case <-waitCtx.Done():
		log.Printf("attestation.gcp_issuer outcome=queue_timeout queue_ms=%d", time.Since(started).Milliseconds())
		return nil, errors.Join(ErrIssuerUnavailable, waitCtx.Err())
	}
	// Cancellation and an available slot can become ready simultaneously.
	// Parent Done can close before cancellation propagates to waitCtx.
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	if err := waitCtx.Err(); err != nil {
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	cancelWait()
	queueMS := time.Since(started).Milliseconds()
	mintCtx, cancelMint := context.WithTimeout(ctx, q.mintTimeout)
	defer cancelMint()
	if err := mintCtx.Err(); err != nil {
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	issuerStarted := time.Now()
	token, err := requestToken(mintCtx, body)
	if err == nil {
		err = mintCtx.Err()
	}
	if err != nil {
		outcome := "issuer_error"
		if errors.Is(err, context.DeadlineExceeded) {
			outcome = "issuer_timeout"
		}
		if errors.Is(err, context.Canceled) {
			outcome = "canceled"
		}
		log.Printf("attestation.gcp_issuer outcome=%s queue_ms=%d issuer_ms=%d", outcome, queueMS, time.Since(issuerStarted).Milliseconds())
		return nil, errors.Join(ErrIssuerUnavailable, err)
	}
	log.Printf("attestation.gcp_issuer outcome=ok queue_ms=%d issuer_ms=%d", queueMS, time.Since(issuerStarted).Milliseconds())
	return token, nil
}

// Get returns the raw JWT bytes for the cmd/enclave handler to forward
// as Content-Type: application/jwt. Signature matches the AWS variant
// so cmd/enclave/main.go can call it under either build tag.
//
// nonce is optional client freshness. deviceBlob is hashed in to prove
// the device-key list bound at boot (parallels AWS UserData[:32]).
func Get(leafDER []byte, deviceBlob []byte, nonce []byte, channelBinding []byte, receiptKeyFP []byte) ([]byte, error) {
	return GetContext(context.Background(), leafDER, deviceBlob, nonce, channelBinding, receiptKeyFP)
}

func GetContext(ctx context.Context, leafDER, deviceBlob, nonce, channelBinding, receiptKeyFP []byte) ([]byte, error) {
	reqBody, err := buildTokenRequest(leafDER, deviceBlob, nonce, channelBinding, receiptKeyFP)
	if err != nil {
		return nil, err
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("attestation/gcp: marshal: %w", err)
	}
	return launcherTokens.mint(ctx, body)
}

// MintOIDCToken asks the Confidential Space launcher for a fresh attestation
// token suitable for workload-identity federation. The WIP provider, not this
// client, enforces the production-image and image-digest policy.
func MintOIDCToken(ctx context.Context, audience string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(audience) == "" {
		return nil, fmt.Errorf("attestation/gcp: audience is required")
	}
	body, err := json.Marshal(tokenRequest{Audience: audience, TokenType: "OIDC"})
	if err != nil {
		return nil, fmt.Errorf("attestation/gcp: marshal workload identity token: %w", err)
	}
	return launcherTokens.mint(ctx, body)
}

func buildTokenRequest(leafDER []byte, deviceBlob []byte, nonce []byte, channelBinding []byte, receiptKeyFP []byte) (tokenRequest, error) {
	if receiptKeyFP != nil && len(receiptKeyFP) != sha256.Size {
		return tokenRequest{}, fmt.Errorf("attestation/gcp: receipt key fingerprint must be %d bytes", sha256.Size)
	}
	leafFP := sha256.Sum256(leafDER)
	deviceHash := sha256.Sum256(deviceBlob)

	reqBody := tokenRequest{
		Audience:  "quill-cloud",
		TokenType: "OIDC",
		Nonces: []string{
			hex.EncodeToString(leafFP[:]),
			hex.EncodeToString(deviceHash[:]),
		},
	}
	if len(channelBinding) > 0 {
		reqBody.Nonces = append(reqBody.Nonces, hex.EncodeToString(channelBinding))
	}
	var receiptKeyHex string
	if receiptKeyFP != nil {
		receiptKeyHex = hex.EncodeToString(receiptKeyFP)
		reqBody.Nonces = append(reqBody.Nonces, receiptKeyHex)
	}
	if len(nonce) > 0 {
		reqBody.Nonces = append(reqBody.Nonces, hex.EncodeToString(nonce))
	}
	if receiptKeyFP != nil {
		reqBody.Nonces = append(reqBody.Nonces, receiptKeyNoncePrefix+receiptKeyHex)
	}
	return reqBody, nil
}

var launcherHTTP = &http.Client{
	Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", teeserverSocketPath)
		},
		MaxConnsPerHost: 1,
		MaxIdleConns:    1,
		IdleConnTimeout: 90 * time.Second,
	},
	CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
}

const maxTokenBytes = 64 << 10

func requestTokenFromLauncher(ctx context.Context, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", attestationTokenURL, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := launcherHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("attestation/gcp: token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("attestation/gcp: token http %d", resp.StatusCode)
	}
	jwt, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenBytes+1))
	if err != nil {
		return nil, err
	}
	if len(jwt) == 0 || len(jwt) > maxTokenBytes {
		return nil, errors.New("attestation/gcp: invalid token size")
	}
	return jwt, nil
}

// tokenRequest is the body shape the CSP attestation server accepts.
// (Documented in https://cloud.google.com/confidential-computing/
//
//	confidential-space/docs/connect-external-resources#attestation-tokens.)
type tokenRequest struct {
	Audience  string   `json:"audience"`
	TokenType string   `json:"token_type"`       // "OIDC" | "PKI" | "AWS_PRINCIPALTAGS" | "AZURE_TOKEN_EXCHANGE"
	Nonces    []string `json:"nonces,omitempty"` // lowercase hex, except the last entry of a receipt-key request ("rkv1" + hex); we pack TLS-fp and device-blob-hash here
}
