package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/tinfoilsh/tinfoil-go/verifier/attestation"
	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

// policy and expected must come from a separately authenticated gateway receipt.
func verifyStaple(ctx context.Context, policy, expected string, input io.Reader) error {
	const max = 1 << 20
	limit := int64(base64.RawURLEncoding.EncodedLen(max) + 1) // optional final newline
	encoded, err := io.ReadAll(io.LimitReader(input, limit+1))
	if err != nil || int64(len(encoded)) > limit {
		return errors.New("oversized or unreadable upstream staple")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimSuffix(string(encoded), "\n"))
	h := sha256.Sum256(b)
	if err != nil || len(b) == 0 || len(b) > max || base64.RawURLEncoding.EncodeToString(h[:]) != expected {
		return errors.New("upstream staple digest mismatch")
	}
	switch policy {
	case chutesVerificationPolicy:
		var envelope chutesVerificationRequest
		if err := json.Unmarshal(b, &envelope); err != nil {
			return err
		}
		v, err := newChutesVerifier()
		if err != nil {
			return err
		}
		_, err = v.verify(ctx, &envelope)
		return err
	case "tinfoil-snp-dual-source-v1":
		var t struct {
			Report  *attestation.Document `json:"report"`
			Release json.RawMessage       `json:"release"`
			Digest  string                `json:"digest"`
			Key     string                `json:"tls_spki_sha256"`
		}
		if err := json.Unmarshal(b, &t); err != nil {
			return err
		}
		spki, err := hex.DecodeString(t.Key)
		if err != nil || len(spki) != sha256.Size || t.Report == nil || t.Report.Format != attestation.SevGuestV2 || len(t.Release) == 0 {
			return errors.New("invalid Tinfoil SNP staple")
		}
		client, err := sigstore.NewClient()
		if err != nil {
			return err
		}
		measurement, err := client.VerifyAttestation(t.Release, defaultCodeRepo, t.Digest)
		if err != nil {
			return err
		}
		report, err := t.Report.Verify()
		if err != nil {
			return err
		}
		if report.TLSPublicKeyFP != t.Key {
			return errors.New("attested Tinfoil TLS key differs from the receipt-bound key")
		}
		return measurement.Equals(report.Measurement)
	default:
		return errors.New("unsupported upstream staple policy")
	}
}
