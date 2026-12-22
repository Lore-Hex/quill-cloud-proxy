package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verifier/attestation"
	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
	tinfoildoc "github.com/tinfoilsh/tinfoil-go/verify/document"
)

const legacyTinfoilV2VerificationPolicy = "tinfoil-snp-dual-source-v1"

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
	case legacyTinfoilV2VerificationPolicy:
		var t struct {
			Report  *attestation.Document `json:"report"`
			Release json.RawMessage       `json:"release"`
			Digest  string                `json:"digest"`
			Key     string                `json:"tls_spki_sha256"`
		}
		if err := json.Unmarshal(b, &t); err != nil {
			return err
		}
		spki, err := decodeStrictLowerHex(t.Key, sha256.Size)
		if err != nil || len(spki) != sha256.Size || t.Report == nil || t.Report.Format != attestation.SevGuestV2 || len(t.Release) == 0 {
			return errors.New("invalid Tinfoil SNP staple")
		}
		if err := validateLegacyTinfoilV2ReportBody(t.Report.Body); err != nil {
			return err
		}
		// Legacy V2 staple verification is not strictly offline: sigstore.NewClient
		// and Report.Verify may fetch Sigstore trust material and AMD VCEK certs.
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
	case tinfoilV3VerificationPolicy:
		return verifyTinfoilV3Staple(b, defaultCodeRepo, time.Now().UTC(), verifyTinfoilV3Doc)
	default:
		return errors.New("unsupported upstream staple policy")
	}
}

func validateLegacyTinfoilV2ReportBody(body string) error {
	if body == "" {
		return errors.New("invalid Tinfoil SNP staple: empty report body")
	}
	gzipped, err := base64.StdEncoding.Strict().DecodeString(body)
	if err != nil || base64.StdEncoding.EncodeToString(gzipped) != body {
		return errors.New("invalid Tinfoil SNP staple: report body is not canonical base64")
	}
	br := bytes.NewReader(gzipped)
	gz, err := gzip.NewReader(br)
	if err != nil {
		return fmt.Errorf("invalid Tinfoil SNP staple: report gunzip: %w", err)
	}
	defer gz.Close()
	gz.Multistream(false)
	report, err := io.ReadAll(io.LimitReader(gz, sevSnpReportSize+1))
	if err != nil {
		return fmt.Errorf("invalid Tinfoil SNP staple: report gunzip read: %w", err)
	}
	if len(report) != sevSnpReportSize {
		return fmt.Errorf("invalid Tinfoil SNP staple: report length is %d bytes, want %d", len(report), sevSnpReportSize)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("invalid Tinfoil SNP staple: report gunzip close: %w", err)
	}
	if br.Len() != 0 {
		return fmt.Errorf("invalid Tinfoil SNP staple: trailing %d bytes after gzipped report", br.Len())
	}
	return nil
}

func verifyTinfoilV3Staple(
	b []byte,
	codeRepo string,
	now time.Time,
	verifyV3 func(docBytes, nonce []byte, codeRepo string, now time.Time) (*tinfoilV3VerifiedResult, error),
) error {
	var t tinfoilV3Evidence
	if err := jsonv2.Unmarshal(b, &t, jsonv2.RejectUnknownMembers(true)); err != nil {
		return err
	}
	if t.Format != tinfoildoc.AttestationV3Format || t.Document == "" || strings.TrimSpace(t.Digest) == "" {
		return errors.New("invalid Tinfoil V3 staple")
	}
	if t.VerifiedAt.IsZero() {
		return errors.New("invalid Tinfoil V3 staple: missing verified_at")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	appraisalTime := t.VerifiedAt.UTC()
	if appraisalTime.After(now) {
		return fmt.Errorf("invalid Tinfoil V3 staple: verified_at %s is in the future", appraisalTime.Format(time.RFC3339))
	}
	spki, err := decodeStrictLowerHex(t.TLSKey, sha256.Size)
	if err != nil || len(spki) != sha256.Size {
		return errors.New("invalid Tinfoil V3 staple TLS key")
	}
	nonceBytes, err := decodeStrictLowerHex(t.Nonce, tinfoildoc.NonceSize)
	if err != nil || len(nonceBytes) != tinfoildoc.NonceSize {
		return errors.New("invalid Tinfoil V3 staple nonce")
	}
	docBytes, err := base64.StdEncoding.Strict().DecodeString(t.Document)
	if err != nil || base64.StdEncoding.EncodeToString(docBytes) != t.Document || len(docBytes) == 0 {
		return errors.New("invalid Tinfoil V3 staple document encoding")
	}
	res, err := verifyV3(docBytes, nonceBytes, codeRepo, appraisalTime)
	if err != nil {
		return err
	}
	if res == nil {
		return errors.New("invalid Tinfoil V3 verification result")
	}
	if !res.FreshnessExpiresAt.IsZero() && !appraisalTime.Before(res.FreshnessExpiresAt) {
		return errors.New("attested Tinfoil V3 evidence freshness expired")
	}
	if res.FP != t.TLSKey {
		return errors.New("attested Tinfoil TLS key differs from the receipt-bound key")
	}
	if res.CodeDigest != t.Digest {
		return errors.New("attested Tinfoil code digest differs from the stapled digest")
	}
	return nil
}

func decodeStrictLowerHex(s string, wantBytes int) ([]byte, error) {
	if len(s) != wantBytes*2 {
		return nil, errors.New("invalid hex length")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, errors.New("not lowercase hex")
		}
	}
	return hex.DecodeString(s)
}
