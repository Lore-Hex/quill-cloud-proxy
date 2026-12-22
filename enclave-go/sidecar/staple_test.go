package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verifier/attestation"
	tinfoildoc "github.com/tinfoilsh/tinfoil-go/verify/document"
)

func gzipForStapleTest(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestVerifyStapleRejectsMissingChangedOrMismatchedEvidence(t *testing.T) {
	const doc = `{"evidence":{"attested_body":"absent-proof"}}`
	hash := sha256.Sum256([]byte(doc))
	digest := base64.RawURLEncoding.EncodeToString(hash[:])
	body := base64.RawURLEncoding.EncodeToString([]byte(doc))
	for _, tc := range []struct{ policy, hash, body string }{
		{"", digest, body}, {chutesVerificationPolicy, "", body}, {chutesVerificationPolicy, digest, body + "A"},
		{chutesVerificationPolicy, digest, body}, {legacyTinfoilV2VerificationPolicy, digest, body},
		{tinfoilV3VerificationPolicy, digest, body},
		{chutesVerificationPolicy, digest, strings.Repeat("A", 2<<20)},
	} {
		if verifyStaple(context.Background(), tc.policy, tc.hash, strings.NewReader(tc.body)) == nil {
			t.Fatal("invalid staple verified")
		}
	}
}

func TestVerifyStapleLegacyV2ReportValidation(t *testing.T) {
	t.Parallel()

	tlsFP := strings.Repeat("ab", 32)
	validGz := gzipForStapleTest(t, make([]byte, sevSnpReportSize))
	validBody := base64.StdEncoding.EncodeToString(validGz)
	if err := validateLegacyTinfoilV2ReportBody(validBody); err != nil {
		t.Fatalf("validateLegacyTinfoilV2ReportBody(valid) error = %v", err)
	}

	trailingGarbage := append(append([]byte(nil), validGz...), []byte("trailing")...)
	secondEmptyMember := append(append([]byte(nil), validGz...), gzipForStapleTest(t, nil)...)

	badBodies := []struct {
		name string
		body string
	}{
		{"empty_body", ""},
		{"trailing_newline_non_canonical_b64", validBody + "\n"},
		{"embedded_newline_non_canonical_b64", validBody[:4] + "\n" + validBody[4:]},
		{"unpadded_b64", strings.TrimRight(validBody, "=")},
		{"nonzero_pad_bits_b64", "AR=="},
		{"not_gzip", base64.StdEncoding.EncodeToString([]byte("not-gzip"))},
		{"truncated_144_bytes", base64.StdEncoding.EncodeToString(gzipForStapleTest(t, make([]byte, 144)))},
		{"truncated_1183_bytes", base64.StdEncoding.EncodeToString(gzipForStapleTest(t, make([]byte, sevSnpReportSize-1)))},
		{"oversized_1185_bytes", base64.StdEncoding.EncodeToString(gzipForStapleTest(t, make([]byte, sevSnpReportSize+1)))},
		{"oversized_65536_bytes", base64.StdEncoding.EncodeToString(gzipForStapleTest(t, make([]byte, 1<<16)))},
		{"oversized_65537_bytes", base64.StdEncoding.EncodeToString(gzipForStapleTest(t, make([]byte, (1<<16)+1)))},
		{"trailing_bytes_after_gzip", base64.StdEncoding.EncodeToString(trailingGarbage)},
		{"concatenated_empty_gzip_member", base64.StdEncoding.EncodeToString(secondEmptyMember)},
	}

	for _, tc := range badBodies {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"report": map[string]any{
					"format": string(attestation.SevGuestV2),
					"body":   tc.body,
				},
				"release":         json.RawMessage(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`),
				"digest":          strings.Repeat("cd", 32),
				"tls_spki_sha256": tlsFP,
			})
			if err != nil {
				t.Fatal(err)
			}
			h := sha256.Sum256(raw)
			digest := base64.RawURLEncoding.EncodeToString(h[:])
			encoded := base64.RawURLEncoding.EncodeToString(raw)
			err = verifyStaple(context.Background(), legacyTinfoilV2VerificationPolicy, digest, strings.NewReader(encoded))
			if err == nil || !strings.Contains(err.Error(), "invalid Tinfoil SNP staple") {
				t.Fatalf("%s: verifyStaple() err = %v, want invalid Tinfoil SNP staple", tc.name, err)
			}
		})
	}
}

func TestVerifyStapleV3(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.December, 21, 19, 0, 0, 0, time.UTC)
	stapledAt := now.Add(-48 * time.Hour)
	nonce := bytes.Repeat([]byte{0x77}, tinfoildoc.NonceSize)
	tlsFP := strings.Repeat("ab", 32)
	codeDigest := strings.Repeat("cd", 32)
	docBytes := buildSidecarTestV3Doc(t, nonce, tlsFP, strings.Repeat("ef", 32))

	makeStapleJSON := func(ev tinfoilV3Evidence) []byte {
		t.Helper()
		b, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	goodEv := tinfoilV3Evidence{
		Format:     tinfoildoc.AttestationV3Format,
		Document:   base64.StdEncoding.EncodeToString(docBytes),
		Nonce:      hex.EncodeToString(nonce),
		Digest:     codeDigest,
		TLSKey:     tlsFP,
		VerifiedAt: stapledAt,
	}

	t.Run("valid_staple_uses_stapled_verified_at", func(t *testing.T) {
		var gotTime time.Time
		err := verifyTinfoilV3Staple(
			makeStapleJSON(goodEv),
			defaultCodeRepo,
			now,
			func(gotDoc, gotNonce []byte, gotRepo string, appraisalTime time.Time) (*tinfoilV3VerifiedResult, error) {
				if !bytes.Equal(gotDoc, docBytes) || !bytes.Equal(gotNonce, nonce) || gotRepo != defaultCodeRepo {
					t.Fatalf("unexpected verify inputs")
				}
				gotTime = appraisalTime
				return &tinfoilV3VerifiedResult{
					FP:                 tlsFP,
					CodeDigest:         codeDigest,
					FreshnessExpiresAt: stapledAt.Add(7 * 24 * time.Hour),
				}, nil
			},
		)
		if err != nil {
			t.Fatalf("verifyTinfoilV3Staple() error = %v", err)
		}
		if !gotTime.Equal(stapledAt) {
			t.Fatalf("appraisalTime = %s, want stapled verified_at %s", gotTime, stapledAt)
		}
	})

	t.Run("accepts_verified_at_equal_to_now_and_far_historical", func(t *testing.T) {
		atNowEv := goodEv
		atNowEv.VerifiedAt = now
		for _, tc := range []struct {
			name      string
			ev        tinfoilV3Evidence
			checkTime time.Time
		}{
			{"equal_to_now", atNowEv, now},
			{"historical_one_year_later", goodEv, stapledAt.Add(365 * 24 * time.Hour)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var gotTime time.Time
				err := verifyTinfoilV3Staple(
					makeStapleJSON(tc.ev),
					defaultCodeRepo,
					tc.checkTime,
					func(_, _ []byte, _ string, appraisalTime time.Time) (*tinfoilV3VerifiedResult, error) {
						gotTime = appraisalTime
						return &tinfoilV3VerifiedResult{
							FP:                 tlsFP,
							CodeDigest:         codeDigest,
							FreshnessExpiresAt: tc.ev.VerifiedAt.Add(7 * 24 * time.Hour),
						}, nil
					},
				)
				if err != nil {
					t.Fatalf("%s: verifyTinfoilV3Staple() error = %v", tc.name, err)
				}
				if !gotTime.Equal(tc.ev.VerifiedAt) {
					t.Fatalf("%s: appraisalTime = %s, want %s", tc.name, gotTime, tc.ev.VerifiedAt)
				}
			})
		}
	})

	t.Run("rejects_future_verified_at", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			offset time.Duration
		}{
			{"one_second_future", time.Second},
			{"one_hour_future", time.Hour},
		} {
			t.Run(tc.name, func(t *testing.T) {
				futureEv := goodEv
				futureEv.VerifiedAt = now.Add(tc.offset)
				err := verifyTinfoilV3Staple(
					makeStapleJSON(futureEv),
					defaultCodeRepo,
					now,
					func(_, _ []byte, _ string, _ time.Time) (*tinfoilV3VerifiedResult, error) {
						t.Fatal("verifyV3 should not be invoked when verified_at is in the future")
						return nil, nil
					},
				)
				if err == nil || !strings.Contains(err.Error(), "future") {
					t.Fatalf("%s: verifyTinfoilV3Staple() err = %v, want future timestamp rejection", tc.name, err)
				}
			})
		}
	})

	t.Run("rejects_missing_or_zero_verified_at", func(t *testing.T) {
		zeroEv := goodEv
		zeroEv.VerifiedAt = time.Time{}
		missingField := []byte(`{"format":"` + goodEv.Format + `","document":"` + goodEv.Document + `","nonce":"` + goodEv.Nonce + `","digest":"` + goodEv.Digest + `","tls_spki_sha256":"` + goodEv.TLSKey + `"}`)
		for _, tc := range []struct {
			name string
			raw  []byte
		}{
			{"omitted_verified_at", missingField},
			{"zero_verified_at", makeStapleJSON(zeroEv)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := verifyTinfoilV3Staple(
					tc.raw,
					defaultCodeRepo,
					now,
					func(_, _ []byte, _ string, _ time.Time) (*tinfoilV3VerifiedResult, error) {
						t.Fatal("verifyV3 should not be invoked when verified_at is missing")
						return nil, nil
					},
				)
				if err == nil {
					t.Fatalf("%s: expected rejection for missing verified_at", tc.name)
				}
			})
		}
	})

	t.Run("rejects_mismatched_tls_key_digest_expired_or_verify_err", func(t *testing.T) {
		b := makeStapleJSON(goodEv)
		for _, tc := range []struct {
			name string
			res  *tinfoilV3VerifiedResult
			err  error
		}{
			{"tls_key_mismatch", &tinfoilV3VerifiedResult{FP: strings.Repeat("00", 32), CodeDigest: codeDigest, FreshnessExpiresAt: stapledAt.Add(time.Hour)}, nil},
			{"digest_mismatch", &tinfoilV3VerifiedResult{FP: tlsFP, CodeDigest: strings.Repeat("00", 32), FreshnessExpiresAt: stapledAt.Add(time.Hour)}, nil},
			{"freshness_expired", &tinfoilV3VerifiedResult{FP: tlsFP, CodeDigest: codeDigest, FreshnessExpiresAt: stapledAt}, nil},
			{"verify_error", nil, errors.New("invalid signature")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := verifyTinfoilV3Staple(b, defaultCodeRepo, now, func([]byte, []byte, string, time.Time) (*tinfoilV3VerifiedResult, error) {
					return tc.res, tc.err
				})
				if err == nil {
					t.Fatalf("%s: expected error", tc.name)
				}
			})
		}
	})

	t.Run("rejects_malformed_staple_fields", func(t *testing.T) {
		ts := stapledAt.Format(time.RFC3339Nano)
		badCases := [][]byte{
			[]byte(`{"format":"` + tinfoildoc.AttestationV3Format + `","document":"` + goodEv.Document + `","nonce":"` + goodEv.Nonce + `","digest":"` + goodEv.Digest + `","tls_spki_sha256":"` + goodEv.TLSKey + `","verified_at":"` + ts + `","extra":1}`),
			[]byte(`{"format":"` + tinfoildoc.AttestationV3Format + `","format":"` + tinfoildoc.AttestationV3Format + `","document":"` + goodEv.Document + `","nonce":"` + goodEv.Nonce + `","digest":"` + goodEv.Digest + `","tls_spki_sha256":"` + goodEv.TLSKey + `","verified_at":"` + ts + `"}`),
			makeStapleJSON(tinfoilV3Evidence{Format: "https://tinfoil.sh/predicate/sev-snp-guest/v2", Document: goodEv.Document, Nonce: goodEv.Nonce, Digest: goodEv.Digest, TLSKey: goodEv.TLSKey, VerifiedAt: stapledAt}),
			makeStapleJSON(tinfoilV3Evidence{Format: goodEv.Format, Document: goodEv.Document + "\n", Nonce: goodEv.Nonce, Digest: goodEv.Digest, TLSKey: goodEv.TLSKey, VerifiedAt: stapledAt}),
			makeStapleJSON(tinfoilV3Evidence{Format: goodEv.Format, Document: goodEv.Document, Nonce: "abcd", Digest: goodEv.Digest, TLSKey: goodEv.TLSKey, VerifiedAt: stapledAt}),
			makeStapleJSON(tinfoilV3Evidence{Format: goodEv.Format, Document: goodEv.Document, Nonce: goodEv.Nonce, Digest: goodEv.Digest, TLSKey: strings.ToUpper(goodEv.TLSKey), VerifiedAt: stapledAt}),
			makeStapleJSON(tinfoilV3Evidence{Format: goodEv.Format, Document: goodEv.Document, Nonce: goodEv.Nonce, Digest: "", TLSKey: goodEv.TLSKey, VerifiedAt: stapledAt}),
		}
		for i, raw := range badCases {
			err := verifyTinfoilV3Staple(raw, defaultCodeRepo, now, func([]byte, []byte, string, time.Time) (*tinfoilV3VerifiedResult, error) {
				t.Fatalf("case %d: verifyV3 should not be invoked for malformed staple", i)
				return nil, nil
			})
			if err == nil {
				t.Fatalf("case %d: expected rejection", i)
			}
		}
	})

	t.Run("end_to_end_verifyStaple_runs_real_verifier_offline", func(t *testing.T) {
		raw := makeStapleJSON(goodEv)
		h := sha256.Sum256(raw)
		digest := base64.RawURLEncoding.EncodeToString(h[:])
		encoded := base64.RawURLEncoding.EncodeToString(raw)
		// Synthetic document has no real Sigstore/AMD collateral, so real VerifyV3At must reject it offline.
		err := verifyStaple(context.Background(), tinfoilV3VerificationPolicy, digest, strings.NewReader(encoded))
		if err == nil {
			t.Fatal("verifyStaple() unexpectedly accepted synthetic unendorsed V3 document")
		}
	})
}

func TestVerifyStapleV3RealOfflineFixture(t *testing.T) {
	t.Parallel()

	docBytes, err := os.ReadFile(filepath.Join(capturedV3FixturePath))
	if err != nil {
		t.Fatalf("read captured V3 fixture: %v", err)
	}
	nonce, err := hex.DecodeString(capturedV3FixtureNonceHex)
	if err != nil {
		t.Fatalf("decode fixture nonce: %v", err)
	}

	// Verify offline with the real VerifyV3At verifier at capture time to obtain
	// the verified payload and exact staple JSON bytes produced by the sidecar.
	verified, err := runVerifyWith(
		context.Background(),
		defaultEnclaveHost,
		defaultCodeRepo,
		10*time.Minute,
		func() ([]byte, error) { return nonce, nil },
		func(context.Context, string, []byte) ([]byte, error) { return docBytes, nil },
		verifyTinfoilV3Doc,
		func() time.Time { return capturedV3FixtureTime },
	)
	if err != nil {
		t.Fatalf("runVerifyWith(real fixture) error = %v", err)
	}

	h := sha256.Sum256(verified.Evidence)
	digest := base64.RawURLEncoding.EncodeToString(h[:])
	encoded := base64.RawURLEncoding.EncodeToString(verified.Evidence)

	// Positive offline acceptance test through the real verifyStaple -> VerifyV3At chain.
	if err := verifyStaple(context.Background(), tinfoilV3VerificationPolicy, digest, strings.NewReader(encoded)); err != nil {
		t.Fatalf("verifyStaple(real offline V3 fixture) error = %v", err)
	}

	// Historical verification continues to succeed far after the capture time.
	if err := verifyTinfoilV3Staple(verified.Evidence, defaultCodeRepo, capturedV3FixtureTime.Add(365*24*time.Hour), verifyTinfoilV3Doc); err != nil {
		t.Fatalf("verifyTinfoilV3Staple(historical 1y later) error = %v", err)
	}

	// Future verified_at must be rejected even when collateral is still valid at
	// that future timestamp.
	var futureEv tinfoilV3Evidence
	if err := json.Unmarshal(verified.Evidence, &futureEv); err != nil {
		t.Fatalf("unmarshal evidence: %v", err)
	}
	futureTime := capturedV3FixtureTime.Add(time.Hour)
	if _, err := verifyTinfoilV3Doc(docBytes, nonce, defaultCodeRepo, futureTime); err != nil {
		t.Fatalf("expected collateral to still be valid at %s: %v", futureTime, err)
	}
	futureEv.VerifiedAt = futureTime
	futureRaw, err := json.Marshal(futureEv)
	if err != nil {
		t.Fatalf("marshal future evidence: %v", err)
	}
	if err := verifyTinfoilV3Staple(futureRaw, defaultCodeRepo, capturedV3FixtureTime, verifyTinfoilV3Doc); err == nil || !strings.Contains(err.Error(), "future") {
		t.Fatalf("verifyTinfoilV3Staple(future verified_at) err = %v, want future timestamp rejection", err)
	}
	// Also test through verifyStaple with a timestamp strictly ahead of wall-clock now.
	futureEv.VerifiedAt = time.Now().UTC().Add(time.Hour)
	futureWallRaw, err := json.Marshal(futureEv)
	if err != nil {
		t.Fatalf("marshal wall-future evidence: %v", err)
	}
	futureWallHash := sha256.Sum256(futureWallRaw)
	if err := verifyStaple(
		context.Background(),
		tinfoilV3VerificationPolicy,
		base64.RawURLEncoding.EncodeToString(futureWallHash[:]),
		strings.NewReader(base64.RawURLEncoding.EncodeToString(futureWallRaw)),
	); err == nil || !strings.Contains(err.Error(), "future") {
		t.Fatalf("verifyStaple(wall-future verified_at) err = %v, want future timestamp rejection", err)
	}

	// Mutating the nonce in the real fixture must cause the real verifier to reject offline.
	var mutated tinfoilV3Evidence
	if err := json.Unmarshal(verified.Evidence, &mutated); err != nil {
		t.Fatalf("unmarshal evidence: %v", err)
	}
	badNonce := append([]byte(nil), nonce...)
	badNonce[0] ^= 0xff
	mutated.Nonce = hex.EncodeToString(badNonce)
	badRaw, err := json.Marshal(mutated)
	if err != nil {
		t.Fatalf("marshal mutated evidence: %v", err)
	}
	badHash := sha256.Sum256(badRaw)
	if err := verifyStaple(
		context.Background(),
		tinfoilV3VerificationPolicy,
		base64.RawURLEncoding.EncodeToString(badHash[:]),
		strings.NewReader(base64.RawURLEncoding.EncodeToString(badRaw)),
	); err == nil {
		t.Fatal("verifyStaple() unexpectedly accepted real fixture with mutated nonce")
	}

	// Advancing VerifiedAt past the 7-day freshness bound must also reject offline
	// even when appraisalTime is in the past relative to now.
	var stale tinfoilV3Evidence
	if err := json.Unmarshal(verified.Evidence, &stale); err != nil {
		t.Fatalf("unmarshal evidence: %v", err)
	}
	stale.VerifiedAt = capturedV3FixtureTime.Add(30 * 24 * time.Hour)
	staleRaw, err := json.Marshal(stale)
	if err != nil {
		t.Fatalf("marshal stale evidence: %v", err)
	}
	if err := verifyTinfoilV3Staple(staleRaw, defaultCodeRepo, capturedV3FixtureTime.Add(31*24*time.Hour), verifyTinfoilV3Doc); err == nil || strings.Contains(err.Error(), "future") {
		t.Fatalf("verifyTinfoilV3Staple(stale) err = %v, want freshness expiry rejection", err)
	}
	staleHash := sha256.Sum256(staleRaw)
	if err := verifyStaple(
		context.Background(),
		tinfoilV3VerificationPolicy,
		base64.RawURLEncoding.EncodeToString(staleHash[:]),
		strings.NewReader(base64.RawURLEncoding.EncodeToString(staleRaw)),
	); err == nil {
		t.Fatal("verifyStaple() unexpectedly accepted real fixture past freshness expiry")
	}
}
