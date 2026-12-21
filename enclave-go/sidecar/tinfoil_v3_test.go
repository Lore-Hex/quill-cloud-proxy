package main

import (
	"bytes"
	"compress/gzip"
	"context"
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

const (
	sevSnpReportDataOffset    = 0x50
	capturedV3FixturePath     = "testdata/tinfoil-v3-2026-12-21/attestation.json"
	capturedV3FixtureNonceHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	capturedV3FixtureTLSFP    = "16ed4361bb04c43d56084d0c9554578858cc3a88be2ba2554d37e9e4235cd3b1"
	capturedV3FixtureHPKE     = "6329b8ac3d4d6f03215e03847f3e388d267c40b785525b55ad4ae6550b4c3e41"
)

var capturedV3FixtureTime = time.Date(2026, time.December, 21, 20, 38, 35, 0, time.UTC)

func buildSidecarTestV3Doc(t *testing.T, nonce []byte, tlsFP, hpkeKey string) []byte {
	t.Helper()
	items := []tinfoildoc.CryptoMaterialItem{
		{
			ID:     tinfoildoc.CryptoMaterialIDTLS,
			Format: tinfoildoc.KeySPKIFPSHA256V1Format,
			Data:   tlsFP,
		},
	}
	if hpkeKey != "" {
		items = append(items, tinfoildoc.CryptoMaterialItem{
			ID:     tinfoildoc.CryptoMaterialIDHPKE,
			Format: tinfoildoc.KeyX25519HPKEV1Format,
			Data:   hpkeKey,
		})
	}
	docBytes, err := tinfoildoc.Build(tinfoildoc.BuildInput{
		Nonce:          nonce,
		CryptoMaterial: items,
		DeviceEvidence: []tinfoildoc.DeviceEvidenceItem{},
	}, func(reportData [64]byte) (string, []byte, error) {
		report := make([]byte, sevSnpReportSize)
		copy(report[sevSnpReportDataOffset:sevSnpReportDataOffset+64], reportData[:])
		return tinfoildoc.SEVSNPReportV1Format, report, nil
	})
	if err != nil {
		t.Fatalf("document.Build: %v", err)
	}
	return docBytes
}

func buildSidecarTestV2Doc(t *testing.T, tlsFPHex string) ([]byte, string) {
	t.Helper()
	fpBytes, err := hex.DecodeString(tlsFPHex)
	if err != nil {
		t.Fatalf("decode tls fp: %v", err)
	}
	report := make([]byte, sevSnpReportSize)
	copy(report[sevSnpReportDataOffset:sevSnpReportDataOffset+len(fpBytes)], fpBytes)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(report); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	body := base64.StdEncoding.EncodeToString(gzBuf.Bytes())
	raw, err := json.Marshal(attestation.Document{
		Format: attestation.SevGuestV2,
		Body:   body,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw, body
}

func TestRunVerifyV3Only(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.December, 21, 19, 0, 0, 0, time.UTC)
	fixedNonce := bytes.Repeat([]byte{0x2a}, tinfoildoc.NonceSize)
	tlsFP := strings.Repeat("12", 32)
	hpkeKey := strings.Repeat("34", 32)
	codeDigest := strings.Repeat("56", 32)

	t.Run("v3_success_with_freshness_bound_sooner", func(t *testing.T) {
		v3Doc := buildSidecarTestV3Doc(t, fixedNonce, tlsFP, hpkeKey)
		freshnessExp := now.Add(5 * time.Minute)

		got, err := runVerifyWith(
			context.Background(),
			defaultEnclaveHost,
			defaultCodeRepo,
			10*time.Minute,
			func() ([]byte, error) { return fixedNonce, nil },
			func(_ context.Context, host string, nonce []byte) ([]byte, error) {
				if host != defaultEnclaveHost || !bytes.Equal(nonce, fixedNonce) {
					t.Fatalf("unexpected fetch args: host=%q nonce=%x", host, nonce)
				}
				return v3Doc, nil
			},
			func(docBytes, nonce []byte, repo string, appraisalTime time.Time) (*tinfoilV3VerifiedResult, error) {
				if !bytes.Equal(docBytes, v3Doc) || !bytes.Equal(nonce, fixedNonce) || repo != defaultCodeRepo || !appraisalTime.Equal(now) {
					t.Fatalf("unexpected verifyV3 args")
				}
				return &tinfoilV3VerifiedResult{
					FP:                 tlsFP,
					HPKEPubkey:         hpkeKey,
					CodeDigest:         codeDigest,
					CodeFingerprint:    "code-fp",
					EnclaveFP:          "enclave-fp",
					FreshnessExpiresAt: freshnessExp,
				}, nil
			},
			func() time.Time { return now },
		)
		if err != nil {
			t.Fatalf("runVerifyWith(v3) error = %v", err)
		}
		if got.Policy != tinfoilV3VerificationPolicy {
			t.Fatalf("policy = %q, want %q", got.Policy, tinfoilV3VerificationPolicy)
		}
		if got.FP != tlsFP || got.HPKEPubkey != hpkeKey || got.CodeDigest != codeDigest {
			t.Fatalf("unexpected payload fields: %+v", got)
		}
		if !got.ExpiresAt.Equal(freshnessExp) {
			t.Fatalf("ExpiresAt = %s, want FreshnessExpiresAt %s", got.ExpiresAt, freshnessExp)
		}
		var ev tinfoilV3Evidence
		if err := json.Unmarshal(got.Evidence, &ev); err != nil {
			t.Fatalf("unmarshal evidence: %v", err)
		}
		if ev.Format != tinfoildoc.AttestationV3Format || ev.Nonce != hex.EncodeToString(fixedNonce) || ev.Digest != codeDigest || ev.TLSKey != tlsFP || !ev.VerifiedAt.Equal(now) {
			t.Fatalf("unexpected v3 evidence: %+v", ev)
		}
		decodedDoc, err := base64.StdEncoding.Strict().DecodeString(ev.Document)
		if err != nil || !bytes.Equal(decodedDoc, v3Doc) {
			t.Fatalf("evidence document mismatch: err=%v", err)
		}
	})

	t.Run("v3_success_without_hpke_and_interval_bound_sooner", func(t *testing.T) {
		v3Doc := buildSidecarTestV3Doc(t, fixedNonce, tlsFP, "")
		wantExp := now.Add(10*time.Minute + gracePeriod)

		got, err := runVerifyWith(
			context.Background(),
			defaultEnclaveHost,
			defaultCodeRepo,
			10*time.Minute,
			func() ([]byte, error) { return fixedNonce, nil },
			func(context.Context, string, []byte) ([]byte, error) { return v3Doc, nil },
			func([]byte, []byte, string, time.Time) (*tinfoilV3VerifiedResult, error) {
				return &tinfoilV3VerifiedResult{
					FP:                 tlsFP,
					HPKEPubkey:         "",
					CodeDigest:         codeDigest,
					FreshnessExpiresAt: now.Add(24 * time.Hour),
				}, nil
			},
			func() time.Time { return now },
		)
		if err != nil {
			t.Fatalf("runVerifyWith() error = %v", err)
		}
		if got.HPKEPubkey != "" {
			t.Fatalf("HPKEPubkey = %q, want empty", got.HPKEPubkey)
		}
		if !got.ExpiresAt.Equal(wantExp) {
			t.Fatalf("ExpiresAt = %s, want %s", got.ExpiresAt, wantExp)
		}
	})

	t.Run("v3_oversized_evidence_omitted", func(t *testing.T) {
		hugeDoc := []byte(`{"format":"` + tinfoildoc.AttestationV3Format + `","padding":"` + strings.Repeat("a", 1<<20) + `"}`)
		got, err := runVerifyWith(
			context.Background(),
			defaultEnclaveHost,
			defaultCodeRepo,
			10*time.Minute,
			func() ([]byte, error) { return fixedNonce, nil },
			func(context.Context, string, []byte) ([]byte, error) { return hugeDoc, nil },
			func([]byte, []byte, string, time.Time) (*tinfoilV3VerifiedResult, error) {
				return &tinfoilV3VerifiedResult{
					FP:                 tlsFP,
					CodeDigest:         codeDigest,
					FreshnessExpiresAt: now.Add(time.Hour),
				}, nil
			},
			func() time.Time { return now },
		)
		if err != nil {
			t.Fatalf("runVerifyWith(oversized) error = %v", err)
		}
		if len(got.Evidence) != 0 {
			t.Fatalf("oversized evidence len = %d, want omitted", len(got.Evidence))
		}
	})

	t.Run("v3_verify_failure_fails_closed", func(t *testing.T) {
		v3Doc := buildSidecarTestV3Doc(t, fixedNonce, tlsFP, "")

		_, err := runVerifyWith(
			context.Background(),
			defaultEnclaveHost,
			defaultCodeRepo,
			10*time.Minute,
			func() ([]byte, error) { return fixedNonce, nil },
			func(context.Context, string, []byte) ([]byte, error) { return v3Doc, nil },
			func([]byte, []byte, string, time.Time) (*tinfoilV3VerifiedResult, error) {
				return nil, errors.New("quote signature invalid")
			},
			func() time.Time { return now },
		)
		if err == nil {
			t.Fatal("expected error when v3 verification fails")
		}
	})

	t.Run("v3_expired_or_at_boundary_freshness_fails", func(t *testing.T) {
		v3Doc := buildSidecarTestV3Doc(t, fixedNonce, tlsFP, "")
		for _, tc := range []struct {
			name string
			exp  time.Time
		}{
			{"past", now.Add(-time.Second)},
			{"equal_now", now},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := runVerifyWith(
					context.Background(),
					defaultEnclaveHost,
					defaultCodeRepo,
					10*time.Minute,
					func() ([]byte, error) { return fixedNonce, nil },
					func(context.Context, string, []byte) ([]byte, error) { return v3Doc, nil },
					func([]byte, []byte, string, time.Time) (*tinfoilV3VerifiedResult, error) {
						return &tinfoilV3VerifiedResult{
							FP:                 tlsFP,
							CodeDigest:         codeDigest,
							FreshnessExpiresAt: tc.exp,
						}, nil
					},
					func() time.Time { return now },
				)
				if err == nil {
					t.Fatalf("%s: expected error for expired freshness", tc.name)
				}
			})
		}
	})

	t.Run("v2_and_non_v3_responses_rejected", func(t *testing.T) {
		v2Doc, validV2Body := buildSidecarTestV2Doc(t, tlsFP)
		for _, tc := range []struct {
			name     string
			body     []byte
			fetchErr error
		}{
			{"well_formed_sev_v2_rejected", v2Doc, nil},
			{"tdx_v2_rejected", []byte(`{"format":"` + string(attestation.TdxGuestV2) + `","body":"` + validV2Body + `"}`), nil},
			{"fetch_error", nil, errors.New("network error")},
			{"unknown_format", []byte(`{"format":"https://tinfoil.sh/predicate/unknown/v9"}`), nil},
			{"missing_format", []byte(`{"body":"AAAA"}`), nil},
			{"duplicate_format", []byte(`{"format":"` + tinfoildoc.AttestationV3Format + `","format":"` + string(attestation.SevGuestV2) + `"}`), nil},
			{"malformed_json", []byte(`{not json`), nil},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := runVerifyWith(
					context.Background(),
					defaultEnclaveHost,
					defaultCodeRepo,
					10*time.Minute,
					func() ([]byte, error) { return fixedNonce, nil },
					func(context.Context, string, []byte) ([]byte, error) { return tc.body, tc.fetchErr },
					func([]byte, []byte, string, time.Time) (*tinfoilV3VerifiedResult, error) {
						t.Fatal("v3 verifier should not run")
						return nil, nil
					},
					func() time.Time { return now },
				)
				if err == nil {
					t.Fatalf("%s: expected error", tc.name)
				}
			})
		}
	})
}

func TestNextReverifyDelay(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.December, 21, 20, 0, 0, 0, time.UTC)
	const interval = 10 * time.Minute

	tests := []struct {
		name      string
		expiresAt time.Time
		want      time.Duration
	}{
		{"normal_interval_bound", now.Add(interval + gracePeriod), interval},
		{"earlier_freshness_above_grace", now.Add(12 * time.Minute), 7 * time.Minute},
		{"earlier_freshness_below_grace", now.Add(4 * time.Minute), 2 * time.Minute},
		{"short_freshness_schedules_before_expiry", now.Add(10 * time.Second), 5 * time.Second},
		{"nearly_expired_respects_floor", now.Add(100 * time.Millisecond), initialBackoff},
		{"already_expired_respects_floor", now.Add(-time.Second), initialBackoff},
		{"zero_expiry_uses_interval", time.Time{}, interval},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := nextReverifyDelay(now, tc.expiresAt, interval)
			if got != tc.want {
				t.Fatalf("nextReverifyDelay() = %s, want %s", got, tc.want)
			}
			if !tc.expiresAt.IsZero() && tc.expiresAt.Sub(now) >= 2*initialBackoff && got >= tc.expiresAt.Sub(now) {
				t.Fatalf("delay %s does not reverify before expiry %s", got, tc.expiresAt.Sub(now))
			}
		})
	}
}

func TestRunVerifyWithRealOfflineV3Fixture(t *testing.T) {
	t.Parallel()

	docBytes, err := os.ReadFile(filepath.Join(capturedV3FixturePath))
	if err != nil {
		t.Fatalf("read captured V3 fixture: %v", err)
	}
	nonce, err := hex.DecodeString(capturedV3FixtureNonceHex)
	if err != nil {
		t.Fatalf("decode fixture nonce: %v", err)
	}

	got, err := runVerifyWith(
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
		t.Fatalf("runVerifyWith(real offline V3 fixture) error = %v", err)
	}
	if got.Policy != tinfoilV3VerificationPolicy {
		t.Fatalf("policy = %q, want %q", got.Policy, tinfoilV3VerificationPolicy)
	}
	if got.FP != capturedV3FixtureTLSFP {
		t.Fatalf("FP = %q, want %q", got.FP, capturedV3FixtureTLSFP)
	}
	if got.HPKEPubkey != capturedV3FixtureHPKE {
		t.Fatalf("HPKEPubkey = %q, want %q", got.HPKEPubkey, capturedV3FixtureHPKE)
	}
	if strings.TrimSpace(got.CodeDigest) == "" {
		t.Fatal("CodeDigest is empty")
	}
	if len(got.Evidence) == 0 {
		t.Fatal("Evidence is empty")
	}
	if !got.ExpiresAt.After(capturedV3FixtureTime) {
		t.Fatalf("ExpiresAt = %s not after capture time %s", got.ExpiresAt, capturedV3FixtureTime)
	}
}
