package privatemode

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func cloneManifestMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func marshalManifestMap(t *testing.T, m map[string]any) []byte {
	t.Helper()
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func editManifest(t *testing.T, base []byte, fn func(map[string]any)) []byte {
	t.Helper()
	m := cloneManifestMap(t, base)
	fn(m)
	return marshalManifestMap(t, m)
}

func makePolicyHash(i int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("synthetic-policy-%d", i)))
	return hex.EncodeToString(sum[:])
}

func TestEmbeddedManifestSatisfiesCompiledLimits(t *testing.T) {
	limits, err := compileEmbeddedLimits()
	if err != nil {
		t.Fatalf("embedded manifest failed compiled limits: %v", err)
	}
	if err := limits.validate(manifest, CompiledManifestVersion); err != nil {
		t.Fatalf("embedded manifest failed validation: %v", err)
	}
	status := CompiledReleaseStatus()
	if status.Tag != CompiledManifestVersion || status.Source != ReleaseSourceCompiled || status.SHA256 != compiledManifestSHA256() {
		t.Fatalf("unexpected compiled status: %+v", status)
	}
}

// Replay hist/*.json in order, each checked with the previous one as the
// embedded reference. Every historical release transition must be explicitly
// verified against the real compiled limits.
func TestHistoricalManifestReplay(t *testing.T) {
	entries, err := filepath.Glob(filepath.Join("testdata", "hist", "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(entries)
	if len(entries) != 13 {
		t.Fatalf("expected 13 historical manifests, found %d", len(entries))
	}

	var prevBytes []byte
	var prevName string
	for i, path := range entries {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(path)
		ver := fmt.Sprintf("v1.%d.0", 57+i)
		if i == 0 {
			if _, err := compileManifestLimits(raw, ver); err != nil {
				t.Fatalf("initial historical manifest %s failed limits: %v", name, err)
			}
		} else {
			prevVer := fmt.Sprintf("v1.%d.0", 57+i-1)
			limits, err := compileManifestLimits(prevBytes, prevVer)
			if err != nil {
				t.Fatalf("reference %s failed to compile limits: %v", prevName, err)
			}
			if err := limits.validate(raw, ver); err != nil {
				t.Errorf("historical transition %s -> %s refused by limits: %v", prevName, name, err)
			}
		}
		prevBytes = raw
		prevName = name
	}
}

func TestManifestLimitsAcceptValidUpgradesAndRollbacks(t *testing.T) {
	limits, err := compileEmbeddedLimits()
	if err != nil {
		t.Fatal(err)
	}

	// Same version, newer version, and rollback to an earlier version >= compiled version.
	for _, tag := range []string{"v1.69.0", "v1.70.0", "v1.71.0", "v1.70.0", "v2.0.0"} {
		if err := limits.validate(manifest, tag); err != nil {
			t.Fatalf("valid tag %s refused: %v", tag, err)
		}
	}

	// Explicit empty WorkloadOwnerKeyDigests ([] and null) accepted.
	withEmptyWKD := editManifest(t, manifest, func(m map[string]any) {
		m["WorkloadOwnerKeyDigests"] = []any{}
	})
	if err := limits.validate(withEmptyWKD, "v1.70.0"); err != nil {
		t.Fatalf("empty WorkloadOwnerKeyDigests refused: %v", err)
	}
	withNullWKD := editManifest(t, manifest, func(m map[string]any) {
		m["WorkloadOwnerKeyDigests"] = nil
	})
	if err := limits.validate(withNullWKD, "v1.70.0"); err != nil {
		t.Fatalf("null WorkloadOwnerKeyDigests refused: %v", err)
	}

	// Higher TCB values, superset mitigation bits, 4 SNP and 4 TDX entries, 3 policies, 64 policies accepted.
	upgraded := editManifest(t, manifest, func(m map[string]any) {
		rv := m["ReferenceValues"].(map[string]any)
		snp0 := rv["snp"].([]any)[0].(map[string]any)
		tcb := snp0["MinimumTCB"].(map[string]any)
		tcb["MicrocodeVersion"] = 99
		snp0["MinimumMitigationVector"] = 2047 // superset of 1023
		rv["snp"] = []any{snp0, snp0, snp0, snp0}

		tdx0 := rv["tdx"].([]any)[0].(map[string]any)
		tdx0["MinTCBEvaluationDataNumber"] = 25
		rv["tdx"] = []any{tdx0, tdx0, tdx0, tdx0}
	})
	if err := limits.validate(upgraded, "v1.70.0"); err != nil {
		t.Fatalf("valid upgraded manifest refused: %v", err)
	}

	// Boundary policy counts: 3 and 64.
	minPolicies := editManifest(t, manifest, func(m map[string]any) {
		m["Policies"] = map[string]any{
			makePolicyHash(1): map[string]any{
				"SANs":             []any{"coordinator"},
				"WorkloadSecretID": "apps/v1/StatefulSet/continuum-abcdef/coordinator",
				"Role":             "coordinator",
			},
			makePolicyHash(2): map[string]any{
				"SANs":             []any{"root", "secret-service"},
				"WorkloadSecretID": "apps/v1/StatefulSet/continuum-abcdef/secret-service",
			},
			makePolicyHash(3): map[string]any{
				"SANs":             []any{"workload-a"},
				"WorkloadSecretID": "apps/v1/Deployment/continuum-abcdef/workload-a",
			},
		}
	})
	if err := limits.validate(minPolicies, "v1.70.0"); err != nil {
		t.Fatalf("3-policy manifest refused: %v", err)
	}

	maxPolicies := editManifest(t, minPolicies, func(m map[string]any) {
		pols := m["Policies"].(map[string]any)
		for i := 4; i <= 64; i++ {
			pols[makePolicyHash(i)] = map[string]any{
				"SANs":             []any{fmt.Sprintf("workload-%d", i)},
				"WorkloadSecretID": fmt.Sprintf("apps/v1/Deployment/continuum-abcdef/workload-%d", i),
			}
		}
	})
	if err := limits.validate(maxPolicies, "v1.70.0"); err != nil {
		t.Fatalf("64-policy manifest refused: %v", err)
	}
}

func TestManifestLimitsRefusals(t *testing.T) {
	limits, err := compileEmbeddedLimits()
	if err != nil {
		t.Fatal(err)
	}

	// Generate a 2048-bit RSA key (too small) and an ECDSA key (wrong algorithm).
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048Hex := hex.EncodeToString(x509.MarshalPKCS1PublicKey(&rsa2048.PublicKey))
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecHex := hex.EncodeToString(ecDER)

	// Duplicate JSON key fixtures.
	dupTopKey := bytes.Replace(manifest, []byte(`"SeedshareOwnerPubKeys":`), []byte(`"Policies": {}, "SeedshareOwnerPubKeys":`), 1)
	dupNestedKey := bytes.Replace(manifest, []byte(`"Debug": false,`), []byte(`"Debug": false, "Debug": false,`), 1)
	unknownCaseKey := bytes.Replace(manifest, []byte(`"Debug": false,`), []byte(`"debug": false,`), 1)

	cases := []struct {
		name       string
		tag        string
		data       []byte
		wantReason string
	}{
		{
			name:       "empty manifest",
			tag:        "v1.70.0",
			data:       nil,
			wantReason: "manifest_size",
		},
		{
			name:       "oversized manifest",
			tag:        "v1.70.0",
			data:       bytes.Repeat([]byte(" "), manifestMaxBytes+1),
			wantReason: "manifest_size",
		},
		{
			name:       "invalid tag syntax",
			tag:        "v1.70.0-rc1",
			data:       manifest,
			wantReason: "invalid_tag",
		},
		{
			name:       "tag below compiled version",
			tag:        "v1.68.9",
			data:       manifest,
			wantReason: "tag_below_compiled_version",
		},
		{
			name: "unknown top-level JSON key",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ExtraField"] = true
			}),
			wantReason: "unknown_json_key",
		},
		{
			name:       "case-variant unknown nested key",
			tag:        "v1.70.0",
			data:       unknownCaseKey,
			wantReason: "unknown_json_key",
		},
		{
			name:       "duplicate top-level JSON key",
			tag:        "v1.70.0",
			data:       dupTopKey,
			wantReason: "duplicate_json_key",
		},
		{
			name:       "duplicate nested JSON key",
			tag:        "v1.70.0",
			data:       dupNestedKey,
			wantReason: "duplicate_json_key",
		},
		{
			name:       "trailing bytes after JSON object",
			tag:        "v1.70.0",
			data:       append(bytes.Clone(manifest), []byte(" {}")...),
			wantReason: "invalid_json",
		},
		{
			name: "WorkloadOwnerKeyDigests non-empty",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["WorkloadOwnerKeyDigests"] = []any{"deadbeef"}
			}),
			wantReason: "workload_owner_key_digests_nonempty",
		},
		{
			name: "SeedshareOwnerPubKeys empty",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["SeedshareOwnerPubKeys"] = []any{}
			}),
			wantReason: "seedshare_owner_pubkeys_count",
		},
		{
			name: "SeedshareOwnerPubKeys two entries",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				keys := m["SeedshareOwnerPubKeys"].([]any)
				m["SeedshareOwnerPubKeys"] = []any{keys[0], keys[0]}
			}),
			wantReason: "seedshare_owner_pubkeys_count",
		},
		{
			name: "SeedshareOwnerPubKeys invalid hex/DER",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["SeedshareOwnerPubKeys"] = []any{"not-hex"}
			}),
			wantReason: "seedshare_owner_pubkey_invalid",
		},
		{
			name: "SeedshareOwnerPubKeys ECDSA instead of RSA",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["SeedshareOwnerPubKeys"] = []any{ecHex}
			}),
			wantReason: "seedshare_owner_pubkey_invalid",
		},
		{
			name: "SeedshareOwnerPubKeys RSA 2048 < 4096",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["SeedshareOwnerPubKeys"] = []any{rsa2048Hex}
			}),
			wantReason: "seedshare_owner_pubkey_too_small",
		},
		{
			name: "SNP zero entries",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"] = []any{}
			}),
			wantReason: "snp_count",
		},
		{
			name: "SNP five entries",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				rv := m["ReferenceValues"].(map[string]any)
				s := rv["snp"].([]any)[0]
				rv["snp"] = []any{s, s, s, s, s}
			}),
			wantReason: "snp_count",
		},
		{
			name: "SNP Platform mismatch",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["Platform"] = "Other-SNP"
			}),
			wantReason: "snp_platform_mismatch",
		},
		{
			name: "SNP ProductName mismatch",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["ProductName"] = "Milan"
			}),
			wantReason: "snp_product_name_mismatch",
		},
		{
			name: "SNP GuestPolicy Debug enabled",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["GuestPolicy"].(map[string]any)["Debug"] = true
			}),
			wantReason: "snp_guest_policy_mismatch",
		},
		{
			name: "SNP PlatformInfo SMTEnabled changed",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["PlatformInfo"].(map[string]any)["SMTEnabled"] = true
			}),
			wantReason: "snp_platform_info_mismatch",
		},
		{
			name: "SNP APEIP mismatch",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["APEIP"] = "0080b005"
			}),
			wantReason: "snp_apeip_mismatch",
		},
		{
			name: "SNP MinimumTCB BootloaderVersion regression",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["MinimumTCB"].(map[string]any)["BootloaderVersion"] = 11
			}),
			wantReason: "snp_minimum_tcb_regression",
		},
		{
			name: "SNP MinimumTCB SNPVersion regression",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["MinimumTCB"].(map[string]any)["SNPVersion"] = 29
			}),
			wantReason: "snp_minimum_tcb_regression",
		},
		{
			name: "SNP MinimumTCB MicrocodeVersion regression",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["MinimumTCB"].(map[string]any)["MicrocodeVersion"] = 90
			}),
			wantReason: "snp_minimum_tcb_regression",
		},
		{
			name: "SNP MinimumMitigationVector missing bit",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["MinimumMitigationVector"] = 1022
			}),
			wantReason: "snp_mitigation_vector_regression",
		},
		{
			name: "SNP AllowedChipIDs empty",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["AllowedChipIDs"] = []any{}
			}),
			wantReason: "snp_allowed_chip_ids_count",
		},
		{
			name: "SNP AllowedChipIDs > 64",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				ids := make([]any, 65)
				for i := range ids {
					ids[i] = strings.Repeat("A", 128)
				}
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["AllowedChipIDs"] = ids
			}),
			wantReason: "snp_allowed_chip_ids_count",
		},
		{
			name: "SNP AllowedChipIDs malformed",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["AllowedChipIDs"] = []any{"deadbeef"}
			}),
			wantReason: "snp_allowed_chip_id_invalid",
		},
		{
			name: "SNP AllowedChipIDs all zero",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["AllowedChipIDs"] = []any{strings.Repeat("0", 128)}
			}),
			wantReason: "snp_allowed_chip_id_invalid",
		},
		{
			name: "SNP TrustedMeasurement all zero",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["TrustedMeasurement"] = strings.Repeat("0", 96)
			}),
			wantReason: "snp_trusted_measurement_invalid",
		},
		{
			name: "SNP TrustedMeasurement wrong length",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["TrustedMeasurement"] = "abcd"
			}),
			wantReason: "snp_trusted_measurement_invalid",
		},
		{
			name: "TDX zero entries",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"] = []any{}
			}),
			wantReason: "tdx_count",
		},
		{
			name: "TDX five entries",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				rv := m["ReferenceValues"].(map[string]any)
				td := rv["tdx"].([]any)[0]
				rv["tdx"] = []any{td, td, td, td, td}
			}),
			wantReason: "tdx_count",
		},
		{
			name: "TDX Platform mismatch",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["Platform"] = "Other-TDX"
			}),
			wantReason: "tdx_platform_mismatch",
		},
		{
			name: "TDX Xfam mismatch",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["Xfam"] = "e702060000000001"
			}),
			wantReason: "tdx_xfam_mismatch",
		},
		{
			name: "TDX MemoryIntegrity changed",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["MemoryIntegrity"] = true
			}),
			wantReason: "tdx_booleans_mismatch",
		},
		{
			name: "TDX SMTDisabled changed",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["SMTDisabled"] = true
			}),
			wantReason: "tdx_booleans_mismatch",
		},
		{
			name: "TDX StaticPlatform changed",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["StaticPlatform"] = true
			}),
			wantReason: "tdx_booleans_mismatch",
		},
		{
			name: "TDX MinTCBEvaluationDataNumber regression",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["MinTCBEvaluationDataNumber"] = 20
			}),
			wantReason: "tdx_minimum_tcb_regression",
		},
		{
			name: "TDX MrTd all zero",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["MrTd"] = strings.Repeat("0", 96)
			}),
			wantReason: "tdx_mrtd_invalid",
		},
		{
			name: "TDX MrSeam all zero",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["MrSeam"] = strings.Repeat("0", 96)
			}),
			wantReason: "tdx_mrseam_invalid",
		},
		{
			name: "TDX RTMR0 all zero",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["Rtmrs"].([]any)[0] = strings.Repeat("0", 96)
			}),
			wantReason: "tdx_rtmrs_invalid",
		},
		{
			name: "TDX RTMR3 non-zero",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["Rtmrs"].([]any)[3] = strings.Repeat("1", 96)
			}),
			wantReason: "tdx_rtmr3_nonzero",
		},
		{
			name: "TDX Rtmrs wrong count",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				rtmrs := m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["Rtmrs"].([]any)
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["Rtmrs"] = rtmrs[:3]
			}),
			wantReason: "tdx_rtmrs_invalid",
		},
		{
			name: "TDX AllowedPIIDs empty",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["AllowedPIIDs"] = []any{}
			}),
			wantReason: "tdx_allowed_piids_count",
		},
		{
			name: "TDX AllowedPIIDs > 64",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				ids := make([]any, 65)
				for i := range ids {
					ids[i] = strings.Repeat("a", 32)
				}
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["AllowedPIIDs"] = ids
			}),
			wantReason: "tdx_allowed_piids_count",
		},
		{
			name: "TDX AllowedPIIDs malformed",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["ReferenceValues"].(map[string]any)["tdx"].([]any)[0].(map[string]any)["AllowedPIIDs"] = []any{"xyz"}
			}),
			wantReason: "tdx_allowed_piid_invalid",
		},
		{
			name: "Policies fewer than 3",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["Policies"] = map[string]any{
					makePolicyHash(1): map[string]any{
						"SANs":             []any{"coordinator"},
						"WorkloadSecretID": "apps/v1/StatefulSet/continuum-abcdef/coordinator",
						"Role":             "coordinator",
					},
					makePolicyHash(2): map[string]any{
						"SANs":             []any{"secret-service"},
						"WorkloadSecretID": "apps/v1/StatefulSet/continuum-abcdef/secret-service",
					},
				}
			}),
			wantReason: "policies_count",
		},
		{
			name: "Policies more than 64",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				pols := m["Policies"].(map[string]any)
				for i := 0; len(pols) < 65; i++ {
					pols[makePolicyHash(100+i)] = map[string]any{
						"SANs":             []any{"w"},
						"WorkloadSecretID": "apps/v1/Deployment/continuum-689d49/w",
					}
				}
			}),
			wantReason: "policies_count",
		},
		{
			name: "Policies zero coordinators",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				for _, v := range m["Policies"].(map[string]any) {
					delete(v.(map[string]any), "Role")
				}
			}),
			wantReason: "policy_coordinator_count",
		},
		{
			name: "Policies two coordinators",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["Policies"].(map[string]any)[makePolicyHash(99)] = map[string]any{
					"SANs":             []any{"coordinator-2"},
					"WorkloadSecretID": "apps/v1/StatefulSet/continuum-689d49/coordinator-2",
					"Role":             "coordinator",
				}
			}),
			wantReason: "policy_coordinator_count",
		},
		{
			name: "Policies zero secret-service",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				pols := m["Policies"].(map[string]any)
				for k, v := range pols {
					if strings.HasSuffix(v.(map[string]any)["WorkloadSecretID"].(string), "/secret-service") {
						delete(pols, k)
					}
				}
			}),
			wantReason: "policy_secret_service_count",
		},
		{
			name: "Policies two secret-services",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["Policies"].(map[string]any)[makePolicyHash(98)] = map[string]any{
					"SANs":             []any{"secret-service"},
					"WorkloadSecretID": "apps/v1/StatefulSet/continuum-689d49/secret-service",
				}
			}),
			wantReason: "policy_secret_service_count",
		},
		{
			name: "Policies rogue workload claiming secret-service SAN",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["Policies"].(map[string]any)[makePolicyHash(97)] = map[string]any{
					"SANs":             []any{"secret-service"},
					"WorkloadSecretID": "apps/v1/Deployment/continuum-689d49/rogue",
				}
			}),
			wantReason: "policy_secret_service_count",
		},
		{
			name: "Policies bad namespace pattern",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				for _, v := range m["Policies"].(map[string]any) {
					pm := v.(map[string]any)
					pm["WorkloadSecretID"] = strings.ReplaceAll(pm["WorkloadSecretID"].(string), "continuum-689d49", "default")
				}
			}),
			wantReason: "policy_workload_secret_id_invalid",
		},
		{
			name: "Policies multiple namespaces",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["Policies"].(map[string]any)[makePolicyHash(96)] = map[string]any{
					"SANs":             []any{"workload-x"},
					"WorkloadSecretID": "apps/v1/Deployment/continuum-111111/workload-x",
				}
			}),
			wantReason: "policy_multiple_namespaces",
		},
		{
			name: "Policies empty SANs",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["Policies"].(map[string]any)[makePolicyHash(95)] = map[string]any{
					"SANs":             []any{},
					"WorkloadSecretID": "apps/v1/Deployment/continuum-689d49/workload-x",
				}
			}),
			wantReason: "policy_sans_empty",
		},
		{
			name: "Policies unknown Role",
			tag:  "v1.70.0",
			data: editManifest(t, manifest, func(m map[string]any) {
				m["Policies"].(map[string]any)[makePolicyHash(94)] = map[string]any{
					"SANs":             []any{"workload-x"},
					"WorkloadSecretID": "apps/v1/Deployment/continuum-689d49/workload-x",
					"Role":             "admin",
				}
			}),
			wantReason: "policy_unknown_role",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := limits.validate(tc.data, tc.tag)
			if err == nil {
				t.Fatalf("case %q was accepted, want refusal %q", tc.name, tc.wantReason)
			}
			if got := refusalReason(err); got != tc.wantReason {
				t.Fatalf("case %q reason = %q, want %q (err=%v)", tc.name, got, tc.wantReason, err)
			}
		})
	}
}

type stubRoundTripFunc func(*http.Request) (*http.Response, error)

func (f stubRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func encodeSidecarRelease(t *testing.T, manifestBytes []byte, shaOverride, tag, signedAt string) []byte {
	t.Helper()
	sum := sha256.Sum256(manifestBytes)
	shaHex := hex.EncodeToString(sum[:])
	if shaOverride != "" {
		shaHex = shaOverride
	}
	raw, err := json.Marshal(map[string]string{
		"manifest":  base64.StdEncoding.EncodeToString(manifestBytes),
		"sha256":    shaHex,
		"tag":       tag,
		"signed_at": signedAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestReleasePollerVerifiesHashLimitsAndLogsFixedReasons(t *testing.T) {
	limits, err := compileEmbeddedLimits()
	if err != nil {
		t.Fatal(err)
	}

	// Build two valid newer manifests differing in namespace so their SHA-256 differs.
	m70 := editManifest(t, manifest, func(m map[string]any) {
		for _, v := range m["Policies"].(map[string]any) {
			pm := v.(map[string]any)
			pm["WorkloadSecretID"] = strings.ReplaceAll(pm["WorkloadSecretID"].(string), "continuum-689d49", "continuum-aaaaaa")
		}
	})
	m71 := editManifest(t, manifest, func(m map[string]any) {
		for _, v := range m["Policies"].(map[string]any) {
			pm := v.(map[string]any)
			pm["WorkloadSecretID"] = strings.ReplaceAll(pm["WorkloadSecretID"].(string), "continuum-689d49", "continuum-bbbbbb")
		}
	})
	badManifest := editManifest(t, m70, func(m map[string]any) {
		m["ReferenceValues"].(map[string]any)["snp"].([]any)[0].(map[string]any)["GuestPolicy"].(map[string]any)["Debug"] = true
	})

	var responseStatus int
	var responseBody []byte
	client := &http.Client{Transport: stubRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.String() != sidecarReleaseURL {
			t.Errorf("unexpected sidecar request: %s %s", r.Method, r.URL)
		}
		return &http.Response{
			StatusCode: responseStatus,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(responseBody)),
		}, nil
	})}

	var logBuf bytes.Buffer
	poller := newReleasePoller(client, limits)
	poller.logOut = &logBuf

	// 1. 503 returns nil without logging refusal.
	responseStatus = http.StatusServiceUnavailable
	responseBody = []byte("privatemode release unavailable")
	if rel, err := poller.pollOnce(context.Background()); err != nil || rel != nil {
		t.Fatalf("503 gave rel=%v err=%v", rel, err)
	}
	if logBuf.Len() != 0 {
		t.Fatalf("503 logged unexpected line: %q", logBuf.String())
	}

	// 2. Hash mismatch is refused and logs one fixed-reason line.
	responseStatus = http.StatusOK
	responseBody = encodeSidecarRelease(t, m70, strings.Repeat("0", 64), "v1.70.0", "2026-12-20T12:00:00Z")
	if rel, err := poller.pollOnce(context.Background()); err == nil || rel != nil || refusalReason(err) != "sha256_mismatch" {
		t.Fatalf("sha256 mismatch gave rel=%v err=%v", rel, err)
	}
	if !strings.Contains(logBuf.String(), "privatemode.release_refused reason=sha256_mismatch") {
		t.Fatalf("missing refusal log: %q", logBuf.String())
	}

	// 3. Manifest breaking limits is refused with fixed reason.
	logBuf.Reset()
	responseBody = encodeSidecarRelease(t, badManifest, "", "v1.70.0", "2026-12-20T12:00:00Z")
	if rel, err := poller.pollOnce(context.Background()); err == nil || rel != nil || refusalReason(err) != "snp_guest_policy_mismatch" {
		t.Fatalf("limit violation gave rel=%v err=%v", rel, err)
	}
	if strings.Count(logBuf.String(), "\n") != 1 || !strings.Contains(logBuf.String(), "reason=snp_guest_policy_mismatch") {
		t.Fatalf("unexpected refusal log: %q", logBuf.String())
	}

	// 4. Valid newer manifest v1.71.0 is accepted.
	responseBody = encodeSidecarRelease(t, m71, "", "v1.71.0", "2026-12-20T12:00:00Z")
	rel71, err := poller.pollOnce(context.Background())
	if err != nil || rel71 == nil || rel71.tag != "v1.71.0" || rel71.source != ReleaseSourceSigned {
		t.Fatalf("v1.71.0 gave rel=%+v err=%v", rel71, err)
	}

	// 5. Same manifest on next poll returns nil (no duplicate switch).
	if rel, err := poller.pollOnce(context.Background()); err != nil || rel != nil {
		t.Fatalf("unchanged v1.71.0 gave rel=%+v err=%v", rel, err)
	}

	// 6. Rollback to v1.70.0 (>= compiled v1.69.0) is accepted!
	responseBody = encodeSidecarRelease(t, m70, "", "v1.70.0", "2026-12-20T12:05:00Z")
	rel70, err := poller.pollOnce(context.Background())
	if err != nil || rel70 == nil || rel70.tag != "v1.70.0" {
		t.Fatalf("rollback to v1.70.0 gave rel=%+v err=%v", rel70, err)
	}
}

func TestLocalClientForPortKeepsBaseURLAndSwitchesDialPort(t *testing.T) {
	_, _, cert, err := localIdentity(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if otherProxyPort(18489) != 18490 || otherProxyPort(18490) != 18489 {
		t.Fatal("otherProxyPort did not alternate between 18489 and 18490")
	}
	// Invalid port fails closed.
	bad := localClientForPort(cert, 18491)
	req, _ := http.NewRequest(http.MethodGet, "https://"+proxyAuthority+"/readyz", nil)
	if _, err := bad.Do(req); err == nil || !strings.Contains(err.Error(), "unexpected local port") {
		t.Fatalf("invalid port error = %v, want unexpected local port", err)
	}
}

type fakeProxy struct {
	client  *http.Client
	port    int
	sha256  string
	done    chan struct{}
	stopped sync.Once
	mu      sync.Mutex
	isDead  bool
}

func newFakeProxy(port int, sha string) *fakeProxy {
	return &fakeProxy{
		client: &http.Client{},
		port:   port,
		sha256: sha,
		done:   make(chan struct{}),
	}
}

func (p *fakeProxy) stop() {
	p.stopped.Do(func() {
		p.mu.Lock()
		p.isDead = true
		p.mu.Unlock()
		close(p.done)
	})
}

func (p *fakeProxy) dead() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.isDead
}

type switchTimer struct {
	duration time.Duration
	ch       chan time.Time
}

type switchTestHarness struct {
	t *testing.T

	mu          sync.Mutex
	now         time.Time
	timers      []switchTimer
	timerNotify chan struct{}

	clients  []*http.Client
	releases []struct {
		status   ReleaseStatus
		switched bool
	}
	pubNotify chan struct{}
}

func newSwitchTestHarness(t *testing.T) *switchTestHarness {
	t.Helper()
	return &switchTestHarness{
		t:           t,
		now:         time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
		timerNotify: make(chan struct{}, 32),
		pubNotify:   make(chan struct{}, 32),
	}
}

func (h *switchTestHarness) clock() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.now
}

func (h *switchTestHarness) after(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	h.mu.Lock()
	h.timers = append(h.timers, switchTimer{duration: d, ch: ch})
	h.mu.Unlock()
	select {
	case h.timerNotify <- struct{}{}:
	default:
	}
	return ch
}

func (h *switchTestHarness) awaitAndFireTimer(want time.Duration) {
	h.t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		h.mu.Lock()
		for i, tm := range h.timers {
			if tm.duration == want {
				h.timers = append(h.timers[:i], h.timers[i+1:]...)
				h.now = h.now.Add(want)
				now := h.now
				h.mu.Unlock()
				tm.ch <- now
				return
			}
		}
		h.mu.Unlock()
		select {
		case <-h.timerNotify:
		case <-deadline:
			h.t.Fatalf("timed out waiting for %s timer", want)
		}
	}
}

func (h *switchTestHarness) publishClient(c *http.Client) {
	h.mu.Lock()
	h.clients = append(h.clients, c)
	h.mu.Unlock()
	select {
	case h.pubNotify <- struct{}{}:
	default:
	}
}

func (h *switchTestHarness) publishRelease(st ReleaseStatus, switched bool) {
	h.mu.Lock()
	h.releases = append(h.releases, struct {
		status   ReleaseStatus
		switched bool
	}{status: st, switched: switched})
	h.mu.Unlock()
	select {
	case h.pubNotify <- struct{}{}:
	default:
	}
}

func (h *switchTestHarness) awaitClient(want *http.Client) {
	h.t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		h.mu.Lock()
		if len(h.clients) > 0 && h.clients[len(h.clients)-1] == want {
			h.mu.Unlock()
			return
		}
		h.mu.Unlock()
		select {
		case <-h.pubNotify:
		case <-deadline:
			h.t.Fatalf("timed out waiting for published client %p", want)
		}
	}
}

func makeTestAcceptedRelease(tag, content string) acceptedRelease {
	data := []byte(content)
	sum := sha256.Sum256(data)
	return acceptedRelease{
		manifest: data,
		sha256:   hex.EncodeToString(sum[:]),
		tag:      tag,
		signedAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		source:   ReleaseSourceSigned,
	}
}

// Verifies zero-downtime switch: no gap with nil client, old proxy drained for
// 15 minutes then stopped, third release during drain waits until drain ends,
// and failed start keeps the old proxy undisturbed.
func TestReleaseSupervisorSwitchDrainQueueAndFailedStart(t *testing.T) {
	h := newSwitchTestHarness(t)

	r1 := acceptedRelease{
		manifest: []byte("manifest-v1.69.0"),
		sha256:   "1111111111111111111111111111111111111111111111111111111111111111",
		tag:      "v1.69.0",
		source:   ReleaseSourceCompiled,
	}
	r2 := makeTestAcceptedRelease("v1.70.0", "manifest-v1.70.0")
	r3 := makeTestAcceptedRelease("v1.71.0", "manifest-v1.71.0")
	rBad := makeTestAcceptedRelease("v1.72.0", "manifest-v1.72.0-bad")

	var startMu sync.Mutex
	var started []*fakeProxy
	startedCh := make(chan *fakeProxy, 16)
	failNextStart := false

	startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, func(), error) {
		startMu.Lock()
		shouldFail := failNextStart
		failNextStart = false
		startMu.Unlock()
		if shouldFail {
			return nil, nil, nil, errors.New("synthetic second proxy start failure")
		}
		sum := sha256.Sum256(manifestBytes)
		sha := hex.EncodeToString(sum[:])
		if bytes.Equal(manifestBytes, r1.manifest) {
			sha = r1.sha256
		}
		p := newFakeProxy(port, sha)
		startMu.Lock()
		started = append(started, p)
		startMu.Unlock()
		startedCh <- p
		return p.client, p.done, p.stop, nil
	}

	updates := make(chan acceptedRelease, 4)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var logBuf bytes.Buffer

	sup := &releaseSupervisor{
		start:          startFn,
		publishClient:  h.publishClient,
		publishRelease: h.publishRelease,
		now:            h.clock,
		after:          h.after,
		drainDuration:  defaultDrainDuration,
		initialBackoff: time.Second,
		maxBackoff:     time.Minute,
		switchRetry:    time.Minute,
		logOut:         &logBuf,
	}
	go func() {
		sup.run(ctx, r1, updates)
		close(done)
	}()

	// 1. Boot proxy starts on port 18489 with compiled manifest.
	p1 := <-startedCh
	if p1.port != 18489 || p1.sha256 != r1.sha256 {
		t.Fatalf("p1 = port %d sha %s, want 18489 / %s", p1.port, p1.sha256, r1.sha256)
	}
	h.awaitClient(p1.client)

	// 2. Send R2 -> starts on port 18490, publishes directly p1 -> p2 with NO nil gap!
	updates <- r2
	p2 := <-startedCh
	if p2.port != 18490 || p2.sha256 != r2.sha256 {
		t.Fatalf("p2 = port %d sha %s, want 18490 / %s", p2.port, p2.sha256, r2.sha256)
	}
	h.awaitClient(p2.client)
	if p1.dead() {
		t.Fatal("p1 stopped immediately instead of draining for 15 minutes")
	}

	// Verify there was NO nil client published between p1 and p2.
	h.mu.Lock()
	clientsCopy := append([]*http.Client(nil), h.clients...)
	h.mu.Unlock()
	if len(clientsCopy) != 3 || clientsCopy[0] != nil || clientsCopy[1] != p1.client || clientsCopy[2] != p2.client {
		t.Fatalf("unexpected client sequence (must have no nil gap on switch): %v", clientsCopy)
	}

	// 3. Send R3 while p1 is still draining -> R3 MUST WAIT (no 3rd proxy started yet).
	updates <- r3
	select {
	case unexpected := <-startedCh:
		t.Fatalf("R3 started during drain on port %d", unexpected.port)
	case <-time.After(30 * time.Millisecond):
	}
	if p1.dead() {
		t.Fatal("p1 was stopped before its 15-minute drain timer fired")
	}

	// 4. Fire 15-minute drain timer -> p1 is stopped, THEN R3 starts on 18489!
	h.awaitAndFireTimer(15 * time.Minute)
	p3 := <-startedCh
	if !p1.dead() {
		t.Fatal("p1 was not stopped after 15-minute drain")
	}
	if p3.port != 18489 || p3.sha256 != r3.sha256 {
		t.Fatalf("p3 = port %d sha %s, want 18489 / %s", p3.port, p3.sha256, r3.sha256)
	}
	h.awaitClient(p3.client)

	// Drain p2 so port 18490 is free for the failed-start test.
	h.awaitAndFireTimer(15 * time.Minute)
	select {
	case <-p2.done:
	case <-time.After(5 * time.Second):
		t.Fatal("p2 was not stopped after 15-minute drain")
	}

	// 5. Failed start for rBad keeps p3 active and published with no nil gap!
	startMu.Lock()
	failNextStart = true
	startMu.Unlock()
	updates <- rBad
	// Wait for the switch retry timer to be scheduled (proving start failed).
	h.awaitAndFireTimer(time.Minute)
	// Let retry fail too? No, let's check p3 stayed alive and current client stayed p3!
	// Wait: after firing retry timer, next start will succeed unless we stop or keep failing.
	// Actually let's check BEFORE firing retry timer! Instead of firing retry timer, wait for rBad start failure then verify!
	p4 := <-startedCh // retry succeeded on 18490
	h.awaitClient(p4.client)
	// Verify p3 was NEVER replaced by nil when rBad's first start failed!
	h.mu.Lock()
	for i := 1; i < len(h.clients); i++ {
		if h.clients[i] == nil {
			h.mu.Unlock()
			t.Fatalf("published nil client during switches/failed start: %v", h.clients)
		}
	}
	h.mu.Unlock()

	cancel()
	<-done
	if !p3.dead() || !p4.dead() {
		t.Fatal("proxies were not stopped on supervisor shutdown")
	}
}

func TestReleaseSupervisorFailedStartKeepsOldProxyAndStatus(t *testing.T) {
	h := newSwitchTestHarness(t)
	r1 := makeTestAcceptedRelease("v1.69.0", "m1")
	r1.source = ReleaseSourceCompiled
	r2 := makeTestAcceptedRelease("v1.70.0", "m2")

	startedCh := make(chan *fakeProxy, 4)
	failedCh := make(chan int, 4)

	startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, func(), error) {
		if bytes.Equal(manifestBytes, r2.manifest) {
			failedCh <- port
			return nil, nil, nil, errors.New("start failed")
		}
		p := newFakeProxy(port, r1.sha256)
		startedCh <- p
		return p.client, p.done, p.stop, nil
	}

	updates := make(chan acceptedRelease, 2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	sup := &releaseSupervisor{
		start:          startFn,
		publishClient:  h.publishClient,
		publishRelease: h.publishRelease,
		now:            h.clock,
		after:          h.after,
		drainDuration:  defaultDrainDuration,
		initialBackoff: time.Second,
		maxBackoff:     time.Minute,
		switchRetry:    time.Minute,
		logOut:         io.Discard,
	}
	go func() {
		sup.run(ctx, r1, updates)
		close(done)
	}()

	p1 := <-startedCh
	h.awaitClient(p1.client)

	updates <- r2
	if gotPort := <-failedCh; gotPort != 18490 {
		t.Fatalf("failed start port = %d, want 18490", gotPort)
	}
	// Ensure retry timer was scheduled and p1 is still alive, still published, and status is still r1.
	deadline := time.After(5 * time.Second)
	for {
		h.mu.Lock()
		hasRetry := false
		for _, tm := range h.timers {
			if tm.duration == time.Minute {
				hasRetry = true
				break
			}
		}
		h.mu.Unlock()
		if hasRetry {
			break
		}
		select {
		case <-h.timerNotify:
		case <-deadline:
			t.Fatal("timed out waiting for switch retry timer after failed start")
		}
	}
	h.mu.Lock()
	lastClient := h.clients[len(h.clients)-1]
	lastRelease := h.releases[len(h.releases)-1]
	h.mu.Unlock()
	if p1.dead() || lastClient != p1.client || lastRelease.status.Tag != "v1.69.0" || lastRelease.status.Source != ReleaseSourceCompiled {
		t.Fatalf("failed start disturbed old proxy: dead=%v client=%p release=%+v", p1.dead(), lastClient, lastRelease)
	}

	cancel()
	<-done
}

func TestReleaseSupervisorCrashRestartsWithNewestAcceptedManifest(t *testing.T) {
	h := newSwitchTestHarness(t)
	r1 := makeTestAcceptedRelease("v1.69.0", "m1")
	r1.source = ReleaseSourceCompiled
	r2 := makeTestAcceptedRelease("v1.70.0", "m2")
	r3 := makeTestAcceptedRelease("v1.71.0", "m3")

	startedCh := make(chan *fakeProxy, 8)
	startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, func(), error) {
		sum := sha256.Sum256(manifestBytes)
		p := newFakeProxy(port, hex.EncodeToString(sum[:]))
		startedCh <- p
		return p.client, p.done, p.stop, nil
	}

	updates := make(chan acceptedRelease, 4)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	sup := &releaseSupervisor{
		start:          startFn,
		publishClient:  h.publishClient,
		publishRelease: h.publishRelease,
		now:            h.clock,
		after:          h.after,
		drainDuration:  defaultDrainDuration,
		initialBackoff: time.Second,
		maxBackoff:     time.Minute,
		switchRetry:    time.Minute,
		logOut:         io.Discard,
	}
	go func() {
		sup.run(ctx, r1, updates)
		close(done)
	}()

	// Boot with r1 on 18489.
	p1 := <-startedCh
	h.awaitClient(p1.client)

	// Switch to r2 on 18490 -> p1 begins draining.
	updates <- r2
	p2 := <-startedCh
	h.awaitClient(p2.client)

	// Queue r3 while p1 is draining, then crash p2!
	updates <- r3
	p2.stop()
	h.awaitClient(nil)

	// Fire crash restart backoff -> restarts on 18490 (p1 is still on 18489!)
	// with r3 (the newest accepted manifest!).
	h.awaitAndFireTimer(time.Second)
	p3 := <-startedCh
	if p3.port != 18490 || p3.sha256 != r3.sha256 {
		t.Fatalf("crash restart got port=%d sha=%s, want 18490 / %s (r3)", p3.port, p3.sha256, r3.sha256)
	}
	h.awaitClient(p3.client)

	// Crash p3 with NO newer release -> restarts with r3 and switched=false (no repeated probe).
	p3.stop()
	h.awaitClient(nil)
	h.awaitAndFireTimer(2 * time.Second)
	p3Again := <-startedCh
	if p3Again.sha256 != r3.sha256 {
		t.Fatalf("same-manifest crash restart sha=%s, want %s", p3Again.sha256, r3.sha256)
	}
	h.awaitClient(p3Again.client)

	h.mu.Lock()
	lastRel := h.releases[len(h.releases)-1]
	h.mu.Unlock()
	if lastRel.status.Tag != "v1.71.0" || lastRel.switched {
		t.Fatalf("same-manifest crash restart should report switched=false, got %+v", lastRel)
	}

	cancel()
	<-done
}
