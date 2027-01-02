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
	"testing/synctest"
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
			err = limits.validate(raw, ver)
			if name == "12.json" {
				// The one release that added a machine: it needs a reviewed pin.
				if refusalReason(err) != "tdx_mrseam_unreviewed" {
					t.Errorf("release adding a machine: got %v, want tdx_mrseam_unreviewed", err)
				}
			} else if err != nil {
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

type sharedBadManifestCase struct {
	Name    string `json:"name"`
	Tag     string `json:"tag"`
	Replace *struct {
		Old string `json:"old"`
		New string `json:"new"`
	} `json:"replace"`
	Append string  `json:"append"`
	Raw    *string `json:"raw"`
	Reason string  `json:"reason"`
}

func TestSharedBadManifestsTableAndIntegerBoundaries(t *testing.T) {
	limits, err := compileEmbeddedLimits()
	if err != nil {
		t.Fatal(err)
	}
	rawTable, err := os.ReadFile(filepath.Join("testdata", "bad_manifests.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []sharedBadManifestCase
	if err := json.Unmarshal(rawTable, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 30 {
		t.Fatalf("expected comprehensive shared bad_manifests.json, got %d cases", len(cases))
	}

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			var candidate []byte
			if tc.Raw != nil {
				candidate = []byte(*tc.Raw)
			} else {
				candidate = bytes.Clone(manifest)
				if tc.Replace != nil {
					if !bytes.Contains(candidate, []byte(tc.Replace.Old)) {
						t.Fatalf("replace.old %q did not match embedded manifest", tc.Replace.Old)
					}
					candidate = bytes.Replace(candidate, []byte(tc.Replace.Old), []byte(tc.Replace.New), 1)
				}
				if tc.Append != "" {
					candidate = append(candidate, []byte(tc.Append)...)
				}
			}
			err := limits.validate(candidate, tc.Tag)
			if err == nil {
				t.Fatalf("bad manifest case %q was accepted, want refusal %q", tc.Name, tc.Reason)
			}
			if got := refusalReason(err); got != tc.Reason {
				t.Fatalf("bad manifest case %q reason = %q, want %q (err=%v)", tc.Name, got, tc.Reason, err)
			}
		})
	}

	// Exact upper-bound valid integers must still be accepted!
	t.Run("exact integer upper bounds accepted", func(t *testing.T) {
		atMax := bytes.Clone(manifest)
		for _, pair := range [][2]string{
			{`"BootloaderVersion": 12`, `"BootloaderVersion": 255`},
			{`"TEEVersion": 0`, `"TEEVersion": 255`},
			{`"SNPVersion": 30`, `"SNPVersion": 255`},
			{`"MicrocodeVersion": 91`, `"MicrocodeVersion": 255`},
			{`"MinimumMitigationVector": 1023`, `"MinimumMitigationVector": 18446744073709551615`},
			{`"MinTCBEvaluationDataNumber": 21`, `"MinTCBEvaluationDataNumber": 65535`},
		} {
			atMax = bytes.ReplaceAll(atMax, []byte(pair[0]), []byte(pair[1]))
		}
		if err := limits.validate(atMax, "v18446744073709551615.0.0"); err != nil {
			t.Fatalf("exact upper-bound manifest was refused: %v", err)
		}
	})

	// Canonical 4096-bit RSA SPKI with explicit NULL parameters must be accepted.
	t.Run("canonical 4096-bit RSA SPKI with NULL accepted", func(t *testing.T) {
		spkiValid := bytes.Replace(
			manifest,
			[]byte(`"3082020a0282020100`),
			[]byte(`"30820222300d06092a864886f70d01010105000382020f003082020a0282020100`),
			1,
		)
		if err := limits.validate(spkiValid, "v1.70.0"); err != nil {
			t.Fatalf("canonical RSA SPKI with NULL parameters was refused: %v", err)
		}
	})
}

type stubRoundTripFunc func(*http.Request) (*http.Response, error)

func (f stubRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func encodeSidecarRelease(t *testing.T, manifestBytes []byte, shaOverride, tag, signedAt string) []byte {
	t.Helper()
	return encodeSidecarReleaseWithCheck(t, manifestBytes, shaOverride, tag, signedAt, "ok", signedAt)
}

func encodeSidecarReleaseWithCheck(t *testing.T, manifestBytes []byte, shaOverride, tag, signedAt, lastCheck, lastCheckAt string) []byte {
	t.Helper()
	sum := sha256.Sum256(manifestBytes)
	shaHex := hex.EncodeToString(sum[:])
	if shaOverride != "" {
		shaHex = shaOverride
	}
	raw, err := json.Marshal(map[string]string{
		"manifest":      base64.StdEncoding.EncodeToString(manifestBytes),
		"sha256":        shaHex,
		"tag":           tag,
		"signed_at":     signedAt,
		"last_check":    lastCheck,
		"last_check_at": lastCheckAt,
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
	return newFakeProxyWithTransport(port, sha, nil)
}

func newFakeProxyWithTransport(port int, sha string, rt http.RoundTripper) *fakeProxy {
	return &fakeProxy{
		client: &http.Client{Transport: rt},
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

type recordedRelease struct {
	status   ReleaseStatus
	switched bool
}

type switchTestHarness struct {
	t *testing.T

	mu          sync.Mutex
	now         time.Time
	timers      []switchTimer
	timerNotify chan struct{}

	clients       []*http.Client
	releases      []recordedRelease
	pubNotify     chan struct{}
	releaseNotify chan struct{}
}

func newSwitchTestHarness(t *testing.T) *switchTestHarness {
	t.Helper()
	return &switchTestHarness{
		t:             t,
		now:           time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC),
		timerNotify:   make(chan struct{}, 64),
		pubNotify:     make(chan struct{}, 64),
		releaseNotify: make(chan struct{}, 64),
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

func (h *switchTestHarness) countTimers(want time.Duration) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, tm := range h.timers {
		if tm.duration == want {
			n++
		}
	}
	return n
}

func (h *switchTestHarness) awaitTimer(want time.Duration) {
	h.t.Helper()
	deadline := time.After(2 * time.Minute)
	for {
		if h.countTimers(want) > 0 {
			return
		}
		select {
		case <-h.timerNotify:
		case <-deadline:
			h.t.Fatalf("timed out waiting for %s timer", want)
		}
	}
}

func (h *switchTestHarness) awaitAndFireTimer(want time.Duration) {
	h.t.Helper()
	deadline := time.After(2 * time.Minute)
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

func (h *switchTestHarness) fireOldestTimer(want time.Duration) {
	h.awaitAndFireTimer(want)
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
	h.releases = append(h.releases, recordedRelease{status: st, switched: switched})
	h.mu.Unlock()
	select {
	case h.releaseNotify <- struct{}{}:
	default:
	}
}

func (h *switchTestHarness) releaseCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.releases)
}

func (h *switchTestHarness) awaitReleaseCount(want int) recordedRelease {
	h.t.Helper()
	deadline := time.After(2 * time.Minute)
	for {
		h.mu.Lock()
		if len(h.releases) >= want {
			got := h.releases[want-1]
			h.mu.Unlock()
			return got
		}
		h.mu.Unlock()
		select {
		case <-h.releaseNotify:
		case <-deadline:
			h.t.Fatalf("timed out waiting for release callback #%d", want)
		}
	}
}

func (h *switchTestHarness) awaitClient(want *http.Client) {
	h.t.Helper()
	deadline := time.After(2 * time.Minute)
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

// Verifies zero-downtime switch: no gap with nil client, old proxy drained
// until 2m with no in-flight requests, third release during drain waits until
// drain ends, and failed start keeps the old proxy undisturbed.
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
	startedCh := make(chan *fakeProxy, 16)
	failNextStart := false

	startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
		startMu.Lock()
		shouldFail := failNextStart
		failNextStart = false
		startMu.Unlock()
		if shouldFail {
			return nil, nil, nil, nil, errors.New("synthetic second proxy start failure")
		}
		sum := sha256.Sum256(manifestBytes)
		sha := hex.EncodeToString(sum[:])
		if bytes.Equal(manifestBytes, r1.manifest) {
			sha = r1.sha256
		}
		p := newFakeProxy(port, sha)
		startedCh <- p
		return p.client, p.done, p.done, p.stop, nil
	}

	updates := make(chan acceptedRelease)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var logBuf bytes.Buffer

	sup := &releaseSupervisor{
		start:             startFn,
		publishClient:     h.publishClient,
		publishRelease:    h.publishRelease,
		now:               h.clock,
		after:             h.after,
		drainIdleDuration: defaultDrainIdleDuration,
		drainMaxDuration:  defaultDrainMaxDuration,
		initialBackoff:    time.Second,
		maxBackoff:        time.Minute,
		switchRetry:       time.Minute,
		logOut:            &logBuf,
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
	h.awaitTimer(defaultDrainIdleDuration)
	if p1.dead() {
		t.Fatal("p1 stopped immediately instead of draining for 2m idle")
	}

	// Verify there was NO nil client published between p1 and p2.
	h.mu.Lock()
	clientsCopy := append([]*http.Client(nil), h.clients...)
	h.mu.Unlock()
	if len(clientsCopy) != 3 || clientsCopy[0] != nil || clientsCopy[1] != p1.client || clientsCopy[2] != p2.client {
		t.Fatalf("unexpected client sequence (must have no nil gap on switch): %v", clientsCopy)
	}

	// 3. Send R3 while p1 is still draining -> R3 MUST WAIT (no 3rd proxy started yet).
	// Two synchronous sends on the unbuffered updates channel ensure the supervisor
	// processed r3 and returned to its select loop without using real time.
	updates <- r3
	updates <- r3
	select {
	case unexpected := <-startedCh:
		t.Fatalf("R3 started during drain on port %d", unexpected.port)
	default:
	}
	if p1.dead() {
		t.Fatal("p1 was stopped before its 2m idle drain timer fired")
	}

	// 4. Fire 2m idle drain timer -> p1 is stopped, THEN R3 starts on 18489!
	h.awaitAndFireTimer(defaultDrainIdleDuration)
	p3 := <-startedCh
	if !p1.dead() {
		t.Fatal("p1 was not stopped after 2m idle drain")
	}
	if p3.port != 18489 || p3.sha256 != r3.sha256 {
		t.Fatalf("p3 = port %d sha %s, want 18489 / %s", p3.port, p3.sha256, r3.sha256)
	}
	h.awaitClient(p3.client)

	// Drain p2 so port 18490 is free for the failed-start test.
	h.awaitAndFireTimer(defaultDrainIdleDuration)
	select {
	case <-p2.done:
	case <-time.After(2 * time.Minute):
		t.Fatal("p2 was not stopped after 2m idle drain")
	}

	// 5. Failed start for rBad keeps p3 active and published with no nil gap!
	startMu.Lock()
	failNextStart = true
	startMu.Unlock()
	updates <- rBad
	h.awaitAndFireTimer(time.Minute)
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
	t.Run("error", func(t *testing.T) {
		failedStartKeepsOldProxyAndStatus(t, func() error { return errors.New("start failed") })
	})
	t.Run("panic", func(t *testing.T) { failedStartKeepsOldProxyAndStatus(t, func() error { panic("a defect") }) })
}

func failedStartKeepsOldProxyAndStatus(t *testing.T, fail func() error) {
	t.Helper()
	h := newSwitchTestHarness(t)
	r1 := makeTestAcceptedRelease("v1.69.0", "m1")
	r1.source = ReleaseSourceCompiled
	r2 := makeTestAcceptedRelease("v1.70.0", "m2")

	startedCh := make(chan *fakeProxy, 4)
	failedCh := make(chan int, 4)

	startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
		if bytes.Equal(manifestBytes, r2.manifest) {
			failedCh <- port
			return nil, nil, nil, nil, fail()
		}
		p := newFakeProxy(port, r1.sha256)
		startedCh <- p
		return p.client, p.done, p.done, p.stop, nil
	}

	updates := make(chan acceptedRelease, 2)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	sup := &releaseSupervisor{
		start:             startFn,
		publishClient:     h.publishClient,
		publishRelease:    h.publishRelease,
		now:               h.clock,
		after:             h.after,
		drainIdleDuration: defaultDrainIdleDuration,
		drainMaxDuration:  defaultDrainMaxDuration,
		initialBackoff:    time.Second,
		maxBackoff:        time.Minute,
		switchRetry:       time.Minute,
		logOut:            io.Discard,
	}
	go func() {
		sup.run(ctx, r1, updates)
		close(done)
	}()

	p1 := <-startedCh
	h.awaitClient(p1.client)
	h.awaitReleaseCount(2) // initial + boot ready

	updates <- r2
	if gotPort := <-failedCh; gotPort != 18490 {
		t.Fatalf("failed start port = %d, want 18490", gotPort)
	}
	h.awaitTimer(time.Minute)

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

func TestReleasePollerOutlivesAPanic(t *testing.T) {
	limits, err := compileEmbeddedLimits()
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	poller := newReleasePoller(&http.Client{Transport: stubRoundTripFunc(func(*http.Request) (*http.Response, error) {
		if asked++; asked == 1 {
			panic("a defect")
		}
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
	})}, limits)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	poller.after = func(time.Duration) <-chan time.Time {
		if asked == 2 {
			stop()
			return nil
		}
		now := make(chan time.Time, 1)
		now <- time.Time{}
		return now
	}
	poller.run(ctx, make(chan acceptedRelease, 1), nil)
	if asked != 2 {
		t.Errorf("the release was asked for %d times, want 2", asked)
	}
}

// brokenBody is an answer that can be read, and that panics when it is closed.
type brokenBody struct{ io.Reader }

func (brokenBody) Close() error { panic("a defect") }

// A release is announced once. What fails after it was accepted may not keep it back.
func TestAnAcceptedReleaseIsAnnouncedWhateverBecomesOfItsAnswer(t *testing.T) {
	limits, err := compileEmbeddedLimits()
	if err != nil {
		t.Fatal(err)
	}
	answer := encodeSidecarReleaseWithCheck(t, editManifest(t, manifest, func(map[string]any) {}), "", "v1.70.0", "2026-12-20T12:01:00Z", "ok", "2026-12-20T12:01:05Z")
	poller := newReleasePoller(&http.Client{Transport: stubRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: brokenBody{bytes.NewReader(answer)}}, nil
	})}, limits)
	poller.logOut = io.Discard
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	poller.after = func(time.Duration) <-chan time.Time { stop(); return nil }
	updates := make(chan acceptedRelease, 1)
	poller.run(ctx, updates, nil)
	select {
	case release := <-updates:
		if release.tag != "v1.70.0" {
			t.Errorf("the release %q was announced", release.tag)
		}
	default:
		t.Error("the release was accepted and not announced")
	}
}

func TestReleaseSupervisorCrashRestartsWithNewestAcceptedManifest(t *testing.T) {
	h := newSwitchTestHarness(t)
	r1 := makeTestAcceptedRelease("v1.69.0", "m1")
	r1.source = ReleaseSourceCompiled
	r2 := makeTestAcceptedRelease("v1.70.0", "m2")
	r3 := makeTestAcceptedRelease("v1.71.0", "m3")

	startedCh := make(chan *fakeProxy, 8)
	startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
		sum := sha256.Sum256(manifestBytes)
		p := newFakeProxy(port, hex.EncodeToString(sum[:]))
		startedCh <- p
		return p.client, p.done, p.done, p.stop, nil
	}

	updates := make(chan acceptedRelease)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	sup := &releaseSupervisor{
		start:             startFn,
		publishClient:     h.publishClient,
		publishRelease:    h.publishRelease,
		now:               h.clock,
		after:             h.after,
		drainIdleDuration: defaultDrainIdleDuration,
		drainMaxDuration:  defaultDrainMaxDuration,
		initialBackoff:    time.Second,
		maxBackoff:        time.Minute,
		switchRetry:       time.Minute,
		logOut:            io.Discard,
	}
	go func() {
		sup.run(ctx, r1, updates)
		close(done)
	}()

	// Boot with r1 on 18489.
	p1 := <-startedCh
	h.awaitClient(p1.client)
	h.awaitReleaseCount(2)

	// Switch to r2 on 18490 -> p1 begins draining.
	updates <- r2
	p2 := <-startedCh
	h.awaitClient(p2.client)
	h.awaitReleaseCount(3)

	// Queue r3 while p1 is draining, ensure supervisor received it, then crash p2.
	updates <- r3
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
	rel3 := h.awaitReleaseCount(4)
	if rel3.status.Tag != "v1.71.0" || !rel3.switched {
		t.Fatalf("first r3 publication = %+v, want v1.71.0 switched=true", rel3)
	}

	// Crash p3 with NO newer release -> restarts with r3 and switched=false (no repeated probe).
	p3.stop()
	h.awaitClient(nil)
	h.awaitAndFireTimer(2 * time.Second)
	p3Again := <-startedCh
	if p3Again.sha256 != r3.sha256 {
		t.Fatalf("same-manifest crash restart sha=%s, want %s", p3Again.sha256, r3.sha256)
	}
	// Wait directly on the release callback itself (fixes race with awaitClient).
	lastRel := h.awaitReleaseCount(5)
	if lastRel.status.Tag != "v1.71.0" || lastRel.switched {
		t.Fatalf("same-manifest crash restart should report switched=false, got %+v", lastRel)
	}

	cancel()
	<-done
}

func TestReleaseSupervisorSupersededStart(t *testing.T) {
	t.Run("active proxy kept when rollback arrives while replacement is starting", func(t *testing.T) {
		h := newSwitchTestHarness(t)
		rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
		rA.source = ReleaseSourceCompiled
		rB := makeTestAcceptedRelease("v1.70.0", "manifest-B")

		bStarted := make(chan struct{})
		releaseB := make(chan struct{})
		var pA, pB *fakeProxy
		var startCalls int

		startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			startCalls++
			sum := sha256.Sum256(manifestBytes)
			p := newFakeProxy(port, hex.EncodeToString(sum[:]))
			if bytes.Equal(manifestBytes, rA.manifest) {
				pA = p
				return p.client, p.done, p.done, p.stop, nil
			}
			pB = p
			close(bStarted)
			<-releaseB
			return p.client, p.done, p.done, p.stop, nil
		}

		updates := make(chan acceptedRelease)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		sup := &releaseSupervisor{
			start:             startFn,
			publishClient:     h.publishClient,
			publishRelease:    h.publishRelease,
			now:               h.clock,
			after:             h.after,
			drainIdleDuration: defaultDrainIdleDuration,
			drainMaxDuration:  defaultDrainMaxDuration,
			initialBackoff:    time.Second,
			maxBackoff:        time.Minute,
			switchRetry:       time.Minute,
			logOut:            io.Discard,
		}
		go func() {
			sup.run(ctx, rA, updates)
			close(done)
		}()

		h.awaitReleaseCount(2)
		h.awaitClient(pA.client)

		// Request B; wait until B is in flight inside startFn.
		updates <- rB
		<-bStarted

		// Roll back to A before B becomes ready, and ensure supervisor consumed it.
		updates <- rA
		updates <- rA

		// Now let B finish starting: supervisor must stop B and keep A active (no drain!).
		close(releaseB)
		select {
		case <-pB.done:
		case <-time.After(2 * time.Minute):
			t.Fatal("superseded proxy B was not stopped")
		}
		// Sync with supervisor loop to ensure no extra switch or publication occurred.
		updates <- rA

		h.mu.Lock()
		clients := append([]*http.Client(nil), h.clients...)
		relCount := len(h.releases)
		h.mu.Unlock()
		drainTimers := h.countTimers(defaultDrainIdleDuration) + h.countTimers(defaultDrainMaxDuration)
		if pA.dead() {
			t.Fatal("active proxy A was stopped when superseded B became ready")
		}
		if len(clients) != 2 || clients[1] != pA.client {
			t.Fatalf("superseded B was published: clients=%v", clients)
		}
		if relCount != 2 {
			t.Fatalf("unexpected release callbacks for superseded B: count=%d, want 2", relCount)
		}
		if drainTimers != 0 {
			t.Fatalf("active proxy A entered drain (%d drain timers) on superseded B", drainTimers)
		}
		if startCalls != 2 {
			t.Fatalf("startCalls = %d, want 2", startCalls)
		}

		cancel()
		<-done
	})

	t.Run("active proxy kept and C started when C supersedes starting B", func(t *testing.T) {
		h := newSwitchTestHarness(t)
		rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
		rA.source = ReleaseSourceCompiled
		rB := makeTestAcceptedRelease("v1.70.0", "manifest-B")
		rC := makeTestAcceptedRelease("v1.71.0", "manifest-C")

		bStarted := make(chan struct{})
		releaseB := make(chan struct{})
		cStarted := make(chan *fakeProxy, 1)
		var pA, pB *fakeProxy

		startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			sum := sha256.Sum256(manifestBytes)
			p := newFakeProxy(port, hex.EncodeToString(sum[:]))
			switch {
			case bytes.Equal(manifestBytes, rA.manifest):
				pA = p
				return p.client, p.done, p.done, p.stop, nil
			case bytes.Equal(manifestBytes, rB.manifest):
				pB = p
				close(bStarted)
				<-releaseB
				return p.client, p.done, p.done, p.stop, nil
			default:
				cStarted <- p
				return p.client, p.done, p.done, p.stop, nil
			}
		}

		updates := make(chan acceptedRelease)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		sup := &releaseSupervisor{
			start:             startFn,
			publishClient:     h.publishClient,
			publishRelease:    h.publishRelease,
			now:               h.clock,
			after:             h.after,
			drainIdleDuration: defaultDrainIdleDuration,
			drainMaxDuration:  defaultDrainMaxDuration,
			initialBackoff:    time.Second,
			maxBackoff:        time.Minute,
			switchRetry:       time.Minute,
			logOut:            io.Discard,
		}
		go func() {
			sup.run(ctx, rA, updates)
			close(done)
		}()

		h.awaitReleaseCount(2)
		updates <- rB
		<-bStarted
		updates <- rC
		updates <- rC

		close(releaseB)
		select {
		case <-pB.done:
		case <-time.After(2 * time.Minute):
			t.Fatal("superseded proxy B was not stopped")
		}
		pC := <-cStarted
		if pC.port != 18490 || pC.sha256 != rC.sha256 {
			t.Fatalf("pC = port %d sha %s, want 18490 / %s", pC.port, pC.sha256, rC.sha256)
		}
		relC := h.awaitReleaseCount(3)
		if relC.status.Tag != "v1.71.0" || !relC.switched {
			t.Fatalf("expected direct switch to v1.71.0, got %+v", relC)
		}
		h.mu.Lock()
		for _, c := range h.clients {
			if c == pB.client {
				h.mu.Unlock()
				t.Fatal("superseded proxy B was published before switching to C")
			}
		}
		h.mu.Unlock()
		if pA.dead() {
			t.Fatal("pA should still be draining, not stopped immediately")
		}

		cancel()
		<-done
	})

	t.Run("no active proxy publishes superseded start then switches normally", func(t *testing.T) {
		h := newSwitchTestHarness(t)
		rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
		rA.source = ReleaseSourceCompiled
		rB := makeTestAcceptedRelease("v1.70.0", "manifest-B")

		aStarted := make(chan struct{})
		releaseA := make(chan struct{})
		bStarted := make(chan *fakeProxy, 1)
		var pA *fakeProxy

		startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			sum := sha256.Sum256(manifestBytes)
			p := newFakeProxy(port, hex.EncodeToString(sum[:]))
			if bytes.Equal(manifestBytes, rA.manifest) {
				pA = p
				close(aStarted)
				<-releaseA
				return p.client, p.done, p.done, p.stop, nil
			}
			bStarted <- p
			return p.client, p.done, p.done, p.stop, nil
		}

		updates := make(chan acceptedRelease)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		sup := &releaseSupervisor{
			start:             startFn,
			publishClient:     h.publishClient,
			publishRelease:    h.publishRelease,
			now:               h.clock,
			after:             h.after,
			drainIdleDuration: defaultDrainIdleDuration,
			drainMaxDuration:  defaultDrainMaxDuration,
			initialBackoff:    time.Second,
			maxBackoff:        time.Minute,
			switchRetry:       time.Minute,
			logOut:            io.Discard,
		}
		go func() {
			sup.run(ctx, rA, updates)
			close(done)
		}()

		// While initial boot proxy A is starting (no active proxy!), B arrives.
		<-aStarted
		updates <- rB
		updates <- rB

		// Release A: because there is NO active proxy, A must be published first,
		// then the supervisor immediately switches normally to B on 18490.
		close(releaseA)
		relA := h.awaitReleaseCount(2)
		if relA.status.Tag != "v1.69.0" || !relA.switched {
			t.Fatalf("boot publication = %+v, want v1.69.0 switched=true", relA)
		}
		pB := <-bStarted
		if pB.port != 18490 || pB.sha256 != rB.sha256 {
			t.Fatalf("pB = port %d sha %s, want 18490 / %s", pB.port, pB.sha256, rB.sha256)
		}
		relB := h.awaitReleaseCount(3)
		if relB.status.Tag != "v1.70.0" || !relB.switched {
			t.Fatalf("switch publication = %+v, want v1.70.0 switched=true", relB)
		}
		h.mu.Lock()
		clients := append([]*http.Client(nil), h.clients...)
		h.mu.Unlock()
		if len(clients) != 3 || clients[0] != nil || clients[1] != pA.client || clients[2] != pB.client {
			t.Fatalf("clients = %v, want [nil, pA, pB]", clients)
		}

		cancel()
		<-done
	})
}

func TestReleaseSupervisorDeadReplacementTreatedAsFailedStart(t *testing.T) {
	h := newSwitchTestHarness(t)
	rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
	rA.source = ReleaseSourceCompiled
	rB := makeTestAcceptedRelease("v1.70.0", "manifest-B")

	var pA, pBDead *fakeProxy
	var bAttempts int
	var mu sync.Mutex
	var logBuf bytes.Buffer

	startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
		sum := sha256.Sum256(manifestBytes)
		p := newFakeProxy(port, hex.EncodeToString(sum[:]))
		if bytes.Equal(manifestBytes, rA.manifest) {
			pA = p
			return p.client, p.done, p.done, p.stop, nil
		}
		mu.Lock()
		bAttempts++
		attempt := bAttempts
		mu.Unlock()
		if attempt == 1 {
			// Replacement died after readiness response, before supervisor consumes outcome.
			p.stop()
			pBDead = p
		}
		return p.client, p.done, p.done, p.stop, nil
	}

	updates := make(chan acceptedRelease)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	sup := &releaseSupervisor{
		start:             startFn,
		publishClient:     h.publishClient,
		publishRelease:    h.publishRelease,
		now:               h.clock,
		after:             h.after,
		drainIdleDuration: defaultDrainIdleDuration,
		drainMaxDuration:  defaultDrainMaxDuration,
		initialBackoff:    time.Second,
		maxBackoff:        time.Minute,
		switchRetry:       time.Minute,
		logOut:            &logBuf,
	}
	go func() {
		sup.run(ctx, rA, updates)
		close(done)
	}()

	h.awaitReleaseCount(2)
	h.awaitClient(pA.client)

	// Send B: first attempt returns an already-dead replacement.
	updates <- rB
	h.awaitTimer(time.Minute)

	h.mu.Lock()
	clients := append([]*http.Client(nil), h.clients...)
	relCount := len(h.releases)
	h.mu.Unlock()
	drainTimers := h.countTimers(defaultDrainIdleDuration) + h.countTimers(defaultDrainMaxDuration)
	if pA.dead() {
		t.Fatal("healthy proxy A was stopped by a dead replacement")
	}
	if len(clients) != 2 || clients[1] != pA.client {
		t.Fatalf("dead replacement displaced healthy client: %v (dead=%p)", clients, pBDead.client)
	}
	if relCount != 2 {
		t.Fatalf("dead replacement emitted release status: count=%d, want 2", relCount)
	}
	if drainTimers != 0 {
		t.Fatalf("healthy proxy A entered drain (%d timers) on dead replacement", drainTimers)
	}
	if !strings.Contains(logBuf.String(), "privatemode.release_switch_failed") {
		t.Fatalf("expected switch failure log for dead replacement, got %q", logBuf.String())
	}

	// Retry after switchRetry succeeds with live B and switches cleanly.
	h.awaitAndFireTimer(time.Minute)
	relB := h.awaitReleaseCount(3)
	if relB.status.Tag != "v1.70.0" || !relB.switched {
		t.Fatalf("retry after dead replacement gave %+v, want v1.70.0 switched=true", relB)
	}

	cancel()
	<-done

	t.Run("dead initial boot start is never published", func(t *testing.T) {
		h2 := newSwitchTestHarness(t)
		attempts := 0
		var liveBoot *fakeProxy
		startBoot := func(_ context.Context, _ []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			attempts++
			p := newFakeProxy(port, rA.sha256)
			if attempts == 1 {
				p.stop()
				return p.client, p.done, p.done, p.stop, nil
			}
			liveBoot = p
			return p.client, p.done, p.done, p.stop, nil
		}
		ctx2, cancel2 := context.WithCancel(context.Background())
		done2 := make(chan struct{})
		sup2 := &releaseSupervisor{
			start:             startBoot,
			publishClient:     h2.publishClient,
			publishRelease:    h2.publishRelease,
			now:               h2.clock,
			after:             h2.after,
			drainIdleDuration: defaultDrainIdleDuration,
			drainMaxDuration:  defaultDrainMaxDuration,
			initialBackoff:    time.Second,
			maxBackoff:        time.Minute,
			switchRetry:       time.Minute,
			logOut:            io.Discard,
		}
		go func() {
			sup2.run(ctx2, rA, nil)
			close(done2)
		}()
		h2.awaitTimer(time.Second)
		h2.mu.Lock()
		clientsBeforeRetry := append([]*http.Client(nil), h2.clients...)
		h2.mu.Unlock()
		if len(clientsBeforeRetry) != 1 || clientsBeforeRetry[0] != nil {
			t.Fatalf("dead initial boot proxy was published: %v", clientsBeforeRetry)
		}
		h2.awaitAndFireTimer(time.Second)
		h2.awaitReleaseCount(2)
		h2.awaitClient(liveBoot.client)
		cancel2()
		<-done2
	})
}

func TestReleaseSupervisorRollbackDuringDrainSwapsRoles(t *testing.T) {
	t.Run("live draining proxy swaps back at once without starting a third", func(t *testing.T) {
		h := newSwitchTestHarness(t)
		rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
		rA.source = ReleaseSourceCompiled
		rB := makeTestAcceptedRelease("v1.70.0", "manifest-B")

		var startMu sync.Mutex
		startCalls := 0
		startedCh := make(chan *fakeProxy, 8)
		startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			startMu.Lock()
			startCalls++
			startMu.Unlock()
			sum := sha256.Sum256(manifestBytes)
			p := newFakeProxy(port, hex.EncodeToString(sum[:]))
			startedCh <- p
			return p.client, p.done, p.done, p.stop, nil
		}

		updates := make(chan acceptedRelease)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		sup := &releaseSupervisor{
			start:             startFn,
			publishClient:     h.publishClient,
			publishRelease:    h.publishRelease,
			now:               h.clock,
			after:             h.after,
			drainIdleDuration: defaultDrainIdleDuration,
			drainMaxDuration:  defaultDrainMaxDuration,
			initialBackoff:    time.Second,
			maxBackoff:        time.Minute,
			switchRetry:       time.Minute,
			logOut:            io.Discard,
		}
		go func() {
			sup.run(ctx, rA, updates)
			close(done)
		}()

		pA := <-startedCh
		h.awaitReleaseCount(2)

		// Switch to B -> pA is draining, pB is active.
		updates <- rB
		pB := <-startedCh
		h.awaitReleaseCount(3)
		h.awaitClient(pB.client)
		h.awaitTimer(defaultDrainIdleDuration)

		// Rollback to A while pA is still draining and alive!
		updates <- rA
		relBack := h.awaitReleaseCount(4)
		if relBack.status.Tag != "v1.69.0" || !relBack.switched {
			t.Fatalf("rollback swap release = %+v, want v1.69.0 switched=true", relBack)
		}
		h.awaitClient(pA.client)

		startMu.Lock()
		calls := startCalls
		startMu.Unlock()
		if calls != 2 {
			t.Fatalf("rollback during drain started a third proxy: startCalls=%d, want 2", calls)
		}
		if pA.dead() || pB.dead() {
			t.Fatalf("proxies died during role swap: pA.dead=%v pB.dead=%v", pA.dead(), pB.dead())
		}

		// Verify zero nil gaps across all switches and swaps.
		h.mu.Lock()
		clients := append([]*http.Client(nil), h.clients...)
		h.mu.Unlock()
		if len(clients) != 4 || clients[0] != nil || clients[1] != pA.client || clients[2] != pB.client || clients[3] != pA.client {
			t.Fatalf("unexpected client sequence: %v", clients)
		}

		// Firing the stale idle timer from pA's old drain must NOT stop pA (now active),
		// and firing pB's new 2m idle timer stops pB while keeping pA alive!
		h.awaitAndFireTimer(defaultDrainIdleDuration)
		if pA.dead() {
			t.Fatal("stale drain timer stopped promoted proxy pA")
		}
		h.awaitAndFireTimer(defaultDrainIdleDuration)
		select {
		case <-pB.done:
		case <-time.After(2 * time.Minute):
			t.Fatal("swapped-out proxy pB was not drained and stopped")
		}
		if pA.dead() {
			t.Fatal("promoted proxy pA stopped when pB drained")
		}

		cancel()
		<-done
	})

	t.Run("dead draining proxy starts a fresh proxy on rollback", func(t *testing.T) {
		h := newSwitchTestHarness(t)
		rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
		rA.source = ReleaseSourceCompiled
		rB := makeTestAcceptedRelease("v1.70.0", "manifest-B")

		startedCh := make(chan *fakeProxy, 8)
		startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			sum := sha256.Sum256(manifestBytes)
			p := newFakeProxy(port, hex.EncodeToString(sum[:]))
			startedCh <- p
			return p.client, p.done, p.done, p.stop, nil
		}

		updates := make(chan acceptedRelease)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		sup := &releaseSupervisor{
			start:             startFn,
			publishClient:     h.publishClient,
			publishRelease:    h.publishRelease,
			now:               h.clock,
			after:             h.after,
			drainIdleDuration: defaultDrainIdleDuration,
			drainMaxDuration:  defaultDrainMaxDuration,
			initialBackoff:    time.Second,
			maxBackoff:        time.Minute,
			switchRetry:       time.Minute,
			logOut:            io.Discard,
		}
		go func() {
			sup.run(ctx, rA, updates)
			close(done)
		}()

		pA := <-startedCh
		h.awaitReleaseCount(2)
		updates <- rB
		pB := <-startedCh
		h.awaitReleaseCount(3)

		// Kill draining pA, then roll back to A -> must start a fresh pA2 on 18489!
		pA.stop()
		updates <- rA
		pA2 := <-startedCh
		if pA2.port != 18489 || pA2.sha256 != rA.sha256 {
			t.Fatalf("fresh rollback proxy = port %d sha %s, want 18489 / %s", pA2.port, pA2.sha256, rA.sha256)
		}
		rel := h.awaitReleaseCount(4)
		if rel.status.Tag != "v1.69.0" || !rel.switched {
			t.Fatalf("fresh rollback release = %+v", rel)
		}
		h.awaitClient(pA2.client)
		if pB.dead() {
			t.Fatal("pB should enter drain, not die immediately")
		}

		cancel()
		<-done
	})
}

type controllableBody struct {
	mu      sync.Mutex
	chunks  [][]byte
	gate    chan struct{}
	closed  bool
	readErr error
}

func (b *controllableBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if len(b.chunks) > 0 {
		ch := b.chunks[0]
		b.chunks = b.chunks[1:]
		b.mu.Unlock()
		n := copy(p, ch)
		return n, nil
	}
	gate := b.gate
	readErr := b.readErr
	b.mu.Unlock()
	if gate != nil {
		<-gate
	}
	if readErr != nil {
		return 0, readErr
	}
	return 0, io.EOF
}

func (b *controllableBody) Close() error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	return nil
}

func TestReleaseSupervisorDrainTracksInFlightIdleAndMaxCap(t *testing.T) {
	t.Run("active stream keeps draining proxy alive until 2m after body closes or hits EOF", func(t *testing.T) {
		h := newSwitchTestHarness(t)
		r1 := makeTestAcceptedRelease("v1.69.0", "m1")
		r1.source = ReleaseSourceCompiled
		r2 := makeTestAcceptedRelease("v1.70.0", "m2")

		streamGate := make(chan struct{})
		lateReqGate := make(chan struct{})
		reqCount := 0
		var reqMu sync.Mutex

		rt := stubRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			reqMu.Lock()
			reqCount++
			n := reqCount
			reqMu.Unlock()
			switch n {
			case 1:
				// Long streaming request (like a 20m Fusion stream), finishes by reading to EOF.
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       &controllableBody{chunks: [][]byte{[]byte("chunk")}, gate: streamGate},
				}, nil
			case 2:
				// Request that fails with a transport error (must immediately drop count to 0).
				return nil, errors.New("upstream error")
			default:
				// Late request during 2m idle window, finishes by Close().
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       &controllableBody{gate: lateReqGate},
				}, nil
			}
		})

		startedCh := make(chan *fakeProxy, 4)
		startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			sum := sha256.Sum256(manifestBytes)
			p := newFakeProxyWithTransport(port, hex.EncodeToString(sum[:]), rt)
			startedCh <- p
			return p.client, p.done, p.done, p.stop, nil
		}

		updates := make(chan acceptedRelease)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		sup := &releaseSupervisor{
			start:             startFn,
			publishClient:     h.publishClient,
			publishRelease:    h.publishRelease,
			now:               h.clock,
			after:             h.after,
			drainIdleDuration: defaultDrainIdleDuration,
			drainMaxDuration:  defaultDrainMaxDuration,
			initialBackoff:    time.Second,
			maxBackoff:        time.Minute,
			switchRetry:       time.Minute,
			logOut:            io.Discard,
		}
		go func() {
			sup.run(ctx, r1, updates)
			close(done)
		}()

		p1 := <-startedCh
		h.awaitReleaseCount(2)

		// Start a long-running streaming request on p1 BEFORE switching!
		req1, _ := http.NewRequest(http.MethodPost, BaseURL+"/chat/completions", nil)
		resp1, err := p1.client.Do(req1)
		if err != nil {
			t.Fatalf("req1 failed: %v", err)
		}
		buf := make([]byte, 16)
		if n, err := resp1.Body.Read(buf); err != nil || n == 0 {
			t.Fatalf("first chunk read: n=%d err=%v", n, err)
		}

		// Switch to r2 -> p1 enters drain while req1 is still streaming!
		updates <- r2
		p2 := <-startedCh
		h.awaitReleaseCount(3)
		h.awaitClient(p2.client)
		// Only the 35m max drain timer should be armed; NO 2m idle timer while req1 is in flight!
		h.awaitTimer(defaultDrainMaxDuration)
		updates <- r2 // sync supervisor loop
		if got := h.countTimers(defaultDrainIdleDuration); got != 0 {
			t.Fatalf("2m idle timer armed while request is in flight (%d)", got)
		}
		if p1.dead() {
			t.Fatal("draining proxy p1 stopped while stream was in flight")
		}

		// A second request that fails with transport error must not wedge count.
		req2, _ := http.NewRequest(http.MethodPost, BaseURL+"/chat/completions", nil)
		if _, err := p1.client.Do(req2); err == nil {
			t.Fatal("expected req2 transport error")
		}

		// Finish req1 by reading to io.EOF (WITHOUT calling Close yet!).
		close(streamGate)
		if _, err := resp1.Body.Read(buf); !errors.Is(err, io.EOF) {
			t.Fatalf("expected io.EOF, got %v", err)
		}

		// Now in-flight count is 0 -> 2m idle timer MUST be armed!
		h.awaitTimer(defaultDrainIdleDuration)
		if p1.dead() {
			t.Fatal("p1 stopped before 2m idle elapsed")
		}

		// Before 2m expires, a late request arrives on p1 and closes its body!
		req3, _ := http.NewRequest(http.MethodPost, BaseURL+"/chat/completions", nil)
		resp3, err := p1.client.Do(req3)
		if err != nil {
			t.Fatalf("req3 failed: %v", err)
		}
		// Fire the OLD 2m idle timer while req3 is in flight: p1 must NOT stop!
		h.fireOldestTimer(defaultDrainIdleDuration)
		updates <- r2 // sync supervisor loop
		if p1.dead() {
			t.Fatal("stale 2m idle timer stopped p1 while late req3 was in flight")
		}

		// Close req3 body (without reading to EOF!) -> count returns to 0, fresh 2m idle timer armed!
		_ = resp3.Body.Close()
		h.awaitTimer(defaultDrainIdleDuration)
		if p1.dead() {
			t.Fatal("p1 stopped before fresh 2m idle elapsed")
		}

		// Fire fresh 2m idle timer -> p1 stops now!
		h.awaitAndFireTimer(defaultDrainIdleDuration)
		select {
		case <-p1.done:
		case <-time.After(2 * time.Minute):
			t.Fatal("p1 did not stop after 2m with no in-flight requests")
		}
		_ = resp1.Body.Close() // closing after EOF must be idempotent

		cancel()
		<-done
	})

	t.Run("hard 65-minute cap stops draining proxy even with stuck request", func(t *testing.T) {
		h := newSwitchTestHarness(t)
		r1 := makeTestAcceptedRelease("v1.69.0", "m1")
		r1.source = ReleaseSourceCompiled
		r2 := makeTestAcceptedRelease("v1.70.0", "m2")

		stuckGate := make(chan struct{})
		defer close(stuckGate)
		rt := stubRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       &controllableBody{gate: stuckGate},
			}, nil
		})

		startedCh := make(chan *fakeProxy, 4)
		startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			sum := sha256.Sum256(manifestBytes)
			p := newFakeProxyWithTransport(port, hex.EncodeToString(sum[:]), rt)
			startedCh <- p
			return p.client, p.done, p.done, p.stop, nil
		}

		updates := make(chan acceptedRelease)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		sup := &releaseSupervisor{
			start:             startFn,
			publishClient:     h.publishClient,
			publishRelease:    h.publishRelease,
			now:               h.clock,
			after:             h.after,
			drainIdleDuration: defaultDrainIdleDuration,
			drainMaxDuration:  defaultDrainMaxDuration,
			initialBackoff:    time.Second,
			maxBackoff:        time.Minute,
			switchRetry:       time.Minute,
			logOut:            io.Discard,
		}
		go func() {
			sup.run(ctx, r1, updates)
			close(done)
		}()

		p1 := <-startedCh
		h.awaitReleaseCount(2)

		req, _ := http.NewRequest(http.MethodPost, BaseURL+"/chat/completions", nil)
		resp, err := p1.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()

		updates <- r2
		<-startedCh
		h.awaitReleaseCount(3)

		// Fire 65-minute hard cap -> p1 MUST stop despite stuck request!
		h.awaitAndFireTimer(65 * time.Minute)
		select {
		case <-p1.done:
		case <-time.After(2 * time.Minute):
			t.Fatal("p1 did not stop at 65-minute hard drain cap")
		}

		cancel()
		<-done
	})
}

func TestReleaseSupervisorProxiesOutlivePollContextUntilProxyContextCancels(t *testing.T) {
	h := newSwitchTestHarness(t)
	r1 := makeTestAcceptedRelease("v1.69.0", "m1")
	r1.source = ReleaseSourceCompiled
	r2 := makeTestAcceptedRelease("v1.70.0", "m2")
	r3 := makeTestAcceptedRelease("v1.71.0", "m3")

	startedCh := make(chan *fakeProxy, 8)
	startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
		sum := sha256.Sum256(manifestBytes)
		p := newFakeProxy(port, hex.EncodeToString(sum[:]))
		startedCh <- p
		return p.client, p.done, p.done, p.stop, nil
	}

	updates := make(chan acceptedRelease)
	proxyCtx, cancelProxies := context.WithCancel(context.Background())
	pollCtx, cancelPoll := context.WithCancel(context.Background())
	done := make(chan struct{})
	sup := &releaseSupervisor{
		start:             startFn,
		publishClient:     h.publishClient,
		publishRelease:    h.publishRelease,
		now:               h.clock,
		after:             h.after,
		drainIdleDuration: defaultDrainIdleDuration,
		drainMaxDuration:  defaultDrainMaxDuration,
		initialBackoff:    time.Second,
		maxBackoff:        time.Minute,
		switchRetry:       time.Minute,
		logOut:            io.Discard,
	}
	go func() {
		sup.runWithContexts(proxyCtx, pollCtx, r1, updates, nil)
		close(done)
	}()

	p1 := <-startedCh
	h.awaitReleaseCount(2)
	updates <- r2
	p2 := <-startedCh
	h.awaitReleaseCount(3)

	// Cancel signal/poll context (entering shutdown grace period):
	// both p1 (draining) and p2 (active) MUST stay alive, and a new release r3
	// must NOT start a third proxy during shutdown.
	cancelPoll()
	updates <- r3
	updates <- r3
	if p1.dead() || p2.dead() {
		t.Fatalf("proxies died when signal/poll context canceled: p1=%v p2=%v", p1.dead(), p2.dead())
	}
	select {
	case unexpected := <-startedCh:
		t.Fatalf("started proxy on port %d during shutdown grace period", unexpected.port)
	default:
	}

	// End of grace period: cancel proxyCtx -> both proxies stop and supervisor exits.
	cancelProxies()
	select {
	case <-done:
	case <-time.After(2 * time.Minute):
		t.Fatal("supervisor did not exit after proxyCtx canceled")
	}
	if !p1.dead() || !p2.dead() {
		t.Fatalf("proxies left running after proxyCtx canceled: p1=%v p2=%v", p1.dead(), p2.dead())
	}
}

func TestReleasePollerAndSupervisorPropagateLastCheckVisibility(t *testing.T) {
	limits, err := compileEmbeddedLimits()
	if err != nil {
		t.Fatal(err)
	}
	m70 := editManifest(t, manifest, func(m map[string]any) {
		for _, v := range m["Policies"].(map[string]any) {
			pm := v.(map[string]any)
			pm["WorkloadSecretID"] = strings.ReplaceAll(pm["WorkloadSecretID"].(string), "continuum-689d49", "continuum-aaaaaa")
		}
	})

	var responseStatus int
	var responseBody []byte
	client := &http.Client{Transport: stubRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: responseStatus,
			Header:     make(http.Header),
			Body:       io.NopCloser(bytes.NewReader(responseBody)),
		}, nil
	})}
	poller := newReleasePoller(client, limits)
	poller.logOut = io.Discard

	// 1. 503 with structured fixed-vocabulary check failure forwards last_check/last_check_at.
	responseStatus = http.StatusServiceUnavailable
	responseBody = []byte(`{"error":"privatemode attestations fetch failed","last_check":"privatemode attestations fetch failed","last_check_at":"2026-12-20T12:00:00Z"}`)
	rel, cs, err := poller.pollOnceWithStatus(context.Background())
	if err != nil || rel != nil || cs == nil || cs.lastCheck != "privatemode attestations fetch failed" || cs.lastCheckAt != "2026-12-20T12:00:00Z" {
		t.Fatalf("503 check visibility got rel=%v cs=%+v err=%v", rel, cs, err)
	}

	// 2. 200 with verified v1.70.0 and last_check="ok".
	responseStatus = http.StatusOK
	responseBody = encodeSidecarReleaseWithCheck(t, m70, "", "v1.70.0", "2026-12-20T12:01:00Z", "ok", "2026-12-20T12:01:05Z")
	rel, cs, err = poller.pollOnceWithStatus(context.Background())
	if err != nil || rel == nil || rel.lastCheck != "ok" || rel.lastCheckAt != "2026-12-20T12:01:05Z" || cs == nil {
		t.Fatalf("200 ok got rel=%+v cs=%+v err=%v", rel, cs, err)
	}

	// 3. Subsequent sidecar check failure keeps v1.70.0 (rel == nil) but returns updated check status!
	responseBody = encodeSidecarReleaseWithCheck(t, m70, "", "v1.70.0", "2026-12-20T12:01:00Z", "privatemode release verification failed", "2026-12-20T12:03:00Z")
	rel2, cs2, err := poller.pollOnceWithStatus(context.Background())
	if err != nil || rel2 != nil || cs2 == nil || cs2.lastCheck != "privatemode release verification failed" || cs2.lastCheckAt != "2026-12-20T12:03:00Z" {
		t.Fatalf("subsequent check failure got rel=%+v cs=%+v err=%v", rel2, cs2, err)
	}

	// 4. Untrusted/arbitrary last_check is refused.
	responseBody = encodeSidecarReleaseWithCheck(t, m70, "", "v1.70.0", "2026-12-20T12:01:00Z", "untrusted raw upstream text", "2026-12-20T12:04:00Z")
	if _, _, err := poller.pollOnceWithStatus(context.Background()); refusalReason(err) != "sidecar_invalid_last_check" {
		t.Fatalf("untrusted last_check err=%v, want sidecar_invalid_last_check", err)
	}

	// 5. Supervisor updates ReleaseStatus.LastCheck/LastCheckAt on checks channel without switching!
	h := newSwitchTestHarness(t)
	r1 := makeTestAcceptedRelease("v1.69.0", "m1")
	r1.source = ReleaseSourceCompiled
	checks := make(chan sidecarCheckStatus)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	sup := &releaseSupervisor{
		start: func(_ context.Context, _ []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			p := newFakeProxy(port, r1.sha256)
			return p.client, p.done, p.done, p.stop, nil
		},
		publishClient:     h.publishClient,
		publishRelease:    h.publishRelease,
		now:               h.clock,
		after:             h.after,
		drainIdleDuration: defaultDrainIdleDuration,
		drainMaxDuration:  defaultDrainMaxDuration,
		initialBackoff:    time.Second,
		maxBackoff:        time.Minute,
		switchRetry:       time.Minute,
		logOut:            io.Discard,
	}
	go func() {
		sup.runWithContexts(ctx, ctx, r1, nil, checks)
		close(done)
	}()
	h.awaitReleaseCount(2)
	checks <- *cs2
	updated := h.awaitReleaseCount(3)
	if updated.switched || updated.status.LastCheck != cs2.lastCheck || updated.status.LastCheckAt != cs2.lastCheckAt {
		t.Fatalf("check status update = %+v, want switched=false and %+v", updated, *cs2)
	}
	cancel()
	<-done
}

func TestReleaseSupervisorSidecarCheckAfterCrashRepublishesLastPublishedRelease(t *testing.T) {
	h := newSwitchTestHarness(t)
	rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
	rA.source = ReleaseSourceCompiled
	rB := makeTestAcceptedRelease("v1.70.0", "manifest-B")

	var mu sync.Mutex
	failBStarts := false
	startedCh := make(chan *fakeProxy, 8)
	startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
		mu.Lock()
		shouldFail := failBStarts && bytes.Equal(manifestBytes, rB.manifest)
		mu.Unlock()
		if shouldFail {
			return nil, nil, nil, nil, errors.New("synthetic restart failure")
		}
		sum := sha256.Sum256(manifestBytes)
		p := newFakeProxy(port, hex.EncodeToString(sum[:]))
		startedCh <- p
		return p.client, p.done, p.done, p.stop, nil
	}

	updates := make(chan acceptedRelease)
	checks := make(chan sidecarCheckStatus)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	sup := &releaseSupervisor{
		start:             startFn,
		publishClient:     h.publishClient,
		publishRelease:    h.publishRelease,
		now:               h.clock,
		after:             h.after,
		drainIdleDuration: defaultDrainIdleDuration,
		drainMaxDuration:  defaultDrainMaxDuration,
		initialBackoff:    time.Second,
		maxBackoff:        time.Minute,
		switchRetry:       time.Minute,
		logOut:            io.Discard,
	}
	go func() {
		sup.runWithContexts(ctx, ctx, rA, updates, checks)
		close(done)
	}()

	// Boot compiled A, then switch to signed B.
	<-startedCh
	h.awaitReleaseCount(2)
	updates <- rB
	pB := <-startedCh
	relB := h.awaitReleaseCount(3)
	if relB.status.Tag != "v1.70.0" || relB.status.Source != ReleaseSourceSigned || !relB.switched {
		t.Fatalf("switch to B = %+v, want v1.70.0 signed switched=true", relB)
	}

	// Crash B -> active becomes nil during restart backoff.
	mu.Lock()
	failBStarts = true
	mu.Unlock()
	pB.stop()
	h.awaitClient(nil)
	h.awaitTimer(time.Second)

	// Sidecar check arrives while active == nil: must republish B (NOT compiled A!).
	checks <- sidecarCheckStatus{lastCheck: "ok", lastCheckAt: "2026-12-20T12:05:00Z"}
	afterCrash := h.awaitReleaseCount(4)
	if afterCrash.switched ||
		afterCrash.status.Tag != "v1.70.0" ||
		afterCrash.status.SHA256 != rB.sha256 ||
		afterCrash.status.Source != ReleaseSourceSigned ||
		afterCrash.status.LastCheck != "ok" ||
		afterCrash.status.LastCheckAt != "2026-12-20T12:05:00Z" {
		t.Fatalf("check after crash published %+v, want signed B with switched=false", afterCrash)
	}

	// Repeated restart failure keeps active == nil; another check still republishes B.
	h.awaitAndFireTimer(time.Second)
	h.awaitTimer(2 * time.Second)
	checks <- sidecarCheckStatus{lastCheck: "privatemode manifest fetch failed", lastCheckAt: "2026-12-20T12:07:00Z"}
	afterRetryFail := h.awaitReleaseCount(5)
	if afterRetryFail.switched ||
		afterRetryFail.status.Tag != "v1.70.0" ||
		afterRetryFail.status.SHA256 != rB.sha256 ||
		afterRetryFail.status.Source != ReleaseSourceSigned ||
		afterRetryFail.status.LastCheck != "privatemode manifest fetch failed" ||
		afterRetryFail.status.LastCheckAt != "2026-12-20T12:07:00Z" {
		t.Fatalf("check after repeated restart failure published %+v, want signed B", afterRetryFail)
	}

	cancel()
	<-done
}

func TestReleaseSupervisorBufferedSupersedingReleaseDrainedBeforePublishingStart(t *testing.T) {
	// Run enough trials inside synctest that both updates and startResultCh
	// are simultaneously buffered on select entry; without draining releases
	// first, select picks startResultCh ~50% of the time per trial.
	for iter := range 32 {
		synctest.Test(t, func(t *testing.T) {
			rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
			rA.source = ReleaseSourceCompiled
			rB := makeTestAcceptedRelease("v1.70.0", "manifest-B")
			rC := makeTestAcceptedRelease("v1.71.0", "manifest-C")

			streamGate := make(chan struct{})
			defer close(streamGate)
			rt := stubRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       &controllableBody{gate: streamGate},
				}, nil
			})

			bStarted := make(chan struct{})
			releaseB := make(chan struct{})
			cStarted := make(chan *fakeProxy, 1)
			var pA, pB *fakeProxy

			startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
				sum := sha256.Sum256(manifestBytes)
				p := newFakeProxyWithTransport(port, hex.EncodeToString(sum[:]), rt)
				switch {
				case bytes.Equal(manifestBytes, rA.manifest):
					pA = p
					return p.client, p.done, p.done, p.stop, nil
				case bytes.Equal(manifestBytes, rB.manifest):
					pB = p
					close(bStarted)
					<-releaseB
					return p.client, p.done, p.done, p.stop, nil
				default:
					cStarted <- p
					return p.client, p.done, p.done, p.stop, nil
				}
			}

			var mu sync.Mutex
			pauseOnCheck := false
			pausedInCheck := make(chan struct{})
			resumeCheck := make(chan struct{})
			var publishedClients []*http.Client
			var publishedTags []string

			updates := make(chan acceptedRelease, 1)
			checks := make(chan sidecarCheckStatus, 1)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			sup := &releaseSupervisor{
				start: startFn,
				publishClient: func(c *http.Client) {
					mu.Lock()
					publishedClients = append(publishedClients, c)
					mu.Unlock()
				},
				publishRelease: func(st ReleaseStatus, _ bool) {
					mu.Lock()
					publishedTags = append(publishedTags, st.Tag)
					shouldPause := pauseOnCheck
					pauseOnCheck = false
					mu.Unlock()
					if shouldPause {
						close(pausedInCheck)
						<-resumeCheck
					}
				},
				now:               time.Now,
				after:             time.After,
				drainIdleDuration: defaultDrainIdleDuration,
				drainMaxDuration:  defaultDrainMaxDuration,
				initialBackoff:    time.Second,
				maxBackoff:        time.Minute,
				switchRetry:       time.Minute,
				logOut:            io.Discard,
			}
			go func() {
				sup.runWithContexts(ctx, ctx, rA, updates, checks)
				close(done)
			}()

			synctest.Wait()
			// Hold a long-running stream open on A so A cannot finish draining quickly.
			req, _ := http.NewRequest(http.MethodPost, BaseURL+"/chat/completions", nil)
			resp, err := pA.client.Do(req)
			if err != nil {
				t.Fatalf("iter %d: start stream on A: %v", iter, err)
			}
			defer resp.Body.Close()

			// Begin starting B.
			updates <- rB
			<-bStarted
			synctest.Wait()

			// Pause the supervisor goroutine inside its publishRelease callback via checks.
			mu.Lock()
			pauseOnCheck = true
			mu.Unlock()
			checks <- sidecarCheckStatus{lastCheck: "ok", lastCheckAt: "2026-12-20T12:00:00Z"}
			<-pausedInCheck

			// While supervisor is paused outside select:
			// 1) let B finish and enqueue its outcome into startResultCh,
			// 2) synctest.Wait() guarantees startResultCh is populated,
			// 3) buffer superseding release C into updates.
			close(releaseB)
			synctest.Wait()
			updates <- rC

			// Resume supervisor: both updates (C) and startResultCh (B) are buffered!
			close(resumeCheck)
			pC := <-cStarted
			synctest.Wait()

			if !pB.dead() {
				t.Fatalf("iter %d: superseded proxy B was not stopped", iter)
			}
			if pC.port != secondaryProxyPort || pC.sha256 != rC.sha256 {
				t.Fatalf("iter %d: unexpected pC port=%d sha=%s", iter, pC.port, pC.sha256)
			}
			mu.Lock()
			clients := append([]*http.Client(nil), publishedClients...)
			tags := append([]string(nil), publishedTags...)
			mu.Unlock()
			for _, c := range clients {
				if c == pB.client {
					t.Fatalf("iter %d: buffered superseding release C was displaced by B (tags=%v)", iter, tags)
				}
			}
			if tags[len(tags)-1] != "v1.71.0" {
				t.Fatalf("iter %d: final published tag = %q, want v1.71.0 (all=%v)", iter, tags[len(tags)-1], tags)
			}

			cancel()
			<-done
		})
	}
}

type splitExitProxy struct {
	client *http.Client
	port   int
	sha256 string
	exited chan struct{}
	done   chan struct{}

	exitOnce sync.Once
	doneOnce sync.Once
}

func newSplitExitProxy(port int, sha string) *splitExitProxy {
	return &splitExitProxy{
		client: &http.Client{},
		port:   port,
		sha256: sha,
		exited: make(chan struct{}),
		done:   make(chan struct{}),
	}
}

func (p *splitExitProxy) markExited() {
	p.exitOnce.Do(func() { close(p.exited) })
}

func (p *splitExitProxy) finishCleanup() {
	p.markExited()
	p.doneOnce.Do(func() { close(p.done) })
}

func TestReleaseSupervisorUsesExitedForDeathAndRestartAndDoneForCleanup(t *testing.T) {
	t.Run("already exited replacement during cleanup is refused without blocking on done", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
			rA.source = ReleaseSourceCompiled
			rB := makeTestAcceptedRelease("v1.70.0", "manifest-B")

			var pA, pBDead *splitExitProxy
			bAttempts := 0
			startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
				sum := sha256.Sum256(manifestBytes)
				p := newSplitExitProxy(port, hex.EncodeToString(sum[:]))
				if bytes.Equal(manifestBytes, rA.manifest) {
					pA = p
					return p.client, p.exited, p.done, p.finishCleanup, nil
				}
				bAttempts++
				if bAttempts == 1 {
					// Child exited right after readiness, but cleanup (done) is still in progress!
					p.markExited()
					pBDead = p
					return p.client, p.exited, p.done, p.markExited, nil
				}
				return p.client, p.exited, p.done, p.finishCleanup, nil
			}

			var mu sync.Mutex
			var clients []*http.Client
			var releases []ReleaseStatus
			updates := make(chan acceptedRelease)
			checks := make(chan sidecarCheckStatus)
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			sup := &releaseSupervisor{
				start: startFn,
				publishClient: func(c *http.Client) {
					mu.Lock()
					clients = append(clients, c)
					mu.Unlock()
				},
				publishRelease: func(st ReleaseStatus, _ bool) {
					mu.Lock()
					releases = append(releases, st)
					mu.Unlock()
				},
				now:               time.Now,
				after:             time.After,
				drainIdleDuration: defaultDrainIdleDuration,
				drainMaxDuration:  defaultDrainMaxDuration,
				initialBackoff:    time.Second,
				maxBackoff:        time.Minute,
				switchRetry:       time.Minute,
				logOut:            io.Discard,
			}
			go func() {
				sup.runWithContexts(ctx, ctx, rA, updates, checks)
				close(done)
			}()

			synctest.Wait()
			updates <- rB
			synctest.Wait()

			// Replacement exited (exited closed, done STILL OPEN): must NOT be published
			// and supervisor must remain responsive while cleanup is still running.
			checks <- sidecarCheckStatus{lastCheck: "ok", lastCheckAt: "2026-12-20T12:00:00Z"}
			synctest.Wait()

			mu.Lock()
			gotClients := append([]*http.Client(nil), clients...)
			lastRel := releases[len(releases)-1]
			mu.Unlock()
			if len(gotClients) != 2 || gotClients[1] != pA.client {
				t.Fatalf("already-exited replacement during cleanup was published: %v (dead=%p)", gotClients, pBDead.client)
			}
			if lastRel.Tag != "v1.69.0" || lastRel.LastCheck != "ok" {
				t.Fatalf("supervisor blocked or lost active status: %+v", lastRel)
			}

			// Shutdown must wait for pBDead.done cleanup to complete before returning.
			cancel()
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("supervisor returned from shutdown before cleanup done closed")
			default:
			}
			pBDead.finishCleanup()
			<-done
		})
	})

	t.Run("crashed proxy clears client and restarts on same port once exited even while done is open", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			rA := makeTestAcceptedRelease("v1.69.0", "manifest-A")
			rA.source = ReleaseSourceCompiled

			startedCh := make(chan *splitExitProxy, 4)
			attempts := 0
			startFn := func(_ context.Context, _ []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
				attempts++
				p := newSplitExitProxy(port, rA.sha256)
				startedCh <- p
				if attempts == 1 {
					// Stop only marks exited; test explicitly controls cleanup (done).
					return p.client, p.exited, p.done, p.markExited, nil
				}
				return p.client, p.exited, p.done, p.finishCleanup, nil
			}

			var mu sync.Mutex
			var lastClient *http.Client
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			sup := &releaseSupervisor{
				start: startFn,
				publishClient: func(c *http.Client) {
					mu.Lock()
					lastClient = c
					mu.Unlock()
				},
				now:               time.Now,
				after:             time.After,
				drainIdleDuration: defaultDrainIdleDuration,
				drainMaxDuration:  defaultDrainMaxDuration,
				initialBackoff:    time.Second,
				maxBackoff:        time.Minute,
				switchRetry:       time.Minute,
				logOut:            io.Discard,
			}
			go func() {
				sup.runWithContexts(ctx, ctx, rA, nil, nil)
				close(done)
			}()

			p1 := <-startedCh
			synctest.Wait()

			// Process exits (exited closes), while cleanup (done) stays open!
			p1.markExited()
			synctest.Wait()

			mu.Lock()
			cleared := lastClient == nil
			mu.Unlock()
			if !cleared {
				t.Fatal("client was not cleared immediately when exited closed during cleanup")
			}

			// Advance virtual clock by initialBackoff (1s): restart MUST begin on
			// the SAME port (18489) even though p1.done is still open!
			time.Sleep(time.Second)
			p2 := <-startedCh
			if p2.port != p1.port {
				t.Fatalf("restart port = %d, want same port %d", p2.port, p1.port)
			}
			synctest.Wait()
			mu.Lock()
			gotClient := lastClient
			mu.Unlock()
			if gotClient != p2.client {
				t.Fatal("restarted proxy was not published")
			}

			// On shutdown, supervisor waits for p1.done cleanup to finish.
			cancel()
			synctest.Wait()
			select {
			case <-done:
				t.Fatal("supervisor exited before prior crashed proxy cleanup finished")
			default:
			}
			p1.finishCleanup()
			<-done
		})
	})
}

func TestDefaultDrainIdleDurationCoversPreSendGap(t *testing.T) {
	// internal/llm cannot be imported here (it imports internal/privatemode).
	// Documented literal mirrors internal/llm/multimodal.go:imageFetchTimeout (15s),
	// and internal/llm/privatemode_test.go asserts the relation against the real constant.
	const documentedImageFetchTimeout = 15 * time.Second
	if DefaultDrainIdleDuration != 6*time.Minute {
		t.Fatalf("DefaultDrainIdleDuration = %s, want 6m", DefaultDrainIdleDuration)
	}
	if DefaultDrainIdleDuration <= documentedImageFetchTimeout {
		t.Fatalf("DefaultDrainIdleDuration (%s) must exceed documented imageFetchTimeout (%s)", DefaultDrainIdleDuration, documentedImageFetchTimeout)
	}
}

func TestReleaseSupervisorDrainReleasesOnCanceledAbandonedBody(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r1 := makeTestAcceptedRelease("v1.69.0", "m1")
		r1.source = ReleaseSourceCompiled
		r2 := makeTestAcceptedRelease("v1.70.0", "m2")

		stuckGate := make(chan struct{})
		defer close(stuckGate)
		rt := stubRoundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       &controllableBody{gate: stuckGate},
			}, nil
		})

		startedCh := make(chan *fakeProxy, 4)
		startFn := func(_ context.Context, manifestBytes []byte, port int) (*http.Client, <-chan struct{}, <-chan struct{}, func(), error) {
			sum := sha256.Sum256(manifestBytes)
			p := newFakeProxyWithTransport(port, hex.EncodeToString(sum[:]), rt)
			startedCh <- p
			return p.client, p.done, p.done, p.stop, nil
		}

		updates := make(chan acceptedRelease)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		sup := &releaseSupervisor{
			start:             startFn,
			now:               time.Now,
			after:             time.After,
			drainIdleDuration: defaultDrainIdleDuration,
			drainMaxDuration:  defaultDrainMaxDuration,
			initialBackoff:    time.Second,
			maxBackoff:        time.Minute,
			switchRetry:       time.Minute,
			logOut:            io.Discard,
		}
		go func() {
			sup.run(ctx, r1, updates)
			close(done)
		}()

		p1 := <-startedCh
		synctest.Wait()

		// Issue request, receive headers, and abandon the body consumer (no Read/Close).
		reqCtx, cancelReq := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, BaseURL+"/chat/completions", nil)
		resp, err := p1.client.Do(req)
		if err != nil {
			t.Fatalf("req failed: %v", err)
		}
		defer resp.Body.Close()

		// Switch to r2 -> p1 begins draining. Even after 10 minutes with the body
		// stalled and uncanceled, p1 must remain alive.
		updates <- r2
		<-startedCh
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if p1.dead() {
			t.Fatal("p1 stopped while request was still in flight")
		}

		// Cancel request context without touching resp.Body: count drops to 0,
		// so the 6-minute drain idle period starts now (NOT immediate stop!).
		cancelReq()
		time.Sleep(defaultDrainIdleDuration - time.Second)
		synctest.Wait()
		if p1.dead() {
			t.Fatal("p1 stopped before 6-minute drain idle period elapsed after cancel")
		}

		// Crossing the 6-minute idle boundary stops p1 (long before the 35m max cap).
		time.Sleep(time.Second)
		synctest.Wait()
		if !p1.dead() {
			t.Fatal("p1 did not stop after 6-minute idle period following request cancellation")
		}

		cancel()
		<-done
	})
}

func TestSuperviseWithReleasesStopsPollerWhenEitherContextEnds(t *testing.T) {
	t.Run("poller stops when proxy context ends while poll context stays live", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			reqStarted := make(chan struct{}, 1)
			reqCtxDone := make(chan struct{}, 1)
			sidecarClient := &http.Client{Transport: stubRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				select {
				case reqStarted <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				select {
				case reqCtxDone <- struct{}{}:
				default:
				}
				return nil, r.Context().Err()
			})}

			proxyCtx, cancelProxy := context.WithCancel(context.Background())
			pollCtx, cancelPoll := context.WithCancel(context.Background())
			defer cancelPoll()

			supDone := make(chan struct{})
			go func() {
				SuperviseWithReleases(proxyCtx, SuperviseOptions{
					PollContext:   pollCtx,
					SidecarClient: sidecarClient,
				})
				close(supDone)
			}()

			<-reqStarted
			cancelProxy()
			<-supDone
			<-reqCtxDone
		})
	})

	t.Run("poller stops when poll context ends while proxy context stays live", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			reqStarted := make(chan struct{}, 1)
			reqCtxDone := make(chan struct{}, 1)
			sidecarClient := &http.Client{Transport: stubRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				select {
				case reqStarted <- struct{}{}:
				default:
				}
				<-r.Context().Done()
				select {
				case reqCtxDone <- struct{}{}:
				default:
				}
				return nil, r.Context().Err()
			})}

			proxyCtx, cancelProxy := context.WithCancel(context.Background())
			defer cancelProxy()
			pollCtx, cancelPoll := context.WithCancel(context.Background())

			supDone := make(chan struct{})
			go func() {
				SuperviseWithReleases(proxyCtx, SuperviseOptions{
					PollContext:   pollCtx,
					SidecarClient: sidecarClient,
				})
				close(supDone)
			}()

			<-reqStarted
			cancelPoll()
			<-reqCtxDone
			synctest.Wait()
			select {
			case <-supDone:
				t.Fatal("supervisor exited when only poll context canceled")
			default:
			}
			cancelProxy()
			<-supDone
		})
	})

	t.Run("poller.run goroutine exits under derivePollerContext when either context cancels", func(t *testing.T) {
		limits, err := compileEmbeddedLimits()
		if err != nil {
			t.Fatal(err)
		}
		for _, cancelFirst := range []string{"proxy", "poll"} {
			t.Run(cancelFirst, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					client := &http.Client{Transport: stubRoundTripFunc(func(*http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: http.StatusServiceUnavailable,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader("")),
						}, nil
					})}
					poller := newReleasePoller(client, limits)
					poller.after = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

					proxyCtx, cancelProxy := context.WithCancel(context.Background())
					defer cancelProxy()
					pollCtx, cancelPoll := context.WithCancel(context.Background())
					defer cancelPoll()

					derived, stopDerived := derivePollerContext(proxyCtx, pollCtx)
					defer stopDerived()

					pollerDone := make(chan struct{})
					go func() {
						poller.run(derived, make(chan acceptedRelease, 1), make(chan sidecarCheckStatus, 1))
						close(pollerDone)
					}()

					synctest.Wait()
					if cancelFirst == "proxy" {
						cancelProxy()
					} else {
						cancelPoll()
					}
					<-pollerDone
				})
			})
		}
	})
}
