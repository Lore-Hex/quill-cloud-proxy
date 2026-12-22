package attestation

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/tinfoilsh/go-sev-guest/abi"
	"github.com/tinfoilsh/go-sev-guest/proto/sevsnp"
	"github.com/tinfoilsh/go-sev-guest/verify/trust"
)

func gzipBytesForTest(t *testing.T, data []byte) []byte {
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

func TestValidateLegacySevReportConstraints(t *testing.T) {
	valOpts := legacySevValidateOptions()
	basePolicy := abi.SnpPolicyToBytes(abi.SnpPolicy{SMT: true})
	baseReport := func() *sevsnp.Report {
		return &sevsnp.Report{
			CurrentMajor:   1,
			CurrentMinor:   55,
			CurrentBuild:   21,
			CommittedMajor: 1,
			CommittedMinor: 55,
			CommittedBuild: 21,
			Policy:         basePolicy,
			PlatformInfo:   0x27, // SMT|TSME|ECC|AliasCheckComplete (bits 0,1,2,5)
		}
	}

	if err := validateLegacySevReportConstraints(baseReport(), valOpts); err != nil {
		t.Fatalf("valid baseline report rejected: %v", err)
	}

	// Higher API version (1.56) with build < 21 passed lexicographical ordering
	// in the fork, but google/go-sev-guest v0.14.1 independently required build >= 21.
	lowBuildHighAPI := baseReport()
	lowBuildHighAPI.CurrentMajor = 1
	lowBuildHighAPI.CurrentMinor = 56
	lowBuildHighAPI.CurrentBuild = 1
	if err := validateLegacySevReportConstraints(lowBuildHighAPI, valOpts); err == nil {
		t.Fatal("API 1.56 build 1 unexpectedly accepted; want independent build >= 21 rejection")
	}

	// Policy bit 25 (PageSwapDisable) was reserved MBZ in google v0.14.1.
	pageSwapPolicy := baseReport()
	pageSwapPolicy.Policy = basePolicy | (1 << 25)
	if err := validateLegacySevReportConstraints(pageSwapPolicy, valOpts); err == nil {
		t.Fatal("policy bit 25 unexpectedly accepted")
	}

	// PlatformInfo bit 6 (IOMMUWriteSafe) was reserved MBZ in google v0.14.1.
	iommuBit := baseReport()
	iommuBit.PlatformInfo = 0x27 | (1 << 6)
	if err := validateLegacySevReportConstraints(iommuBit, valOpts); err == nil {
		t.Fatal("platform_info bit 6 (IOMMUWriteSafe) unexpectedly accepted")
	}

	// PlatformInfo bit 7 (TIOEnabled) was reserved MBZ in google v0.14.1.
	tioBit := baseReport()
	tioBit.PlatformInfo = 0x27 | (1 << 7)
	if err := validateLegacySevReportConstraints(tioBit, valOpts); err == nil {
		t.Fatal("platform_info bit 7 (TIOEnabled) unexpectedly accepted")
	}
}

func TestValidateLegacySevProductAndRoots(t *testing.T) {
	if !bytes.Equal(vcekGenoaCertChain, trust.AskArkGenoaVcekBytes) {
		t.Fatal("embedded genoa_cert_chain.pem differs from trust.AskArkGenoaVcekBytes")
	}

	opts, err := legacySevVerifyOptions()
	if err != nil {
		t.Fatalf("legacySevVerifyOptions(): %v", err)
	}
	if len(opts.TrustedRoots) != 1 || len(opts.TrustedRoots["Genoa"]) != 1 {
		t.Fatalf("TrustedRoots keys = %v, want only Genoa", opts.TrustedRoots)
	}
	if _, ok := opts.TrustedRoots["Milan"]; ok {
		t.Fatal("TrustedRoots unexpectedly contains Milan")
	}
	if _, ok := opts.TrustedRoots["Turin"]; ok {
		t.Fatal("TrustedRoots unexpectedly contains Turin")
	}
	if opts.Product == nil || opts.Product.Name != sevsnp.SevProduct_SEV_PRODUCT_GENOA || opts.Product.GetMachineStepping().GetValue() != 0 {
		t.Fatalf("Product = %+v, want Genoa stepping 0", opts.Product)
	}

	vcekSigner := abi.ComposeSignerInfo(abi.SignerInfo{SigningKey: abi.VcekReportSigner})
	vlekSigner := abi.ComposeSignerInfo(abi.SignerInfo{SigningKey: abi.VlekReportSigner})
	noneSigner := abi.ComposeSignerInfo(abi.SignerInfo{SigningKey: abi.NoneReportSigner})

	for _, tc := range []struct {
		name    string
		report  *sevsnp.Report
		wantErr bool
	}{
		{"v2_no_cpuid_vcek", &sevsnp.Report{Version: 2, SignerInfo: vcekSigner}, false},
		{"v3_genoa_b0_vcek", &sevsnp.Report{Version: 3, SignerInfo: vcekSigner, Cpuid1EaxFms: 0x00a10f10}, false},
		{"v3_genoa_b1_vcek", &sevsnp.Report{Version: 3, SignerInfo: vcekSigner, Cpuid1EaxFms: 0x00a10f11}, false},
		{"v3_milan_b0_rejected", &sevsnp.Report{Version: 3, SignerInfo: vcekSigner, Cpuid1EaxFms: 0x00a00f10}, true},
		{"v3_milan_b1_rejected", &sevsnp.Report{Version: 3, SignerInfo: vcekSigner, Cpuid1EaxFms: 0x00a00f11}, true},
		{"v3_turin_rejected", &sevsnp.Report{Version: 3, SignerInfo: vcekSigner, Cpuid1EaxFms: 0x00b00f20}, true},
		{"v3_unknown_fms_rejected", &sevsnp.Report{Version: 3, SignerInfo: vcekSigner, Cpuid1EaxFms: 0x00010000}, true},
		{"vlek_signer_rejected", &sevsnp.Report{Version: 3, SignerInfo: vlekSigner, Cpuid1EaxFms: 0x00a10f10}, true},
		{"none_signer_rejected", &sevsnp.Report{Version: 3, SignerInfo: noneSigner, Cpuid1EaxFms: 0x00a10f10}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateLegacySevProduct(tc.report)
			if (err != nil) != tc.wantErr {
				t.Fatalf("validateLegacySevProduct(%s) err = %v, wantErr = %v", tc.name, err, tc.wantErr)
			}
		})
	}

	// End-to-end supplied-VCEK path must reject a v3 Milan report before any KDS/root fallback.
	rawMilan := make([]byte, abi.ReportSize)
	binary.LittleEndian.PutUint32(rawMilan[0x00:0x04], abi.ReportVersion3)
	binary.LittleEndian.PutUint64(rawMilan[0x08:0x10], abi.SnpPolicyToBytes(abi.SnpPolicy{SMT: true}))
	binary.LittleEndian.PutUint32(rawMilan[0x34:0x38], abi.SignEcdsaP384Sha384)
	binary.LittleEndian.PutUint32(rawMilan[0x48:0x4C], vcekSigner)
	fam, mod, step := abi.FmsFromCpuid1Eax(0x00a00f11) // Milan-B1
	rawMilan[0x188] = fam
	rawMilan[0x189] = mod
	rawMilan[0x18A] = step
	doc, err := NewDocument(SevGuestV2, rawMilan)
	if err != nil {
		t.Fatalf("NewDocument: %v", err)
	}
	_, err = doc.VerifyWithVCEK([]byte("dummy-vcek"))
	if err == nil || !strings.Contains(err.Error(), "only Genoa is supported") {
		t.Fatalf("VerifyWithVCEK(Milan v3) err = %v, want Genoa-only rejection", err)
	}
}

func TestValidateLegacySevReportEncoding(t *testing.T) {
	validRaw := make([]byte, abi.ReportSize)
	validGz := gzipBytesForTest(t, validRaw)
	validB64 := base64.StdEncoding.EncodeToString(validGz)

	got, err := decodeLegacySevReportBytes(validB64, true)
	if err != nil || len(got) != abi.ReportSize {
		t.Fatalf("decodeLegacySevReportBytes(valid compressed) = (%d, %v), want %d", len(got), err, abi.ReportSize)
	}
	gotUncompressed, err := decodeLegacySevReportBytes(base64.StdEncoding.EncodeToString(validRaw), false)
	if err != nil || len(gotUncompressed) != abi.ReportSize {
		t.Fatalf("decodeLegacySevReportBytes(valid uncompressed) = (%d, %v), want %d", len(gotUncompressed), err, abi.ReportSize)
	}

	// Non-zero trailing padding bits in base64 for a 1-byte input ("AQ==" is canonical, "AR==" has non-zero pad bits).
	secondEmptyMember := append(append([]byte(nil), validGz...), gzipBytesForTest(t, nil)...)
	trailingGarbage := append(append([]byte(nil), validGz...), []byte("junk")...)

	badCompressed := []struct {
		name string
		doc  string
	}{
		{"empty", ""},
		{"trailing_newline_non_canonical_b64", validB64 + "\n"},
		{"embedded_newline_non_canonical_b64", validB64[:4] + "\n" + validB64[4:]},
		{"unpadded_b64", strings.TrimRight(validB64, "=")},
		{"nonzero_pad_bits_b64", "AR=="},
		{"truncated_144_bytes", base64.StdEncoding.EncodeToString(gzipBytesForTest(t, make([]byte, 144)))},
		{"truncated_1183_bytes", base64.StdEncoding.EncodeToString(gzipBytesForTest(t, make([]byte, abi.ReportSize-1)))},
		{"oversized_1185_bytes", base64.StdEncoding.EncodeToString(gzipBytesForTest(t, make([]byte, abi.ReportSize+1)))},
		{"oversized_65536_bytes", base64.StdEncoding.EncodeToString(gzipBytesForTest(t, make([]byte, 1<<16)))},
		{"oversized_65537_bytes", base64.StdEncoding.EncodeToString(gzipBytesForTest(t, make([]byte, (1<<16)+1)))},
		{"trailing_bytes_after_gzip", base64.StdEncoding.EncodeToString(trailingGarbage)},
		{"concatenated_empty_gzip_member", base64.StdEncoding.EncodeToString(secondEmptyMember)},
	}
	for _, tc := range badCompressed {
		t.Run("compressed/"+tc.name, func(t *testing.T) {
			if _, err := decodeLegacySevReportBytes(tc.doc, true); err == nil {
				t.Fatalf("decodeLegacySevReportBytes(%s) unexpectedly succeeded", tc.name)
			}
		})
	}

	for _, tc := range []struct {
		name string
		doc  string
	}{
		{"truncated_1183_bytes", base64.StdEncoding.EncodeToString(make([]byte, abi.ReportSize-1))},
		{"oversized_1185_bytes", base64.StdEncoding.EncodeToString(make([]byte, abi.ReportSize+1))},
	} {
		t.Run("uncompressed/"+tc.name, func(t *testing.T) {
			if _, err := decodeLegacySevReportBytes(tc.doc, false); err == nil {
				t.Fatalf("decodeLegacySevReportBytes(%s) unexpectedly succeeded", tc.name)
			}
		})
	}
}
