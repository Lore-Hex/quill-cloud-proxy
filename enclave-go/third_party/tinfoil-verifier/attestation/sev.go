package attestation

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/tinfoilsh/go-sev-guest/abi"
	"github.com/tinfoilsh/go-sev-guest/kds"
	"github.com/tinfoilsh/go-sev-guest/proto/sevsnp"
	"github.com/tinfoilsh/go-sev-guest/validate"
	"github.com/tinfoilsh/go-sev-guest/verify"
	"github.com/tinfoilsh/go-sev-guest/verify/trust"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/tinfoilsh/tinfoil-go/verifier/util"
)

//go:generate sh -xc "curl -o genoa_cert_chain.pem https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain"
//go:embed genoa_cert_chain.pem
var vcekGenoaCertChain []byte

type getter struct{}

func (*getter) Get(targetURL string) ([]byte, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse URL: %w", err)
	}

	if strings.HasSuffix(u.Path, "/cert_chain") {
		if u.Path == "/vcek/v1/Genoa/cert_chain" {
			return vcekGenoaCertChain, nil
		} else {
			return nil, fmt.Errorf("cert_chain is not supported")
		}
	}

	u.Host = "kds-proxy.tinfoil.sh"
	body, _, err := util.Get(u.String())
	if err != nil {
		return nil, err
	}
	return body, nil
}

var (
	_ trust.HTTPSGetter = &getter{}
)

func decodeLegacySevReportBytes(attestationDoc string, isCompressed bool) ([]byte, error) {
	if attestationDoc == "" {
		return nil, fmt.Errorf("SEV-SNP attestation document is empty")
	}
	attDocBytes, err := base64.StdEncoding.Strict().DecodeString(attestationDoc)
	if err != nil || base64.StdEncoding.EncodeToString(attDocBytes) != attestationDoc {
		return nil, fmt.Errorf("SEV-SNP attestation document is not canonical base64")
	}

	if isCompressed {
		br := bytes.NewReader(attDocBytes)
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		gz.Multistream(false)
		attDocBytes, err = io.ReadAll(io.LimitReader(gz, abi.ReportSize+1))
		if err != nil {
			return nil, err
		}
		if len(attDocBytes) != abi.ReportSize {
			return nil, fmt.Errorf("decompressed SEV-SNP report length is %d bytes, want %d", len(attDocBytes), abi.ReportSize)
		}
		if err := gz.Close(); err != nil {
			return nil, err
		}
		if br.Len() != 0 {
			return nil, fmt.Errorf("trailing %d bytes after gzipped SEV-SNP report", br.Len())
		}
	} else if len(attDocBytes) != abi.ReportSize {
		return nil, fmt.Errorf("SEV-SNP report length is %d bytes, want %d", len(attDocBytes), abi.ReportSize)
	}
	return attDocBytes, nil
}

func legacySevVerifyOptions() (*verify.Options, error) {
	genoaRoot, err := trust.GetDefaultRootCerts("Genoa")
	if err != nil {
		return nil, fmt.Errorf("failed to load embedded Genoa roots: %w", err)
	}
	opts := verify.DefaultOptions()
	opts.Getter = &getter{}
	opts.Product = &sevsnp.SevProduct{
		Name:            sevsnp.SevProduct_SEV_PRODUCT_GENOA,
		MachineStepping: &wrapperspb.UInt32Value{Value: uint32(0)},
	}
	opts.TrustedRoots = map[string][]*trust.AMDRootCerts{
		"Genoa": {genoaRoot},
	}
	return opts, nil
}

// validateLegacySevProduct restores the Genoa-only, VCEK-only product
// restriction that github.com/google/go-sev-guest@v0.14.1 enforced through
// the Genoa-only /vcek/v1/Genoa/cert_chain getter on both fetched and
// supplied-VCEK paths.
func validateLegacySevProduct(report *sevsnp.Report) error {
	if report == nil {
		return fmt.Errorf("SEV-SNP report is nil")
	}
	signerInfo, err := abi.ParseSignerInfo(report.GetSignerInfo())
	if err != nil {
		return fmt.Errorf("failed to parse signer info: %w", err)
	}
	if signerInfo.SigningKey != abi.VcekReportSigner {
		return fmt.Errorf("unsupported SEV-SNP report signer %v; only VCEK is supported", signerInfo.SigningKey)
	}
	if fms := report.GetCpuid1EaxFms(); fms != 0 {
		if productLine := kds.ProductLineFromFms(fms); productLine != "Genoa" {
			return fmt.Errorf("unsupported SEV-SNP product line %q (cpuid_1_eax_fms=0x%x); only Genoa is supported", productLine, fms)
		}
	}
	return nil
}

func verifySevReport(attestationDoc string, isCompressed bool, vcekDER []byte) (*sevsnp.Report, error) {
	attDocBytes, err := decodeLegacySevReportBytes(attestationDoc, isCompressed)
	if err != nil {
		return nil, err
	}

	opts, err := legacySevVerifyOptions()
	if err != nil {
		return nil, err
	}

	parsedReport, err := abi.ReportToProto(attDocBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse report: %w", err)
	}
	if err := validateLegacySevProduct(parsedReport); err != nil {
		return nil, err
	}

	var attestation *sevsnp.Attestation
	if vcekDER != nil {
		// Use pre-provided VCEK certificate
		attestation = &sevsnp.Attestation{
			Report: parsedReport,
			CertificateChain: &sevsnp.CertificateChain{
				VcekCert: vcekDER,
			},
			Product: opts.Product,
		}
	} else {
		// Fetch VCEK from AMD KDS
		attestation, err = verify.GetAttestationFromReport(parsedReport, opts)
		if err != nil {
			return nil, fmt.Errorf("could not recreate attestation from report: %w", err)
		}
	}

	if err := verify.SnpAttestation(attestation, opts); err != nil {
		return nil, err
	}

	valOpts := legacySevValidateOptions()

	if err := validate.SnpAttestation(attestation, valOpts); err != nil {
		return nil, err
	}
	if err := validateLegacySevReportConstraints(parsedReport, valOpts); err != nil {
		return nil, err
	}

	return parsedReport, nil
}

func legacySevValidateOptions() *validate.Options {
	mintcb := kds.TCBVersionV0{
		BlSpl:    0x7,
		TeeSpl:   0x0,
		SnpSpl:   0xe,
		UcodeSpl: 0x48,
	}

	return &validate.Options{
		GuestPolicy: abi.SnpPolicy{
			SMT:          true,
			MigrateMA:    false,
			Debug:        false,
			SingleSocket: false,
		},
		MinimumGuestSvn: 0,
		// ReportData // For now does not contain a nonce (content )
		// HostData
		// ImageID
		// FamilyID
		// ReportID
		// ReportIDMA
		// Measurement // Is verified in latter steps
		// ChipID
		MinimumBuild:              21,
		MinimumVersion:            uint16((1 << 8) | 55), // 1.55
		MinimumTCB:                mintcb,
		MinimumLaunchTCB:          mintcb,
		PermitProvisionalFirmware: false,
		PlatformInfo: &abi.SnpPlatformInfo{
			SMTEnabled:                  true,
			TSMEEnabled:                 true,
			ECCEnabled:                  false,
			RAPLDisabled:                false,
			CiphertextHidingDRAMEnabled: false,
			AliasCheckComplete:          false,
		},
		RequireAuthorKey: false,
		VMPL:             nil,
		RequireIDBlock:   false,
		// TrustedAuthorKey
		// TrustedAuthorKeyHashes
		// TrustedIDKeys
		// TrustedIDKeyHashes
		// CertTableOptions
	}
}

// validateLegacySevReportConstraints restores the exact v2 rejection checks
// that github.com/google/go-sev-guest@v0.14.1 enforced and that the
// github.com/tinfoilsh/go-sev-guest fork relaxed:
//  1. Independent MinimumBuild check (the fork compares major/minor/build
//     lexicographically, which would allow API 1.56 build 1 past build >= 21).
//  2. Guest policy reserved bits [63:25] MBZ (the fork parses bit 25
//     PageSwapDisable and accepts it when GuestPolicy.PageSwapDisable is false).
//  3. Platform info reserved bits [63:6] MBZ (the fork parses bit 6
//     IOMMUWriteSafe and accepts it when PlatformInfo.IOMMUWriteSafe is false,
//     as well as bit 7 TIOEnabled which the fork already rejects when false).
func validateLegacySevReportConstraints(report *sevsnp.Report, valOpts *validate.Options) error {
	if report == nil {
		return fmt.Errorf("SEV-SNP report is nil")
	}
	if report.GetCurrentBuild() < uint32(valOpts.MinimumBuild) {
		return fmt.Errorf("firmware build number %d is less than the required minimum %d",
			report.GetCurrentBuild(), valOpts.MinimumBuild)
	}
	if report.GetPolicy()&^uint64((1<<25)-1) != 0 {
		return fmt.Errorf("policy[63:25] is reserved, must be zero: 0x%x", report.GetPolicy())
	}
	if report.GetPlatformInfo()&^uint64((1<<6)-1) != 0 {
		return fmt.Errorf("unrecognized platform info bit(s): 0x%x", report.GetPlatformInfo())
	}
	return nil
}

func verifySevAttestationV2(attestationDoc string) (*Verification, error) {
	return verifySevAttestationV2WithVCEK(attestationDoc, nil)
}

func verifySevAttestationV2WithVCEK(attestationDoc string, vcekDER []byte) (*Verification, error) {
	report, err := verifySevReport(attestationDoc, true, vcekDER)
	if err != nil {
		return nil, err
	}

	measurement := &Measurement{
		Type: SevGuestV2,
		Registers: []string{
			hex.EncodeToString(report.Measurement),
		},
	}
	return newVerificationV2(measurement, report.ReportData), nil
}
