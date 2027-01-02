package privatemode

import (
	"bytes"
	"context"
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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
)

const (
	// ReleaseSourceCompiled reports that the running proxy uses the manifest
	// embedded in the measured image.
	ReleaseSourceCompiled = "compiled"
	// ReleaseSourceSigned reports that the running proxy uses a GitHub-signed
	// release manifest fetched from the attestation sidecar and accepted by
	// compiled limits.
	ReleaseSourceSigned = "signed-release"

	sidecarReleaseURL       = "http://attest-sidecar/privatemode-release"
	sidecarReleasePollEvery = 30 * time.Second
	sidecarReleaseTimeout   = 10 * time.Second
	sidecarReleaseMaxBytes  = 128 << 10
	manifestMaxBytes        = 64 << 10

	minSNPEntries    = 1
	maxSNPEntries    = 4
	minTDXEntries    = 1
	maxTDXEntries    = 4
	minAllowedIDs    = 1
	maxAllowedIDs    = 64
	minPolicyEntries = 3
	maxPolicyEntries = 64
	minRSABits       = 4096

	maxSNPTCBComponent            = 255
	maxSNPABIVersion              = 255
	maxTDXTCBEvaluationDataNumber = 65535
	maxRSAPublicExponent          = (1 << 31) - 1

	snpMeasurementHexLen = 96  // 48 bytes (SHA-384)
	snpChipIDHexLen      = 128 // 64 bytes
	tdxMeasurementHexLen = 96  // 48 bytes (SHA-384)
	tdxPIIDHexLen        = 32  // 16 bytes
	policyHashHexLen     = 64  // 32 bytes (SHA-256)
)

var (
	strictVersionPattern = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	namespacePattern     = regexp.MustCompile(`^continuum-[0-9a-f]{6}$`)
)

// ReleaseStatus is the safe operational metadata exposed on /health.
type ReleaseStatus struct {
	Tag         string `json:"tag"`
	SHA256      string `json:"sha256"`
	Source      string `json:"source"`
	LastCheck   string `json:"last_check,omitempty"`
	LastCheckAt string `json:"last_check_at,omitempty"`
}

// CompiledReleaseStatus returns the ReleaseStatus for the embedded manifest.
func CompiledReleaseStatus() ReleaseStatus {
	return ReleaseStatus{
		Tag:    CompiledManifestVersion,
		SHA256: compiledManifestSHA256(),
		Source: ReleaseSourceCompiled,
	}
}

type sidecarCheckStatus struct {
	lastCheck   string
	lastCheckAt string
}

type acceptedRelease struct {
	manifest    []byte
	sha256      string
	tag         string
	signedAt    time.Time
	source      string
	lastCheck   string
	lastCheckAt string
}

func compiledAcceptedRelease() acceptedRelease {
	return acceptedRelease{
		manifest: bytes.Clone(manifest),
		sha256:   compiledManifestSHA256(),
		tag:      CompiledManifestVersion,
		source:   ReleaseSourceCompiled,
	}
}

func (r acceptedRelease) status() ReleaseStatus {
	return ReleaseStatus{
		Tag:         r.tag,
		SHA256:      r.sha256,
		Source:      r.source,
		LastCheck:   r.lastCheck,
		LastCheckAt: r.lastCheckAt,
	}
}

// refusalError carries a fixed-vocabulary reason for rejecting a release.
// Untrusted manifest or sidecar text is never placed in Reason.
type refusalError struct {
	Reason string
}

func (e *refusalError) Error() string {
	return "privatemode: release refused: " + e.Reason
}

func refuse(reason string) error {
	return &refusalError{Reason: reason}
}

func refusalReason(err error) string {
	var ref *refusalError
	if errors.As(err, &ref) && ref.Reason != "" {
		return ref.Reason
	}
	return "invalid_release"
}

type semver struct {
	major uint64
	minor uint64
	patch uint64
}

func parseStrictVersion(tag string) (semver, error) {
	parts := strictVersionPattern.FindStringSubmatch(tag)
	if len(parts) != 4 {
		return semver{}, refuse("invalid_tag")
	}
	maj, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return semver{}, refuse("invalid_tag")
	}
	minV, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil {
		return semver{}, refuse("invalid_tag")
	}
	pat, err := strconv.ParseUint(parts[3], 10, 64)
	if err != nil {
		return semver{}, refuse("invalid_tag")
	}
	return semver{major: maj, minor: minV, patch: pat}, nil
}

func compareSemver(a, b semver) int {
	if a.major != b.major {
		if a.major < b.major {
			return -1
		}
		return 1
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1
		}
		return 1
	}
	if a.patch != b.patch {
		if a.patch < b.patch {
			return -1
		}
		return 1
	}
	return 0
}

type manifestDocument struct {
	Policies                map[string]policyEntry
	ReferenceValues         referenceValues
	SeedshareOwnerPubKeys   []string
	WorkloadOwnerKeyDigests []string
}

type policyEntry struct {
	SANs             []string
	WorkloadSecretID string
	Role             string
}

type referenceValues struct {
	SNP []snpReferenceValue
	TDX []tdxReferenceValue
}

type snpMinimumTCB struct {
	BootloaderVersion uint64
	TEEVersion        uint64
	SNPVersion        uint64
	MicrocodeVersion  uint64
}

type snpGuestPolicy struct {
	ABIMinor             uint64
	ABIMajor             uint64
	SMT                  bool
	MigrateMA            bool
	Debug                bool
	SingleSocket         bool
	CXLAllowed           bool
	MemAES256XTS         bool
	RAPLDis              bool
	CipherTextHidingDRAM bool
	PageSwapDisable      bool
}

type snpPlatformInfo struct {
	SMTEnabled         bool
	ECCEnabled         bool
	AliasCheckComplete bool
}

type snpReferenceValue struct {
	Platform                string
	ProductName             string
	TrustedMeasurement      string
	APEIP                   string
	MinimumTCB              snpMinimumTCB
	GuestPolicy             snpGuestPolicy
	PlatformInfo            snpPlatformInfo
	MinimumMitigationVector uint64
	AllowedChipIDs          []string
}

type tdxReferenceValue struct {
	Platform                   string
	MinTCBEvaluationDataNumber uint64
	MrTd                       string
	MrSeam                     string
	Rtmrs                      []string
	Xfam                       string
	AllowedPIIDs               []string
	MemoryIntegrity            bool
	SMTDisabled                bool
	StaticPlatform             bool
}

type manifestLimits struct {
	minVersion semver
	snp        snpReferenceValue
	tdx        tdxReferenceValue
	// Physical machines and TDX modules named by the compiled manifest. A
	// signed release may drop some but never add one: a stolen publishing
	// account alone must not be able to admit other hardware.
	chipIDs map[string]bool
	piids   map[string]bool
	mrSeams map[string]bool
}

func compileEmbeddedLimits() (*manifestLimits, error) {
	return compileManifestLimits(manifest, CompiledManifestVersion)
}

func compileManifestLimits(referenceManifest []byte, minVersion string) (*manifestLimits, error) {
	v, err := parseStrictVersion(minVersion)
	if err != nil {
		return nil, err
	}
	doc, err := parseManifestStrict(referenceManifest)
	if err != nil {
		return nil, err
	}
	if len(doc.ReferenceValues.SNP) == 0 {
		return nil, refuse("snp_count")
	}
	if len(doc.ReferenceValues.TDX) == 0 {
		return nil, refuse("tdx_count")
	}
	refSNP := doc.ReferenceValues.SNP[0]
	for _, s := range doc.ReferenceValues.SNP[1:] {
		if s.Platform != refSNP.Platform || s.ProductName != refSNP.ProductName ||
			s.GuestPolicy != refSNP.GuestPolicy || s.PlatformInfo != refSNP.PlatformInfo ||
			s.APEIP != refSNP.APEIP {
			return nil, refuse("embedded_reference_inconsistent")
		}
		refSNP.MinimumTCB.BootloaderVersion = max(refSNP.MinimumTCB.BootloaderVersion, s.MinimumTCB.BootloaderVersion)
		refSNP.MinimumTCB.TEEVersion = max(refSNP.MinimumTCB.TEEVersion, s.MinimumTCB.TEEVersion)
		refSNP.MinimumTCB.SNPVersion = max(refSNP.MinimumTCB.SNPVersion, s.MinimumTCB.SNPVersion)
		refSNP.MinimumTCB.MicrocodeVersion = max(refSNP.MinimumTCB.MicrocodeVersion, s.MinimumTCB.MicrocodeVersion)
		refSNP.MinimumMitigationVector |= s.MinimumMitigationVector
	}
	refTDX := doc.ReferenceValues.TDX[0]
	for _, t := range doc.ReferenceValues.TDX[1:] {
		if t.Platform != refTDX.Platform || t.Xfam != refTDX.Xfam ||
			t.MemoryIntegrity != refTDX.MemoryIntegrity ||
			t.SMTDisabled != refTDX.SMTDisabled ||
			t.StaticPlatform != refTDX.StaticPlatform {
			return nil, refuse("embedded_reference_inconsistent")
		}
		refTDX.MinTCBEvaluationDataNumber = max(refTDX.MinTCBEvaluationDataNumber, t.MinTCBEvaluationDataNumber)
	}
	limits := &manifestLimits{
		minVersion: v,
		snp:        refSNP,
		tdx:        refTDX,
		chipIDs:    map[string]bool{},
		piids:      map[string]bool{},
		mrSeams:    map[string]bool{},
	}
	for _, s := range doc.ReferenceValues.SNP {
		for _, id := range s.AllowedChipIDs {
			limits.chipIDs[strings.ToLower(id)] = true
		}
	}
	for _, t := range doc.ReferenceValues.TDX {
		limits.mrSeams[strings.ToLower(t.MrSeam)] = true
		for _, id := range t.AllowedPIIDs {
			limits.piids[strings.ToLower(id)] = true
		}
	}
	// The embedded reference itself must satisfy its own compiled limits.
	if err := limits.validate(referenceManifest, minVersion); err != nil {
		return nil, err
	}
	return limits, nil
}

func (l *manifestLimits) validate(manifestBytes []byte, tag string) error {
	if len(manifestBytes) == 0 || len(manifestBytes) > manifestMaxBytes {
		return refuse("manifest_size")
	}
	ver, err := parseStrictVersion(tag)
	if err != nil {
		return err
	}
	if compareSemver(ver, l.minVersion) < 0 {
		return refuse("tag_below_compiled_version")
	}
	doc, err := parseManifestStrict(manifestBytes)
	if err != nil {
		return err
	}
	if len(doc.WorkloadOwnerKeyDigests) != 0 {
		return refuse("workload_owner_key_digests_nonempty")
	}
	if len(doc.SeedshareOwnerPubKeys) != 1 {
		return refuse("seedshare_owner_pubkeys_count")
	}
	if err := validateRSAPubKeyHex(doc.SeedshareOwnerPubKeys[0]); err != nil {
		return err
	}
	if err := l.validateSNP(doc.ReferenceValues.SNP); err != nil {
		return err
	}
	if err := l.validateTDX(doc.ReferenceValues.TDX); err != nil {
		return err
	}
	if err := validatePolicies(doc.Policies); err != nil {
		return err
	}
	return nil
}

func validateRSAPubKeyHex(encoded string) error {
	if encoded == "" {
		return refuse("seedshare_owner_pubkey_invalid")
	}
	der, err := hex.DecodeString(encoded)
	if err != nil || len(der) == 0 {
		return refuse("seedshare_owner_pubkey_invalid")
	}
	var pub *rsa.PublicKey
	var canonical []byte
	if pkcs1, pkcs1Err := x509.ParsePKCS1PublicKey(der); pkcs1Err == nil {
		pub = pkcs1
		canonical = x509.MarshalPKCS1PublicKey(pub)
	} else {
		generic, pkixErr := x509.ParsePKIXPublicKey(der)
		if pkixErr != nil {
			return refuse("seedshare_owner_pubkey_invalid")
		}
		var ok bool
		pub, ok = generic.(*rsa.PublicKey)
		if !ok {
			return refuse("seedshare_owner_pubkey_invalid")
		}
		var marshalErr error
		canonical, marshalErr = x509.MarshalPKIXPublicKey(pub)
		if marshalErr != nil {
			return refuse("seedshare_owner_pubkey_invalid")
		}
	}
	if pub == nil || pub.N == nil || pub.N.Sign() <= 0 || pub.E < 3 || pub.E%2 == 0 || pub.E > maxRSAPublicExponent || !bytes.Equal(der, canonical) {
		return refuse("seedshare_owner_pubkey_invalid")
	}
	if pub.N.BitLen() < minRSABits {
		return refuse("seedshare_owner_pubkey_too_small")
	}
	return nil
}

func (l *manifestLimits) validateSNP(entries []snpReferenceValue) error {
	if len(entries) < minSNPEntries || len(entries) > maxSNPEntries {
		return refuse("snp_count")
	}
	for _, s := range entries {
		if s.Platform != l.snp.Platform {
			return refuse("snp_platform_mismatch")
		}
		if s.ProductName != l.snp.ProductName {
			return refuse("snp_product_name_mismatch")
		}
		if s.GuestPolicy != l.snp.GuestPolicy {
			return refuse("snp_guest_policy_mismatch")
		}
		if s.PlatformInfo != l.snp.PlatformInfo {
			return refuse("snp_platform_info_mismatch")
		}
		if s.APEIP != l.snp.APEIP {
			return refuse("snp_apeip_mismatch")
		}
		if s.MinimumTCB.BootloaderVersion > maxSNPTCBComponent ||
			s.MinimumTCB.TEEVersion > maxSNPTCBComponent ||
			s.MinimumTCB.SNPVersion > maxSNPTCBComponent ||
			s.MinimumTCB.MicrocodeVersion > maxSNPTCBComponent {
			return refuse("snp_minimum_tcb_out_of_range")
		}
		if s.MinimumTCB.BootloaderVersion < l.snp.MinimumTCB.BootloaderVersion ||
			s.MinimumTCB.TEEVersion < l.snp.MinimumTCB.TEEVersion ||
			s.MinimumTCB.SNPVersion < l.snp.MinimumTCB.SNPVersion ||
			s.MinimumTCB.MicrocodeVersion < l.snp.MinimumTCB.MicrocodeVersion {
			return refuse("snp_minimum_tcb_regression")
		}
		if (s.MinimumMitigationVector & l.snp.MinimumMitigationVector) != l.snp.MinimumMitigationVector {
			return refuse("snp_mitigation_vector_regression")
		}
		if len(s.AllowedChipIDs) < minAllowedIDs || len(s.AllowedChipIDs) > maxAllowedIDs {
			return refuse("snp_allowed_chip_ids_count")
		}
		for _, chipID := range s.AllowedChipIDs {
			if !isNonZeroHex(chipID, snpChipIDHexLen) {
				return refuse("snp_allowed_chip_id_invalid")
			}
			if !l.chipIDs[strings.ToLower(chipID)] {
				return refuse("snp_allowed_chip_id_unreviewed")
			}
		}
		if !isNonZeroHex(s.TrustedMeasurement, snpMeasurementHexLen) {
			return refuse("snp_trusted_measurement_invalid")
		}
	}
	return nil
}

func (l *manifestLimits) validateTDX(entries []tdxReferenceValue) error {
	if len(entries) < minTDXEntries || len(entries) > maxTDXEntries {
		return refuse("tdx_count")
	}
	for _, t := range entries {
		if t.Platform != l.tdx.Platform {
			return refuse("tdx_platform_mismatch")
		}
		if t.Xfam != l.tdx.Xfam {
			return refuse("tdx_xfam_mismatch")
		}
		if t.MemoryIntegrity != l.tdx.MemoryIntegrity ||
			t.SMTDisabled != l.tdx.SMTDisabled ||
			t.StaticPlatform != l.tdx.StaticPlatform {
			return refuse("tdx_booleans_mismatch")
		}
		if t.MinTCBEvaluationDataNumber > maxTDXTCBEvaluationDataNumber {
			return refuse("tdx_minimum_tcb_out_of_range")
		}
		if t.MinTCBEvaluationDataNumber < l.tdx.MinTCBEvaluationDataNumber {
			return refuse("tdx_minimum_tcb_regression")
		}
		if !isNonZeroHex(t.MrTd, tdxMeasurementHexLen) {
			return refuse("tdx_mrtd_invalid")
		}
		if !isNonZeroHex(t.MrSeam, tdxMeasurementHexLen) {
			return refuse("tdx_mrseam_invalid")
		}
		if !l.mrSeams[strings.ToLower(t.MrSeam)] {
			return refuse("tdx_mrseam_unreviewed")
		}
		if len(t.Rtmrs) != 4 {
			return refuse("tdx_rtmrs_invalid")
		}
		for i := range 3 {
			if !isNonZeroHex(t.Rtmrs[i], tdxMeasurementHexLen) {
				return refuse("tdx_rtmrs_invalid")
			}
		}
		if !isAllZeroHex(t.Rtmrs[3], tdxMeasurementHexLen) {
			return refuse("tdx_rtmr3_nonzero")
		}
		if len(t.AllowedPIIDs) < minAllowedIDs || len(t.AllowedPIIDs) > maxAllowedIDs {
			return refuse("tdx_allowed_piids_count")
		}
		for _, piid := range t.AllowedPIIDs {
			if !isNonZeroHex(piid, tdxPIIDHexLen) {
				return refuse("tdx_allowed_piid_invalid")
			}
			if !l.piids[strings.ToLower(piid)] {
				return refuse("tdx_allowed_piid_unreviewed")
			}
		}
	}
	return nil
}

func validatePolicies(policies map[string]policyEntry) error {
	if len(policies) < minPolicyEntries || len(policies) > maxPolicyEntries {
		return refuse("policies_count")
	}
	coordinators := 0
	secretServices := 0
	namespace := ""
	for hashKey, p := range policies {
		if !isLowerHex(hashKey, policyHashHexLen) {
			return refuse("policy_key_invalid")
		}
		if len(p.SANs) == 0 {
			return refuse("policy_sans_empty")
		}
		for _, san := range p.SANs {
			if strings.TrimFunc(san, isPolicyWhitespace) == "" {
				return refuse("policy_sans_empty")
			}
		}
		switch p.Role {
		case "":
		case "coordinator":
			coordinators++
		default:
			return refuse("policy_unknown_role")
		}
		ns, workloadName, ok := parseWorkloadSecretID(p.WorkloadSecretID)
		if !ok {
			return refuse("policy_workload_secret_id_invalid")
		}
		if namespace == "" {
			namespace = ns
		} else if ns != namespace {
			return refuse("policy_multiple_namespaces")
		}
		hasSecretServiceName := workloadName == "secret-service"
		hasSecretServiceSAN := slices.Contains(p.SANs, "secret-service")
		if hasSecretServiceName || hasSecretServiceSAN {
			if !hasSecretServiceName || !hasSecretServiceSAN || p.Role != "" {
				return refuse("policy_secret_service_count")
			}
			secretServices++
		}
	}
	if coordinators != 1 {
		return refuse("policy_coordinator_count")
	}
	if secretServices != 1 {
		return refuse("policy_secret_service_count")
	}
	return nil
}

func isPolicyWhitespace(r rune) bool {
	// Matches Python str.isspace(): Unicode White_Space plus ASCII separators 0x1c-0x1f.
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

func parseWorkloadSecretID(id string) (namespace, workload string, ok bool) {
	parts := strings.Split(id, "/")
	if len(parts) != 5 {
		return "", "", false
	}
	for _, part := range parts {
		if part == "" || strings.TrimFunc(part, isPolicyWhitespace) != part {
			return "", "", false
		}
	}
	if !namespacePattern.MatchString(parts[3]) {
		return "", "", false
	}
	return parts[3], parts[4], true
}

func isLowerHex(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isHex(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isNonZeroHex(s string, exactLen int) bool {
	if !isHex(s, exactLen) {
		return false
	}
	for i := range len(s) {
		if s[i] != '0' {
			return true
		}
	}
	return false
}

func isAllZeroHex(s string, exactLen int) bool {
	if len(s) != exactLen {
		return false
	}
	for i := range len(s) {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

// --- Strict JSON decoder (exact keys, no duplicate keys, no unknown keys) ---

func parseManifestStrict(raw []byte) (*manifestDocument, error) {
	if !utf8.Valid(raw) {
		return nil, refuse("invalid_json")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := expectDelim(dec, '{'); err != nil {
		return nil, err
	}
	var doc manifestDocument
	seen := make(map[string]bool, 4)
	for dec.More() {
		key, err := readObjectKey(dec, seen)
		if err != nil {
			return nil, err
		}
		switch key {
		case "Policies":
			doc.Policies, err = decodePoliciesStrict(dec)
		case "ReferenceValues":
			doc.ReferenceValues, err = decodeReferenceValuesStrict(dec)
		case "SeedshareOwnerPubKeys":
			doc.SeedshareOwnerPubKeys, err = decodeStringSliceStrict(dec)
		case "WorkloadOwnerKeyDigests":
			doc.WorkloadOwnerKeyDigests, err = decodeNullableStringSliceStrict(dec)
		default:
			return nil, refuse("unknown_json_key")
		}
		if err != nil {
			return nil, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, refuse("invalid_json")
	}
	if !seen["Policies"] || !seen["ReferenceValues"] || !seen["SeedshareOwnerPubKeys"] {
		return nil, refuse("invalid_json")
	}
	return &doc, nil
}

func decodePoliciesStrict(dec *json.Decoder) (map[string]policyEntry, error) {
	if err := expectDelim(dec, '{'); err != nil {
		return nil, err
	}
	out := make(map[string]policyEntry)
	seen := make(map[string]bool)
	for dec.More() {
		key, err := readObjectKey(dec, seen)
		if err != nil {
			return nil, err
		}
		entry, err := decodePolicyEntryStrict(dec)
		if err != nil {
			return nil, err
		}
		out[key] = entry
	}
	if err := expectDelim(dec, '}'); err != nil {
		return nil, err
	}
	return out, nil
}

func decodePolicyEntryStrict(dec *json.Decoder) (policyEntry, error) {
	var p policyEntry
	if err := expectDelim(dec, '{'); err != nil {
		return p, err
	}
	seen := make(map[string]bool, 3)
	for dec.More() {
		key, err := readObjectKey(dec, seen)
		if err != nil {
			return p, err
		}
		switch key {
		case "SANs":
			p.SANs, err = decodeStringSliceStrict(dec)
		case "WorkloadSecretID":
			p.WorkloadSecretID, err = decodeStringStrict(dec)
		case "Role":
			p.Role, err = decodeStringStrict(dec)
		default:
			return p, refuse("unknown_json_key")
		}
		if err != nil {
			return p, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return p, err
	}
	if !seen["SANs"] || !seen["WorkloadSecretID"] {
		return p, refuse("invalid_json")
	}
	return p, nil
}

func decodeReferenceValuesStrict(dec *json.Decoder) (referenceValues, error) {
	var rv referenceValues
	if err := expectDelim(dec, '{'); err != nil {
		return rv, err
	}
	seen := make(map[string]bool, 2)
	for dec.More() {
		key, err := readObjectKey(dec, seen)
		if err != nil {
			return rv, err
		}
		switch key {
		case "snp":
			rv.SNP, err = decodeSNPSliceStrict(dec)
		case "tdx":
			rv.TDX, err = decodeTDXSliceStrict(dec)
		default:
			return rv, refuse("unknown_json_key")
		}
		if err != nil {
			return rv, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return rv, err
	}
	if !seen["snp"] || !seen["tdx"] {
		return rv, refuse("invalid_json")
	}
	return rv, nil
}

func decodeSNPSliceStrict(dec *json.Decoder) ([]snpReferenceValue, error) {
	if err := expectDelim(dec, '['); err != nil {
		return nil, err
	}
	var out []snpReferenceValue
	for dec.More() {
		entry, err := decodeSNPEntryStrict(dec)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeSNPEntryStrict(dec *json.Decoder) (snpReferenceValue, error) {
	var s snpReferenceValue
	if err := expectDelim(dec, '{'); err != nil {
		return s, err
	}
	seen := make(map[string]bool, 9)
	for dec.More() {
		key, err := readObjectKey(dec, seen)
		if err != nil {
			return s, err
		}
		switch key {
		case "Platform":
			s.Platform, err = decodeStringStrict(dec)
		case "ProductName":
			s.ProductName, err = decodeStringStrict(dec)
		case "TrustedMeasurement":
			s.TrustedMeasurement, err = decodeStringStrict(dec)
		case "APEIP":
			s.APEIP, err = decodeStringStrict(dec)
		case "MinimumTCB":
			s.MinimumTCB, err = decodeSNPMinimumTCBStrict(dec)
		case "GuestPolicy":
			s.GuestPolicy, err = decodeSNPGuestPolicyStrict(dec)
		case "PlatformInfo":
			s.PlatformInfo, err = decodeSNPPlatformInfoStrict(dec)
		case "MinimumMitigationVector":
			s.MinimumMitigationVector, err = decodeUint64Strict(dec)
		case "AllowedChipIDs":
			s.AllowedChipIDs, err = decodeStringSliceStrict(dec)
		default:
			return s, refuse("unknown_json_key")
		}
		if err != nil {
			return s, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return s, err
	}
	if len(seen) != 9 {
		return s, refuse("invalid_json")
	}
	return s, nil
}

func decodeSNPMinimumTCBStrict(dec *json.Decoder) (snpMinimumTCB, error) {
	var t snpMinimumTCB
	if err := expectDelim(dec, '{'); err != nil {
		return t, err
	}
	seen := make(map[string]bool, 4)
	for dec.More() {
		key, err := readObjectKey(dec, seen)
		if err != nil {
			return t, err
		}
		switch key {
		case "BootloaderVersion":
			t.BootloaderVersion, err = decodeUint64Strict(dec)
		case "TEEVersion":
			t.TEEVersion, err = decodeUint64Strict(dec)
		case "SNPVersion":
			t.SNPVersion, err = decodeUint64Strict(dec)
		case "MicrocodeVersion":
			t.MicrocodeVersion, err = decodeUint64Strict(dec)
		default:
			return t, refuse("unknown_json_key")
		}
		if err != nil {
			return t, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return t, err
	}
	if len(seen) != 4 {
		return t, refuse("invalid_json")
	}
	return t, nil
}

func decodeSNPGuestPolicyStrict(dec *json.Decoder) (snpGuestPolicy, error) {
	var g snpGuestPolicy
	if err := expectDelim(dec, '{'); err != nil {
		return g, err
	}
	seen := make(map[string]bool, 11)
	for dec.More() {
		key, err := readObjectKey(dec, seen)
		if err != nil {
			return g, err
		}
		switch key {
		case "ABIMinor":
			g.ABIMinor, err = decodeUintRangeStrict(dec, maxSNPABIVersion)
		case "ABIMajor":
			g.ABIMajor, err = decodeUintRangeStrict(dec, maxSNPABIVersion)
		case "SMT":
			g.SMT, err = decodeBoolStrict(dec)
		case "MigrateMA":
			g.MigrateMA, err = decodeBoolStrict(dec)
		case "Debug":
			g.Debug, err = decodeBoolStrict(dec)
		case "SingleSocket":
			g.SingleSocket, err = decodeBoolStrict(dec)
		case "CXLAllowed":
			g.CXLAllowed, err = decodeBoolStrict(dec)
		case "MemAES256XTS":
			g.MemAES256XTS, err = decodeBoolStrict(dec)
		case "RAPLDis":
			g.RAPLDis, err = decodeBoolStrict(dec)
		case "CipherTextHidingDRAM":
			g.CipherTextHidingDRAM, err = decodeBoolStrict(dec)
		case "PageSwapDisable":
			g.PageSwapDisable, err = decodeBoolStrict(dec)
		default:
			return g, refuse("unknown_json_key")
		}
		if err != nil {
			return g, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return g, err
	}
	if len(seen) != 11 {
		return g, refuse("invalid_json")
	}
	return g, nil
}

func decodeSNPPlatformInfoStrict(dec *json.Decoder) (snpPlatformInfo, error) {
	var p snpPlatformInfo
	if err := expectDelim(dec, '{'); err != nil {
		return p, err
	}
	seen := make(map[string]bool, 3)
	for dec.More() {
		key, err := readObjectKey(dec, seen)
		if err != nil {
			return p, err
		}
		switch key {
		case "SMTEnabled":
			p.SMTEnabled, err = decodeBoolStrict(dec)
		case "ECCEnabled":
			p.ECCEnabled, err = decodeBoolStrict(dec)
		case "AliasCheckComplete":
			p.AliasCheckComplete, err = decodeBoolStrict(dec)
		default:
			return p, refuse("unknown_json_key")
		}
		if err != nil {
			return p, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return p, err
	}
	if len(seen) != 3 {
		return p, refuse("invalid_json")
	}
	return p, nil
}

func decodeTDXSliceStrict(dec *json.Decoder) ([]tdxReferenceValue, error) {
	if err := expectDelim(dec, '['); err != nil {
		return nil, err
	}
	var out []tdxReferenceValue
	for dec.More() {
		entry, err := decodeTDXEntryStrict(dec)
		if err != nil {
			return nil, err
		}
		out = append(out, entry)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeTDXEntryStrict(dec *json.Decoder) (tdxReferenceValue, error) {
	var t tdxReferenceValue
	if err := expectDelim(dec, '{'); err != nil {
		return t, err
	}
	seen := make(map[string]bool, 10)
	for dec.More() {
		key, err := readObjectKey(dec, seen)
		if err != nil {
			return t, err
		}
		switch key {
		case "Platform":
			t.Platform, err = decodeStringStrict(dec)
		case "MinTCBEvaluationDataNumber":
			t.MinTCBEvaluationDataNumber, err = decodeUint64Strict(dec)
		case "MrTd":
			t.MrTd, err = decodeStringStrict(dec)
		case "MrSeam":
			t.MrSeam, err = decodeStringStrict(dec)
		case "Rtmrs":
			t.Rtmrs, err = decodeStringSliceStrict(dec)
		case "Xfam":
			t.Xfam, err = decodeStringStrict(dec)
		case "AllowedPIIDs":
			t.AllowedPIIDs, err = decodeStringSliceStrict(dec)
		case "MemoryIntegrity":
			t.MemoryIntegrity, err = decodeBoolStrict(dec)
		case "SMTDisabled":
			t.SMTDisabled, err = decodeBoolStrict(dec)
		case "StaticPlatform":
			t.StaticPlatform, err = decodeBoolStrict(dec)
		default:
			return t, refuse("unknown_json_key")
		}
		if err != nil {
			return t, err
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return t, err
	}
	if len(seen) != 10 {
		return t, refuse("invalid_json")
	}
	return t, nil
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return refuse("invalid_json")
	}
	d, ok := tok.(json.Delim)
	if !ok || d != want {
		return refuse("invalid_json")
	}
	return nil
}

func readObjectKey(dec *json.Decoder, seen map[string]bool) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", refuse("invalid_json")
	}
	key, ok := tok.(string)
	if !ok {
		return "", refuse("invalid_json")
	}
	if seen[key] {
		return "", refuse("duplicate_json_key")
	}
	seen[key] = true
	return key, nil
}

func decodeStringStrict(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", refuse("invalid_json")
	}
	s, ok := tok.(string)
	if !ok {
		return "", refuse("invalid_json")
	}
	return s, nil
}

func decodeBoolStrict(dec *json.Decoder) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, refuse("invalid_json")
	}
	b, ok := tok.(bool)
	if !ok {
		return false, refuse("invalid_json")
	}
	return b, nil
}

func decodeUint64Strict(dec *json.Decoder) (uint64, error) {
	tok, err := dec.Token()
	if err != nil {
		return 0, refuse("invalid_json")
	}
	num, ok := tok.(json.Number)
	if !ok {
		return 0, refuse("invalid_json")
	}
	raw := num.String()
	// Refuse negative, fractional, scientific, or leading-zero numbers.
	if raw == "" || (len(raw) > 1 && raw[0] == '0') {
		return 0, refuse("invalid_json")
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, refuse("invalid_json")
		}
	}
	val, err := strconv.ParseUint(raw, 10, 64)
	if err != nil {
		return 0, refuse("invalid_json")
	}
	return val, nil
}

func decodeUintRangeStrict(dec *json.Decoder, maxVal uint64) (uint64, error) {
	val, err := decodeUint64Strict(dec)
	if err != nil {
		return 0, err
	}
	if val > maxVal {
		return 0, refuse("invalid_json")
	}
	return val, nil
}

func decodeStringSliceStrict(dec *json.Decoder) ([]string, error) {
	if err := expectDelim(dec, '['); err != nil {
		return nil, err
	}
	var out []string
	for dec.More() {
		s, err := decodeStringStrict(dec)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeNullableStringSliceStrict(dec *json.Decoder) ([]string, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, refuse("invalid_json")
	}
	if tok == nil {
		return nil, nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '[' {
		return nil, refuse("invalid_json")
	}
	var out []string
	for dec.More() {
		s, err := decodeStringStrict(dec)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	if err := expectDelim(dec, ']'); err != nil {
		return nil, err
	}
	return out, nil
}

// --- Sidecar response decoding and 30-second poller ---

type sidecarReleaseAnswer struct {
	manifest    []byte
	sha256      string
	tag         string
	signedAt    time.Time
	lastCheck   string
	lastCheckAt string
}

func isValidSidecarCheckReason(s string) bool {
	switch s {
	case "ok",
		"privatemode release unavailable",
		"privatemode release disabled",
		"privatemode manifest fetch failed",
		"privatemode attestations fetch failed",
		"privatemode attestations rate limited",
		"privatemode release verification failed":
		return true
	}
	return false
}

func parseRFC3339UTC(val string) (string, bool) {
	parsed, err := time.Parse(time.RFC3339Nano, val)
	if err != nil || parsed.Unix() <= 0 {
		return "", false
	}
	return parsed.UTC().Format(time.RFC3339Nano), true
}

func decodeSidecarReleaseAnswer(raw []byte) (sidecarReleaseAnswer, error) {
	var out sidecarReleaseAnswer
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := expectDelim(dec, '{'); err != nil {
		return out, refuse("sidecar_invalid_json")
	}
	seen := make(map[string]bool, 6)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return out, refuse("sidecar_invalid_json")
		}
		key, ok := tok.(string)
		if !ok {
			return out, refuse("sidecar_invalid_json")
		}
		if seen[key] {
			return out, refuse("sidecar_duplicate_key")
		}
		seen[key] = true
		valTok, err := dec.Token()
		if err != nil {
			return out, refuse("sidecar_invalid_json")
		}
		val, ok := valTok.(string)
		if !ok {
			return out, refuse("sidecar_invalid_json")
		}
		switch key {
		case "manifest":
			decoded, decErr := base64.StdEncoding.Strict().DecodeString(val)
			if decErr != nil || base64.StdEncoding.EncodedLen(len(decoded)) != len(val) {
				return out, refuse("sidecar_invalid_manifest_encoding")
			}
			if len(decoded) == 0 || len(decoded) > manifestMaxBytes {
				return out, refuse("manifest_size")
			}
			out.manifest = decoded
		case "sha256":
			if !isLowerHex(val, policyHashHexLen) {
				return out, refuse("sidecar_invalid_sha256")
			}
			out.sha256 = val
		case "tag":
			out.tag = val
		case "signed_at":
			parsed, parseErr := time.Parse(time.RFC3339Nano, val)
			if parseErr != nil || parsed.Unix() <= 0 {
				return out, refuse("sidecar_invalid_signed_at")
			}
			out.signedAt = parsed.UTC()
		case "last_check":
			if !isValidSidecarCheckReason(val) {
				return out, refuse("sidecar_invalid_last_check")
			}
			out.lastCheck = val
		case "last_check_at":
			formatted, ok := parseRFC3339UTC(val)
			if !ok {
				return out, refuse("sidecar_invalid_last_check_at")
			}
			out.lastCheckAt = formatted
		default:
			return out, refuse("sidecar_unknown_key")
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return out, refuse("sidecar_invalid_json")
	}
	if _, err := dec.Token(); err != io.EOF {
		return out, refuse("sidecar_invalid_json")
	}
	if !seen["manifest"] || !seen["sha256"] || !seen["tag"] || !seen["signed_at"] || !seen["last_check"] || !seen["last_check_at"] {
		return out, refuse("sidecar_missing_field")
	}
	// Always recompute the SHA-256 locally rather than trusting the sidecar's claim.
	sum := sha256.Sum256(out.manifest)
	computed := hex.EncodeToString(sum[:])
	if computed != out.sha256 {
		return out, refuse("sha256_mismatch")
	}
	return out, nil
}

func decodeSidecarUnavailableCheck(raw []byte) (sidecarCheckStatus, bool) {
	var out sidecarCheckStatus
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return out, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := expectDelim(dec, '{'); err != nil {
		return out, false
	}
	seen := make(map[string]bool, 3)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return out, false
		}
		key, ok := tok.(string)
		if !ok || seen[key] {
			return out, false
		}
		seen[key] = true
		valTok, err := dec.Token()
		if err != nil {
			return out, false
		}
		val, ok := valTok.(string)
		if !ok {
			return out, false
		}
		switch key {
		case "error":
		case "last_check":
			if !isValidSidecarCheckReason(val) {
				return out, false
			}
			out.lastCheck = val
		case "last_check_at":
			formatted, ok := parseRFC3339UTC(val)
			if !ok {
				return out, false
			}
			out.lastCheckAt = formatted
		default:
			return out, false
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return out, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return out, false
	}
	if out.lastCheck == "" {
		return out, false
	}
	return out, true
}

type releasePoller struct {
	client *http.Client
	limits *manifestLimits
	after  func(time.Duration) <-chan time.Time
	logOut io.Writer

	lastAcceptedSHA string
	lastAcceptedTag string
	lastCheck       string
	lastCheckAt     string
	lastRefusedKey  string
}

func newReleasePoller(client *http.Client, limits *manifestLimits) *releasePoller {
	return &releasePoller{
		client:          client,
		limits:          limits,
		after:           time.After,
		logOut:          os.Stderr,
		lastAcceptedSHA: compiledManifestSHA256(),
		lastAcceptedTag: CompiledManifestVersion,
	}
}

func (p *releasePoller) recordCheckStatus(lastCheck, lastCheckAt string) *sidecarCheckStatus {
	if lastCheck == "" {
		return nil
	}
	if lastCheck == p.lastCheck && lastCheckAt == p.lastCheckAt {
		return nil
	}
	p.lastCheck = lastCheck
	p.lastCheckAt = lastCheckAt
	return &sidecarCheckStatus{lastCheck: lastCheck, lastCheckAt: lastCheckAt}
}

func (p *releasePoller) pollOnce(ctx context.Context) (*acceptedRelease, error) {
	rel, _, err := p.pollOnceWithStatus(ctx)
	return rel, err
}

func (p *releasePoller) pollOnceWithStatus(ctx context.Context) (*acceptedRelease, *sidecarCheckStatus, error) {
	if p.client == nil || p.limits == nil {
		return nil, nil, nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, sidecarReleaseTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, sidecarReleaseURL, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	// Not in the way of a release that was accepted: it is announced once.
	defer panicguard.Step("privatemode_release", "", func() { _ = resp.Body.Close() })
	if resp.StatusCode == http.StatusServiceUnavailable {
		// Sidecar has not verified a release yet; keep current manifest while
		// still forwarding safe fixed-vocabulary check visibility if present.
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		if readErr == nil {
			if cs, ok := decodeSidecarUnavailableCheck(raw); ok {
				return nil, p.recordCheckStatus(cs.lastCheck, cs.lastCheckAt), nil
			}
		}
		return nil, nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		err = refuse("sidecar_http_status")
		p.logRefusal("", err)
		return nil, nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, sidecarReleaseMaxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if len(raw) == 0 || len(raw) > sidecarReleaseMaxBytes {
		err = refuse("sidecar_response_too_large")
		p.logRefusal("", err)
		return nil, nil, err
	}
	answer, err := decodeSidecarReleaseAnswer(raw)
	if err != nil {
		p.logRefusal("", err)
		return nil, nil, err
	}
	checkUpdate := p.recordCheckStatus(answer.lastCheck, answer.lastCheckAt)
	if err := p.limits.validate(answer.manifest, answer.tag); err != nil {
		p.logRefusal(answer.sha256, err)
		return nil, checkUpdate, err
	}
	p.lastRefusedKey = ""
	if answer.sha256 == p.lastAcceptedSHA && answer.tag == p.lastAcceptedTag {
		return nil, checkUpdate, nil
	}
	p.lastAcceptedSHA = answer.sha256
	p.lastAcceptedTag = answer.tag
	return &acceptedRelease{
		manifest:    bytes.Clone(answer.manifest),
		sha256:      answer.sha256,
		tag:         answer.tag,
		signedAt:    answer.signedAt,
		source:      ReleaseSourceSigned,
		lastCheck:   answer.lastCheck,
		lastCheckAt: answer.lastCheckAt,
	}, checkUpdate, nil
}

func (p *releasePoller) logRefusal(computedSHA string, err error) {
	reason := refusalReason(err)
	key := computedSHA + "|" + reason
	if key == p.lastRefusedKey {
		return
	}
	p.lastRefusedKey = key
	out := p.logOut
	if out == nil {
		out = os.Stderr
	}
	if computedSHA != "" {
		fmt.Fprintf(out, "privatemode.release_refused reason=%s sha256=%s\n", reason, computedSHA)
	} else {
		fmt.Fprintf(out, "privatemode.release_refused reason=%s\n", reason)
	}
}

func (p *releasePoller) run(ctx context.Context, updates chan acceptedRelease, checks chan sidecarCheckStatus) {
	for {
		panicguard.Step("privatemode_release", "", func() {
			rel, checkUpdate, err := p.pollOnceWithStatus(ctx)
			if checkUpdate != nil && checks != nil {
				sendCoalesced(ctx, checks, *checkUpdate)
			}
			if err == nil && rel != nil {
				sendCoalesced(ctx, updates, *rel)
			}
		})
		select {
		case <-ctx.Done():
			return
		case <-p.after(sidecarReleasePollEvery):
		}
	}
}

func sendCoalesced[T any](ctx context.Context, ch chan T, val T) {
	select {
	case ch <- val:
	default:
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- val:
		case <-ctx.Done():
		}
	}
}
