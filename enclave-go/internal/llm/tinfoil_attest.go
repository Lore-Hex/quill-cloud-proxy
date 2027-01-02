// Tinfoil dual-source TLS-pin-from-attestation: every tinfoil request
// lands on the public key the enclave's SEV-SNP attestation report
// committed to, with full AMD-signature + Sigstore code-measurement
// verification.
//
// Architecture
// ============
//
// Two independent fetches of the attestation document produce two
// fingerprints; we refuse the request unless they agree.
//
//	rawFP      ← in-process stdlib parse here
//	               fetchExpectedTLSPubkeyFPWithPolicy() below: GET
//	               /.well-known/tinfoil-attestation?nonce=<64-hex> with a
//	               fresh 32-byte crypto/rand nonce. Strictly parses V3
//	               documents (challenge.nonce match, SHA-256 over the exact
//	               base64-decoded crypto_material and device_evidence bytes,
//	               REPORT_DATA recomputation per report-data/v1, comparison
//	               against the raw 1184-byte SEV-SNP report's REPORT_DATA at
//	               offset 0x50 with bytes 32..64 zero, returning the "tls"
//	               spki-fp-sha256/v1 key hex). Any non-V3 or broken document
//	               fails closed.
//
//	verifiedFP ← /attest-sidecar over Unix socket
//	               enclave-go/sidecar/ is a SEPARATE Go module that
//	               imports github.com/tinfoilsh/tinfoil-go/verify and runs
//	               offline V3 verification (VerifyV3 with embedded AMD/
//	               Sigstore/Tinfoil trust roots and freshness checks, pinned
//	               to tinfoilsh/confidential-model-router). cmd/enclave/main.go
//	               fork-execs /attest-sidecar at startup; we read its result
//	               via fetchSidecarVerifiedFP().
//
// Why the sidecar lives in its own module: linking
// tinfoilsh/tinfoil-go/verifier/client into the main enclave binary
// pulled in ~30 MB of transitive deps (sigstore-go, go-tuf/v2,
// certificate-transparency-go, transparency-dev/merkle, mongo-driver,
// otel, grpc, protobuf, sigstore/rekor) and forced a Go 1.25
// toolchain bump. The combination corrupted the main enclave's
// vsock+TLS request loop — every request started returning HTTP 400
// "could not read request" within minutes of rollout (deploy
// 25592563258), tripping the canary. Isolating the heavy chain in
// a separate process + separate module keeps the main enclave's
// dep graph lean (this file uses Go stdlib only).
//
// Cross-check decision matrix (resolveExpectedAttestation below)
// ===============================================================
//
//	both ok + agree    → use verifiedFP (the safer of the two)
//	both ok + disagree → REFUSE — either tinfoil is rotating mid-
//	                     fetch (next attempt resolves) or one
//	                     network leg is being MITM'd
//	raw ok, sidecar dn → REFUSE — full verification is mandatory
//	sidecar ok, raw dn → REFUSE — independent cross-check is mandatory
//	neither ok         → REFUSE
//
// Per-request enforcement
// =======================
//
// pinnedTLSDial wires the resolved FP into a DialTLSContext: every
// TLS handshake to inference.tinfoil.sh checks the leaf cert's
// PKIX-DER pubkey SHA-256 against the expected FP and refuses the
// connection on mismatch — before any byte of HTTP request data
// goes out. Cert rotation triggers ONE re-fetch + retry; persistent
// mismatch hard-errors (no fallback to a non-pinned client).
//
// Trust hooks layered around the Unix socket
// ==========================================
//
//   - Sidecar side (sidecar/main.go::uidEnforcingListener): each
//     accepted connection's peer UID is checked via SO_PEERCRED;
//     mismatch = drop. Closes off random other-uid processes.
//   - Main enclave side (unixSocketHTTPClient below): the dialer
//     uses SO_PEERCRED to verify the peer process PID matches the
//     fork-exec'd child whose PID we recorded via
//     SetExpectedSidecarPID. Closes off the abstract-socket
//     race-to-bind attack.
//
// Both checks are Linux-only (SO_PEERCRED). Sibling stubs in
// peercred_other.go return "only supported on Linux"; the dialer
// soft-skips on non-Linux dev hosts so local testing still works.
//
// Per-request hot-path cost
// =========================
//
// First-tinfoil-request only:
//   - Stdlib raw fetch: 1 HTTPS roundtrip + gzip + sha256 (~tens of ms)
//   - Sidecar query: ~ms over Unix socket (sidecar caches Verify
//     result for 10 min, so its response is in-memory)
//   - String compare on the two FPs.
//
// Every subsequent request while the proof remains current:
//   - One in-memory proof-status query to the local sidecar over its
//     Unix socket. A failed re-verification closes the route immediately.
//   - One SHA-256 of the peer cert's DER pubkey + one string compare,
//     both inside the existing TLS handshake.
//   - Once the proof expires or its identity changes, both sources must
//     verify again before another provider request can be sent.
//
// Empirically: tinfoil US TTFT pre-attestation 779 ms avg →
// post-attestation 805 ms avg. Delta is run-to-run noise.
//
// Threat model
// ============
//
// What this design DOES catch:
//
//   - Network MITM on either the in-process raw fetch path or the
//     sidecar's Verify chain — caught by cross-check disagreement.
//   - A lying sidecar process (e.g. an in-VM race where some other
//     process binds @tinfoil-attest before our fork-exec'd child
//     and answers with a forged FP) — the in-process rawFP is still
//     computed by Go code in this package, untouched by the
//     impostor, so disagreement triggers refuse. Belt-and-suspenders
//     SO_PEERCRED + PID-pin (peercred_linux.go) catches the bind
//     race even before the cross-check fires.
//   - Tinfoil rotating their cert mid-flight — re-fetch + retry once
//     handles it transparently.
//
// Note that "swap the /attest-sidecar binary on disk" is NOT a
// distinct attack we have to defend against here, because it's
// already caught one layer up: the sidecar binary is part of our
// Confidential Space container image, so its bytes are hashed into
// the same SEV-SNP measurement that anyone calling our enclave's
// /attestation endpoint verifies. Modifying the sidecar on disk
// changes the image_digest, changes the AMD-signed report, and any
// client doing real attestation verification sees a measurement
// mismatch. The transitive chain is: our binary identity is
// attested → the sidecar binary identity is attested through it →
// the sidecar's verifiedFP value is signed-and-verified by Sigstore
// + AMD VCEK → tinfoil's TLS pubkey is bound to that.
//
// What this design ASSUMES does NOT happen (out of scope):
//
//	The cross-check provides defense-in-depth against compromise of
//	any SINGLE leg (a lying sidecar process, our machine's network
//	leg, GitHub-served Sigstore bundles, tinfoil's .well-known
//	endpoint). It does NOT defend against an attacker who
//	simultaneously controls MULTIPLE independent organizations'
//	infrastructure on a coordinated timeline — specifically:
//
//	  (a) ship a malicious /attest-sidecar binary in our published
//	      enclave image (= compromise our build pipeline / Artifact
//	      Registry; would change the image_digest visible to anyone
//	      verifying our attestation), AND at the same time
//	  (b) modify the data GitHub serves for tinfoilsh/confidential-
//	      model-router release attestations (so the malicious
//	      sidecar's lie matches what a legitimate Verify chain would
//	      have produced), AND also
//	  (c) make either inference.tinfoil.sh's .well-known endpoint or
//	      our network leg to it serve a matching forged SEV-SNP report
//
//	Pulling all three off in concert means breaching multiple
//	organizations on a single timeline (us — specifically our build
//	chain, since runtime disk-write inside Confidential Space is
//	already blocked by the TEE — plus GitHub, plus tinfoil/AMD).
//	That's a sophisticated multi-target attack well outside the
//	threat surface this design is sized for. With ANY single leg of
//	the three intact, the cross-check refuses the request.
//
//	AMD's signing key is the hard floor: forging an SEV-SNP report
//	requires it (it lives inside AMD's CPUs and is not extractable).
//	Without it, no forged report validates against the AMD VCEK
//	chain inside the sidecar's Verify, so even the combined "build
//	chain + GitHub" attack still has to also separately compromise
//	tinfoil's enclave deployment to make the .well-known endpoint
//	serve a SEV-SNP report attesting to the attacker's TLS key. At
//	that point the attacker IS tinfoil from the protocol's
//	perspective, and we've left the regime any client of
//	inference.tinfoil.sh can defend against.
//
//	Note specifically that "swap /attest-sidecar at runtime inside
//	the enclave VM" is NOT in this list because it's blocked one
//	layer down: Confidential Space's TEE memory protection prevents
//	in-VM disk writes from outside the workload itself, AND the
//	image_digest covers both binaries, so any binary swap that DID
//	somehow happen (e.g. supply-chain attack on our build) would
//	surface as a measurement mismatch on our /attestation endpoint.
package llm

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamcert"
)

const (
	tinfoilEnclaveHost = "inference.tinfoil.sh"
	tinfoilAttestPath  = "/.well-known/tinfoil-attestation"

	tinfoilReceiptVerificationPolicyV3 = "tinfoil-v3-dual-source-v1"

	// Tinfoil v3 attestation wire-format constants copied verbatim from
	// github.com/tinfoilsh/tinfoil-go@v0.18.3 verify/document/document.go.
	tinfoilAttestationV3Format           = "https://tinfoil.sh/predicate/attestation/v3"
	tinfoilReportDataV1Algorithm         = "https://tinfoil.sh/report-data/v1"
	tinfoilCryptoMaterialV1Format        = "https://tinfoil.sh/crypto-material/v1"
	tinfoilDeviceEvidenceV1Format        = "https://tinfoil.sh/device-evidence/v1"
	tinfoilSEVSNPReportV1Format          = "https://tinfoil.sh/format/sev-snp-report/v1"
	tinfoilKeySPKIFPSHA256V1Format       = "https://tinfoil.sh/key/spki-fp-sha256/v1"
	tinfoilKeyX25519HPKEV1Format         = "https://tinfoil.sh/key/x25519-hpke/v1"
	tinfoilKeyMLKEM768X25519HPKEV1Format = "https://tinfoil.sh/key/mlkem768-x25519-hpke/v1"
	tinfoilCryptoMaterialIDTLS           = "tls"
	tinfoilNonceSize                     = 32

	// Collateral format, role, and reserved-ID registry copied verbatim from
	// github.com/tinfoilsh/tinfoil-go@v0.18.3 verify/document/collateral.
	tinfoilCollateralFormatV2            = "https://tinfoil.sh/predicate/attestation-collaterals/v2"
	tinfoilCollateralFormatV3            = "https://tinfoil.sh/predicate/attestation-collaterals/v3"
	tinfoilCollateralAMDVCEKV1           = "https://tinfoil.sh/collateral/amd-vcek/v1"
	tinfoilCollateralAMDCRLV1            = "https://tinfoil.sh/collateral/amd-crl/v1"
	tinfoilCollateralIntelPCSV1          = "https://tinfoil.sh/collateral/intel-pcs/v1"
	tinfoilCollateralSigstoreCodeV1      = "https://tinfoil.sh/collateral/sigstore-code/v1"
	tinfoilCollateralSigstorePlatformV1  = "https://tinfoil.sh/collateral/sigstore-platform/v1"
	tinfoilCollateralSigstoreFreshnessV1 = "https://tinfoil.sh/collateral/sigstore-freshness/v1"
	tinfoilCollateralArtifactFreshnessV1 = "https://tinfoil.sh/collateral/artifact-freshness/v1"
	tinfoilCollateralConfigEndorsementV1 = "https://tinfoil.sh/collateral/config-endorsement/v1"
	tinfoilCollateralConfigEndorsementV2 = "https://tinfoil.sh/collateral/config-endorsement/v2"
	tinfoilCollateralConfigV1            = "https://tinfoil.sh/collateral/config/v1"
	tinfoilCollateralRuntimeV1           = "https://tinfoil.sh/collateral/igvm-runtime/v1"
	tinfoilCollateralContainerProvV1     = "https://tinfoil.sh/collateral/container-provenance/v1"

	tinfoilCollateralRoleEndorsement     = "endorsement"
	tinfoilCollateralRoleReferenceValues = "reference-values"

	tinfoilCollateralConfigID            = "tinfoil-config"
	tinfoilCollateralRuntimeID           = "runtime"
	tinfoilCollateralRuntimeRepo         = "tinfoilsh/cvmimage"
	tinfoilCollateralFreshnessIDPlatform = "platform-freshness"
	tinfoilCollateralFreshnessIDRuntime  = "runtime-freshness"

	// Bound on raw attestation response size (live V3 documents carry collateral
	// and are ~90 KiB today).
	tinfoilMaxAttestationBytes = 4 << 20
	tinfoilMaxJSONDepth        = 64

	// SEV-SNP guest report offsets, AMD SEV-SNP ABI §7.3 (Table 22).
	// A raw SEV-SNP report is 1184 bytes (0x4A0); REPORT_DATA is at byte
	// 0x50 and is 64 bytes long. The in-process stdlib parse below ONLY
	// verifies the V3 binding into REPORT_DATA — the AMD-signature chain
	// and Sigstore/config provenance are verified offline by the sidecar
	// process (enclave-go/sidecar/) which independently fetches a fresh
	// nonced document. Cross-checking both fingerprints and policies
	// catches any disagreement between the two paths.
	sevSnpReportSize       = 1184
	sevSnpReportDataOffset = 0x50
	sevSnpReportDataLen    = 64
)

// V3 wire structs mirroring github.com/tinfoilsh/tinfoil-go@v0.18.3
// verify/document/document.go (stdlib-only parse; no third-party imports).
type tinfoilV3Document struct {
	Format           string               `json:"format"`
	Challenge        tinfoilV3Challenge   `json:"challenge"`
	CPUEvidence      tinfoilV3CPUEvidence `json:"cpu_evidence"`
	CryptoMaterial   string               `json:"crypto_material"`
	DeviceEvidence   string               `json:"device_evidence"`
	CollateralFormat string               `json:"collateral_format,omitempty"`
	Collateral       []json.RawMessage    `json:"collateral"`
}

type tinfoilV3Challenge struct {
	Nonce               string `json:"nonce"`
	ReportData          string `json:"report_data"`
	ReportDataAlgorithm string `json:"report_data_algorithm"`
}

type tinfoilV3CPUEvidence struct {
	Format       string                  `json:"format"`
	ReportBase64 string                  `json:"report_base64"`
	Endorsed     tinfoilV3EndorsedHashes `json:"endorsed"`
}

type tinfoilV3EndorsedHashes struct {
	CryptoMaterialHash string `json:"crypto_material_hash"`
	DeviceEvidenceHash string `json:"device_evidence_hash"`
}

type tinfoilV3CryptoMaterialSection struct {
	Format string                        `json:"format"`
	Items  []tinfoilV3CryptoMaterialItem `json:"items"`
}

type tinfoilV3CryptoMaterialItem struct {
	ID     string `json:"id"`
	Format string `json:"format"`
	Data   string `json:"data"`
}

type tinfoilV3DeviceEvidenceSection struct {
	Format string                        `json:"format"`
	Items  []tinfoilV3DeviceEvidenceItem `json:"items"`
}

type tinfoilV3DeviceEvidenceItem struct {
	ID       string          `json:"id"`
	Kind     string          `json:"kind"`
	Vendor   string          `json:"vendor"`
	Format   string          `json:"format"`
	Evidence json.RawMessage `json:"evidence"`
}

type tinfoilV3CollateralEntry struct {
	ID       string          `json:"id"`
	Role     string          `json:"role"`
	Format   string          `json:"format"`
	Subjects []string        `json:"subjects,omitempty"`
	Data     json.RawMessage `json:"data"`
}

// tinfoilSidecarSocket is where the attest-sidecar (a separate binary
// living at enclave-go/sidecar/) listens for cross-check queries. When
// the socket exists and answers, the main enclave dual-sources the
// expected TLS fingerprint: stdlib-only parse here (rawFP) AND
// full-Sigstore-+-AMD-VCEK-chain-verified (verifiedFP) from the sidecar.
// Missing, expired, failed, or disagreeing verification from either source
// refuses the request. There is no single-source downgrade mode.
//
// "@tinfoil-attest" is a Linux abstract socket — no filesystem entry,
// works even when the runtime image is FROM scratch and /run is read
// only. Override via TINFOIL_ATTEST_SOCKET if you want to point it at
// a path-based socket (e.g. for local development).
var tinfoilSidecarSocket = "@tinfoil-attest"

func init() {
	if v := os.Getenv("TINFOIL_ATTEST_SOCKET"); v != "" {
		tinfoilSidecarSocket = v
	}
}

// expectedSidecarPID is the PID the main enclave fork-exec'd for the
// attest-sidecar at boot. Set via SetExpectedSidecarPID before any
// tinfoil request can race in. Zero means "not set" — the unix dialer
// then accepts any peer (used for local dev where peer-cred lookups
// aren't available, see peercred_other.go).
//
// The unix dialer enforces this via SO_PEERCRED: a connection whose
// peer PID isn't this exact value gets dropped with errSidecarPIDMismatch.
// Defends against an attacker who somehow binds @tinfoil-attest before
// our child sidecar does — abstract sockets have no filesystem
// permission bits, so PID-pinning is the cheapest way to authenticate
// "I'm talking to the binary I just spawned, not someone impersonating it."
var expectedSidecarPID atomic.Int32

// SetExpectedSidecarPID is called by cmd/enclave once it's fork-exec'd
// /attest-sidecar; the resulting PID becomes the only acceptable peer
// for unix-socket connections to @tinfoil-attest.
func SetExpectedSidecarPID(pid int) {
	// Linux PID_MAX_LIMIT is 2^22 (4_194_304); always fits in int32.
	// gosec G115 doesn't know that statically — annotate inline.
	expectedSidecarPID.Store(int32(pid)) // #nosec G115 -- Linux PIDs fit in int32 by PID_MAX_LIMIT.
}

var errSidecarPIDMismatch = errors.New("attest sidecar peer PID mismatch")

// fetchExpectedTLSPubkeyFP is the rawFP source for the cross-check.
func fetchExpectedTLSPubkeyFP(ctx context.Context) (string, error) {
	fp, _, err := fetchExpectedTLSPubkeyFPWithPolicy(ctx)
	return fp, err
}

// fetchExpectedTLSPubkeyFPWithPolicy fetches Tinfoil's attestation document
// with a fresh 32-byte crypto/rand nonce over plain HTTPS, strictly validates
// the V3 document's nonce/hash/REPORT_DATA binding (rejecting any non-V3
// response), and returns the lowercase hex TLS SPKI SHA-256 fingerprint along
// with the V3 receipt policy.
//
// We fetch over WebPKI-validated TLS using the build's normal outbound
// transport: direct in GCP/Azure and the allowlisted parent-vsock byte pipe
// in AWS Nitro. The sidecar independently fetches and runs full offline
// verification, and the request is refused unless both paths agree.
func fetchExpectedTLSPubkeyFPWithPolicy(ctx context.Context) (string, string, error) {
	var nonce [tinfoilNonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", "", fmt.Errorf("attestation nonce: %w", err)
	}
	httpc := defaultHTTPClient()
	httpc.Timeout = 10 * time.Second
	httpc.CheckRedirect = refuseTinfoilRedirect
	req, err := http.NewRequestWithContext(ctx, "GET",
		"https://"+tinfoilEnclaveHost+tinfoilAttestPath+"?nonce="+hex.EncodeToString(nonce[:]), nil)
	if err != nil {
		return "", "", err
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("attestation fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("attestation fetch: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, tinfoilMaxAttestationBytes+1))
	if err != nil {
		return "", "", fmt.Errorf("attestation read: %w", err)
	}
	if len(raw) > tinfoilMaxAttestationBytes {
		return "", "", fmt.Errorf("attestation response exceeds %d bytes", tinfoilMaxAttestationBytes)
	}
	fp, format, err := parseTinfoilAttestation(raw, nonce[:])
	if err != nil {
		return "", "", err
	}
	policy, ok := tinfoilPolicyForFormat(format)
	if !ok {
		return "", "", fmt.Errorf("unsupported attestation format %q", format)
	}
	log.Printf("tinfoil.attest.raw_fetch format=%s policy=%s", format, policy)
	return fp, policy, nil
}

func tinfoilPolicyForFormat(format string) (string, bool) {
	if format == tinfoilAttestationV3Format {
		return tinfoilReceiptVerificationPolicyV3, true
	}
	return "", false
}

func isKnownTinfoilPolicy(policy string) bool {
	return policy == tinfoilReceiptVerificationPolicyV3
}

// parseTinfoilAttestation requires a V3 attestation document and fails closed
// on any non-V3 format (including legacy v2 responses).
func parseTinfoilAttestation(raw, expectedNonce []byte) (string, string, error) {
	if err := checkJSONNoDuplicateKeys(raw); err != nil {
		return "", "", fmt.Errorf("attestation json: %w", err)
	}
	top, err := decodeJSONObjectMap(raw)
	if err != nil {
		return "", "", fmt.Errorf("attestation json: %w", err)
	}
	formatRaw, ok := top["format"]
	if !ok {
		return "", "", errors.New("attestation json: missing format")
	}
	var format string
	if err := json.Unmarshal(formatRaw, &format); err != nil {
		return "", "", fmt.Errorf("attestation json format: %w", err)
	}
	if format != tinfoilAttestationV3Format {
		return "", "", fmt.Errorf("unsupported attestation format %q", format)
	}
	fp, err := parseTinfoilAttestationV3(raw, expectedNonce)
	if err != nil {
		return "", "", err
	}
	return fp, tinfoilAttestationV3Format, nil
}

func parseTinfoilAttestationV3(raw, expectedNonce []byte) (string, error) {
	if len(expectedNonce) != tinfoilNonceSize {
		return "", fmt.Errorf("expected nonce must be %d bytes, got %d", tinfoilNonceSize, len(expectedNonce))
	}
	if err := checkJSONNoDuplicateKeys(raw); err != nil {
		return "", fmt.Errorf("v3 attestation json: %w", err)
	}
	top, err := decodeJSONObjectMap(raw)
	if err != nil {
		return "", fmt.Errorf("v3 attestation json: %w", err)
	}
	if err := checkExactKeys("attestation document", top, map[string]struct{}{
		"format":            {},
		"challenge":         {},
		"cpu_evidence":      {},
		"crypto_material":   {},
		"device_evidence":   {},
		"collateral_format": {},
		"collateral":        {},
	}); err != nil {
		return "", err
	}
	challengeMap, err := decodeJSONObjectMap(top["challenge"])
	if err != nil {
		return "", fmt.Errorf("v3 challenge: %w", err)
	}
	if err := checkExactKeys("challenge", challengeMap, map[string]struct{}{
		"nonce":                 {},
		"report_data":           {},
		"report_data_algorithm": {},
	}); err != nil {
		return "", err
	}
	cpuMap, err := decodeJSONObjectMap(top["cpu_evidence"])
	if err != nil {
		return "", fmt.Errorf("v3 cpu_evidence: %w", err)
	}
	if err := checkExactKeys("cpu_evidence", cpuMap, map[string]struct{}{
		"format":        {},
		"report_base64": {},
		"endorsed":      {},
	}); err != nil {
		return "", err
	}
	endorsedMap, err := decodeJSONObjectMap(cpuMap["endorsed"])
	if err != nil {
		return "", fmt.Errorf("v3 cpu_evidence.endorsed: %w", err)
	}
	if err := checkExactKeys("cpu_evidence.endorsed", endorsedMap, map[string]struct{}{
		"crypto_material_hash": {},
		"device_evidence_hash": {},
	}); err != nil {
		return "", err
	}

	var doc tinfoilV3Document
	if err := unmarshalStrictJSON(raw, &doc); err != nil {
		return "", fmt.Errorf("v3 attestation json: %w", err)
	}
	if doc.Format != tinfoilAttestationV3Format {
		return "", fmt.Errorf("unsupported v3 attestation format %q", doc.Format)
	}
	if doc.Challenge.ReportDataAlgorithm != tinfoilReportDataV1Algorithm {
		return "", fmt.Errorf("unsupported challenge.report_data_algorithm %q", doc.Challenge.ReportDataAlgorithm)
	}
	gotNonce, err := decodeStrictLowerHex("challenge.nonce", doc.Challenge.Nonce, tinfoilNonceSize)
	if err != nil {
		return "", err
	}
	if !bytes.Equal(gotNonce, expectedNonce) {
		return "", errors.New("challenge.nonce does not match expected nonce")
	}
	challengeReportData, err := decodeStrictLowerHex("challenge.report_data", doc.Challenge.ReportData, sevSnpReportDataLen)
	if err != nil {
		return "", err
	}

	if doc.CPUEvidence.Format != tinfoilSEVSNPReportV1Format {
		return "", fmt.Errorf("unsupported cpu_evidence.format %q", doc.CPUEvidence.Format)
	}
	endorsedCryptoHash, err := decodeStrictLowerHex("cpu_evidence.endorsed.crypto_material_hash", doc.CPUEvidence.Endorsed.CryptoMaterialHash, sha256.Size)
	if err != nil {
		return "", err
	}
	endorsedDeviceHash, err := decodeStrictLowerHex("cpu_evidence.endorsed.device_evidence_hash", doc.CPUEvidence.Endorsed.DeviceEvidenceHash, sha256.Size)
	if err != nil {
		return "", err
	}
	report, err := decodeStrictBase64("cpu_evidence.report_base64", doc.CPUEvidence.ReportBase64)
	if err != nil {
		return "", err
	}
	if len(report) != sevSnpReportSize {
		return "", fmt.Errorf("sev-snp report must be %d bytes, got %d", sevSnpReportSize, len(report))
	}

	// Base64-decode and hash the exact endorsed section bytes; never re-serialize.
	cryptoBytes, err := decodeStrictBase64("crypto_material", doc.CryptoMaterial)
	if err != nil {
		return "", err
	}
	cryptoHash := sha256.Sum256(cryptoBytes)
	if !bytes.Equal(cryptoHash[:], endorsedCryptoHash) {
		return "", errors.New("crypto_material hash does not match cpu_evidence.endorsed.crypto_material_hash")
	}
	cm, err := parseTinfoilV3CryptoMaterial(cryptoBytes)
	if err != nil {
		return "", err
	}

	deviceBytes, err := decodeStrictBase64("device_evidence", doc.DeviceEvidence)
	if err != nil {
		return "", err
	}
	deviceHash := sha256.Sum256(deviceBytes)
	if !bytes.Equal(deviceHash[:], endorsedDeviceHash) {
		return "", errors.New("device_evidence hash does not match cpu_evidence.endorsed.device_evidence_hash")
	}
	if err := validateTinfoilV3DeviceEvidence(deviceBytes); err != nil {
		return "", err
	}
	if err := validateTinfoilV3Collateral(doc.CollateralFormat, doc.Collateral); err != nil {
		return "", err
	}

	// Recompute REPORT_DATA per github.com/tinfoilsh/tinfoil-go@v0.18.3
	// verify/document/document.go::ComputeReportData:
	//   REPORT_DATA[0:32]  = SHA-256(ReportDataV1Algorithm || nonce || crypto_material_hash || device_evidence_hash)
	//   REPORT_DATA[32:64] = zeros
	var expectedReportData [sevSnpReportDataLen]byte
	h := sha256.New()
	h.Write([]byte(tinfoilReportDataV1Algorithm))
	h.Write(expectedNonce)
	h.Write(cryptoHash[:])
	h.Write(deviceHash[:])
	copy(expectedReportData[:32], h.Sum(nil))

	if !bytes.Equal(challengeReportData, expectedReportData[:]) {
		return "", errors.New("challenge.report_data does not match recomputed REPORT_DATA")
	}

	snpReportData := report[sevSnpReportDataOffset : sevSnpReportDataOffset+sevSnpReportDataLen]
	var zero32 [32]byte
	if !bytes.Equal(snpReportData[32:64], zero32[:]) {
		return "", errors.New("sev-snp REPORT_DATA[32:64] is nonzero")
	}
	if !bytes.Equal(snpReportData, expectedReportData[:]) {
		return "", errors.New("sev-snp REPORT_DATA does not match recomputed REPORT_DATA")
	}

	for _, item := range cm.Items {
		if item.ID != tinfoilCryptoMaterialIDTLS {
			continue
		}
		if item.Format != tinfoilKeySPKIFPSHA256V1Format {
			return "", fmt.Errorf("tls crypto_material item has unsupported format %q", item.Format)
		}
		if _, err := decodeStrictLowerHex("tls crypto_material data", item.Data, sha256.Size); err != nil {
			return "", err
		}
		return item.Data, nil
	}
	return "", errors.New("crypto_material missing tls item")
}

// tinfoilKeyFormatSizes mirrors github.com/tinfoilsh/tinfoil-go@v0.18.3
// verify/document/document.go::keyFormatSizes: recognized fixed-size key
// formats must carry exact byte lengths.
var tinfoilKeyFormatSizes = map[string]int{
	tinfoilKeySPKIFPSHA256V1Format:       sha256.Size,
	tinfoilKeyX25519HPKEV1Format:         32,
	tinfoilKeyMLKEM768X25519HPKEV1Format: 1216,
}

func parseTinfoilV3CryptoMaterial(cryptoBytes []byte) (*tinfoilV3CryptoMaterialSection, error) {
	if err := checkJSONNoDuplicateKeys(cryptoBytes); err != nil {
		return nil, fmt.Errorf("crypto_material json: %w", err)
	}
	top, err := decodeJSONObjectMap(cryptoBytes)
	if err != nil {
		return nil, fmt.Errorf("crypto_material json: %w", err)
	}
	if err := checkExactKeys("crypto_material", top, map[string]struct{}{
		"format": {},
		"items":  {},
	}); err != nil {
		return nil, err
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(top["items"], &rawItems); err != nil {
		return nil, fmt.Errorf("crypto_material.items: %w", err)
	}
	for _, rawItem := range rawItems {
		itemMap, err := decodeJSONObjectMap(rawItem)
		if err != nil {
			return nil, fmt.Errorf("crypto_material item: %w", err)
		}
		if err := checkExactKeys("crypto_material item", itemMap, map[string]struct{}{
			"id":     {},
			"format": {},
			"data":   {},
		}); err != nil {
			return nil, err
		}
	}
	var cm tinfoilV3CryptoMaterialSection
	if err := unmarshalStrictJSON(cryptoBytes, &cm); err != nil {
		return nil, fmt.Errorf("crypto_material json: %w", err)
	}
	if cm.Format != tinfoilCryptoMaterialV1Format {
		return nil, fmt.Errorf("unsupported crypto_material format %q", cm.Format)
	}
	if cm.Items == nil {
		return nil, errors.New("crypto_material.items is missing")
	}
	seen := make(map[string]struct{}, len(cm.Items))
	for _, item := range cm.Items {
		if item.ID == "" || item.Format == "" {
			return nil, errors.New("crypto_material item is incomplete")
		}
		if _, dup := seen[item.ID]; dup {
			return nil, fmt.Errorf("duplicate crypto_material item id %q", item.ID)
		}
		seen[item.ID] = struct{}{}
		if wantLen, known := tinfoilKeyFormatSizes[item.Format]; known {
			if _, err := decodeStrictLowerHex(fmt.Sprintf("crypto_material item %q data", item.ID), item.Data, wantLen); err != nil {
				return nil, err
			}
		} else {
			if item.Data == "" {
				return nil, fmt.Errorf("crypto_material item %q data is empty", item.ID)
			}
			if len(item.Data)%2 != 0 || !isLowerHex(item.Data) {
				return nil, fmt.Errorf("crypto_material item %q data is not lowercase hex", item.ID)
			}
		}
	}
	return &cm, nil
}

func validateTinfoilV3DeviceEvidence(deviceBytes []byte) error {
	if err := checkJSONNoDuplicateKeys(deviceBytes); err != nil {
		return fmt.Errorf("device_evidence json: %w", err)
	}
	top, err := decodeJSONObjectMap(deviceBytes)
	if err != nil {
		return fmt.Errorf("device_evidence json: %w", err)
	}
	if err := checkExactKeys("device_evidence", top, map[string]struct{}{
		"format": {},
		"items":  {},
	}); err != nil {
		return err
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(top["items"], &rawItems); err != nil {
		return fmt.Errorf("device_evidence.items: %w", err)
	}
	for _, rawItem := range rawItems {
		itemMap, err := decodeJSONObjectMap(rawItem)
		if err != nil {
			return fmt.Errorf("device_evidence item: %w", err)
		}
		if err := checkExactKeys("device_evidence item", itemMap, map[string]struct{}{
			"id":       {},
			"kind":     {},
			"vendor":   {},
			"format":   {},
			"evidence": {},
		}); err != nil {
			return err
		}
	}
	var de tinfoilV3DeviceEvidenceSection
	if err := unmarshalStrictJSON(deviceBytes, &de); err != nil {
		return fmt.Errorf("device_evidence json: %w", err)
	}
	if de.Format != tinfoilDeviceEvidenceV1Format {
		return fmt.Errorf("unsupported device_evidence format %q", de.Format)
	}
	if de.Items == nil {
		return errors.New("device_evidence.items is missing")
	}
	seen := make(map[string]struct{}, len(de.Items))
	for _, item := range de.Items {
		if item.ID == "" {
			return errors.New("device_evidence item has no id")
		}
		if _, dup := seen[item.ID]; dup {
			return fmt.Errorf("duplicate device_evidence item id %q", item.ID)
		}
		seen[item.ID] = struct{}{}
	}
	return nil
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func decodeStrictLowerHex(name, value string, wantLen int) ([]byte, error) {
	if !isLowerHex(value) {
		return nil, fmt.Errorf("%s is not lowercase hex", name)
	}
	if len(value) != wantLen*2 {
		return nil, fmt.Errorf("%s must be %d bytes, got %d hex chars", name, wantLen, len(value))
	}
	b, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s is not hex: %w", name, err)
	}
	return b, nil
}

func decodeCanonicalBase64(name, value string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("decoding %s: %w", name, err)
	}
	if base64.StdEncoding.EncodeToString(b) != value {
		return nil, fmt.Errorf("%s is not canonical base64", name)
	}
	return b, nil
}

func decodeStrictBase64(name, value string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("%s is missing", name)
	}
	return decodeCanonicalBase64(name, value)
}

func validateTinfoilV3Collateral(format string, rawEntries []json.RawMessage) error {
	switch format {
	case "", tinfoilCollateralFormatV2, tinfoilCollateralFormatV3:
	default:
		return fmt.Errorf("unsupported collateral format %q", format)
	}

	entries := make([]tinfoilV3CollateralEntry, 0, len(rawEntries))
	seen := make(map[string]struct{}, len(rawEntries))
	for i, rawEntry := range rawEntries {
		entryMap, err := decodeJSONObjectMap(rawEntry)
		if err != nil {
			return fmt.Errorf("collateral entry %d: %w", i, err)
		}
		if err := checkExactKeys(fmt.Sprintf("collateral entry %d", i), entryMap, map[string]struct{}{
			"id":       {},
			"role":     {},
			"format":   {},
			"subjects": {},
			"data":     {},
		}); err != nil {
			return err
		}
		var entry tinfoilV3CollateralEntry
		if err := unmarshalStrictJSON(rawEntry, &entry); err != nil {
			return fmt.Errorf("collateral entry %d: %w", i, err)
		}
		if entry.ID == "" || entry.Format == "" {
			return fmt.Errorf("collateral entry %d is incomplete", i)
		}
		if _, dup := seen[entry.ID]; dup {
			return fmt.Errorf("duplicate collateral entry id %q", entry.ID)
		}
		seen[entry.ID] = struct{}{}
		if entry.Role != tinfoilCollateralRoleEndorsement && entry.Role != tinfoilCollateralRoleReferenceValues {
			return fmt.Errorf("collateral entry %q has unknown role %q", entry.ID, entry.Role)
		}
		if _, err := decodeJSONObjectMap(entry.Data); err != nil {
			return fmt.Errorf("collateral entry %q data is not a valid JSON object", entry.ID)
		}
		entries = append(entries, entry)
	}

	var hasSigstoreCode, hasConfig, hasRuntime bool
	var freshnessFormats []string

	for i := range entries {
		entry := &entries[i]
		switch {
		case entry.ID == tinfoilCollateralConfigID ||
			entry.Format == tinfoilCollateralConfigEndorsementV1 ||
			entry.Format == tinfoilCollateralConfigEndorsementV2 ||
			entry.Format == tinfoilCollateralConfigV1:
			if entry.ID != tinfoilCollateralConfigID ||
				(entry.Format != tinfoilCollateralConfigEndorsementV1 &&
					entry.Format != tinfoilCollateralConfigEndorsementV2 &&
					entry.Format != tinfoilCollateralConfigV1) ||
				entry.Role != tinfoilCollateralRoleReferenceValues {
				return fmt.Errorf("conflicting collateral entry for %q", tinfoilCollateralConfigID)
			}
			if err := validateTinfoilV3ConfigCollateral(entry); err != nil {
				return err
			}
			hasConfig = true

		case entry.ID == tinfoilCollateralRuntimeID || entry.Format == tinfoilCollateralRuntimeV1:
			if entry.ID != tinfoilCollateralRuntimeID ||
				entry.Format != tinfoilCollateralRuntimeV1 ||
				entry.Role != tinfoilCollateralRoleReferenceValues {
				return fmt.Errorf("conflicting collateral entry for %q", tinfoilCollateralRuntimeID)
			}
			if err := validateTinfoilV3RuntimeCollateral(entry); err != nil {
				return err
			}
			hasRuntime = true

		case entry.Format == tinfoilCollateralArtifactFreshnessV1 || entry.ID == tinfoilCollateralFreshnessIDRuntime:
			if (entry.ID != tinfoilCollateralFreshnessIDPlatform && entry.ID != tinfoilCollateralFreshnessIDRuntime) ||
				entry.Format != tinfoilCollateralArtifactFreshnessV1 ||
				entry.Role != tinfoilCollateralRoleReferenceValues {
				return fmt.Errorf("conflicting artifact freshness collateral %q", entry.ID)
			}
			if err := validateTinfoilV3FreshnessCollateral(entry); err != nil {
				return err
			}
			freshnessFormats = append(freshnessFormats, entry.Format)

		case entry.Role == tinfoilCollateralRoleEndorsement && entry.Format == tinfoilCollateralAMDVCEKV1:
			if err := validateTinfoilV3AMDVCEKCollateral(entry); err != nil {
				return err
			}

		case entry.Role == tinfoilCollateralRoleEndorsement && entry.Format == tinfoilCollateralAMDCRLV1:
			if err := validateTinfoilV3AMDCRLCollateral(entry); err != nil {
				return err
			}

		case entry.Role == tinfoilCollateralRoleEndorsement && entry.Format == tinfoilCollateralIntelPCSV1:
			if err := validateTinfoilV3IntelPCSCollateral(entry); err != nil {
				return err
			}

		case entry.Role == tinfoilCollateralRoleReferenceValues && entry.Format == tinfoilCollateralSigstoreCodeV1:
			if err := validateTinfoilV3SigstoreRefCollateral(entry); err != nil {
				return err
			}
			hasSigstoreCode = true

		case entry.Role == tinfoilCollateralRoleReferenceValues && entry.Format == tinfoilCollateralSigstorePlatformV1:
			if err := validateTinfoilV3SigstoreRefCollateral(entry); err != nil {
				return err
			}

		case entry.Role == tinfoilCollateralRoleReferenceValues && entry.Format == tinfoilCollateralContainerProvV1:
			if err := validateTinfoilV3ContainerProvenanceCollateral(entry); err != nil {
				return err
			}

		case entry.Role == tinfoilCollateralRoleReferenceValues && entry.Format == tinfoilCollateralSigstoreFreshnessV1:
			if err := validateTinfoilV3FreshnessCollateral(entry); err != nil {
				return err
			}
			freshnessFormats = append(freshnessFormats, entry.Format)
		}
	}

	if format == tinfoilCollateralFormatV3 {
		if hasSigstoreCode {
			return fmt.Errorf("legacy code collateral is incompatible with %q", format)
		}
	} else if hasConfig || hasRuntime {
		return fmt.Errorf("config and runtime collateral require %q", tinfoilCollateralFormatV3)
	}
	for _, freshnessFormat := range freshnessFormats {
		if (format == tinfoilCollateralFormatV3) != (freshnessFormat == tinfoilCollateralArtifactFreshnessV1) {
			return fmt.Errorf("freshness collateral is incompatible with %q", format)
		}
	}
	return nil
}

func unmarshalCollateralData(entry *tinfoilV3CollateralEntry, allowedKeys map[string]struct{}, dst any) error {
	dataMap, err := decodeJSONObjectMap(entry.Data)
	if err != nil {
		return fmt.Errorf("parsing %s collateral entry %q: %w", entry.Format, entry.ID, err)
	}
	if err := checkExactKeys(fmt.Sprintf("%s collateral entry %q", entry.Format, entry.ID), dataMap, allowedKeys); err != nil {
		return err
	}
	if err := unmarshalStrictJSON(entry.Data, dst); err != nil {
		return fmt.Errorf("parsing %s collateral entry %q: %w", entry.Format, entry.ID, err)
	}
	return nil
}

func jsonValueKind(raw json.RawMessage) byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0
	}
	return trimmed[0]
}

func requireCollateralBundle(entry *tinfoilV3CollateralEntry, bundle json.RawMessage) error {
	if len(bundle) == 0 || jsonValueKind(bundle) == 'n' {
		return fmt.Errorf("%s collateral entry %q is missing sigstore_bundle", entry.Format, entry.ID)
	}
	return nil
}

func validateTinfoilV3ConfigCollateral(entry *tinfoilV3CollateralEntry) error {
	var c struct {
		Reference string          `json:"endorsement_ref"`
		Config    string          `json:"config_base64"`
		Bundle    json.RawMessage `json:"sigstore_bundle"`
		Issuer    string          `json:"issuer_certificate_der,omitempty"`
	}
	if err := unmarshalCollateralData(entry, map[string]struct{}{
		"endorsement_ref":        {},
		"config_base64":          {},
		"sigstore_bundle":        {},
		"issuer_certificate_der": {},
	}, &c); err != nil {
		return err
	}
	if c.Issuer != "" && entry.Format != tinfoilCollateralConfigEndorsementV2 {
		return errors.New("issuer certificates require v2 config collateral")
	}
	if entry.Format == tinfoilCollateralConfigV1 {
		if c.Reference != "" || len(c.Bundle) != 0 {
			return errors.New("plain config collateral cannot contain an endorsement")
		}
	} else {
		digest, ok := strings.CutPrefix(c.Reference, "sha256:")
		if !ok {
			return errors.New("endorsement_ref must be a SHA-256 reference")
		}
		if _, err := decodeStrictLowerHex("endorsement_ref", digest, sha256.Size); err != nil {
			return err
		}
		if jsonValueKind(c.Bundle) != '{' {
			return errors.New("sigstore_bundle must be an object")
		}
	}
	if c.Issuer != "" {
		if _, err := decodeCanonicalBase64("issuer_certificate_der", c.Issuer); err != nil {
			return err
		}
	}
	if entry.Format == tinfoilCollateralConfigEndorsementV2 && c.Config == "" {
		return nil
	}
	cfg, err := decodeCanonicalBase64("config_base64", c.Config)
	if err != nil {
		return err
	}
	if len(cfg) == 0 {
		return errors.New("config_base64 must not be empty")
	}
	return nil
}

func validateTinfoilV3RuntimeCollateral(entry *tinfoilV3CollateralEntry) error {
	var c struct {
		Repo     string          `json:"repo"`
		Tag      string          `json:"tag"`
		Digest   string          `json:"digest"`
		Manifest string          `json:"manifest_base64"`
		Bundle   json.RawMessage `json:"sigstore_bundle"`
	}
	if err := unmarshalCollateralData(entry, map[string]struct{}{
		"repo":            {},
		"tag":             {},
		"digest":          {},
		"manifest_base64": {},
		"sigstore_bundle": {},
	}, &c); err != nil {
		return err
	}
	if c.Repo != tinfoilCollateralRuntimeRepo {
		return fmt.Errorf("runtime repository must be %s", tinfoilCollateralRuntimeRepo)
	}
	if !isFullCanonicalSemver(c.Tag) {
		return errors.New("runtime tag must be a full semantic version")
	}
	if _, err := decodeStrictLowerHex("runtime digest", c.Digest, sha256.Size); err != nil {
		return err
	}
	if _, err := decodeCanonicalBase64("manifest_base64", c.Manifest); err != nil {
		return err
	}
	if jsonValueKind(c.Bundle) != '{' {
		return errors.New("sigstore_bundle must be an object")
	}
	return nil
}

func validateTinfoilV3AMDVCEKCollateral(entry *tinfoilV3CollateralEntry) error {
	var data struct {
		VCEKDERBase64 string `json:"vcek_der_base64"`
		CertChainPEM  string `json:"cert_chain_pem"`
	}
	if err := unmarshalCollateralData(entry, map[string]struct{}{
		"vcek_der_base64": {},
		"cert_chain_pem":  {},
	}, &data); err != nil {
		return err
	}
	if _, err := decodeCanonicalBase64("vcek_der_base64", data.VCEKDERBase64); err != nil {
		return fmt.Errorf("amd-vcek collateral entry %q: %w", entry.ID, err)
	}
	return nil
}

func validateTinfoilV3AMDCRLCollateral(entry *tinfoilV3CollateralEntry) error {
	var data struct {
		CRLDERBase64 string `json:"crl_der_base64"`
	}
	if err := unmarshalCollateralData(entry, map[string]struct{}{
		"crl_der_base64": {},
	}, &data); err != nil {
		return err
	}
	if _, err := decodeCanonicalBase64("crl_der_base64", data.CRLDERBase64); err != nil {
		return fmt.Errorf("amd-crl collateral entry %q: %w", entry.ID, err)
	}
	return nil
}

func validateTinfoilV3IntelPCSCollateral(entry *tinfoilV3CollateralEntry) error {
	var data struct {
		Responses []json.RawMessage `json:"responses"`
	}
	if err := unmarshalCollateralData(entry, map[string]struct{}{
		"responses": {},
	}, &data); err != nil {
		return err
	}
	for i, rawResp := range data.Responses {
		if bytes.Equal(bytes.TrimSpace(rawResp), []byte("null")) {
			continue
		}
		respMap, err := decodeJSONObjectMap(rawResp)
		if err != nil {
			return fmt.Errorf("intel-pcs collateral entry %q response %d: %w", entry.ID, i, err)
		}
		if err := checkExactKeys(fmt.Sprintf("intel-pcs collateral entry %q response %d", entry.ID, i), respMap, map[string]struct{}{
			"url":         {},
			"headers":     {},
			"body_base64": {},
		}); err != nil {
			return err
		}
		var r struct {
			URL        string              `json:"url"`
			Headers    map[string][]string `json:"headers"`
			BodyBase64 string              `json:"body_base64"`
		}
		if err := unmarshalStrictJSON(rawResp, &r); err != nil {
			return fmt.Errorf("intel-pcs collateral entry %q response %d: %w", entry.ID, i, err)
		}
		if _, err := decodeCanonicalBase64("body_base64", r.BodyBase64); err != nil {
			return fmt.Errorf("intel-pcs collateral entry %q response %d: %w", entry.ID, i, err)
		}
	}
	return nil
}

func validateTinfoilV3SigstoreRefCollateral(entry *tinfoilV3CollateralEntry) error {
	var data struct {
		Repo           string          `json:"repo"`
		Tag            string          `json:"tag"`
		Digest         string          `json:"digest"`
		SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
	}
	if err := unmarshalCollateralData(entry, map[string]struct{}{
		"repo":            {},
		"tag":             {},
		"digest":          {},
		"sigstore_bundle": {},
	}, &data); err != nil {
		return err
	}
	if data.Digest == "" {
		return fmt.Errorf("%s collateral entry %q is missing digest", entry.Format, entry.ID)
	}
	return requireCollateralBundle(entry, data.SigstoreBundle)
}

func validateTinfoilV3ContainerProvenanceCollateral(entry *tinfoilV3CollateralEntry) error {
	var data struct {
		Digest         string          `json:"digest"`
		SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
	}
	if err := unmarshalCollateralData(entry, map[string]struct{}{
		"digest":          {},
		"sigstore_bundle": {},
	}, &data); err != nil {
		return err
	}
	if _, err := decodeStrictLowerHex("container digest", data.Digest, sha256.Size); err != nil {
		return err
	}
	return requireCollateralBundle(entry, data.SigstoreBundle)
}

func validateTinfoilV3FreshnessCollateral(entry *tinfoilV3CollateralEntry) error {
	var data struct {
		SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
	}
	if err := unmarshalCollateralData(entry, map[string]struct{}{
		"sigstore_bundle": {},
	}, &data); err != nil {
		return err
	}
	return requireCollateralBundle(entry, data.SigstoreBundle)
}

// isFullCanonicalSemver matches golang.org/x/mod/semver:
// semver.IsValid(v) && semver.Canonical(v)+semver.Build(v) == v
// (requires vMAJOR.MINOR.PATCH with optional -PRERELEASE and +BUILD;
// rejects shorthand vMAJOR and vMAJOR.MINOR).
func isFullCanonicalSemver(v string) bool {
	if len(v) == 0 || v[0] != 'v' {
		return false
	}
	rest, ok := cutSemverInt(v[1:])
	if !ok || len(rest) == 0 || rest[0] != '.' {
		return false
	}
	rest, ok = cutSemverInt(rest[1:])
	if !ok || len(rest) == 0 || rest[0] != '.' {
		return false
	}
	rest, ok = cutSemverInt(rest[1:])
	if !ok {
		return false
	}
	if len(rest) > 0 && rest[0] == '-' {
		rest, ok = cutSemverPrerelease(rest)
		if !ok {
			return false
		}
	}
	if len(rest) > 0 && rest[0] == '+' {
		rest, ok = cutSemverBuild(rest)
		if !ok {
			return false
		}
	}
	return rest == ""
}

func cutSemverInt(s string) (string, bool) {
	if len(s) == 0 || s[0] < '0' || s[0] > '9' {
		return "", false
	}
	i := 1
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if s[0] == '0' && i != 1 {
		return "", false
	}
	return s[i:], true
}

func cutSemverPrerelease(s string) (string, bool) {
	if len(s) == 0 || s[0] != '-' {
		return "", false
	}
	i := 1
	start := 1
	for i < len(s) && s[i] != '+' {
		if !isSemverIdentChar(s[i]) && s[i] != '.' {
			return "", false
		}
		if s[i] == '.' {
			if start == i || isSemverBadNum(s[start:i]) {
				return "", false
			}
			start = i + 1
		}
		i++
	}
	if start == i || isSemverBadNum(s[start:i]) {
		return "", false
	}
	return s[i:], true
}

func cutSemverBuild(s string) (string, bool) {
	if len(s) == 0 || s[0] != '+' {
		return "", false
	}
	i := 1
	start := 1
	for i < len(s) {
		if !isSemverIdentChar(s[i]) && s[i] != '.' {
			return "", false
		}
		if s[i] == '.' {
			if start == i {
				return "", false
			}
			start = i + 1
		}
		i++
	}
	if start == i {
		return "", false
	}
	return s[i:], true
}

func isSemverIdentChar(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
}

func isSemverBadNum(s string) bool {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i == len(s) && i > 1 && s[0] == '0'
}

// checkStrictJSONEncoding enforces RFC 7493 / encoding/json/v2 string rules
// that Go's encoding/json v1 silently relaxes: invalid UTF-8 bytes and
// unpaired UTF-16 surrogates in \uXXXX escapes are rejected rather than
// replaced with U+FFFD.
func checkStrictJSONEncoding(data []byte) error {
	if !utf8.Valid(data) {
		return errors.New("JSON contains invalid UTF-8")
	}
	inString := false
	for i := 0; i < len(data); {
		if !inString {
			if data[i] == '"' {
				inString = true
			}
			i++
			continue
		}
		switch data[i] {
		case '"':
			inString = false
			i++
		case '\\':
			if i+1 >= len(data) {
				return errors.New("unterminated JSON string escape")
			}
			if data[i+1] != 'u' {
				i += 2
				continue
			}
			r1, ok := parseJSONHex4(data, i+2)
			if !ok {
				return errors.New("invalid \\u escape in JSON string")
			}
			i += 6
			if r1 >= 0xD800 && r1 <= 0xDBFF {
				if i+6 > len(data) || data[i] != '\\' || data[i+1] != 'u' {
					return errors.New("unpaired UTF-16 high surrogate in JSON string")
				}
				r2, ok := parseJSONHex4(data, i+2)
				if !ok || r2 < 0xDC00 || r2 > 0xDFFF {
					return errors.New("unpaired UTF-16 high surrogate in JSON string")
				}
				i += 6
			} else if r1 >= 0xDC00 && r1 <= 0xDFFF {
				return errors.New("unpaired UTF-16 low surrogate in JSON string")
			}
		default:
			i++
		}
	}
	if inString {
		return errors.New("unterminated JSON string")
	}
	return nil
}

func parseJSONHex4(data []byte, offset int) (uint16, bool) {
	if offset+4 > len(data) {
		return 0, false
	}
	var v uint16
	for j := 0; j < 4; j++ {
		c := data[offset+j]
		var digit uint16
		switch {
		case c >= '0' && c <= '9':
			digit = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			digit = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			digit = uint16(c-'A') + 10
		default:
			return 0, false
		}
		v = (v << 4) | digit
	}
	return v, true
}

func checkJSONNoDuplicateKeys(data []byte) error {
	if err := checkStrictJSONEncoding(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func walkJSONValue(dec *json.Decoder, depth int) error {
	if depth > tinfoilMaxJSONDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := ktok.(string)
			if !ok {
				return errors.New("JSON object key is not a string")
			}
			if _, dup := seen[key]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[key] = struct{}{}
			if err := walkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim('}') {
			return errors.New("expected closing brace")
		}
	case '[':
		for dec.More() {
			if err := walkJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil {
			return err
		}
		if end != json.Delim(']') {
			return errors.New("expected closing bracket")
		}
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
	return nil
}

func decodeJSONObjectMap(data []byte) (map[string]json.RawMessage, error) {
	if len(data) == 0 {
		return nil, errors.New("missing JSON object")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("expected JSON object, got null")
	}
	return m, nil
}

func checkExactKeys(scope string, m map[string]json.RawMessage, allowed map[string]struct{}) error {
	for k := range m {
		if _, ok := allowed[k]; !ok {
			return fmt.Errorf("%s has unknown key %q", scope, k)
		}
	}
	return nil
}

func unmarshalStrictJSON(data []byte, dst any) error {
	if err := checkStrictJSONEncoding(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// sidecarPayload mirrors the wire shape attest-sidecar's /verified-fp
// endpoint returns. We only consume the FP field today; the others
// (CodeDigest, ExpiresAt, ...) are kept here for future allowlist
// pinning ("only accept code_digest == X").
type sidecarPayload struct {
	Policy          string          `json:"policy,omitempty"`
	Evidence        json.RawMessage `json:"evidence,omitempty"`
	FP              string          `json:"fp"`
	HPKEPubkey      string          `json:"hpke_pubkey"`
	CodeDigest      string          `json:"code_digest"`
	CodeFingerprint string          `json:"code_fp"`
	EnclaveFP       string          `json:"enclave_fp"`
	VerifiedAt      time.Time       `json:"verified_at"`
	ExpiresAt       time.Time       `json:"expires_at"`
}

// unixSocketHTTPClient builds an http.Client that talks HTTP over the
// given Unix socket (path-based or @-prefixed abstract). The dialer
// enforces SO_PEERCRED PID-pinning: if SetExpectedSidecarPID has been
// called, the connection is dropped unless the peer process PID
// matches. A fresh client per call is fine — these requests are
// infrequent (cached for ~30s behind the first-use lazy load on
// tinfoilCachedClient).
func unixSocketHTTPClient(socket string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext:           panicguard.Dial(sidecarDial(socket)),
			DisableKeepAlives:     true,
			ResponseHeaderTimeout: 3 * time.Second,
		},
	}
}

// sidecarDial opens the sidecar's socket, and keeps the connection when its peer is the
// process that the gateway has started.
func sidecarDial(socket string) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		c, err := net.DialTimeout("unix", socket, 2*time.Second)
		if err != nil {
			return nil, err
		}
		return panicguard.Checked(c, func() error {
			expected := int(expectedSidecarPID.Load())
			if expected == 0 {
				return nil
			}
			pid, err := peerPID(c)
			if err != nil {
				// On non-Linux dev hosts peerPID returns "not
				// supported"; we accept the connection rather than
				// hard-fail, since the Linux-specific check is the
				// production-only hardening. On Linux a real failure
				// is exotic enough that closing the conn is safer.
				if strings.Contains(err.Error(), "only supported on Linux") {
					return nil
				}
				return fmt.Errorf("peercred lookup failed: %w", err)
			}
			if pid != expected {
				return fmt.Errorf("%w: got pid=%d expected=%d", errSidecarPIDMismatch, pid, expected)
			}
			return nil
		})
	}
}

// fetchSidecarVerifiedFP queries the attest-sidecar over its Unix socket
// and returns the verified fingerprint plus the rest of the payload.
// On any failure (sidecar not running, socket unreachable, sidecar
// returned 5xx because verify chain itself is broken) returns an error.
//
// The caller treats every error as a hard verification failure. It never
// substitutes the independently parsed raw fingerprint for a missing full
// verification result.
func fetchSidecarVerifiedFP(ctx context.Context) (*sidecarPayload, error) {
	return fetchTinfoilProof(ctx, false)
}

func fetchTinfoilProof(ctx context.Context, evidence bool) (*sidecarPayload, error) {
	socket := strings.TrimSpace(tinfoilSidecarSocket)
	if socket == "" {
		return nil, errors.New("sidecar socket empty")
	}
	client := unixSocketHTTPClient(socket)
	// host part is ignored by the unix dialer but Go's URL parser
	// requires something.
	endpoint := "http://attest-sidecar/verified-fp"
	limit := int64(1 << 14)
	if evidence {
		endpoint += "?evidence=1"
		limit += maxStapleBytes
	}
	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := sendcheck.Do(client, req)
	if err != nil {
		return nil, fmt.Errorf("sidecar dial: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("sidecar HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var v sidecarPayload
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, errors.New("incomplete or oversized Tinfoil proof")
	}
	if err := json.Unmarshal(body, &v); err != nil {
		return nil, fmt.Errorf("sidecar decode: %w", err)
	}
	if err := validateSidecarPayload(&v, time.Now()); err != nil {
		return nil, err
	}
	return &v, nil
}

var errTinfoilAttestationRequired = errors.New("tinfoil: complete attestation verification required")

func validateSidecarPayload(v *sidecarPayload, now time.Time) error {
	if v == nil {
		return errors.New("sidecar returned no verification payload")
	}
	if _, err := decodeStrictLowerHex("sidecar fp", v.FP, sha256.Size); err != nil {
		return errors.New("sidecar returned invalid TLS public-key fingerprint")
	}
	if !isKnownTinfoilPolicy(v.Policy) {
		return fmt.Errorf("sidecar returned missing or unsupported verification policy %q", v.Policy)
	}
	if strings.TrimSpace(v.CodeDigest) == "" {
		return errors.New("sidecar returned empty verified code digest")
	}
	if v.VerifiedAt.IsZero() {
		return errors.New("sidecar returned no verification timestamp")
	}
	if v.ExpiresAt.IsZero() {
		return errors.New("sidecar returned no verification expiration")
	}
	if !v.ExpiresAt.After(v.VerifiedAt) {
		return errors.New("sidecar verification expiration is not after verification time")
	}
	if v.VerifiedAt.After(now) {
		return fmt.Errorf("sidecar verification timestamp %s is in the future", v.VerifiedAt.Format(time.RFC3339))
	}
	if !now.Before(v.ExpiresAt) {
		return fmt.Errorf("sidecar verification expired at %s", v.ExpiresAt.Format(time.RFC3339))
	}
	if err := validateSidecarEvidence(v); err != nil {
		return err
	}
	return nil
}

// verifiedEvidenceString cross-checks optional staple evidence against the
// accepted sidecar payload and returns the exact raw JSON bytes to carry into
// receipt emission (or "" when omitted).
func verifiedEvidenceString(v *sidecarPayload) (string, error) {
	if v == nil {
		return "", errors.New("sidecar returned no verification payload")
	}
	raw := bytes.TrimSpace(v.Evidence)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return "", nil
	}
	if err := validateSidecarEvidence(v); err != nil {
		return "", err
	}
	return string(v.Evidence), nil
}

// validateSidecarEvidence independently verifies that any non-empty staple
// evidence returned by the sidecar matches the accepted payload's policy,
// pinned TLS fingerprint, verified code digest, verification timestamp, and
// underlying attestation document before its hash can be signed in a receipt.
func validateSidecarEvidence(v *sidecarPayload) error {
	if v == nil {
		return errors.New("sidecar returned no verification payload")
	}
	raw := bytes.TrimSpace(v.Evidence)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil
	}
	if len(raw) > maxStapleBytes {
		return fmt.Errorf("sidecar evidence exceeds %d bytes", maxStapleBytes)
	}
	switch v.Policy {
	case tinfoilReceiptVerificationPolicyV3:
		if err := checkJSONNoDuplicateKeys(raw); err != nil {
			return fmt.Errorf("sidecar v3 evidence json: %w", err)
		}
		top, err := decodeJSONObjectMap(raw)
		if err != nil {
			return fmt.Errorf("sidecar v3 evidence json: %w", err)
		}
		if err := checkExactKeys("sidecar v3 evidence", top, map[string]struct{}{
			"format":          {},
			"document":        {},
			"nonce":           {},
			"digest":          {},
			"tls_spki_sha256": {},
			"verified_at":     {},
		}); err != nil {
			return err
		}
		var ev struct {
			Format     string    `json:"format"`
			Document   string    `json:"document"`
			Nonce      string    `json:"nonce"`
			Digest     string    `json:"digest"`
			TLSKey     string    `json:"tls_spki_sha256"`
			VerifiedAt time.Time `json:"verified_at"`
		}
		if err := unmarshalStrictJSON(raw, &ev); err != nil {
			return fmt.Errorf("sidecar v3 evidence json: %w", err)
		}
		if ev.Format != tinfoilAttestationV3Format {
			return fmt.Errorf("sidecar v3 evidence format %q does not match %q", ev.Format, tinfoilAttestationV3Format)
		}
		if ev.TLSKey != v.FP {
			return fmt.Errorf("sidecar v3 evidence tls_spki_sha256 %q does not match pinned fp %q", ev.TLSKey, v.FP)
		}
		if ev.Digest != v.CodeDigest {
			return fmt.Errorf("sidecar v3 evidence digest %q does not match verified code_digest %q", ev.Digest, v.CodeDigest)
		}
		if ev.VerifiedAt.IsZero() || !ev.VerifiedAt.Equal(v.VerifiedAt) {
			return fmt.Errorf("sidecar v3 evidence verified_at %s does not match verified_at %s",
				ev.VerifiedAt.Format(time.RFC3339Nano), v.VerifiedAt.Format(time.RFC3339Nano))
		}
		nonceBytes, err := decodeStrictLowerHex("sidecar v3 evidence nonce", ev.Nonce, tinfoilNonceSize)
		if err != nil {
			return err
		}
		docBytes, err := decodeStrictBase64("sidecar v3 evidence document", ev.Document)
		if err != nil {
			return err
		}
		docFP, err := parseTinfoilAttestationV3(docBytes, nonceBytes)
		if err != nil {
			return fmt.Errorf("sidecar v3 evidence document: %w", err)
		}
		if docFP != v.FP {
			return fmt.Errorf("sidecar v3 evidence document tls fp %q does not match pinned fp %q", docFP, v.FP)
		}
		return nil
	default:
		return fmt.Errorf("sidecar returned unsupported verification policy %q", v.Policy)
	}
}

// resolveExpectedAttestation returns the full verified payload whose TLS
// fingerprint we should pin for Tinfoil traffic. Both sources are mandatory:
//
//  1. rawFP      — stdlib-only parse of /.well-known/tinfoil-attestation
//     (fetched directly from this process)
//  2. verifiedFP — full-Sigstore-+-AMD-VCEK-chain-verified value
//     from the attest-sidecar (a separate process)
//
// Decision matrix:
//
//   - Both succeed and agree   → return the full verified payload.
//   - Both succeed and DISAGREE → REFUSE. Either tinfoil is rotating
//     mid-flight (next attempt resolves)
//     or one network leg is being MITM'd.
//     Either way we don't pick a side.
//   - Only one succeeds         → REFUSE. Single-source verification is
//     never enough to send request bytes.
//   - Neither succeeds          → REFUSE.
//
// log lines use the structured key=value format the rest of the
// enclave already uses, so they show up cleanly in the regional
// log dataset.
func resolveExpectedAttestation(ctx context.Context) (*sidecarPayload, error) {
	return resolveTinfoilAttestation(ctx, fetchExpectedTLSPubkeyFPWithPolicy)
}

// resolveTinfoilAttestation is resolveExpectedAttestation, given how the raw
// document is fetched from the provider.
func resolveTinfoilAttestation(ctx context.Context, fetchRaw func(context.Context) (string, string, error)) (*sidecarPayload, error) {
	rawCtx, sends := sendcheck.WithWatch(ctx)
	rawFP, rawPolicy, rawErr := fetchRaw(rawCtx)
	verified, sidecarErr := fetchTinfoilProof(ctx, true)
	if rawErr != nil && !sends.HeldBack() {
		// The provider failed. That is the error returned below, whatever the
		// check on ctx said to the request for the full verifier.
		sendcheck.NoteOutcome(ctx)
	}
	return resolveExpectedAttestationFromResults(rawFP, rawPolicy, rawErr, verified, sidecarErr)
}

func resolveExpectedAttestationFromResults(
	rawFP string,
	rawPolicy string,
	rawErr error,
	verified *sidecarPayload,
	sidecarErr error,
) (*sidecarPayload, error) {
	if _, err := resolveExpectedFPFromResults(rawFP, rawErr, verified, sidecarErr); err != nil {
		return nil, err
	}
	if !isKnownTinfoilPolicy(rawPolicy) {
		log.Printf("tinfoil.attest.fail_closed source=raw_fetch action=refuse err=%q", "unsupported policy "+rawPolicy)
		return nil, fmt.Errorf("%w: unsupported raw verification policy %q", errTinfoilAttestationRequired, rawPolicy)
	}
	if !isKnownTinfoilPolicy(verified.Policy) {
		log.Printf("tinfoil.attest.fail_closed source=full_verifier action=refuse err=%q", "missing or unsupported policy "+verified.Policy)
		return nil, fmt.Errorf("%w: sidecar verification policy %q is unsupported", errTinfoilAttestationRequired, verified.Policy)
	}
	if rawPolicy != verified.Policy {
		log.Printf("tinfoil.attest.cross_check_disagreement action=refuse raw_policy=%s verified_policy=%s",
			rawPolicy, verified.Policy)
		return nil, fmt.Errorf("%w: cross-check policy disagreement: raw=%s verified=%s",
			errTinfoilAttestationRequired, rawPolicy, verified.Policy)
	}
	return verified, nil
}

func resolveExpectedFPFromResults(
	rawFP string,
	rawErr error,
	verified *sidecarPayload,
	sidecarErr error,
) (string, error) {
	if rawErr != nil {
		log.Printf("tinfoil.attest.fail_closed source=raw_fetch action=refuse err=%q", rawErr.Error())
		return "", fmt.Errorf("%w: independent attestation fetch failed: %v",
			errTinfoilAttestationRequired, rawErr)
	}
	if sidecarErr != nil {
		log.Printf("tinfoil.attest.fail_closed source=full_verifier action=refuse err=%q", sidecarErr.Error())
		return "", fmt.Errorf("%w: full verifier failed: %v",
			errTinfoilAttestationRequired, sidecarErr)
	}
	if err := validateSidecarPayload(verified, time.Now()); err != nil {
		log.Printf("tinfoil.attest.fail_closed source=full_verifier action=refuse err=%q", err.Error())
		return "", fmt.Errorf("%w: %v", errTinfoilAttestationRequired, err)
	}
	if rawFP != verified.FP {
		log.Printf("tinfoil.attest.cross_check_disagreement action=refuse raw_fp=%s verified_fp=%s code_digest=%s",
			rawFP, verified.FP, verified.CodeDigest)
		return "", fmt.Errorf("%w: cross-check disagreement: raw=%s verified=%s",
			errTinfoilAttestationRequired, rawFP, verified.FP)
	}
	log.Printf("tinfoil.attest.cross_check_ok fp=%s policy=%s code_digest=%s code_fp=%s expires_at=%s",
		verified.FP, verified.Policy, verified.CodeDigest, verified.CodeFingerprint, verified.ExpiresAt.Format(time.RFC3339))
	return verified.FP, nil
}

// pinnedTLSDial returns a DialTLSContext callback that completes the TLS
// handshake to the given addr and then verifies the leaf certificate's
// public-key fingerprint matches expectedFP. Mismatch closes the
// connection and returns errCertFingerprintMismatch.
//
// We let crypto/tls do its normal WebPKI chain validation (so we still
// reject expired / wrong-domain certs the standard way), and we layer the
// pin check on top in the same dial path — before any byte of HTTP
// request data is sent.
func pinnedTLSDial(expectedFP string, strict bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return pinnedTLSDialWith(expectedFP, strict, dialTinfoilTLS)
}

func pinnedTLSDialWith(expectedFP string, strict bool, dial func(context.Context, string, string, *tls.Config) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("tinfoil pin: invalid destination %q: %w", addr, err)
		}
		if !strings.EqualFold(host, tinfoilEnclaveHost) {
			return nil, fmt.Errorf("tinfoil pin: destination %q is not allowed", host)
		}
		cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if strict {
			cfg = pqtransport.Restrict(cfg)
		}
		conn, err := dial(ctx, network, addr, cfg)
		if err != nil {
			return nil, err
		}
		return panicguard.Checked(conn, func() error {
			tlsConn, ok := conn.(*tls.Conn)
			if !ok {
				return errors.New("tinfoil pin: connection is not TLS")
			}
			state := tlsConn.ConnectionState()
			if strict && !pqtransport.Accepted(state) {
				return errors.New("tinfoil pin: strict TLS not negotiated")
			}
			if len(state.PeerCertificates) == 0 {
				return errors.New("tinfoil pin: no peer certificates")
			}
			der, err := x509.MarshalPKIXPublicKey(state.PeerCertificates[0].PublicKey)
			if err != nil {
				return fmt.Errorf("tinfoil pin: marshal pubkey: %w", err)
			}
			sum := sha256.Sum256(der)
			got := hex.EncodeToString(sum[:])
			if got != expectedFP {
				return fmt.Errorf("%w: got %s want %s",
					errCertFingerprintMismatch, got, expectedFP)
			}
			return nil
		})
	}
}

// handshakeLimit ends a handshake that its request has left, in the dialers that make it
// themselves. It is the time of a whole provider call, so the limits of a request that still
// waits always end first: a slow handshake succeeds as long as somebody waits for it.
const handshakeLimit = defaultStreamingHTTPTimeout

// tinfoilHandshake is the handshake of a pinned connection, on every platform.
func tinfoilHandshake(ctx context.Context, opened net.Conn, cfg *tls.Config) (net.Conn, error) {
	conn, err := upstreamcert.Handshake(ctx, opened, cfg, handshakeLimit)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

var errCertFingerprintMismatch = errors.New("tinfoil: cert fingerprint mismatch")

// attestedRoundTripper wraps a pinned-TLS http.Transport and re-fetches
// the attestation + rebuilds the transport on a fingerprint mismatch.
// On second consecutive mismatch the request returns an error to the
// caller — we never silently fall back to a non-pinned client.
type attestedRoundTripper struct {
	strict    bool // immutable; every replacement pool must keep the original policy
	mu        sync.RWMutex
	refreshMu sync.Mutex
	transport http.RoundTripper
	expected  string

	policy         string
	verifiedAt     time.Time
	expiresAt      time.Time
	codeDigest     string
	evidence       string
	resolve        func(context.Context) (*sidecarPayload, error)
	check          func(context.Context) (*sidecarPayload, error)
	now            func() time.Time
	buildTransport func(fp string, strict bool) http.RoundTripper
}

func newAttestedRoundTripperWithResolver(
	ctx context.Context,
	resolver func(context.Context) (*sidecarPayload, error),
	now func() time.Time,
	strict bool,
) (*attestedRoundTripper, error) {
	verified, err := resolver(ctx)
	if err != nil {
		return nil, err
	}
	currentTime := now()
	if err := validateSidecarPayload(verified, currentTime); err != nil {
		return nil, fmt.Errorf("%w: %v", errTinfoilAttestationRequired, err)
	}
	evidence, err := verifiedEvidenceString(verified)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errTinfoilAttestationRequired, err)
	}
	return &attestedRoundTripper{
		strict:     strict,
		transport:  buildPinnedTransport(verified.FP, strict),
		expected:   verified.FP,
		policy:     verified.Policy,
		verifiedAt: verified.VerifiedAt,
		expiresAt:  verified.ExpiresAt,
		codeDigest: verified.CodeDigest,
		evidence:   evidence,
		resolve:    resolver,
		check:      fetchSidecarVerifiedFP,
		now:        now,
	}, nil
}

func buildPinnedTransport(fp string, strict bool) *http.Transport {
	return &http.Transport{
		Proxy:          nil,
		DialTLSContext: panicguard.Dial(pinnedTLSDial(fp, strict)),
		// Keep pinned Tinfoil connections strictly HTTP/1 so each request owns
		// its connection exclusively and GotConn can abort an expired send by
		// closing that connection without disturbing concurrent traffic.
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

type tinfoilProofSnapshot struct {
	transport  http.RoundTripper
	expected   string
	policy     string
	verifiedAt time.Time
	expiresAt  time.Time
	codeDigest string
	evidence   string
}

func (r *attestedRoundTripper) proofSnapshot() tinfoilProofSnapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return tinfoilProofSnapshot{
		transport:  r.transport,
		expected:   r.expected,
		policy:     r.policy,
		verifiedAt: r.verifiedAt,
		expiresAt:  r.expiresAt,
		codeDigest: r.codeDigest,
		evidence:   r.evidence,
	}
}

func checkProofFreshAt(verifiedAt, expiresAt, now time.Time) error {
	if verifiedAt.IsZero() || expiresAt.IsZero() || !expiresAt.After(verifiedAt) {
		return fmt.Errorf("%w: invalid verification timestamps", errTinfoilAttestationRequired)
	}
	if verifiedAt.After(now) {
		return fmt.Errorf("%w: verification timestamp %s is in the future",
			errTinfoilAttestationRequired, verifiedAt.Format(time.RFC3339))
	}
	if !now.Before(expiresAt) {
		return fmt.Errorf("%w: verification expired at %s",
			errTinfoilAttestationRequired, expiresAt.Format(time.RFC3339))
	}
	return nil
}

func (r *attestedRoundTripper) checkProofFresh(verifiedAt, expiresAt time.Time) error {
	return checkProofFreshAt(verifiedAt, expiresAt, r.currentTime())
}

type proofCancelBody struct {
	io.ReadCloser
	cancel context.CancelCauseFunc
}

func (b *proofCancelBody) Close() error {
	defer b.cancel(nil)
	return b.ReadCloser.Close()
}

func (r *attestedRoundTripper) sendWithProof(req *http.Request, snap tinfoilProofSnapshot) (*http.Response, error) {
	reject := func(err error) (*http.Response, error) {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	if snap.transport == nil {
		return reject(errors.New("tinfoil: verified transport unavailable"))
	}
	if !isKnownTinfoilPolicy(snap.policy) {
		return reject(fmt.Errorf("%w: missing or unsupported verification policy %q", errTinfoilAttestationRequired, snap.policy))
	}
	if snap.evidence != "" {
		if err := validateSidecarEvidence(&sidecarPayload{
			Policy:     snap.policy,
			FP:         snap.expected,
			CodeDigest: snap.codeDigest,
			VerifiedAt: snap.verifiedAt,
			ExpiresAt:  snap.expiresAt,
			Evidence:   json.RawMessage(snap.evidence),
		}); err != nil {
			return reject(fmt.Errorf("%w: %v", errTinfoilAttestationRequired, err))
		}
	}
	// Enforce the selected proof's deadline after evidence parsing, in GotConn,
	// again after sendcheck's TLS-state and permission checks in the same
	// goroutine, and via an outbound net.Conn write deadline no later than
	// snap.expiresAt so expiry cannot lapse before or during transmission.
	if err := r.checkProofFresh(snap.verifiedAt, snap.expiresAt); err != nil {
		return reject(err)
	}

	sendCtx, cancelSend := context.WithCancelCause(req.Context())
	var freshnessErr atomic.Pointer[error]
	var activeConnMu sync.Mutex
	var activeConn net.Conn

	enforceFreshConn := func(conn net.Conn) error {
		if err := r.checkProofFresh(snap.verifiedAt, snap.expiresAt); err != nil {
			return err
		}
		if conn != nil {
			if err := conn.SetWriteDeadline(snap.expiresAt); err != nil {
				return fmt.Errorf("%w: set write deadline: %v", errTinfoilAttestationRequired, err)
			}
		}
		return nil
	}

	abortFreshness := func(err error, conn net.Conn) {
		freshnessErr.CompareAndSwap(nil, &err)
		cancelSend(err)
		if conn != nil {
			_ = conn.Close()
		}
	}

	hasSendCheck := sendcheck.Present(sendCtx)
	previous := httptrace.ContextClientTrace(sendCtx)
	trace := &httptrace.ClientTrace{}
	sendCtx = httptrace.WithClientTrace(sendCtx, trace)
	trace.GotConn = func(info httptrace.GotConnInfo) {
		if previous != nil && previous.GotConn != nil {
			previous.GotConn(info)
		}
		activeConnMu.Lock()
		activeConn = info.Conn
		activeConnMu.Unlock()
		if err := enforceFreshConn(info.Conn); err != nil {
			abortFreshness(err, info.Conn)
		}
	}

	if hasSendCheck {
		origCtx := sendCtx
		// Wrap sendcheck's permission callback so our final freshness check and
		// write-deadline arming run AFTER sendcheck's TLS ConnectionState() and
		// permission checks complete in the same GotConn goroutine, with no
		// further blocking before net/http dispatches the outbound write.
		sendCtx = sendcheck.With(sendCtx, func() error {
			if fe := freshnessErr.Load(); fe != nil {
				return *fe
			}
			if err := sendcheck.Check(origCtx); err != nil {
				return err
			}
			activeConnMu.Lock()
			conn := activeConn
			activeConnMu.Unlock()
			if err := enforceFreshConn(conn); err != nil {
				abortFreshness(err, conn)
				return err
			}
			return nil
		})
	}

	resp, err := (sendcheck.Transport{Base: snap.transport}).RoundTrip(req.Clone(sendCtx))
	if fe := freshnessErr.Load(); fe != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		cancelSend(*fe)
		return nil, *fe
	}
	if err != nil {
		cancelSend(err)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if fErr := r.checkProofFresh(snap.verifiedAt, snap.expiresAt); fErr != nil {
				return nil, fErr
			}
		}
		return nil, err
	}
	if resp.Body == nil {
		cancelSend(nil)
	} else {
		resp.Body = &proofCancelBody{ReadCloser: resp.Body, cancel: cancelSend}
	}
	RecordProviderProof(req.Context(), snap.policy, snap.verifiedAt, snap.expiresAt, snap.evidence)
	return resp, nil
}

func (r *attestedRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if !approvedPinnedProviderRequest(req, tinfoilEnclaveHost) {
		if req != nil && req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errProviderEgress
	}
	if err := r.ensureFresh(req.Context()); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, fmt.Errorf("tinfoil attestation freshness check failed: %w", err)
	}
	resp, err := r.sendWithProof(req, r.proofSnapshot())
	if err == nil || !errors.Is(err, errCertFingerprintMismatch) {
		return resp, err
	}
	// Possible cert rotation: re-fetch attestation and try once more only if
	// the request body can be safely replayed with a fresh reader.
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return nil, fmt.Errorf("tinfoil cert rotation retry refused: request body is not replayable: %w", err)
	}
	if reErr := r.refresh(req.Context(), true); reErr != nil {
		return nil, fmt.Errorf("tinfoil attestation refresh after pin mismatch failed: %w", reErr)
	}
	retryReq := req.Clone(req.Context())
	if req.Body != nil && req.Body != http.NoBody {
		body, bodyErr := req.GetBody()
		if bodyErr != nil {
			if body != nil {
				_ = body.Close()
			}
			return nil, fmt.Errorf("tinfoil cert rotation retry refused: recreate request body: %w", bodyErr)
		}
		if body == nil {
			return nil, fmt.Errorf("tinfoil cert rotation retry refused: recreated request body is nil: %w", err)
		}
		retryReq.Body = body
	}
	return r.sendWithProof(retryReq, r.proofSnapshot())
}

func (r *attestedRoundTripper) currentTime() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *attestedRoundTripper) ensureFresh(ctx context.Context) error {
	r.mu.RLock()
	verifiedAt := r.verifiedAt
	expiresAt := r.expiresAt
	expected := r.expected
	codeDigest := r.codeDigest
	policy := r.policy
	r.mu.RUnlock()
	if !isKnownTinfoilPolicy(policy) || r.checkProofFresh(verifiedAt, expiresAt) != nil {
		return r.refresh(ctx, !isKnownTinfoilPolicy(policy))
	}
	if r.check == nil {
		return fmt.Errorf("%w: sidecar proof checker unavailable", errTinfoilAttestationRequired)
	}
	latest, err := r.check(ctx)
	if err != nil {
		return fmt.Errorf("%w: latest sidecar verification failed: %v", errTinfoilAttestationRequired, err)
	}
	if err := validateSidecarPayload(latest, r.currentTime()); err != nil {
		return fmt.Errorf("%w: latest sidecar proof invalid: %v", errTinfoilAttestationRequired, err)
	}
	if latest.FP != expected || latest.CodeDigest != codeDigest || latest.Policy != policy || latest.ExpiresAt.Before(expiresAt) {
		// A legitimate Tinfoil cert, workload, attestation-format, or tighter
		// freshness update still requires a fresh independent raw cross-check
		// before request bytes can leave.
		return r.refresh(ctx, true)
	}
	if err := r.checkProofFresh(verifiedAt, expiresAt); err != nil {
		// The cached proof expired while querying the sidecar; refresh via both
		// sources so we never transmit under an expired cached proof.
		return r.refresh(ctx, false)
	}
	return nil
}

func (r *attestedRoundTripper) refresh(ctx context.Context, force bool) error {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()

	if !force {
		r.mu.RLock()
		verifiedAt := r.verifiedAt
		expiresAt := r.expiresAt
		policy := r.policy
		r.mu.RUnlock()
		if isKnownTinfoilPolicy(policy) && r.checkProofFresh(verifiedAt, expiresAt) == nil {
			return nil
		}
	}
	if r.resolve == nil {
		return fmt.Errorf("%w: verifier resolver unavailable", errTinfoilAttestationRequired)
	}
	verified, err := r.resolve(ctx)
	if err != nil {
		return err
	}
	if err := validateSidecarPayload(verified, r.currentTime()); err != nil {
		return fmt.Errorf("%w: %v", errTinfoilAttestationRequired, err)
	}
	evidence, err := verifiedEvidenceString(verified)
	if err != nil {
		return fmt.Errorf("%w: %v", errTinfoilAttestationRequired, err)
	}
	var newTransport http.RoundTripper
	if r.buildTransport != nil {
		newTransport = r.buildTransport(verified.FP, r.strict)
	} else {
		newTransport = buildPinnedTransport(verified.FP, r.strict)
	}
	r.mu.Lock()
	oldTransport := r.transport
	r.transport = newTransport
	r.expected = verified.FP
	r.policy = verified.Policy
	r.verifiedAt = verified.VerifiedAt
	r.expiresAt = verified.ExpiresAt
	r.codeDigest = verified.CodeDigest
	r.evidence = evidence
	r.mu.Unlock()
	if old, ok := oldTransport.(*http.Transport); ok {
		old.CloseIdleConnections()
	}
	return nil
}

// tinfoilAttestedHTTPClient returns the http.Client all tinfoil chat
// completions flow through. The first call pays the attestation fetch +
// SEV-SNP-report parse cost (~tens of ms — single TLS roundtrip plus
// gzip + sha256). Subsequent calls reuse the cached client and pay only
// the per-request TLS pin compare (microseconds). On verify failure the
// function returns nil + error; the caller MUST surface that error
// rather than fall through to a plain http.Client (we never silently
// drop the pin).
type attestedClientCache struct {
	strict bool
	mu     sync.Mutex
	client *http.Client
}

var ordinaryTinfoil attestedClientCache
var strictTinfoil = attestedClientCache{strict: true}

func refuseTinfoilRedirect(*http.Request, []*http.Request) error {
	return errors.New("tinfoil: redirects are not allowed")
}

// TinfoilAttestedHTTPClient shares the verified, pinned transport with speech.
// Callers must never substitute an unverified client if this returns an error.
func TinfoilAttestedHTTPClient() (*http.Client, error) {
	return tinfoilAttestedHTTPClient(defaultStreamingHTTPTimeout)
}

func tinfoilAttestedHTTPClient(timeout time.Duration) (*http.Client, error) {
	return ordinaryTinfoil.get(timeout)
}

func (cache *attestedClientCache) get(timeout time.Duration) (*http.Client, error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.client != nil {
		return cache.client, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rt, err := newAttestedRoundTripperWithResolver(ctx, resolveExpectedAttestation, time.Now, cache.strict)
	if err != nil {
		return nil, err
	}
	cache.client = &http.Client{
		Timeout:       timeout,
		Transport:     rt,
		CheckRedirect: refuseTinfoilRedirect,
	}
	return cache.client, nil
}
