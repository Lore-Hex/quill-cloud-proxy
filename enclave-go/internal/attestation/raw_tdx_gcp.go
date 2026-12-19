//go:build cloud_gcp

package attestation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync/atomic"
	"time"
)

// Raw Intel TDX evidence from the Confidential Space launcher's teeserver
// (POST /v1/evidence, google/go-tpm-tools#628). Nothing on this path asks
// Google's attestation service for a verdict: the launcher reads the TD quote
// from the guest's quote provider and returns it with the two event logs.
const (
	attestationEvidenceURL = "http://teeserver/v1/evidence"
	// RawTDXSessionLabel domain-separates the challenge given to the launcher.
	RawTDXSessionLabel = "trustedrouter/gcp-tdx/session/v1"
	// The launcher does not put the challenge into REPORTDATA as is. It sets
	// REPORTDATA = SHA512(rawTDXLauncherLabel || SHA512(challenge)).
	rawTDXLauncherLabel = "WORKLOAD_ATTESTATION"
	// A quote is a few KiB and the boot log is bounded by the firmware's CCEL
	// area (tens of KiB); 1 MiB of launcher JSON is far above both.
	maxEvidenceBytes = 1 << 20
	// The launcher reads its experiment flags once, at start, so "not offered"
	// cannot change while this process lives. Remember it briefly anyway, so
	// repeated requests do not occupy the launcher queue for a known answer.
	rawTDXUnsupportedTTL = time.Minute
)

var rawTDXUnsupportedUntil atomic.Int64

// RawTDXEvidence is the intel-tdx-v1 response body. The three evidence fields
// are the launcher's bytes, unmodified (base64 in JSON). ReportData repeats
// the inputs of REPORTDATA for diagnosis; a verifier recomputes them from its
// own TLS connection and its own challenge instead of trusting these copies.
type RawTDXEvidence struct {
	Format            string           `json:"format"`
	TDQuote           []byte           `json:"td_quote"`
	CCELBootEventLog  []byte           `json:"ccel_boot_event_log"`
	CELLaunchEventLog []byte           `json:"cel_launch_event_log"`
	ReportData        RawTDXReportData `json:"report_data"`
}

type RawTDXReportData struct {
	Derivation    string `json:"derivation"`
	LauncherLabel string `json:"launcher_label"`
	SessionLabel  string `json:"session_label"`
	LeafSHA256    string `json:"leaf_sha256"`
	Nonce         string `json:"nonce"`
	TLSExporter   string `json:"tls_exporter"`
}

const rawTDXDerivation = "sha512(launcher_label || sha512(session_label || 0x00 || leaf_sha256 || nonce || tls_exporter))"

// rawTDXChallenge is the challenge handed to the launcher. Every field has a
// fixed length, so the concatenation is unambiguous.
func rawTDXChallenge(leaf, nonce, exporter []byte) []byte {
	leafHash := sha256.Sum256(leaf)
	challenge := append([]byte(RawTDXSessionLabel+"\x00"), leafHash[:]...)
	challenge = append(challenge, nonce...)
	return append(challenge, exporter...)
}

func rawTDXReportData(challenge []byte) [64]byte {
	inner := sha512.Sum512(challenge)
	return sha512.Sum512(append([]byte(rawTDXLauncherLabel), inner[:]...))
}

// GetRawTDX returns evidence, not a verification verdict. Only a relying party
// with Intel's roots and collateral, its own TCB policy and independently
// obtained reference measurements can verify it.
func GetRawTDX(ctx context.Context, leaf, nonce, exporter []byte) ([]byte, error) {
	if len(leaf) == 0 || len(nonce) != 32 || len(exporter) != 32 || subtle.ConstantTimeCompare(nonce, exporter) == 1 {
		return nil, errors.New("invalid raw TDX bindings")
	}
	if time.Now().UnixNano() < rawTDXUnsupportedUntil.Load() {
		return nil, ErrRawEvidenceUnsupported
	}
	challenge := rawTDXChallenge(leaf, nonce, exporter)
	body, err := json.Marshal(struct {
		Challenge []byte `json:"challenge"`
	}{challenge})
	if err != nil {
		return nil, err
	}
	// Same queue as public token mints: one launcher call at a time, four
	// waiters, then refusal. The answer is bound to this session and never
	// cached or shared.
	launcherJSON, err := launcherTokens.mintWith(ctx, body, requestEvidenceFromLauncher)
	if err != nil {
		if errors.Is(err, ErrRawEvidenceUnsupported) {
			rawTDXUnsupportedUntil.Store(time.Now().Add(rawTDXUnsupportedTTL).UnixNano())
		}
		return nil, err
	}
	evidence, err := parseLauncherTDXEvidence(launcherJSON, challenge)
	if err != nil {
		reason := "malformed"
		if errors.Is(err, ErrRawEvidenceUnsupported) {
			reason = "not_tdx"
			rawTDXUnsupportedUntil.Store(time.Now().Add(rawTDXUnsupportedTTL).UnixNano())
		}
		log.Printf("attestation.gcp_tdx_evidence outcome=%s", reason)
		return nil, err
	}
	leafHash := sha256.Sum256(leaf)
	evidence.Format = "intel-tdx-v1"
	evidence.ReportData = RawTDXReportData{
		Derivation:    rawTDXDerivation,
		LauncherLabel: rawTDXLauncherLabel,
		SessionLabel:  RawTDXSessionLabel,
		LeafSHA256:    hex.EncodeToString(leafHash[:]),
		Nonce:         hex.EncodeToString(nonce),
		TLSExporter:   hex.EncodeToString(exporter),
	}
	return json.Marshal(evidence)
}

func requestEvidenceFromLauncher(ctx context.Context, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, attestationEvidenceURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := launcherHTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("attestation/gcp: evidence: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// 404: a launcher from before the endpoint existed. 500 with this
		// text: the EnableAttestationEvidence experiment is off. The body is
		// only matched, never logged or returned.
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		if resp.StatusCode == http.StatusNotFound || bytes.Contains(detail, []byte("attestation evidence is disabled")) {
			log.Printf("attestation.gcp_tdx_evidence outcome=unsupported http=%d", resp.StatusCode)
			return nil, ErrRawEvidenceUnsupported
		}
		return nil, fmt.Errorf("attestation/gcp: evidence http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxEvidenceBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || len(b) > maxEvidenceBytes {
		return nil, errors.New("attestation/gcp: invalid evidence size")
	}
	return b, nil
}

// parseLauncherTDXEvidence takes the three evidence fields out of the
// launcher's VmAttestation JSON and refuses anything that is not a TD quote
// bound to this challenge. A vTPM quote (a non-TDX VM) is "unsupported"; it is
// never passed on under this format.
func parseLauncherTDXEvidence(launcherJSON, challenge []byte) (RawTDXEvidence, error) {
	var in struct {
		Quote struct {
			TDX *struct {
				CCELBootEventLog  []byte `json:"ccelBootEventLog"`
				CELLaunchEventLog []byte `json:"celLaunchEventLog"`
				TDQuote           []byte `json:"tdQuote"`
			} `json:"tdxCcelQuote"`
			TPM json.RawMessage `json:"tpmQuote"`
		} `json:"quote"`
	}
	if err := json.Unmarshal(launcherJSON, &in); err != nil {
		return RawTDXEvidence{}, errors.Join(ErrIssuerUnavailable, errors.New("attestation/gcp: malformed evidence"))
	}
	tdx := in.Quote.TDX
	if tdx == nil {
		if tpm := bytes.TrimSpace(in.Quote.TPM); len(tpm) > 0 && !bytes.Equal(tpm, []byte("null")) {
			return RawTDXEvidence{}, ErrRawEvidenceUnsupported
		}
		return RawTDXEvidence{}, errors.Join(ErrIssuerUnavailable, errors.New("attestation/gcp: evidence without a TD quote"))
	}
	if len(tdx.CCELBootEventLog) == 0 || len(tdx.CELLaunchEventLog) == 0 {
		return RawTDXEvidence{}, errors.Join(ErrIssuerUnavailable, errors.New("attestation/gcp: evidence without event logs"))
	}
	// REPORTDATA's position is fixed by the quote format. Reject stale or
	// differently bound answers locally too; this check is not a substitute
	// for Intel's signature, which only the client can meaningfully verify.
	got := tdQuoteReportData(tdx.TDQuote)
	want := rawTDXReportData(challenge)
	if got == nil || subtle.ConstantTimeCompare(got, want[:]) != 1 {
		return RawTDXEvidence{}, errors.Join(ErrIssuerUnavailable, errors.New("attestation/gcp: TD quote is not bound to this session"))
	}
	return RawTDXEvidence{TDQuote: tdx.TDQuote, CCELBootEventLog: tdx.CCELBootEventLog, CELLaunchEventLog: tdx.CELLaunchEventLog}, nil
}

// tdQuoteReportData returns REPORTDATA from a version 4 or 5 TDX quote, or nil.
// Header: 48 bytes, version at 0 and TEE type (0x81 = TDX) at 4. Version 4 is
// followed by the TD report body; version 5 puts a 2-byte body type (2: TDX
// 1.0, 3: TDX 1.5) and a 4-byte size first. REPORTDATA is at 520 in the body.
func tdQuoteReportData(quote []byte) []byte {
	const header, reportDataInBody, reportDataSize = 48, 520, 64
	if len(quote) < header+6 || binary.LittleEndian.Uint32(quote[4:8]) != 0x81 {
		return nil
	}
	start := header + reportDataInBody
	switch binary.LittleEndian.Uint16(quote[0:2]) {
	case 4:
	case 5:
		if bodyType := binary.LittleEndian.Uint16(quote[header : header+2]); bodyType != 2 && bodyType != 3 {
			return nil
		}
		start += 6
	default:
		return nil
	}
	if len(quote) < start+reportDataSize {
		return nil
	}
	return quote[start : start+reportDataSize]
}
