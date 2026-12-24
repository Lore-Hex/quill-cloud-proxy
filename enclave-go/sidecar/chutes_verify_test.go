package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/abi"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
)

func testCertificate(t *testing.T, publicKey any, privateKey any, now time.Time) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "attestation.test"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func signTestES384JWT(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "ES384", "kid": kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	encodedHeader := base64.RawURLEncoding.EncodeToString(header)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	input := encodedHeader + "." + encodedPayload
	digest := sha512.Sum384([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 96)
	r.FillBytes(signature[:48])
	s.FillBytes(signature[48:])
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

type nrasTestServer struct {
	server         *httptest.Server
	overallPass    bool
	nonce          string
	key            *ecdsa.PrivateKey
	certDER        []byte
	now            time.Time
	mutateOverall  func(map[string]any)
	mutateDetached func(map[string]any)
}

func newNRASTestServer(t *testing.T, now time.Time, nonce string, overallPass bool) *nrasTestServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	state := &nrasTestServer{
		overallPass: overallPass,
		nonce:       nonce,
		key:         key,
		certDER:     testCertificate(t, &key.PublicKey, key, now),
		now:         now,
	}
	state.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]any{{
				"kid": "nras-test", "x5c": []string{base64.StdEncoding.EncodeToString(state.certDER)},
			}}})
		case "/attest", "/switch":
			var request struct {
				Nonce        string `json:"nonce"`
				EvidenceList []any  `json:"evidence_list"`
				Arch         string `json:"arch"`
			}
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				t.Errorf("decode NRAS request: %v", err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			arch, device := "HOPPER", "GPU-0"
			if r.URL.Path == "/switch" {
				arch, device = "LS10", "SWITCH-0"
			}
			if request.Nonce != state.nonce || request.Arch != arch || len(request.EvidenceList) != 1 {
				t.Errorf("unexpected NRAS request: %#v", request)
			}
			timestamps := map[string]any{
				"iat": state.now.Unix(), "nbf": state.now.Add(-time.Minute).Unix(), "exp": state.now.Add(time.Hour).Unix(),
			}
			overall := map[string]any{
				"iss": chutesNRASIssuer,
				"sub": "NVIDIA-PLATFORM-ATTESTATION", "eat_nonce": state.nonce,
				"x-nvidia-overall-att-result": state.overallPass,
			}
			for key, value := range timestamps {
				overall[key] = value
			}
			detached := map[string]any{
				"iss":       chutesNRASIssuer,
				"eat_nonce": state.nonce, "measres": "success", "secboot": true,
				"dbgstat": "disabled", "hwmodel": "NVIDIA H200",
				"x-nvidia-gpu-arch-check":                              true,
				"x-nvidia-gpu-attestation-report-cert-chain-validated": true,
				"x-nvidia-gpu-attestation-report-parsed":               true,
				"x-nvidia-gpu-attestation-report-nonce-match":          true,
				"x-nvidia-gpu-attestation-report-signature-verified":   true,
				"x-nvidia-gpu-driver-rim-signature-verified":           true,
				"x-nvidia-gpu-vbios-rim-signature-verified":            true,
				"x-nvidia-gpu-driver-rim-measurements-available":       true,
				"x-nvidia-gpu-vbios-rim-measurements-available":        true,
				"x-nvidia-gpu-vbios-index-no-conflict":                 true,
			}
			if r.URL.Path == "/switch" {
				for k := range detached {
					if strings.HasPrefix(k, "x-nvidia-gpu-") {
						delete(detached, k)
					}
				}
				detached["hwmodel"] = "LS_10"
				for _, name := range []string{"arch-check", "attestation-report-cert-chain-validated", "attestation-report-parsed",
					"attestation-report-nonce-match", "attestation-report-signature-verified", "bios-rim-fetched",
					"bios-rim-schema-validated", "bios-rim-cert-validated", "bios-rim-signature-verified", "bios-rim-measurements-available"} {
					detached["x-nvidia-switch-"+name] = true
				}
			}
			for key, value := range timestamps {
				detached[key] = value
			}
			if state.mutateDetached != nil {
				state.mutateDetached(detached)
			}
			token := signTestES384JWT(t, state.key, "nras-test", detached)
			digest := sha256.Sum256([]byte(token))
			overall["submods"] = map[string]any{device: []any{"DIGEST", []any{"SHA-256", hex.EncodeToString(digest[:])}}}
			if state.mutateOverall != nil {
				state.mutateOverall(overall)
			}
			_ = json.NewEncoder(w).Encode([]any{
				[]any{"JWT", signTestES384JWT(t, state.key, "nras-test", overall)},
				map[string]string{device: token},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	return state
}

func (s *nrasTestServer) verifier() *nrasVerifier {
	return &nrasVerifier{
		client:         s.server.Client(),
		endpoint:       s.server.URL + "/attest",
		switchEndpoint: s.server.URL + "/switch",
		jwksURL:        s.server.URL + "/jwks",
		now:            func() time.Time { return s.now },
		jwks:           make(map[string]*x509.Certificate),
	}
}

func makeTestQuote(
	t *testing.T,
	mrtd []byte,
	rtmrs [][]byte,
	reportData []byte,
	debug bool,
) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/tdx_quote_v4.dat")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := abi.QuoteToProto(raw)
	if err != nil {
		t.Fatal(err)
	}
	quote := parsed.(*tdxpb.QuoteV4)
	quote.TdQuoteBody.MrTd = append([]byte(nil), mrtd...)
	quote.TdQuoteBody.Rtmrs = make([][]byte, len(rtmrs))
	for index := range rtmrs {
		quote.TdQuoteBody.Rtmrs[index] = append([]byte(nil), rtmrs[index]...)
	}
	quote.TdQuoteBody.ReportData = append([]byte(nil), reportData...)
	quote.TdQuoteBody.TdAttributes = make([]byte, 8)
	if debug {
		quote.TdQuoteBody.TdAttributes[0] = 1
	}
	mutated, err := abi.QuoteToAbiBytes(quote)
	if err != nil {
		t.Fatal(err)
	}
	return mutated
}

func makeChutesVerificationRequest(
	t *testing.T,
	now time.Time,
	nonce, e2ePubkey string,
	mrtd []byte,
	rtmrs [][]byte,
	debug bool,
	evidenceCounts ...int,
) (*chutesVerificationRequest, *chutesMeasurement) {
	t.Helper()
	return makeChutesVerificationRequestWithSignedMutation(t, now, nonce, e2ePubkey, mrtd, rtmrs, debug, nil, evidenceCounts...)
}

func makeChutesVerificationRequestWithSignedMutation(
	t *testing.T,
	now time.Time,
	nonce, e2ePubkey string,
	mrtd []byte,
	rtmrs [][]byte,
	debug bool,
	mutate func(map[string]any),
	evidenceCounts ...int,
) (*chutesVerificationRequest, *chutesMeasurement) {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certDER := testCertificate(t, &rsaKey.PublicKey, rsaKey, now)
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatal(err)
	}
	binding := sha256.Sum256([]byte(nonce + e2ePubkey))
	certBinding := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	reportData := append(append([]byte(nil), binding[:]...), certBinding[:]...)
	quote := makeTestQuote(t, mrtd, rtmrs, reportData, debug)
	evidenceCount := 1
	if len(evidenceCounts) > 0 {
		evidenceCount = evidenceCounts[0]
	}
	gpus := make([]chutesGPUEvidence, evidenceCount)
	for index := range gpus {
		gpus[index] = chutesGPUEvidence{Certificate: "gpu-cert", Evidence: "gpu-evidence", Arch: "HOPPER"}
	}
	gpuJSON, _ := json.Marshal(gpus)
	signed := signedChutesEvidence{Nonce: nonce}
	signed.Evidence.TDXQuote = base64.StdEncoding.EncodeToString(quote)
	signed.Evidence.NVTrustEvidence = string(gpuJSON)
	signedBody, _ := json.Marshal(signed)
	if mutate != nil {
		var object map[string]any
		if err := json.Unmarshal(signedBody, &object); err != nil {
			t.Fatal(err)
		}
		mutate(object["evidence"].(map[string]any))
		signedBody, _ = json.Marshal(object)
	}
	digest := sha256.Sum256(signedBody)
	signature, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	evidence, _ := json.Marshal(chutesEvidence{
		InstanceID:   "instance-1",
		Certificate:  base64.StdEncoding.EncodeToString(certDER),
		Signature:    base64.StdEncoding.EncodeToString(signature),
		AttestedBody: base64.StdEncoding.EncodeToString(signedBody),
	})
	measurement := &chutesMeasurement{
		Version: "1.5.0", Name: "1xh200", MRTD: strings.ToUpper(hex.EncodeToString(mrtd)),
		RuntimeRTMRs: map[string]string{}, ExpectedGPUs: []string{"h200"}, GPUCount: 1,
	}
	for index, rtmr := range rtmrs {
		measurement.RuntimeRTMRs[fmt.Sprintf("RTMR%d", index)] = strings.ToUpper(hex.EncodeToString(rtmr))
	}
	return &chutesVerificationRequest{
		ChuteID: "chute-1", Instance: "instance-1", Nonce: nonce,
		E2EPubkey: e2ePubkey, Evidence: evidence,
	}, measurement
}

func TestChutesVerifierSignedQuoteFormats(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(map[string]any)
		wantErr string
	}{
		{"legacy tdx_quote", nil, ""},
		{"Kimi K3 signed quote", func(e map[string]any) { e["quote"] = e["tdx_quote"]; delete(e, "tdx_quote") }, ""},
		{"matching signed aliases", func(e map[string]any) { e["quote"] = e["tdx_quote"] }, ""},
		{"conflicting signed aliases", func(e map[string]any) { e["quote"] = "different" }, "conflicting signed Intel TDX quotes"},
		{"malformed new quote", func(e map[string]any) { delete(e, "tdx_quote"); e["quote"] = "!not-base64" }, "invalid signed Intel TDX quote"},
		{"missing signed quote", func(e map[string]any) { delete(e, "tdx_quote") }, "invalid signed Intel TDX quote"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
			nonce := strings.Repeat("ab", 32)
			pubkey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 1184))
			mrtd := bytes.Repeat([]byte{1}, 48)
			rtmrs := [][]byte{bytes.Repeat([]byte{2}, 48), bytes.Repeat([]byte{3}, 48), bytes.Repeat([]byte{4}, 48), bytes.Repeat([]byte{5}, 48)}
			request, measurement := makeChutesVerificationRequestWithSignedMutation(t, now, nonce, pubkey, mrtd, rtmrs, false, tc.mutate)
			// A valid-looking unsigned wrapper quote must never repair signed evidence.
			var outer chutesEvidence
			if err := json.Unmarshal(request.Evidence, &outer); err != nil {
				t.Fatal(err)
			}
			outer.Quote = base64.StdEncoding.EncodeToString(makeTestQuote(t, mrtd, rtmrs, make([]byte, 64), false))
			request.Evidence, _ = json.Marshal(outer)
			binding := sha256.Sum256([]byte(nonce + pubkey))
			nras := newNRASTestServer(t, now, hex.EncodeToString(binding[:]), true)
			defer nras.server.Close()
			verifyCalls := 0
			verifier := &chutesVerifier{measurements: []chutesMeasurement{*measurement}, nras: nras.verifier(), now: func() time.Time { return now }, verifyTDX: func([]byte) error { verifyCalls++; return nil }}
			_, err := verifier.verify(context.Background(), request)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if verifyCalls != 1 {
					t.Fatalf("Intel verifier called %d times", verifyCalls)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want %q", err, tc.wantErr)
				}
				if verifyCalls != 0 {
					t.Fatal("invalid signed evidence reached Intel verifier")
				}
			}
		})
	}
}

func TestChutesVerifierAcceptsOnlyFullyBoundEvidence(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	nonce := strings.Repeat("ab", 32)
	e2ePubkey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 1184))
	mrtd := bytes.Repeat([]byte{1}, 48)
	rtmrs := [][]byte{
		bytes.Repeat([]byte{2}, 48), bytes.Repeat([]byte{3}, 48),
		bytes.Repeat([]byte{4}, 48), bytes.Repeat([]byte{5}, 48),
	}
	request, measurement := makeChutesVerificationRequest(t, now, nonce, e2ePubkey, mrtd, rtmrs, false)
	binding := sha256.Sum256([]byte(nonce + e2ePubkey))
	nras := newNRASTestServer(t, now, hex.EncodeToString(binding[:]), true)
	defer nras.server.Close()
	verifyCalls := 0
	verifier := &chutesVerifier{
		measurements: []chutesMeasurement{*measurement},
		nras:         nras.verifier(),
		now:          func() time.Time { return now },
		verifyTDX: func([]byte) error {
			verifyCalls++
			return nil
		},
	}
	result, err := verifier.verify(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if result.Policy != chutesVerificationPolicy || result.ExpiresAt.Sub(result.VerifiedAt) != chutesProofTTL {
		t.Fatalf("unexpected verification result: %#v", result)
	}
	if verifyCalls != 1 {
		t.Fatalf("Intel TDX verifier called %d times, want exactly once", verifyCalls)
	}
}

func TestChutesVerifierAcceptsMissingRedundantInstanceLabel(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	nonce := strings.Repeat("bc", 32)
	e2ePubkey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 1184))
	mrtd := bytes.Repeat([]byte{1}, 48)
	rtmrs := [][]byte{
		bytes.Repeat([]byte{2}, 48), bytes.Repeat([]byte{3}, 48),
		bytes.Repeat([]byte{4}, 48), bytes.Repeat([]byte{5}, 48),
	}
	request, measurement := makeChutesVerificationRequest(t, now, nonce, e2ePubkey, mrtd, rtmrs, false)
	var evidence chutesEvidence
	if err := json.Unmarshal(request.Evidence, &evidence); err != nil {
		t.Fatal(err)
	}
	evidence.InstanceID = ""
	request.Evidence, _ = json.Marshal(evidence)
	binding := sha256.Sum256([]byte(nonce + e2ePubkey))
	nras := newNRASTestServer(t, now, hex.EncodeToString(binding[:]), true)
	defer nras.server.Close()
	verifier := &chutesVerifier{
		measurements: []chutesMeasurement{*measurement},
		nras:         nras.verifier(),
		now:          func() time.Time { return now },
		verifyTDX:    func([]byte) error { return nil },
	}
	if _, err := verifier.verify(context.Background(), request); err != nil {
		t.Fatal(err)
	}
}

func TestChutesVerifierUsesServerGPUCountAsCapacity(t *testing.T) {
	for _, test := range []struct {
		name    string
		count   int
		wantErr bool
	}{
		{"single GPU workload on eight GPU server", 1, false},
		{"empty evidence", 0, true},
		{"more evidence than server GPUs", 9, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
			nonce := strings.Repeat("ab", 32)
			pubkey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 1184))
			mrtd := bytes.Repeat([]byte{1}, 48)
			rtmrs := [][]byte{bytes.Repeat([]byte{2}, 48), bytes.Repeat([]byte{3}, 48), bytes.Repeat([]byte{4}, 48), bytes.Repeat([]byte{5}, 48)}
			request, measurement := makeChutesVerificationRequest(t, now, nonce, pubkey, mrtd, rtmrs, false, test.count)
			measurement.GPUCount = 8
			binding := sha256.Sum256([]byte(nonce + pubkey))
			nras := newNRASTestServer(t, now, hex.EncodeToString(binding[:]), true)
			defer nras.server.Close()
			verifier := &chutesVerifier{measurements: []chutesMeasurement{*measurement}, nras: nras.verifier(), now: func() time.Time { return now }, verifyTDX: func([]byte) error { return nil }}
			_, err := verifier.verify(context.Background(), request)
			if (err != nil) != test.wantErr {
				t.Fatalf("evidence count %d on server capacity 8: %v", test.count, err)
			}
		})
	}
}

func TestChutesVerifierRejectsDebugUnpinnedAndOutdatedTDX(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	nonce := strings.Repeat("cd", 32)
	e2ePubkey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 1184))
	mrtd := bytes.Repeat([]byte{1}, 48)
	rtmrs := [][]byte{
		bytes.Repeat([]byte{2}, 48), bytes.Repeat([]byte{3}, 48),
		bytes.Repeat([]byte{4}, 48), bytes.Repeat([]byte{5}, 48),
	}

	t.Run("debug", func(t *testing.T) {
		request, measurement := makeChutesVerificationRequest(t, now, nonce, e2ePubkey, mrtd, rtmrs, true)
		verifier := &chutesVerifier{measurements: []chutesMeasurement{*measurement}, nras: newNRASVerifier(), now: func() time.Time { return now }, verifyTDX: func([]byte) error { return nil }}
		if _, err := verifier.verify(context.Background(), request); err == nil || !strings.Contains(err.Error(), "debug") {
			t.Fatalf("debug quote error = %v", err)
		}
	})

	t.Run("unpinned measurement", func(t *testing.T) {
		request, measurement := makeChutesVerificationRequest(t, now, nonce, e2ePubkey, mrtd, rtmrs, false)
		measurement.MRTD = strings.Repeat("00", 48)
		verifier := &chutesVerifier{measurements: []chutesMeasurement{*measurement}, nras: newNRASVerifier(), now: func() time.Time { return now }, verifyTDX: func([]byte) error { return nil }}
		if _, err := verifier.verify(context.Background(), request); err == nil || !strings.Contains(err.Error(), "not pinned") {
			t.Fatalf("unpinned quote error = %v", err)
		}
	})

	t.Run("outdated collateral", func(t *testing.T) {
		request, measurement := makeChutesVerificationRequest(t, now, nonce, e2ePubkey, mrtd, rtmrs, false)
		verifier := &chutesVerifier{measurements: []chutesMeasurement{*measurement}, nras: newNRASVerifier(), now: func() time.Time { return now }, verifyTDX: func([]byte) error { return fmt.Errorf("TCB Status is not UpToDate") }}
		if _, err := verifier.verify(context.Background(), request); err == nil || !strings.Contains(err.Error(), "UpToDate") {
			t.Fatalf("outdated quote error = %v", err)
		}
	})
}

func TestChutesVerifierSignedQuoteAliasPreservesSecurityChecks(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	nonce := strings.Repeat("ab", 32)
	e2ePubkey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{8}, 1184))
	mrtd := bytes.Repeat([]byte{1}, 48)
	rtmrs := [][]byte{bytes.Repeat([]byte{2}, 48), bytes.Repeat([]byte{3}, 48), bytes.Repeat([]byte{4}, 48), bytes.Repeat([]byte{5}, 48)}
	for _, failure := range []string{"debug", "unpinned", "outdated TCB", "nonce", "key", "signature", "GPU failure", "non-TDX quote"} {
		t.Run(failure, func(t *testing.T) {
			request, measurement := makeChutesVerificationRequestWithSignedMutation(t, now, nonce, e2ePubkey, mrtd, rtmrs, failure == "debug", func(evidence map[string]any) {
				evidence["quote"] = evidence["tdx_quote"]
				delete(evidence, "tdx_quote")
				if failure == "non-TDX quote" {
					evidence["quote"] = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0}, 1184))
				}
			})
			binding := sha256.Sum256([]byte(nonce + e2ePubkey))
			nras := newNRASTestServer(t, now, hex.EncodeToString(binding[:]), failure != "GPU failure")
			defer nras.server.Close()
			verifier := &chutesVerifier{
				measurements: []chutesMeasurement{*measurement}, nras: nras.verifier(),
				now: func() time.Time { return now }, verifyTDX: func([]byte) error { return nil },
			}
			switch failure {
			case "unpinned":
				verifier.measurements[0].MRTD = strings.Repeat("00", 48)
			case "outdated TCB":
				verifier.verifyTDX = func([]byte) error { return fmt.Errorf("TCB Status is not UpToDate") }
			case "nonce":
				request.Nonce = strings.Repeat("ac", 32)
			case "key":
				request.E2EPubkey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 1184))
			case "signature":
				var evidence chutesEvidence
				if err := json.Unmarshal(request.Evidence, &evidence); err != nil {
					t.Fatal(err)
				}
				evidence.Signature = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0}, 256))
				request.Evidence, _ = json.Marshal(evidence)
			}
			if _, err := verifier.verify(context.Background(), request); err == nil {
				t.Fatal("signed quote alias bypassed a security check")
			}
		})
	}
}

func TestChutesVerifierRejectsMutatedBindingsAndProofs(t *testing.T) {
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	nonce := strings.Repeat("ac", 32)
	e2ePubkey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 1184))
	mrtd := bytes.Repeat([]byte{1}, 48)
	rtmrs := [][]byte{
		bytes.Repeat([]byte{2}, 48), bytes.Repeat([]byte{3}, 48),
		bytes.Repeat([]byte{4}, 48), bytes.Repeat([]byte{5}, 48),
	}

	for name, mutate := range map[string]func(*chutesVerificationRequest){
		"instance": func(request *chutesVerificationRequest) { request.Instance = "wrong-instance" },
		"nonce":    func(request *chutesVerificationRequest) { request.Nonce = strings.Repeat("ad", 32) },
		"e2e key": func(request *chutesVerificationRequest) {
			request.E2EPubkey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{10}, 1184))
		},
		"signature": func(request *chutesVerificationRequest) {
			var evidence chutesEvidence
			if err := json.Unmarshal(request.Evidence, &evidence); err != nil {
				t.Fatal(err)
			}
			signature, err := base64.StdEncoding.DecodeString(evidence.Signature)
			if err != nil {
				t.Fatal(err)
			}
			signature[0] ^= 0x80
			evidence.Signature = base64.StdEncoding.EncodeToString(signature)
			request.Evidence, _ = json.Marshal(evidence)
		},
	} {
		t.Run(name, func(t *testing.T) {
			request, measurement := makeChutesVerificationRequest(t, now, nonce, e2ePubkey, mrtd, rtmrs, false)
			mutate(request)
			verifier := &chutesVerifier{
				measurements: []chutesMeasurement{*measurement},
				nras:         newNRASVerifier(),
				now:          func() time.Time { return now },
				verifyTDX:    func([]byte) error { return nil },
			}
			if _, err := verifier.verify(context.Background(), request); err == nil {
				t.Fatal("mutated evidence was accepted")
			}
		})
	}
}

func TestNRASVerifierRejectsSignedOverallFailure(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	nonce := strings.Repeat("ef", 32)
	nras := newNRASTestServer(t, now, nonce, false)
	defer nras.server.Close()
	err := nras.verifier().verify(
		context.Background(),
		nonce,
		[]chutesGPUEvidence{{Certificate: "cert", Evidence: "evidence", Arch: "HOPPER"}},
		[]string{"h200"},
	)
	if err == nil || !strings.Contains(err.Error(), "overall attestation result is false") {
		t.Fatalf("NRAS failure error = %v", err)
	}
}

func TestNRASVerifierRejectsInvalidSignedClaims(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	nonce := strings.Repeat("ef", 32)
	tests := map[string]struct {
		mutateOverall  func(map[string]any)
		mutateDetached func(map[string]any)
		expected       string
	}{
		"subject": {
			mutateOverall: func(claims map[string]any) { claims["sub"] = "OTHER" },
			expected:      "subject",
		},
		"wrong detached token digest": {
			mutateOverall: func(claims map[string]any) {
				claims["submods"] = map[string]any{"GPU-0": []any{"DIGEST", []any{"SHA-256", "wrong"}}}
			},
			expected: "digest mismatch",
		},
		"missing detached token digests": {
			mutateOverall: func(claims map[string]any) { delete(claims, "submods") },
			expected:      "token count",
		},
		"overall issuer": {
			mutateOverall: func(claims map[string]any) { claims["iss"] = "https://attacker.invalid" },
			expected:      "issuer",
		},
		"detached issuer": {
			mutateDetached: func(claims map[string]any) { claims["iss"] = "https://attacker.invalid" },
			expected:       "issuer",
		},
		"overall nonce": {
			mutateOverall: func(claims map[string]any) { claims["eat_nonce"] = "wrong" },
			expected:      "nonce",
		},
		"detached nonce": {
			mutateDetached: func(claims map[string]any) { claims["eat_nonce"] = "wrong" },
			expected:       "nonce",
		},
		"required verdict": {
			mutateDetached: func(claims map[string]any) {
				claims["x-nvidia-gpu-attestation-report-signature-verified"] = false
			},
			expected: "signature-verified",
		},
		"required RIM verdict": {
			mutateDetached: func(claims map[string]any) {
				claims["x-nvidia-gpu-driver-rim-signature-verified"] = false
			},
			expected: "driver-rim-signature-verified",
		},
		"boolean string verdict": {
			mutateDetached: func(claims map[string]any) {
				claims["x-nvidia-future-integrity-check"] = "false"
			},
			expected: "future-integrity-check",
		},
		"hardware model": {
			mutateDetached: func(claims map[string]any) { claims["hwmodel"] = "NVIDIA L4" },
			expected:       "hardware model",
		},
		"expired": {
			mutateOverall: func(claims map[string]any) { claims["exp"] = now.Add(-time.Second).Unix() },
			expected:      "expired",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			nras := newNRASTestServer(t, now, nonce, true)
			nras.mutateOverall = test.mutateOverall
			nras.mutateDetached = test.mutateDetached
			defer nras.server.Close()
			err := nras.verifier().verify(
				context.Background(),
				nonce,
				[]chutesGPUEvidence{{Certificate: "cert", Evidence: "evidence", Arch: "HOPPER"}},
				[]string{"h200"},
			)
			if err == nil || !strings.Contains(err.Error(), test.expected) {
				t.Fatalf("invalid NRAS claim error = %v, want %q", err, test.expected)
			}
		})
	}
}

func TestPinnedChutesMeasurementsAreWellFormed(t *testing.T) {
	verifier, err := newChutesVerifier()
	if err != nil {
		t.Fatal(err)
	}
	// The reviewed list, byte for byte. Change this only with a review of every
	// entry that differs, and record that review in the README.
	const reviewed = "34e3948295d12510ed21a51fde87c744ede93c3f271a06d8e8dc518296bad5b8"
	raw, err := chutesMeasurementFS.ReadFile("chutes_measurements.json")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != reviewed || len(verifier.measurements) != 58 {
		t.Fatalf("pinned list is %s with %d entries, not the reviewed one", got, len(verifier.measurements))
	}
	notes, err := os.ReadFile("chutes_measurements.README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(notes), "\nSHA-256: `"+reviewed+"`\n") {
		t.Fatal("the README does not name the pinned list's SHA-256")
	}
}

func TestPinnedChutes160H200(t *testing.T) {
	v, err := newChutesVerifier()
	if err != nil {
		t.Fatal(err)
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	body := &tdxpb.TDQuoteBody{
		MrTd: decode("261CE538B435E2D0E85FC97E254BC99154C507B7A8E13D59B69F8532384F1D0BFAADFDDF3FCCC6E0A411203840BBEE8D"),
		Rtmrs: [][]byte{
			decode("58C724A0130B15A706CAD280220C6EBD30147C4573380BC7DA1A499DB516AD8A18E54016A12EDDE32824C33AC3364CC3"),
			decode("D715721ABACF639B21CDBEBC48EEC7872B0969938C40D542C005A964AA8ED4A1EFA7ED88326413C2158A45758EC30C54"),
			decode("BF258939C66258BD1F3174DA42CA6FE306FA392864DA1F95AB3F0EFA444B2F3E28B253E5F5EDCCE3026104E458929431"),
			decode("6656C2BAAD6AE4191F0CD49449DA57C9EB1DD1247A7B2C405B6A749CD05BC90FD8ED2FD64E6D7C591CC8011582101431"),
		},
	}
	m, err := v.matchMeasurement(body)
	if err != nil {
		t.Fatal(err)
	}
	if m.Name != "8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]" || m.Version != "1.6.0" || m.GPUCount != 8 || len(m.ExpectedGPUs) != 1 || m.ExpectedGPUs[0] != "h200" || m.SwitchCount == nil || *m.SwitchCount != 4 {
		t.Fatalf("unexpected 1.6.0 policy: %+v", m)
	}
	for i, reg := range append([][]byte{body.MrTd}, body.Rtmrs...) {
		reg[0] ^= 1
		_, err := v.matchMeasurement(body)
		reg[0] ^= 1
		if err == nil {
			t.Fatalf("accepted altered 1.6.0 register %d", i)
		}
	}
	if validateChutesMeasurements([]chutesMeasurement{*m, *m}) == nil {
		t.Fatal("duplicate pin allowed")
	}
	for _, version := range []string{"1.6.3", "1.7.0", "2.0.0", "1.6", ""} {
		for _, switches := range []*int{nil, m.SwitchCount} {
			next := *m
			next.Version, next.SwitchCount = version, switches
			if validateChutesMeasurements([]chutesMeasurement{next}) == nil {
				t.Fatalf("release %q is allowed without a review", version)
			}
		}
	}
	for _, m.Version = range []string{"1.6.0", "1.6.1", "1.6.2"} {
		if err := validateChutesMeasurements([]chutesMeasurement{*m}); err != nil {
			t.Fatal(err)
		}
		unbound := *m
		unbound.SwitchCount = nil
		if validateChutesMeasurements([]chutesMeasurement{unbound}) == nil {
			t.Fatalf("%s: unspecified switch count allowed", m.Version)
		}
	}
}

func TestPinnedChutesGLM52ProfileRequiresAllRegisters(t *testing.T) {
	verifier, err := newChutesVerifier()
	if err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		t.Helper()
		decoded, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	body := &tdxpb.TDQuoteBody{
		MrTd: decode("261CE538B435E2D0E85FC97E254BC99154C507B7A8E13D59B69F8532384F1D0BFAADFDDF3FCCC6E0A411203840BBEE8D"),
		Rtmrs: [][]byte{
			decode("44EFEEA3A647090C2969CCA7F29963DDE696D99542C28536A20AD3586A639EF7E230D8D4E325C55F3597DC7B58B30903"),
			decode("D3A862FF47357F374FC72C7F02A480A13790D1805E24AAA8DE1F03994256625CE0F593AE35EA8F0C24D09F7DF36CB0ED"),
			decode("DA23F73E0FDDEB8128F706ECFBECBCF8CEE34AF7E4907D8FBC85E9B216ACEE27BF6CC3655EAF4D33CAB76ADEA79FA153"),
			decode("D9DC4C6079FB12A21AD2AA8E329D8BFA61AAA13D3FFD10A93A2C4E82F0E35EFBF28F5CF3BED0C0C1B517A7C327A25226"),
		},
	}
	measurement, err := verifier.matchMeasurement(body)
	if err != nil {
		t.Fatal(err)
	}
	if measurement.Version != "1.4.1" || measurement.Name != "8xb200 [10.2.1, flat-272c-1536g]" ||
		measurement.GPUCount != 8 || len(measurement.ExpectedGPUs) != 1 || measurement.ExpectedGPUs[0] != "b200" {
		t.Fatalf("unexpected GLM-5.2 profile: %+v", measurement)
	}
	for index, register := range append([][]byte{body.MrTd}, body.Rtmrs...) {
		register[0] ^= 0xff
		_, err := verifier.matchMeasurement(body)
		register[0] ^= 0xff
		if err == nil {
			t.Fatalf("tampered register %d was accepted", index)
		}
	}
}

func TestPinnedChutesKimiK3Version150RequiresAllRegisters(t *testing.T) {
	verifier, err := newChutesVerifier()
	if err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		t.Helper()
		decoded, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	body := &tdxpb.TDQuoteBody{
		MrTd: decode("261CE538B435E2D0E85FC97E254BC99154C507B7A8E13D59B69F8532384F1D0BFAADFDDF3FCCC6E0A411203840BBEE8D"),
		Rtmrs: [][]byte{
			decode("FC71A5A8EDCB1F6D307D59E62CE257365DF0F233AE2334691F99D2136832D911F8BE975B92F88036DB8A4906574519C4"),
			decode("D3A862FF47357F374FC72C7F02A480A13790D1805E24AAA8DE1F03994256625CE0F593AE35EA8F0C24D09F7DF36CB0ED"),
			decode("E1DE99043052F3E1AB5A4463D3310B5680E851631ADF10E071B15CBD8B4D664EA435B0EC33E7F18E908DDA60734056F7"),
			decode("9617BE835BEAC8C62093A9DB424F015F3E12651235D0101C112729E7225B7A70836A184DEE0B45F28CD190F1871AFE6E"),
		},
	}
	measurement, err := verifier.matchMeasurement(body)
	if err != nil {
		t.Fatal(err)
	}
	if measurement.Version != "1.5.0" || measurement.Name != "8xb300 [10.2.1, flat-252c-1944g]" ||
		measurement.GPUCount != 8 || len(measurement.ExpectedGPUs) != 1 || measurement.ExpectedGPUs[0] != "b300" {
		t.Fatalf("unexpected Kimi K3 profile: %+v", measurement)
	}
	for index, register := range append([][]byte{body.MrTd}, body.Rtmrs...) {
		register[0] ^= 0xff
		_, err := verifier.matchMeasurement(body)
		register[0] ^= 0xff
		if err == nil {
			t.Fatalf("tampered register %d was accepted", index)
		}
	}
}

// Profiles reviewed on December 20 and 24, 2026. Each shares its release's
// reviewed firmware, kernel and root filesystem; only RTMR0 differs.
func TestPinnedChutesLiveFleetProfilesRequireAllRegisters(t *testing.T) {
	verifier, err := newChutesVerifier()
	if err != nil {
		t.Fatal(err)
	}
	releases := map[string][3]string{
		"1.4.1": {
			"D3A862FF47357F374FC72C7F02A480A13790D1805E24AAA8DE1F03994256625CE0F593AE35EA8F0C24D09F7DF36CB0ED",
			"DA23F73E0FDDEB8128F706ECFBECBCF8CEE34AF7E4907D8FBC85E9B216ACEE27BF6CC3655EAF4D33CAB76ADEA79FA153",
			"D9DC4C6079FB12A21AD2AA8E329D8BFA61AAA13D3FFD10A93A2C4E82F0E35EFBF28F5CF3BED0C0C1B517A7C327A25226",
		},
		"1.5.0": {
			"D3A862FF47357F374FC72C7F02A480A13790D1805E24AAA8DE1F03994256625CE0F593AE35EA8F0C24D09F7DF36CB0ED",
			"E1DE99043052F3E1AB5A4463D3310B5680E851631ADF10E071B15CBD8B4D664EA435B0EC33E7F18E908DDA60734056F7",
			"9617BE835BEAC8C62093A9DB424F015F3E12651235D0101C112729E7225B7A70836A184DEE0B45F28CD190F1871AFE6E",
		},
		"1.6.0": {
			"D715721ABACF639B21CDBEBC48EEC7872B0969938C40D542C005A964AA8ED4A1EFA7ED88326413C2158A45758EC30C54",
			"BF258939C66258BD1F3174DA42CA6FE306FA392864DA1F95AB3F0EFA444B2F3E28B253E5F5EDCCE3026104E458929431",
			"6656C2BAAD6AE4191F0CD49449DA57C9EB1DD1247A7B2C405B6A749CD05BC90FD8ED2FD64E6D7C591CC8011582101431",
		},
		"1.6.1": {
			"D715721ABACF639B21CDBEBC48EEC7872B0969938C40D542C005A964AA8ED4A1EFA7ED88326413C2158A45758EC30C54",
			"2FFD2CB173CE25B71F940EAFC0EFF4BFD7DBC9EC9A97B4E5BFA804B2261977AFAD8857D94EECF7F2D6589D6D7349B8E9",
			"5D0DAEE83876C6E9028AE83E47C2941D23591C6F9D8C2EA7A4F5FE2B47E76CFD7275EDCE9B7DE53CB3C21BEF0913B7D7",
		},
		"1.6.2": {
			"D715721ABACF639B21CDBEBC48EEC7872B0969938C40D542C005A964AA8ED4A1EFA7ED88326413C2158A45758EC30C54",
			"118969D210AFEBB40EB2CC46147E204A3F6DD441ABC95A22225BF57C06807B84AA5AB95F3AFAFC7EBC982A4E7D33B0B7",
			"B4882BB2531FF7F6A7834B7B8B2868C6D6871E638BB7BE0564F7CD3B52B6ED3FEB6E5DC0C62F36D10739879D98BA0E9F",
		},
	}
	for _, test := range []struct {
		version, name, rtmr0, gpu string
		switches                  int // -1: this release does not bind switches
	}{
		{"1.4.1", "8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]", "052183AD6CCA5AD4AEF7E31DC3F6C47BE2BA90C288A55420BF432301374F1BD9932EA7D6B5DA999C4FECF578C4B0A21A", "h200", -1},
		{"1.4.1", "8xpro_6000 [10.2.1, numa-204c-768g]", "A5488B5F4CF1484DA23001E013A5AD3FF177836BF2CFDBDE55DACDED21B3EECE5DE43D4C4A2D5279F8ED8D24B9E072D6", "pro_6000", -1},
		{"1.5.0", "8xb300 [10.2.1, flat-252c-2304g]", "E7BFC6F65F062F9AEAA6882C8A78CC7B134AC633992AD5CD1F66A5E2F543B4DC331E3D254BBCC9A29A61A9F971C27807", "b300", -1},
		{"1.5.0", "8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]", "052183AD6CCA5AD4AEF7E31DC3F6C47BE2BA90C288A55420BF432301374F1BD9932EA7D6B5DA999C4FECF578C4B0A21A", "h200", -1},
		{"1.5.0", "8xpro_6000 [10.2.1, flat-188c-768g]", "0E53740F96063640EC986E9F95A2CB601BD686C34229882A05FE7A4350D78735FC3DC2439B6052665EF888E38A292076", "pro_6000", -1},
		{"1.5.0", "8xpro_6000 [10.2.1, numa-124c-768g] (e934882e4c94)", "CC19BAF05A9A8FE10475112C4A3C3B1F293203BFE23D345A95D8D33215E10421575BB5B921C4BA60B4771C252BB8BAA0", "pro_6000", -1},
		{"1.5.0", "8xpro_6000 [10.2.1, numa-204c-768g]", "A5488B5F4CF1484DA23001E013A5AD3FF177836BF2CFDBDE55DACDED21B3EECE5DE43D4C4A2D5279F8ED8D24B9E072D6", "pro_6000", -1},
		{"1.6.0", "8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]", "E1DF7202F45CA19AE8CA7F07567604651D7DFAEA25B907AC2880AE028CD986113413CE213F9ED56A7D28682B8DBE75B4", "h200", 4},
		{"1.5.0", "8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]", "5B509103A3BF3C10DBF27A7DA030A3D7BA93A81C0C8844DE20E5DFEE77611644A39CC7236313E9D0A99A8A8A703BBFC9", "h200", -1},
		{"1.5.0", "8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]", "BA81DBF034D968FD4BE0975C031CBE6451295D63CB509CD857372FC915DADA1B24FC4E1B0486DB4A276A9EFB49D415E6", "h200", -1},
		{"1.6.1", "8xb300 [10.2.1, flat-252c-1944g]", "FB5E97CCEE2A2C94852E6B3DAC20B540814D4B7DE4FED59F60EB93BCED63AE63AC6DC52066F24E91412ECF78D6116F32", "b300", 0},
		{"1.6.1", "8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]", "58C724A0130B15A706CAD280220C6EBD30147C4573380BC7DA1A499DB516AD8A18E54016A12EDDE32824C33AC3364CC3", "h200", 4},
		{"1.6.1", "8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]", "34207AB63949683CEEEDB37CD42F8482DB020961912B19CA21C4629B559638079EADF2446CA032BF90FEB9E362D25769", "h200", 4},
		{"1.6.1", "8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]", "E1DF7202F45CA19AE8CA7F07567604651D7DFAEA25B907AC2880AE028CD986113413CE213F9ED56A7D28682B8DBE75B4", "h200", 4},
		{"1.6.1", "8xpro_6000 [10.2.1, flat-188c-768g]", "7609475A664A6F7A3907F25D322AAF62A1EED85516140147AB88A8964CAAAE05C7B24BB0F5CDF8DCF415277B88ED4A70", "pro_6000", 0},
		{"1.6.1", "8xpro_6000 [10.2.1, numa-124c-672g]", "5337EA5B841D450C58A60A4AF2E7D5C93A3F82FF5BD82EE15D96BC67D0874C0D97170A0CA4BA1F08C056987F8DCF6D13", "pro_6000", 0},
		{"1.6.1", "8xpro_6000 [10.2.1, numa-124c-768g] (58443435b208)", "4D4A2E18CB73024F719F5FE88ABF329B739CD9A01BB66736DCCEC6A0BB8C5E57B2D1D59B8A183385D500AD4C3FFAC6C6", "pro_6000", 0},
		{"1.6.2", "8xb300 [10.2.1, flat-252c-1944g]", "FB5E97CCEE2A2C94852E6B3DAC20B540814D4B7DE4FED59F60EB93BCED63AE63AC6DC52066F24E91412ECF78D6116F32", "b300", 0},
		{"1.6.2", "8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]", "58C724A0130B15A706CAD280220C6EBD30147C4573380BC7DA1A499DB516AD8A18E54016A12EDDE32824C33AC3364CC3", "h200", 4},
		{"1.6.2", "8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]", "34207AB63949683CEEEDB37CD42F8482DB020961912B19CA21C4629B559638079EADF2446CA032BF90FEB9E362D25769", "h200", 4},
		{"1.6.2", "8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]", "E1DF7202F45CA19AE8CA7F07567604651D7DFAEA25B907AC2880AE028CD986113413CE213F9ED56A7D28682B8DBE75B4", "h200", 4},
		{"1.6.2", "8xpro_6000 [10.2.1, flat-188c-768g]", "7609475A664A6F7A3907F25D322AAF62A1EED85516140147AB88A8964CAAAE05C7B24BB0F5CDF8DCF415277B88ED4A70", "pro_6000", 0},
		{"1.6.2", "8xpro_6000 [10.2.1, numa-124c-672g]", "5337EA5B841D450C58A60A4AF2E7D5C93A3F82FF5BD82EE15D96BC67D0874C0D97170A0CA4BA1F08C056987F8DCF6D13", "pro_6000", 0},
		{"1.6.2", "8xpro_6000 [10.2.1, numa-124c-768g] (58443435b208)", "4D4A2E18CB73024F719F5FE88ABF329B739CD9A01BB66736DCCEC6A0BB8C5E57B2D1D59B8A183385D500AD4C3FFAC6C6", "pro_6000", 0},
	} {
		t.Run(test.version+" "+test.name, func(t *testing.T) {
			decode := func(value string) []byte {
				t.Helper()
				decoded, err := hex.DecodeString(value)
				if err != nil {
					t.Fatal(err)
				}
				return decoded
			}
			release := releases[test.version]
			body := &tdxpb.TDQuoteBody{
				MrTd:  decode("261CE538B435E2D0E85FC97E254BC99154C507B7A8E13D59B69F8532384F1D0BFAADFDDF3FCCC6E0A411203840BBEE8D"),
				Rtmrs: [][]byte{decode(test.rtmr0), decode(release[0]), decode(release[1]), decode(release[2])},
			}
			measurement, err := verifier.matchMeasurement(body)
			if err != nil {
				t.Fatal(err)
			}
			count := 8
			if strings.Contains(test.name, "-672g") {
				count = 7 // 96 GB for each of seven GPUs
			}
			if measurement.Version != test.version || measurement.Name != test.name || measurement.GPUCount != count ||
				len(measurement.ExpectedGPUs) != 1 || measurement.ExpectedGPUs[0] != test.gpu {
				t.Fatalf("unexpected profile: %+v", measurement)
			}
			if test.switches < 0 && measurement.SwitchCount != nil ||
				test.switches >= 0 && (measurement.SwitchCount == nil || *measurement.SwitchCount != test.switches) {
				t.Fatalf("unexpected switch policy: %+v", measurement)
			}
			for index, register := range append([][]byte{body.MrTd}, body.Rtmrs...) {
				register[0] ^= 0xff
				_, err := verifier.matchMeasurement(body)
				register[0] ^= 0xff
				if err == nil {
					t.Fatalf("tampered register %d was accepted", index)
				}
			}
		})
	}
}

// The published list holds many more profiles than we have verified. Adding one
// must be a reviewed change here, not a side effect of refreshing the snapshot.
func TestPinnedChutesRecentReleasesHoldOnlyReviewedProfiles(t *testing.T) {
	verifier, err := newChutesVerifier()
	if err != nil {
		t.Fatal(err)
	}
	reviewed := map[string]bool{
		"1.5.0 8xb300 [10.2.1, flat-252c-1944g]":                   true,
		"1.6.0 8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]":        true,
		"1.5.0 8xb300 [10.2.1, flat-252c-2304g]":                   true,
		"1.5.0 8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]":        true,
		"1.5.0 8xpro_6000 [10.2.1, flat-188c-768g]":                true,
		"1.5.0 8xpro_6000 [10.2.1, numa-124c-768g] (e934882e4c94)": true,
		"1.5.0 8xpro_6000 [10.2.1, numa-204c-768g]":                true,
		"1.6.0 8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]":        true,
		"1.5.0 8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]":        true,
		"1.5.0 8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]":        true,
		"1.6.1 8xb300 [10.2.1, flat-252c-1944g]":                   true,
		"1.6.1 8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]":        true,
		"1.6.1 8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]":        true,
		"1.6.1 8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]":        true,
		"1.6.1 8xpro_6000 [10.2.1, flat-188c-768g]":                true,
		"1.6.1 8xpro_6000 [10.2.1, numa-124c-672g]":                true,
		"1.6.1 8xpro_6000 [10.2.1, numa-124c-768g] (58443435b208)": true,
		"1.6.2 8xb300 [10.2.1, flat-252c-1944g]":                   true,
		"1.6.2 8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]":        true,
		"1.6.2 8xh200 [10.2.1, numa-188c-1128g-nvsw-node0]":        true,
		"1.6.2 8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]":        true,
		"1.6.2 8xpro_6000 [10.2.1, flat-188c-768g]":                true,
		"1.6.2 8xpro_6000 [10.2.1, numa-124c-672g]":                true,
		"1.6.2 8xpro_6000 [10.2.1, numa-124c-768g] (58443435b208)": true,
	}
	seen := 0
	for _, pinned := range verifier.measurements {
		if slices.Contains([]string{"1.3.0", "1.3.1", "1.4.1"}, pinned.Version) {
			continue
		}
		seen++
		if !reviewed[pinned.Version+" "+pinned.Name] {
			t.Fatalf("unreviewed profile was added: %s %s", pinned.Version, pinned.Name)
		}
	}
	if seen != len(reviewed) {
		t.Fatalf("recent profiles = %d, want %d", seen, len(reviewed))
	}
}

func TestPinnedChutesNemoProfileRequiresAllRegisters(t *testing.T) {
	verifier, err := newChutesVerifier()
	if err != nil {
		t.Fatal(err)
	}
	decode := func(value string) []byte {
		t.Helper()
		decoded, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	body := &tdxpb.TDQuoteBody{
		MrTd: decode("261CE538B435E2D0E85FC97E254BC99154C507B7A8E13D59B69F8532384F1D0BFAADFDDF3FCCC6E0A411203840BBEE8D"),
		Rtmrs: [][]byte{
			decode("BACB4ABF7B19ABA4A8307EBC7244706745DE4FA627E669E7F06FD35C3303EEA1903F58DC143D27B557DA1A986E0E95F6"),
			decode("D3A862FF47357F374FC72C7F02A480A13790D1805E24AAA8DE1F03994256625CE0F593AE35EA8F0C24D09F7DF36CB0ED"),
			decode("DA23F73E0FDDEB8128F706ECFBECBCF8CEE34AF7E4907D8FBC85E9B216ACEE27BF6CC3655EAF4D33CAB76ADEA79FA153"),
			decode("D9DC4C6079FB12A21AD2AA8E329D8BFA61AAA13D3FFD10A93A2C4E82F0E35EFBF28F5CF3BED0C0C1B517A7C327A25226"),
		},
	}
	measurement, err := verifier.matchMeasurement(body)
	if err != nil {
		t.Fatal(err)
	}
	if measurement.Version != "1.4.1" || measurement.Name != "8xpro_6000 [10.2.1, numa-124c-768g] (58443435b208)" ||
		measurement.GPUCount != 8 || len(measurement.ExpectedGPUs) != 1 || measurement.ExpectedGPUs[0] != "pro_6000" {
		t.Fatalf("unexpected Nemo profile: %+v", measurement)
	}
	for index, register := range append([][]byte{body.MrTd}, body.Rtmrs...) {
		register[0] ^= 0xff
		_, err := verifier.matchMeasurement(body)
		register[0] ^= 0xff
		if err == nil {
			t.Fatalf("tampered register %d was accepted", index)
		}
	}
}

func TestPinnedChutesQwenAndKimiProfilesRequireAllRegisters(t *testing.T) {
	verifier, err := newChutesVerifier()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, rtmr0, gpu string
	}{
		{"8xh200 [10.2.1, numa-124c-1128g-nvsw-node1]", "5B509103A3BF3C10DBF27A7DA030A3D7BA93A81C0C8844DE20E5DFEE77611644A39CC7236313E9D0A99A8A8A703BBFC9", "h200"},
		{"8xb300 [10.2.1, flat-252c-1944g]", "FC71A5A8EDCB1F6D307D59E62CE257365DF0F233AE2334691F99D2136832D911F8BE975B92F88036DB8A4906574519C4", "b300"},
		{"8xh200 [10.2.1, numa-188c-1128g-nvsw-node1]", "BA81DBF034D968FD4BE0975C031CBE6451295D63CB509CD857372FC915DADA1B24FC4E1B0486DB4A276A9EFB49D415E6", "h200"},
		{"8xh200 [10.2.1, numa-236c-1128g-nvsw-node1]", "A9CAC743D296A96C7A0D6348F03BE1E1A407F18EC215F0039E3DC1EA4C132EB1E4A5FE3783022FF3D252D4B30F1DBF9F", "h200"},
		{"8xpro_6000 [10.2.1, numa-124c-768g] (f2ab1d61fa64)", "5E939A6213A6751F162617C6E9A50461786B3F9A6A679EBF7706FA705E7934180825B2FAE43A60877EA9117A1E4D4F60", "pro_6000"},
		{"8xb300 [10.2.1, numa-flatpci-252c-2304g]", "E861504D4A05BA1E949618EF759D6FBF0C69E4774B667E9FB876B664CB1BB70E3094D2CDDC9AC6C52D4B5D352BA2E1D3", "b300"},
	} {
		t.Run(test.name, func(t *testing.T) {
			decode := func(value string) []byte {
				t.Helper()
				decoded, err := hex.DecodeString(value)
				if err != nil {
					t.Fatal(err)
				}
				return decoded
			}
			body := &tdxpb.TDQuoteBody{
				MrTd: decode("261CE538B435E2D0E85FC97E254BC99154C507B7A8E13D59B69F8532384F1D0BFAADFDDF3FCCC6E0A411203840BBEE8D"),
				Rtmrs: [][]byte{
					decode(test.rtmr0),
					decode("D3A862FF47357F374FC72C7F02A480A13790D1805E24AAA8DE1F03994256625CE0F593AE35EA8F0C24D09F7DF36CB0ED"),
					decode("DA23F73E0FDDEB8128F706ECFBECBCF8CEE34AF7E4907D8FBC85E9B216ACEE27BF6CC3655EAF4D33CAB76ADEA79FA153"),
					decode("D9DC4C6079FB12A21AD2AA8E329D8BFA61AAA13D3FFD10A93A2C4E82F0E35EFBF28F5CF3BED0C0C1B517A7C327A25226"),
				},
			}
			measurement, err := verifier.matchMeasurement(body)
			if err != nil {
				t.Fatal(err)
			}
			if measurement.Version != "1.4.1" || measurement.Name != test.name ||
				measurement.GPUCount != 8 || len(measurement.ExpectedGPUs) != 1 || measurement.ExpectedGPUs[0] != test.gpu {
				t.Fatalf("unexpected profile: %+v", measurement)
			}
			for index, register := range append([][]byte{body.MrTd}, body.Rtmrs...) {
				register[0] ^= 0xff
				_, err := verifier.matchMeasurement(body)
				register[0] ^= 0xff
				if err == nil {
					t.Fatalf("tampered register %d was accepted", index)
				}
			}
		})
	}
}

func TestMatchesExpectedGPUPreservesExplicitSKUToDieMappings(t *testing.T) {
	for name, test := range map[string]struct {
		actual   string
		expected string
		want     bool
	}{
		"H200 uses GH100 die":          {actual: "GH100 A01 GSP BROM", expected: "h200", want: true},
		"B200 uses GB100 die":          {actual: "GB100", expected: "b200", want: true},
		"RTX Pro 6000 uses GB202 die":  {actual: "GB202", expected: "pro_6000", want: true},
		"RTX Pro 6000 NRAS hwmodel":    {actual: "GB20X", expected: "pro_6000", want: true},
		"GB20X is not a wildcard":      {actual: "GB203", expected: "pro_6000", want: false},
		"GB20X suffix is rejected":     {actual: "GB20X unknown", expected: "pro_6000", want: false},
		"GB20X cannot satisfy H200":    {actual: "GB20X", expected: "h200", want: false},
		"B300 uses GB300 die":          {actual: "GB300", expected: "b300", want: true},
		"B300 NRAS hwmodel":            {actual: "GB110", expected: "b300", want: true},
		"GB110 suffix is rejected":     {actual: "GB110 unknown", expected: "b300", want: false},
		"GB110 is not a wildcard":      {actual: "GB112", expected: "b300", want: false},
		"GB110 cannot satisfy B200":    {actual: "GB110", expected: "b200", want: false},
		"GB110 cannot satisfy H200":    {actual: "GB110", expected: "h200", want: false},
		"other Hopper SKU is rejected": {actual: "GH100", expected: "b200", want: false},
		"unlisted die is rejected":     {actual: "GB10B", expected: "pro_6000", want: false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := matchesExpectedGPU(test.actual, []string{test.expected}); got != test.want {
				t.Fatalf("matchesExpectedGPU(%q, %q) = %v, want %v", test.actual, test.expected, got, test.want)
			}
		})
	}
}
