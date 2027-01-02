package llm

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

const (
	testTinfoilFP                  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	testTinfoilAttestationV2Format = "https://tinfoil.sh/predicate/sev-snp-guest/v2"
	testTinfoilRetiredV2Policy     = "tinfoil-snp-dual-source-v1"
)

// onTestClock runs a test on a clock that moves only when the whole test waits.
// Its times are exact then: a machine that stalls for some milliseconds cannot
// change which of two of them comes first.
func onTestClock(test func(*testing.T)) func(*testing.T) {
	return func(t *testing.T) { synctest.Test(t, test) }
}

func validTestSidecarPayload() *sidecarPayload {
	now := time.Now()
	return &sidecarPayload{
		Policy:          tinfoilReceiptVerificationPolicyV3,
		FP:              testTinfoilFP,
		CodeDigest:      "abcdef0123456789",
		CodeFingerprint: "code-fingerprint",
		EnclaveFP:       "enclave-fingerprint",
		VerifiedAt:      now,
		ExpiresAt:       now.Add(15 * time.Minute),
	}
}

func TestResolveExpectedFPRequiresBothVerificationSources(t *testing.T) {
	t.Parallel()

	verificationError := errors.New("full verifier unavailable")
	rawError := errors.New("independent attestation fetch unavailable")

	tests := []struct {
		name       string
		rawFP      string
		rawErr     error
		verified   *sidecarPayload
		sidecarErr error
		wantErr    bool
	}{
		{
			name:     "both sources agree",
			rawFP:    testTinfoilFP,
			verified: validTestSidecarPayload(),
		},
		{
			name:       "raw only refuses",
			rawFP:      testTinfoilFP,
			sidecarErr: verificationError,
			wantErr:    true,
		},
		{
			name:     "verified only refuses",
			rawErr:   rawError,
			verified: validTestSidecarPayload(),
			wantErr:  true,
		},
		{
			name:       "neither source refuses",
			rawErr:     rawError,
			sidecarErr: verificationError,
			wantErr:    true,
		},
		{
			name:     "disagreement refuses",
			rawFP:    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			verified: validTestSidecarPayload(),
			wantErr:  true,
		},
		{
			name:    "missing verified payload refuses",
			rawFP:   testTinfoilFP,
			wantErr: true,
		},
		{
			name:  "missing policy refuses",
			rawFP: testTinfoilFP,
			verified: func() *sidecarPayload {
				payload := validTestSidecarPayload()
				payload.Policy = ""
				return payload
			}(),
			wantErr: true,
		},
		{
			name:  "expired verified payload refuses",
			rawFP: testTinfoilFP,
			verified: func() *sidecarPayload {
				payload := validTestSidecarPayload()
				payload.VerifiedAt = time.Now().Add(-20 * time.Minute)
				payload.ExpiresAt = time.Now().Add(-5 * time.Minute)
				return payload
			}(),
			wantErr: true,
		},
		{
			name:  "future verified_at refuses",
			rawFP: testTinfoilFP,
			verified: func() *sidecarPayload {
				payload := validTestSidecarPayload()
				payload.VerifiedAt = time.Now().Add(time.Minute)
				payload.ExpiresAt = time.Now().Add(15 * time.Minute)
				return payload
			}(),
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := resolveExpectedFPFromResults(
				test.rawFP,
				test.rawErr,
				test.verified,
				test.sidecarErr,
			)
			if (err != nil) != test.wantErr {
				t.Fatalf("resolveExpectedFPFromResults() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

type recordingRoundTripper struct {
	calls int
	resp  *http.Response
	err   error
}

func (r *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	r.calls++
	if req != nil && req.Body != nil {
		_ = req.Body.Close()
	}
	return r.resp, r.err
}

func TestAttestedRoundTripperExpiredProofFailsBeforeUpstream(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	upstream := &recordingRoundTripper{}
	resolveCalls := 0
	rt := &attestedRoundTripper{
		transport:  upstream,
		expected:   testTinfoilFP,
		policy:     tinfoilReceiptVerificationPolicyV3,
		verifiedAt: now.Add(-15 * time.Minute),
		expiresAt:  now.Add(-time.Second),
		codeDigest: "abcdef0123456789",
		resolve: func(context.Context) (*sidecarPayload, error) {
			resolveCalls++
			return nil, errors.New("full verifier unavailable")
		},
		now: func() time.Time { return now },
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("secret prompt"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("RoundTrip() error = nil, want verification failure")
	}
	if resolveCalls != 1 {
		t.Fatalf("resolve calls = %d, want 1 (triggered by expiry)", resolveCalls)
	}
	if upstream.calls != 0 {
		t.Fatalf("upstream RoundTrip calls = %d, want 0", upstream.calls)
	}
}

func TestAttestedRoundTripperCurrentProofUsesPinnedTransport(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	upstream := &recordingRoundTripper{resp: &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("ok")),
	}}
	rt := &attestedRoundTripper{
		transport:  upstream,
		expected:   testTinfoilFP,
		policy:     tinfoilReceiptVerificationPolicyV3,
		verifiedAt: now.Add(-time.Minute),
		expiresAt:  now.Add(time.Minute),
		codeDigest: "abcdef0123456789",
		resolve: func(context.Context) (*sidecarPayload, error) {
			t.Fatal("current proof unexpectedly triggered verification refresh")
			return nil, nil
		},
		check: func(context.Context) (*sidecarPayload, error) {
			payload := validTestSidecarPayload()
			payload.VerifiedAt = now.Add(-time.Minute)
			payload.ExpiresAt = now.Add(time.Minute)
			return payload, nil
		},
		now: func() time.Time { return now },
	}
	requestContext := WithUpstreamVerification(context.Background(), "", time.Time{}, time.Time{})
	req, err := http.NewRequestWithContext(requestContext, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}

	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() error = %v", err)
	}
	defer resp.Body.Close()
	if upstream.calls != 1 {
		t.Fatalf("upstream RoundTrip calls = %d, want 1", upstream.calls)
	}
	verification, ok := FromContext(requestContext)
	if !ok || verification.Policy != tinfoilReceiptVerificationPolicyV3 || !verification.VerifiedAt.Equal(now.Add(-time.Minute)) || !verification.ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("upstream verification = %+v ok=%v", verification, ok)
	}
}

func TestAttestedRoundTripperLatestSidecarFailureFailsBeforeUpstream(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	upstream := &recordingRoundTripper{}
	rt := &attestedRoundTripper{
		transport:  upstream,
		expected:   testTinfoilFP,
		policy:     tinfoilReceiptVerificationPolicyV3,
		verifiedAt: now.Add(-time.Minute),
		expiresAt:  now.Add(time.Minute),
		codeDigest: "abcdef0123456789",
		resolve: func(context.Context) (*sidecarPayload, error) {
			t.Fatal("current proof unexpectedly triggered verification refresh")
			return nil, nil
		},
		check: func(context.Context) (*sidecarPayload, error) {
			return nil, errors.New("latest full verification failed")
		},
		now: func() time.Time { return now },
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("secret prompt"))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("RoundTrip() error = nil, want latest-verification failure")
	}
	if upstream.calls != 0 {
		t.Fatalf("upstream RoundTrip calls = %d, want 0", upstream.calls)
	}
}

// silentPeer is a connection whose other end reads and never answers.
func silentPeer() (net.Conn, func()) {
	near, far := net.Pipe()
	go func() { _, _ = io.Copy(io.Discard, far) }()
	return near, func() { _ = far.Close() }
}

// slowPeer is a connection whose other end answers the handshake after wait, and a
// configuration that trusts it.
func slowPeer(t *testing.T, wait time.Duration) (net.Conn, *tls.Config, func()) {
	t.Helper()
	cert, err := enclavetls.NewSelfSigned(tinfoilEnclaveHost)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate.Leaf)
	near, far := net.Pipe()
	go func() {
		time.Sleep(wait)
		_, _ = io.Copy(io.Discard, tls.Server(far, &tls.Config{Certificates: []tls.Certificate{cert.Certificate}, MinVersion: tls.VersionTLS13}))
	}()
	return near, &tls.Config{RootCAs: roots, ServerName: tinfoilEnclaveHost, MinVersion: tls.VersionTLS13}, func() { _ = far.Close() }
}

func isClosed(conn net.Conn) bool { return conn.SetDeadline(time.Time{}) == io.ErrClosedPipe }

// A provider that accepts a connection and then says nothing does not keep it for ever. But
// it has as long as the whole call, whose own limits are for the requests that wait.
func TestAHandshakeHasTheTimeOfTheWholeCall(t *testing.T) {
	for name, handshake := range map[string]func(context.Context, net.Conn) (net.Conn, error){
		"tinfoil": func(ctx context.Context, raw net.Conn) (net.Conn, error) {
			return tinfoilHandshake(ctx, raw, &tls.Config{ServerName: tinfoilEnclaveHost, MinVersion: tls.VersionTLS13})
		},
		"near": (&nearAISingleConnection{expected: "a.example:443"}).handshake,
	} {
		t.Run(name, onTestClock(func(t *testing.T) {
			raw, stop := silentPeer()
			defer stop()
			began := time.Now()
			conn, err := handshake(context.Background(), raw)
			if conn != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(began) != defaultStreamingHTTPTimeout || !isClosed(raw) {
				t.Errorf("conn=%v err=%v after %v, closed=%t", conn, err, time.Since(began), isClosed(raw))
			}
		}))
	}
	t.Run("slow", onTestClock(func(t *testing.T) {
		raw, trusting, stop := slowPeer(t, 5*time.Minute)
		defer stop()
		conn, err := tinfoilHandshake(context.Background(), raw, trusting)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour) // the limit is that of the handshake, not of the connection
		if _, err := conn.Write([]byte("a")); err != nil {
			t.Errorf("the connection ended with its handshake: %v", err)
		}
	}))
}

func TestPinnedTLSDialRejectsNonTinfoilDestinationBeforeDial(t *testing.T) {
	t.Parallel()

	_, err := pinnedTLSDial(testTinfoilFP, true)(context.Background(), "tcp", "example.com:443")
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("pinnedTLSDial() error = %v, want destination rejection", err)
	}
}

func TestTinfoilRedirectsAreRefused(t *testing.T) {
	t.Parallel()

	if err := refuseTinfoilRedirect(nil, nil); err == nil {
		t.Fatal("refuseTinfoilRedirect() error = nil, want redirect rejection")
	}
}

type testV3FixtureOpts struct {
	nonce               []byte
	challengeNonceHex   string
	cryptoBytes         []byte
	deviceBytes         []byte
	cryptoBase64        string
	deviceBase64        string
	endorsedCryptoHash  string
	endorsedDeviceHash  string
	challengeReportData string
	reportDataAlgo      string
	cpuFormat           string
	reportBytes         []byte
	reportUpperNonzero  bool
	corruptSEVReportRD  bool
	extraTopKey         string
	extraTopVal         any
	includeIssuedAt     bool
	collateralFormat    string
	collateral          any
}

func testRecomputeV3ReportData(nonce, cryptoBytes, deviceBytes []byte) ([64]byte, [32]byte, [32]byte) {
	ch := sha256.Sum256(cryptoBytes)
	dh := sha256.Sum256(deviceBytes)
	h := sha256.New()
	h.Write([]byte(tinfoilReportDataV1Algorithm))
	h.Write(nonce)
	h.Write(ch[:])
	h.Write(dh[:])
	var rd [64]byte
	copy(rd[:32], h.Sum(nil))
	return rd, ch, dh
}

func buildTestTinfoilV3Doc(t *testing.T, opts testV3FixtureOpts) ([]byte, []byte) {
	t.Helper()
	nonce := opts.nonce
	if nonce == nil {
		nonce = bytes.Repeat([]byte{0x42}, tinfoilNonceSize)
	}
	cryptoBytes := opts.cryptoBytes
	if cryptoBytes == nil {
		// Deliberately include extra whitespace to prove exact-byte hashing (no re-serialization).
		cryptoBytes = []byte(`{  "format" : "` + tinfoilCryptoMaterialV1Format + `", "items": [ ` +
			`{"id":"tls","format":"` + tinfoilKeySPKIFPSHA256V1Format + `","data":"` + testTinfoilFP + `"},` +
			`{"id":"hpke","format":"https://tinfoil.sh/key/x25519-hpke/v1","data":"` + strings.Repeat("ab", 32) + `"}` +
			` ] }`)
	}
	deviceBytes := opts.deviceBytes
	if deviceBytes == nil {
		deviceBytes = []byte(`{ "format": "` + tinfoilDeviceEvidenceV1Format + `", "items": [] }`)
	}
	rd, ch, dh := testRecomputeV3ReportData(nonce, cryptoBytes, deviceBytes)

	report := opts.reportBytes
	if report == nil {
		report = make([]byte, sevSnpReportSize)
		copy(report[sevSnpReportDataOffset:sevSnpReportDataOffset+sevSnpReportDataLen], rd[:])
	}
	if opts.reportUpperNonzero && len(report) >= sevSnpReportDataOffset+sevSnpReportDataLen {
		report[sevSnpReportDataOffset+32] = 0x01
	}
	if opts.corruptSEVReportRD && len(report) >= sevSnpReportDataOffset+sevSnpReportDataLen {
		report[sevSnpReportDataOffset] ^= 0xff
	}

	challengeNonce := opts.challengeNonceHex
	if challengeNonce == "" {
		challengeNonce = hex.EncodeToString(nonce)
	}
	algo := opts.reportDataAlgo
	if algo == "" {
		algo = tinfoilReportDataV1Algorithm
	}
	challengeRD := opts.challengeReportData
	if challengeRD == "" {
		challengeRD = hex.EncodeToString(rd[:])
	}
	cpuFormat := opts.cpuFormat
	if cpuFormat == "" {
		cpuFormat = tinfoilSEVSNPReportV1Format
	}
	endorsedCrypto := opts.endorsedCryptoHash
	if endorsedCrypto == "" {
		endorsedCrypto = hex.EncodeToString(ch[:])
	}
	endorsedDevice := opts.endorsedDeviceHash
	if endorsedDevice == "" {
		endorsedDevice = hex.EncodeToString(dh[:])
	}
	cryptoB64 := opts.cryptoBase64
	if cryptoB64 == "" {
		cryptoB64 = base64.StdEncoding.EncodeToString(cryptoBytes)
	}
	deviceB64 := opts.deviceBase64
	if deviceB64 == "" {
		deviceB64 = base64.StdEncoding.EncodeToString(deviceBytes)
	}

	challengeObj := map[string]any{
		"nonce":                 challengeNonce,
		"report_data":           challengeRD,
		"report_data_algorithm": algo,
	}
	if opts.includeIssuedAt {
		challengeObj["issued_at"] = "0000000067890000"
	}

	docObj := map[string]any{
		"format":    tinfoilAttestationV3Format,
		"challenge": challengeObj,
		"cpu_evidence": map[string]any{
			"format":        cpuFormat,
			"report_base64": base64.StdEncoding.EncodeToString(report),
			"endorsed": map[string]any{
				"crypto_material_hash": endorsedCrypto,
				"device_evidence_hash": endorsedDevice,
			},
		},
		"crypto_material": cryptoB64,
		"device_evidence": deviceB64,
		"collateral":      []any{},
	}
	if opts.collateralFormat != "" {
		docObj["collateral_format"] = opts.collateralFormat
	}
	if opts.collateral != nil {
		docObj["collateral"] = opts.collateral
	}
	if opts.extraTopKey != "" {
		docObj[opts.extraTopKey] = opts.extraTopVal
	}
	raw, err := json.Marshal(docObj)
	if err != nil {
		t.Fatalf("marshal v3 fixture: %v", err)
	}
	return raw, nonce
}

func buildTestTinfoilV2Doc(t *testing.T, fpHex string) []byte {
	t.Helper()
	fpBytes, err := hex.DecodeString(fpHex)
	if err != nil {
		t.Fatalf("decode fp: %v", err)
	}
	report := make([]byte, sevSnpReportSize)
	copy(report[sevSnpReportDataOffset:sevSnpReportDataOffset+len(fpBytes)], fpBytes)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(report); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]string{
		"format": testTinfoilAttestationV2Format,
		"body":   base64.StdEncoding.EncodeToString(buf.Bytes()),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseTinfoilAttestationV3(t *testing.T) {
	t.Parallel()

	goodDoc, nonce := buildTestTinfoilV3Doc(t, testV3FixtureOpts{})
	fp, format, err := parseTinfoilAttestation(goodDoc, nonce)
	if err != nil {
		t.Fatalf("parseTinfoilAttestation(goodDoc) error = %v", err)
	}
	if format != tinfoilAttestationV3Format {
		t.Fatalf("format = %q, want %q", format, tinfoilAttestationV3Format)
	}
	if fp != testTinfoilFP {
		t.Fatalf("fp = %q, want %q", fp, testTinfoilFP)
	}

	otherNonce := bytes.Repeat([]byte{0x99}, tinfoilNonceSize)
	wrongNonceDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{nonce: otherNonce})

	tamperedCryptoBytes := []byte(`{"format":"` + tinfoilCryptoMaterialV1Format + `","items":[{"id":"tls","format":"` + tinfoilKeySPKIFPSHA256V1Format + `","data":"` + strings.Repeat("ff", 32) + `"}]}`)
	tamperedCryptoDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		cryptoBase64: base64.StdEncoding.EncodeToString(tamperedCryptoBytes),
	})
	tamperedCryptoEndorsedHash := sha256.Sum256(tamperedCryptoBytes)
	tamperedCryptoWithUpdatedEndorsedDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		cryptoBase64:       base64.StdEncoding.EncodeToString(tamperedCryptoBytes),
		endorsedCryptoHash: hex.EncodeToString(tamperedCryptoEndorsedHash[:]),
	})

	tamperedDeviceBytes := []byte(`{"format":"` + tinfoilDeviceEvidenceV1Format + `","items":[{"id":"gpu0","kind":"gpu","vendor":"nvidia","format":"v1","evidence":{}}]}`)
	tamperedDeviceDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		deviceBase64: base64.StdEncoding.EncodeToString(tamperedDeviceBytes),
	})
	tamperedDeviceEndorsedHash := sha256.Sum256(tamperedDeviceBytes)
	tamperedDeviceWithUpdatedEndorsedDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		deviceBase64:       base64.StdEncoding.EncodeToString(tamperedDeviceBytes),
		endorsedDeviceHash: hex.EncodeToString(tamperedDeviceEndorsedHash[:]),
	})

	nonzeroUpperRDOnlyInReportDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{reportUpperNonzero: true})
	rdWithNonzeroUpper, _, _ := testRecomputeV3ReportData(nonce, []byte(`{  "format" : "`+tinfoilCryptoMaterialV1Format+`", "items": [ `+
		`{"id":"tls","format":"`+tinfoilKeySPKIFPSHA256V1Format+`","data":"`+testTinfoilFP+`"},`+
		`{"id":"hpke","format":"https://tinfoil.sh/key/x25519-hpke/v1","data":"`+strings.Repeat("ab", 32)+`"}`+
		` ] }`), []byte(`{ "format": "`+tinfoilDeviceEvidenceV1Format+`", "items": [] }`))
	rdWithNonzeroUpper[32] = 0x01
	nonzeroUpperBothDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		reportUpperNonzero:  true,
		challengeReportData: hex.EncodeToString(rdWithNonzeroUpper[:]),
	})

	corruptSEVReportRDDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{corruptSEVReportRD: true})

	missingTLSDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		cryptoBytes: []byte(`{"format":"` + tinfoilCryptoMaterialV1Format + `","items":[{"id":"hpke","format":"https://tinfoil.sh/key/x25519-hpke/v1","data":"` + strings.Repeat("ab", 32) + `"}]}`),
	})
	wrongTLSFormatDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		cryptoBytes: []byte(`{"format":"` + tinfoilCryptoMaterialV1Format + `","items":[{"id":"tls","format":"https://tinfoil.sh/key/spki/v1","data":"` + testTinfoilFP + `"}]}`),
	})
	uppercaseTLSFPDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		cryptoBytes: []byte(`{"format":"` + tinfoilCryptoMaterialV1Format + `","items":[{"id":"tls","format":"` + tinfoilKeySPKIFPSHA256V1Format + `","data":"` + strings.ToUpper(testTinfoilFP) + `"}]}`),
	})
	tdxDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{cpuFormat: "https://tinfoil.sh/format/tdx-quote/v1"})
	unknownCPUDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{cpuFormat: "https://tinfoil.sh/format/unknown-cpu/v1"})
	shortReportDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{reportBytes: make([]byte, sevSnpReportDataOffset+sevSnpReportDataLen)})
	unknownFieldDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{extraTopKey: "unexpected", extraTopVal: true})
	issuedAtDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{includeIssuedAt: true})
	// V3 document carrying a valid v2 body field must still fail closed.
	v2Doc := buildTestTinfoilV2Doc(t, testTinfoilFP)
	var v2Parsed struct {
		Format string `json:"format"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal(v2Doc, &v2Parsed); err != nil {
		t.Fatal(err)
	}
	brokenV3WithV2BodyDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		corruptSEVReportRD: true,
		extraTopKey:        "body",
		extraTopVal:        v2Parsed.Body,
	})
	duplicateTopKeyDoc := []byte(`{"format":"` + tinfoilAttestationV3Format + `","format":"` + testTinfoilAttestationV2Format + `"}`)
	dupCryptoBytes := []byte(`{"format":"` + tinfoilCryptoMaterialV1Format + `","format":"` + tinfoilCryptoMaterialV1Format + `","items":[{"id":"tls","format":"` + tinfoilKeySPKIFPSHA256V1Format + `","data":"` + testTinfoilFP + `"}]}`)
	duplicateCryptoKeyDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{cryptoBytes: dupCryptoBytes})
	nonCanonicalBase64Doc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		cryptoBase64: base64.StdEncoding.EncodeToString([]byte(`{"format":"`+tinfoilCryptoMaterialV1Format+`","items":[{"id":"tls","format":"`+tinfoilKeySPKIFPSHA256V1Format+`","data":"`+testTinfoilFP+`"}]}`)) + "\n",
	})

	// Recognized key formats with exact valid lengths (including 1,216-byte
	// hybrid MLKEM768-X25519 HPKE keys) and variable/unknown even-length hex
	// formats must be accepted, matching upstream tinfoil-go v0.18.3.
	hybridHPKEDoc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		cryptoBytes: []byte(`{"format":"` + tinfoilCryptoMaterialV1Format + `","items":[` +
			`{"id":"tls","format":"` + tinfoilKeySPKIFPSHA256V1Format + `","data":"` + testTinfoilFP + `"},` +
			`{"id":"hpke-pq","format":"` + tinfoilKeyMLKEM768X25519HPKEV1Format + `","data":"` + strings.Repeat("cd", 1216) + `"},` +
			`{"id":"spki-der","format":"https://tinfoil.sh/key/spki/v1","data":"` + strings.Repeat("ef", 91) + `"}` +
			`]}`),
	})
	if gotFP, _, err := parseTinfoilAttestation(hybridHPKEDoc, nonce); err != nil || gotFP != testTinfoilFP {
		t.Fatalf("parseTinfoilAttestation(hybridHPKEDoc) = (%q, %v), want (%q, nil)", gotFP, err, testTinfoilFP)
	}

	makeExtraKeyDoc := func(id, format, data string) []byte {
		doc, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
			cryptoBytes: []byte(`{"format":"` + tinfoilCryptoMaterialV1Format + `","items":[` +
				`{"id":"tls","format":"` + tinfoilKeySPKIFPSHA256V1Format + `","data":"` + testTinfoilFP + `"},` +
				`{"id":"` + id + `","format":"` + format + `","data":"` + data + `"}` +
				`]}`),
		})
		return doc
	}

	cases := []struct {
		name string
		doc  []byte
	}{
		{"wrong_nonce", wrongNonceDoc},
		{"tampered_crypto_material", tamperedCryptoDoc},
		{"tampered_crypto_material_updated_endorsed_hash", tamperedCryptoWithUpdatedEndorsedDoc},
		{"tampered_device_evidence", tamperedDeviceDoc},
		{"tampered_device_evidence_updated_endorsed_hash", tamperedDeviceWithUpdatedEndorsedDoc},
		{"report_data_32_64_nonzero_in_report", nonzeroUpperRDOnlyInReportDoc},
		{"report_data_32_64_nonzero_both", nonzeroUpperBothDoc},
		{"sev_report_data_mismatch", corruptSEVReportRDDoc},
		{"missing_tls_item", missingTLSDoc},
		{"wrong_tls_key_format", wrongTLSFormatDoc},
		{"uppercase_tls_fp", uppercaseTLSFPDoc},
		{"tdx_cpu_evidence", tdxDoc},
		{"unknown_cpu_evidence", unknownCPUDoc},
		{"short_sev_report", shortReportDoc},
		{"unknown_top_level_field", unknownFieldDoc},
		{"challenge_issued_at_rejected", issuedAtDoc},
		{"broken_v3_with_v2_body_never_falls_back", brokenV3WithV2BodyDoc},
		{"duplicate_top_level_key", duplicateTopKeyDoc},
		{"duplicate_crypto_material_key", duplicateCryptoKeyDoc},
		{"non_canonical_base64", nonCanonicalBase64Doc},
		{"x25519_hpke_short_31_bytes", makeExtraKeyDoc("hpke", tinfoilKeyX25519HPKEV1Format, strings.Repeat("ab", 31))},
		{"x25519_hpke_long_33_bytes", makeExtraKeyDoc("hpke", tinfoilKeyX25519HPKEV1Format, strings.Repeat("ab", 33))},
		{"x25519_hpke_wrong_1216_bytes", makeExtraKeyDoc("hpke", tinfoilKeyX25519HPKEV1Format, strings.Repeat("ab", 1216))},
		{"hybrid_hpke_short_32_bytes", makeExtraKeyDoc("hpke-pq", tinfoilKeyMLKEM768X25519HPKEV1Format, strings.Repeat("cd", 32))},
		{"hybrid_hpke_short_1184_bytes", makeExtraKeyDoc("hpke-pq", tinfoilKeyMLKEM768X25519HPKEV1Format, strings.Repeat("cd", 1184))},
		{"hybrid_hpke_long_1217_bytes", makeExtraKeyDoc("hpke-pq", tinfoilKeyMLKEM768X25519HPKEV1Format, strings.Repeat("cd", 1217))},
		{"non_tls_spki_fp_short_8_bytes", makeExtraKeyDoc("tls-alt", tinfoilKeySPKIFPSHA256V1Format, strings.Repeat("aa", 8))},
		{"unknown_key_format_odd_length", makeExtraKeyDoc("other", "https://example.com/key/v9", "abc")},
		{"unknown_key_format_empty", makeExtraKeyDoc("other", "https://example.com/key/v9", "")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if gotFP, gotFmt, err := parseTinfoilAttestation(tc.doc, nonce); err == nil {
				t.Fatalf("parseTinfoilAttestation(%s) unexpectedly succeeded: fp=%q format=%q", tc.name, gotFP, gotFmt)
			}
		})
	}
}

func TestParseTinfoilAttestationRejectsV2AndNonV3(t *testing.T) {
	t.Parallel()

	nonce := bytes.Repeat([]byte{0x11}, tinfoilNonceSize)
	v2Doc := buildTestTinfoilV2Doc(t, testTinfoilFP)

	for _, bad := range [][]byte{
		v2Doc,
		[]byte(`{"format":"https://tinfoil.sh/predicate/tdx-guest/v2","body":"AAAA"}`),
		[]byte(`{"format":"https://tinfoil.sh/predicate/unknown/v9","body":"AAAA"}`),
		[]byte(`{"body":"AAAA"}`),
	} {
		if _, _, err := parseTinfoilAttestation(bad, nonce); err == nil {
			t.Fatalf("parseTinfoilAttestation(%s) unexpectedly succeeded", string(bad))
		}
	}
}

func TestResolveExpectedAttestationRequiresV3Policy(t *testing.T) {
	t.Parallel()

	v3Payload := validTestSidecarPayload()
	v3Payload.Policy = tinfoilReceiptVerificationPolicyV3

	v2Payload := validTestSidecarPayload()
	v2Payload.Policy = testTinfoilRetiredV2Policy

	unknownPolicyPayload := validTestSidecarPayload()
	unknownPolicyPayload.Policy = "tinfoil-unknown-v9"

	missingPolicyPayload := validTestSidecarPayload()
	missingPolicyPayload.Policy = ""

	if got, err := resolveExpectedAttestationFromResults(testTinfoilFP, tinfoilReceiptVerificationPolicyV3, nil, v3Payload, nil); err != nil || got.Policy != tinfoilReceiptVerificationPolicyV3 {
		t.Fatalf("v3 agree = (%+v, %v), want v3 policy", got, err)
	}
	if _, err := resolveExpectedAttestationFromResults(testTinfoilFP, testTinfoilRetiredV2Policy, nil, v2Payload, nil); err == nil {
		t.Fatal("retired v2 policy unexpectedly succeeded")
	}
	if _, err := resolveExpectedAttestationFromResults(testTinfoilFP, tinfoilReceiptVerificationPolicyV3, nil, v2Payload, nil); err == nil {
		t.Fatal("raw v3 vs sidecar v2 unexpectedly succeeded")
	}
	if _, err := resolveExpectedAttestationFromResults(testTinfoilFP, testTinfoilRetiredV2Policy, nil, v3Payload, nil); err == nil {
		t.Fatal("raw v2 vs sidecar v3 unexpectedly succeeded")
	}
	if _, err := resolveExpectedAttestationFromResults(testTinfoilFP, tinfoilReceiptVerificationPolicyV3, nil, unknownPolicyPayload, nil); err == nil {
		t.Fatal("unknown sidecar policy unexpectedly succeeded")
	}
	if _, err := resolveExpectedAttestationFromResults(testTinfoilFP, tinfoilReceiptVerificationPolicyV3, nil, missingPolicyPayload, nil); err == nil {
		t.Fatal("missing sidecar policy unexpectedly succeeded")
	}
}

func TestAttestedRoundTripperRecordsV3PolicyAndRejectsRetiredV2(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.December, 21, 19, 0, 0, 0, time.UTC)
	upstream := &recordingRoundTripper{resp: &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("ok")),
	}}
	rt := &attestedRoundTripper{
		transport:  upstream,
		expected:   testTinfoilFP,
		policy:     tinfoilReceiptVerificationPolicyV3,
		verifiedAt: now.Add(-time.Minute),
		expiresAt:  now.Add(time.Minute),
		codeDigest: "abcdef0123456789",
		resolve: func(context.Context) (*sidecarPayload, error) {
			t.Fatal("unexpected refresh")
			return nil, nil
		},
		check: func(context.Context) (*sidecarPayload, error) {
			p := validTestSidecarPayload()
			p.Policy = tinfoilReceiptVerificationPolicyV3
			p.VerifiedAt = now.Add(-time.Minute)
			p.ExpiresAt = now.Add(time.Minute)
			return p, nil
		},
		now: func() time.Time { return now },
	}
	ctx := WithUpstreamVerification(context.Background(), "", time.Time{}, time.Time{})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip() error = %v", err)
	}
	_ = resp.Body.Close()
	got, ok := FromContext(ctx)
	if !ok || got.Policy != tinfoilReceiptVerificationPolicyV3 {
		t.Fatalf("recorded policy = %q (ok=%v), want %q", got.Policy, ok, tinfoilReceiptVerificationPolicyV3)
	}

	// Retired v2 policy from sidecar must be rejected before sending upstream.
	retiredUpstream := &recordingRoundTripper{}
	rtRetired := &attestedRoundTripper{
		transport:  retiredUpstream,
		expected:   testTinfoilFP,
		policy:     tinfoilReceiptVerificationPolicyV3,
		verifiedAt: now.Add(-time.Minute),
		expiresAt:  now.Add(time.Minute),
		codeDigest: "abcdef0123456789",
		check: func(context.Context) (*sidecarPayload, error) {
			p := validTestSidecarPayload()
			p.Policy = testTinfoilRetiredV2Policy
			p.VerifiedAt = now.Add(-time.Minute)
			p.ExpiresAt = now.Add(time.Minute)
			return p, nil
		},
		now: func() time.Time { return now },
	}
	req2, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rtRetired.RoundTrip(req2); err == nil {
		t.Fatal("RoundTrip() unexpectedly accepted retired v2 policy")
	}
	if retiredUpstream.calls != 0 {
		t.Fatalf("upstream calls = %d, want 0", retiredUpstream.calls)
	}
}

func TestAttestedRoundTripperRejectsMissingPolicyWithoutDefaultingToV3(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.December, 21, 19, 0, 0, 0, time.UTC)
	upstream := &recordingRoundTripper{}
	rt := &attestedRoundTripper{
		transport:  upstream,
		expected:   testTinfoilFP,
		policy:     "",
		verifiedAt: now.Add(-time.Minute),
		expiresAt:  now.Add(time.Minute),
		codeDigest: "abcdef0123456789",
		resolve: func(context.Context) (*sidecarPayload, error) {
			p := validTestSidecarPayload()
			p.Policy = ""
			p.VerifiedAt = now
			p.ExpiresAt = now.Add(15 * time.Minute)
			return p, nil
		},
		check: func(context.Context) (*sidecarPayload, error) {
			p := validTestSidecarPayload()
			p.Policy = ""
			p.VerifiedAt = now.Add(-time.Minute)
			p.ExpiresAt = now.Add(time.Minute)
			return p, nil
		},
		now: func() time.Time { return now },
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("RoundTrip() unexpectedly succeeded with missing policy")
	}
	if upstream.calls != 0 {
		t.Fatalf("upstream calls = %d, want 0", upstream.calls)
	}
}

func TestValidateSidecarEvidenceCrossChecksMetadataAndDocument(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.December, 21, 19, 0, 0, 0, time.UTC)
	verifiedAt := now.Add(-time.Minute)
	expiresAt := now.Add(14 * time.Minute)
	docBytes, nonce := buildTestTinfoilV3Doc(t, testV3FixtureOpts{})
	otherFPDocBytes, _ := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		nonce: nonce,
		cryptoBytes: []byte(`{"format":"` + tinfoilCryptoMaterialV1Format + `","items":[{"id":"tls","format":"` +
			tinfoilKeySPKIFPSHA256V1Format + `","data":"` + strings.Repeat("ff", 32) + `"}]}`),
	})

	makeV3Evidence := func(override func(map[string]any)) json.RawMessage {
		t.Helper()
		m := map[string]any{
			"format":          tinfoilAttestationV3Format,
			"document":        base64.StdEncoding.EncodeToString(docBytes),
			"nonce":           hex.EncodeToString(nonce),
			"digest":          "abcdef0123456789",
			"tls_spki_sha256": testTinfoilFP,
			"verified_at":     verifiedAt.Format(time.RFC3339Nano),
		}
		if override != nil {
			override(m)
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	baseV3 := func(ev json.RawMessage) *sidecarPayload {
		return &sidecarPayload{
			Policy:          tinfoilReceiptVerificationPolicyV3,
			Evidence:        ev,
			FP:              testTinfoilFP,
			CodeDigest:      "abcdef0123456789",
			CodeFingerprint: "code-fp",
			EnclaveFP:       "enclave-fp",
			VerifiedAt:      verifiedAt,
			ExpiresAt:       expiresAt,
		}
	}

	// Valid V3 evidence, empty evidence, and JSON null evidence must pass.
	goodV3Ev := makeV3Evidence(nil)
	if err := validateSidecarPayload(baseV3(goodV3Ev), now); err != nil {
		t.Fatalf("valid V3 evidence rejected: %v", err)
	}
	if s, err := verifiedEvidenceString(baseV3(goodV3Ev)); err != nil || s != string(goodV3Ev) {
		t.Fatalf("verifiedEvidenceString(good) = (%q, %v), want exact bytes", s, err)
	}
	if s, err := verifiedEvidenceString(baseV3(nil)); err != nil || s != "" {
		t.Fatalf("verifiedEvidenceString(nil) = (%q, %v), want empty", s, err)
	}
	if s, err := verifiedEvidenceString(baseV3(json.RawMessage("null"))); err != nil || s != "" {
		t.Fatalf("verifiedEvidenceString(null) = (%q, %v), want empty", s, err)
	}

	// Retired V2 policy and evidence must be rejected by the gateway.
	v2Doc := buildTestTinfoilV2Doc(t, testTinfoilFP)
	retiredV2Ev, err := json.Marshal(map[string]any{
		"report":          json.RawMessage(v2Doc),
		"release":         json.RawMessage(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`),
		"digest":          "abcdef0123456789",
		"tls_spki_sha256": testTinfoilFP,
	})
	if err != nil {
		t.Fatal(err)
	}
	v2Payload := baseV3(retiredV2Ev)
	v2Payload.Policy = testTinfoilRetiredV2Policy
	if err := validateSidecarPayload(v2Payload, now); err == nil {
		t.Fatal("retired V2 policy payload unexpectedly accepted")
	}

	// Mismatched or malformed V3 staple evidence must be rejected.
	badV3Cases := []struct {
		name string
		ev   json.RawMessage
	}{
		{"mismatched_tls_fp", makeV3Evidence(func(m map[string]any) { m["tls_spki_sha256"] = strings.Repeat("ff", 32) })},
		{"mismatched_digest", makeV3Evidence(func(m map[string]any) { m["digest"] = "different-digest" })},
		{"mismatched_verified_at", makeV3Evidence(func(m map[string]any) { m["verified_at"] = verifiedAt.Add(time.Second).Format(time.RFC3339Nano) })},
		{"missing_verified_at", makeV3Evidence(func(m map[string]any) { delete(m, "verified_at") })},
		{"wrong_format", makeV3Evidence(func(m map[string]any) { m["format"] = testTinfoilAttestationV2Format })},
		{"wrong_nonce", makeV3Evidence(func(m map[string]any) { m["nonce"] = strings.Repeat("00", tinfoilNonceSize) })},
		{"document_commits_different_tls_fp", makeV3Evidence(func(m map[string]any) { m["document"] = base64.StdEncoding.EncodeToString(otherFPDocBytes) })},
		{"unknown_key", makeV3Evidence(func(m map[string]any) { m["extra"] = "unexpected" })},
		{"duplicate_key", json.RawMessage(`{"format":"` + tinfoilAttestationV3Format + `","format":"` + tinfoilAttestationV3Format + `"}`)},
		{"malformed_json", json.RawMessage(`{bad json`)},
	}
	for _, tc := range badV3Cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateSidecarPayload(baseV3(tc.ev), now); err == nil {
				t.Fatalf("%s: expected rejection", tc.name)
			}
			// RoundTrip must also refuse mismatched evidence before sending upstream or recording proof.
			upstream := &recordingRoundTripper{}
			rt := &attestedRoundTripper{
				transport:  upstream,
				expected:   testTinfoilFP,
				policy:     tinfoilReceiptVerificationPolicyV3,
				verifiedAt: verifiedAt,
				expiresAt:  expiresAt,
				codeDigest: "abcdef0123456789",
				evidence:   string(tc.ev),
				check: func(context.Context) (*sidecarPayload, error) {
					return baseV3(nil), nil
				},
				now: func() time.Time { return now },
			}
			ctx := WithStapleRequest(WithUpstreamVerification(context.Background(), "", time.Time{}, time.Time{}))
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := rt.RoundTrip(req); err == nil {
				t.Fatalf("%s: RoundTrip() unexpectedly succeeded with mismatched evidence", tc.name)
			}
			if upstream.calls != 0 {
				t.Fatalf("%s: upstream calls = %d, want 0", tc.name, upstream.calls)
			}
			if _, ok := FromContext(ctx); ok {
				t.Fatalf("%s: mismatched evidence must not be recorded into receipt context", tc.name)
			}
		})
	}

	// Valid V3 evidence must be recorded into receipt context when stapling is requested.
	upstream := &recordingRoundTripper{resp: &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("ok")),
	}}
	rt := &attestedRoundTripper{
		transport:  upstream,
		expected:   testTinfoilFP,
		policy:     tinfoilReceiptVerificationPolicyV3,
		verifiedAt: verifiedAt,
		expiresAt:  expiresAt,
		codeDigest: "abcdef0123456789",
		evidence:   string(goodV3Ev),
		check: func(context.Context) (*sidecarPayload, error) {
			return baseV3(nil), nil
		},
		now: func() time.Time { return now },
	}
	ctx := WithStapleRequest(WithUpstreamVerification(context.Background(), "", time.Time{}, time.Time{}))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip(good V3 evidence) error = %v", err)
	}
	_ = resp.Body.Close()
	recorded, ok := FromContext(ctx)
	if !ok || recorded.Evidence != string(goodV3Ev) || recorded.Policy != tinfoilReceiptVerificationPolicyV3 {
		t.Fatalf("recorded proof = %+v (ok=%v), want exact V3 evidence", recorded, ok)
	}
}

type testAtomicClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testAtomicClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testAtomicClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestAttestedRoundTripperEnforcesFreshnessAtSendBoundary(t *testing.T) {
	t.Parallel()

	baseNow := time.Now().UTC().Truncate(time.Second)
	waitPeers := func(t *testing.T, peers *sync.WaitGroup, timeout time.Duration) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			peers.Wait()
			close(done)
		}()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
			t.Fatalf("timed out after %v waiting for net.Pipe peer goroutines to exit", timeout)
		}
	}

	t.Run("cached_proof_expires_during_sidecar_check_triggers_refresh", func(t *testing.T) {
		clock := &testAtomicClock{now: baseNow}
		upstream := &recordingRoundTripper{resp: &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("ok")),
		}}
		refreshCalls := 0
		rt := &attestedRoundTripper{
			transport:  upstream,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: baseNow.Add(-10 * time.Minute),
			expiresAt:  baseNow.Add(time.Second),
			codeDigest: "abcdef0123456789",
			check: func(context.Context) (*sidecarPayload, error) {
				// Cached proof expires during the sidecar check while the sidecar
				// returns a newer proof with identical FP, digest, and policy.
				clock.Advance(2 * time.Second)
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: clock.Now().Add(-time.Second),
					ExpiresAt:  clock.Now().Add(15 * time.Minute),
				}, nil
			},
			resolve: func(context.Context) (*sidecarPayload, error) {
				refreshCalls++
				return nil, errors.New("dual-source refresh unavailable")
			},
			now: clock.Now,
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("prompt"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rt.RoundTrip(req); err == nil {
			t.Fatal("RoundTrip() succeeded after cached proof expired during sidecar check")
		}
		if refreshCalls != 1 {
			t.Fatalf("refresh calls = %d, want 1", refreshCalls)
		}
		if upstream.calls != 0 {
			t.Fatalf("upstream calls = %d, want 0", upstream.calls)
		}
	})

	t.Run("future_verified_at_rejected_before_send", func(t *testing.T) {
		clock := &testAtomicClock{now: baseNow}
		upstream := &recordingRoundTripper{}
		rt := &attestedRoundTripper{
			transport:  upstream,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: baseNow.Add(time.Minute),
			expiresAt:  baseNow.Add(15 * time.Minute),
			codeDigest: "abcdef0123456789",
			resolve: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: baseNow.Add(time.Minute),
					ExpiresAt:  baseNow.Add(15 * time.Minute),
				}, nil
			},
			now: clock.Now,
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rt.RoundTrip(req); err == nil {
			t.Fatal("RoundTrip() accepted future VerifiedAt")
		}
		if upstream.calls != 0 {
			t.Fatalf("upstream calls = %d, want 0", upstream.calls)
		}
	})

	t.Run("lapsed_during_tls_dial_aborts_before_http_write", func(t *testing.T) {
		clock := &testAtomicClock{now: baseNow}
		var sends atomic.Int32
		var peerWG sync.WaitGroup
		tr := &http.Transport{
			ForceAttemptHTTP2: false,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				client, server := net.Pipe()
				peerWG.Add(1)
				go func() {
					defer peerWG.Done()
					defer server.Close()
					if req, err := http.ReadRequest(bufio.NewReader(server)); err == nil {
						sends.Add(1)
						_ = req.Body.Close()
						_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					}
				}()
				// Simulate TLS handshake taking longer than the remaining freshness window.
				clock.Advance(2 * time.Minute)
				return client, nil
			},
		}
		peersWaited := false
		defer func() {
			tr.CloseIdleConnections()
			if !peersWaited {
				waitPeers(t, &peerWG, 2*time.Minute)
			}
		}()

		rt := &attestedRoundTripper{
			transport:  tr,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: baseNow.Add(-time.Minute),
			expiresAt:  baseNow.Add(time.Minute),
			codeDigest: "abcdef0123456789",
			check: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: baseNow.Add(-time.Minute),
					ExpiresAt:  baseNow.Add(time.Minute),
				}, nil
			},
			now: clock.Now,
		}
		ctx := WithUpstreamVerification(context.Background(), "", time.Time{}, time.Time{})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("secret prompt"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		tr.CloseIdleConnections()
		peersWaited = true
		waitPeers(t, &peerWG, 2*time.Minute)
		if !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("RoundTrip() err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		if sends.Load() != 0 {
			t.Fatalf("server received %d HTTP requests, want 0", sends.Load())
		}
		if _, ok := FromContext(ctx); ok {
			t.Fatal("expired aborted request must not record proof into receipt context")
		}
	})

	t.Run("lapsed_on_reused_idle_connection_aborts_before_http_write", func(t *testing.T) {
		clock := &testAtomicClock{now: baseNow}
		var dials, sends atomic.Int32
		var peerWG sync.WaitGroup
		tr := &http.Transport{
			ForceAttemptHTTP2: false,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				client, server := net.Pipe()
				peerWG.Add(1)
				go func() {
					defer peerWG.Done()
					defer server.Close()
					reader := bufio.NewReader(server)
					for {
						req, err := http.ReadRequest(reader)
						if err != nil {
							return
						}
						sends.Add(1)
						_, _ = io.Copy(io.Discard, req.Body)
						_ = req.Body.Close()
						_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
					}
				}()
				return client, nil
			},
		}
		peersWaited := false
		defer func() {
			tr.CloseIdleConnections()
			if !peersWaited {
				waitPeers(t, &peerWG, 2*time.Minute)
			}
		}()

		rt := &attestedRoundTripper{
			transport:  tr,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: baseNow.Add(-time.Minute),
			expiresAt:  baseNow.Add(time.Minute),
			codeDigest: "abcdef0123456789",
			check: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: baseNow.Add(-time.Minute),
					ExpiresAt:  baseNow.Add(time.Minute),
				}, nil
			},
			now: clock.Now,
		}

		// Request 1 establishes and returns a healthy keep-alive connection to the idle pool.
		req1, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("first"))
		if err != nil {
			t.Fatal(err)
		}
		resp1, err := rt.RoundTrip(req1)
		if err != nil {
			t.Fatalf("request 1 error = %v", err)
		}
		_, _ = io.Copy(io.Discard, resp1.Body)
		_ = resp1.Body.Close()
		if dials.Load() != 1 || sends.Load() != 1 {
			t.Fatalf("after req1: dials=%d sends=%d, want 1,1", dials.Load(), sends.Load())
		}

		// Request 2 reuses the idle connection; freshness lapses right as the connection is acquired.
		var sawReused atomic.Bool
		ctx2 := httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) {
				sawReused.Store(info.Reused)
				clock.Advance(2 * time.Minute)
			},
		})
		req2, err := http.NewRequestWithContext(ctx2, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("second"))
		if err != nil {
			t.Fatal(err)
		}
		resp2, err := rt.RoundTrip(req2)
		if resp2 != nil && resp2.Body != nil {
			_ = resp2.Body.Close()
		}
		tr.CloseIdleConnections()
		peersWaited = true
		waitPeers(t, &peerWG, 2*time.Minute)
		if !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("request 2 err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		if !sawReused.Load() {
			t.Fatal("request 2 did not exercise reused idle connection")
		}
		if dials.Load() != 1 || sends.Load() != 1 {
			t.Fatalf("after req2: dials=%d sends=%d, want 1,1 (no bytes sent on expired reused conn)", dials.Load(), sends.Load())
		}
	})

	t.Run("lapsed_on_cert_rotation_retry_aborts_before_http_write", func(t *testing.T) {
		clock := &testAtomicClock{now: baseNow}
		var sends atomic.Int32
		var peerWG sync.WaitGroup
		var retryTransport *http.Transport
		peersWaited := false
		defer func() {
			if retryTransport != nil {
				retryTransport.CloseIdleConnections()
			}
			if !peersWaited {
				waitPeers(t, &peerWG, 2*time.Minute)
			}
		}()

		rt := &attestedRoundTripper{
			transport:  &recordingRoundTripper{err: errCertFingerprintMismatch},
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: baseNow.Add(-time.Minute),
			expiresAt:  baseNow.Add(time.Minute),
			codeDigest: "abcdef0123456789",
			check: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: baseNow.Add(-time.Minute),
					ExpiresAt:  baseNow.Add(time.Minute),
				}, nil
			},
			resolve: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         strings.Repeat("ab", 32),
					CodeDigest: "abcdef0123456789",
					VerifiedAt: clock.Now(),
					ExpiresAt:  clock.Now().Add(time.Minute),
				}, nil
			},
			buildTransport: func(string, bool) http.RoundTripper {
				retryTransport = &http.Transport{
					ForceAttemptHTTP2: false,
					DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
						client, server := net.Pipe()
						peerWG.Add(1)
						go func() {
							defer peerWG.Done()
							defer server.Close()
							if req, err := http.ReadRequest(bufio.NewReader(server)); err == nil {
								sends.Add(1)
								_ = req.Body.Close()
								_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
							}
						}()
						// Freshness lapses while dialing the retry connection.
						clock.Advance(2 * time.Minute)
						return client, nil
					},
				}
				return retryTransport
			},
			now: clock.Now,
		}

		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("secret"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if retryTransport != nil {
			retryTransport.CloseIdleConnections()
		}
		peersWaited = true
		waitPeers(t, &peerWG, 2*time.Minute)
		if !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("retry RoundTrip() err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		if sends.Load() != 0 {
			t.Fatalf("retry server received %d HTTP requests, want 0", sends.Load())
		}
	})

	t.Run("lapsed_on_internal_transport_retry_aborts_before_http_write", func(t *testing.T) {
		clock := &testAtomicClock{now: baseNow}
		var dials, sends atomic.Int32
		var peerWG sync.WaitGroup
		tr := &http.Transport{
			ForceAttemptHTTP2: false,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				d := dials.Add(1)
				client, server := net.Pipe()
				if d == 2 {
					// Internal retry dial completes after the proof has expired.
					clock.Advance(2 * time.Minute)
				}
				peerWG.Add(1)
				go func() {
					defer peerWG.Done()
					defer server.Close()
					reader := bufio.NewReader(server)
					for {
						req, err := http.ReadRequest(reader)
						if err != nil {
							return
						}
						n := sends.Add(1)
						_ = req.Body.Close()
						if d == 1 && n == 2 {
							// Drop the reused idle conn to trigger http.Transport's internal retry.
							return
						}
						_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
					}
				}()
				return client, nil
			},
		}
		peersWaited := false
		defer func() {
			tr.CloseIdleConnections()
			if !peersWaited {
				waitPeers(t, &peerWG, 2*time.Minute)
			}
		}()

		rt := &attestedRoundTripper{
			transport:  tr,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: baseNow.Add(-time.Minute),
			expiresAt:  baseNow.Add(time.Minute),
			codeDigest: "abcdef0123456789",
			check: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: baseNow.Add(-time.Minute),
					ExpiresAt:  baseNow.Add(time.Minute),
				}, nil
			},
			now: clock.Now,
		}

		// Prime idle pool with an idempotent GET.
		req1, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://inference.tinfoil.sh/v1/models", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp1, err := rt.RoundTrip(req1)
		if err != nil {
			t.Fatalf("req1 err = %v", err)
		}
		_ = resp1.Body.Close()

		// Second GET hits EOF on reused conn 1, triggers internal retry dial 2 which lapses freshness.
		req2, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://inference.tinfoil.sh/v1/models", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp2, err := rt.RoundTrip(req2)
		if resp2 != nil && resp2.Body != nil {
			_ = resp2.Body.Close()
		}
		tr.CloseIdleConnections()
		peersWaited = true
		waitPeers(t, &peerWG, 2*time.Minute)
		if !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("req2 err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		if dials.Load() != 2 || sends.Load() != 2 {
			t.Fatalf("dials=%d sends=%d, want 2 dials and no 3rd HTTP write on expired retry", dials.Load(), sends.Load())
		}
	})

	t.Run("lapsed_during_final_sendcheck_permission_check_aborts_before_http_write", func(t *testing.T) {
		clock := &testAtomicClock{now: baseNow}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		peerDeadline, _ := ctx.Deadline()

		client, server := net.Pipe()
		var peerWG sync.WaitGroup
		var peerClaimed atomic.Bool
		var dials, permChecks atomic.Int32
		var bytesReceived atomic.Int64
		peerWG.Add(1)
		go func() {
			defer peerWG.Done()
			defer server.Close()
			_ = server.SetReadDeadline(peerDeadline)
			buf := make([]byte, 1024)
			for {
				n, err := server.Read(buf)
				if n > 0 {
					bytesReceived.Add(int64(n))
				}
				if err != nil {
					return
				}
			}
		}()
		defer func() {
			_ = client.Close()
			peerWG.Wait()
		}()
		tr := &http.Transport{
			ForceAttemptHTTP2: false,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				dials.Add(1)
				if !peerClaimed.CompareAndSwap(false, true) {
					return nil, errors.New("unexpected extra dial")
				}
				return client, nil
			},
		}
		defer tr.CloseIdleConnections()

		rt := &attestedRoundTripper{
			transport:  tr,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: baseNow.Add(-time.Minute),
			expiresAt:  baseNow.Add(time.Minute),
			codeDigest: "abcdef0123456789",
			check: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: baseNow.Add(-time.Minute),
					ExpiresAt:  baseNow.Add(time.Minute),
				}, nil
			},
			now: clock.Now,
		}

		ctx = WithUpstreamVerification(ctx, "", time.Time{}, time.Time{})
		ctx = sendcheck.With(ctx, func() error {
			// Call 1 is sendcheck.Transport's pre-dial check; call 2 is the
			// final GotConn permission check after connection acquisition and
			// TLS-state inspection. Advance the clock past expiry there and
			// return nil (permission granted).
			if permChecks.Add(1) == 2 {
				clock.Advance(2 * time.Minute)
			}
			return nil
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("secret prompt"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if peerClaimed.CompareAndSwap(false, true) {
			_ = client.Close()
		}
		peerWG.Wait()
		if !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("RoundTrip() err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		if permChecks.Load() != 2 {
			t.Fatalf("permission checks = %d, want 2 (pre-dial + final GotConn check)", permChecks.Load())
		}
		if dials.Load() != 1 {
			t.Fatalf("dials = %d, want 1", dials.Load())
		}
		if bytesReceived.Load() != 0 {
			t.Fatalf("server received %d bytes after expiry during final permission check, want 0", bytesReceived.Load())
		}
		if _, ok := FromContext(ctx); ok {
			t.Fatal("aborted expired request must not record proof into receipt context")
		}
	})

	t.Run("write_deadline_enforced_through_outbound_write_boundary", onTestClock(func(t *testing.T) {
		verifiedAt := time.Now().Add(-time.Minute)
		expiresAt := time.Now().Add(150 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		peerDeadline, _ := ctx.Deadline()

		client, server := net.Pipe()
		var peerWG sync.WaitGroup
		var peerClaimed atomic.Bool
		var bytesReceived atomic.Int64
		var deadlineMu sync.Mutex
		var recordedDeadline time.Time
		peerWG.Add(1)
		go func() {
			defer peerWG.Done()
			defer server.Close()
			_ = server.SetReadDeadline(peerDeadline)
			// Delay peer read past proof expiry so the outbound write
			// cannot complete before expiresAt; the conn write deadline
			// must abort the write before any bytes transfer.
			if wait := time.Until(expiresAt.Add(30 * time.Millisecond)); wait > 0 {
				time.Sleep(wait)
			}
			buf := make([]byte, 1024)
			for {
				n, err := server.Read(buf)
				if n > 0 {
					bytesReceived.Add(int64(n))
				}
				if err != nil {
					return
				}
			}
		}()
		defer func() {
			_ = client.Close()
			peerWG.Wait()
		}()
		tr := &http.Transport{
			ForceAttemptHTTP2: false,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				if !peerClaimed.CompareAndSwap(false, true) {
					return nil, errors.New("unexpected extra dial")
				}
				return &deadlineRecordingConn{
					Conn: client,
					onWriteDeadline: func(dl time.Time) {
						deadlineMu.Lock()
						recordedDeadline = dl
						deadlineMu.Unlock()
					},
				}, nil
			},
		}
		defer tr.CloseIdleConnections()

		rt := &attestedRoundTripper{
			transport:  tr,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: verifiedAt,
			expiresAt:  expiresAt,
			codeDigest: "abcdef0123456789",
			check: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: verifiedAt,
					ExpiresAt:  expiresAt,
				}, nil
			},
			now: time.Now,
		}

		ctx = WithUpstreamVerification(ctx, "", time.Time{}, time.Time{})
		ctx = sendcheck.With(ctx, func() error { return nil })
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("secret prompt"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if peerClaimed.CompareAndSwap(false, true) {
			_ = client.Close()
		}
		peerWG.Wait()
		if !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("RoundTrip() err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		deadlineMu.Lock()
		dl := recordedDeadline
		deadlineMu.Unlock()
		if !dl.Equal(expiresAt) {
			t.Fatalf("recorded write deadline = %v, want exact proof expiry %v", dl, expiresAt)
		}
		if bytesReceived.Load() != 0 {
			t.Fatalf("server received %d bytes past write deadline, want 0", bytesReceived.Load())
		}
		if _, ok := FromContext(ctx); ok {
			t.Fatal("write-deadline aborted request must not record proof into receipt context")
		}
	}))

	t.Run("write_deadline_not_extended_by_clock_pause_on_production_path", onTestClock(func(t *testing.T) {
		verifiedAt := time.Now().Add(-time.Minute)
		expiresAt := time.Now().Add(150 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		peerDeadline, _ := ctx.Deadline()

		client, server := net.Pipe()
		var peerWG sync.WaitGroup
		var peerClaimed atomic.Bool
		var bytesReceived atomic.Int64
		var deadlineMu sync.Mutex
		var recordedDeadlines []time.Time
		peerWG.Add(1)
		go func() {
			defer peerWG.Done()
			defer server.Close()
			_ = server.SetReadDeadline(peerDeadline)
			// Peer starts reading right after expiresAt; if a pause after
			// r.now() extended the write deadline past expiresAt, bytes
			// would slip through under an expired proof.
			if wait := time.Until(expiresAt.Add(15 * time.Millisecond)); wait > 0 {
				time.Sleep(wait)
			}
			buf := make([]byte, 1024)
			for {
				n, err := server.Read(buf)
				if n > 0 {
					bytesReceived.Add(int64(n))
				}
				if err != nil {
					return
				}
			}
		}()
		defer func() {
			_ = client.Close()
			peerWG.Wait()
		}()
		tr := &http.Transport{
			ForceAttemptHTTP2: false,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				if !peerClaimed.CompareAndSwap(false, true) {
					return nil, errors.New("unexpected extra dial")
				}
				return &deadlineRecordingConn{
					Conn: client,
					onWriteDeadline: func(dl time.Time) {
						deadlineMu.Lock()
						recordedDeadlines = append(recordedDeadlines, dl)
						deadlineMu.Unlock()
					},
				}, nil
			},
		}
		defer tr.CloseIdleConnections()

		var clockCalls atomic.Int32
		rt := &attestedRoundTripper{
			transport:  tr,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: verifiedAt,
			expiresAt:  expiresAt,
			codeDigest: "abcdef0123456789",
			check: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: verifiedAt,
					ExpiresAt:  expiresAt,
				}, nil
			},
			now: func() time.Time {
				now := time.Now()
				// Simulate a scheduling pause after the clock read inside GotConn/sendcheck.
				if clockCalls.Add(1) >= 4 {
					time.Sleep(35 * time.Millisecond)
				}
				return now
			},
		}

		ctx = WithUpstreamVerification(ctx, "", time.Time{}, time.Time{})
		ctx = sendcheck.With(ctx, func() error { return nil })
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", strings.NewReader("secret prompt"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if peerClaimed.CompareAndSwap(false, true) {
			_ = client.Close()
		}
		peerWG.Wait()
		if !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("RoundTrip() err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		deadlineMu.Lock()
		dls := append([]time.Time(nil), recordedDeadlines...)
		deadlineMu.Unlock()
		if len(dls) == 0 {
			t.Fatal("expected at least one write deadline to be recorded")
		}
		for i, dl := range dls {
			if !dl.Equal(expiresAt) {
				t.Fatalf("write deadline[%d] = %v, want exact proof expiry %v", i, dl, expiresAt)
			}
		}
		if bytesReceived.Load() != 0 {
			t.Fatalf("server received %d bytes past proof expiry, want 0", bytesReceived.Load())
		}
		if _, ok := FromContext(ctx); ok {
			t.Fatal("write-deadline aborted request must not record proof into receipt context")
		}
	}))

	t.Run("write_deadline_blocks_body_write_past_expiry", onTestClock(func(t *testing.T) {
		verifiedAt := time.Now().Add(-time.Minute)
		expiresAt := time.Now().Add(150 * time.Millisecond)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		peerDeadline, _ := ctx.Deadline()

		client, server := net.Pipe()
		var peerWG sync.WaitGroup
		var peerClaimed atomic.Bool
		var recvMu sync.Mutex
		var received bytes.Buffer
		peerWG.Add(1)
		go func() {
			defer peerWG.Done()
			defer server.Close()
			_ = server.SetReadDeadline(peerDeadline)
			buf := make([]byte, 1024)
			for {
				n, err := server.Read(buf)
				if n > 0 {
					recvMu.Lock()
					received.Write(buf[:n])
					recvMu.Unlock()
				}
				if err != nil {
					return
				}
			}
		}()
		defer func() {
			_ = client.Close()
			peerWG.Wait()
		}()
		tr := &http.Transport{
			ForceAttemptHTTP2: false,
			DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
				if !peerClaimed.CompareAndSwap(false, true) {
					return nil, errors.New("unexpected extra dial")
				}
				return client, nil
			},
		}
		defer tr.CloseIdleConnections()

		rt := &attestedRoundTripper{
			transport:  tr,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: verifiedAt,
			expiresAt:  expiresAt,
			codeDigest: "abcdef0123456789",
			check: func(context.Context) (*sidecarPayload, error) {
				return &sidecarPayload{
					Policy:     tinfoilReceiptVerificationPolicyV3,
					FP:         testTinfoilFP,
					CodeDigest: "abcdef0123456789",
					VerifiedAt: verifiedAt,
					ExpiresAt:  expiresAt,
				}, nil
			},
			now: time.Now,
		}

		ctx = WithUpstreamVerification(ctx, "", time.Time{}, time.Time{})
		ctx = sendcheck.With(ctx, func() error { return nil })
		body := &delayedExpiryBody{waitUntil: expiresAt.Add(30 * time.Millisecond), payload: []byte("secret-payload")}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", body)
		if err != nil {
			t.Fatal(err)
		}
		req.ContentLength = int64(len(body.payload))
		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if peerClaimed.CompareAndSwap(false, true) {
			_ = client.Close()
		}
		peerWG.Wait()
		if !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("RoundTrip() err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		recvMu.Lock()
		got := received.String()
		recvMu.Unlock()
		if strings.Contains(got, "secret-payload") {
			t.Fatalf("server received body payload past proof expiry: %q", got)
		}
		if _, ok := FromContext(ctx); ok {
			t.Fatal("write-deadline aborted request must not record proof into receipt context")
		}
	}))
}

type deadlineRecordingConn struct {
	net.Conn
	onWriteDeadline func(time.Time)
}

func (c *deadlineRecordingConn) SetWriteDeadline(t time.Time) error {
	if c.onWriteDeadline != nil {
		c.onWriteDeadline(t)
	}
	return c.Conn.SetWriteDeadline(t)
}

type delayedExpiryBody struct {
	waitUntil time.Time
	payload   []byte
	read      bool
}

func (b *delayedExpiryBody) Read(p []byte) (int, error) {
	if b.read {
		return 0, io.EOF
	}
	if wait := time.Until(b.waitUntil); wait > 0 {
		time.Sleep(wait)
	}
	b.read = true
	return copy(p, b.payload), io.EOF
}

func (b *delayedExpiryBody) Close() error { return nil }

type closeTrackingBody struct {
	io.Reader
	closes atomic.Int32
}

func (b *closeTrackingBody) Read(p []byte) (int, error) {
	if b.closes.Load() > 0 {
		return 0, errors.New("read on closed request body")
	}
	return b.Reader.Read(p)
}

func (b *closeTrackingBody) Close() error {
	b.closes.Add(1)
	return nil
}

func TestAttestedRoundTripperClosesRequestBodyOnPreSendFailures(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	validPayload := &sidecarPayload{
		Policy:     tinfoilReceiptVerificationPolicyV3,
		FP:         testTinfoilFP,
		CodeDigest: "abcdef0123456789",
		VerifiedAt: now.Add(-time.Minute),
		ExpiresAt:  now.Add(10 * time.Minute),
	}

	newReq := func(t *testing.T) (*http.Request, *closeTrackingBody) {
		t.Helper()
		body := &closeTrackingBody{Reader: strings.NewReader("secret prompt")}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", body)
		if err != nil {
			t.Fatal(err)
		}
		return req, body
	}

	t.Run("ensure_fresh_failure", func(t *testing.T) {
		upstream := &recordingRoundTripper{}
		rt := &attestedRoundTripper{
			transport:  upstream,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: validPayload.VerifiedAt,
			expiresAt:  validPayload.ExpiresAt,
			codeDigest: validPayload.CodeDigest,
			check: func(context.Context) (*sidecarPayload, error) {
				return nil, errors.New("sidecar unavailable")
			},
			now: func() time.Time { return now },
		}
		req, body := newReq(t)
		if _, err := rt.RoundTrip(req); err == nil {
			t.Fatal("RoundTrip() unexpectedly succeeded")
		}
		if body.closes.Load() != 1 {
			t.Fatalf("req.Body.Close() count = %d, want 1", body.closes.Load())
		}
		if upstream.calls != 0 {
			t.Fatalf("upstream calls = %d, want 0", upstream.calls)
		}
	})

	t.Run("nil_transport", func(t *testing.T) {
		rt := &attestedRoundTripper{
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: validPayload.VerifiedAt,
			expiresAt:  validPayload.ExpiresAt,
			codeDigest: validPayload.CodeDigest,
			check:      func(context.Context) (*sidecarPayload, error) { return validPayload, nil },
			now:        func() time.Time { return now },
		}
		req, body := newReq(t)
		if _, err := rt.RoundTrip(req); err == nil {
			t.Fatal("RoundTrip() unexpectedly succeeded with nil transport")
		}
		if body.closes.Load() != 1 {
			t.Fatalf("req.Body.Close() count = %d, want 1", body.closes.Load())
		}
	})

	t.Run("invalid_evidence", func(t *testing.T) {
		upstream := &recordingRoundTripper{}
		rt := &attestedRoundTripper{
			transport:  upstream,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: validPayload.VerifiedAt,
			expiresAt:  validPayload.ExpiresAt,
			codeDigest: validPayload.CodeDigest,
			evidence:   "{bad json",
			check:      func(context.Context) (*sidecarPayload, error) { return validPayload, nil },
			now:        func() time.Time { return now },
		}
		req, body := newReq(t)
		if _, err := rt.RoundTrip(req); err == nil {
			t.Fatal("RoundTrip() unexpectedly succeeded with invalid evidence")
		}
		if body.closes.Load() != 1 {
			t.Fatalf("req.Body.Close() count = %d, want 1", body.closes.Load())
		}
		if upstream.calls != 0 {
			t.Fatalf("upstream calls = %d, want 0", upstream.calls)
		}
	})

	t.Run("unsupported_policy_in_send_with_proof", func(t *testing.T) {
		upstream := &recordingRoundTripper{}
		rt := &attestedRoundTripper{now: func() time.Time { return now }}
		req, body := newReq(t)
		snap := tinfoilProofSnapshot{
			transport:  upstream,
			expected:   testTinfoilFP,
			policy:     testTinfoilRetiredV2Policy,
			verifiedAt: validPayload.VerifiedAt,
			expiresAt:  validPayload.ExpiresAt,
			codeDigest: validPayload.CodeDigest,
		}
		if _, err := rt.sendWithProof(req, snap); !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("sendWithProof() err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		if body.closes.Load() != 1 {
			t.Fatalf("req.Body.Close() count = %d, want 1", body.closes.Load())
		}
		if upstream.calls != 0 {
			t.Fatalf("upstream calls = %d, want 0", upstream.calls)
		}
	})

	t.Run("expired_proof_in_send_with_proof", func(t *testing.T) {
		upstream := &recordingRoundTripper{}
		rt := &attestedRoundTripper{now: func() time.Time { return now }}
		req, body := newReq(t)
		snap := tinfoilProofSnapshot{
			transport:  upstream,
			expected:   testTinfoilFP,
			policy:     tinfoilReceiptVerificationPolicyV3,
			verifiedAt: now.Add(-10 * time.Minute),
			expiresAt:  now.Add(-time.Second),
			codeDigest: validPayload.CodeDigest,
		}
		if _, err := rt.sendWithProof(req, snap); !errors.Is(err, errTinfoilAttestationRequired) {
			t.Fatalf("sendWithProof() err = %v, want %v", err, errTinfoilAttestationRequired)
		}
		if body.closes.Load() != 1 {
			t.Fatalf("req.Body.Close() count = %d, want 1", body.closes.Load())
		}
		if upstream.calls != 0 {
			t.Fatalf("upstream calls = %d, want 0", upstream.calls)
		}
	})
}

type tinfoilRoundTripFunc func(*http.Request) (*http.Response, error)

func (f tinfoilRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAttestedRoundTripperCertRotationBodyHandling(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC().Truncate(time.Second)
	initialPayload := &sidecarPayload{
		Policy:     tinfoilReceiptVerificationPolicyV3,
		FP:         testTinfoilFP,
		CodeDigest: "abcdef0123456789",
		VerifiedAt: now.Add(-time.Minute),
		ExpiresAt:  now.Add(10 * time.Minute),
	}
	rotatedPayload := &sidecarPayload{
		Policy:     tinfoilReceiptVerificationPolicyV3,
		FP:         strings.Repeat("ab", 32),
		CodeDigest: "abcdef0123456789",
		VerifiedAt: now,
		ExpiresAt:  now.Add(15 * time.Minute),
	}

	t.Run("replayable_body_recreated_and_no_double_close", func(t *testing.T) {
		firstBody := &closeTrackingBody{Reader: strings.NewReader("secret prompt")}
		var retryBodies []*closeTrackingBody
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", firstBody)
		if err != nil {
			t.Fatal(err)
		}
		req.GetBody = func() (io.ReadCloser, error) {
			b := &closeTrackingBody{Reader: strings.NewReader("secret prompt")}
			retryBodies = append(retryBodies, b)
			return b, nil
		}

		firstTransport := &recordingRoundTripper{err: errCertFingerprintMismatch}
		var refreshCalls, retryCalls int
		var retrySeenBody io.ReadCloser
		var retryPayload []byte
		rt := &attestedRoundTripper{
			transport:  firstTransport,
			expected:   initialPayload.FP,
			policy:     initialPayload.Policy,
			verifiedAt: initialPayload.VerifiedAt,
			expiresAt:  initialPayload.ExpiresAt,
			codeDigest: initialPayload.CodeDigest,
			check:      func(context.Context) (*sidecarPayload, error) { return initialPayload, nil },
			resolve: func(context.Context) (*sidecarPayload, error) {
				refreshCalls++
				return rotatedPayload, nil
			},
			buildTransport: func(string, bool) http.RoundTripper {
				return tinfoilRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					retryCalls++
					retrySeenBody = r.Body
					var readErr error
					if r.Body != nil {
						retryPayload, readErr = io.ReadAll(r.Body)
						_ = r.Body.Close()
					}
					if readErr != nil {
						return nil, readErr
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader("ok")),
					}, nil
				})
			},
			now: func() time.Time { return now },
		}

		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip() error = %v", err)
		}
		_ = resp.Body.Close()

		if firstTransport.calls != 1 || refreshCalls != 1 || retryCalls != 1 {
			t.Fatalf("calls: first=%d refresh=%d retry=%d, want 1,1,1", firstTransport.calls, refreshCalls, retryCalls)
		}
		if len(retryBodies) != 1 {
			t.Fatalf("GetBody calls = %d, want 1", len(retryBodies))
		}
		if firstBody.closes.Load() != 1 {
			t.Fatalf("first body close count = %d, want 1 (no double close)", firstBody.closes.Load())
		}
		if retryBodies[0].closes.Load() != 1 {
			t.Fatalf("retry body close count = %d, want 1", retryBodies[0].closes.Load())
		}
		if retrySeenBody != retryBodies[0] || retrySeenBody == firstBody {
			t.Fatal("retry transport did not receive fresh recreated body")
		}
		if string(retryPayload) != "secret prompt" {
			t.Fatalf("retry payload = %q, want %q", string(retryPayload), "secret prompt")
		}
		if req.Body != firstBody {
			t.Fatal("RoundTrip mutated caller request Body")
		}
	})

	t.Run("replayable_body_no_double_close_when_retry_fails_pre_send", func(t *testing.T) {
		firstBody := &closeTrackingBody{Reader: strings.NewReader("secret prompt")}
		var retryBodies []*closeTrackingBody
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", firstBody)
		if err != nil {
			t.Fatal(err)
		}
		req.GetBody = func() (io.ReadCloser, error) {
			b := &closeTrackingBody{Reader: strings.NewReader("secret prompt")}
			retryBodies = append(retryBodies, b)
			return b, nil
		}

		firstTransport := &recordingRoundTripper{err: errCertFingerprintMismatch}
		rt := &attestedRoundTripper{
			transport:  firstTransport,
			expected:   initialPayload.FP,
			policy:     initialPayload.Policy,
			verifiedAt: initialPayload.VerifiedAt,
			expiresAt:  initialPayload.ExpiresAt,
			codeDigest: initialPayload.CodeDigest,
			check:      func(context.Context) (*sidecarPayload, error) { return initialPayload, nil },
			resolve:    func(context.Context) (*sidecarPayload, error) { return rotatedPayload, nil },
			buildTransport: func(string, bool) http.RoundTripper {
				return nil
			},
			now: func() time.Time { return now },
		}

		if _, err := rt.RoundTrip(req); err == nil {
			t.Fatal("RoundTrip() unexpectedly succeeded when retry transport is nil")
		}
		if len(retryBodies) != 1 {
			t.Fatalf("GetBody calls = %d, want 1", len(retryBodies))
		}
		if firstBody.closes.Load() != 1 {
			t.Fatalf("first body close count = %d, want 1 (no double close)", firstBody.closes.Load())
		}
		if retryBodies[0].closes.Load() != 1 {
			t.Fatalf("retry body close count = %d, want 1", retryBodies[0].closes.Load())
		}
	})

	t.Run("non_replayable_body_refused_without_retry", func(t *testing.T) {
		firstBody := &closeTrackingBody{Reader: strings.NewReader("secret prompt")}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", firstBody)
		if err != nil {
			t.Fatal(err)
		}
		if req.GetBody != nil {
			t.Fatal("expected req.GetBody == nil for non-replayable body")
		}

		firstTransport := &recordingRoundTripper{err: errCertFingerprintMismatch}
		var refreshCalls, buildCalls, retryCalls int
		rt := &attestedRoundTripper{
			transport:  firstTransport,
			expected:   initialPayload.FP,
			policy:     initialPayload.Policy,
			verifiedAt: initialPayload.VerifiedAt,
			expiresAt:  initialPayload.ExpiresAt,
			codeDigest: initialPayload.CodeDigest,
			check:      func(context.Context) (*sidecarPayload, error) { return initialPayload, nil },
			resolve: func(context.Context) (*sidecarPayload, error) {
				refreshCalls++
				return rotatedPayload, nil
			},
			buildTransport: func(string, bool) http.RoundTripper {
				buildCalls++
				return tinfoilRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					retryCalls++
					if r.Body != nil {
						_ = r.Body.Close()
					}
					return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
				})
			},
			now: func() time.Time { return now },
		}

		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, errCertFingerprintMismatch) {
			t.Fatalf("RoundTrip() err = %v, want wrapped %v", err, errCertFingerprintMismatch)
		}
		if firstTransport.calls != 1 {
			t.Fatalf("first transport calls = %d, want 1", firstTransport.calls)
		}
		if refreshCalls != 0 || buildCalls != 0 || retryCalls != 0 {
			t.Fatalf("expected fail-closed refusal without retry: refresh=%d build=%d retry=%d", refreshCalls, buildCalls, retryCalls)
		}
		if firstBody.closes.Load() != 1 {
			t.Fatalf("first body close count = %d, want 1 (no double close)", firstBody.closes.Load())
		}
	})

	t.Run("get_body_error_refused_without_retry", func(t *testing.T) {
		firstBody := &closeTrackingBody{Reader: strings.NewReader("secret prompt")}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://inference.tinfoil.sh/v1/chat/completions", firstBody)
		if err != nil {
			t.Fatal(err)
		}
		bodyErr := errors.New("body cannot be replayed")
		req.GetBody = func() (io.ReadCloser, error) {
			return nil, bodyErr
		}

		firstTransport := &recordingRoundTripper{err: errCertFingerprintMismatch}
		var retryCalls int
		rt := &attestedRoundTripper{
			transport:  firstTransport,
			expected:   initialPayload.FP,
			policy:     initialPayload.Policy,
			verifiedAt: initialPayload.VerifiedAt,
			expiresAt:  initialPayload.ExpiresAt,
			codeDigest: initialPayload.CodeDigest,
			check:      func(context.Context) (*sidecarPayload, error) { return initialPayload, nil },
			resolve:    func(context.Context) (*sidecarPayload, error) { return rotatedPayload, nil },
			buildTransport: func(string, bool) http.RoundTripper {
				return tinfoilRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					retryCalls++
					if r.Body != nil {
						_ = r.Body.Close()
					}
					return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
				})
			},
			now: func() time.Time { return now },
		}

		resp, err := rt.RoundTrip(req)
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, bodyErr) {
			t.Fatalf("RoundTrip() err = %v, want wrapped %v", err, bodyErr)
		}
		if firstTransport.calls != 1 || retryCalls != 0 {
			t.Fatalf("calls: first=%d retry=%d, want 1,0", firstTransport.calls, retryCalls)
		}
		if firstBody.closes.Load() != 1 {
			t.Fatalf("first body close count = %d, want 1 (no double close)", firstBody.closes.Load())
		}
	})

	t.Run("nil_and_no_body_retry_without_get_body", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body io.ReadCloser
		}{
			{"nil_body", nil},
			{"http_no_body", http.NoBody},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://inference.tinfoil.sh/v1/models", tc.body)
				if err != nil {
					t.Fatal(err)
				}
				firstTransport := &recordingRoundTripper{err: errCertFingerprintMismatch}
				var retryCalls int
				rt := &attestedRoundTripper{
					transport:  firstTransport,
					expected:   initialPayload.FP,
					policy:     initialPayload.Policy,
					verifiedAt: initialPayload.VerifiedAt,
					expiresAt:  initialPayload.ExpiresAt,
					codeDigest: initialPayload.CodeDigest,
					check:      func(context.Context) (*sidecarPayload, error) { return initialPayload, nil },
					resolve:    func(context.Context) (*sidecarPayload, error) { return rotatedPayload, nil },
					buildTransport: func(string, bool) http.RoundTripper {
						return tinfoilRoundTripFunc(func(r *http.Request) (*http.Response, error) {
							retryCalls++
							if r.Body != nil {
								_ = r.Body.Close()
							}
							return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
						})
					},
					now: func() time.Time { return now },
				}
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Fatalf("RoundTrip() error = %v", err)
				}
				_ = resp.Body.Close()
				if firstTransport.calls != 1 || retryCalls != 1 {
					t.Fatalf("calls: first=%d retry=%d, want 1,1", firstTransport.calls, retryCalls)
				}
			})
		}
	})
}

func TestParseTinfoilAttestationV3CollateralParity(t *testing.T) {
	t.Parallel()

	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	hex32 := strings.Repeat("ab", sha256.Size)
	shaRef := "sha256:" + hex32

	makeEntry := func(id, role, format string, subjects []string, data json.RawMessage) map[string]any {
		m := map[string]any{
			"id":     id,
			"role":   role,
			"format": format,
			"data":   data,
		}
		if subjects != nil {
			m["subjects"] = subjects
		}
		return m
	}

	// Real captured live V3 document parses cleanly with all its real collateral.
	t.Run("real_captured_v3_fixture_passes", func(t *testing.T) {
		docBytes, err := os.ReadFile(filepath.Join("..", "..", "sidecar", "testdata", "tinfoil-v3-2026-12-21", "attestation.json"))
		if err != nil {
			t.Fatalf("read captured V3 fixture: %v", err)
		}
		nonce, err := hex.DecodeString("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
		if err != nil {
			t.Fatal(err)
		}
		gotFP, gotFmt, err := parseTinfoilAttestation(docBytes, nonce)
		if err != nil {
			t.Fatalf("parseTinfoilAttestation(real fixture) error = %v", err)
		}
		if gotFmt != tinfoilAttestationV3Format {
			t.Fatalf("format = %q, want %q", gotFmt, tinfoilAttestationV3Format)
		}
		const wantFP = "16ed4361bb04c43d56084d0c9554578858cc3a88be2ba2554d37e9e4235cd3b1"
		if gotFP != wantFP {
			t.Fatalf("fp = %q, want %q", gotFP, wantFP)
		}
	})

	// Valid V2 collateral (both omitted and explicit FormatV2), including unknown
	// format and misroled known format (upstream checks shape only).
	t.Run("valid_v2_collateral_sets", func(t *testing.T) {
		entries := []any{
			makeEntry("cpu-endorsement", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDVCEKV1, []string{"cpu"}, json.RawMessage(`{"vcek_der_base64":"`+b64("vcek")+`","cert_chain_pem":"pem"}`)),
			makeEntry("cpu-vcek-empty", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDVCEKV1, []string{"cpu"}, json.RawMessage(`{"vcek_der_base64":"","cert_chain_pem":""}`)),
			makeEntry("cpu-crl", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDCRLV1, []string{"cpu"}, json.RawMessage(`{"crl_der_base64":"`+b64("crl")+`"}`)),
			makeEntry("pcs", tinfoilCollateralRoleEndorsement, tinfoilCollateralIntelPCSV1, []string{"cpu"}, json.RawMessage(`{"responses":[{"url":"https://pcs.example","headers":{"X-A":["1"]},"body_base64":"`+b64("body")+`"}]}`)),
			makeEntry("code", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreCodeV1, nil, json.RawMessage(`{"repo":"o/r","tag":"v1","digest":"ab","sigstore_bundle":{}}`)),
			makeEntry("platform", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstorePlatformV1, nil, json.RawMessage(`{"repo":"o/p","tag":"","digest":"cd","sigstore_bundle":{}}`)),
			makeEntry("code-freshness", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":{}}`)),
			makeEntry("container-1", tinfoilCollateralRoleReferenceValues, tinfoilCollateralContainerProvV1, nil, json.RawMessage(`{"digest":"`+hex32+`","sigstore_bundle":{}}`)),
			makeEntry("future-unknown", tinfoilCollateralRoleEndorsement, "https://tinfoil.sh/collateral/unknown/v9", nil, json.RawMessage(`{"anything":1}`)),
			makeEntry("misrole-vcek", tinfoilCollateralRoleReferenceValues, tinfoilCollateralAMDVCEKV1, nil, json.RawMessage(`{"unknown_ignored":1}`)),
		}
		for _, cf := range []string{"", tinfoilCollateralFormatV2} {
			doc, nonce := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
				collateralFormat: cf,
				collateral:       entries,
			})
			if gotFP, _, err := parseTinfoilAttestation(doc, nonce); err != nil || gotFP != testTinfoilFP {
				t.Fatalf("collateral_format=%q: parseTinfoilAttestation() = (%q, %v), want (%q, nil)", cf, gotFP, err, testTinfoilFP)
			}
		}
	})

	// Valid V3 collateral sets (config-endorsement/v1, config-endorsement/v2 with
	// optional empty config + canonical issuer cert, config/v1, igvm-runtime/v1,
	// artifact-freshness/v1, and platform sigstore ref).
	t.Run("valid_v3_collateral_sets", func(t *testing.T) {
		v3Sets := map[string][]any{
			"config_endorsement_v1_and_runtime": {
				makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV1, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","config_base64":"`+b64("cfg")+`","sigstore_bundle":{"mediaType":"test"}}`)),
				makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15.0-rc.1+build.01","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`)),
				makeEntry("platform", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstorePlatformV1, nil, json.RawMessage(`{"repo":"tinfoilsh/cvmimage","tag":"platform-v1.0.0","digest":"ab","sigstore_bundle":{}}`)),
				makeEntry(tinfoilCollateralFreshnessIDPlatform, tinfoilCollateralRoleReferenceValues, tinfoilCollateralArtifactFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":{}}`)),
				makeEntry(tinfoilCollateralFreshnessIDRuntime, tinfoilCollateralRoleReferenceValues, tinfoilCollateralArtifactFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":{}}`)),
			},
			"config_endorsement_v2_optional_bytes_and_issuer": {
				makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV2, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","sigstore_bundle":{"mediaType":"test"},"issuer_certificate_der":"`+b64("cert")+`"}`)),
			},
			"plain_config_v1": {
				makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigV1, nil, json.RawMessage(`{"config_base64":"`+b64("config")+`"}`)),
			},
		}
		for name, entries := range v3Sets {
			t.Run(name, func(t *testing.T) {
				doc, nonce := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
					collateralFormat: tinfoilCollateralFormatV3,
					collateral:       entries,
				})
				if gotFP, _, err := parseTinfoilAttestation(doc, nonce); err != nil || gotFP != testTinfoilFP {
					t.Fatalf("%s: parseTinfoilAttestation() = (%q, %v), want (%q, nil)", name, gotFP, err, testTinfoilFP)
				}
			})
		}
	})

	// Rejection fixtures matching upstream github.com/tinfoilsh/tinfoil-go@v0.18.3.
	legacyCode := makeEntry("code", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreCodeV1, nil, json.RawMessage(`{"digest":"ab","sigstore_bundle":{}}`))
	legacyFreshness := makeEntry("code-freshness", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":{}}`))
	validConfig := makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV1, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","config_base64":"`+b64("x")+`","sigstore_bundle":{}}`))
	validRuntime := makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15.0","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`))
	validArtifactFresh := makeEntry(tinfoilCollateralFreshnessIDRuntime, tinfoilCollateralRoleReferenceValues, tinfoilCollateralArtifactFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":{}}`))

	rejectCases := []struct {
		name             string
		collateralFormat string
		collateral       any
	}{
		// Unsupported or incompatible collateral_format.
		{"unsupported_collateral_format", "unknown", []any{}},
		{"unsupported_collateral_format_v9", "https://tinfoil.sh/predicate/attestation-collaterals/v9", []any{}},
		{"legacy_code_in_v3", tinfoilCollateralFormatV3, []any{legacyCode}},
		{"legacy_freshness_in_v3", tinfoilCollateralFormatV3, []any{legacyFreshness}},
		{"config_without_v3_format", "", []any{validConfig}},
		{"config_in_v2_format", tinfoilCollateralFormatV2, []any{validConfig}},
		{"runtime_in_v2_format", tinfoilCollateralFormatV2, []any{validRuntime}},
		{"artifact_freshness_in_v2_format", tinfoilCollateralFormatV2, []any{validArtifactFresh}},

		// Entry-list structural errors.
		{"collateral_entry_null", "", []any{nil}},
		{"collateral_entry_missing_id", "", []any{map[string]any{"role": tinfoilCollateralRoleEndorsement, "format": tinfoilCollateralAMDCRLV1, "data": json.RawMessage(`{}`)}}},
		{"collateral_entry_missing_format", "", []any{map[string]any{"id": "x", "role": tinfoilCollateralRoleEndorsement, "data": json.RawMessage(`{}`)}}},
		{"collateral_entry_duplicate_id", "", []any{
			makeEntry("dup", tinfoilCollateralRoleEndorsement, "https://tinfoil.sh/collateral/unknown/v9", nil, json.RawMessage(`{}`)),
			makeEntry("dup", tinfoilCollateralRoleEndorsement, "https://tinfoil.sh/collateral/unknown/v9", nil, json.RawMessage(`{}`)),
		}},
		{"collateral_entry_unknown_role", "", []any{makeEntry("x", "unknown", "https://tinfoil.sh/collateral/unknown/v9", nil, json.RawMessage(`{}`))}},
		{"collateral_entry_unknown_key", "", []any{map[string]any{"id": "x", "role": tinfoilCollateralRoleEndorsement, "format": "https://tinfoil.sh/collateral/unknown/v9", "data": json.RawMessage(`{}`), "extra": 1}}},
		{"collateral_entry_wrong_case_key", "", []any{map[string]any{"ID": "x", "role": tinfoilCollateralRoleEndorsement, "format": "https://tinfoil.sh/collateral/unknown/v9", "data": json.RawMessage(`{}`)}}},
		{"collateral_entry_missing_data", "", []any{map[string]any{"id": "x", "role": tinfoilCollateralRoleEndorsement, "format": "https://tinfoil.sh/collateral/unknown/v9"}}},
		{"collateral_entry_null_data", "", []any{makeEntry("x", tinfoilCollateralRoleEndorsement, "https://tinfoil.sh/collateral/unknown/v9", nil, json.RawMessage(`null`))}},
		{"collateral_entry_array_data", "", []any{makeEntry("x", tinfoilCollateralRoleEndorsement, "https://tinfoil.sh/collateral/unknown/v9", nil, json.RawMessage(`[]`))}},
		{"collateral_entry_string_data", "", []any{makeEntry("x", tinfoilCollateralRoleEndorsement, "https://tinfoil.sh/collateral/unknown/v9", nil, json.RawMessage(`"x"`))}},

		// Known hardware endorsement collateral validation.
		{"amd_vcek_unknown_member", "", []any{makeEntry("vcek", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDVCEKV1, []string{"gpu0"}, json.RawMessage(`{"unknown":1}`))}},
		{"amd_vcek_wrong_case_member", "", []any{makeEntry("vcek", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDVCEKV1, []string{"cpu"}, json.RawMessage(`{"VCEK_DER_BASE64":"`+b64("x")+`"}`))}},
		{"amd_vcek_noncanonical_base64", "", []any{makeEntry("vcek", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDVCEKV1, []string{"cpu"}, json.RawMessage(`{"vcek_der_base64":"`+b64("x")+`\n","cert_chain_pem":"pem"}`))}},
		{"amd_vcek_nonzero_pad_bits", "", []any{makeEntry("vcek", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDVCEKV1, []string{"cpu"}, json.RawMessage(`{"vcek_der_base64":"YR==","cert_chain_pem":"pem"}`))}},
		{"amd_crl_unknown_member", "", []any{makeEntry("crl", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDCRLV1, []string{"cpu"}, json.RawMessage(`{"unknown":1}`))}},
		{"amd_crl_noncanonical_base64", "", []any{makeEntry("crl", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDCRLV1, []string{"cpu"}, json.RawMessage(`{"crl_der_base64":"`+b64("x")+`\r\n"}`))}},
		{"amd_crl_invalid_base64", "", []any{makeEntry("crl", tinfoilCollateralRoleEndorsement, tinfoilCollateralAMDCRLV1, []string{"cpu"}, json.RawMessage(`{"crl_der_base64":"not base64!"}`))}},
		{"intel_pcs_unknown_member", "", []any{makeEntry("pcs", tinfoilCollateralRoleEndorsement, tinfoilCollateralIntelPCSV1, []string{"cpu"}, json.RawMessage(`{"unknown":1}`))}},
		{"intel_pcs_response_unknown_member", "", []any{makeEntry("pcs", tinfoilCollateralRoleEndorsement, tinfoilCollateralIntelPCSV1, []string{"cpu"}, json.RawMessage(`{"responses":[{"url":"https://pcs.example","body_base64":"`+b64("x")+`","extra":1}]}`))}},
		{"intel_pcs_noncanonical_body_base64", "", []any{makeEntry("pcs", tinfoilCollateralRoleEndorsement, tinfoilCollateralIntelPCSV1, []string{"cpu"}, json.RawMessage(`{"responses":[{"url":"https://pcs.example","body_base64":"`+b64("body")+`\n"}]}`))}},

		// Sigstore / freshness / container provenance collateral validation.
		{"sigstore_code_unknown_member", "", []any{makeEntry("code", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreCodeV1, nil, json.RawMessage(`{"digest":"ab","sigstore_bundle":{},"unknown":1}`))}},
		{"sigstore_code_missing_digest", "", []any{makeEntry("code", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreCodeV1, nil, json.RawMessage(`{"repo":"o/r","sigstore_bundle":{}}`))}},
		{"sigstore_code_missing_bundle", "", []any{makeEntry("code", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreCodeV1, nil, json.RawMessage(`{"digest":"ab"}`))}},
		{"sigstore_code_null_bundle", "", []any{makeEntry("code", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreCodeV1, nil, json.RawMessage(`{"digest":"ab","sigstore_bundle":null}`))}},
		{"sigstore_platform_missing_digest", "", []any{makeEntry("platform", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstorePlatformV1, nil, json.RawMessage(`{"sigstore_bundle":{}}`))}},
		{"sigstore_freshness_missing_bundle", "", []any{makeEntry("code-freshness", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreFreshnessV1, nil, json.RawMessage(`{}`))}},
		{"sigstore_freshness_null_bundle", "", []any{makeEntry("code-freshness", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":null}`))}},
		{"sigstore_freshness_unknown_member", "", []any{makeEntry("code-freshness", tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":{},"extra":1}`))}},
		{"container_prov_uppercase_digest", "", []any{makeEntry("c1", tinfoilCollateralRoleReferenceValues, tinfoilCollateralContainerProvV1, nil, json.RawMessage(`{"digest":"`+strings.ToUpper(hex32)+`","sigstore_bundle":{}}`))}},
		{"container_prov_prefixed_digest", "", []any{makeEntry("c1", tinfoilCollateralRoleReferenceValues, tinfoilCollateralContainerProvV1, nil, json.RawMessage(`{"digest":"`+shaRef+`","sigstore_bundle":{}}`))}},
		{"container_prov_missing_bundle", "", []any{makeEntry("c1", tinfoilCollateralRoleReferenceValues, tinfoilCollateralContainerProvV1, nil, json.RawMessage(`{"digest":"`+hex32+`"}`))}},
		{"container_prov_unknown_member", "", []any{makeEntry("c1", tinfoilCollateralRoleReferenceValues, tinfoilCollateralContainerProvV1, nil, json.RawMessage(`{"digest":"`+hex32+`","sigstore_bundle":{},"repo":"o/r"}`))}},

		// Config collateral validation.
		{"config_wrong_role", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleEndorsement, tinfoilCollateralConfigEndorsementV1, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","config_base64":"`+b64("x")+`","sigstore_bundle":{}}`))}},
		{"config_wrong_id", tinfoilCollateralFormatV3, []any{makeEntry("other", tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV1, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","config_base64":"`+b64("x")+`","sigstore_bundle":{}}`))}},
		{"config_reserved_id_wrong_format", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreCodeV1, nil, json.RawMessage(`{"digest":"ab","sigstore_bundle":{}}`))}},
		{"config_bad_ref", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV1, nil, json.RawMessage(`{"endorsement_ref":"sha256:bad","config_base64":"`+b64("x")+`","sigstore_bundle":{}}`))}},
		{"config_missing_bundle", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV1, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","config_base64":"`+b64("x")+`","sigstore_bundle":null}`))}},
		{"config_v1_endorsement_empty_config", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV1, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","config_base64":"","sigstore_bundle":{}}`))}},
		{"config_v1_endorsement_noncanonical_config", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV1, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","config_base64":"\n`+b64("x")+`","sigstore_bundle":{}}`))}},
		{"config_v1_endorsement_with_issuer", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV1, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","config_base64":"`+b64("x")+`","sigstore_bundle":{},"issuer_certificate_der":"Yg=="}`))}},
		{"config_v2_endorsement_noncanonical_issuer", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigEndorsementV2, nil, json.RawMessage(`{"endorsement_ref":"`+shaRef+`","sigstore_bundle":{},"issuer_certificate_der":"YR=="}`))}},
		{"config_plain_with_bundle", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigV1, nil, json.RawMessage(`{"config_base64":"`+b64("x")+`","sigstore_bundle":{}}`))}},
		{"config_plain_empty_config", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralConfigID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralConfigV1, nil, json.RawMessage(`{"config_base64":""}`))}},

		// Runtime collateral validation.
		{"runtime_wrong_id", tinfoilCollateralFormatV3, []any{makeEntry("other-runtime", tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15.0","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`))}},
		{"runtime_wrong_role", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleEndorsement, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15.0","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`))}},
		{"runtime_wrong_repo", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"other/runtime","tag":"v0.15.0","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`))}},
		{"runtime_tag_missing_v", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"0.15.0","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`))}},
		{"runtime_tag_shorthand", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`))}},
		{"runtime_tag_bad_build_char", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15.0+mini/other","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`))}},
		{"runtime_tag_leading_zero_prerelease", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15.0-01","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`))}},
		{"runtime_uppercase_digest", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15.0","digest":"`+strings.ToUpper(hex32)+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":{}}`))}},
		{"runtime_noncanonical_manifest", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15.0","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`\n","sigstore_bundle":{}}`))}},
		{"runtime_non_object_bundle", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralRuntimeID, tinfoilCollateralRoleReferenceValues, tinfoilCollateralRuntimeV1, nil, json.RawMessage(`{"repo":"`+tinfoilCollateralRuntimeRepo+`","tag":"v0.15.0","digest":"`+hex32+`","manifest_base64":"`+b64("{}")+`","sigstore_bundle":[]}`))}},

		// Artifact freshness collateral validation.
		{"artifact_freshness_unknown_id", tinfoilCollateralFormatV3, []any{makeEntry("other", tinfoilCollateralRoleReferenceValues, tinfoilCollateralArtifactFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":{}}`))}},
		{"artifact_freshness_wrong_role", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralFreshnessIDPlatform, tinfoilCollateralRoleEndorsement, tinfoilCollateralArtifactFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":{}}`))}},
		{"artifact_freshness_missing_bundle", tinfoilCollateralFormatV3, []any{makeEntry(tinfoilCollateralFreshnessIDPlatform, tinfoilCollateralRoleReferenceValues, tinfoilCollateralArtifactFreshnessV1, nil, json.RawMessage(`{}`))}},
		{"runtime_freshness_with_legacy_format", tinfoilCollateralFormatV2, []any{makeEntry(tinfoilCollateralFreshnessIDRuntime, tinfoilCollateralRoleReferenceValues, tinfoilCollateralSigstoreFreshnessV1, nil, json.RawMessage(`{"sigstore_bundle":{}}`))}},
	}

	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			doc, nonce := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
				collateralFormat: tc.collateralFormat,
				collateral:       tc.collateral,
			})
			if gotFP, gotFmt, err := parseTinfoilAttestation(doc, nonce); err == nil {
				t.Fatalf("%s: parseTinfoilAttestation() unexpectedly succeeded: fp=%q format=%q", tc.name, gotFP, gotFmt)
			}
		})
	}
}

func TestParseTinfoilAttestationV3RejectsInvalidUTF8AndUnpairedSurrogates(t *testing.T) {
	t.Parallel()

	// Build a valid base document with an unknown collateral entry carrying a
	// placeholder string so we can splice raw JSON bytes directly into the
	// serialized document without json.Marshal escaping/sanitizing them.
	baseDoc, nonce := buildTestTinfoilV3Doc(t, testV3FixtureOpts{
		collateral: []any{
			map[string]any{
				"id":     "note",
				"role":   tinfoilCollateralRoleEndorsement,
				"format": "https://tinfoil.sh/collateral/unknown/v9",
				"data":   map[string]any{"msg": "PLACEHOLDER"},
			},
		},
	})
	spliceTop := func(rawJSONStringContent []byte) []byte {
		out := bytes.Replace(baseDoc, []byte("PLACEHOLDER"), rawJSONStringContent, 1)
		if bytes.Equal(out, baseDoc) {
			t.Fatal("failed to splice placeholder in top-level document")
		}
		return out
	}

	// Valid surrogate pair (\uD83D\uDE00) and escaped backslash before literal
	// uD800 (\\uD800) must be accepted just as in encoding/json/v2.
	for name, validContent := range map[string][]byte{
		"valid_surrogate_pair":       []byte(`\uD83D\uDE00`),
		"valid_surrogate_pair_lower": []byte(`\ud800\udc00`),
		"escaped_backslash_uD800":    []byte(`\\uD800`),
		"non_surrogate_bmp_bounds":   []byte(`\uD7FF\uE000`),
	} {
		t.Run("accept_"+name, func(t *testing.T) {
			if gotFP, _, err := parseTinfoilAttestation(spliceTop(validContent), nonce); err != nil || gotFP != testTinfoilFP {
				t.Fatalf("%s: parseTinfoilAttestation() = (%q, %v), want (%q, nil)", name, gotFP, err, testTinfoilFP)
			}
		})
	}

	badPayloads := map[string][]byte{
		"invalid_utf8_ff":                  {0xff},
		"invalid_utf8_truncated_sequence":  {0xc3, 0x28},
		"invalid_utf8_raw_surrogate":       {0xed, 0xa0, 0x80},
		"unpaired_high_surrogate_upper":    []byte(`\uD800`),
		"unpaired_high_surrogate_lower":    []byte(`\ud800`),
		"unpaired_high_surrogate_max":      []byte(`\uDBFF`),
		"unpaired_high_followed_by_ascii":  []byte(`\uD800\u0041`),
		"unpaired_high_followed_by_high":   []byte(`\uD800\uD800\uDC00`),
		"unpaired_low_surrogate_min":       []byte(`\uDC00`),
		"unpaired_low_surrogate_max":       []byte(`\uDFFF`),
		"reversed_surrogate_pair":          []byte(`\uDC00\uD800`),
		"escaped_backslash_then_surrogate": []byte(`\\\uD800`),
	}

	for name, bad := range badPayloads {
		t.Run("top_level_"+name, func(t *testing.T) {
			if _, _, err := parseTinfoilAttestation(spliceTop(bad), nonce); err == nil {
				t.Fatalf("top_level_%s: unexpectedly accepted", name)
			}
		})

		t.Run("device_evidence_"+name, func(t *testing.T) {
			devBytes := append([]byte(`{"format":"`+tinfoilDeviceEvidenceV1Format+`","items":[{"id":"gpu0","kind":"gpu","vendor":"nvidia","format":"v1","evidence":{"note":"`), bad...)
			devBytes = append(devBytes, []byte(`"}}]}`)...)
			doc, n := buildTestTinfoilV3Doc(t, testV3FixtureOpts{deviceBytes: devBytes})
			if _, _, err := parseTinfoilAttestation(doc, n); err == nil {
				t.Fatalf("device_evidence_%s: unexpectedly accepted", name)
			}
		})

		t.Run("crypto_material_"+name, func(t *testing.T) {
			// Put bad bytes inside an extra crypto_material item's id (valid schema,
			// invalid JSON encoding).
			cmBytes := append([]byte(`{"format":"`+tinfoilCryptoMaterialV1Format+`","items":[{"id":"tls","format":"`+tinfoilKeySPKIFPSHA256V1Format+`","data":"`+testTinfoilFP+`"},{"id":"k-`), bad...)
			cmBytes = append(cmBytes, []byte(`","format":"https://example.com/key/v9","data":"abcd"}]}`)...)
			doc, n := buildTestTinfoilV3Doc(t, testV3FixtureOpts{cryptoBytes: cmBytes})
			if _, _, err := parseTinfoilAttestation(doc, n); err == nil {
				t.Fatalf("crypto_material_%s: unexpectedly accepted", name)
			}
		})
	}

	// Unpaired surrogate inside a JSON object key (e.g., collateral data object key).
	t.Run("object_key_unpaired_surrogate", func(t *testing.T) {
		doc := bytes.Replace(baseDoc, []byte(`"msg"`), []byte(`"\uD800"`), 1)
		if bytes.Equal(doc, baseDoc) {
			t.Fatal("failed to splice object key")
		}
		if _, _, err := parseTinfoilAttestation(doc, nonce); err == nil {
			t.Fatal("object_key_unpaired_surrogate: unexpectedly accepted")
		}
	})

	// Sidecar evidence wrapper JSON must also reject invalid UTF-8 / unpaired surrogates.
	t.Run("sidecar_evidence_unpaired_surrogate", func(t *testing.T) {
		now := time.Now().UTC()
		docBytes, n := buildTestTinfoilV3Doc(t, testV3FixtureOpts{})
		rawEv := []byte(`{"format":"` + tinfoilAttestationV3Format +
			`","document":"` + base64.StdEncoding.EncodeToString(docBytes) +
			`","nonce":"` + hex.EncodeToString(n) +
			`","digest":"abc\uD800","tls_spki_sha256":"` + testTinfoilFP +
			`","verified_at":"` + now.Add(-time.Minute).Format(time.RFC3339Nano) + `"}`)
		p := &sidecarPayload{
			Policy:     tinfoilReceiptVerificationPolicyV3,
			Evidence:   rawEv,
			FP:         testTinfoilFP,
			CodeDigest: "abc\ufffd",
			VerifiedAt: now.Add(-time.Minute),
			ExpiresAt:  now.Add(10 * time.Minute),
		}
		if err := validateSidecarPayload(p, now); err == nil {
			t.Fatal("sidecar_evidence_unpaired_surrogate: unexpectedly accepted")
		}
	})
}
