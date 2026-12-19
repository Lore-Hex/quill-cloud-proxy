//go:build cloud_gcp

package attestation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// Computed independently (Python hashlib) for leaf "test DER", nonce 32x03,
// exporter 32x04: SHA512("WORKLOAD_ATTESTATION" || SHA512(
// "trustedrouter/gcp-tdx/session/v1" || 00 || SHA256(leaf) || nonce || exporter)).
const rawTDXVector = "df4c6c19c07451ea84771068049055468578b2523b87dacb09a7c9b9962b40d43eecb27c225e13f66717cca2aaa4dd85d7bd8aa4f5445366bf707de5614649e7"

func testTDQuote(version uint16, reportData []byte) []byte {
	quote := make([]byte, 48+6+584+64)
	quote[0], quote[4] = byte(version), 0x81
	at := 48 + 520
	if version == 5 {
		quote[48], at = 2, at+6
	}
	copy(quote[at:], reportData)
	return quote
}

func withV5BodyType(quote []byte, bodyType byte) []byte {
	out := append([]byte(nil), quote...)
	out[48] = bodyType
	return out
}

func launcherEvidenceJSON(quote []byte) string {
	b64 := base64.StdEncoding.EncodeToString
	return `{"label":"V09SS0xPQURfQVRURVNUQVRJT04=","challenge":"AA==","quote":{"tdxCcelQuote":{"ccelBootEventLog":"` +
		b64([]byte("ccel bytes")) + `","celLaunchEventLog":"` + b64([]byte("cel bytes")) + `","tdQuote":"` + b64(quote) + `"}}}`
}

// fakeTeeserver points the launcher client at a real HTTP server standing in
// for the launcher's Unix socket.
func fakeTeeserver(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	server := httptest.NewServer(handler)
	old := launcherHTTP
	launcherHTTP = &http.Client{
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
		}},
		CheckRedirect: old.CheckRedirect,
	}
	rawTDXUnsupportedUntil.Store(0)
	t.Cleanup(func() {
		server.Close()
		launcherHTTP = old
		rawTDXUnsupportedUntil.Store(0)
	})
}

func TestRawTDXReportDataVector(t *testing.T) {
	challenge := rawTDXChallenge([]byte("test DER"), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32))
	if len(challenge) != 129 {
		t.Fatalf("challenge is %d bytes", len(challenge))
	}
	if got := rawTDXReportData(challenge); hex.EncodeToString(got[:]) != rawTDXVector {
		t.Fatalf("REPORTDATA = %x", got)
	}
}

func TestRawTDXEvidence(t *testing.T) {
	leaf := []byte("test DER")
	nonce, exporter := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	bound, _ := hex.DecodeString(rawTDXVector)
	leafHash := sha256.Sum256(leaf)
	good := testTDQuote(4, bound)
	notTDX := testTDQuote(4, bound)
	notTDX[4] = 0
	for _, tc := range []struct {
		name, body  string
		code        int
		ok          bool
		unsupported bool
	}{
		{"flag on, quote v4", launcherEvidenceJSON(good), 200, true, false},
		{"flag on, quote v5", launcherEvidenceJSON(testTDQuote(5, bound)), 200, true, false},
		{"flag on, quote v5 TDX 1.5 body", launcherEvidenceJSON(withV5BodyType(testTDQuote(5, bound), 3)), 200, true, false},
		{"quote v5 unknown body type", launcherEvidenceJSON(withV5BodyType(testTDQuote(5, bound), 1)), 200, false, false},
		{"null vTPM quote", `{"quote":{"tpmQuote":null}}`, 200, false, false},
		{"flag off", "attestation evidence is disabled", 500, false, true},
		{"launcher without the endpoint", "404 page not found\n", 404, false, true},
		{"vTPM only", `{"quote":{"tpmQuote":{"quote":"AA=="}}}`, 200, false, true},
		{"launcher failure", "failed to attest: boom", 500, false, false},
		{"redirect", "", 302, false, false},
		{"token instead of evidence", "eyJhbGciOiJSUzI1NiJ9.e30.sig", 200, false, false}, // gitleaks:allow fake JWT ({"alg":"RS256"}.{}), not a credential
		{"empty", "", 200, false, false},
		{"no quote", `{"label":"AA=="}`, 200, false, false},
		{"other session", launcherEvidenceJSON(testTDQuote(4, make([]byte, 64))), 200, false, false},
		{"truncated quote", launcherEvidenceJSON(good[:600]), 200, false, false},
		{"unknown quote version", launcherEvidenceJSON(testTDQuote(6, bound)), 200, false, false},
		{"not a TDX quote", launcherEvidenceJSON(notTDX), 200, false, false},
		{"missing logs", `{"quote":{"tdxCcelQuote":{"tdQuote":"` + base64.StdEncoding.EncodeToString(good) + `"}}}`, 200, false, false},
		{"oversize", launcherEvidenceJSON(good) + strings.Repeat(" ", maxEvidenceBytes), 200, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeTeeserver(t, func(w http.ResponseWriter, r *http.Request) {
				var in struct {
					Challenge []byte `json:"challenge"`
				}
				body, _ := io.ReadAll(r.Body)
				if r.Method != "POST" || r.URL.Path != "/v1/evidence" || r.URL.RawQuery != "" ||
					json.Unmarshal(body, &in) != nil || !bytes.Equal(in.Challenge, rawTDXChallenge(leaf, nonce, exporter)) {
					t.Error("unexpected launcher request")
				}
				w.WriteHeader(tc.code)
				io.WriteString(w, tc.body)
			})
			out, err := GetRawTDX(t.Context(), leaf, nonce, exporter)
			if tc.ok != (err == nil) || tc.unsupported != errors.Is(err, ErrRawEvidenceUnsupported) {
				t.Fatalf("err=%v", err)
			}
			if !tc.ok {
				if out != nil || (!tc.unsupported && !errors.Is(err, ErrIssuerUnavailable)) {
					t.Fatalf("failure is not a plain refusal: %v", err)
				}
				return
			}
			var got RawTDXEvidence
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatal(err)
			}
			quote := good
			if strings.HasSuffix(tc.name, "v5") {
				quote = testTDQuote(5, bound)
			} else if strings.HasSuffix(tc.name, "TDX 1.5 body") {
				quote = withV5BodyType(testTDQuote(5, bound), 3)
			}
			if got.Format != "intel-tdx-v1" || !bytes.Equal(got.TDQuote, quote) ||
				string(got.CCELBootEventLog) != "ccel bytes" || string(got.CELLaunchEventLog) != "cel bytes" {
				t.Fatal("evidence was not passed through unmodified")
			}
			want := RawTDXReportData{
				Derivation: rawTDXDerivation, LauncherLabel: "WORKLOAD_ATTESTATION", SessionLabel: "trustedrouter/gcp-tdx/session/v1",
				LeafSHA256: hex.EncodeToString(leafHash[:]), Nonce: hex.EncodeToString(nonce), TLSExporter: hex.EncodeToString(exporter),
			}
			if got.ReportData != want {
				t.Fatalf("report_data = %+v", got.ReportData)
			}
		})
	}
}

func TestRawTDXRefusesBadBindingsBeforeTheLauncher(t *testing.T) {
	fakeTeeserver(t, func(http.ResponseWriter, *http.Request) { t.Error("launcher was asked") })
	nonce, exporter := bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	for _, in := range [][3][]byte{
		{nil, nonce, exporter}, {[]byte("leaf"), nonce[:31], exporter}, {[]byte("leaf"), append(nonce, 0), exporter},
		{[]byte("leaf"), nil, exporter}, {[]byte("leaf"), nonce, nil}, {[]byte("leaf"), exporter, exporter},
	} {
		if _, err := GetRawTDX(t.Context(), in[0], in[1], in[2]); err == nil {
			t.Fatal("accepted invalid bindings")
		}
	}
}

func TestRawTDXUnsupportedIsRememberedAndSharesTheLauncherQueue(t *testing.T) {
	var calls atomic.Int32
	fakeTeeserver(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "attestation evidence is disabled", 500)
	})
	leaf, nonce, exporter := []byte("leaf"), bytes.Repeat([]byte{3}, 32), bytes.Repeat([]byte{4}, 32)
	for range 3 {
		if _, err := GetRawTDX(t.Context(), leaf, nonce, exporter); !errors.Is(err, ErrRawEvidenceUnsupported) {
			t.Fatalf("flag off: %v", err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("launcher asked %d times for a known answer", calls.Load())
	}
	// A full launcher queue refuses evidence exactly as it refuses a token.
	rawTDXUnsupportedUntil.Store(0)
	for range cap(launcherTokens.admitted) {
		launcherTokens.admitted <- struct{}{}
	}
	defer func() {
		for range cap(launcherTokens.admitted) {
			<-launcherTokens.admitted
		}
	}()
	if _, err := GetRawTDX(t.Context(), leaf, nonce, exporter); !errors.Is(err, ErrIssuerUnavailable) || errors.Is(err, ErrRawEvidenceUnsupported) {
		t.Fatalf("full queue: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatal("launcher asked past a full queue")
	}
}
