package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/tinfoilsh/tinfoil-go/verifier/sigstore"
)

// The Rapid gateway runs the production KMS policy; only its domain and
// release channel differ from production's.
func newPhalaTestCase(t *testing.T) (*phalaVerifier, *phalaVerificationRequest) {
	t.Helper()
	client := phalaSigstoreClient(t)
	verifier := newPhalaVerifier(func() *sigstore.Client { return client })
	verifier.domains = map[string]bool{"rapid.api.redpill.ai": true}
	verifier.releaseTagPrefix = phalaRapidTagPrefix
	verifier.now = func() time.Time { return time.Unix(1_797_362_500, 0) }
	// Intel collateral is checked by tdx_verify_test.go, not here.
	verifier.verifyQuote = func(encoded string) (*tdxpb.TDQuoteBody, error) {
		raw, err := hex.DecodeString(encoded)
		if err != nil {
			return nil, err
		}
		return verifyTDXQuote(raw, func([]byte) error { return nil })
	}
	verifier.fetchBundles = func(context.Context, string) ([]json.RawMessage, error) {
		return phalaReleaseBundles(t), nil
	}
	return verifier, &phalaVerificationRequest{
		Domain:         "rapid.api.redpill.ai",
		Nonce:          strings.TrimSpace(string(readPhalaFixture(t, "nonce.txt"))),
		TLSFingerprint: strings.TrimSpace(string(readPhalaFixture(t, "tls_spki_sha256.txt"))),
		Attestation:    readPhalaFixture(t, "attestation.json"),
		Sessions:       readPhalaFixture(t, "sessions.json"),
	}
}

func TestPhalaVerifiesTheGatewayAndAdmitsPhalaMachines(t *testing.T) {
	verifier, request := newPhalaTestCase(t)
	verified, err := verifier.verify(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	// The list also holds Tinfoil, Privatemode and 0G sessions.
	if strings.Join(verified.SessionIDs, ",") != "982bce710f320a0a8cdbcc3a1c44490f57dca83b25c552551a99855f1db4d592" {
		t.Fatalf("admitted %v", verified.SessionIDs)
	}
}

func TestPhalaRefusals(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*phalaVerifier, *phalaVerificationRequest)
		want   string
	}{
		{"production domain", func(v *phalaVerifier, _ *phalaVerificationRequest) {
			v.domains = newPhalaVerifier(nil).domains
		}, "not pinned"},
		{"production release channel", func(v *phalaVerifier, _ *phalaVerificationRequest) {
			v.releaseTagPrefix = phalaStableTagPrefix
		}, "Phala gateway release"},
		{"replayed report", func(_ *phalaVerifier, r *phalaVerificationRequest) {
			r.Nonce = strings.Repeat("ab", 32)
		}, "does not bind the workload keyset and nonce"},
		{"other TLS key", func(_ *phalaVerifier, r *phalaVerificationRequest) {
			r.TLSFingerprint = strings.Repeat("cd", 32)
		}, "live TLS key"},
		{"other KMS", func(v *phalaVerifier, _ *phalaVerificationRequest) {
			v.kmsRoot = "00"
		}, "KMS outside the accepted policy"},
		{"boot measurement", func(v *phalaVerifier, _ *phalaVerificationRequest) {
			parse := v.verifyQuote
			v.verifyQuote = func(encoded string) (*tdxpb.TDQuoteBody, error) {
				body, err := parse(encoded)
				if err == nil {
					body.Rtmrs[1] = make([]byte, 48)
				}
				return body, err
			}
		}, "boot measurement 2"},
		{"machine keys from another KMS", func(_ *phalaVerifier, r *phalaVerificationRequest) {
			r.Sessions = bytes.ReplaceAll(r.Sessions, []byte(phalaFastEthereumKMSRoot), []byte("00"))
		}, "no Phala machine session"},
	} {
		t.Run(test.name, func(t *testing.T) {
			verifier, request := newPhalaTestCase(t)
			test.mutate(verifier, request)
			if _, err := verifier.verify(context.Background(), request); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v, want %q", err, test.want)
			}
		})
	}
}
