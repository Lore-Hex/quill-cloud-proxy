package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestChutesWorkloadVerification(t *testing.T) {
	for _, release := range []string{"1.6.0", "1.6.1", "1.6.2"} {
		// The older releases retire at the turn of the year. These must not.
		for _, now := range []time.Time{
			time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC),
			time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
		} {
			t.Run(release+" on "+now.Format(time.DateOnly), func(t *testing.T) {
				testChutesWorkloadVerification(t, release, now)
			})
		}
	}
}

func testChutesWorkloadVerification(t *testing.T, release string, now time.Time) {
	nonce := strings.Repeat("ab", 32)
	pub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 1184))
	deviceNonce := sha256.Sum256([]byte(nonce + pub))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := testCertificate(t, &key.PublicKey, key, now)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certHash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	mrtd := bytes.Repeat([]byte{1}, 48)
	rtmrs := [][]byte{bytes.Repeat([]byte{2}, 48), bytes.Repeat([]byte{3}, 48), bytes.Repeat([]byte{4}, 48), bytes.Repeat([]byte{5}, 48)}
	// Independent vectors for the exact signed strings below, with one
	// switch and with the literal empty array on a switchless host.
	const withSwitch = "1a11762e47163f23d669046fc2df53216978356ad5ec4c047dcdebb4154e76a4"
	const withoutSwitch = "4f965bf31629f88f9c5fac0afa62b27385759d57e35e02b7867140a2348b570a"
	for _, tc := range []struct{ name, want string }{
		{"valid", ""}, {"switchless", ""}, {"legacy binding", "binding mismatch"},
		{"missing workload", "inconsistent"}, {"wrong config", "discovered instance"},
		{"wrong chute", "discovered instance"}, {"wrong image", "discovered instance"},
		{"missing version", "discovered instance"}, {"bad image digest", "invalid Chutes workload image"},
		{"changed GPU whitespace", "binding mismatch"}, {"changed switch whitespace", "binding mismatch"},
		{"wrong allocation", "allocation"}, {"missing switch", "pinned host"},
		{"null switches", "pinned host"}, {"legacy VM", "legacy Chutes VM"},
		{"different wrapper", "inconsistent"}, {"switch signature", "signature-verified"},
		{"switch model", "switch hardware"}, {"switch nonce", "nonce mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := newNRASTestServer(t, now, hex.EncodeToString(deviceNonce[:]), true)
			defer server.server.Close()
			server.mutateDetached = func(claims map[string]any) {
				if claims["hwmodel"] != "LS_10" {
					return
				}
				switch tc.name {
				case "switch signature":
					delete(claims, "x-nvidia-switch-attestation-report-signature-verified")
				case "switch model":
					claims["hwmodel"] = "NVIDIA H200"
				case "switch nonce":
					claims["eat_nonce"] = "wrong"
				}
			}
			req, m := makeChutesVerificationRequest(t, now, nonce, pub, mrtd, rtmrs, false)
			m.Version = release
			switchCount := 1
			m.SwitchCount = &switchCount
			req.ConfigID, req.Version, req.GPUCount, req.ImageDigest = "config-1", "v1", 1, "sha256:"+strings.Repeat("11", 32)
			signed := signedChutesEvidence{Nonce: nonce}
			e := &signed.Evidence
			e.Workload = &chutesWorkload{ChuteID: req.ChuteID, ConfigID: req.ConfigID, ImageDigest: req.ImageDigest}
			e.GPUEvidence = `[{"certificate":"gpu-cert","evidence":"gpu-evidence","arch":"HOPPER"}]`
			e.SwitchEvidence = `[{"certificate":"switch-cert","evidence":"switch-evidence"}]`
			binding := withSwitch
			switch tc.name {
			case "switchless":
				switchCount, e.SwitchEvidence, binding = 0, "[]", withoutSwitch
			case "legacy binding":
				binding = hex.EncodeToString(deviceNonce[:])
			case "missing workload":
				e.Workload = nil
			case "wrong config":
				req.ConfigID = "other"
			case "wrong chute":
				req.ChuteID = "other"
			case "wrong image":
				req.ImageDigest = "sha256:" + strings.Repeat("22", 32)
			case "missing version":
				req.Version = ""
			case "bad image digest":
				req.ImageDigest = "sha256:bad"
				e.Workload.ImageDigest = req.ImageDigest
			case "changed GPU whitespace":
				e.GPUEvidence += " "
			case "changed switch whitespace":
				e.SwitchEvidence += " "
			case "wrong allocation":
				req.GPUCount = 2
			case "missing switch":
				e.SwitchEvidence = "[]"
			case "null switches":
				switchCount, e.SwitchEvidence = 0, "null"
			case "legacy VM":
				m.Version = "1.5.0"
			}
			hash, err := hex.DecodeString(binding)
			if err != nil {
				t.Fatal(err)
			}
			e.Quote = base64.StdEncoding.EncodeToString(makeTestQuote(t, mrtd, rtmrs, append(hash, certHash[:]...), false))
			raw, err := json.Marshal(signed)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(raw)
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			outer := chutesEvidence{Certificate: base64.StdEncoding.EncodeToString(der), Signature: base64.StdEncoding.EncodeToString(sig),
				AttestedBody: base64.StdEncoding.EncodeToString(raw), Workload: e.Workload, GPURaw: e.GPUEvidence, SwitchRaw: e.SwitchEvidence}
			if tc.name == "different wrapper" {
				outer.GPURaw = "[]"
			}
			req.Evidence, err = json.Marshal(outer)
			if err != nil {
				t.Fatal(err)
			}
			v := &chutesVerifier{measurements: []chutesMeasurement{*m}, now: func() time.Time { return now }, nras: server.verifier(), verifyTDX: func([]byte) error { return nil }}
			result, err := v.verify(context.Background(), req)
			if (tc.want == "" && err != nil) || (tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want))) {
				t.Fatalf("got %v; want %q", err, tc.want)
			}
			if tc.want == "" && !result.ExpiresAt.Equal(now.Add(2*time.Minute)) {
				t.Fatalf("proof expires at %v, want the full two minutes from %v", result.ExpiresAt, now)
			}
		})
	}
}

func TestChutesLegacyRetirement(t *testing.T) {
	end := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	now := end.Add(-time.Second)
	nonce := strings.Repeat("ab", 32)
	pub := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 1184))
	n := sha256.Sum256([]byte(nonce + pub))
	server := newNRASTestServer(t, now, hex.EncodeToString(n[:]), true)
	defer server.server.Close()
	req, m := makeChutesVerificationRequest(t, now, nonce, pub, bytes.Repeat([]byte{1}, 48), [][]byte{make([]byte, 48), make([]byte, 48), make([]byte, 48), make([]byte, 48)}, false)
	v := &chutesVerifier{measurements: []chutesMeasurement{*m}, now: func() time.Time { return now }, nras: server.verifier(), verifyTDX: func([]byte) error { return nil }}
	result, err := v.verify(t.Context(), req)
	if err != nil || !result.ExpiresAt.Equal(end) {
		t.Fatalf("legacy expiry: %+v %v", result, err)
	}
	now = end
	if _, err = v.verify(t.Context(), req); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("legacy verification after retirement: %v", err)
	}
	for _, v.measurements[0].Version = range []string{"1.6.0", "1.6.1", "1.6.2"} {
		if _, err = v.verify(t.Context(), req); err == nil || !strings.Contains(err.Error(), "workload") {
			t.Fatalf("modern VM with legacy evidence: %v", err)
		}
	}
}
