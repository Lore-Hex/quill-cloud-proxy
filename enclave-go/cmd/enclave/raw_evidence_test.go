package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/attestation"
)

func TestRequestedHardwareEvidenceNeverDowngrades(t *testing.T) {
	old, oldRaw := getAttestation, getRawSNP
	t.Cleanup(func() { getAttestation, getRawSNP = old, oldRaw })
	getAttestation = func(context.Context, []byte, []byte, []byte, []byte, []byte) ([]byte, error) {
		t.Fatal("unexpected JWT fallback")
		return nil, nil
	}
	nonce, exporter := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	want := 200
	if attestation.Kind != "azure-maa-jwt" {
		want = 406
	}
	for _, tc := range []struct {
		query  string
		status int
	}{
		{"format=amd-snp-v1", want}, {"format=other", 406}, {"format=", 406}, {"format=amd-snp-v1&format=amd-snp-v1", 406}, {"format=%GG", 400},
	} {
		var b bytes.Buffer
		getRawSNP = func(_ context.Context, leaf, n, e []byte) ([]byte, error) {
			if string(leaf) != "leaf" || !bytes.Equal(n, nonce) || !bytes.Equal(e, exporter) {
				t.Fatal("not the connection's exact bindings")
			}
			return []byte("raw evidence"), nil
		}
		serveRequestedAttestation(t.Context(), &b, "/attestation?"+tc.query, []byte("leaf"), nil, nonce, exporter)
		r, body := readRawHTTPResponse(t, b.Bytes())
		if r.StatusCode != tc.status {
			t.Fatalf("%s: %d", tc.query, r.StatusCode)
		}
		if r.StatusCode == http.StatusOK && (string(body) != "raw evidence" || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Content-Type") != "application/vnd.trustedrouter.amd-snp-report") {
			t.Fatal("incorrect evidence response")
		}
	}
	if attestation.Kind == "azure-maa-jwt" {
		getRawSNP = func(context.Context, []byte, []byte, []byte) ([]byte, error) {
			return nil, errors.New("sensitive test diagnostic")
		}
		for _, tc := range []struct {
			nonce, exporter []byte
			status          int
		}{{nil, exporter, 400}, {exporter, exporter, 400}, {nonce, nil, 503}, {nonce, exporter, 503}} {
			var b bytes.Buffer
			serveRequestedAttestation(t.Context(), &b, "/attestation?format=amd-snp-v1", []byte("leaf"), nil, tc.nonce, tc.exporter)
			r, body := readRawHTTPResponse(t, b.Bytes())
			if r.StatusCode != tc.status || bytes.Contains(body, []byte("sensitive test diagnostic")) {
				t.Fatalf("wrong error: %d", r.StatusCode)
			}
		}
	}
}

func TestRequestedTDXEvidenceNeverDowngrades(t *testing.T) {
	old, oldRaw, oldSNP := getAttestation, getRawTDX, getRawSNP
	t.Cleanup(func() { getAttestation, getRawTDX, getRawSNP = old, oldRaw, oldSNP })
	getAttestation = func(context.Context, []byte, []byte, []byte, []byte, []byte) ([]byte, error) {
		t.Fatal("unexpected signed-token fallback")
		return nil, nil
	}
	getRawSNP = func(context.Context, []byte, []byte, []byte) ([]byte, error) {
		t.Fatal("unexpected SNP evidence")
		return nil, nil
	}
	nonce, exporter := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	gcp := attestation.Kind == "gcp-cs-jwt"
	var result error
	getRawTDX = func(_ context.Context, leaf, n, e []byte) ([]byte, error) {
		if !gcp {
			t.Fatal("TDX evidence requested outside GCP")
		}
		if string(leaf) != "leaf" || !bytes.Equal(n, nonce) || !bytes.Equal(e, exporter) {
			t.Fatal("not the connection's exact bindings")
		}
		return []byte(`{"format":"intel-tdx-v1"}`), result
	}
	for _, tc := range []struct {
		query           string
		nonce, exporter []byte
		err             error
		status          int
		code            string
	}{
		{"format=intel-tdx-v1", nonce, exporter, nil, 200, ""},
		{"format=intel-tdx-v1&format=intel-tdx-v1", nonce, exporter, nil, 406, "request_failed"},
		{"format=intel-tdx-v1&format=amd-snp-v1", nonce, exporter, nil, 406, "request_failed"},
		{"format=intel-tdx-v2", nonce, exporter, nil, 406, "request_failed"},
		{"format=intel-tdx-v1", nil, exporter, nil, 400, "invalid_request"},
		{"format=intel-tdx-v1", nonce[:31], exporter, nil, 400, "invalid_request"},
		{"format=intel-tdx-v1", exporter, exporter, nil, 400, "invalid_request"},
		{"format=intel-tdx-v1", nonce, nil, nil, 503, "service_unavailable"},
		{"format=intel-tdx-v1", nonce, exporter, attestation.ErrRawEvidenceUnsupported, 406, "raw_evidence_not_enabled"},
		{"format=intel-tdx-v1", nonce, exporter, errors.Join(attestation.ErrIssuerUnavailable, errors.New("sensitive test diagnostic")), 503, "service_unavailable"},
	} {
		if !gcp {
			tc.status, tc.code = 406, "request_failed"
		}
		result = tc.err
		var b bytes.Buffer
		ok := serveRequestedAttestation(t.Context(), &b, "/attestation?"+tc.query, []byte("leaf"), nil, tc.nonce, tc.exporter)
		r, body := readRawHTTPResponse(t, b.Bytes())
		if r.StatusCode != tc.status || ok != (tc.status == 200) || bytes.Contains(body, []byte("sensitive test diagnostic")) {
			t.Fatalf("%s: %d %s", tc.query, r.StatusCode, body)
		}
		if tc.status == 200 {
			if string(body) != `{"format":"intel-tdx-v1"}` || r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Content-Type") != "application/vnd.trustedrouter.intel-tdx-evidence+json" {
				t.Fatal("incorrect evidence response")
			}
			continue
		}
		var wire struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(body, &wire); err != nil || wire.Error.Code != tc.code {
			t.Fatalf("%s: code %q want %q", tc.query, wire.Error.Code, tc.code)
		}
	}
}
