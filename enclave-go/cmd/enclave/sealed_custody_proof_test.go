package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSealingKeyProofQueryAndFraming(t *testing.T) {
	old, oldError := sealedCustodyManager, sealedCustodyStartError
	sealedCustodyManager, sealedCustodyStartError = nil, "config"
	defer func() { sealedCustodyManager, sealedCustodyStartError = old, oldError }()
	good := "/sealing-key/proof?nonce=" + strings.Repeat("a", 64)
	for _, mode := range []string{"off", "", "other"} {
		var b bytes.Buffer
		handled, _ := maybeServeSealingProof(mode, &b, "GET", "/sealing-key/proof", good, true, nil)
		if handled || b.Len() != 0 {
			t.Fatal("off route handled")
		}
	}
	for _, method := range []string{"POST", "OPTIONS", "HEAD"} {
		var b bytes.Buffer
		handled, _ := maybeServeSealingProof("dark", &b, method, "/sealing-key/proof", good, true, nil)
		if handled || b.Len() != 0 {
			t.Fatal("other method handled")
		}
	}
	queries := []string{"", "?", "?nonce=", "?nonce=" + strings.Repeat("a", 63), "?nonce=" + strings.Repeat("a", 65), "?nonce=" + strings.Repeat("A", 64), "?nonce=" + strings.Repeat("g", 64), "?nonce=" + strings.Repeat("a", 64) + "&x=1", "?nonce=" + strings.Repeat("a", 64) + "&nonce=", "?nonce=" + strings.Repeat("a", 64) + "&", "?%6eonce=" + strings.Repeat("a", 64), "?nonce=%61" + strings.Repeat("a", 63), "?nonce=" + strings.Repeat("a", 64) + ";"}
	for _, query := range queries {
		var b bytes.Buffer
		handled, keep := maybeServeSealingProof("dark", &b, "GET", "/sealing-key/proof", "/sealing-key/proof"+query, true, nil)
		resp, body := readRawHTTPResponse(t, b.Bytes())
		if !handled || keep || resp.StatusCode != 400 || len(body) != 0 {
			t.Fatalf("bad query %q: %d %q", query, resp.StatusCode, body)
		}
		if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
			t.Fatal(resp.Header)
		}
	}
	var b bytes.Buffer
	maybeServeSealingProof("dark", &b, "GET", "/sealing-key/proof", good, true, nil)
	resp, _ := readRawHTTPResponse(t, b.Bytes())
	if resp.StatusCode != 503 || resp.Header.Get(sealingKeyStateHeader) != "no_manager" || resp.Header.Get(sealingKeyErrorHeader) != "config" || resp.Header.Get("Retry-After") != "30" || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal(resp.Header)
	}
	sealingProofActive.Store(sealingProofLimit)
	defer sealingProofActive.Store(0)
	b.Reset()
	maybeServeSealingProof("dark", &b, "GET", "/sealing-key/proof", good, true, nil)
	resp, _ = readRawHTTPResponse(t, b.Bytes())
	if resp.StatusCode != 503 || resp.Header.Get(sealingKeyStateHeader) != "proof_busy" || sealingProofActive.Load() != sealingProofLimit {
		t.Fatal("bound not enforced")
	}
}

func TestSealingKeyProofWire(t *testing.T) {
	if sealedCustodyMode != "dark" {
		t.Skip("dark wiring")
	}
	reg := sealedCustodyWireRegistry()
	for _, target := range []string{"/sealing-key/%70roof?nonce=xx", "/sealing-key/%70roof?nonce=aa&nonce=bb"} {
		resp, body := readRawHTTPResponse(t, sealedCustodyWireBytes(t, reg, "api.trustedrouter.com", "GET", target, ""))
		if resp.StatusCode != 400 || len(body) != 0 {
			t.Fatal("escaped proof path query details")
		}
	}
	for _, h := range sealedCustodyWireHosts {
		for _, bearer := range sealedCustodyWireBearers {
			for _, query := range []string{"nonce=" + strings.Repeat("a", 64), "nonce=bad", "nonce=aa&nonce=bb", "nonce=%xx"} {
				response, body := readRawHTTPResponse(t, sealedCustodyWireBytes(t, reg, h.host, "GET", "/sealing-key/proof?"+query, bearer.header))
				want := 400
				if len(query) == 70 {
					want = 503
				}
				if response.StatusCode != want || want == 400 && len(body) != 0 {
					t.Fatalf("%s: status %d body %q", h.name, response.StatusCode, body)
				}
			}
		}
	}
	if !isPublicCORSRouteWithCustodyMode("/sealing-key/proof", "dark") || isPublicCORSRouteWithCustodyMode("/sealing-key/proof", "off") {
		t.Fatal("CORS inventory")
	}
}
