package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSealingKeyStatusHeaders(t *testing.T) {
	for _, value := range []string{"no_epoch", "", "Bad", "bad-name", "a1", "bad\r\nInjected: yes", "é", strings.Repeat("a", 49), strings.Repeat("a", 48)} {
		t.Run(value, func(t *testing.T) {
			var buf bytes.Buffer
			sealingKeyUnavailable(&buf, value, value)
			resp, body := readRawHTTPResponse(t, buf.Bytes())
			want := ""
			if value == "no_epoch" || value == strings.Repeat("a", 48) {
				want = value
			}
			for _, header := range []string{sealingKeyStateHeader, sealingKeyErrorHeader} {
				if got := resp.Header.Get(header); got != want {
					t.Errorf("%s = %q, want %q", header, got, want)
				}
			}
			// Compare every pre-existing header and body with the original writer.
			var original bytes.Buffer
			disableResponseReuse(&original)
			writeErrorWithSourceHeaders(&original, 503, "sealing key not ready", "router", map[string]string{"Retry-After": "30", publicCORSOriginHeader: "*", "Cache-Control": "no-store"})
			baseline, baselineBody := readRawHTTPResponse(t, original.Bytes())
			if resp.StatusCode != baseline.StatusCode || !bytes.Equal(body, baselineBody) {
				t.Fatal("503 status or body changed")
			}
			for name, values := range baseline.Header {
				if strings.Join(resp.Header.Values(name), ",") != strings.Join(values, ",") {
					t.Errorf("existing header %s changed", name)
				}
			}
			for name := range resp.Header {
				if !strings.EqualFold(name, sealingKeyStateHeader) && !strings.EqualFold(name, sealingKeyErrorHeader) && baseline.Header.Get(name) == "" {
					t.Errorf("unexpected 503 header %s", name)
				}
			}
			if resp.Header.Get("Access-Control-Expose-Headers") != "" {
				t.Fatal("public CORS policy changed")
			}
		})
	}
}
