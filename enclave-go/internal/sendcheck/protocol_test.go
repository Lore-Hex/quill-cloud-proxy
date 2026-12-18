package sendcheck

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestProtocolBeforeFinalCheck(t *testing.T) {
	for _, proto := range []string{"http/1.1", "other"} {
		t.Run(proto, func(t *testing.T) {
			var checks, sends atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				sends.Add(1)
				w.WriteHeader(http.StatusNoContent)
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{proto}}
			server.StartTLS()
			defer server.Close()

			// The custom dialer chooses its own protocol. The connection
			// hook must reject a mismatch before the second check.
			cfg := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			cfg.NextProtos = []string{proto}
			dialer := &tls.Dialer{Config: cfg}
			tr := Transport{Base: &http.Transport{DialTLSContext: dialer.DialContext}}
			ctx := With(t.Context(), func() error {
				checks.Add(1)
				return nil
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := tr.RoundTrip(req)
			if res != nil {
				_ = res.Body.Close()
			}
			if proto == "http/1.1" {
				if err != nil || checks.Load() != 2 || sends.Load() != 1 {
					t.Fatalf("allowed protocol: checks=%d sends=%d err=%v", checks.Load(), sends.Load(), err)
				}
			} else if err == nil || err.Error() != "sendcheck: HTTP/1 required" || checks.Load() != 1 || sends.Load() != 0 {
				t.Fatalf("refused protocol: checks=%d sends=%d err=%v", checks.Load(), sends.Load(), err)
			}
		})
	}
}
