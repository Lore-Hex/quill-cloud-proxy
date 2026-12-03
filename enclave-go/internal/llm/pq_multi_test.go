//go:build llm_multi

package llm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestPQProviderTransport(t *testing.T) {
	const host = "api.openai.com"
	cert, err := enclavetls.NewSelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate.Leaf)
	for _, tc := range []struct {
		name  string
		curve tls.CurveID
		trust bool
		ok    bool
	}{
		{"hybrid", tls.X25519MLKEM768, true, true},
		{"classical only", tls.X25519, true, false},
		{"untrusted hybrid", tls.X25519MLKEM768, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 {
					t.Error("non-hybrid HTTP request")
				}
				if r.URL.Path != "/test" {
					t.Error("followed a redirect")
				}
				http.Redirect(w, r, "https://api.anthropic.com/alternate", http.StatusTemporaryRedirect)
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tc.curve}, Certificates: []tls.Certificate{cert.Certificate}}
			server.StartTLS()
			defer server.Close()
			rts := roots
			if !tc.trust {
				rts = x509.NewCertPool()
			}
			dial := func(ctx context.Context, n, addr string) (net.Conn, error) {
				if addr != host+":443" {
					t.Fatalf("unexpected dial: %s", addr)
				}
				return (&net.Dialer{}).DialContext(ctx, n, server.Listener.Addr().String())
			}
			client := newPQHTTPClient(host, rts, dial)
			defer client.CloseIdleConnections()
			resp, err := client.Post("https://"+host+"/test", "text/plain", strings.NewReader("synthetic"))
			if resp != nil {
				resp.Body.Close()
			}
			if (err == nil) != tc.ok {
				t.Fatalf("unexpected result: %v", err)
			}
			if tc.ok && (requests.Load() != 1 || resp.StatusCode != 307) {
				t.Fatal("hybrid request was not delivered exactly once")
			}
			if !tc.ok && requests.Load() != 0 {
				t.Fatal("sent HTTP request before TLS policy passed")
			}
			for _, url := range []string{"https://api.anthropic.com/test", "http://" + host + "/test"} {
				if _, err := client.Get(url); err == nil {
					t.Fatal("accepted forbidden destination")
				}
			}
		})
	}
}

func TestPQDispatchRejectsOtherCredentialsAndRoutes(t *testing.T) {
	m := &multiClient{openai: &openAICompatibleClient{}, anthropic: &anthropicClient{}}
	if m.StrictPQClient("maple") != nil {
		t.Fatal("unknown route admitted")
	}
	for _, p := range []string{"anthropic", "openai"} {
		c := m.StrictPQClient(p)
		for _, o := range []InvokeOptions{{}, {Provider: "vertex", UsageType: "credits"}, {Provider: p, UsageType: "BYOK"}, {Provider: p, UsageType: "credits", ProviderAPIKey: "fixture"}, {Provider: p, UsageType: "unknown"}} {
			err := c.InvokeStreaming(t.Context(), &qtypes.OpenAIChatRequest{}, nil, io.Discard, o)
			if err == nil || !strings.Contains(err.Error(), "direct managed route required") {
				t.Fatalf("route was not refused: %v", err)
			}
		}
	}
}
