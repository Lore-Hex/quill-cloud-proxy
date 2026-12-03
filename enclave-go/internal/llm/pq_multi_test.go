//go:build llm_multi

package llm

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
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

func TestPQTinfoilRequiresPinAndHybridBeforeHTTP(t *testing.T) {
	cert, err := enclavetls.NewSelfSigned(tinfoilEnclaveHost)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate.Leaf)
	fp := sha256.Sum256(cert.Certificate.Leaf.RawSubjectPublicKeyInfo)
	pin := hex.EncodeToString(fp[:])
	for _, tc := range []struct {
		name, pin string
		group     tls.CurveID
		ok        bool
	}{
		{"verified hybrid", pin, tls.X25519MLKEM768, true},
		{"verified classical", pin, tls.X25519, false},
		{"wrong pin hybrid", strings.Repeat("0", 64), tls.X25519MLKEM768, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
			s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tc.group}, Certificates: []tls.Certificate{cert.Certificate}}
			s.StartTLS()
			defer s.Close()
			dial := pinnedTLSDialWith(tc.pin, true, func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
				if addr != tinfoilEnclaveHost+":443" {
					t.Fatalf("unexpected dial %s", addr)
				}
				cfg.RootCAs = roots
				return (&tls.Dialer{Config: cfg}).DialContext(ctx, network, s.Listener.Addr().String())
			})
			client := &http.Client{Transport: &http.Transport{DialTLSContext: dial}}
			defer client.CloseIdleConnections()
			resp, err := client.Post("https://"+tinfoilEnclaveHost+"/test", "text/plain", strings.NewReader("fixture"))
			if resp != nil {
				resp.Body.Close()
			}
			if (err == nil) != tc.ok || (calls.Load() == 1) != tc.ok {
				t.Fatalf("allowed=%v HTTP calls=%d err=%v", tc.ok, calls.Load(), err)
			}
		})
	}
}

func TestPQDispatchRejectsOtherCredentialsAndRoutes(t *testing.T) {
	m := New(&qtypes.BootstrapData{ProviderAPIKeys: map[string]string{"fortanix": "fixture", "maple": "fixture", "privatemode": "fixture"}}).(*multiClient)
	const chat = "/v1/chat/completions"
	for _, p := range []string{"maple", "chutes", "privatemode", "scaledown", "unknown"} {
		if m.StrictPQClient(chat, p) != nil {
			t.Errorf("special or unknown route %s admitted", p)
		}
	}
	for _, p := range []string{"anthropic", "openai", "deepseek", "fortanix"} {
		c := m.StrictPQClient(chat, p)
		if c == nil {
			t.Fatalf("expected strict adapter: %s", p)
		}
		for _, o := range []InvokeOptions{{}, {Provider: "vertex", UsageType: "credits"}, {Provider: p, UsageType: "BYOK"}, {Provider: p, UsageType: "credits", ProviderAPIKey: "fixture"}, {Provider: p, UsageType: "unknown"}} {
			err := c.InvokeStreaming(t.Context(), &qtypes.OpenAIChatRequest{}, nil, io.Discard, o)
			if err == nil || !strings.Contains(err.Error(), "direct managed route required") {
				t.Fatalf("route was not refused: %v", err)
			}
		}
	}
}

func TestPQEndpointCapabilities(t *testing.T) {
	m := New(&qtypes.BootstrapData{}).(*multiClient)
	for _, tc := range []struct {
		path, provider string
		ok             bool
	}{
		{"/v1/embeddings", "openai", true}, {"/v1/embeddings", "cohere", true},
		{"/v1/embeddings", "tinfoil", true}, {"/v1/rerank", "cohere", true},
		{"/v1/rerank", "voyage", true}, {"/v1/rerank", "openai", false},
		{"/v1/responses", "deepseek", true}, {"/v1/messages", "mistral", true},
		{"/v1/batches", "openai", false}, {"/v1/audio/speech", "openai", false},
	} {
		if (m.StrictPQClient(tc.path, tc.provider) != nil) != tc.ok {
			t.Errorf("%s %s: want capability %v", tc.path, tc.provider, tc.ok)
		}
	}
}

func TestPQAuthorizedProviderDeliversOnlyOnHybrid(t *testing.T) {
	const host = "api.cohere.com"
	cert, err := enclavetls.NewSelfSigned(host)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate.Leaf)
	m := New(&qtypes.BootstrapData{CohereAPIKey: "synthetic"}).(*multiClient)
	for _, curve := range []tls.CurveID{tls.X25519MLKEM768, tls.X25519} {
		t.Run(curve.String(), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.TLS.CurveID != tls.X25519MLKEM768 || r.Host != host || r.Header.Get("Authorization") != "Bearer synthetic" {
					t.Error("unexpected transport or adapter")
				}
				switch r.URL.Path {
				case "/v2/embed":
					_, _ = io.WriteString(w, `{"embeddings":{"float":[[0.1]]},"meta":{"billed_units":{"input_tokens":1}}}`)
				case "/v2/rerank":
					_, _ = io.WriteString(w, `{"results":[{"index":0,"relevance_score":1}],"meta":{"billed_units":{"search_units":1}}}`)
				default:
					t.Error("wrong route")
				}
			}))
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{curve}, Certificates: []tls.Certificate{cert.Certificate}}
			server.StartTLS()
			defer server.Close()
			client := newPQHTTPClient(host, roots, func(ctx context.Context, n, addr string) (net.Conn, error) {
				if addr != host+":443" {
					t.Fatal("unexpected host")
				}
				return (&net.Dialer{}).DialContext(ctx, n, server.Listener.Addr().String())
			})
			old, existed := pqPools.Swap(host, client)
			defer func() {
				client.CloseIdleConnections()
				if existed {
					pqPools.Store(host, old)
				} else {
					pqPools.Delete(host)
				}
			}()
			o := InvokeOptions{Provider: "cohere", Model: "publisher/example", UpstreamModel: "example", UsageType: "Credits"}
			em := m.StrictPQClient("/v1/embeddings", "").(EmbeddingClient)
			_, embedErr := em.InvokeEmbedding(t.Context(), &qtypes.EmbeddingRequest{Model: o.Model, Input: "test"}, o)
			rerank := m.StrictPQClient("/v1/rerank", "").(RerankClient)
			_, rankErr := rerank.InvokeRerank(t.Context(), &qtypes.RerankRequest{Query: "q", Documents: []string{"d"}}, o)
			if curve == tls.X25519MLKEM768 {
				if embedErr != nil || rankErr != nil || calls.Load() != 2 {
					t.Fatalf("calls=%d embed=%v rerank=%v", calls.Load(), embedErr, rankErr)
				}
			} else if embedErr == nil || rankErr == nil || calls.Load() != 0 {
				t.Fatal("classical-only endpoint accepted")
			}
			o.Provider = "maple"
			if _, err := em.InvokeEmbedding(t.Context(), &qtypes.EmbeddingRequest{}, o); err == nil {
				t.Fatal("unqualified selected provider accepted")
			}
		})
	}
}
