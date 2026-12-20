package privatemode

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
)

func TestManifestIsPinnedAndImmutable(t *testing.T) {
	sum := sha256.Sum256(manifest)
	if hex.EncodeToString(sum[:]) != "d86ed35231084ad7a5b15b085459486cd93accd94d43d40927ebd81abebcec86" {
		t.Fatal("manifest changed without a reviewed deployment pin")
	}
	var mf struct {
		Policies                map[string]struct{ Role string }
		WorkloadOwnerKeyDigests []string
	}
	if err := json.Unmarshal(manifest, &mf); err != nil {
		t.Fatal(err)
	}
	if len(mf.Policies) != 9 || len(mf.WorkloadOwnerKeyDigests) != 0 {
		t.Fatal("unexpected deployment mutation policy")
	}
	coordinators := 0
	for _, p := range mf.Policies {
		if p.Role == "coordinator" {
			coordinators++
		}
	}
	if coordinators != 1 {
		t.Fatal("expected one immutable coordinator")
	}
}

func TestOnlyPinnedModels(t *testing.T) {
	for _, model := range []string{"glm-5.3", "glm-5.3-flash", "gpt-oss-120b", "deepseek-ocr-2"} {
		if !AllowedModel(model) {
			t.Errorf("missing %s", model)
		}
	}
	for _, model := range []string{"glm-5.2", "glm-latest", "kimi-k2.6", "openai/gpt-oss-120b", "qwen3-embedding-4b", "", "../models"} {
		if AllowedModel(model) {
			t.Errorf("unpinned %s", model)
		}
	}
	if !AllowedEmbeddingModel("qwen3-embedding-4b") || AllowedEmbeddingModel("gpt-oss-120b") {
		t.Fatal("embedding/chat model allowlists overlap")
	}
}

func TestLocalTransportRejectsBypass(t *testing.T) {
	_, _, cert, err := localIdentity(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	client := localClient(cert)
	for _, target := range []string{"https://api.privatemode.ai/v1/chat/completions", "http://privatemode.internal:18489/v1/chat/completions", BaseURL + "/models", BaseURL + "/chat/completions?plaintext=true"} {
		r, _ := http.NewRequest(http.MethodPost, target, nil)
		if _, err := client.Do(r); err == nil {
			t.Errorf("accepted %s", target)
		}
	}
	if err := client.CheckRedirect(nil, nil); err == nil {
		t.Fatal("redirect accepted")
	}
}

func TestLocalIdentityDoesNotTrustAnImpostor(t *testing.T) {
	_, _, cert, _ := localIdentity(time.Now())
	client := localClient(cert)
	tlsCfg := client.Transport.(restrictedTransport).base.TLSClientConfig.Clone()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("sent plaintext to impostor") }))
	defer srv.Close()
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), tlsCfg)
	if err == nil {
		_ = conn.Close()
		t.Fatal("impostor accepted")
	}
}

type inMemoryListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (l *inMemoryListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *inMemoryListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}

func (l *inMemoryListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: secondaryProxyPort}
}

func TestLocalClientTracksInFlightThroughRestrictedTransportAndStreamHTTP(t *testing.T) {
	certPEM, keyPEM, cert, err := localIdentity(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	hold := make(chan struct{})
	ln := &inMemoryListener{conns: make(chan net.Conn, 4), closed: make(chan struct{})}
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("chunk1"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-hold
		}),
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS13})
	go func() { _ = srv.Serve(tlsLn) }()
	defer func() {
		_ = srv.Close()
		_ = ln.Close()
	}()

	client := localClientForPort(cert, secondaryProxyPort)
	rt := client.Transport.(restrictedTransport)
	// Use an in-memory pipe while exercising real TLS 1.3 + restrictedTransport + streamhttp.Do.
	rt.base.DialContext = func(context.Context, string, string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		ln.conns <- c2
		return c1, nil
	}
	tracker := rt.inflight
	if tracker == nil {
		t.Fatal("localClientForPort did not attach inflight tracker")
	}

	// Exercise through streamhttp.Do (which shallow-copies *http.Client for Fusion 30m streams).
	req, _ := http.NewRequestWithContext(streamhttp.WithFusionTimeout(context.Background()), http.MethodPost, BaseURL+"/chat/completions", nil)
	resp, err := streamhttp.Do(client, req)
	if err != nil {
		t.Fatalf("streamhttp.Do failed: %v", err)
	}
	if count, _ := tracker.state(); count != 1 {
		t.Fatalf("in-flight count while streaming = %d, want 1", count)
	}
	buf := make([]byte, 6)
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		t.Fatalf("read first chunk: %v", err)
	}
	if count, _ := tracker.state(); count != 1 {
		t.Fatalf("in-flight count before EOF = %d, want 1", count)
	}

	// Finish server response -> reading to EOF drops count to 0 even before Close.
	close(hold)
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("read to EOF: %v", err)
	}
	if count, _ := tracker.state(); count != 0 {
		t.Fatalf("in-flight count after EOF = %d, want 0", count)
	}
	_ = resp.Body.Close()
	if count, _ := tracker.state(); count != 0 {
		t.Fatalf("in-flight count after Close = %d, want 0", count)
	}
}
