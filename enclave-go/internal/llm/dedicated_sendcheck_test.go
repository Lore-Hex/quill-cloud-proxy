package llm

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestGuardedArtifactChecksAfterDial(t *testing.T) {
	var ended atomic.Bool
	refused := errors.New("clearance ended")
	base := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		ended.Store(true)
		local, remote := net.Pipe()
		go func() {
			defer remote.Close()
			if req, err := http.ReadRequest(bufio.NewReader(remote)); err == nil {
				_ = req.Body.Close()
				_, _ = io.WriteString(remote, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
			}
		}()
		return local, nil
	}}
	tr := &artifactReadOnlyTransport{host: "cdn.example", base: &idleBodyTransport{base: base}}
	ctx := sendcheck.With(t.Context(), func() error {
		if ended.Load() {
			return refused
		}
		return nil
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://cdn.example/result", nil)
	if _, err := tr.RoundTrip(req); !errors.Is(err, refused) {
		t.Fatal(err)
	}
}

func TestNearAICheckedRequestsKeepVerifiedConnection(t *testing.T) {
	domain := "glm-5-2.completions.near.ai"
	connection, client, err := newNearAISingleConnection(domain)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.CloseIdleConnections()
	var dials atomic.Int32
	connection.transport.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		local, remote := net.Pipe()
		go func() {
			defer remote.Close()
			reader := bufio.NewReader(remote)
			for {
				req, err := http.ReadRequest(reader)
				if err != nil {
					return
				}
				_ = req.Body.Close()
				if _, err := io.WriteString(remote, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"); err != nil {
					return
				}
			}
		}()
		return local, nil
	}
	ctx := sendcheck.With(t.Context(), func() error { return nil })
	for _, path := range []string{"/attestation", "/v1/chat/completions"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+path, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if dials.Load() != 1 {
		t.Fatalf("verified connection replaced: dials=%d", dials.Load())
	}
}

func TestVerifierClientsRespectSendCheck(t *testing.T) {
	refused := errors.New("permission ended before verification")
	ctx := sendcheck.With(t.Context(), func() error { return refused })
	for _, verify := range []struct {
		name string
		call func() error
	}{
		{"tinfoil", func() error { _, err := fetchSidecarVerifiedFP(ctx); return err }},
		{"chutes", func() error {
			_, err := verifyChutesEvidenceWithSidecar(ctx, &chutesEvidenceEnvelope{Instance: "fixture", Nonce: "fixture", E2EPubkey: "fixture", Evidence: []byte(`{}`)})
			return err
		}},
		{"near", func() error {
			_, err := verifyNearAIEvidenceWithSidecar(ctx, &nearAIEvidenceEnvelope{Model: "fixture", Domain: "fixture", Nonce: "fixture", TLSFingerprint: "fixture", Evidence: []byte(`{}`)})
			return err
		}},
	} {
		t.Run(verify.name, func(t *testing.T) {
			if err := verify.call(); !errors.Is(err, refused) {
				t.Fatal(err)
			}
		})
	}
}
