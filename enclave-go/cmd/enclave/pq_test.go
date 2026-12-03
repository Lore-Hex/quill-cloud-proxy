package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/enclavetls"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/pqtransport"
)

type pqTestConn struct {
	net.Conn
	state tls.ConnectionState
}

func TestPQWrappedListenerChat(t *testing.T) {
	s, err := enclavetls.NewSelfSigned("pq.test")
	if err != nil {
		t.Fatal(err)
	}
	network, raw := listenServeOneTestSocket(t)
	l := s.Wrap(raw)
	defer l.Close()
	const model = "openai/gpt-5"
	cp := newProviderCircuitControlPlane(t, model, providerCircuitTestCandidate{"openai", model + "@openai/prepaid"})
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate.Leaf)
	for _, stream := range []bool{false, true} {
		done := make(chan error, 1)
		br := &pqTestFactory{}
		go func() {
			conn, e := l.Accept()
			if e == nil {
				serveOne(t.Context(), conn, auth.New(nil), br, s, nil, cp.gateway, nil)
			}
			done <- e
		}()
		client, e := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, network, raw.Addr().String(), pqtransport.Restrict(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: "pq.test", NextProtos: []string{pqtransport.Protocol}}))
		if e != nil {
			t.Fatal(e)
		}
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		if mode, valid := pqSocket(client); !mode || !valid {
			t.Fatal("strict transport not negotiated")
		}
		body := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"test"}],"stream":%t}`, model, stream)
		req, e := http.NewRequest("POST", "https://pq.test"+pqChatPath, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.Header.Set("Authorization", "Bearer bearer")
		req.Close = true
		if e = req.Write(client); e != nil {
			t.Fatal(e)
		}
		resp, e := http.ReadResponse(bufio.NewReader(client), req)
		if e != nil {
			t.Fatal(e)
		}
		response, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		client.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if e != nil || resp.StatusCode != 200 || len(br.strict.calls) != 1 || len(br.calls) != 0 || (stream && !strings.Contains(string(response), "[DONE]")) {
			t.Fatalf("stream=%t status=%d strict=%v err=%v body=%s", stream, resp.StatusCode, br.strict.calls, e, response)
		}
	}
}

func (c pqTestConn) ConnectionState() tls.ConnectionState { return c.state }

type pqTestFactory struct {
	providerCircuitTestUpstream
	strict providerCircuitTestUpstream
}

func (f *pqTestFactory) StrictPQClient(p string) llm.Client {
	if p != "openai" {
		return nil
	}
	return &f.strict
}

func TestPQChatEntry(t *testing.T) {
	const model = "openai/gpt-5"
	const body = `{"model":"openai/gpt-5","messages":[{"role":"user","content":"synthetic"}],"max_tokens":16}`
	for _, tc := range []struct {
		name, path, alpn, body string
		curve                  tls.CurveID
		status                 int
	}{
		{"strict", pqChatPath, pqtransport.Protocol, body, tls.X25519MLKEM768, 200},
		{"ordinary pool on strict path", pqChatPath, "http/1.1", body, tls.X25519MLKEM768, 400},
		{"wrong group", pqChatPath, pqtransport.Protocol, body, tls.X25519, 400},
		{"ordinary route on strict socket", "/v1/chat/completions", pqtransport.Protocol, body, tls.X25519MLKEM768, 400},
		{"search on strict socket", "/v1/web/fetch", pqtransport.Protocol, body, tls.X25519MLKEM768, 400},
		{"tools", pqChatPath, pqtransport.Protocol, strings.Replace(body, `"max_tokens":16`, `"tools":[]`, 1), tls.X25519MLKEM768, 400},
		{"media", pqChatPath, pqtransport.Protocol, strings.Replace(body, `"synthetic"`, `[{"type":"image_url"}]`, 1), tls.X25519MLKEM768, 400},
		{"fallback", pqChatPath, pqtransport.Protocol, strings.Replace(body, `"max_tokens":16`, `"provider":{"allow_fallbacks":true}`, 1), tls.X25519MLKEM768, 400},
		{"unsupported provider", pqChatPath, pqtransport.Protocol, strings.Replace(body, model, "maple/model", 1), tls.X25519MLKEM768, 400},
		{"trailing input", pqChatPath, pqtransport.Protocol, body + "{}", tls.X25519MLKEM768, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newProviderCircuitControlPlane(t, model, providerCircuitTestCandidate{"openai", model + "@openai/prepaid"})
			br := &pqTestFactory{}
			raw := fmt.Sprintf("POST %s HTTP/1.1\r\nAuthorization: Bearer bearer\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", tc.path, len(tc.body), tc.body)
			conn := newScriptedConn(raw, nil)
			state := tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, NegotiatedProtocol: tc.alpn, CurveID: tc.curve}
			serveOne(context.Background(), pqTestConn{conn, state}, auth.New(nil), br, nil, nil, g.gateway, nil)
			res, b := readRawHTTPResponse(t, conn.writes.Bytes())
			if res.StatusCode != tc.status {
				t.Fatalf("got %d: %s", res.StatusCode, b)
			}
			if len(br.calls) != 0 {
				t.Fatal("used ordinary dispatcher")
			}
			if tc.status == 200 {
				if len(br.strict.calls) != 1 || g.settles.Load() != 1 {
					t.Fatalf("strict calls %v settlements %d", br.strict.calls, g.settles.Load())
				}
			} else if len(br.strict.calls) != 0 || g.authorizes.Load() != 0 {
				t.Fatal("refusal reached authorization or provider")
			}
		})
	}
}
