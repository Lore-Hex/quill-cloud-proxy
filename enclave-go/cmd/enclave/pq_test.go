package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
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
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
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

func (f *pqTestFactory) StrictPQClient(path, p string) llm.Client {
	if p != "" && p != "openai" {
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
		{"canonical route on strict socket", "/v1/chat/completions", pqtransport.Protocol, body, tls.X25519MLKEM768, 200},
		{"native messages", "/v1/messages", pqtransport.Protocol, body, tls.X25519MLKEM768, 200},
		{"responses", "/v1/responses", pqtransport.Protocol, `{"model":"openai/gpt-5","input":"test"}`, tls.X25519MLKEM768, 200},
		{"search on strict socket", "/v1/web/fetch", pqtransport.Protocol, body, tls.X25519MLKEM768, 400},
		{"empty tools", pqChatPath, pqtransport.Protocol, strings.Replace(body, `"max_tokens":16`, `"tools":[]`, 1), tls.X25519MLKEM768, 200},
		{"client chat tool", pqChatPath, pqtransport.Protocol, `{"model":"openai/gpt-5","tools":[{"type":"function","function":{"name":"read_clock","parameters":{"type":"object"}}}],"tool_choice":{"type":"function","function":{"name":"read_clock"}},"messages":[{"role":"user","content":"time?"},{"role":"assistant","tool_calls":[{"type":"function","id":"call_1","function":{"name":"read_clock","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"noon"}]}`, tls.X25519MLKEM768, 200},
		{"client native tool", "/v1/messages", pqtransport.Protocol, `{"model":"openai/gpt-5","max_tokens":16,"tools":[{"name":"read_clock","input_schema":{"type":"object"}}],"tool_choice":{"type":"tool","name":"read_clock"},"messages":[{"role":"user","content":"time?"},{"role":"assistant","content":[{"type":"tool_use","id":"call_1","name":"read_clock","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_1","content":"noon"}]}]}`, tls.X25519MLKEM768, 200},
		{"client responses tool", "/v1/responses", pqtransport.Protocol, `{"model":"openai/gpt-5","tools":[{"type":"function","name":"read_clock","parameters":{"type":"object"}}],"input":[{"role":"user","content":"time?"},{"type":"function_call","id":"fc_1","status":"completed","call_id":"call_1","name":"read_clock","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"noon"}]}`, tls.X25519MLKEM768, 200},
		{"mixed hosted and client", "/v1/responses", pqtransport.Protocol, `{"model":"openai/gpt-5","input":"test","tools":[{"type":"function","name":"ok"},{"type":"mcp","server_url":"https://example.invalid"}]}`, tls.X25519MLKEM768, 400},
		{"remote schema", pqChatPath, pqtransport.Protocol, strings.Replace(body, `"max_tokens":16`, `"tools":[{"type":"function","function":{"name":"clock","parameters":{"properties":{"x":{"$ref":"https://example.invalid/schema"}}}}}]`, 1), tls.X25519MLKEM768, 400},
		{"reserved function", pqChatPath, pqtransport.Protocol, strings.Replace(body, `"max_tokens":16`, `"tools":[{"type":"function","function":{"name":"_trustedrouter_web_search"}}]`, 1), tls.X25519MLKEM768, 400},
		{"native hosted history", "/v1/messages", pqtransport.Protocol, `{"model":"openai/gpt-5","messages":[{"role":"assistant","content":[{"type":"server_tool_use","name":"web_search","id":"srv","input":{}}]}]}`, tls.X25519MLKEM768, 400},
		{"client result with media", "/v1/messages", pqtransport.Protocol, `{"model":"openai/gpt-5","messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_1","content":[{"type":"image","source":{"type":"url","url":"https://example.invalid"}}]}]}]}`, tls.X25519MLKEM768, 400},
		{"undeclared tool choice", "/v1/responses", pqtransport.Protocol, `{"model":"openai/gpt-5","input":"test","tools":[{"type":"function","name":"read_clock"}],"tool_choice":{"type":"function","name":"other"}}`, tls.X25519MLKEM768, 400},
		{"media", pqChatPath, pqtransport.Protocol, strings.Replace(body, `"synthetic"`, `[{"type":"image_url"}]`, 1), tls.X25519MLKEM768, 400},
		{"fallback", pqChatPath, pqtransport.Protocol, strings.Replace(body, `"max_tokens":16`, `"provider":{"allow_fallbacks":true}`, 1), tls.X25519MLKEM768, 400},
		{"unsupported pinned provider", pqChatPath, pqtransport.Protocol, strings.Replace(body, `"max_tokens":16`, `"provider":{"only":["maple"]}`, 1), tls.X25519MLKEM768, 400},
		{"trailing input", pqChatPath, pqtransport.Protocol, body + "{}", tls.X25519MLKEM768, 400},
		{"tools on responses", "/v1/responses", pqtransport.Protocol, `{"model":"openai/gpt-5","input":"test","tools":[{"type":"web_search"}]}`, tls.X25519MLKEM768, 400},
		{"router primitive", pqChatPath, pqtransport.Protocol, strings.Replace(body, model, "trustedrouter/subagent", 1), tls.X25519MLKEM768, 400},
		{"batch alias on normal TLS", "/v1/pq/batches", "http/1.1", body, tls.X25519MLKEM768, 400},
		{"batch", "/v1/batches", pqtransport.Protocol, body, tls.X25519MLKEM768, 400},
		{"new endpoint", "/v1/future", pqtransport.Protocol, body, tls.X25519MLKEM768, 400},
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

func TestPQModelPublisherIsNotProvider(t *testing.T) {
	for path, fields := range map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"fixture"}]`,
		"/v1/messages":         `"messages":[{"role":"user","content":"fixture"}]`,
		"/v1/responses":        `"input":"fixture"`,
		"/v1/embeddings":       `"input":["one","two"]`,
		"/v1/rerank":           `"query":"fixture","documents":["one","two"]`,
	} {
		b, provider, err := pqRequestBody(path, []byte(`{"model":"qwen/example","provider":{"only":["together"]},`+fields+`}`))
		if err != nil || provider != "together" {
			t.Fatalf("%s %q %v", path, provider, err)
		}
		var req struct {
			Model    string
			Provider struct {
				Only           []string
				UsageType      string `json:"usage_type"`
				AllowFallbacks *bool  `json:"allow_fallbacks"`
			}
		}
		if json.Unmarshal(b, &req) != nil || req.Model != "qwen/example" || len(req.Provider.Only) != 1 || req.Provider.Only[0] != "together" || req.Provider.UsageType != "prepaid" || req.Provider.AllowFallbacks == nil || *req.Provider.AllowFallbacks {
			t.Fatalf("%s lost pin", path)
		}
	}
}

func TestPQAuthorizationBeforeCredentialResolution(t *testing.T) {
	ctx := context.WithValue(t.Context(), pqProviderKey{}, "deepinfra")
	base := trustedrouter.Authorization{Provider: "deepinfra", UsageType: "Credits"}
	if err := validatePQAuthorization(ctx, &base); err != nil {
		t.Fatal(err)
	}
	for _, candidates := range [][]trustedrouter.RouteCandidate{
		{{}, {}}, {{Provider: "openai"}}, {{UsageType: "BYOK"}}, {{BYOKSecretRef: "env://fixture"}},
	} {
		a := base
		a.RouteCandidates = candidates
		if _, err := invokeOptionsForAuthorization(ctx, nil, &a); err == nil {
			t.Fatal("accepted invalid route plan")
		}
	}
}

func TestPQRequiredRejectsUnwrappedCanonicalRequest(t *testing.T) {
	if !pqtransport.Required {
		t.Skip("strict-only image")
	}
	g := newProviderCircuitControlPlane(t, "openai/gpt-5", providerCircuitTestCandidate{"openai", "openai/gpt-5@openai/prepaid"})
	for _, path := range []string{"/v1/chat/completions", "/v1/embeddings", "/v1/audio/transcriptions", "/v1/batches", "/v1/future"} {
		conn := newScriptedConn("POST "+path+" HTTP/1.1\r\nAuthorization: Bearer fixture\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}", nil)
		br := &pqTestFactory{}
		serveOne(t.Context(), conn, auth.New(nil), br, nil, nil, g.gateway, nil)
		res, body := readRawHTTPResponse(t, conn.writes.Bytes())
		if res.StatusCode != 400 || !strings.Contains(string(body), "pq_transport_required") || g.authorizes.Load() != 0 || len(br.calls)+len(br.strict.calls) != 0 {
			t.Fatalf("non-strict connection reached %s: %d", path, res.StatusCode)
		}
	}
}
