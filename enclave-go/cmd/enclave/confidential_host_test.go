package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type confidentialSNIConn struct {
	*scriptedConn
	sni string
}

func TestTrustedHostsNeverAcceptLowerFloor(t *testing.T) {
	for _, domain := range []string{"trustedrouter.com", "quillrouter.com", "allyrouter.com", "uptimerouter.com", "nytokenexchange.com"} {
		host := "api.trusted." + domain
		for _, pair := range [][2]string{{host, "api.confidential." + domain}, {"api." + domain, host}, {"api.confidential." + domain, host}} {
			for _, floor := range []string{"", "any", "no_store", "zdr", "e2e", "confidential"} {
				body := fmt.Sprintf(`{"provider":{"min_privacy":%q,"allow_fallbacks":true}}`, floor)
				raw := fmt.Sprintf("POST /v1/chat/completions HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", pair[0], len(body), body)
				conn := &confidentialSNIConn{newScriptedConn(raw, nil), pair[1]}
				serveOne(context.Background(), conn, auth.New(nil), nil, nil, nil, nil, nil)
				if !strings.Contains(conn.writes.String(), `"code":"trusted_privacy_required"`) {
					t.Fatalf("host=%s SNI=%s floor=%q: %s", pair[0], pair[1], floor, conn.writes.String())
				}
			}
		}
	}
	ctx := trustedrouter.WithTrustedOnly(context.Background())
	body := []byte(`{"provider":{"min_privacy":"trusted"}}`)
	for _, path := range []string{"/v1/chat/completions", "/v1/messages", "/v1/responses"} {
		if err := validatePrivacyHostRequest(ctx, "POST", path, body, trustedrouter.New("https://control.invalid", "internal", nil)); err != nil {
			t.Fatal(err)
		}
		if err := validatePrivacyHostRequest(ctx, "POST", path, body, nil); err == nil || err.StatusCode != 503 {
			t.Fatal("unavailable authorizer accepted", path)
		}
	}
	if err := validatePrivacyHostRequest(ctx, "POST", "/v1/audio/transcriptions", body, nil); err == nil || err.Type != "trusted_route_unsupported" {
		t.Fatal("unsupported operation accepted")
	}
}

func (c *confidentialSNIConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{ServerName: c.sni}
}

func TestConfidentialHostRejectsBeforeAuthorization(t *testing.T) {
	for _, tc := range []struct{ name, host, sni string }{
		{"host", "api.confidential.trustedrouter.com", "api.trustedrouter.com"},
		{"sni cannot be bypassed", "api.trustedrouter.com", "api.confidential.trustedrouter.com"},
		{"sni without host", "", "api.confidential.trustedrouter.com"},
		{"quill", "api.confidential.quillrouter.com", ""},
		{"ally", "api.confidential.allyrouter.com", ""},
		{"nyte", "api.confidential.nytokenexchange.com", ""},
		{"nyte SNI cannot be bypassed", "api.nytokenexchange.com", "api.confidential.nytokenexchange.com"},
		{"uptime case and port", "API.CONFIDENTIAL.UPTIMEROUTER.COM.:443", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A missing min_privacy now takes the hostname's floor
			// (TestPrivacyHostsDefaultMissingMinPrivacy); explicit lower tiers
			// and ambiguous spellings are still refused before authorization.
			for _, body := range []string{`{"Provider":{}}`, `{"provider":{"min_privacy":""}}`, `{"provider":{"min_privacy":"zdr"}}`, `{"provider":{"min_privacy":"any"}}`, `{"provider":{"min_privacy":"e2e"}}`, `{"provider":{"min_privacy":"confidential"},"Provider":null}`} {
				header := ""
				if tc.host != "" {
					header = "Host: " + tc.host + "\r\n"
				}
				raw := fmt.Sprintf("POST /v1/chat/completions HTTP/1.1\r\n%sContent-Length: %d\r\n\r\n%s", header, len(body), body)
				conn := &confidentialSNIConn{newScriptedConn(raw, nil), tc.sni}
				serveOne(context.Background(), conn, auth.New(nil), nil, nil, nil, nil, nil)
				if got := conn.writes.String(); !strings.Contains(got, `"code":"confidential_privacy_required"`) || !strings.Contains(got, "400 Bad Request") {
					t.Fatalf("body=%s: %s", body, got)
				}
			}
		})
	}
}

func TestConfidentialHostRequestValidation(t *testing.T) {
	gateway := trustedrouter.New("https://control.invalid", "internal", nil)
	valid := []byte(`{"provider":{"min_privacy":"confidential","only":["tinfoil"],"zdr":true}}`)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1/responses/input_tokens", "/v1/embeddings"} {
		if err := validateConfidentialHostRequest("POST", path, valid, gateway); err != nil {
			t.Fatal(err)
		}
		if err := validateConfidentialHostRequest("POST", path, valid, nil); err == nil || err.StatusCode != 503 {
			t.Fatalf("unguarded local gateway: %v", err)
		}
	}
	for _, path := range []string{"/v1/images/generations", "/v1/videos", "/v1/files", "/v1/batches", "/v1/tools/fetch", "/new-api"} {
		if err := validateConfidentialHostRequest("POST", path, valid, gateway); err == nil || err.Type != "confidential_route_unsupported" {
			t.Fatalf("unsupported route accepted: %s", path)
		}
	}
	for _, body := range []string{`{"provider":true}`, `{"provider":{"min_privacy":3}}`, `[]`, `{`} {
		if err := validateConfidentialHostRequest("POST", "/v1/responses", []byte(body), gateway); err == nil {
			t.Fatalf("invalid body accepted: %s", body)
		}
	}
	for _, path := range []string{"/health", "/attestation", "/receipt-key", "/receipt-attestation", "/v1/models", "/v1/models/z-ai/glm-5.3"} {
		if err := validateConfidentialHostRequest("GET", path, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOrdinaryHostIgnoresForwardingHeaders(t *testing.T) {
	conn := newScriptedConn("POST /v1/chat/completions HTTP/1.1\r\nHost: api.trustedrouter.com\r\nX-Forwarded-Host: api.confidential.trustedrouter.com\r\nContent-Length: 2\r\n\r\n{}", nil)
	serveOne(context.Background(), conn, auth.New(nil), nil, nil, nil, nil, nil)
	if got := conn.writes.String(); !strings.Contains(got, "401 Unauthorized") || strings.Contains(got, "confidential_privacy_required") {
		t.Fatal(got)
	}
}

func TestDuplicateHostRejected(t *testing.T) {
	raw := "GET /health HTTP/1.1\r\nHost: api.trustedrouter.com\r\nhost: api.confidential.trustedrouter.com\r\n\r\n"
	_, _, _, _, _, _, err := readRequest(bufio.NewReader(strings.NewReader(raw)))
	if err == nil {
		t.Fatal("duplicate Host accepted")
	}
}

func TestConfidentialSNIAcrossRealTLSKeepalive(t *testing.T) {
	t.Setenv("QUILL_KEEPALIVE", "on")
	network, addr, config := startTLSServeOneLoopback(t, auth.New(nil), nil, "api.confidential.trustedrouter.com", "api.trustedrouter.com")
	conn, reader := dialServeOneTLS(t, network, addr, config)
	defer conn.Close()
	for index, request := range []string{
		"GET /health HTTP/1.1\r\nHost: api.trustedrouter.com\r\n\r\n",
		"POST /v1/responses HTTP/1.1\r\nHost: api.trustedrouter.com\r\nContent-Length: 34\r\n\r\n{\"provider\":{\"min_privacy\":\"zdr\"}}",
	} {
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 && response.StatusCode != 200 {
			t.Fatalf("health: %d %s", response.StatusCode, body)
		}
		if index == 1 && (response.StatusCode != 400 || !strings.Contains(string(body), "confidential_privacy_required")) {
			t.Fatalf("TLS SNI policy lost: %d %s", response.StatusCode, body)
		}
	}
}

func TestConfidentialPrivacySurvivesAPIsAndSubcall(t *testing.T) {
	var native adapter.AnthropicNativeRequest
	if err := json.Unmarshal([]byte(`{"provider":{"min_privacy":"confidential","only":["tinfoil"]}}`), &native); err != nil {
		t.Fatal(err)
	}
	request := adapter.MessagesToChatShim(&native)
	if err := trustedrouter.ValidateConfidentialRouting(request.Provider); err != nil {
		t.Fatal(err)
	}
	// The same cloning helper is used by synth, advisor, selector and mapreduce.
	child := cloneChatRequest(request)
	if child.Provider == request.Provider {
		t.Fatal("child shares mutable provider options")
	}
	if err := trustedrouter.ValidateConfidentialRouting(child.Provider); err != nil {
		t.Fatal(err)
	}
	child.Provider.MinPrivacy = "any"
	gateway := trustedrouter.New("https://must-not-authorize.invalid", "internal", nil)
	_, err := gateway.AuthorizeWithRoute(trustedrouter.WithConfidentialOnly(context.Background()), "", child, "chat.completions")
	if err == nil || !strings.Contains(err.Error(), "confidential") {
		t.Fatalf("child policy loss not caught: %v", err)
	}
}

func TestWebSearchRejectsExplicitPrivacy(t *testing.T) {
	for _, privacy := range []string{"confidential", "e2e", "e2ee", "zdr", "no_store"} {
		req := &types.OpenAIChatRequest{Provider: &types.ProviderRouting{MinPrivacy: privacy}}
		if err := validateResponsesWebSearchPrivacy(req); err == nil {
			t.Fatalf("search bypasses %s", privacy)
		}
	}
	zdr := true
	if validateResponsesWebSearchPrivacy(&types.OpenAIChatRequest{Provider: &types.ProviderRouting{ZDR: &zdr}}) == nil {
		t.Fatal("search bypasses ZDR")
	}
}

func TestPrivacyHostsDefaultMissingMinPrivacy(t *testing.T) {
	gateway := trustedrouter.New("https://control.invalid", "internal", nil)
	for _, tc := range []struct {
		ctx   context.Context
		level string
	}{
		{trustedrouter.WithConfidentialOnly(context.Background()), "confidential"},
		{trustedrouter.WithTrustedOnly(context.Background()), "trusted"},
	} {
		for _, body := range []string{
			`{"model":"openai/gpt-oss-120b","messages":[{"role":"user","content":"hi"}]}`,
			`{}`,
			` { } `,
			`{"model":"m","provider":null}`,
			`{"model":"m","provider":{}}`,
			`{"model":"m","provider":{"allow_fallbacks":false,"order":["tinfoil"]}}`,
			`{"\u0070rovider":{}}`,
		} {
			for _, path := range []string{"/v1/chat/completions", "/v1/messages", "/v1/responses"} {
				out := applyHostPrivacyDefault(tc.ctx, "POST", path, []byte(body))
				if err := validatePrivacyHostRequest(tc.ctx, "POST", path, out, gateway); err != nil {
					t.Fatalf("%s %s %s: %v (%s)", tc.level, path, body, err.Message, out)
				}
				var parsed struct {
					Model    string          `json:"model"`
					Messages json.RawMessage `json:"messages"`
					Provider struct {
						MinPrivacy     string   `json:"min_privacy"`
						Only           []string `json:"only"`
						Order          []string `json:"order"`
						AllowFallbacks *bool    `json:"allow_fallbacks"`
					} `json:"provider"`
				}
				if err := json.Unmarshal(out, &parsed); err != nil || parsed.Provider.MinPrivacy != tc.level {
					t.Fatalf("%s %s: min_privacy not applied: %s (%v)", tc.level, body, out, err)
				}
				var original map[string]json.RawMessage
				_ = json.Unmarshal([]byte(body), &original)
				if m, ok := original["model"]; ok && string(m) != fmt.Sprintf("%q", parsed.Model) {
					t.Fatalf("model changed: %s", out)
				}
				if m, ok := original["messages"]; ok && string(m) != string(parsed.Messages) {
					t.Fatalf("messages changed: %s", out)
				}
			}
		}
	}
	confidential := trustedrouter.WithConfidentialOnly(context.Background())
	kept := `{"model":"m","provider":{"allow_fallbacks":false,"order":["tinfoil"]}}`
	out := string(applyHostPrivacyDefault(confidential, "POST", "/v1/chat/completions", []byte(kept)))
	if out != `{"model":"m","provider":{"min_privacy":"confidential","allow_fallbacks":false,"order":["tinfoil"]}}` {
		t.Fatalf("only the provider value may change: %s", out)
	}
}

func TestPrivacyHostsKeepExplicitOrUnparseableRouting(t *testing.T) {
	gateway := trustedrouter.New("https://control.invalid", "internal", nil)
	trusted := trustedrouter.WithTrustedOnly(context.Background())
	confidential := trustedrouter.WithConfidentialOnly(context.Background())
	for _, tc := range []struct {
		ctx  context.Context
		body string
		code string
	}{
		{trusted, `{"provider":{"min_privacy":"confidential"}}`, "trusted_privacy_required"},
		{trusted, `{"provider":{"min_privacy":""}}`, "trusted_privacy_required"},
		{trusted, `{"provider":{"min_privacy":"open"}}`, "trusted_privacy_required"},
		{confidential, `{"provider":{"min_privacy":"zdr"}}`, "confidential_privacy_required"},
		{confidential, `{"provider":{"min_privacy":null}}`, "confidential_privacy_required"},
		{confidential, `{"provider":"confidential"}`, "invalid_request_error"},
		{confidential, `{"model":"m"} {"provider":{"min_privacy":"confidential"}}`, "invalid_request_error"},
		{confidential, `[]`, "invalid_request_error"},
		{confidential, `{"PROVIDER":null}`, "confidential_privacy_required"},
		// A case-variant min_privacy key is left for validation, which reads
		// keys case-insensitively, instead of gaining a second spelling.
		{confidential, `{"provider":{"MIN_PRIVACY":"zdr"}}`, "confidential_privacy_required"},
		{trusted, `{"provider":{"Min_Privacy":"open","only":["tinfoil"]}}`, "trusted_privacy_required"},
		// Duplicate provider keys are left untouched: encoding/json merges them,
		// and a first-wins reader would see a different value.
		{confidential, `{"provider":{"min_privacy":"open"},"model":"m","provider":{"only":["tinfoil"]}}`, "confidential_privacy_required"},
		{confidential, `{"provider":{"only":["tinfoil"]},"provider":null}`, "confidential_privacy_required"},
		{trusted, `{"provider":{},"provider":{}}`, "trusted_privacy_required"},
	} {
		out := applyHostPrivacyDefault(tc.ctx, "POST", "/v1/chat/completions", []byte(tc.body))
		if string(out) != tc.body {
			t.Fatalf("%s rewritten to %s", tc.body, out)
		}
		err := validatePrivacyHostRequest(tc.ctx, "POST", "/v1/chat/completions", out, gateway)
		if err == nil || err.Type != tc.code {
			t.Fatalf("%s: got %+v, want %s", tc.body, err, tc.code)
		}
	}
	open := context.Background()
	if out := applyHostPrivacyDefault(open, "POST", "/v1/chat/completions", []byte(`{}`)); string(out) != `{}` {
		t.Fatalf("api host body rewritten: %s", out)
	}
	if out := applyHostPrivacyDefault(confidential, "POST", "/v1/audio/transcriptions", []byte(`{}`)); string(out) != `{}` {
		t.Fatalf("multipart route rewritten: %s", out)
	}
	for _, path := range []string{"/v1/embeddings", "/v1/responses/input_tokens"} {
		if out := applyHostPrivacyDefault(trusted, "POST", path, []byte(`{}`)); string(out) != `{}` {
			t.Fatalf("trusted host rewrote %s, which it refuses: %s", path, out)
		}
		if out := applyHostPrivacyDefault(confidential, "POST", path, []byte(`{}`)); string(out) == `{}` {
			t.Fatalf("confidential host did not default %s", path)
		}
	}
}

func TestTrustedHostAcceptsStandardOpenAIRequest(t *testing.T) {
	body := `{"model":"openai/gpt-oss-120b","messages":[{"role":"user","content":"hi"}]}`
	for _, host := range []string{"api.trusted.trustedrouter.com", "api.confidential.trustedrouter.com"} {
		raw := fmt.Sprintf("POST /v1/chat/completions HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n\r\n%s", host, len(body), body)
		conn := &confidentialSNIConn{newScriptedConn(raw, nil), host}
		serveOne(context.Background(), conn, auth.New(nil), nil, nil, nil, nil, nil)
		// With no control plane configured, a request that passes the privacy
		// check stops at the routing-availability check; anything else means
		// it failed earlier, for whatever reason.
		if got := conn.writes.String(); !strings.Contains(got, `"code":"confidential_routing_unavailable"`) {
			t.Fatalf("%s did not pass the privacy check: %s", host, got)
		}
	}
}
