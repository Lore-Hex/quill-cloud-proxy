//go:build llm_multi

package llm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func confAITestProof() confAIProof {
	return confAIProof{Leaf: strings.Repeat("a", 64), Route: strings.Repeat("b", 64), Revision: confAIMinRevision, Policy: confAIPolicy, Head: confAIHead, Expires: time.Now().Add(time.Hour)}
}

func confAITestRoute() InvokeOptions {
	return InvokeOptions{Provider: "confidential-ai", Model: confAIModel, UpstreamModel: confAINative, UsageType: "Credits", EndpointID: confAIModel + "@confidential-ai/prepaid"}
}

func confAITestRoute1214() InvokeOptions {
	return InvokeOptions{Provider: "confidential-ai", Model: confAIModel1214, UpstreamModel: confAINative1214, UsageType: "Credits", EndpointID: confAIModel1214 + "@confidential-ai/prepaid"}
}

func TestConfAIInvalidProofNeverDials(t *testing.T) {
	for _, change := range []func(*confAIProof){
		func(p *confAIProof) { p.Expires = time.Now() },
		func(p *confAIProof) { p.Leaf = "bogus" },
		func(p *confAIProof) { p.Leaf = strings.Repeat("0", 64) },
		func(p *confAIProof) { p.Route = "" },
		func(p *confAIProof) { p.Revision = confAIMinRevision - 1 },
		func(p *confAIProof) { p.Policy = "2308d337fe335e9324a0abca5e9cb46dd7f4201542801c538a1eccf39e9f3e49" },
		func(p *confAIProof) { p.Policy = "9bd70e58e4690787e98df65e9a23526c0f1aa563826f8ec5f1a6527d7d828a30" },
		func(p *confAIProof) { p.Policy = strings.Repeat("b", 64) },
	} {
		client := newConfAIClient()
		tr := client.Transport.(*confAITransport)
		tr.cache = &confAICache{verify: func(context.Context, string) ([]byte, error) {
			p := confAITestProof()
			change(&p)
			return json.Marshal(p)
		}}
		tr.dial = func(context.Context, string, string) (net.Conn, error) {
			t.Error("unauthorized dial")
			return nil, errConfAI
		}
		resp, err := client.Post(confAIBase+"/chat/completions", "application/json", strings.NewReader("{}"))
		if resp != nil || !errors.Is(err, errConfAI) {
			t.Fatalf("invalid proof accepted: %v", err)
		}
	}
}

func TestConfAIEndpointBoundary(t *testing.T) {
	client := newConfAIClient()
	tr := client.Transport.(*confAITransport)
	tr.cache = &confAICache{verify: func(context.Context, string) ([]byte, error) {
		t.Error("unexpected attestation for unapproved request")
		return nil, errConfAI
	}}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Host = "other.example" },
		func(r *http.Request) { r.Response = &http.Response{StatusCode: 307} },
		func(r *http.Request) { r.URL.Host = "other.example" },
		func(r *http.Request) { r.URL.Scheme = "http" },
		func(r *http.Request) { r.URL.Path = "/v1/models" },
		func(r *http.Request) { r.URL.RawQuery = "redirect=yes" },
		func(r *http.Request) { r.Method = http.MethodGet },
	} {
		r, err := http.NewRequest(http.MethodPost, confAIBase+"/chat/completions", nil)
		if err != nil {
			t.Fatal(err)
		}
		if approvedProviderURL(r.URL) {
			t.Fatal("generic HTTPS may not access the attested origin")
		}
		change(r)
		if _, err := tr.RoundTrip(r); !errors.Is(err, errProviderEgress) {
			t.Fatal("unapproved request passed transport guard")
		}
	}
}

// singleflight panics again in a goroutine of its own, which nobody could recover.
func TestAVerifierThatPanicsIsAProofThatFailed(t *testing.T) {
	panics := func() { panic("private-content") }
	confAI := confAICache{verify: func(context.Context, string) ([]byte, error) { panics(); return nil, nil }}
	if _, err := confAI.get(t.Context()); !errors.Is(err, errConfAI) {
		t.Fatalf("err=%v", err)
	}
	phala := phalaCache{verify: func(context.Context, []byte) ([]byte, error) { panics(); return nil, nil }}
	if _, err := phala.get(t.Context()); err == nil || strings.Contains(err.Error(), "private-content") {
		t.Fatalf("err=%v", err)
	}
}

func TestConfAICache(t *testing.T) {
	var calls atomic.Int32
	p := confAITestProof()
	c := confAICache{verify: func(_ context.Context, previous string) ([]byte, error) {
		calls.Add(1)
		p.Previous = previous
		return json.Marshal(p)
	}}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			result, err := c.get(t.Context())
			if err != nil || !c.valid(result) || time.Until(result.Expires) > time.Minute {
				t.Error("invalid binding")
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("concurrent refreshes")
	}
	c.invalidate(c.last)
	p.Head, p.Policy = strings.Repeat("c", 64), strings.Repeat("d", 64)
	p.Revision++
	if result, err := c.get(t.Context()); err != nil || result.Previous != confAIHead || result.Policy != p.Policy {
		t.Fatal("rejecting a verified rotation")
	}
	c.invalidate(c.last)
	p.Head = strings.Repeat("e", 64)
	p.Revision--
	if _, err := c.get(t.Context()); err == nil {
		t.Fatal("accepted rollback after invalidation")
	}
}

func TestConfAIManagedOnly(t *testing.T) {
	body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}}}
	old, next := confAITestRoute(), confAITestRoute1214()
	if !confAIRoute(old, body) || !confAIRoute(next, body) {
		t.Fatal("approved route rejected")
	}
	next.UpstreamModel = old.UpstreamModel
	if confAIRoute(next, body) {
		t.Fatal("accepted a mismatched native model")
	}
	next = confAITestRoute1214()
	next.EndpointID = old.EndpointID
	if confAIRoute(next, body) {
		t.Fatal("accepted a mismatched billing endpoint")
	}
	for _, change := range []func(*InvokeOptions){
		func(o *InvokeOptions) { o.Provider = "other" },
		func(o *InvokeOptions) { o.Model = "other" },
		func(o *InvokeOptions) { o.UpstreamModel = "other" },
		func(o *InvokeOptions) { o.UsageType = "BYOK" },
		func(o *InvokeOptions) { o.ProviderAPIKey = "user" },
		func(o *InvokeOptions) { o.EndpointID = "other" },
	} {
		o := confAITestRoute()
		change(&o)
		if confAIRoute(o, body) {
			t.Fatal("incorrect managed scope")
		}
	}
	for _, kind := range []string{"image", "image_url", "input_image", "audio", "unknown"} {
		body.Messages[0].Content = []any{map[string]any{"type": kind}}
		if confAIRoute(confAITestRoute(), body) || confAIRoute(confAITestRoute1214(), body) {
			t.Fatal("media authorized")
		}
	}
	m := &multiClient{direct: newBootstrapDirectClients(map[string]string{"confidential-ai": "test"})}
	original, ok := m.direct["confidential-ai"].httpc.Transport.(*confAITransport)
	if !ok {
		t.Fatal("bootstrap did not install attested client")
	}
	strict := m.strictPQAdapter("/v1/chat/completions", "confidential-ai").(*openAICompatibleClient)
	pinned := strict.httpc.Transport.(*confAITransport)
	if pinned == original || pinned.cache != original.cache || pinned.roots == original.roots ||
		len(pinned.roots.CurvePreferences) != 1 || pinned.roots.CurvePreferences[0] != tls.X25519MLKEM768 {
		t.Fatal("strict PQ must restrict a separate attested handshake")
	}
	m.direct["confidential-ai"].httpc = defaultHTTPClient()
	if m.StrictPQClient("/v1/chat/completions", "confidential-ai") != nil {
		t.Fatal("ordinary transport accepted")
	}
}

func TestConfAIStreamContract(t *testing.T) {
	const unidentified = "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n"
	const usage = "data: {\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\n"
	const done = "data: [DONE]\n\n"
	start := strings.Replace(unidentified, "{", `{"model":"`+confAINative+`",`, 1)
	if err := translateChatStreamForModel(strings.NewReader(start+usage+done), io.Discard, "confidential-ai", strictChatStream, confAINative); err != nil {
		t.Fatalf("usage trailer without repeated model: %v", err)
	}
	next := strings.Replace(start, confAINative, confAINative1214, 1)
	for _, tc := range []struct{ native, stream string }{
		{confAINative1214, start + usage + done},
		{confAINative, next + usage + done},
		{confAINative1214, next + strings.Replace(usage, "{", `{"model":"`+confAINative+`",`, 1) + done},
		{"", start + usage + done},
	} {
		if err := translateChatStreamForModel(strings.NewReader(tc.stream), io.Discard, "confidential-ai", strictChatStream, tc.native); err == nil {
			t.Fatal("accepted a missing or mismatched dated model binding")
		}
	}
	for _, first := range []string{unidentified, strings.Replace(start, confAINative, "other", 1)} {
		var out bytes.Buffer
		if err := translateChatStreamForModel(strings.NewReader(first+usage+done), &out, "confidential-ai", strictChatStream, confAINative); err == nil || out.Len() != 0 {
			t.Fatal("emitted data without the approved model")
		}
	}
	for _, stream := range []string{
		start + done,
		start + "data: {\"model\":\"other\",\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1}}\n\n" + done,
	} {
		if err := translateChatStreamForModel(strings.NewReader(stream), io.Discard, "confidential-ai", strictChatStream, confAINative); err == nil {
			t.Fatal("accepted missing usage or a different model")
		}
	}
}

func TestConfAITLSDispatch(t *testing.T) {
	for _, tc := range []struct {
		name      string
		status    int
		wantCalls int32
	}{
		{"stream", 200, 1}, {"wrong-leaf", 200, 0}, {"expired-at-dial", 200, 0}, {"refused", 503, 1}, {"redirect", 307, 1},
		{"invalidated-after-tls", 200, 0}, {"permission-revoked", 200, 0},
		{"invalidated-during-permission", 200, 0},
		{"stream-1214", 200, 1}, {"wrong-revision-1214", 200, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			route := confAITestRoute()
			if strings.HasSuffix(tc.name, "-1214") {
				route = confAITestRoute1214()
			}
			var calls atomic.Int32
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/chat/completions" || r.Host != confAIHost ||
					r.Header.Get("X-C8s-Expect-Allowlist") != confAIPolicy ||
					r.Header.Get("X-C8s-Expect-Route") != strings.Repeat("b", 64) ||
					r.Header.Get("Authorization") != "Bearer fixture" || r.Header.Get("User-Agent") != "TrustedRouter/1.0" {
					t.Error("unexpected request metadata")
				}
				var body struct {
					Model     string
					Stream    bool
					MaxTokens int `json:"max_tokens"`
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.Model != route.UpstreamModel || !body.Stream || body.MaxTokens != 97 {
					t.Error("wrong model, stream mode or explicit token cap")
				}
				if tc.status != 200 {
					w.Header().Set("Location", "https://api.confidential.ai/v1/chat/completions")
					w.WriteHeader(tc.status)
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				responseModel := route.UpstreamModel
				if tc.name == "wrong-revision-1214" {
					responseModel = confAINative
				}
				_, _ = io.WriteString(w, `data: {"id":"x","model":"`+responseModel+`","choices":[{"delta":{"content":"ok"},"finish_reason":null}]}

data: {"id":"x","choices":[{"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}

data: [DONE]

`)
			}))
			defer s.Close()
			m := &multiClient{direct: newBootstrapDirectClients(map[string]string{"confidential-ai": "fixture"})}
			tr := m.direct["confidential-ai"].httpc.Transport.(*confAITransport)
			tr.roots.RootCAs = x509.NewCertPool()
			tr.roots.RootCAs.AddCert(s.Certificate())
			tr.roots.ServerName = "example.com"
			tr.cache = &confAICache{verify: func(context.Context, string) ([]byte, error) {
				p := confAITestProof()
				if tc.name != "wrong-leaf" {
					p.Leaf = fmt.Sprintf("%x", sha256.Sum256(s.Certificate().Raw))
				}
				return json.Marshal(p)
			}}
			tr.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != confAIHost+":443" {
					t.Error("wrong dial target")
				}
				if tc.name == "expired-at-dial" {
					tr.cache.invalidate(tr.cache.last)
				}
				return (&net.Dialer{}).DialContext(ctx, network, s.Listener.Addr().String())
			}
			req := &qtypes.OpenAIChatRequest{Model: route.Model}
			body := &qtypes.AnthropicMessagesRequest{
				Messages:  []qtypes.AnthropicMessage{{Role: "user", Content: "hi"}},
				MaxTokens: 97, MaxTokensExplicit: true,
			}
			var out bytes.Buffer
			ctx := t.Context()
			var connected, invalidated atomic.Bool
			hooked := tc.name == "invalidated-after-tls" || tc.name == "permission-revoked" || tc.name == "invalidated-during-permission"
			if hooked {
				ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
					connected.Store(true)
					if tc.name == "invalidated-after-tls" {
						tr.cache.invalidate(tr.cache.last)
					}
				}})
				if tc.name == "permission-revoked" {
					ctx = sendcheck.With(ctx, func() error {
						if connected.Load() {
							return errors.New("permission revoked")
						}
						return nil
					})
				}
				if tc.name == "invalidated-during-permission" {
					// A concurrent refusal invalidates the verdict while the
					// final check asks the original permission: the request
					// does not leave.
					ctx = sendcheck.With(ctx, func() error {
						if connected.Load() && invalidated.CompareAndSwap(false, true) {
							done := make(chan struct{})
							go func() {
								defer close(done)
								tr.cache.invalidate(tr.cache.last)
							}()
							<-done
						}
						return nil
					})
				}
			}
			err := m.InvokeStreaming(ctx, req, body, &out, route)
			if hooked && !connected.Load() {
				t.Fatal("fixture failed before the final send check")
			}
			if tc.name == "invalidated-during-permission" && !invalidated.Load() {
				t.Fatal("the verdict was not invalidated during the permission")
			}
			if calls.Load() != tc.wantCalls {
				t.Fatalf("saw %d calls, want %d", calls.Load(), tc.wantCalls)
			}
			if tc.name == "stream" || tc.name == "stream-1214" {
				if err != nil || !strings.Contains(out.String(), "content_block_delta") {
					t.Fatalf("stream failed: %v", err)
				}
			} else if err == nil || out.Len() != 0 {
				t.Fatal("did not fail closed")
			}
			if tc.status == 503 && !tr.cache.last.Expires.IsZero() {
				t.Fatal("kept refused session")
			}
		})
	}
}

// Opt-in public endpoint smoke. No credential is read and no inference can
// be billed. Exercise the actual verifier and TLS handshake, not a mock.
func TestConfAILiveHandshake(t *testing.T) {
	client := newConfAIClient()
	tr := client.Transport.(*confAITransport)
	if path := os.Getenv("TR_TEST_CONFAI_VERIFIER"); path != "" {
		tr.cache = &confAICache{verify: func(ctx context.Context, previous string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, path, previous)
			cmd.Env = []string{}
			return cmd.Output()
		}}
	} else if os.Getenv("TR_TEST_CONFAI_PACKAGED") != "1" {
		t.Skip("requires local verifier binary or packaged Linux gateway")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", confAIBase+"/chat/completions", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected unauthenticated rejection; status=%d", resp.StatusCode)
	}
	t.Logf("attested TLS handshake; revision=%d; no credential; status=%d", tr.cache.last.Revision, resp.StatusCode)
}

func TestConfAILiveInference(t *testing.T) {
	path := os.Getenv("TR_TEST_CONFAI_VERIFIER")
	mode := os.Getenv("TR_LIVE_CONFAI")
	if path == "" || (mode != "1" && mode != "1214") {
		t.Skip("requires local verifier and explicit paid smoke opt-in")
	}
	route := confAITestRoute()
	if mode == "1214" {
		route = confAITestRoute1214()
	}
	key := os.Getenv("CONFIDENTIAL_AI_API_KEY")
	if key == "" {
		t.Fatal("missing managed test credential")
	}
	client := newConfAIClient()
	tr := client.Transport.(*confAITransport)
	tr.cache = &confAICache{verify: func(ctx context.Context, previous string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, path, previous)
		cmd.Env = []string{}
		return cmd.Output()
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	const prompt = "Reply with just PONG."
	const limit = 128
	raw, err := json.Marshal(map[string]any{"model": route.UpstreamModel, "messages": []map[string]string{{"role": "user", "content": prompt}}, "max_tokens": limit, "stream": false})
	if err != nil {
		t.Fatal("encode")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, confAIBase+"/chat/completions", bytes.NewReader(raw))
	if err != nil {
		t.Fatal("build request")
	}
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(r)
	if err != nil {
		t.Fatalf("JSON transport failed (%T)", err)
	}
	defer resp.Body.Close()
	var result struct {
		Model   string
		Choices []struct {
			Message struct{ Content string }
			Finish  string `json:"finish_reason"`
		}
		Usage openAIStreamUsage
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&result) != nil ||
		result.Model != route.UpstreamModel || len(result.Choices) != 1 || result.Choices[0].Finish != "stop" ||
		!strings.Contains(strings.ToUpper(result.Choices[0].Message.Content), "PONG") ||
		result.Usage.PromptTokens <= 0 || result.Usage.CompletionTokens <= 0 ||
		result.Usage.TotalTokens != result.Usage.PromptTokens+result.Usage.CompletionTokens {
		t.Fatalf("JSON failed: status=%d model_match=%t choices=%d input=%d output=%d", resp.StatusCode, result.Model == route.UpstreamModel, len(result.Choices), result.Usage.PromptTokens, result.Usage.CompletionTokens)
	}
	t.Logf("JSON passed: exact model, input=%d output=%d", result.Usage.PromptTokens, result.Usage.CompletionTokens)
	m := &multiClient{direct: newBootstrapDirectClients(map[string]string{"confidential-ai": key})}
	m.direct["confidential-ai"].httpc = client
	n := limit
	req := &qtypes.OpenAIChatRequest{Model: route.Model, MaxTokens: &n}
	body := &qtypes.AnthropicMessagesRequest{Messages: []qtypes.AnthropicMessage{{Role: "user", Content: prompt}}, MaxTokens: limit, MaxTokensExplicit: true}
	var out bytes.Buffer
	if err := m.InvokeStreaming(ctx, req, body, &out, route); err != nil {
		var e *upstreamHTTPError
		if errors.As(err, &e) {
			t.Fatalf("stream failed status=%d", e.status)
		}
		t.Fatalf("stream failed (%T)", err)
	}
	var text strings.Builder
	var input, output int
	for _, line := range strings.Split(out.String(), "\n") {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var event struct {
			Type  string
			Delta struct{ Type, Text string }
			Usage struct {
				Input  int `json:"input_tokens"`
				Output int `json:"output_tokens"`
			}
		}
		if json.Unmarshal([]byte(line[6:]), &event) != nil {
			t.Fatal("bad internal SSE")
		}
		if event.Delta.Type == "text_delta" {
			text.WriteString(event.Delta.Text)
		}
		if event.Type == "message_delta" {
			input, output = event.Usage.Input, event.Usage.Output
		}
	}
	if input <= 0 || output <= 0 || !strings.Contains(strings.ToUpper(text.String()), "PONG") || !strings.Contains(out.String(), "event: message_stop") {
		t.Fatal("incomplete translated stream")
	}
	t.Logf("SSE passed: input=%d output=%d revision=%d", input, output, tr.cache.last.Revision)
}
