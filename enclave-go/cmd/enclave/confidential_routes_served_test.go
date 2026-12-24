package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/byokcache"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

// downAtLLM is routesFakeLLM with providers that fail.
type downAtLLM struct {
	routesFakeLLM
	down []string
}

func (f *downAtLLM) InvokeStreaming(ctx context.Context, req *types.OpenAIChatRequest, body *types.AnthropicMessagesRequest, out io.Writer, options ...llm.InvokeOptions) error {
	if len(options) > 0 && slices.Contains(f.down, options[0].Provider) {
		f.note(options)
		return &upstreamerror.Error{Status: 529, Body: `{"error":{"message":"overloaded"}}`}
	}
	return f.routesFakeLLM.InvokeStreaming(ctx, req, body, out, options...)
}

// offeredFor are the control plane's candidates for model, from "provider
// upstream-model" each. One with " byok" after that needs a key of the caller's,
// which cannot be read here.
func offeredFor(model string, routes ...string) []any {
	offered := []any{}
	for _, route := range routes {
		provider, upstream, _ := strings.Cut(route, " ")
		upstream, byok := strings.CutSuffix(upstream, " byok")
		candidate := map[string]any{
			"endpoint_id": model + "@" + provider + "/prepaid", "model": model, "upstream_model": upstream,
			"provider": provider, "usage_type": "Credits",
		}
		if byok {
			candidate["endpoint_id"], candidate["usage_type"] = model+"@"+provider+"/byok", "BYOK"
			candidate["byok_provider"], candidate["byok_secret_ref"] = provider, "ref"
			candidate["byok_encrypted_secret"] = map[string]any{"algorithm": byokcache.AlgorithmV2}
		}
		offered = append(offered, candidate)
	}
	return offered
}

// TestAConfidentialRequestGoesToTheAdmittedRoutes: a request that asks for
// confidential providers alone is served when the control plane's catalog has a
// route that this build does not admit as one. Nothing goes to that route, also
// when the others fail, and the request is settled as the provider's that
// answered. When no route is admitted, or the request allows no fallbacks and is
// given several routes, it is refused as before. The privacy level has two names
// that the documentation uses, and both ask for the same.
func TestAConfidentialRequestGoesToTheAdmittedRoutes(t *testing.T) {
	for _, level := range []string{"confidential", "verified"} {
		t.Run(level, func(t *testing.T) { requestsGoToTheAdmittedRoutes(t, level) })
	}
}

func requestsGoToTheAdmittedRoutes(t *testing.T, level string) {
	const (
		tinfoil, maple = "tinfoil deepseek-v4-1-flash-1214", "maple deepseek-v4-1-flash-1214"
		newRoute       = "chutes deepseek-ai/DeepSeek-V4.1-Flash-1214-TEE"
		open           = "parasail parasail-deepseek"
		qwen, openQwen = "privatemode qwen3-embedding-4b", "deepinfra Qwen/Qwen3-Embedding-4B"
		nomic          = "tinfoil nomic-embed-text"
	)
	pause, detector := sleepBeforeTransientRetry, rampartRunner
	t.Cleanup(func() { sleepBeforeTransientRetry, rampartRunner = pause, detector })
	sleepBeforeTransientRetry = func(context.Context, time.Duration) error { return nil }
	rampartRunner = &privacyTestRunner{fail: true}
	provider := `"provider":{"min_privacy":"` + level + `"%s}}`
	chat := `{"model":"deepseek/deepseek-v4.1-flash-1214","stream":%t,"max_tokens":32,"messages":[{"role":"user","content":"hello"}],` + provider
	responses := `{"model":"deepseek/deepseek-v4.1-flash-1214","stream":%t,"max_output_tokens":32,"input":"hello",` + provider
	embeddings := `{"model":"%s","input":"hello",` + provider

	send := func(t *testing.T, path, body string, offered, down []string) (status int, answer string, given []string, calls []recordedCPCall) {
		t.Helper()
		isolateProviderCircuits(t)
		var request struct{ Model string }
		if err := json.Unmarshal([]byte(body), &request); err != nil {
			t.Fatal(err)
		}
		if request.Model == "" {
			request.Model = "openai/gpt-oss-20b"
		}
		first, _, _ := strings.Cut(offered[0], " ")
		cp := newSealedRecordingControlPlane(t, first, request.Model, false)
		cp.answerRouteCandidates(offeredFor(request.Model, offered...))
		backend := &downAtLLM{down: down}
		backend.inputTokens, backend.outputTokens, backend.text = 11, 13, "fine"
		server, client := net.Pipe()
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(15 * time.Second))
		served := make(chan struct{})
		go func() {
			defer close(served)
			serveOne(context.Background(), server, auth.New(nil), backend, nil, nil, cp.gateway(), nil)
		}()
		if _, err := fmt.Fprintf(client, "POST %s HTTP/1.1\r\nAuthorization: Bearer confidential-routes-bearer\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			path, len(body), body); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		_ = client.Close()
		select {
		case <-served:
		case <-time.After(15 * time.Second):
			t.Fatal("the request was answered but did not end")
		}
		// Once a refusal is answered, its key's account is looked up for the log.
		calls = slices.DeleteFunc(cp.snapshot(), func(call recordedCPCall) bool { return call.path == "/internal/gateway/validate" })
		return resp.StatusCode, string(raw), slices.Compact(slices.Concat(backend.given...)), calls
	}

	for _, request := range []struct {
		name, path, body string
		offered, down    []string
		given            []string
		settled          string
	}{
		{"chat", "/v1/chat/completions", fmt.Sprintf(chat, false, ""), []string{tinfoil, newRoute, maple}, nil, []string{"tinfoil"}, "tinfoil"},
		{"chat, a stream", "/v1/chat/completions", fmt.Sprintf(chat, true, ""), []string{tinfoil, newRoute, maple}, nil, []string{"tinfoil"}, "tinfoil"},
		{"chat, the new route first", "/v1/chat/completions", fmt.Sprintf(chat, false, ""), []string{newRoute, tinfoil, maple}, nil, []string{"tinfoil"}, "tinfoil"},
		{"chat, the first provider fails", "/v1/chat/completions", fmt.Sprintf(chat, false, ""), []string{tinfoil, newRoute, open, maple}, []string{"tinfoil"}, []string{"tinfoil", "maple"}, "maple"},
		{"chat, only one is left", "/v1/chat/completions", fmt.Sprintf(chat, false, ""), []string{newRoute, maple}, nil, []string{"maple"}, "maple"},
		{"responses", "/v1/responses", fmt.Sprintf(responses, false, ""), []string{newRoute, tinfoil, maple}, nil, []string{"tinfoil"}, "tinfoil"},
		{"responses, a stream", "/v1/responses", fmt.Sprintf(responses, true, ""), []string{newRoute, tinfoil, maple}, nil, []string{"tinfoil"}, "tinfoil"},
		{"messages", "/v1/messages", fmt.Sprintf(chat, false, ""), []string{newRoute, tinfoil, maple}, nil, []string{"tinfoil"}, "tinfoil"},
		{"messages, a stream", "/v1/messages", fmt.Sprintf(chat, true, ""), []string{newRoute, tinfoil, maple}, nil, []string{"tinfoil"}, "tinfoil"},
		{"embeddings", "/v1/embeddings", fmt.Sprintf(embeddings, "qwen/qwen3-embedding-4b", ""), []string{openQwen, qwen}, nil, []string{"privatemode"}, "privatemode"},
		{"embeddings, the caller's own key cannot be read", "/v1/embeddings", fmt.Sprintf(embeddings, "nomic-ai/nomic-embed-text", ""), []string{open, nomic + " byok", nomic}, nil, []string{"tinfoil"}, "tinfoil"},
	} {
		t.Run(request.name, func(t *testing.T) {
			status, answer, given, calls := send(t, request.path, request.body, request.offered, request.down)
			if status != http.StatusOK || !slices.Equal(given, request.given) {
				t.Fatalf("status = %d, given to %v, want 200 and %v: %s", status, given, request.given, answer)
			}
			var paths []string
			for _, call := range calls {
				paths = append(paths, call.path)
			}
			if want := []string{"/internal/gateway/authorize", "/internal/gateway/settle"}; !slices.Equal(paths, want) {
				t.Fatalf("control-plane calls = %v, want %v", paths, want)
			}
			endpoint, _ := calls[1].body["selected_endpoint"].(string)
			if model, provider, _ := strings.Cut(endpoint, "@"); provider != request.settled+"/prepaid" || calls[1].body["selected_model"] != model {
				t.Fatalf("settled as %q of %v, want %s's", endpoint, calls[1].body["selected_model"], request.settled)
			}
		})
	}
	alone := `,"allow_fallbacks":false`
	for _, request := range []struct {
		name, path, body string
		offered          []string
	}{
		{"chat, none is admitted", "/v1/chat/completions", fmt.Sprintf(chat, false, ""), []string{newRoute, open}},
		{"messages, none is admitted", "/v1/messages", fmt.Sprintf(chat, false, ""), []string{newRoute, open}},
		{"embeddings, none is admitted", "/v1/embeddings", fmt.Sprintf(embeddings, "qwen/qwen3-embedding-4b", ""), []string{openQwen}},
		{"chat without fallbacks, given two routes", "/v1/chat/completions", fmt.Sprintf(chat, false, alone), []string{newRoute, tinfoil}},
		{"responses without fallbacks, given two routes", "/v1/responses", fmt.Sprintf(responses, false, alone), []string{tinfoil, newRoute}},
		{"messages without fallbacks, given two routes", "/v1/messages", fmt.Sprintf(chat, false, alone), []string{newRoute, tinfoil}},
		{"embeddings without fallbacks, given two routes", "/v1/embeddings", fmt.Sprintf(embeddings, "qwen/qwen3-embedding-4b", alone), []string{openQwen, qwen}},
	} {
		t.Run(request.name, func(t *testing.T) {
			status, answer, given, calls := send(t, request.path, request.body, request.offered, nil)
			if status != http.StatusServiceUnavailable || len(given) != 0 || len(calls) != 2 || calls[0].path != "/internal/gateway/authorize" ||
				calls[1].path != "/internal/gateway/refund" || calls[1].body["error_type"] != "confidential_route_unavailable" {
				t.Fatalf("status = %d, given to %v, %d control-plane calls, want 503, none, and a refund: %s", status, given, len(calls), answer)
			}
			first, _, _ := strings.Cut(request.offered[0], " ")
			if endpoint, _ := calls[1].body["selected_endpoint"].(string); !strings.HasSuffix(endpoint, "@"+first+"/prepaid") {
				t.Fatalf("the refund names %q, want the authorization's own", endpoint)
			}
		})
	}

	// The pool of the level asks for it too, but only when it can run: not as a
	// fallback that the caller has switched off.
	const own = "parasail parasail-gpt-oss-20b"
	pool := `"trustedrouter/` + level + `"`
	for _, request := range []struct {
		name, models string
		asks         bool
	}{
		{"the pool as a fallback", `"model":"openai/gpt-oss-20b","models":[` + pool + `]`, true},
		{"the pool as a fallback that is switched off", `"model":"openai/gpt-oss-20b","models":[` + pool + `],"provider":{"allow_fallbacks":false}`, false},
		{"the pool as a fallback, all switched off", `"model":"openai/gpt-oss-20b","models":[` + pool + `],"allow_fallbacks":false`, false},
		{"the pool first in a list without fallbacks", `"models":[` + pool + `,"openai/gpt-oss-20b"],"provider":{"allow_fallbacks":false}`, true},
		{"the pool second in a list without fallbacks", `"models":["openai/gpt-oss-20b",` + pool + `],"provider":{"allow_fallbacks":false}`, false},
	} {
		for path, content := range map[string]string{
			"/v1/chat/completions": `"messages":[{"role":"user","content":"hello"}]`,
			"/v1/responses":        `"input":"hello"`,
		} {
			if path == "/v1/responses" && (strings.HasSuffix(request.models, `,"allow_fallbacks":false`) || !strings.HasPrefix(request.models, `"model"`)) {
				continue // Responses knows only the provider's field, and wants a model.
			}
			t.Run(request.name+", "+path, func(t *testing.T) {
				status, answer, given, _ := send(t, path, "{"+request.models+","+content+"}", []string{own}, nil)
				if request.asks && (status != http.StatusServiceUnavailable || len(given) != 0) {
					t.Fatalf("status = %d, given to %v, want 503 and none: %s", status, given, answer)
				}
				if !request.asks && (status != http.StatusOK || !slices.Equal(given, []string{"parasail"})) {
					t.Fatalf("status = %d, given to %v, want 200 and parasail: %s", status, given, answer)
				}
				// De-identification is refused at this level, before the request is
				// authorized. The detector here fails, so that ends the others too.
				_, answer, given, calls := send(t, path, "{"+request.models+`,"deidentify":true,`+content+"}", []string{own}, nil)
				if refused := strings.Contains(answer, "No verified private path"); refused != request.asks || len(given) != 0 || len(calls) != 0 {
					t.Fatalf("with deidentify: %d calls, given to %v, refused for the level: %t, want %t: %s", len(calls), given, refused, request.asks, answer)
				}
			})
		}
	}
}
