package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type peanutPreviewClient struct {
	scriptedProviderStreamClient
	prepared, discarded atomic.Int32
}

func (p *peanutPreviewClient) PreparePeanut(ctx context.Context, _ *types.OpenAIChatRequest, _ string) (context.Context, func()) {
	p.prepared.Add(1)
	return ctx, func() { p.discarded.Add(1) }
}

func TestPeanutAuthorizationBarrier(t *testing.T) {
	for _, model := range []string{trustedrouter.PeanutModel, trustedrouter.WalnutModel} {
		t.Run(model, func(t *testing.T) { checkLocalBarrier(t, model) })
	}
}

func checkLocalBarrier(t *testing.T, model string) {
	t.Setenv("QUILL_USAGE_HEARTBEAT", "on")
	const validPeanut = `{"data":{"authorization_id":"auth_p","workspace_id":"ws_p","api_key_hash":"key_p","model":"hixtube/peanut","upstream_model":"vertex-0.6-15m-instruct-q4-0","endpoint_id":"hixtube/peanut@trustedrouter/prepaid","provider":"trustedrouter","usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`
	const bodyPeanut = `{"model":"hixtube/peanut","max_tokens":8,"stream":true,"messages":[{"role":"user","content":"synthetic"}],"provider":{"only":["hixtube"],"allow_fallbacks":false,"usage":"credits"}}`
	native := trustedrouter.LocalNative(model)
	valid := strings.NewReplacer(trustedrouter.PeanutModel, model, trustedrouter.PeanutNative, native).Replace(validPeanut)
	body := strings.Replace(bodyPeanut, trustedrouter.PeanutModel, model, 1)
	for _, tc := range []struct {
		name, header, reply string
		status              int
		prepared            int32
		success             bool
	}{
		{"approved", "", valid, 200, 1, true},
		{"no credits", "", `{"error":{"message":"insufficient credits","type":"insufficient_credits"}}`, 402, 1, false},
		{"wrong route", "", strings.Replace(valid, native, "different", 1), 200, 1, false},
		{"idempotent", "Idempotency-Key: explicit\r\n", valid, 200, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provider := &peanutPreviewClient{}
			var authorized atomic.Bool
			var authorizes, settles atomic.Int32
			conn := newScriptedConn(fmt.Sprintf("POST /v1/chat/completions HTTP/1.1\r\nAuthorization: Bearer test-peanut\r\n%sContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", tc.header, len(body), body), nil)
			provider.invoke = func(option llm.InvokeOptions, out io.Writer) error {
				if !authorized.Load() || option.EndpointID != trustedrouter.LocalEndpoint(model) {
					t.Error("premature or misdirected dispatch")
				}
				_, err := io.WriteString(out, providerStreamTestResponse)
				return err
			}
			tr := trustedrouter.New("https://trustedrouter.com", "internal", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/internal/gateway/authorize":
					authorizes.Add(1)
					if provider.prepared.Load() != tc.prepared || conn.writes.Len() != 0 || len(provider.endpoints()) != 0 {
						t.Error("invalid ordering before authorization")
					}
					authorized.Store(tc.success)
					return replayHTTPResponse(r, tc.status, tc.reply), nil
				case "/internal/gateway/validate":
					// Attribution of a rejected request cannot grant dispatch.
					return replayHTTPResponse(r, 200, `{"data":{"workspace_id":"ws_p","api_key_hash":"key_p"}}`), nil
				case "/internal/gateway/settle":
					settles.Add(1)
					return replayHTTPResponse(r, 200, `{"data":{"settled":true,"cost_microdollars":1}}`), nil
				case "/internal/gateway/refund":
					return replayHTTPResponse(r, 200, `{"data":{"refunded":true}}`), nil
				default:
					t.Errorf("unexpected path %s", r.URL.Path)
					return replayHTTPResponse(r, 404, "{}"), nil
				}
			})})
			serveOne(t.Context(), conn, auth.New(nil), provider, nil, nil, tr, nil)
			response, data := readHTTPResponseBody(t, bufio.NewReader(&conn.writes))
			if authorizes.Load() != 1 || provider.discarded.Load() != tc.prepared {
				t.Fatalf("authorize=%d discard=%d", authorizes.Load(), provider.discarded.Load())
			}
			if tc.success {
				if response.StatusCode != 200 || !strings.Contains(data, "data: [DONE]") || len(provider.endpoints()) != 1 || settles.Load() != 1 {
					t.Fatalf("status=%d dispatches=%d settles=%d", response.StatusCode, len(provider.endpoints()), settles.Load())
				}
			} else if response.StatusCode < 400 || strings.Contains(data, "data: ") || len(provider.endpoints()) != 0 || settles.Load() != 0 {
				t.Fatal("refused authorization returned output or settled")
			}
		})
	}
}
