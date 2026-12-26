package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/auth"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestAlignedRouteIsAnExplicitList(t *testing.T) {
	for _, tc := range []struct {
		method, path, route string
		aligned, ok         bool
	}{
		{"POST", "/v1/chat/completions", "/v1/chat/completions", false, false},
		{"POST", "/v1/alignedchat", "/v1/alignedchat", false, false},
		{"GET", "/v1/aligned/models", "/v1/models", true, true},
		{"OPTIONS", "/v1/aligned/models", "/v1/models", true, true},
		{"POST", "/v1/aligned/chat/completions", "/v1/chat/completions", true, true},
		{"POST", "/v1/aligned/responses", "/v1/responses", true, true},
		{"POST", "/v1/aligned/messages", "/v1/messages", true, true},
		{"GET", "/v1/aligned/chat/completions", "/v1/aligned/chat/completions", true, false},
		{"POST", "/v1/aligned/models", "/v1/aligned/models", true, false},
		{"POST", "/v1/aligned/batches", "/v1/aligned/batches", true, false},
		{"POST", "/v1/aligned/images", "/v1/aligned/images", true, false},
		{"POST", "/v1/aligned/aligned/chat/completions", "/v1/aligned/aligned/chat/completions", true, false},
		{"POST", "/v1/aligned/pq/chat/completions", "/v1/aligned/pq/chat/completions", true, false},
		{"GET", "/v1/aligned", "/v1/aligned", true, false},
	} {
		route, aligned, ok := alignedRoute(tc.method, tc.path)
		if aligned != tc.aligned || ok != tc.ok || route != tc.route {
			t.Errorf("%s %s = %q %v %v", tc.method, tc.path, route, aligned, ok)
		}
	}
}

func alignedCatalog(t *testing.T, body string) *trustedrouter.Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	return trustedrouter.New(server.URL, "internal", server.Client())
}

func getModels(gateway *trustedrouter.Client, path string) string {
	conn := newScriptedConn("GET "+path+" HTTP/1.1\r\nHost: api.trustedrouter.com\r\n\r\n", nil)
	serveOne(context.Background(), conn, nil, nil, nil, nil, gateway, nil)
	return conn.writes.String()
}

func TestAlignedModelsListsOnlyMarkedRows(t *testing.T) {
	gateway := alignedCatalog(t, `{"object":"list","data":[`+
		`{"id":"lab/good","trustedrouter":{"aligned":true}},`+
		`{"id":"x/uncensored","trustedrouter":{"aligned":false}},`+
		`{"id":"x/unmarked"}]}`)
	var list struct {
		Object string `json:"object"`
		Data   []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(httpBody(t, getModels(gateway, "/v1/aligned/models"))), &list); err != nil {
		t.Fatal(err)
	}
	if list.Object != "list" || len(list.Data) != 1 || list.Data[0].ID != "lab/good" {
		t.Fatalf("aligned list = %+v", list)
	}
	if all := getModels(gateway, "/v1/models"); !strings.Contains(all, "x/uncensored") || !strings.Contains(all, "x/unmarked") {
		t.Fatalf("the ordinary list changed: %s", all)
	}
}

func TestAlignedModelsNamesOnlyAlignedPoolMembers(t *testing.T) {
	gateway := alignedCatalog(t, `{"data":[`+
		`{"id":"trustedrouter/eu","name":"EU","trustedrouter":{"aligned":true,"tier":1,"auto_candidates":["lab/good","x/uncensored","x/unlisted"]}},`+
		`{"id":"lab/good","trustedrouter":{"aligned":true,"auto_candidates":null}},`+
		`{"id":"x/uncensored","trustedrouter":{"aligned":false}}]}`)
	const want = `{"data":[{"id":"trustedrouter/eu","name":"EU","trustedrouter":{"aligned":true,"auto_candidates":["lab/good"],"tier":1}},` +
		`{"id":"lab/good","trustedrouter":{"aligned":true,"auto_candidates":null}}]}`
	if got := strings.TrimSpace(httpBody(t, getModels(gateway, "/v1/aligned/models"))); got != want {
		t.Fatalf("got %s", got)
	}
}

func TestAlignedModelsFailsWhenTheControlPlaneMarksNone(t *testing.T) {
	out := getModels(alignedCatalog(t, `{"data":[{"id":"x/unmarked"}]}`), "/v1/aligned/models")
	if !strings.Contains(out, "503") || strings.Contains(out, "x/unmarked") {
		t.Fatal(out)
	}
}

func TestAlignedPathRefusesOtherAPIs(t *testing.T) {
	gateway := alignedCatalog(t, `{"data":[]}`)
	for _, target := range []string{"POST /v1/aligned/batches", "POST /v1/aligned/images", "GET /v1/aligned/key"} {
		conn := newScriptedConn(target+" HTTP/1.1\r\nHost: api.trustedrouter.com\r\nContent-Length: 2\r\n\r\n{}", nil)
		serveOne(context.Background(), conn, nil, nil, nil, nil, gateway, nil)
		if out := conn.writes.String(); !strings.Contains(out, "404 Not Found") {
			t.Errorf("%s: %s", target, out)
		}
	}
}

// TestAlignedRequestsAskTheControlPlane sends one request to each inference
// route and a control plane that does not know the rule. The field has to be
// on the wire, the request has to fail, and its hold has to be given back.
func TestAlignedRequestsAskTheControlPlane(t *testing.T) {
	for _, route := range []string{"chat/completions", "messages", "responses"} {
		for _, aligned := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s aligned=%v", route, aligned), func(t *testing.T) {
				var mu sync.Mutex
				var asked []any
				refunds := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					w.Header().Set("Content-Type", "application/json")
					switch {
					case strings.HasSuffix(r.URL.Path, "/authorize"):
						var body map[string]any
						_ = json.NewDecoder(r.Body).Decode(&body)
						asked = append(asked, body["aligned_only"])
						_, _ = io.WriteString(w, `{"data":{"authorization_id":"a1","model":"lab/good","provider":"openai","endpoint_id":"e1","usage_type":"Credits","request_metadata_version":1}}`)
					case strings.HasSuffix(r.URL.Path, "/refund"):
						refunds++
						_, _ = io.WriteString(w, `{"data":{}}`)
					default:
						_, _ = io.WriteString(w, `{"data":{}}`)
					}
				}))
				defer server.Close()
				base := "/v1/"
				if aligned {
					base = alignedPathPrefix
				}
				body := `{"model":"lab/good","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`
				if route == "responses" {
					body = `{"model":"lab/good","input":"hi"}`
				}
				conn := newScriptedConn(fmt.Sprintf("POST %s%s HTTP/1.1\r\nHost: api.trustedrouter.com\r\nAuthorization: Bearer sk-test\r\nContent-Length: %d\r\n\r\n%s", base, route, len(body), body), nil)
				gateway := trustedrouter.New(server.URL, "internal", server.Client())
				serveOne(context.Background(), conn, auth.New(nil), refusingLLM{t: t, allow: !aligned}, nil, nil, gateway, nil)
				mu.Lock()
				defer mu.Unlock()
				if len(asked) != 1 || (asked[0] == true) != aligned {
					t.Fatalf("authorize bodies carried %v; response %s", asked, conn.writes.String())
				}
				if out := conn.writes.String(); aligned && (!strings.Contains(out, "503") || refunds != 1) {
					t.Fatalf("refunds=%d response=%s", refunds, out)
				}
			})
		}
	}
}

// refusingLLM fails the test when an aligned request reaches a provider.
type refusingLLM struct {
	t     *testing.T
	allow bool
}

func (c refusingLLM) InvokeStreaming(context.Context, *types.OpenAIChatRequest, *types.AnthropicMessagesRequest, io.Writer, ...llm.InvokeOptions) error {
	if !c.allow {
		c.t.Error("an unanswered aligned-only request reached a provider")
	}
	return errors.New("no provider in this test")
}

func TestAlignedOnlyReachesSubcalls(t *testing.T) {
	var asked []any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/authorize") {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			asked = append(asked, body["aligned_only"])
			_, _ = io.WriteString(w, `{"data":{"authorization_id":"a1","model":"lab/good","provider":"openai","endpoint_id":"e1","usage_type":"Credits","aligned_only":true}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{}}`)
	}))
	defer server.Close()
	gateway := trustedrouter.New(server.URL, "internal", server.Client())
	ctx := trustedrouter.WithAlignedOnly(context.Background())
	if _, err := gateway.AuthorizeWithRoute(ctx, "sk-test", &types.OpenAIChatRequest{Model: "lab/good"}, "fusion.panel"); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != true {
		t.Fatalf("subcall asked %v", asked)
	}
}

// An aligned-only request is offered fewer routes, so what it met must not
// decide for an ordinary request with the same key and body.
func TestAlignedRequestsRememberRoutesApart(t *testing.T) {
	req := &types.OpenAIChatRequest{Model: "trustedrouter/eu"}
	key := func(ctx context.Context) string {
		return providerRouteMemoryKey(ctx, "sk-test", "chat.completions", req)
	}
	ordinary, aligned := key(context.Background()), key(trustedrouter.WithAlignedOnly(context.Background()))
	if ordinary == "" || aligned == "" || ordinary == aligned {
		t.Fatalf("ordinary %q, aligned %q", ordinary, aligned)
	}
}

func TestAlignedPolyphemusDoesNotChargeForAnUnalignedPick(t *testing.T) {
	const row = `{"id":%q,"trustedrouter":{"supports_chat":true,"prepaid_available":true,"aligned":%t}}`
	catalog := fmt.Sprintf(`{"data":[`+row+`,`+row+`]}`, "lab/good", true, "x/uncensored", false)
	for _, tc := range []struct {
		pick, final       string
		settled, refunded int
	}{
		{"lab/good", "lab/good", 1, 0},
		{"x/uncensored", "trustedrouter/auto", 0, 1},
	} {
		selector := selectionStub(func(context.Context, string, llm.SelectionControls, string) (*llm.ModelSelection, error) {
			return &llm.ModelSelection{Model: tc.pick}, nil
		})
		gateway, req := &selectionGatewayStub{catalog: catalog}, selectionTestRequest()
		if _, err := preparePolyphemus(trustedrouter.WithAlignedOnly(context.Background()), req, gateway, selector, "key", "test"); err != nil {
			t.Fatal(err)
		}
		if req.Model != tc.final || gateway.settled != tc.settled || gateway.refunded != tc.refunded {
			t.Errorf("%s: model %s, settled %d, refunded %d", tc.pick, req.Model, gateway.settled, gateway.refunded)
		}
	}
	// A conversation pinned to a model that is not aligned chooses again.
	calls := 0
	selector := selectionStub(func(context.Context, string, llm.SelectionControls, string) (*llm.ModelSelection, error) {
		calls++
		return &llm.ModelSelection{Model: "lab/good"}, nil
	})
	req := pinnedHistoryRequest("x/uncensored")
	if _, err := preparePolyphemus(trustedrouter.WithAlignedOnly(context.Background()), req, &selectionGatewayStub{catalog: catalog}, selector, "key", "test"); err != nil {
		t.Fatal(err)
	}
	if calls != 1 || req.Model != "lab/good" {
		t.Fatalf("pinned: calls %d, model %s", calls, req.Model)
	}
}
