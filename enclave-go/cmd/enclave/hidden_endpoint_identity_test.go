package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// identityEndpointAccesses are the authorizations a non-chat endpoint is
// driven with: a public route and the private-proxy ones. Authorization
// refuses a custom model (410, retired) before an endpoint writes a reply,
// so those are checked where the authorization is handed in directly.
var identityEndpointAccesses = []string{"public", "private-proxy", "private-proxy-bare"}

// identityGateway answers authorize with auth and settle with the model and
// provider that served, and records each settle body.
func identityGateway(t *testing.T, auth *trustedrouter.Authorization, settles *[][]byte) *trustedrouter.Client {
	t.Helper()
	return trustedrouter.New("http://127.0.0.1:18080", "test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"data":{}}`
		switch r.URL.Path {
		case "/internal/gateway/authorize":
			encoded, _ := json.Marshal(map[string]any{"data": auth})
			body = string(encoded)
		case "/internal/gateway/settle":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			*settles = append(*settles, raw)
			body = fmt.Sprintf(`{"data":{"settled":true,"cost_microdollars":21,"model":%q,"provider":%q}}`, routedIdentityModel, routedIdentityProvider)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	})})
}

// identityReply reads one HTTP reply a handler wrote.
func identityReply(t *testing.T, out *bytes.Buffer) (int, []byte) {
	t.Helper()
	response, err := http.ReadResponse(bufio.NewReader(out), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, body
}

// assertNoIdentityLeak fails if a hidden reply names what served it.
func assertNoIdentityLeak(t *testing.T, body []byte, extra ...string) {
	t.Helper()
	for _, leak := range append(extra, upstreamIdentityLeaks...) {
		if bytes.Contains(body, []byte(leak)) {
			t.Fatalf("hidden reply leaked %q: %s", leak, body)
		}
	}
}

// A reply's model on a route that hides what serves it is hiddenRouteModel,
// else the model the client asked for, never the selected one. A public
// route keeps the authorization's response model or the selected model.
func TestPublicResponseModel(t *testing.T) {
	for _, tc := range []struct {
		access, want string
		auth         *trustedrouter.Authorization
	}{
		{"public", routedIdentityModel, &trustedrouter.Authorization{Model: routedIdentityModel}},
		{"public response model", "public/alias", &trustedrouter.Authorization{Model: routedIdentityModel, ResponseModel: "public/alias"}},
		{"no authorization", routedIdentityModel, nil},
		{"private-proxy", hiddenIdentityModel, &trustedrouter.Authorization{Model: routedIdentityModel, HidePublicMetadata: true, ResponseModel: hiddenIdentityModel}},
		{"private-proxy-bare", hiddenIdentityModel, &trustedrouter.Authorization{Model: routedIdentityModel, HidePublicMetadata: true}},
		{"custom-model", customIdentityModel, &trustedrouter.Authorization{Model: routedIdentityModel, CustomModel: &trustedrouter.CustomModel{ID: customIdentityModel}}},
		{"custom-blank", hiddenIdentityModel, &trustedrouter.Authorization{Model: routedIdentityModel, CustomModel: &trustedrouter.CustomModel{}}},
	} {
		if got := publicResponseModel(" "+hiddenIdentityModel+" ", routedIdentityModel, tc.auth); got != tc.want {
			t.Fatalf("%s: publicResponseModel = %q, want %q", tc.access, got, tc.want)
		}
	}
}

// X-OpenRouter-Metadata routing metadata on a hidden route names only the
// public model (nothing when the authorization names none) and provider
// "trustedrouter", in requested, every endpoint and the summary, with no
// gateway region or billing mode. A public route shows all of them.
func TestHiddenOpenRouterRoutingMetadata(t *testing.T) {
	for _, access := range identityAccesses("chat.completions") {
		auth, _ := identityAuthorization(access)
		auth.UsageType = "BYOK"
		// A fallback that failed, then the route that served.
		fallback := llm.InvokeOptions{Model: "identity-x-fallback", Provider: "provider-identity-x-fallback", EndpointID: "endpoint-identity-x-fallback"}
		served := llm.InvokeOptions{Model: routedIdentityModel, Provider: routedIdentityProvider, EndpointID: routedIdentityEndpoint}
		tracker := newSelectedRouteTracker()
		tracker.RecordCandidateAttempt(fallback)
		tracker.RecordCandidateAttempt(served)
		tracker.Select(served)
		for _, route := range []*selectedRouteTracker{nil, tracker} {
			metadata := openRouterRoutingMetadata(auth, route)
			encoded, _ := json.Marshal(metadata)
			endpoints, _ := metadata["endpoints"].(map[string]any)
			available, _ := endpoints["available"].([]map[string]any)
			if len(available) == 0 && access != "private-proxy-bare" {
				t.Fatalf("%s: no endpoints: %s", access, encoded)
			}
			if access == "public" {
				// Positive control: each field the hidden checks clear is set.
				if metadata["requested"] != routedIdentityModel || metadata["summary"] != "available="+fmt.Sprint(len(available))+", selected="+routedIdentityProvider || metadata["is_byok"] != true || metadata["gateway_region"] != identityRegion || !bytes.Contains(encoded, []byte(`"provider":"`+routedIdentityProvider+`"`)) || !bytes.Contains(encoded, []byte(`"model":"`+routedIdentityModel+`"`)) {
					t.Fatalf("public routing metadata = %s", encoded)
				}
				continue
			}
			assertNoIdentityLeak(t, encoded)
			want := identityPublicModel(access)
			if access == "private-proxy-bare" {
				want = ""
			}
			if metadata["requested"] != want || metadata["summary"] != fmt.Sprintf("available=%d, selected=trustedrouter", len(available)) {
				t.Fatalf("%s: routing metadata = %s", access, encoded)
			}
			for _, key := range []string{"is_byok", "gateway_region"} {
				if _, ok := metadata[key]; ok {
					t.Fatalf("%s: routing metadata has %s: %s", access, key, encoded)
				}
			}
			for _, endpoint := range available {
				if endpoint["provider"] != "trustedrouter" || endpoint["model"] != want {
					t.Fatalf("%s: endpoint = %v: %s", access, endpoint, encoded)
				}
			}
		}
	}
}

// Embeddings on a hidden route name the public model, not the routed one;
// settlement records the routed model as on a public route, byte for byte.
func TestHiddenEmbeddingsModel(t *testing.T) {
	settled := map[string]string{}
	for _, access := range identityEndpointAccesses {
		auth, requested := identityAuthorization(access)
		var settles [][]byte
		var out bytes.Buffer
		serveEmbeddings(context.Background(), &out, &fakeEmbeddingLLM{}, []byte(fmt.Sprintf(`{"model":%q,"input":"hi"}`, requested)), identityGateway(t, auth, &settles), true, "test-key", nil, "idem-identity", requestAttributionHeaders{}, "log-identity")
		status, body := identityReply(t, &out)
		var reply struct {
			Model string `json:"model"`
		}
		if err := json.Unmarshal(body, &reply); status != 200 || err != nil || len(settles) != 1 {
			t.Fatalf("%s: status %d, settles %d, %v: %s", access, status, len(settles), err, body)
		}
		var settle struct {
			SelectedModel string `json:"selected_model"`
		}
		if err := json.Unmarshal(settles[0], &settle); err != nil || settle.SelectedModel != routedIdentityModel {
			t.Fatalf("%s: settle = %s, %v", access, settles[0], err)
		}
		settled[access] = settleVaryingFields.ReplaceAllString(string(settles[0]), `"$1":""`)
		if access == "public" {
			if reply.Model != routedIdentityModel {
				t.Fatalf("public embeddings model = %q", reply.Model)
			}
			continue
		}
		assertNoIdentityLeak(t, body)
		if reply.Model != identityPublicModel(access) {
			t.Fatalf("%s: embeddings model = %q, want %q", access, reply.Model, identityPublicModel(access))
		}
	}
	for access, settle := range settled {
		if settle != settled["public"] {
			t.Fatalf("%s embeddings settle differs from public:\n%s\n%s", access, settle, settled["public"])
		}
	}
}

// Rerank on a hidden route names the model the client asked for and
// provider "trustedrouter"; settlement records the routed route as on a
// public one.
func TestHiddenRerankModelAndProvider(t *testing.T) {
	t.Setenv("TR_REQUEST_METADATA_ENFORCEMENT", "enforce")
	settled := map[string]string{}
	for _, access := range identityEndpointAccesses {
		auth, requested := identityAuthorization(access)
		auth.Provider, auth.UpstreamModel = "voyage", "rerank-identity-x"
		var settles [][]byte
		tokens := 7
		backend := &rerankBackend{response: &types.RerankResponse{InputTokens: &tokens, Results: []types.RerankResult{{Index: 0, RelevanceScore: 0.5}}}}
		var out bytes.Buffer
		serveRerank(context.Background(), &out, backend, []byte(fmt.Sprintf(`{"model":%q,"query":"q","documents":["d"]}`, requested)), identityGateway(t, auth, &settles), true, "test-key", "idem-identity", requestAttributionHeaders{}, "log-identity")
		status, body := identityReply(t, &out)
		var reply struct {
			Model    string `json:"model"`
			Provider string `json:"provider"`
		}
		if err := json.Unmarshal(body, &reply); status != 200 || err != nil || len(settles) != 1 {
			t.Fatalf("%s: status %d, settles %d, %v: %s", access, status, len(settles), err, body)
		}
		var settle struct {
			SelectedModel    string `json:"selected_model"`
			SelectedEndpoint string `json:"selected_endpoint"`
		}
		if err := json.Unmarshal(settles[0], &settle); err != nil || settle.SelectedModel != routedIdentityModel || settle.SelectedEndpoint != routedIdentityEndpoint {
			t.Fatalf("%s: settle = %s, %v", access, settles[0], err)
		}
		settled[access] = settleVaryingFields.ReplaceAllString(string(settles[0]), `"$1":""`)
		if access == "public" {
			if reply.Model != routedIdentityModel || reply.Provider != "voyage" {
				t.Fatalf("public rerank reply = %s", body)
			}
			continue
		}
		assertNoIdentityLeak(t, body, "voyage")
		if reply.Model != requested || reply.Provider != "trustedrouter" {
			t.Fatalf("%s: rerank reply = %s", access, body)
		}
	}
	for access, settle := range settled {
		if settle != settled["public"] {
			t.Fatalf("%s rerank settle differs from public:\n%s\n%s", access, settle, settled["public"])
		}
	}
}

// identityFailingLLM fails a stream with a provider error that names the
// provider and model.
type identityFailingLLM struct{}

func (identityFailingLLM) InvokeStreaming(context.Context, *types.OpenAIChatRequest, *types.AnthropicMessagesRequest, io.Writer, ...llm.InvokeOptions) error {
	return upstreamIdentityError{}
}

// A provider failure generating an image on a hidden route reads "upstream
// provider error"; a public route still carries the provider's message.
func TestHiddenImageProviderError(t *testing.T) {
	for _, access := range identityEndpointAccesses {
		auth, _ := identityAuthorization(access)
		var settles [][]byte
		var out bytes.Buffer
		serveImages(context.Background(), &out, identityFailingLLM{}, []byte(`{"model":"google/gemini-3.1-flash-image","prompt":"cat"}`), identityGateway(t, auth, &settles), "test-key", nil, "idem-identity", requestAttributionHeaders{}, "log-identity")
		status, body := identityReply(t, &out)
		if status < 400 || len(settles) != 0 {
			t.Fatalf("%s: status %d, settles %d: %s", access, status, len(settles), body)
		}
		if access == "public" {
			if !bytes.Contains(body, []byte(routedIdentityProvider)) || !bytes.Contains(body, []byte(upstreamIdentityModel)) {
				t.Fatalf("public image provider error lost its message: %s", body)
			}
			continue
		}
		assertNoIdentityLeak(t, body, "cannot serve")
		if !bytes.Contains(body, []byte(hiddenUpstreamErrorMessage)) {
			t.Fatalf("%s: image provider error not neutral: %s", access, body)
		}
	}
}
