//go:build llm_multi

package llm

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestRerankMultiDispatch(t *testing.T) {
	for _, provider := range []string{"voyage", "cohere"} {
		calls := 0
		httpc := &http.Client{Transport: rerankTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != "/v1/rerank" && r.URL.Path != "/v2/rerank" {
				t.Error("wrong rerank endpoint")
			}
			raw := `{"data":[{"index":0,"relevance_score":0.5}],"usage":{"total_tokens":2}}`
			if provider == "cohere" {
				raw = `{"results":[{"index":0,"relevance_score":0.5}],"meta":{"billed_units":{"input_tokens":2}}}`
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
		})}
		m := &multiClient{voyage: &openAICompatibleClient{provider: "voyage", baseURL: "https://api.voyageai.com/v1", apiKey: "k", httpc: httpc}, cohere: &cohereClient{baseURL: cohereBaseURL, apiKey: "k", httpc: httpc}}
		resp, err := m.InvokeRerank(t.Context(), &qtypes.RerankRequest{Query: "q", Documents: []string{"d"}}, InvokeOptions{Provider: provider, UpstreamModel: "native-model", UsageType: "Credits"})
		if err != nil || calls != 1 || len(resp.Results) != 1 {
			t.Fatalf("dispatch %s: %v", provider, err)
		}
	}
	for _, provider := range []string{"voyage", "cohere", "jina", "privatemode", "tinfoil", "maple", "openai", "unknown"} {
		_, err := (&multiClient{}).InvokeRerank(t.Context(), &qtypes.RerankRequest{}, InvokeOptions{Provider: provider})
		if !errors.Is(err, ErrRerankUnsupported) {
			t.Fatal("unavailable provider must be unsupported")
		}
	}
}

func TestDeepInfraRerankWireAndReceipt(t *testing.T) {
	for _, native := range []string{"Qwen/Qwen3-Reranker-8B", "Qwen/Qwen3-Reranker-4B", "nvidia/llama-nemotron-rerank-vl-1b-v2", "nvidia/Nemotron-3.5-Rerank-8B-BF16"} {
		t.Run(native, func(t *testing.T) { testDeepInfraRerankWire(t, native) })
	}
}

func testDeepInfraRerankWire(t *testing.T, native string) {
	const origin = "https://api.deepinfra.com/v1/openai"
	calls := 0
	scores, want := "[0.1,0.99]", 0.99
	if native == nemotron35Rerank {
		scores, want = "[-1.381,0]", 0.5
	}
	client := &http.Client{Transport: rerankTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://api.deepinfra.com/v1/inference/"+native || r.Header.Get("Authorization") != "Bearer test" {
			t.Fatal("wrong recipient")
		}
		var p map[string][]string
		if json.NewDecoder(r.Body).Decode(&p) != nil || len(p) != 2 || strings.Join(p["queries"], "") != "q" || strings.Join(p["documents"], ",") != "a,b" {
			t.Fatal("wrong rerank payload")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"scores":` + scores + `,"input_tokens":161,"inference_status":{"tokens_input":161}}`))}, nil
	})}
	m := &multiClient{deepinfra: &openAICompatibleClient{provider: "deepinfra", baseURL: origin, apiKey: "test", httpc: client}}
	req := &qtypes.RerankRequest{Query: "q", Documents: []string{"a", "b"}}
	o := InvokeOptions{Model: strings.ToLower(native), UpstreamModel: native, Provider: "deepinfra", UsageType: "Credits"}
	got, err := m.InvokeRerank(t.Context(), req, o)
	if err != nil || got.InputTokens == nil || *got.InputTokens != 161 || len(got.Results) != 2 || got.Results[1].Index != 1 || got.Results[1].RelevanceScore != want || got.Results[0].RelevanceScore < 0 || got.Results[0].RelevanceScore >= want {
		t.Fatalf("bad receipt: %v", err)
	}
	for _, change := range []func(*InvokeOptions){
		func(a *InvokeOptions) { a.Model = "qwen/qwen3-reranker-0.6b" },
		func(a *InvokeOptions) { a.UpstreamModel = "unreviewed" },
		func(a *InvokeOptions) { a.UsageType = "BYOK" },
		func(a *InvokeOptions) { a.ProviderAPIKey = "customer" },
	} {
		bad := o
		change(&bad)
		if _, err := m.InvokeRerank(t.Context(), req, bad); err == nil {
			t.Fatal("unreviewed route was admitted")
		}
	}
	if calls != 1 {
		t.Fatal("invalid route reached provider")
	}
}

func TestDeepInfraRerankRejectsIncompleteUsageOrScores(t *testing.T) {
	for _, raw := range []string{
		`{"scores":[0.8]}`,
		`{"scores":[0.8],"input_tokens":10,"inference_status":{"tokens_input":9}}`,
		`{"scores":[null],"input_tokens":10,"inference_status":{"tokens_input":10}}`,
		`{"scores":[],"input_tokens":10,"inference_status":{"tokens_input":10}}`,
		`{"scores":[1.2],"input_tokens":10,"inference_status":{"tokens_input":10}}`,
	} {
		if _, err := parseDeepInfraRerank("Qwen/Qwen3-Reranker-4B", []byte(raw), 1); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestDeepInfraRerankRefusesRedirect(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: rerankTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": []string{"https://untrusted.example/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	option := InvokeOptions{Model: "qwen/qwen3-reranker-0.6b", UpstreamModel: "Qwen/Qwen3-Reranker-0.6B", UsageType: "Credits"}
	_, err := invokeRerank(t.Context(), client, "deepinfra", "https://api.deepinfra.com/v1/openai", "test", &qtypes.RerankRequest{Query: "q", Documents: []string{"a"}}, option)
	if calls != 1 || err == nil {
		t.Fatalf("redirect should fail on first call: calls=%d err=%v", calls, err)
	}
}

func TestRerankAdaptersListeners(t *testing.T) {
	for _, provider := range []string{"voyage", "cohere"} {
		t.Run(provider, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if r.URL.Path != "/rerank" || body["model"] != "native-model" || body["query"] != "q" {
					t.Error("request changed")
				}
				if provider == "voyage" {
					_, _ = io.WriteString(w, `{"data":[{"index":0,"relevance_score":0.5}],"usage":{"total_tokens":2}}`)
				} else {
					_, _ = io.WriteString(w, `{"results":[{"index":0,"relevance_score":0.5}],"meta":{"billed_units":{"input_tokens":2}}}`)
				}
			}))
			defer server.Close()
			m := &multiClient{voyage: &openAICompatibleClient{provider: "voyage", baseURL: server.URL, apiKey: "k", httpc: server.Client()}, cohere: &cohereClient{baseURL: server.URL, apiKey: "k", httpc: server.Client()}}
			_, err := m.InvokeRerank(t.Context(), &qtypes.RerankRequest{Query: "q", Documents: []string{"d"}}, InvokeOptions{Provider: provider, UpstreamModel: "native-model", UsageType: "Credits"})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
