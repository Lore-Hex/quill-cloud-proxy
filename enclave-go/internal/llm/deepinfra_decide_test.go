//go:build llm_multi

package llm

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
)

var drexTestModels = []string{"nace-ai/drex-max", "nace-ai/drex-max-finance", "nace-ai/drex-max-v2"}

func TestDrexRetiringModelsExcluded(t *testing.T) {
	for _, model := range []string{"nace-ai/drex-v2.0", "nace-ai/drex-v1.5", "nace-ai/drex-future"} {
		if host, _ := decide.ManagedDecision(model); host != "" || decide.IsHostedModel(model) {
			t.Fatal("unqualified hosted model:", model)
		}
	}
}

func TestManagedDecisionDispatch(t *testing.T) {
	for _, tc := range []struct{ model, host, native, endpoint string }{
		{"nace-ai/drex-max", "deepinfra", "nace-ai/drex-max", "https://api.deepinfra.com/v1/decisions"},
		{"nace-ai/drex-max-finance", "deepinfra", "nace-ai/drex-max-finance", "https://api.deepinfra.com/v1/decisions"},
		{"nace-ai/drex-max-v2", "deepinfra", "nace-ai/drex-max-v2", "https://api.deepinfra.com/v1/decisions"},
		{"nvidia/nemotron-3.5-decision-8b", "deepinfra", "nvidia/NVIDIA-Nemotron-3.5-Decision-8B-NVFP4", "https://api.deepinfra.com/v1/decisions"},
		{"upstage/solar-decide", "upstage", "solar-decide", "https://api.upstage.ai/v1/systemone"},
		{"upstage/solar-decide-flash", "upstage", "solar-decide-flash", "https://api.upstage.ai/v1/systemone"},
		{"jaredpalmer/kev-4b", "siliconflow", "Kev-4B", "https://api.siliconflow.com/v1/systemone"},
	} {
		model := tc.model
		req := basetenDecideRequest()
		req.Model = model
		opt := InvokeOptions{Provider: tc.host, Model: model, UpstreamModel: tc.native, UsageType: "Credits"}
		client := newOpenAICompatible(tc.host, "test")
		m := &multiClient{}
		switch tc.host {
		case "deepinfra":
			m.deepinfra = client
		case "siliconflow":
			m.siliconflow = client
		default:
			m.direct = map[string]*openAICompatibleClient{tc.host: client}
		}
		calls := 0
		body := strings.ReplaceAll(basetenDecisionBody, basetenMammoth, tc.native)
		if tc.native == decide.NemotronDecisionNative {
			body = strings.Replace(body, `"noul":0.99`, `"noul":0.99,"probabilities":{"yes":0.99,"no":0.01}`, 1)
		}
		valid := body
		client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Method != "POST" || r.URL.String() != tc.endpoint || r.Header.Get("Authorization") != "Bearer test" {
				t.Fatal("incorrect provider request")
			}
			var wire DecideRequest
			if err := json.NewDecoder(r.Body).Decode(&wire); err != nil || wire.Model != tc.native || wire.Questions["red"].Type != "noul" || wire.Questions["color"].Type != "choice" || wire.Questions["score"].Type != "score" {
				t.Fatal("incorrect wire payload")
			}
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		got, err := m.InvokeDecide(t.Context(), req, opt)
		if err != nil || got.InputTokens != 231 || got.OutputTokens != 3 || calls != 1 {
			t.Fatalf("%s: answer or usage contract failed: %v", model, err)
		}
		specs, err := decide.Parse(req.Questions)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = decide.Verify(specs, got.Answers); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{strings.Replace(valid, tc.native, "other", 1), strings.Replace(valid, `"input_tokens":231`, `"input_tokens":0`, 1), strings.Replace(valid, `,"output_tokens":3`, "", 1), strings.Replace(valid, `"output_tokens":3`, `"output_tokens":-1`, 1)} {
			body = bad
			if _, err = m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrDecode {
				t.Fatalf("invalid identity or usage admitted: %v", err)
			}
		}
		if tc.native == decide.NemotronDecisionNative {
			for _, bad := range []string{
				strings.Replace(valid, `"noul":0.99`, `"noul":0.01`, 1),
				strings.Replace(valid, `"no":0.01`, `"no":0.9`, 1),
				strings.Replace(valid, `"no":0.01`, `"other":0.01`, 1),
				strings.Replace(valid, `"no":0.01`, `"no":0.01,"maybe":0`, 1),
				strings.Replace(valid, `"input_tokens":231`, `"input_tokens":131073`, 1),
			} {
				body = bad
				if _, err = m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrDecode {
					t.Fatal("invalid Nemotron distribution or usage accepted")
				}
			}
			body = strings.Replace(valid, `"noul":0.99`, `"noul":0.99,"choice":"yes"`, 1)
			got, err = m.InvokeDecide(t.Context(), req, opt)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = decide.Verify(specs, got.Answers); decide.ViolationKind(err) != decide.KindType {
				t.Fatal("contradictory boolean accepted")
			}
		}
		before := calls
		for _, change := range []func(*InvokeOptions){func(o *InvokeOptions) { o.Provider = "baseten" }, func(o *InvokeOptions) { o.UpstreamModel = "other" }, func(o *InvokeOptions) { o.Model = "other" }, func(o *InvokeOptions) { o.UsageType = "BYOK" }, func(o *InvokeOptions) { o.ProviderAPIKey = "unexpected" }} {
			bad := opt
			change(&bad)
			if _, err = m.InvokeDecide(t.Context(), req, bad); DecideErrorClass(err) != DecideErrConfig {
				t.Fatal("bad route admitted")
			}
		}
		req.Images = []string{"not-sent"}
		if _, err = m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrConfig || calls != before {
			t.Fatal("unsupported request reached transport")
		}
	}
}
