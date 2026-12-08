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

var drexTestModels = []string{"nace-ai/drex-max", "nace-ai/drex-max-finance"}

func TestDrexRetiringModelsExcluded(t *testing.T) {
	for _, model := range []string{"nace-ai/drex-v2.0", "nace-ai/drex-v1.5", "nace-ai/drex-future"} {
		if decide.IsDrexModel(model) || decide.IsHostedModel(model) {
			t.Fatal("unqualified hosted model:", model)
		}
	}
}

func TestDrexDispatch(t *testing.T) {
	for _, model := range drexTestModels {
		req := basetenDecideRequest()
		req.Model = model
		opt := InvokeOptions{Provider: "deepinfra", Model: model, UpstreamModel: model, UsageType: "Credits"}
		client := newOpenAICompatible("deepinfra", "test")
		m := &multiClient{deepinfra: client}
		calls := 0
		body := strings.ReplaceAll(basetenDecisionBody, basetenMammoth, model)
		valid := body
		client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.Method != "POST" || r.URL.String() != "https://api.deepinfra.com/v1/decisions" || r.Header.Get("Authorization") != "Bearer test" {
				t.Fatal("incorrect provider request")
			}
			var wire DecideRequest
			if err := json.NewDecoder(r.Body).Decode(&wire); err != nil || wire.Model != model || wire.Questions["red"].Type != "noul" || wire.Questions["color"].Type != "choice" || wire.Questions["score"].Type != "score" {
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
		for _, bad := range []string{strings.Replace(valid, model, "other", 1), strings.Replace(valid, `"input_tokens":231`, `"input_tokens":0`, 1), strings.Replace(valid, `,"output_tokens":3`, "", 1), strings.Replace(valid, `"output_tokens":3`, `"output_tokens":-1`, 1)} {
			body = bad
			if _, err = m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrDecode {
				t.Fatalf("invalid identity or usage admitted: %v", err)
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
