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

func TestNearSageDecision(t *testing.T) {
	req := basetenDecideRequest()
	req.Model = decide.Sage2
	opt := InvokeOptions{Provider: "near-ai", Model: req.Model, UpstreamModel: req.Model,
		EndpointID: req.Model + "@near-ai/prepaid", UsageType: "Credits"}
	client := newOpenAICompatibleAt(opt.Provider, nearCloudAPI, "test")
	m := &multiClient{nearDecision: client}
	valid := strings.Replace(basetenDecisionBody, basetenMammoth, "levanto-sage-2.1", 1)
	valid = strings.Replace(valid, `"output_tokens":3`, `"output_tokens":0`, 1)
	body := valid
	calls := 0
	// Stub the network below the real request policy, not the policy itself.
	client.httpc = lockProviderHTTPClient(&http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var wire DecideRequest
		if r.Method != "POST" || r.URL.String() != "https://cloud-api.near.ai/v1/systemone" ||
			r.Header.Get("Authorization") != "Bearer test" || json.NewDecoder(r.Body).Decode(&wire) != nil ||
			wire.Model != "levanto/sage2" || wire.Questions["red"].Type != "noul" {
			t.Fatal("wrong Sage protocol")
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})})
	resp, err := m.InvokeDecide(t.Context(), req, opt)
	if err != nil || resp.InputTokens != 231 || resp.OutputTokens != 0 || calls != 1 {
		t.Fatalf("valid Sage reply: %v", err)
	}
	specs, err := decide.Parse(req.Questions)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decide.Verify(specs, resp.Answers); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(valid, "levanto-sage-2.1", "levanto/sage-2", 1),
		strings.Replace(valid, `"input_tokens":231`, `"input_tokens":0`, 1),
		strings.Replace(valid, `"input_tokens":231`, `"input_tokens":32769`, 1),
		strings.Replace(valid, `,"output_tokens":0`, "", 1),
		strings.Replace(valid, `"output_tokens":0`, `"output_tokens":1`, 1),
	} {
		body = bad
		if _, err := m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrDecode {
			t.Fatalf("invalid reply: %v", err)
		}
	}
	before := calls
	for _, edit := range []func(*InvokeOptions){
		func(o *InvokeOptions) { o.EndpointID = "" },
		func(o *InvokeOptions) { o.UpstreamModel = "levanto/sage-2" },
		func(o *InvokeOptions) { o.ProviderAPIKey = "customer" },
		func(o *InvokeOptions) { o.Provider = "typesafe" },
		func(o *InvokeOptions) { o.UsageType = "BYOK" },
	} {
		bad := opt
		edit(&bad)
		if _, err := m.InvokeDecide(t.Context(), req, bad); DecideErrorClass(err) != DecideErrConfig || calls != before {
			t.Fatal("contacted upstream for invalid Sage route")
		}
	}
}
