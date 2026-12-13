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

func TestCloudflareClefDecision(t *testing.T) {
	for _, name := range []string{"clef-2", "clef", "clef-omni"} {
		t.Run(name, func(t *testing.T) { checkCloudflareClef(t, name) })
	}
}

func checkCloudflareClef(t *testing.T, name string) {
	model := "cloudflare/" + name
	native := "@cf/cloudflare/" + name
	const base = "https://api.cloudflare.com/client/v4/accounts/0123456789abcdef0123456789abcdef/ai/v1"
	opt := InvokeOptions{Model: model, Provider: cfDecisionHost, UpstreamModel: native, UsageType: "Credits", EndpointID: model + "@" + cfDecisionHost + "/prepaid"}
	req := basetenDecideRequest()
	req.Model = model
	valid := `{"success":true,"errors":[],"result":` + strings.NewReplacer(basetenMammoth, name, `"output_tokens":3`, `"output_tokens":0`).Replace(basetenDecisionBody) + "}"
	body := valid
	calls := 0
	status := 200
	client := &openAICompatibleClient{provider: cfDecisionHost, baseURL: base, apiKey: "test"}
	client.httpc = &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "POST" || r.URL.String() != strings.TrimSuffix(base, "/v1")+"/run/"+native || r.Header.Get("Authorization") != "Bearer test" || r.Header.Get("cf-aig-collect-log") != "false" || r.Header.Get("cf-aig-collect-log-payload") != "false" || r.Header.Get("cf-aig-skip-cache") != "true" || r.Header.Get("cf-aig-gateway-id") != "default" {
			t.Fatal("wrong route or privacy headers")
		}
		var wire DecideRequest
		if json.NewDecoder(r.Body).Decode(&wire) != nil || wire.Model != name || wire.Questions["red"].Type != "noul" {
			t.Fatal("wrong decision wire format")
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Location": []string{"https://example.invalid"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	m := &multiClient{cloudflareWorkersAI: client}
	got, err := m.InvokeDecide(t.Context(), req, opt)
	if err != nil || got.InputTokens != 231 || got.OutputTokens != 0 || calls != 1 {
		t.Fatalf("wrong meter or route: %v", err)
	}
	specs, err := decide.Parse(req.Questions)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decide.Verify(specs, got.Answers); err != nil {
		t.Fatal(err)
	}
	other := "clef"
	if name == other {
		other = "clef-2"
	}
	for _, bad := range []string{strings.Replace(valid, name, other, 1), strings.Replace(valid, "true", "false", 1), strings.Replace(valid, `"errors":[]`, `"errors":[{}]`, 1), strings.Replace(valid, `,"output_tokens":0`, "", 1), strings.Replace(valid, `"output_tokens":0`, `"output_tokens":1`, 1), strings.Replace(valid, `"input_tokens":231`, `"input_tokens":65537`, 1)} {
		body = bad
		if _, err = m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrDecode {
			t.Fatal("accepted invalid envelope, identity or meter")
		}
	}
	status = 307
	_, err = m.InvokeDecide(t.Context(), req, opt)
	if code, ok := DecideErrorStatus(err); !ok || code != 307 {
		t.Fatal("followed redirect or lost HTTP status")
	}
	n := calls
	for _, change := range []func(*InvokeOptions){func(o *InvokeOptions) { o.Provider = "other" }, func(o *InvokeOptions) { o.UpstreamModel = "other" }, func(o *InvokeOptions) { o.UsageType = "BYOK" }, func(o *InvokeOptions) { o.ProviderAPIKey = "other" }} {
		bad := opt
		change(&bad)
		if _, err = m.InvokeDecide(t.Context(), req, bad); DecideErrorClass(err) != DecideErrConfig {
			t.Fatal("accepted ineligible route")
		}
	}
	req.Images = []string{"not-sent"}
	if _, err = m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrConfig {
		t.Fatal("accepted unqualified images")
	}
	req.Images = nil
	client.baseURL = "https://example.invalid/ai/v1"
	if _, err = m.InvokeDecide(t.Context(), req, opt); DecideErrorClass(err) != DecideErrConfig || n != calls {
		t.Fatal("sent ineligible request")
	}
}
