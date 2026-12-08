//go:build llm_multi

package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
)

const googleDecisionReply = `{"answers":{"refund":{"type":"noul","noul":0.99,"confidence":0.99},"route":{"type":"choice","choice":"billing","probabilities":{"billing":0.99,"shipping":0.01}},"urgency":{"type":"score","score":0.75,"probabilities":{"0":0.25,"1":0.75}}},"usage":{"total_input_tokens":189,"total_output_tokens":0,"total_tokens":189}}`

func TestGoogleDecisionWireAndMeter(t *testing.T) {
	req, specs := hostedRequest(t)
	req.Model = googleDecisionModel
	req.State = json.RawMessage("  \"charged twice\"  ")
	option := InvokeOptions{Provider: googleDecisionHost, UpstreamModel: "gemini-decision-1"}
	studio := newOpenAICompatible(googleDecisionHost, "fixture")
	calls := 0
	body, status := googleDecisionReply, 200
	studio.httpc = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != googleDecisionURL || r.Method != "POST" || r.Header.Get("x-goog-api-key") != "fixture" || r.Header.Get("Authorization") != "" {
			t.Fatal("wrong Google endpoint or credential")
		}
		var payload struct {
			Model     string
			Input     string
			Questions map[string]decide.Question
		}
		if json.NewDecoder(r.Body).Decode(&payload) != nil || payload.Model != "gemini-decision-1" || payload.Input != "charged twice" || payload.Questions["refund"].Type != "noul" {
			t.Fatal("wrong Decisions wire body")
		}
		var rubric map[string]string
		if json.Unmarshal(payload.Questions["refund"].Criteria, &rubric) != nil || len(rubric) != 1 || rubric["true_description"] != "asks for money back" {
			t.Fatal("wrong boolean rubric on Google's native endpoint")
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Location": []string{"https://other.invalid"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	m := &multiClient{googleAIStudio: studio}
	call := func(options InvokeOptions) (*DecideResponse, error) {
		return m.InvokeDecide(context.Background(), req, options)
	}
	got, err := call(option)
	if err != nil || got.InputTokens != 189 || got.OutputTokens != 0 {
		t.Fatalf("invalid result: %v", err)
	}
	if _, err = decide.Verify(specs, got.Answers); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{{`"total_input_tokens":189`, `"total_input_tokens":0`}, {`"total_output_tokens":0`, `"unexpected":0`}, {`"total_output_tokens":0`, `"total_output_tokens":1`}, {`"refund"`, `"different"`}, {`"noul":0.99`, `"noul":0.99,"noul":0.91`}} {
		body = strings.Replace(googleDecisionReply, pair[0], pair[1], 1)
		if _, err = call(option); err == nil {
			t.Fatal("accepted malformed or ambiguous receipt")
		}
	}
	body = strings.Replace(googleDecisionReply, `"total_tokens":189`, `"total_tokens":193`, 1)
	if _, err = call(option); err == nil {
		t.Fatal("accepted inconsistent usage total")
	}
	status = 307
	before := calls
	if _, err = call(option); err == nil || calls != before+1 {
		t.Fatal("followed redirect or accepted redirect as receipt")
	}
	before = calls
	for _, wrong := range []InvokeOptions{{Provider: "google-vertex"}, {Provider: "other"}, {Provider: googleDecisionHost, UpstreamModel: "different"}, {Provider: googleDecisionHost, ProviderAPIKey: "foreign"}, {Provider: googleDecisionHost, UsageType: "BYOK"}} {
		if _, err = call(wrong); err == nil || calls != before {
			t.Fatal("wrong route reached provider")
		}
	}
}
