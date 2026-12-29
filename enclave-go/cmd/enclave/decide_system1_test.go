package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

func system1TestImage(t *testing.T) string {
	t.Helper()
	var data bytes.Buffer
	if err := png.Encode(&data, image.NewRGBA(image.Rect(0, 0, 128, 128))); err != nil {
		t.Fatal(err)
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(data.Bytes())
}

func TestSystem1DecisionLimitsBeforeInference(t *testing.T) {
	for _, model := range []string{"system1models/s1-fast", "system1models-eu/s1-fast", "decisionmodelsio/s1-fast", "decisionmodelsio-eu/s1-fast", "decisionmodelsio-eu/reax-1.5"} {
		for _, change := range []string{"two_questions", "oversized_state", "image_on_text", "remote_image", "bad_image", "two_images"} {
			t.Run(model+"/"+change, func(t *testing.T) {
				body := map[string]any{"model": model, "state": "red", "questions": map[string]any{"q": map[string]any{"type": "boolean", "instructions": "Red?"}}}
				switch change {
				case "two_questions":
					body["questions"].(map[string]any)["r"] = body["questions"].(map[string]any)["q"]
				case "oversized_state":
					body["state"] = strings.Repeat("x", 16384)
				case "image_on_text":
					body["images"] = []string{"data:image/png;base64,eA=="}
				case "remote_image":
					body["model"] = strings.Replace(model, "s1-fast", "s1-vision", 1)
					body["images"] = []string{"https://example.com/x.png"}
				case "bad_image":
					body["model"] = strings.Replace(model, "s1-fast", "s1-vision", 1)
					body["images"] = []string{"data:image/png;base64,eA=="}
				case "two_images":
					body["model"] = strings.Replace(model, "s1-fast", "s1-vision", 1)
					body["images"] = []string{"a", "b"}
				}
				raw, _ := json.Marshal(body)
				client := &fakeDecider{}
				status, _ := runDecide(t, client, string(raw))
				if status != 400 || client.seen != nil {
					t.Fatalf("invalid input reached inference: status=%d", status)
				}
			})
		}
	}
}

// Decision Models charges about seven times as much for a request with an image,
// and the control plane prices every model but s1-vision for text alone.
func TestSystem1TakesAnImageOnlyOnTheVisionModel(t *testing.T) {
	imageURL := system1TestImage(t)
	probability := 0.9
	for native, want := range map[string]int{
		"s1-vision": 200, "s1-vision-2": 400, "s1-fast": 400, "reax-1.5": 400, "another-lab/s1-vision": 400,
	} {
		for _, provider := range []string{"decisionmodelsio", "decisionmodelsio-eu"} {
			client := &fakeDecider{answers: map[string]decide.Answer{"q": {Type: decide.TypeBoolean, Probability: &probability}}}
			status, _ := runDecide(t, client, `{"model":"`+provider+`/`+native+`","state":"red","images":["`+imageURL+`"],"questions":{"q":{"type":"boolean","instructions":"Red?"}}}`)
			if status != want || (client.seen != nil) != (want == 200) {
				t.Errorf("%s/%s with an image: status %d, reached inference %v", provider, native, status, client.seen != nil)
			}
		}
	}
}

func TestTinfoilDecisionChoiceLimitBeforeInference(t *testing.T) {
	for _, size := range []string{"small", "medium", "large"} {
		for _, count := range []int{26, 27} {
			criteria := make(map[string]string, count)
			for i := 0; i < count; i++ {
				criteria[fmt.Sprintf("choice%d", i)] = "option"
			}
			body, _ := json.Marshal(map[string]any{
				"model": "tinfoil/decision-" + size, "state": "test",
				"provider": map[string]any{"only": []string{"tinfoil"}, "allow_fallbacks": false, "min_privacy": "trusted"},
				"questions": map[string]any{"q": map[string]any{
					"type": "choice", "instructions": "Choose", "criteria": criteria,
				}},
			})
			client := &fakeDecider{}
			model := "tinfoil/decision-" + size
			log := &controlPlaneLog{authorizationResponses: []string{fmt.Sprintf(
				`{"data":{"authorization_id":"a","model":%q,"endpoint_id":%q,"provider":"tinfoil","upstream_model":%q,"usage_type":"Credits"}}`,
				model, model+"@tinfoil/prepaid", "decision-"+size)}}
			server := fakeDecideControlPlane(t, log, "tinfoil")
			status, _ := rawDecide(t.Context(), client, trustedrouter.New(server.URL, "test", server.Client()), string(body))
			if count == 27 && (status != 400 || client.seen != nil || len(log.authorize) != 0) {
				t.Fatalf("over-limit request reached inference: %s, %d", size, status)
			}
			if count == 26 && client.seen == nil {
				t.Fatalf("valid choice limit rejected: %s, %d", size, status)
			}
		}
	}
}

func TestHostedSettlementUsesReportedInputExactlyOnce(t *testing.T) {
	imageURL := system1TestImage(t)
	for _, slug := range []string{"system1models", "system1models-eu", "decisionmodelsio", "decisionmodelsio-eu", "regolo", "tinfoil"} {
		for _, fail := range []bool{false, true} {
			model := slug + "/s1-vision"
			upstream := "s1-vision"
			reportedInput := 4444
			images := `,"images":["` + imageURL + `"]`
			if slug == "regolo" {
				model = "cloudflare/clef-flash"
				upstream = "clef-flash"
				reportedInput = 140
				images = ""
			}
			if slug == "tinfoil" {
				model, upstream, reportedInput, images = "tinfoil/decision-small", "decision-small", 307, ""
			}
			endpoint := model + "@" + slug + "/prepaid"
			authorizations, settlements, refunds := 0, 0, 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				if strings.Contains(string(raw), "PRIVATE-STATE") {
					t.Error("prompt leaked to control plane")
				}
				var body map[string]any
				_ = json.Unmarshal(raw, &body)
				switch r.URL.Path {
				case "/internal/gateway/authorize":
					authorizations++
					_, _ = fmt.Fprintf(w, `{"data":{"authorization_id":"a","workspace_id":"w","api_key_hash":"k","model":%q,"endpoint_id":%q,"provider":%q,"upstream_model":%q,"usage_type":"Credits","limit_usage_type":"Credits","route_candidates":[]}}`, model, endpoint, slug, upstream)
				case "/internal/gateway/settle":
					settlements++
					if body["actual_input_tokens"] != float64(reportedInput) || body["actual_output_tokens"] != float64(0) || body["selected_endpoint"] != endpoint {
						t.Errorf("incorrect settlement: %#v", body)
					}
					_, _ = fmt.Fprint(w, `{"data":{"settled":true,"generation_id":"g","cost_microdollars":20}}`)
				case "/internal/gateway/refund":
					refunds++
					_, _ = fmt.Fprint(w, `{"data":{"refunded":true}}`)
				default:
					t.Errorf("unexpected control-plane path: %s", r.URL.Path)
				}
			}))
			probability := 0.9
			backend := &cancellingDecider{tokens: reportedInput, answers: map[string]decide.Answer{"q": {Type: decide.TypeBoolean, Probability: &probability}}}
			if fail {
				backend.answers = nil
			}
			status, _ := rawDecide(context.Background(), backend, trustedrouter.New(server.URL, "test", server.Client()), `{"model":"`+model+`","state":"PRIVATE-STATE"`+images+`,"questions":{"q":{"type":"noul","instructions":"Red?"}}}`)
			server.Close()
			if authorizations != 1 || settlements+refunds != 1 || (!fail && (status != 200 || settlements != 1)) || (fail && (status != 502 || refunds != 1)) {
				t.Fatalf("status=%d authorize=%d settle=%d refund=%d", status, authorizations, settlements, refunds)
			}
		}
	}
}

func TestSystem1MigrationAuthorizesAndSettlesOnlyEU(t *testing.T) {
	probability := 0.9
	for _, native := range []string{"s1-fast", "s1-fast-2", "s1-pro", "s1-pro-3"} {
		model := "decisionmodelsio-eu/" + native
		endpoint := model + "@decisionmodelsio-eu/prepaid"
		for _, prefix := range []string{"decisionmodelsio", "system1models", "system1models-eu", "decisionmodelsio-eu"} {
			requested := prefix + "/" + native
			for _, provider := range []string{"decisionmodelsio-eu", "decisionmodelsio"} {
				log := &controlPlaneLog{authorizationResponses: []string{fmt.Sprintf(
					`{"data":{"authorization_id":"a","model":%q,"provider":%q,"endpoint_id":%q,"upstream_model":%q,"usage_type":"Credits"}}`,
					model, provider, model+"@"+provider+"/prepaid", native)}}
				server := fakeDecideControlPlane(t, log, provider)
				client := &fakeDecider{answers: map[string]decide.Answer{"q": {Type: decide.TypeBoolean, Probability: &probability}}}
				body := `{"model":"` + requested + `","state":"PRIVATE-STATE","questions":{"q":{"type":"boolean","instructions":"Red?"}}}`
				status, _ := rawDecide(t.Context(), client, trustedrouter.New(server.URL, "test", server.Client()), body)
				if len(log.authorize) != 1 || log.authorize[0]["model"] != model {
					t.Fatalf("%s: did not authorize the EU model", requested)
				}
				if provider != "decisionmodelsio-eu" {
					if status != 503 || client.calls != 0 || log.refund != 1 || len(log.settle) != 0 {
						t.Fatalf("%s: accepted a Global route or failed to refund", requested)
					}
					continue
				}
				if status != 200 || client.calls != 1 || client.seen.Model != model || log.refund != 0 || len(log.settle) != 1 ||
					log.settle[0]["selected_model"] != model || log.settle[0]["selected_endpoint"] != endpoint {
					t.Fatalf("%s: incorrect EU invocation or settlement (HTTP %d)", requested, status)
				}
			}
		}
	}
	for _, id := range []string{"decisionmodelsio/s1-pro-2", "decisionmodelsio/reax-1.5", "another/s1-pro", "decisionmodelsio/s1-fast-3"} {
		if decide.CanonicalModel(id) != id || decide.MigratedDecisionNative(id) != "" {
			t.Errorf("unexpected migration of %q", id)
		}
	}
}

func TestSystem1UsesVerifiedHostedPath(t *testing.T) {
	probability := 0.9
	for _, model := range []string{"system1models/s1-fast", "system1models-eu/s1-pro", "system1models/s1-future", "decisionmodelsio/s1-fast", "decisionmodelsio-eu/s1-pro", "decisionmodelsio/s1-future", "decisionmodelsio-eu/reax-1.5", "decisionmodelsio/another-lab/decision-4b", "cloudflare/clef-flash"} {
		client := &fakeDecider{answers: map[string]decide.Answer{"q": {Type: decide.TypeBoolean, Probability: &probability}}}
		status, _ := runDecide(t, client, `{"model":"`+model+`","state":"red","questions":{"q":{"type":"noul","instructions":"Red?"}}}`)
		if status != 200 || client.seen == nil {
			t.Fatalf("hosted path not selected for %s: %d", model, status)
		}
	}
}
