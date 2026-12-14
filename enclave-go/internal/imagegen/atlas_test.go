package imagegen

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestAtlasFourOutputsOneCharge(t *testing.T) {
	for _, id := range []string{"midjourney/niji-8", "midjourney/v8.1", "midjourney/v8.2"} {
		r, err := Parse([]byte(`{"model":"` + id + `","prompt":"a boat","size":"1024x1024"}`))
		if err != nil || r.N != 4 || r.Spec.UpstreamID != id+"/text-to-image" ||
			r.FixedProviderCostMicrodollars() != 85714 || r.FixedCustomerCostMicrodollars() != 90429 {
			t.Fatalf("%s: wrong image contract: %+v %v", id, r, err)
		}
	}
	for _, extra := range []string{`"n":1`, `"n":5`, `"size":"2K"`, `"aspect_ratio":"2:1"`, `"output_format":"jpeg"`, `"provider":{"options":{"atlas-cloud":{"hd":true}}}`} {
		if _, err := Parse([]byte(`{"model":"midjourney/niji-8","prompt":"a boat",` + extra + `}`)); err == nil {
			t.Errorf("accepted %s", extra)
		}
	}
	for _, p := range []string{"scene --hd", "test --niji 6", "test \u2014q 4", strings.Repeat("a", 1025)} {
		if _, err := Parse([]byte(`{"model":"midjourney/niji-8","prompt":"` + p + `"}`)); err == nil {
			t.Error("unsafe flag or oversize prompt accepted")
		}
	}
}

func atlasTestRequest(t *testing.T) *ResolvedRequest {
	t.Helper()
	r, err := Parse([]byte(`{"model":"midjourney/niji-8","prompt":"a boat","n":4,"metadata":{"internal":"private"}}`))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAtlasGenerate(t *testing.T) {
	r := atlasTestRequest(t)
	png := "data:image/png;base64," + testPNG(t, 1024, 1024)
	calls := 0
	reg := NewRegistry(ProviderKeys{AtlasCloud: "managed"}, &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.Host != "api.atlascloud.ai" || req.URL.Scheme != "https" || req.Header.Get("Authorization") != "Bearer managed" {
			t.Fatal("unexpected image destination or credential")
		}
		if calls < 3 {
			var payload map[string]any
			if req.Method != "POST" || json.NewDecoder(req.Body).Decode(&payload) != nil || !reflect.DeepEqual(payload, map[string]any{
				"model": "midjourney/niji-8/text-to-image", "prompt": "a boat", "aspect_ratio": "1:1", "enable_base64_output": true,
			}) {
				t.Fatal("unexpected provider payload")
			}
		}
		data := map[string]any{"model": r.Spec.UpstreamID, "id": "abc-123", "status": "processing"}
		switch {
		case calls == 1 && req.URL.Path == "/api/v1/model/calculate":
			data = map[string]any{"price": "0.085714"}
		case calls == 2 && req.URL.Path == "/api/v1/model/generateImage":
			data["urls"] = map[string]string{"get": "https://not-atlas.invalid/"}
		case calls == 3 && req.Method == "GET" && req.URL.Path == "/api/v1/model/prediction/abc-123":
			data["status"], data["charge_status"], data["price"] = "completed", "charged", "0.085714"
			data["outputs"] = []string{png, png, png, png}
		default:
			t.Fatal("unexpected Atlas request")
		}
		raw, err := json.Marshal(map[string]any{"code": 200, "data": data})
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})})
	if _, err := reg.Generate(t.Context(), r, "byok", ""); err == nil || calls != 0 {
		t.Fatal("BYOK must not be sent")
	}
	result, err := reg.Generate(t.Context(), r, "", "")
	if err != nil || calls != 3 || len(result.Images) != 4 || result.Images[3].MediaType != "image/png" {
		t.Fatalf("invalid Atlas job: calls=%d err=%v", calls, err)
	}
}

func TestAtlasRejectsChangedQuoteBeforePurchase(t *testing.T) {
	reg := NewRegistry(ProviderKeys{AtlasCloud: "managed"}, &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/api/v1/model/calculate" {
			t.Fatal("unquoted purchase")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"code":200,"data":{"price":"0.085715"}}`))}, nil
	})})
	if _, err := reg.Generate(t.Context(), atlasTestRequest(t), "", ""); err == nil {
		t.Fatal("accepted mismatched quote")
	}
}

func TestAtlasPendingAndInvalidReceipts(t *testing.T) {
	r := atlasTestRequest(t)
	var a atlasResponse
	a.Data.ID = "abc"
	a.Data.Model = r.Spec.UpstreamID
	a.Data.Status = "completed"
	a.Data.Charge = "pending"
	if v, err := a.result(r, "abc", 85714); v != nil || err != nil {
		t.Fatal("must wait for charge")
	}
	a.Data.Charge = "charged"
	a.Data.Price = "0.085714"
	png := "data:image/png;base64," + testPNG(t, 1024, 1024)
	a.Data.Outputs = []string{png, png, png, png}
	for _, change := range []func(*atlasResponse){
		func(p *atlasResponse) { p.Data.ID = "other" },
		func(p *atlasResponse) { p.Data.Model = "midjourney/v8.2/text-to-image" },
		func(p *atlasResponse) { p.Data.Charge = "refunded" },
		func(p *atlasResponse) { p.Data.Price = "0.085715" },
		func(p *atlasResponse) { p.Data.Outputs = nil },
		func(p *atlasResponse) { p.Data.Outputs = []string{"https://invalid.example/", png, png, png} },
		func(p *atlasResponse) {
			p.Data.Outputs = []string{"data:image/png;base64," + testPNG(t, 2, 2), png, png, png}
		},
	} {
		b := a
		change(&b)
		if v, err := b.result(r, "abc", 85714); v != nil || err == nil {
			t.Error("accepted invalid Atlas result")
		}
	}
}
