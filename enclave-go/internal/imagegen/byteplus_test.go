package imagegen

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestBytePlusImageContract(t *testing.T) {
	const id = "bytedance-seed/seedream-5-0-pro"
	const upstream = "dola-seedream-5-0-pro-260628"
	resolved, err := Parse([]byte(`{"model":"` + id + `","prompt":"blue square"}`))
	if err != nil || resolved.Resolution != "2K" || resolved.Spec.FixedOutputPrices["2k"] != 90000 {
		t.Fatal("incorrect quote", err)
	}
	full := base64.StdEncoding.EncodeToString(testJPEGBytes(t, 2048, 2048))
	small := base64.StdEncoding.EncodeToString(testJPEGBytes(t, 1024, 1024))
	for _, tc := range []struct {
		name, model, image string
		count              int
		pass               bool
	}{
		{"correct", upstream, full, 1, true}, {"wrong-model", "alias", full, 1, false},
		{"wrong-size", upstream, small, 1, false}, {"wrong-count", upstream, full, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.String() != "https://ark.ap-southeast.bytepluses.com/api/v3/images/generations" || req.Method != "POST" || req.Header.Get("Authorization") != "Bearer fixture" {
					t.Fatal("incorrect upstream route")
				}
				var payload map[string]string
				if err := json.NewDecoder(req.Body).Decode(&payload); err != nil || len(payload) != 4 || payload["model"] != upstream || payload["size"] != "2048x2048" || payload["response_format"] != "b64_json" || payload["prompt"] != "blue square" {
					t.Fatal("invalid provider request", err)
				}
				receipt := fmt.Sprintf(`{"model":%q,"usage":{"generated_images":%d},"data":[{"b64_json":%q}]}`, tc.model, tc.count, tc.image)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(receipt)), Header: make(http.Header)}, nil
			})}
			reg := NewRegistry(ProviderKeys{BytePlus: "fixture"}, client)
			if _, err := reg.Generate(t.Context(), resolved, "unapproved", ""); err == nil || calls != 0 {
				t.Fatal("unexpected BYOK")
			}
			_, err := reg.Generate(t.Context(), resolved, "", "")
			if (err == nil) != tc.pass || calls != 1 {
				t.Fatal("incorrect delivery decision", err)
			}
		})
	}
}
