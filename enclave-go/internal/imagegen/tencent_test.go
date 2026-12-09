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

func TestTencentSquareImage(t *testing.T) {
	const artifact = "https://" + tencentImageHost + "/result.png?sig=secret"
	const model = "tencent/hy-image-v3.5-preview"
	resolved, err := Parse([]byte(fmt.Sprintf(`{"model":%q,"prompt":"square"}`, model)))
	if err != nil || resolved.Spec.FixedOutputPrices["1k"] != 24000 {
		t.Fatal("wrong quote", err)
	}
	for _, mode := range []string{"valid", "meter", "model", "origin", "missing", "redirect", "bad-pixels", "byok"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
				if calls == 1 {
					if req.URL.String() != tencentImageEndpoint || req.Method != "POST" || req.Header.Get("Authorization") != "Bearer fixture" {
						t.Fatal("credential target")
					}
					var payload struct{ Model, Size string }
					if json.NewDecoder(req.Body).Decode(&payload) != nil || payload.Model != "hy-image-v3.5-preview" || payload.Size != "1024x1024" {
						t.Fatal("wrong upstream contract")
					}
					version, link, count := tencentImageVersion, artifact, 15000
					switch mode {
					case "meter":
						count = 20000
					case "model":
						version = "other"
					case "origin":
						link = "https://" + tencentImageHost + ".invalid/result?sig=secret"
					case "missing":
						count = 0
					}
					resp.Body = io.NopCloser(strings.NewReader(fmt.Sprintf(`{"model":%q,"choices":[{"delta":{"image":{"url":%q,"width":1024,"height":1024}}}],"tokenhub_usage":{"total_tokens":%d}}`, version, link, count)))
				} else {
					if calls != 2 || req.URL.String() != artifact || req.Method != "GET" || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
						t.Fatal("unsafe artifact retrieval")
					}
					width := 1024
					if mode == "bad-pixels" {
						width = 32
					}
					if mode == "redirect" {
						resp.StatusCode = 302
						resp.Header.Set("Location", "https://invalid.example/")
					}
					resp.Body = io.NopCloser(base64.NewDecoder(base64.StdEncoding, strings.NewReader(testPNG(t, width, 1024))))
				}
				return resp, nil
			})}
			key := ""
			if mode == "byok" {
				key = "byok"
			}
			got, err := NewRegistry(ProviderKeys{Tencent: "fixture"}, client).Generate(t.Context(), resolved, key, "id")
			if mode == "valid" {
				if err != nil || got == nil || len(got.Images) != 1 || calls != 2 {
					t.Fatal("missing valid artifact", err)
				}
			} else if err == nil || strings.Contains(err.Error(), "sig=") || (mode == "byok" && calls != 0) ||
				(mode != "bad-pixels" && mode != "redirect" && calls > 1) {
				t.Fatal("unsafe failure")
			}
		})
	}
}
