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

func TestTencentSeedream(t *testing.T) {
	png := testPNG(t, 1024, 1024)
	for _, contract := range []struct {
		native, checkpoint string
		tokens, price      int
	}{
		{"seedream-image-v5.0-flash", "doubao-seedream-5-0-flash-260915", 11250, 18000},
		{"seedream-image-v5.5", "doubao-seedream-5-5-261028", 12500, 20000},
	} {
		request := func(n int) []byte {
			return []byte(fmt.Sprintf(`{"model":"tencent/%s","prompt":%q}`, contract.native, strings.Repeat("\u4e00", n)))
		}
		if _, err := Parse(request(601)); err == nil {
			t.Fatal("overlong prompt accepted")
		}
		resolved, err := Parse(request(600))
		if err != nil || resolved.Spec.FixedOutputPrices["1k"] != contract.price {
			t.Fatal("wrong quote", err)
		}
		for _, mode := range []string{"valid", "meter", "checkpoint", "format", "pixels", "missing", "multiple", "error", "redirect", "byok"} {
			t.Run(contract.native+"/"+mode, func(t *testing.T) {
				calls := 0
				client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					calls++
					var body map[string]string
					if calls != 1 || r.Method != "POST" || r.URL.String() != "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/si-image/generation" ||
						r.Header.Get("Authorization") != "Bearer fixture" || json.NewDecoder(r.Body).Decode(&body) != nil || len(body) != 5 ||
						body["model"] != contract.native || body["prompt"] != resolved.Request.Prompt || body["size"] != "1024x1024" ||
						body["response_format"] != "b64_json" || body["output_format"] != "png" {
						t.Fatal("unexpected Seedream request")
					}
					version, tokens, status := contract.checkpoint, contract.tokens, http.StatusOK
					item := map[string]string{"output_format": "png", "size": "1024x1024", "b64_json": png}
					output := []map[string]string{item}
					switch mode {
					case "meter":
						tokens++
					case "checkpoint":
						version = "other"
					case "format":
						item["output_format"] = "jpeg"
					case "pixels":
						item["b64_json"] = testPNG(t, 32, 1024)
					case "missing":
						delete(item, "b64_json")
						item["url"] = "https://invalid.example"
					case "multiple":
						output = append(output, item)
					case "error":
						item["error"] = "fixture-only"
					case "redirect":
						status = 302
					}
					data, err := json.Marshal(map[string]any{"model": version, "tokenhub_usage": map[string]int{"total_tokens": tokens}, "data": output})
					if err != nil {
						t.Fatal(err)
					}
					return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
				})}
				key := ""
				if mode == "byok" {
					key = "byok"
				}
				got, err := NewRegistry(ProviderKeys{Tencent: "fixture"}, client).Generate(t.Context(), resolved, key, "id")
				if mode == "valid" {
					if err != nil || got == nil || len(got.Images) != 1 || calls != 1 || got.Images[0].B64 != png {
						t.Fatal("missing Seedream output", err)
					}
				} else if err == nil || strings.Contains(err.Error(), "fixture-only") || (mode == "byok" && calls != 0) {
					t.Fatal("unsafe Seedream failure")
				}
			})
		}
	}
}

func TestTencentGAImage(t *testing.T) {
	resolved, err := Parse([]byte(`{"model":"tencent/hy-image-v3.5","prompt":"square"}`))
	if err != nil || resolved.Spec.FixedOutputPrices["1k"] != 24000 {
		t.Fatal("GA quote", err)
	}
	for _, mode := range []string{"valid", "partial", "meter", "checkpoint", "preview-host", "multiple", "redirect", "byok"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				resp := &http.Response{StatusCode: 200, Header: make(http.Header)}
				if calls == 1 {
					var body struct {
						Model, Size string
						Task        string `json:"task_type"`
						Multi       *bool  `json:"allow_auto_multi"`
						Messages    []struct{ Role, Content string }
					}
					if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer fixture" || r.URL.String() != "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/hunyuan-image/generation" ||
						json.NewDecoder(r.Body).Decode(&body) != nil || body.Model != "hy-image-v3.5" || body.Size != "1024x1024" || body.Task != "text2image" || body.Multi == nil || *body.Multi ||
						len(body.Messages) != 1 || body.Messages[0].Role != "user" || body.Messages[0].Content != "square" {
						t.Fatal("unexpected GA request")
					}
					status, version, host, meter := "succeeded", "HY-Image-3.5-Tob-v1.0", "cos.tj-global.qq.com", 15000
					switch mode {
					case "partial":
						status = "partial"
					case "meter":
						meter = 20000
					case "checkpoint":
						version = tencentImageVersion
					case "preview-host":
						host = tencentImageHost
					}
					choice := fmt.Sprintf(`{"delta":{"image":{"url":"https://%s/result.png?sig=secret","width":1024,"height":1024}}}`, host)
					if mode == "multiple" {
						choice += "," + choice
					}
					resp.Body = io.NopCloser(strings.NewReader(fmt.Sprintf(`{"model":%q,"status":%q,"usage":{"total_tokens":%d},"tokenhub_usage":{"total_tokens":15000},"choices":[%s]}`, version, status, meter, choice)))
				} else {
					if calls != 2 || r.URL.String() != "https://cos.tj-global.qq.com/result.png?sig=secret" || r.Method != "GET" || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
						t.Fatal("unexpected GA artifact request")
					}
					if mode == "redirect" {
						resp.StatusCode = 302
						resp.Header.Set("Location", "https://invalid.example/")
					}
					resp.Body = io.NopCloser(base64.NewDecoder(base64.StdEncoding, strings.NewReader(testPNG(t, 1024, 1024))))
				}
				return resp, nil
			})}
			key := ""
			if mode == "byok" {
				key = "fixture-byok"
			}
			got, err := NewRegistry(ProviderKeys{Tencent: "fixture"}, client).Generate(t.Context(), resolved, key, "id")
			if mode == "valid" {
				if err != nil || got == nil || len(got.Images) != 1 || calls != 2 {
					t.Fatal("missing GA output", err)
				}
			} else if err == nil || strings.Contains(err.Error(), "sig=") || (mode == "byok" && calls != 0) || (mode != "redirect" && calls > 1) {
				t.Fatal("unsafe GA failure")
			}
		})
	}
}
