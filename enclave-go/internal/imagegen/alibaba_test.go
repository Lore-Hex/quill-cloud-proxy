package imagegen

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestAlibabaQuoteAndDelivery(t *testing.T) {
	const artifact = "https://dashscope-a717.oss-accelerate.aliyuncs.com/result.png?Expires=1"
	for _, tc := range []struct {
		model, upstream string
		price           int
	}{
		{"qwen/qwen-image-3", "qwen-image-3.0", 24754}, {"qwen/qwen-image-3-pro", "qwen-image-3.0-pro", 34380},
		{"qwen/qwen-image-2.1-pro", "qwen-image-2.1-pro", 35333},
		{"qwen/qwen-image-2.1-turbo", "qwen-image-2.1-turbo", 14133},
	} {
		for _, mode := range []string{"valid", "bad-host", "two-images", "bad-pixels"} {
			t.Run(tc.model+"/"+mode, func(t *testing.T) {
				resolved, err := Parse([]byte(fmt.Sprintf(`{"model":%q,"prompt":"circle"}`, tc.model)))
				if err != nil || resolved.Spec.FixedOutputPrices["1k"] != tc.price {
					t.Fatal("incorrect contract", err)
				}
				calls := 0
				client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					calls++
					var raw []byte
					switch calls {
					case 1:
						if req.Method != "POST" || req.URL.String() != alibabaImageEndpoint || req.Header.Get("Authorization") != "Bearer fixture" {
							t.Fatal("wrong credential target")
						}
						var payload struct {
							Model      string
							Parameters struct {
								Size string
								N    int
							}
						}
						if json.NewDecoder(req.Body).Decode(&payload) != nil || payload.Model != tc.upstream || payload.Parameters.N != 1 || payload.Parameters.Size != "1024*1024" {
							t.Fatal("wrong upstream contract")
						}
						link := artifact
						count := 1
						if mode == "bad-host" {
							link = "https://unreviewed.example/result.png"
						}
						if mode == "two-images" {
							count = 2
						}
						unit := fmt.Sprintf(`"output_image_count":%d,"input_image_count":0,"output_width":1024,"output_height":1024,"output_image_details":{"width":1024}`, count)
						if tc.upstream == "qwen-image-2.1-pro" || tc.upstream == "qwen-image-2.1-turbo" {
							unit = fmt.Sprintf(`"image_count":%d,"width":1024,"height":1024`, count)
						}
						raw = []byte(fmt.Sprintf(`{"output":{"choices":[{"finish_reason":"stop","message":{"content":[{"image":%q}]}}]},"usage":{%s}}`, link, unit))
					case 2:
						if req.Method != "GET" || req.URL.String() != artifact || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
							t.Fatal("wrong artifact request")
						}
						width := 1024
						if mode == "bad-pixels" {
							width = 32
						}
						raw, err = base64.StdEncoding.DecodeString(testPNG(t, width, 1024))
						if err != nil {
							t.Fatal(err)
						}
					default:
						t.Fatal("unexpected retry")
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw)), Header: make(http.Header)}, nil
				})}
				image, err := NewRegistry(ProviderKeys{Alibaba: "fixture"}, client).Generate(t.Context(), resolved, "", "id")
				if mode == "valid" {
					if err != nil || image == nil || len(image.Images) != 1 || image.Images[0].MediaType != "image/png" {
						t.Fatal("invalid result", err)
					}
				} else if err == nil || strings.Contains(err.Error(), "Expires=") {
					t.Fatal("invalid error handling")
				}
				if (mode == "bad-host" || mode == "two-images") && calls != 1 {
					t.Fatal("should reject before fetching")
				}
			})
		}
	}
}
