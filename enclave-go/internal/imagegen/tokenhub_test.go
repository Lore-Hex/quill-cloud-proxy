package imagegen

import (
	"fmt"
	"testing"
)

func TestTokenHubImageBilling(t *testing.T) {
	for id, p := range tokenHubImages {
		t.Run(id, func(t *testing.T) {
			refs := ""
			if p.edit {
				refs = `,"input_references":[{"type":"image_url","image_url":{"url":"https://example.org/input.png"}}]`
			}
			r, err := Parse([]byte(fmt.Sprintf(`{"model":"tencent/%s","prompt":"test"%s}`, id, refs)))
			if err != nil {
				t.Fatal(err)
			}
			if r.N != 1 || r.Format != p.format || r.MaxOutputTokens() != p.limit || r.FixedCustomerCostMicrodollars() != 0 {
				t.Fatal("incorrect billing")
			}
			var j hubImageReply
			if err := decodeExactJSON([]byte(`{"data":[{"url":"https://invalid.example/test"}]}`), &j); err != nil {
				t.Fatal(err)
			}
			var registry Registry
			for _, meter := range []int{0, p.limit + 1, p.limit} {
				j.TokenHub.Tokens = meter
				if _, err := registry.hubResult(t.Context(), r, p, j); err == nil {
					t.Fatal("bad image accepted")
				}
			}
			if p.origin == "" {
				j.TokenHub.Tokens = 9759
				j.OutputFormat = "png"
				j.Data[0].Size = "1024x1024"
				j.Data[0].B64 = testPNG(t, 1024, 1024)
				got, err := registry.hubResult(t.Context(), r, p, j)
				if err != nil || got.Usage.OutputTokens != 9759 || got.Usage.TotalTokens != 9759 {
					t.Fatal("wrong variable meter", err)
				}
			}
		})
	}
}
