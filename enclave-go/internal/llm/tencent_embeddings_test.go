//go:build llm_multi

package llm

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func kinfraResponse(model string, dim int) string {
	return fmt.Sprintf(`{"model":%q,"data":[{"index":0,"embedding":[1.25%s]}],"usage":{"prompt_tokens":21,"total_tokens":21,"prompt_tokens_details":{"text_tokens":21}}}`, model, strings.Repeat(",0", dim-1))
}

func TestTencentKinfraWire(t *testing.T) {
	for _, tc := range []struct {
		model string
		dim   int
		vl    bool
	}{
		{"kinfra-text-embedding-0.6b", 1024, false}, {"kinfra-text-embedding-4b", 2560, false},
		{"kinfra-vl-embedding-2b", 2048, true}, {"kinfra-vl-embedding-8b", 4096, true},
	} {
		for _, format := range []string{"float", "base64"} {
			t.Run(tc.model+"/"+format, func(t *testing.T) {
				req := &qtypes.EmbeddingRequest{Model: "tencent/" + tc.model, Input: "example", EncodingFormat: format, Dimensions: &tc.dim}
				client := &http.Client{Transport: byokRoundTripFunc(func(r *http.Request) (*http.Response, error) {
					path, input := "/v1/embeddings", `["example"]`
					if tc.vl {
						path += "/multimodal"
						input = `[{"text":"example","type":"text"}]`
					}
					var b map[string]json.RawMessage
					if r.URL.String() != "https://tokenhub-intl.tencentcloudmaas.com"+path || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer synthetic" || json.NewDecoder(r.Body).Decode(&b) != nil || len(b) != 3 || string(b["input"]) != input || string(b["encoding_format"]) != `"float"` || string(b["model"]) != `"`+tc.model+`"` {
						t.Fatal("incorrect wire contract")
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(kinfraResponse(tc.model, tc.dim)))}, nil
				})}
				got, err := invokeOpenAICompatibleEmbeddings(t.Context(), client, "tencent", directBaseURL("tencent"), "synthetic", req, tc.model)
				if err != nil || got.Model != req.Model || got.Usage.PromptTokens != 21 || got.Usage.TotalTokens != 21 || len(got.Data) != 1 {
					t.Fatalf("invalid result: %v", err)
				}
				if format == "base64" {
					var s string
					if err := json.Unmarshal(got.Data[0].Embedding, &s); err != nil {
						t.Fatal(err)
					}
					raw, err := base64.StdEncoding.DecodeString(s)
					if err != nil || len(raw) != tc.dim*4 || string(raw[:4]) != "\x00\x00\xa0\x3f" {
						t.Fatal("not little endian f32")
					}
				} else {
					var v []float32
					if json.Unmarshal(got.Data[0].Embedding, &v) != nil || len(v) != tc.dim || v[0] != 1.25 {
						t.Fatal("bad floats")
					}
				}
			})
		}
	}
}

func TestKinfraRejectsUnsupportedInputsBeforeIO(t *testing.T) {
	const vl = "kinfra-vl-embedding-2b"
	const text = "kinfra-text-embedding-4b"
	d := 256
	client := &http.Client{Transport: byokRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected I/O"); return nil, nil })}
	for _, req := range []qtypes.EmbeddingRequest{
		{Model: "tencent/" + vl, Input: []string{"a", "b"}},
		{Model: "tencent/" + vl, Input: []any{"text", map[string]string{"type": "image"}}},
		{Model: "tencent/" + text, Input: []string{"a", ""}},
		{Model: "tencent/" + text, Input: strings.Repeat("a", 2001)},
		{Model: "tencent/" + text, Input: "hi", Dimensions: &d},
		{Model: "tencent/" + text, Input: "hi", EncodingFormat: "int8"},
	} {
		_, err := invokeOpenAICompatibleEmbeddings(t.Context(), client, "tencent", directBaseURL("tencent"), "synthetic", &req, strings.TrimPrefix(req.Model, "tencent/"))
		if !errors.Is(err, ErrKinfraInput) {
			t.Errorf("expected invalid input: %v", err)
		}
	}
}

func TestKinfraRejectsMismatchedOutputs(t *testing.T) {
	const native = "kinfra-vl-embedding-2b"
	req := &qtypes.EmbeddingRequest{Model: "tencent/" + native, Input: "example"}
	good := kinfraResponse(native, 2048)
	for _, change := range [][2]string{{"1.25", "null"}, {"1.25", "1,2"}, {native, "other"}, {`"index":0`, `"index":1`}, {`"text_tokens":21`, `"text_tokens":20,"image_tokens":1`}, {`"total_tokens":21`, `"total_tokens":22`}} {
		resp := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Replace(good, change[0], change[1], 1)))}
		if _, err := decodeKinfraEmbedding(resp, req, native); err == nil {
			t.Fatalf("accepted malformed response: %s", change[1])
		}
	}
	calls := 0
	client := &http.Client{Transport: byokRoundTripFunc(func(*http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://example.invalid"}}, Body: http.NoBody}, nil
	})}
	if _, err := invokeOpenAICompatibleEmbeddings(t.Context(), client, "tencent", directBaseURL("tencent"), "synthetic", req, native); err == nil || calls != 1 {
		t.Fatal("redirect not rejected")
	}
}
