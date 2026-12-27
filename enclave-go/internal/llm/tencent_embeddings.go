package llm

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"unicode/utf8"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// TokenHub returns floats only. VL fuses all parts into ONE vector; never
// collapse an OpenAI batch, fan out a billable request, or forward media URLs.
var kinfraDimensions = map[string]int{
	"kinfra-text-embedding-0.6b": 1024,
	"kinfra-text-embedding-4b":   2560,
	"kinfra-vl-embedding-2b":     2048,
	"kinfra-vl-embedding-8b":     4096,
}

var ErrKinfraInput = errors.New("Kinfra requires text, float or base64 encoding and the native dimension; text models accept up to 128 nonempty strings of 2000 characters each, VL accepts one text input")

func prepareKinfraEmbedding(req *qtypes.EmbeddingRequest, native string, payload map[string]any) (string, error) {
	dim := kinfraDimensions[native]
	if dim == 0 || payload["model"] != native || req.Model != "tencent/"+native {
		return "", errors.New("llm/tencent: unsupported embedding model")
	}
	inputs := req.Inputs()
	if len(inputs) == 0 || len(inputs) > 128 || (req.Dimensions != nil && *req.Dimensions != dim) ||
		(req.EncodingFormat != "" && req.EncodingFormat != "float" && req.EncodingFormat != "base64") {
		return "", ErrKinfraInput
	}
	switch v := req.Input.(type) {
	case []any:
		if len(v) != len(inputs) {
			return "", ErrKinfraInput
		}
	case []string:
		if len(v) != len(inputs) {
			return "", ErrKinfraInput
		}
	}
	delete(payload, "dimensions")
	payload["encoding_format"] = "float"
	if native == "kinfra-vl-embedding-2b" || native == "kinfra-vl-embedding-8b" {
		if len(inputs) != 1 || utf8.RuneCountInString(inputs[0]) > 32768 {
			return "", ErrKinfraInput
		}
		payload["input"] = []map[string]string{{"type": "text", "text": inputs[0]}}
		return "/embeddings/multimodal", nil
	}
	for _, s := range inputs {
		if utf8.RuneCountInString(s) > 2000 {
			return "", ErrKinfraInput
		}
	}
	return "/embeddings", nil
}

func decodeKinfraEmbedding(resp *http.Response, req *qtypes.EmbeddingRequest, native string) (*qtypes.EmbeddingResponse, error) {
	if resp.StatusCode != http.StatusOK {
		return nil, &upstreamHTTPError{status: resp.StatusCode, body: "Tencent embedding request failed"}
	}
	var body struct {
		Model string          `json:"model"`
		Error json.RawMessage `json:"error"`
		Data  []struct {
			Index  *int            `json:"index"`
			Vector json.RawMessage `json:"embedding"`
		} `json:"data"`
		Usage struct {
			Prompt     int `json:"prompt_tokens"`
			Total      int `json:"total_tokens"`
			Completion int `json:"completion_tokens"`
			Details    struct {
				Text  int `json:"text_tokens"`
				Image int `json:"image_tokens"`
				Video int `json:"video_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
	}
	n, dim := len(req.Inputs()), kinfraDimensions[native]
	limit := int64(n*dim*32 + 4096)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	invalid := errors.New("llm/tencent: invalid embedding response")
	if err != nil || int64(len(raw)) > limit || json.Unmarshal(raw, &body) != nil || len(body.Error) != 0 ||
		body.Model != native || len(body.Data) != n || n == 0 || dim == 0 {
		return nil, invalid
	}
	u := body.Usage
	if u.Prompt <= 0 || u.Prompt > n*32768 || u.Total != u.Prompt || u.Completion != 0 ||
		u.Details.Text != u.Prompt || u.Details.Image != 0 || u.Details.Video != 0 {
		return nil, invalid
	}
	data := make([]qtypes.EmbeddingData, n)
	for i, row := range body.Data {
		if row.Index == nil || *row.Index != i {
			return nil, invalid
		}
		// Decoding null into float32 would silently turn it into zero.
		var values []*float32
		if json.Unmarshal(row.Vector, &values) != nil || len(values) != dim {
			return nil, invalid
		}
		var encoded []byte
		for _, v := range values {
			if v == nil {
				return nil, invalid
			}
			if req.EncodingFormat == "base64" {
				encoded = binary.LittleEndian.AppendUint32(encoded, math.Float32bits(*v))
			}
		}
		if encoded != nil {
			row.Vector, err = json.Marshal(base64.StdEncoding.EncodeToString(encoded))
			if err != nil {
				return nil, invalid
			}
		}
		data[i] = qtypes.EmbeddingData{Object: "embedding", Index: i, Embedding: row.Vector}
	}
	return &qtypes.EmbeddingResponse{Object: "list", Model: req.Model, Data: data,
		Usage: qtypes.EmbeddingUsage{PromptTokens: u.Prompt, TotalTokens: u.Total}}, nil
}
