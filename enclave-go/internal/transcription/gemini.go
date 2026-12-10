package transcription

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
)

func transcribeGemini(ctx context.Context, client *http.Client, key string, req *Request, spec Spec) (map[string]any, error) {
	if !req.batchOptionsAllowed() || req.AudioFormat != "wav" {
		return nil, errors.New("unsupported Gemini transcription input")
	}
	data, err := json.Marshal(map[string]any{
		"contents":         []any{map[string]any{"parts": []any{map[string]any{"inlineData": map[string]any{"mimeType": "audio/wav", "data": req.Audio}}}}},
		"generationConfig": map[string]int{"maxOutputTokens": MaxOutputTokens},
	})
	if err != nil {
		return nil, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, spec.URL, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	r.Header.Set("x-goog-api-key", key)
	r.Header.Set("Content-Type", "application/json")
	response, err := client.Do(r)
	if err != nil {
		return nil, errors.New("transcription transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, &ProviderError{response.StatusCode}
	}
	const limit = 4 << 20
	b, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	var wire struct {
		ModelVersion string
		Candidates   []struct {
			FinishReason string
			Content      struct{ Parts []struct{ Text *string } }
		}
		UsageMetadata struct {
			PromptTokenCount, CandidatesTokenCount, TotalTokenCount *int
			PromptTokensDetails                                     []struct {
				Modality   string
				TokenCount int
			}
			ServiceTier string
		}
	}
	if err != nil || len(b) > limit || decide.CheckNoDuplicateKeys(b) != nil || json.Unmarshal(b, &wire) != nil || wire.ModelVersion != spec.Upstream ||
		len(wire.Candidates) != 1 || wire.Candidates[0].FinishReason != "STOP" || len(wire.Candidates[0].Content.Parts) != 1 || wire.Candidates[0].Content.Parts[0].Text == nil {
		return nil, errors.New("incomplete Gemini transcription response")
	}
	m := wire.UsageMetadata
	if m.ServiceTier != "standard" || m.PromptTokenCount == nil || m.CandidatesTokenCount == nil || m.TotalTokenCount == nil ||
		len(m.PromptTokensDetails) != 1 || m.PromptTokensDetails[0].Modality != "AUDIO" || m.PromptTokensDetails[0].TokenCount != *m.PromptTokenCount ||
		*m.TotalTokenCount != *m.PromptTokenCount+*m.CandidatesTokenCount {
		return nil, errors.New("invalid Gemini transcription meter")
	}
	usage := TokenUsage{*m.PromptTokenCount, *m.CandidatesTokenCount}
	out := map[string]any{"text": *wire.Candidates[0].Content.Parts[0].Text, "_token_usage": usage}
	if _, err := TakeTokenUsage(out); err != nil {
		return nil, err
	}
	out["_token_usage"] = usage
	return out, nil
}
