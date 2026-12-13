//go:build llm_multi

package speech_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/speech"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"image/jpeg"
	"net/http"
	"os"
	"strings"
	"testing"
)

func TestLiveNativeMedia(t *testing.T) {
	if os.Getenv("TR_LIVE_FISH_GEMINI_MEDIA") != "1" {
		t.Skip("paid live media qualification")
	}
	g := os.Getenv("GEMINI_API_KEY")
	f := os.Getenv("FISH_AUDIO_API_KEY")
	if g == "" || f == "" {
		t.Fatal("missing media credential")
	}
	httpClient := llm.NewProviderHTTPClient()
	c := speech.New(httpClient, map[string]string{"google-ai-studio": g, "fish-audio": f})
	for _, m := range []string{"fish-audio/s3-pro", "fish-audio/s2-pro", "fish-audio/s2.1-pro", "fish-audio/drama-3", "google/gemini-2.5-flash-tts", "google/gemini-2.5-pro-tts", "google/gemini-3.1-flash-tts-preview"} {
		t.Run(m, func(t *testing.T) {
			voice := "default"
			if strings.HasPrefix(m, "google/") {
				voice = "Kore"
			}
			r, err := speech.Parse([]byte(`{"model":"` + m + `","input":"Hello from the café.","voice":"` + voice + `"}`))
			if err != nil {
				t.Fatal(err)
			}
			out, err := c.Generate(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Audio) < 1000 {
				t.Fatal("short response")
			}
			t.Log(len(out.Audio), out.InputTokens, out.OutputTokens)
		})
	}
	for _, model := range []string{"gemini-3.1-flash-lite-image", "gemini-3-pro-image"} {
		t.Run(model, func(t *testing.T) {
			ctx := context.Background()
			body, err := llm.BuildGeminiRequestShape(ctx, &types.OpenAIChatRequest{Model: "google/" + model, Messages: []types.OpenAIChatMessage{{Role: "user", Content: "A simple blue square on white."}}, ImageGeneration: true, ImageResolution: "1K", ImageAspectRatio: "1:1"}, nil, model)
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(ctx, "POST", "https://generativelanguage.googleapis.com/v1beta/models/"+model+":generateContent", bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("x-goog-api-key", g)
			req.Header.Set("Content-Type", "application/json")
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatal("image service unavailable")
			}
			defer resp.Body.Close()
			var d struct {
				ModelVersion string
				Candidates   []struct {
					Content struct {
						Parts []struct{ InlineData struct{ Data string } }
					}
				}
				UsageMetadata struct {
					CandidatesTokensDetails []struct {
						Modality   string
						TokenCount int
					}
				}
			}
			if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&d) != nil || d.ModelVersion != model || len(d.Candidates) != 1 || len(d.Candidates[0].Content.Parts) != 1 {
				t.Fatal("invalid image", resp.StatusCode)
			}
			detail := d.UsageMetadata.CandidatesTokensDetails
			if len(detail) != 1 || detail[0].Modality != "IMAGE" || detail[0].TokenCount != 1120 {
				t.Fatal("image meter mismatch")
			}
			b, err = base64.StdEncoding.DecodeString(d.Candidates[0].Content.Parts[0].InlineData.Data)
			if err != nil {
				t.Fatal(err)
			}
			im, err := jpeg.Decode(bytes.NewReader(b))
			if err != nil || im.Bounds().Dx() != 1024 || im.Bounds().Dy() != 1024 {
				t.Fatal("not a 1K JPEG")
			}
		})
	}
}
