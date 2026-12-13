package speech

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"mime"
)

// Fish's streaming writer starts both size fields at placeholders. Only
// rewrite that exact pair, on a fully buffered 44.1 kHz mono PCM response.
func finishFishWAV(b []byte) bool {
	n := len(b)
	if n <= 44 || n > MaxAudioBytes {
		return false
	}
	length := uint32(n)
	if n%2 != 0 || string(b[:4]) != "RIFF" ||
		!bytes.Equal(b[8:40], []byte("WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00data")) {
		return false
	}
	le := binary.LittleEndian
	size, data := le.Uint32(b[4:8]), le.Uint32(b[40:44])
	if size == 0xffffff24 && data == 0xffffff00 {
		le.PutUint32(b[4:8], length-8)
		le.PutUint32(b[40:44], length-44)
		return true
	}
	return size == length-8 && data == length-44
}

// generateContent reports modality breakdowns rather than Interactions steps.
// Fail before settlement if any output other than audio would enter the meter.
func decodePreviewAudio(raw []byte, spec Spec) (*Result, error) {
	type detail struct {
		Modality   string
		TokenCount int
	}
	var r struct {
		ModelVersion  string
		UsageMetadata struct {
			PromptTokenCount, CandidatesTokenCount, TotalTokenCount, ThoughtsTokenCount, CachedContentTokenCount, ToolUsePromptTokenCount int
			ServiceTier                                                                                                                   string
			PromptTokensDetails, CandidatesTokensDetails                                                                                  []detail
		}
		Candidates []struct {
			FinishReason string
			Content      struct {
				Parts []struct {
					InlineData struct{ MimeType, Data string }
					Text       string
				}
			}
		}
	}
	if json.Unmarshal(raw, &r) != nil || r.ModelVersion != spec.Upstream || len(r.Candidates) != 1 || r.Candidates[0].FinishReason != "STOP" || len(r.Candidates[0].Content.Parts) != 1 {
		return nil, errors.New("invalid Gemini preview completion")
	}
	u := r.UsageMetadata
	in, out := u.PromptTokenCount, u.CandidatesTokenCount
	if u.ServiceTier != "standard" || in < 1 || in > GeminiInputLimit || out < 1 || out > GeminiOutputLimit || u.TotalTokenCount != in+out ||
		u.ThoughtsTokenCount != 0 || u.CachedContentTokenCount != 0 || u.ToolUsePromptTokenCount != 0 ||
		len(u.PromptTokensDetails) != 1 || u.PromptTokensDetails[0] != (detail{"TEXT", in}) ||
		len(u.CandidatesTokensDetails) != 1 || u.CandidatesTokensDetails[0] != (detail{"AUDIO", out}) {
		return nil, errors.New("invalid Gemini preview usage")
	}
	part := r.Candidates[0].Content.Parts[0]
	mt, p, err := mime.ParseMediaType(part.InlineData.MimeType)
	if err != nil || mt != "audio/l16" || p["rate"] != "24000" || (p["channels"] != "" && p["channels"] != "1") || (p["codec"] != "" && p["codec"] != "pcm") || part.Text != "" {
		return nil, errors.New("invalid Gemini preview format")
	}
	audio, err := base64.StdEncoding.Strict().DecodeString(part.InlineData.Data)
	if err != nil || len(audio) == 0 || len(audio)%2 != 0 || len(audio) > MaxAudioBytes {
		return nil, errors.New("invalid Gemini preview PCM")
	}
	return &Result{Audio: audio, ContentType: "audio/pcm;rate=24000;channels=1", InputTokens: in, OutputTokens: out}, nil
}
