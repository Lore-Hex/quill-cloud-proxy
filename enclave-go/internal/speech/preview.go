package speech

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"mime"
)

// finishFishWAV checks a fully buffered 44.1 kHz mono PCM response and gives
// it its real sizes. Fish's streaming writer leaves placeholders in both size
// fields, and may put chunks of its own between the format and the audio:
// since December 2026 there is one, "fshw". Those are kept as Fish sent them.
// The audio must be the last chunk.
func finishFishWAV(b []byte) bool {
	n := len(b)
	if n <= 44 || n > MaxAudioBytes {
		return false
	}
	length, at := uint32(n), uint32(36)
	if n%2 != 0 || string(b[:4]) != "RIFF" ||
		!bytes.Equal(b[8:36], []byte("WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00")) {
		return false
	}
	le := binary.LittleEndian
	for at+8 < length && string(b[at:at+4]) != "data" {
		size, room := le.Uint32(b[at+4:at+8]), length-at-8
		if string(b[at:at+4]) == "fmt " || size >= room || size+size%2 >= room {
			return false
		}
		at += 8 + size + size%2
	}
	audio := at + 8
	if audio >= length {
		return false
	}
	riffSize, dataSize := b[4:8], b[at+4:audio]
	// The placeholders agree with each other as 32-bit fields do: the file's
	// size is the audio's plus everything before it, and may wrap.
	if le.Uint32(dataSize) == 0xffffff00 && le.Uint32(riffSize) == 0xffffff00+at {
		le.PutUint32(riffSize, length-8)
		le.PutUint32(dataSize, length-audio)
		return true
	}
	return le.Uint32(riffSize) == length-8 && le.Uint32(dataSize) == length-audio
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
