package speech

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"mime"
)

const wavHeaderBytes = 44

// finishFishWAV returns Fish's audio as a plain 44.1 kHz mono 16-bit PCM WAV
// with true sizes. Fish writes the header before it knows the length, so its
// size fields hold placeholders, and which ones is up to its audio library. The
// response is fully buffered here: a cut-off download failed before this. So
// only the format is checked, and the sizes are computed from what arrived.
func finishFishWAV(b []byte) ([]byte, bool) {
	if len(b) > MaxAudioBytes || len(b) < 12 || string(b[:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return nil, false
	}
	le := binary.LittleEndian
	formatOK := false
	for rest := b[12:]; len(rest) >= 8; {
		id, size := string(rest[:4]), uint64(le.Uint32(rest[4:8]))
		rest = rest[8:]
		if id == "data" {
			// A size of nothing, or of more than arrived, is a placeholder.
			if size > 0 && size < uint64(len(rest)) {
				rest = rest[:size]
			}
			if !formatOK || len(rest) == 0 || len(rest)%2 != 0 {
				return nil, false
			}
			return pcmWAV(rest), true
		}
		if size += size % 2; size > uint64(len(rest)) {
			return nil, false
		}
		if id == "fmt " {
			formatOK = size >= 16 && (le.Uint16(rest) == 1 || extensiblePCM(rest[:size])) &&
				le.Uint16(rest[2:]) == 1 && le.Uint32(rest[4:]) == 44100 && le.Uint16(rest[14:]) == 16
			if !formatOK {
				return nil, false
			}
		}
		rest = rest[size:]
	}
	return nil, false
}

// extensiblePCM reports a WAVE_FORMAT_EXTENSIBLE chunk whose real format,
// the start of its sub-format id, is PCM.
func extensiblePCM(format []byte) bool {
	le := binary.LittleEndian
	return len(format) >= 40 && le.Uint16(format) == 0xfffe && le.Uint16(format[24:]) == 1
}

// pcmWAV puts a 44.1 kHz mono 16-bit header in front of the samples.
func pcmWAV(samples []byte) []byte {
	le := binary.LittleEndian
	out := make([]byte, 0, wavHeaderBytes+len(samples))
	out = append(out, "RIFF"...)
	out = le.AppendUint32(out, uint32(wavHeaderBytes-8+len(samples)))
	out = append(out, "WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00data"...)
	out = le.AppendUint32(out, uint32(len(samples)))
	return append(out, samples...)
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
