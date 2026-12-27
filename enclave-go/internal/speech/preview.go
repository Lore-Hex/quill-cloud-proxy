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
// with true sizes, reusing b. Fish writes the header before it knows the
// length, so its size fields hold placeholders, and which ones is up to its
// audio library. The sizes are computed from what arrived instead.
func finishFishWAV(b []byte) ([]byte, bool) {
	if len(b) > MaxAudioBytes || len(b) < 12 || string(b[:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return nil, false
	}
	formatOK := false
	for rest := b[12:]; len(rest) >= 8; {
		id, size := string(rest[:4]), uint64(binary.LittleEndian.Uint32(rest[4:8]))
		rest = rest[8:]
		if id == "data" {
			// Nothing, or more than we ever accept, is a placeholder. Any other
			// size is a promise: fewer bytes than that is a clip cut short.
			if size > 0 && size <= MaxAudioBytes {
				if size > uint64(len(rest)) {
					return nil, false
				}
				rest = rest[:size]
			}
			if !formatOK || len(rest) == 0 || len(rest)%2 != 0 {
				return nil, false
			}
			return plainFishWAV(b, rest), true
		}
		padded := size + size%2
		if padded > uint64(len(rest)) {
			return nil, false
		}
		if id == "fmt " {
			if formatOK || !fishPCM(rest[:size]) {
				return nil, false
			}
			formatOK = true
		}
		rest = rest[padded:]
	}
	return nil, false
}

// fishPCM reports a "fmt " chunk that says 44.1 kHz mono 16-bit PCM, in the
// plain form or the extensible one, whose real format is its sub-format id.
func fishPCM(format []byte) bool {
	const (
		layout = "\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00" // mono, 44100, 88200 bytes/s, 2 bytes, 16 bits
		pcmID  = "\x01\x00\x00\x00\x00\x00\x10\x00\x80\x00\x00\xaa\x00\x38\x9b\x71"
	)
	if len(format) < 16 || string(format[2:16]) != layout {
		return false
	}
	le := binary.LittleEndian
	if le.Uint16(format) == 1 {
		return true
	}
	return le.Uint16(format) == 0xfffe && len(format) >= 40 && le.Uint16(format[16:]) >= 22 &&
		(le.Uint16(format[18:]) == 0 || le.Uint16(format[18:]) == 16) && string(format[24:40]) == pcmID
}

// plainFishWAV moves samples, which end somewhere inside b and never start
// before the header's length, behind a 44-byte header at the start of b.
func plainFishWAV(b, samples []byte) []byte {
	size := len(samples)
	copy(b[wavHeaderBytes:], samples)
	copy(b, "RIFF\x00\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00data")
	binary.LittleEndian.PutUint32(b[4:], uint32(wavHeaderBytes-8+size))
	binary.LittleEndian.PutUint32(b[40:], uint32(size))
	return b[:wavHeaderBytes+size]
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
