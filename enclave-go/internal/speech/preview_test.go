package speech

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

// wavFile builds a RIFF file with the given size field and chunks.
func wavFile(riffSize uint32, chunks ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint32([]byte("RIFF"), riffSize)
	return append(append(b, "WAVE"...), bytes.Join(chunks, nil)...)
}

func wavChunk(id string, size uint32, body string) []byte {
	return append(binary.LittleEndian.AppendUint32([]byte(id), size), body...)
}

const (
	fishFormat = "\x01\x00\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00"
	// The same format as WAVE_FORMAT_EXTENSIBLE spells it.
	fishFormatLong = "\xfe\xff\x01\x00\x44\xac\x00\x00\x88\x58\x01\x00\x02\x00\x10\x00" +
		"\x16\x00\x10\x00\x04\x00\x00\x00\x01\x00\x00\x00\x00\x00\x10\x00\x80\x00\x00\xaa\x00\x38\x9b\x71"
)

func TestFishWAVGetsTrueSizes(t *testing.T) {
	format := wavChunk("fmt ", 16, fishFormat)
	want := wavFile(40, format, wavChunk("data", 4, "1234"))
	for name, b := range map[string][]byte{
		"already right":      want,
		"placeholder":        wavFile(0xffffff24, format, wavChunk("data", 0xffffff00, "1234")),
		"all ones":           wavFile(0xffffffff, format, wavChunk("data", 0xffffffff, "1234")),
		"zero sizes":         wavFile(0, format, wavChunk("data", 0, "1234")),
		"extra chunk before": wavFile(0, format, wavChunk("LIST", 3, "abc\x00"), wavChunk("data", 0, "1234")),
		"extra chunk after":  wavFile(0, format, wavChunk("data", 4, "1234"), wavChunk("LIST", 4, "abcd")),
		"extensible format":  wavFile(0, wavChunk("fmt ", 40, fishFormatLong), wavChunk("data", 0, "1234")),
	} {
		got, ok := finishFishWAV(bytes.Clone(b))
		if !ok || !bytes.Equal(got, want) {
			t.Errorf("%s: %v %x", name, ok, got)
		}
	}
	flip := func(at int) string { // One wrong byte in the format chunk.
		b := []byte(fishFormat)
		b[at] ^= 2
		return string(b)
	}
	data := wavChunk("data", 0, "1234")
	for name, b := range map[string][]byte{
		"empty":              nil,
		"header only":        want[:44],
		"odd sample bytes":   wavFile(0, format, wavChunk("data", 0, "123")),
		"no format":          wavFile(0, data),
		"format after audio": wavFile(0, data, format),
		"no audio":           wavFile(0, format),
		"not RIFF":           append([]byte("RIFX"), want[4:]...),
		"not WAVE":           bytes.Replace(want, []byte("WAVE"), []byte("AVI "), 1),
		"a JSON error":       []byte(`{"status":402,"message":"Insufficient Balance"}`),
		"compressed":         wavFile(0, wavChunk("fmt ", 16, flip(0)), data),
		"stereo":             wavFile(0, wavChunk("fmt ", 16, flip(2)), data),
		"other sample rate":  wavFile(0, wavChunk("fmt ", 16, flip(4)), data),
		"other sample size":  wavFile(0, wavChunk("fmt ", 16, flip(14)), data),
		"other byte rate":    wavFile(0, wavChunk("fmt ", 16, flip(8)), data),
		"other frame size":   wavFile(0, wavChunk("fmt ", 16, flip(12)), data),
		"short format":       wavFile(0, wavChunk("fmt ", 8, fishFormat[:8]), data),
		"format of 15 bytes": wavFile(0, wavChunk("fmt ", 15, fishFormat[:15]+"\x00"), data),
		"format twice":       wavFile(0, format, format, data),
		"cut short":          wavFile(0, format, wavChunk("data", 8, "1234")),
		"extensible, short":  wavFile(0, wavChunk("fmt ", 39, fishFormatLong[:39]+"\x00"), data),
		"extensible, 8 bits": wavFile(0, wavChunk("fmt ", 40, strings.Replace(fishFormatLong, "\x16\x00\x10\x00", "\x16\x00\x08\x00", 1)), data),
		"extensible, no id":  wavFile(0, wavChunk("fmt ", 40, strings.Replace(fishFormatLong, "\x16\x00\x10\x00", "\x00\x00\x10\x00", 1)), data),
		"ambisonic":          wavFile(0, wavChunk("fmt ", 40, strings.Replace(fishFormatLong, "\x38\x9b\x71", "\x38\x9b\x72", 1)), data),
		"extensible float":   wavFile(0, wavChunk("fmt ", 40, strings.Replace(fishFormatLong, "\x04\x00\x00\x00\x01", "\x04\x00\x00\x00\x03", 1)), data),
		"chunk past the end": wavFile(0, format, wavChunk("LIST", 0xffffffff, "abcd"), data),
	} {
		if got, ok := finishFishWAV(b); ok {
			t.Errorf("%s was accepted: %x", name, got)
		}
	}
}

func TestFishSpeechRequest(t *testing.T) {
	b := wavFile(0xffffff24, wavChunk("fmt ", 16, fishFormat), wavChunk("data", 0xffffff00, "1234"))
	want := wavFile(40, wavChunk("fmt ", 16, fishFormat), wavChunk("data", 4, "1234"))
	contentType := "audio/wav"
	for _, id := range []string{"s3-pro", "s2-pro", "s2.1-pro", "drama-3"} {
		req, err := Parse([]byte(`{"model":"fish-audio/` + id + `","input":"café","voice":"default"}`))
		if err != nil {
			t.Fatal(err)
		}
		c := New(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != "https://api.fish.audio/v1/tts" || r.Header.Get("model") != id || r.Header.Get("Authorization") != "Bearer test" {
				t.Fatal(id)
			}
			raw, _ := io.ReadAll(r.Body)
			if string(raw) != `{"format":"wav","text":"café"}` {
				t.Fatal("text changed")
			}
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {contentType}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
		})}, map[string]string{"fish-audio": "test"})
		for _, contentType = range []string{"audio/wav", "audio/x-wav", "audio/wave"} {
			got, err := c.Generate(context.Background(), req)
			if err != nil || !bytes.Equal(got.Audio, want) || got.ContentType != "audio/wav" {
				t.Fatal(id, contentType, err)
			}
		}
		contentType = "audio/mpeg"
		var response *ResponseError
		if _, err := c.Generate(context.Background(), req); !errors.As(err, &response) {
			t.Fatal("wrong content type", err)
		}
	}
}

func TestPreviewSpeechMeters(t *testing.T) {
	const raw = `{"modelVersion":"gemini-3.1-flash-tts-preview","usageMetadata":{"serviceTier":"standard","promptTokenCount":3,"candidatesTokenCount":7,"totalTokenCount":10,"promptTokensDetails":[{"modality":"TEXT","tokenCount":3}],"candidatesTokensDetails":[{"modality":"AUDIO","tokenCount":7}]},"candidates":[{"finishReason":"STOP","content":{"parts":[{"inlineData":{"data":"AQI=","mimeType":"audio/L16;codec=pcm;rate=24000"}}]}}]}`
	spec := Models["google/gemini-3.1-flash-tts-preview"]
	got, err := decodePreviewAudio([]byte(raw), spec)
	if err != nil || got.InputTokens != 3 || got.OutputTokens != 7 || len(got.Audio) != 2 {
		t.Fatal(err)
	}
	for from, to := range map[string]string{"AUDIO": "TEXT", "standard": "batch", "24000": "8000", "AQI=": "AQ==", "STOP": "MAX_TOKENS", "flash": "pro", "10": "12"} {
		if _, err := decodePreviewAudio([]byte(strings.Replace(raw, from, to, 1)), spec); err == nil {
			t.Fatal(from)
		}
	}
}
