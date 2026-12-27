package speech

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestFishStreamBounds(t *testing.T) {
	b, _ := hex.DecodeString("5249464624ffffff57415645666d7420100000000100010044ac000088580100020010006461746100ffffff1234")
	for _, n := range []int{0, 4, 8, 16, 20, 22, 24, 30, 32, 34, 36, 40} {
		bad := append([]byte(nil), b...)
		bad[n] ^= 1
		if finishFishWAV(bad) {
			t.Fatal(n)
		}
	}
	if finishFishWAV(b[:44]) || finishFishWAV(b[:45]) || !finishFishWAV(b) || binary.LittleEndian.Uint32(b[4:]) != 38 || binary.LittleEndian.Uint32(b[40:]) != 2 {
		t.Fatal("invalid WAV sizes")
	}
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
			return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"audio/wav"}}, Body: io.NopCloser(strings.NewReader(string(b)))}, nil
		})}, map[string]string{"fish-audio": "test"})
		got, err := c.Generate(context.Background(), req)
		if err != nil || len(got.Audio) != len(b) {
			t.Fatal(id, err)
		}
	}
}

// The header Fish sent on December 27, 2026: a 94-byte "fshw" chunk stands
// before the audio. Its contents, zeros here, do not matter to the gateway.
func TestFishExtraChunkBeforeTheAudio(t *testing.T) {
	header, _ := hex.DecodeString("524946460000000057415645666d7420100000000100010044ac0000885801000200100066736877")
	le := binary.LittleEndian
	build := func(chunk, claimed int, audio []byte) []byte {
		b := le.AppendUint32(append([]byte(nil), header...), uint32(claimed))
		b = append(b, make([]byte, chunk)...)
		b = append(b, "data\x00\xff\xff\xff"...)
		le.PutUint32(b[4:], 0xffffff00+uint32(len(b)-8))
		return append(b, audio...)
	}
	for _, size := range []int{0, 1, 94} {
		b := build(size+size%2, size, []byte{1, 2, 3, 4})
		start := len(b) - 4
		if size == 94 && le.Uint32(b[4:]) != 0xffffff8a {
			t.Fatal("not the size Fish sends")
		}
		kept := string(b[36 : start-8])
		if !finishFishWAV(b) || int(le.Uint32(b[4:])) != len(b)-8 || le.Uint32(b[start-4:]) != 4 ||
			string(b[start:]) != "\x01\x02\x03\x04" || string(b[36:start-8]) != kept {
			t.Fatal(size)
		}
		if !finishFishWAV(b) {
			t.Fatal("real sizes refused", size)
		}
	}
	wrongSize := build(94, 94, []byte{1, 2})
	wrongSize[4]++
	secondFormat := build(94, 94, []byte{1, 2})
	copy(secondFormat[36:], "fmt ")
	for name, b := range map[string][]byte{
		"no audio": build(94, 94, nil), "chunk past the end": build(94, 4096, []byte{1, 2}),
		"chunk of the largest size":  build(94, 0xffffffff, []byte{1, 2}),
		"chunk ends inside the next": build(94, 92, []byte{1, 2}),
		"no audio chunk":             build(94, 104, []byte{1, 2, 3, 4}),
		"odd audio":                  build(94, 94, []byte{1}), "wrong size": wrongSize, "second format": secondFormat,
	} {
		if finishFishWAV(b) {
			t.Error(name)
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
