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
