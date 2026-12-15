package speech

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"
)

func TestDeepInfraSpeechContract(t *testing.T) {
	for _, tc := range []struct{ id, upstream, field string }{
		{"hexgrad/kokoro-82m", "hexgrad/Kokoro-82M", "text"},
		{"sesame/csm-1b", "sesame/csm-1b", "text"},
		{"resembleai/chatterbox-turbo", "ResembleAI/chatterbox-turbo", "text"},
		{"resembleai/chatterbox-multilingual", "ResembleAI/chatterbox-multilingual", "text"},
		{"inworld-ai/realtime-tts-2", "inworld-ai/realtime-tts-2", "text"},
		{"canopylabs/orpheus-3b-0.1-ft", "canopylabs/orpheus-3b-0.1-ft", "input"},
	} {
		for _, mode := range []string{"valid", "bad-usage", "bad-audio", "bad-type"} {
			t.Run(tc.id+"/"+mode, func(t *testing.T) {
				client := New(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if r.Method != "POST" || r.URL.String() != "https://api.deepinfra.com/v1/inference/"+tc.upstream || r.Header.Get("Authorization") != "Bearer fixture" {
						t.Fatal("wrong credential target")
					}
					var payload map[string]string
					if json.NewDecoder(r.Body).Decode(&payload) != nil || len(payload) != 2 || payload[tc.field] != "café" || payload["output_format"] != "wav" {
						t.Fatal("incorrect provider payload")
					}
					u, audio, media := 4, wavFixture(), "application/json"
					if mode == "bad-usage" {
						u = 5
					}
					if mode == "bad-audio" {
						audio = audio[:len(audio)-1]
					}
					if mode == "bad-type" {
						media = "text/plain"
					}
					data, _ := json.Marshal(map[string]any{"audio": base64.StdEncoding.EncodeToString(audio), "input_character_length": u})
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data)), Header: http.Header{"Content-Type": {media}}}, nil
				})}, map[string]string{"deepinfra": "fixture"})
				raw, _ := json.Marshal(map[string]string{"model": tc.id, "input": "café", "voice": "default"})
				req, err := Parse(raw)
				if err != nil {
					t.Fatal(err)
				}
				got, err := client.Generate(t.Context(), req)
				if mode == "valid" {
					if err != nil || got.ContentType != "audio/wav" || !bytes.Equal(got.Audio, wavFixture()) {
						t.Fatal("incorrect delivery", err)
					}
				} else if err == nil {
					t.Fatal("accepted invalid provider response")
				}
			})
		}
	}
}
