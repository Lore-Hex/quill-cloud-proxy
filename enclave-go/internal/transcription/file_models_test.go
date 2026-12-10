package transcription

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGeminiExactUsageAndIdentity(t *testing.T) {
	const good = `{"modelVersion":"gemini-3.5-transcribe","candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"Paris"}]}}],"usageMetadata":{"serviceTier":"standard","promptTokenCount":61,"candidatesTokenCount":9,"totalTokenCount":70,"promptTokensDetails":[{"modality":"AUDIO","tokenCount":61}]}}`
	for _, tc := range []struct{ old, replacement string }{
		{"", ""}, {"AUDIO", "TEXT"}, {"standard", "priority"}, {"STOP", "MAX_TOKENS"},
		{"gemini-3.5-transcribe", "gemini-3.5-transcribe-live"}, {"70", "71"}, {"61", "61000"},
		{`"tokenCount":61`, `"tokenCount":61,"tokenCount":61`}, {"promptTokenCount", "missing"},
	} {
		body := good
		if tc.old != "" {
			body = strings.ReplaceAll(body, tc.old, tc.replacement)
		}
		client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			b, _ := io.ReadAll(r.Body)
			if r.URL.String() != "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.5-transcribe:generateContent" || r.Header.Get("x-goog-api-key") != "private" || r.Header.Get("Authorization") != "" || !strings.Contains(string(b), `"maxOutputTokens":4096`) || !strings.Contains(string(b), `"mimeType":"audio/wav"`) {
				t.Fatal("Gemini wire request drift")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		out, err := New(client, map[string]string{"google-ai-studio": "private"}, nil).Transcribe(context.Background(), &Request{Model: "google/gemini-3.5-transcribe", Format: "json", AudioFormat: "wav", Audio: []byte("fixture")})
		if tc.old != "" {
			if err == nil {
				t.Fatalf("accepted %s -> %s", tc.old, tc.replacement)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		usage, err := TakeTokenUsage(out)
		if err != nil || usage != (TokenUsage{61, 9}) || out["text"] != "Paris" {
			t.Fatal("wrong exact token settlement")
		}
	}
}

func TestFileDurationMismatchFailsClosed(t *testing.T) {
	for _, tc := range []struct{ model, fields string }{
		{"fish-audio/transcribe-2-pro", `"duration":2.44,"model":"transcribe-1"`},
		{"fish-audio/transcribe-1-pro", `"duration":null`},
		{"x-ai/grok-stt-2.0", `"duration":1.99`},
		{"x-ai/grok-stt-2.0", `"duration":2.44,"duration":2.44`},
		{"meta/muse-voice-transcribe-1.0", `"audioDurationMs":3001`},
	} {
		c := &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"text":"ok","transcript":"ok",` + tc.fields + `}`))}, nil
		})}
		_, err := New(c, map[string]string{Models[tc.model].Provider: "test"}, nil).Transcribe(context.Background(), &Request{Model: tc.model, AudioFormat: "wav", Format: "json", DurationMS: 2440})
		if err == nil {
			t.Fatal("accepted inconsistent meter or model", tc.model)
		}
	}
}
