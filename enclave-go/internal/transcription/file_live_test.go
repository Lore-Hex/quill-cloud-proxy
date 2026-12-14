//go:build transcription_qualification

package transcription_test

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/transcription"
)

type qualificationTransport func(*http.Request) (*http.Response, error)

func (f qualificationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Run explicitly with the synthetic "blue bicycle ... red mailbox" PCM WAV.
// No transcript, audio or credential is written to test output.
func TestQualifiedFileProvidersLive(t *testing.T) {
	wav, err := os.ReadFile(os.Getenv("TR_SYNTHETIC_ASR_WAV"))
	if err != nil {
		t.Fatal("synthetic qualification recording unavailable")
	}
	keys := map[string]string{"fish-audio": os.Getenv("FISH_AUDIO_API_KEY"), "meta": os.Getenv("META_API_KEY"), "grok": os.Getenv("GROK_API_KEY"), "google-ai-studio": os.Getenv("GEMINI_API_KEY")}
	c := transcription.New(llm.NewProviderHTTPClient(), keys, nil)
	for _, mid := range []string{"fish-audio/transcribe-1-pro", "fish-audio/transcribe-2-pro", "meta/muse-voice-transcribe-1.0", "x-ai/grok-stt-2.0", "google/gemini-3.5-transcribe"} {
		t.Run(mid, func(t *testing.T) {
			req := &transcription.Request{Model: mid, Audio: wav, AudioFormat: "wav", Format: "json"}
			if err := transcription.Measure(context.Background(), req); err != nil {
				t.Fatal(err)
			}
			out, err := c.Transcribe(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			text, _ := out["text"].(string)
			for _, word := range []string{"bicycle", "mailbox"} {
				if !strings.Contains(strings.ToLower(text), word) {
					t.Fatal("synthetic transcript mismatch")
				}
			}
			if transcription.Models[mid].TokenBilled() {
				usage, err := transcription.TakeTokenUsage(out)
				if err != nil || usage.Input <= 0 || usage.Output <= 0 {
					t.Fatal("missing exact billed tokens")
				}
			}
		})
	}
}

func TestCohereCandidatesLive(t *testing.T) {
	stageCohere(t)
	wav, err := os.ReadFile(os.Getenv("TR_SYNTHETIC_ASR_WAV"))
	if err != nil {
		t.Fatal("synthetic qualification recording unavailable")
	}
	c := transcription.New(llm.NewProviderHTTPClient(), map[string]string{"cohere": os.Getenv("COHERE_API_KEY")}, nil)
	for mid := range cohereCandidates {
		t.Run(mid, func(t *testing.T) {
			req := &transcription.Request{Model: mid, Audio: wav, AudioFormat: "wav", Format: "json"}
			if err := transcription.Measure(t.Context(), req); err != nil {
				t.Fatal(err)
			}
			out, err := c.Transcribe(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			text, _ := out["text"].(string)
			if !strings.Contains(strings.ToLower(text), "bicycle") || !strings.Contains(strings.ToLower(text), "mailbox") || req.WholeSeconds() != 3 {
				t.Fatal("synthetic transcript or exact duration mismatch")
			}
		})
	}
}

func TestQualifiedChirpLive(t *testing.T) {
	wav, err := os.ReadFile(os.Getenv("TR_SYNTHETIC_ASR_WAV"))
	if err != nil {
		t.Fatal("synthetic qualification recording unavailable")
	}
	ctx := context.Background()
	req := &transcription.Request{Model: "google/chirp-3", Audio: wav, Format: "json", AudioFormat: "wav"}
	if err := transcription.Measure(ctx, req); err != nil {
		t.Fatal(err)
	}
	guard := llm.NewProviderHTTPClient()
	defer guard.CloseIdleConnections()
	client := &http.Client{Transport: qualificationTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "us-speech.googleapis.com" {
			t.Fatal("unexpected recognition host")
		}
		// A user OAuth token needs an explicit quota project; production uses its workload identity.
		r.Header.Set("x-goog-user-project", "quill-cloud-proxy")
		return guard.Transport.RoundTrip(r)
	})}
	c := transcription.New(client, nil, nil).WithChirpToken(func(context.Context) (string, error) { return os.Getenv("TR_TEST_SPEECH_OAUTH_TOKEN"), nil })
	out, err := c.Transcribe(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	transcript, _ := out["text"].(string)
	if !strings.Contains(strings.ToLower(transcript), "bicycle") || !strings.Contains(strings.ToLower(transcript), "mailbox") || req.WholeSeconds() != 3 {
		t.Fatal("synthetic transcript or exact duration mismatch")
	}
}
