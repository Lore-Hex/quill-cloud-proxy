package transcription_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/transcription"
)

// Experimental shared API only. Never register these in a serving binary
// without a production tariff, account approval and matching authorization.
var cohereCandidates = map[string]transcription.Spec{
	"cohere/transcribe-2":      {Provider: "cohere", Upstream: "cohere-transcribe-2.0", URL: "https://api.cohere.com/v2/audio/transcriptions"},
	"cohere/transcribe-2-nano": {Provider: "cohere", Upstream: "cohere-transcribe-2.0-nano", URL: "https://api.cohere.com/v2/audio/transcriptions"},
}

func stageCohere(t *testing.T) {
	t.Helper()
	for id, spec := range cohereCandidates {
		if _, ok := transcription.Models[id]; ok {
			t.Fatal("Cohere already registered", id)
		}
		transcription.Models[id] = spec
		t.Cleanup(func() { delete(transcription.Models, id) })
	}
}

type cohereTransport func(*http.Request) (*http.Response, error)

func (f cohereTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCohereTranscriptionContract(t *testing.T) {
	stageCohere(t)
	for id, spec := range cohereCandidates {
		for _, test := range []struct {
			data  string
			valid bool
		}{
			{`{"text":"ok","duration":2.44,"words":["private"]}`, true},
			{`{"text":"ok","duration":3.1}`, false},
			{`{"text":"ok","duration":2.44,"model":"other"}`, false},
			{`{"text":"ok"}`, false},
		} {
			client := &http.Client{Transport: cohereTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.String() != spec.URL || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer test" || r.ParseMultipartForm(1<<20) != nil || r.FormValue("model") != spec.Upstream || r.FormValue("language") != "auto" || r.FormValue("response_format") != "verbose_json" || len(r.MultipartForm.File["file"]) != 1 {
					t.Fatal("wrong transcription wire request", id)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(test.data))}, nil
			})}
			out, err := transcription.New(client, map[string]string{"cohere": "test"}, nil).Transcribe(t.Context(), &transcription.Request{Model: id, Audio: []byte("fixture"), Format: "json", AudioFormat: "wav", DurationMS: 2440})
			if (err == nil) != test.valid || (test.valid && (len(out) != 1 || out["text"] != "ok")) {
				t.Fatal("wrong metering or response filtering", id, err)
			}
		}
	}
}
