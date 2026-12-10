package transcription

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestProviderContracts(t *testing.T) {
	for model, spec := range Models {
		if spec.TokenBilled() || spec.Provider == "google-cloud-speech" {
			continue // Covered by the token-billed audio-chat contract tests.
		}
		t.Run(model, func(t *testing.T) {
			calls, attestations := 0, 0
			format, timestamps := "verbose_json", []string{"segment"}
			if spec.JSONOnly() {
				format, timestamps = "json", nil
			}
			client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				auth, xi := "Bearer private-key", ""
				if spec.Provider == "elevenlabs" {
					auth, xi = "", "private-key"
				}
				if r.URL.String() != spec.URL || r.Header.Get("Authorization") != auth || r.Header.Get("xi-api-key") != xi {
					t.Fatal("wrong destination or credential")
				}
				reader, err := r.MultipartReader()
				if err != nil {
					t.Fatal(err)
				}
				fields := map[string]string{}
				for {
					p, err := reader.NextPart()
					if err == io.EOF {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
					b, _ := io.ReadAll(p)
					fields[p.FormName()] = string(b)
					if p.FormName() == "file" && spec.basicBatch() && p.Header.Get("Content-Type") != "audio/wav" {
						t.Fatal("missing MIME type")
					}
				}
				if spec.Provider == "deepinfra" {
					if !strings.HasPrefix(spec.URL, "https://api.deepinfra.com/v1/inference/") || !strings.HasSuffix(spec.URL, "/"+spec.Upstream) || len(fields) != 1 || fields["audio"] != "audio-bytes" {
						t.Fatal("wrong native transcription target or form")
					}
				} else if spec.Provider == "elevenlabs" {
					if spec.URL != "https://api.elevenlabs.io/v1/speech-to-text" || fields["model_id"] != spec.Upstream || len(fields) != 2 || fields["file"] != "audio-bytes" {
						t.Fatal("wrong Scribe model, destination or paid add-on")
					}
				} else if spec.Provider == "meta" {
					if !strings.Contains(fields["request"], spec.Upstream) || fields["audio"] != "audio-bytes" || len(fields) != 2 {
						t.Fatal("wrong Meta request or audio")
					}
				} else if spec.Provider == "fish-audio" {
					if r.Header.Get("model") != spec.Upstream || fields["diarize"] != "false" || fields["audio"] != "audio-bytes" || len(fields) != 2 {
						t.Fatal("wrong Fish Audio model, audio field or options")
					}
				} else if fields["model"] != spec.Upstream || fields["file"] != "audio-bytes" {
					t.Fatal("lost audio or native model")
				}
				if fields["user"] != "" || fields["trace"] != "" {
					t.Fatal("routing metadata sent upstream")
				}
				if spec.Provider == "mistral" {
					if fields["timestamp_granularities"] != "segment" || fields["response_format"] != "" {
						t.Fatal(fields)
					}
				} else if spec.reportsDuration() {
					if len(fields) != 2 || fields["response_format"] != "" {
						t.Fatal("unexpected upstream option")
					}
				} else if spec.Provider == "deepinfra" || spec.Provider == "elevenlabs" {
					// The exact one-field native request was checked above.
				} else if spec.JSONOnly() {
					if fields["timestamp_granularities[]"] != "" || fields["response_format"] != "json" {
						t.Fatal(fields)
					}
				} else if fields["timestamp_granularities[]"] != "segment" || fields["response_format"] != "verbose_json" {
					t.Fatal(fields)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"text":"Paris","duration":1,"transcript":"Paris","audioDurationMs":1000,"segments":[],"private_echo":"secret","usage":{"type":"duration","seconds":1}}`)), Header: http.Header{}}, nil
			})}
			verified := func() (*http.Client, error) { attestations++; return client, nil }
			c := New(client, map[string]string{spec.Provider: "private-key"}, verified).WithPrivatemodeAttestation(verified)
			result, err := c.Transcribe(context.Background(), &Request{Model: model, Audio: []byte("audio-bytes"), AudioFormat: "wav", DurationMS: 1000, Format: format, Timestamps: timestamps, User: "private-user"})
			if err != nil || result["text"] != "Paris" || result["private_echo"] != nil || calls != 1 {
				t.Fatalf("result=%v err=%v calls=%d", result, err, calls)
			}
			if spec.Confidential() != (attestations == 1) {
				t.Fatal("attestation bypass")
			}
		})
	}
}

func TestGPTTranscribeMeterMustMatchWholeSeconds(t *testing.T) {
	for _, tc := range []struct {
		ms     int
		fields string
		ok     bool
	}{
		{2439, `"usage":{"type":"duration","seconds":3}`, true},
		{3000, `"usage":{"type":"duration","seconds":3}`, true},
		{3001, `"usage":{"type":"duration","seconds":4}`, true},
		{3750, `"usage":{"type":"duration","seconds":4},"model":"gpt-transcribe"`, true},
		{3001, `"usage":{"type":"duration","seconds":3}`, false},
		{3000, `"usage":{"type":"duration","seconds":4}`, false},
		{3000, `"usage":{"type":"tokens","seconds":3}`, false},
		{3000, `"usage":{"type":"duration","seconds":3.5}`, false},
		{3000, `"usage":{"type":"duration","seconds":4,"seconds":3}`, false},
		{3000, `"usage":{"type":"duration","seconds":3},"model":"whisper-1"`, false},
		{3000, `"usage":null`, false},
		{0, `"usage":{"type":"duration","seconds":0}`, false},
	} {
		client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"text":"Paris",` + tc.fields + `}`)), Header: http.Header{}}, nil
		})}
		c := New(client, map[string]string{"openai": "test"}, nil)
		out, err := c.Transcribe(context.Background(), &Request{Model: "openai/gpt-transcribe", Audio: []byte("test"), AudioFormat: "wav", Format: "json", DurationMS: tc.ms})
		if (err == nil) != tc.ok || (tc.ok && out["text"] != "Paris") {
			t.Fatalf("ms=%d %s success=%v want %v", tc.ms, tc.fields, err == nil, tc.ok)
		}
	}
}

func TestProviderFailureIsClosedAndRedacted(t *testing.T) {
	for _, scenario := range []string{"attestation", "credentials", "redirect", "429", "malformed", "missing-text", "missing-timestamps", "oversized"} {
		t.Run(scenario, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				status, body := 200, `{"text":"secret"}`
				switch scenario {
				case "redirect":
					status = 307
				case "429":
					status = 429
				case "malformed":
					body = "secret garbage"
				case "missing-text":
					body = `{}`
				case "oversized":
					body = strings.Repeat("x", (4<<20)+1)
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Location": []string{"https://untrusted.example/"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			keys := map[string]string{"tinfoil": "private-key"}
			if scenario == "credentials" {
				keys = nil
			}
			c := New(client, keys, func() (*http.Client, error) {
				if scenario == "attestation" {
					return nil, errors.New("private attestation evidence")
				}
				return client, nil
			})
			_, err := c.Transcribe(context.Background(), &Request{Model: "openai/whisper-large-v3-turbo", Audio: []byte("audio"), AudioFormat: "wav", Format: "verbose_json", Timestamps: []string{"segment"}})
			if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "private") {
				t.Fatalf("unsafe failure: %v", err)
			}
			if (scenario == "credentials" || scenario == "attestation") && calls != 0 {
				t.Fatal("sent before verification")
			}
			if calls > 1 {
				t.Fatal("redirect followed")
			}
		})
	}
}
