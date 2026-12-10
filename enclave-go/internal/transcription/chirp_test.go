package transcription

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestChirpSynchronousRecognition(t *testing.T) {
	const good = `{"metadata":{"totalBilledDuration":"1s"},"results":[{"alternatives":[{"transcript":"hello"}]},{"alternatives":[{"transcript":"world"}]}]}`
	req := &Request{Model: "google/chirp-3", Format: "json", Audio: wavFixture()}
	ctx := context.Background()
	if err := Measure(ctx, req); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body   string
		status int
		want   string
	}{
		{good, 200, "hello world"}, {`{"metadata":{"totalBilledDuration":"1s"}}`, 200, ""},
		{strings.Replace(good, "1s", "2s", 1), 200, "error"}, {strings.Replace(good, `"1s"`, `"1s","totalBilledDuration":"1s"`, 1), 200, "error"},
		{strings.Replace(good, `"hello"`, "null", 1), 200, "error"}, {good, 403, "error"}, {good, 302, "error"},
	} {
		c := New(&http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
			var in struct {
				Config struct {
					Model              string
					LanguageCodes      []string
					AutoDecodingConfig *struct{}
				}
				Content []byte
			}
			if r.Method != "POST" || r.URL.String() != "https://us-speech.googleapis.com/v2/projects/quill-cloud-proxy/locations/us/recognizers/_:recognize" || r.Header.Get("Authorization") != "Bearer test-token" || json.NewDecoder(r.Body).Decode(&in) != nil || !bytes.Equal(in.Content, req.Audio) || in.Config.Model != "chirp_3" || len(in.Config.LanguageCodes) != 1 || in.Config.LanguageCodes[0] != "auto" || in.Config.AutoDecodingConfig == nil {
				t.Fatal("incorrect recognition request")
			}
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}, nil, nil)
		if _, err := c.Transcribe(ctx, req); err == nil {
			t.Fatal("accepted missing workload identity")
		}
		c.WithChirpToken(func(context.Context) (string, error) { return "test-token", nil })
		out, err := c.Transcribe(ctx, req)
		if tc.want == "error" {
			if err == nil {
				t.Fatal("accepted invalid response")
			}
			continue
		}
		if err != nil || out["text"] != tc.want {
			t.Fatalf("wrong transcript or error: %v", err)
		}
	}
}

func TestChirpChannelAndDurationAdmission(t *testing.T) {
	for _, tc := range []struct {
		frames, channels int
		valid            bool
	}{{16000 * 59, 1, true}, {16000*59 + 1, 1, false}, {16000, 2, false}} {
		size := tc.frames * tc.channels * 2
		wav := append(append([]byte{}, wavFixture()[:44]...), make([]byte, size)...)
		binary.LittleEndian.PutUint32(wav[4:8], uint32(size+36))
		binary.LittleEndian.PutUint32(wav[40:44], uint32(size))
		binary.LittleEndian.PutUint16(wav[22:24], uint16(tc.channels))
		binary.LittleEndian.PutUint32(wav[28:32], uint32(32000*tc.channels))
		binary.LittleEndian.PutUint16(wav[32:34], uint16(tc.channels*2))
		err := Measure(context.Background(), &Request{Model: "google/chirp-3", Audio: wav})
		if (err == nil) != tc.valid {
			t.Fatalf("unexpected admission for frames=%d channels=%d: %v", tc.frames, tc.channels, err)
		}
	}
}
