package speech

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestTencentMusic(t *testing.T) {
	for _, mode := range []string{"ok", "rate", "count", "host", "failed", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			client := New(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				calls++
				if calls == 1 {
					var p map[string]any
					if r.URL.String() != "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/mureka-music/instrumental-generation" || r.Header.Get("Authorization") != "Bearer fixture" || r.Method != "POST" || json.NewDecoder(r.Body).Decode(&p) != nil || len(p) != 4 || p["n"] != float64(1) || p["model"] != "mureka-music-v9.5" || p["duration"] != float64(120) {
						t.Fatal("unexpected product")
					}
					response := `{"model":"mureka-9.5","status":"succeeded","choices":[{"url":"https://` + musicOrigin + `/file","duration":209030}],"tokenhub_usage":{"total_tokens":93750}}`
					switch mode {
					case "rate":
						response = strings.Replace(response, "93750", "312500", 1)
					case "host":
						response = strings.Replace(response, musicOrigin, musicOrigin+".invalid", 1)
					case "count":
						response = strings.Replace(response, "}]", "},{}]", 1)
					case "failed":
						response = strings.Replace(response, "succeeded", "failed", 1)
					}
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
				}
				if r.Method != "GET" || r.URL.Host != musicOrigin || len(r.Header) != 0 {
					t.Fatal("unexpected download credentials")
				}
				frame := make([]byte, 576)
				if mode != "invalid" {
					copy(frame, []byte{0xff, 0xfb, 0x98, 0xc4})
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(bytes.Repeat(frame, 10)))}, nil
			})}, map[string]string{"tencent": "fixture"}).WithArtifactClient(func(c *http.Client, _ string) (*http.Client, error) { return c, nil })
			req, err := Parse([]byte(`{"model":"tencent/mureka-music-v9.5","input":"test"}`))
			if err != nil {
				t.Fatal(err)
			}
			result, err := client.Generate(t.Context(), req)
			if mode == "ok" && (err != nil || result.ContentType != "audio/mpeg" || calls != 2) {
				t.Fatal("invalid result", err)
			}
			if mode != "ok" && (err == nil || mode != "invalid" && calls != 1) {
				t.Fatal("unexpected failure", mode, err, calls)
			}
		})
	}
}
