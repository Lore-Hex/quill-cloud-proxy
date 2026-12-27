package speech

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
)

func TestMiniMaxContract(t *testing.T) {
	frame := make([]byte, 576)
	copy(frame, []byte{0xff, 0xfb, 0x98, 0xc4})
	audio := bytes.Repeat(frame, 3)
	for _, model := range []string{"speech-2.8-hd", "speech-2.8-turbo"} {
		for _, mode := range []string{"ok", "no-code", "error", "pending", "unpriced", "truncated", "url", "invalid-mp3", "tag-only", "wrong-format"} {
			t.Run(model+"/"+mode, func(t *testing.T) {
				client := New(&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
					if r.URL.String() != "https://api.minimax.io/v1/t2a_v2" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer fixture" {
						t.Fatal("wrong credential target")
					}
					var p map[string]any
					if json.NewDecoder(r.Body).Decode(&p) != nil || len(p) != 6 || p["model"] != model || p["text"] != "Hello." || p["stream"] != false || p["output_format"] != "hex" || p["voice_setting"].(map[string]any)["voice_id"] != miniMaxVoice {
						t.Fatal("wrong native request")
					}
					base := map[string]any{"status_code": 0}
					data := map[string]any{"status": 2, "audio": hex.EncodeToString(audio)}
					extra := map[string]any{"usage_characters": 6, "audio_size": len(audio), "audio_format": "mp3", "audio_sample_rate": 32000, "audio_channel": 1}
					switch mode {
					case "no-code":
						delete(base, "status_code")
					case "error":
						base["status_code"] = 1001
					case "pending":
						data["status"] = 1
					case "unpriced":
						extra["usage_characters"] = 7
					case "truncated":
						extra["audio_size"] = len(audio) + 1
					case "url":
						data["audio"] = "https://untrusted.invalid/audio"
					case "invalid-mp3":
						data["audio"] = hex.EncodeToString(make([]byte, len(audio)))
					case "tag-only":
						data["audio"] = "4944330400007f7f7f7f"
						extra["audio_size"] = 10
					case "wrong-format":
						extra["audio_format"] = "wav"
					}
					b, _ := json.Marshal(map[string]any{"base_resp": base, "data": data, "extra_info": extra})
					return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader(b))}, nil
				})}, map[string]string{"minimax": "fixture"})
				b, _ := json.Marshal(map[string]any{"model": "minimax/" + model, "input": "Hello.", "voice": miniMaxVoice})
				req, err := Parse(b)
				if err != nil {
					t.Fatal(err)
				}
				res, err := client.Generate(t.Context(), req)
				if mode == "ok" {
					if err != nil || !bytes.Equal(res.Audio, audio) || res.ContentType != "audio/mpeg" {
						t.Fatal("valid MP3 rejected", err)
					}
				} else if response := (*ResponseError)(nil); !errors.As(err, &response) {
					t.Fatal("invalid response not reported as one", err)
				}
			})
		}
	}
}

func TestMiniMaxAdmission(t *testing.T) {
	for _, bad := range []map[string]any{{"input": "你好"}, {"input": "<#3#>"}, {"input": "\x00hi"}, {"voice": "cloned"}, {"response_format": "wav"}, {"speed": 1.5}} {
		p := map[string]any{"model": "minimax/speech-2.8-hd", "voice": miniMaxVoice, "input": "Hello."}
		for k, v := range bad {
			p[k] = v
		}
		b, _ := json.Marshal(p)
		if _, err := Parse(b); err == nil {
			t.Fatal("unqualified settings accepted")
		}
	}
}
