package video

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"testing"
)

const magiResultURL = "https://v3b.fal.media/files/b/0ab66905/video_123.mp4"

func TestMagiQueueAndRetrieve(t *testing.T) {
	if !falMediaAvailable {
		_, err := ResolveRequest(&CreateRequest{Model: falMagiID, Prompt: "test"})
		if err == nil || NewFALVideoClient("test", nil).Supports(&ResolvedRequest{
			Model: models[falMagiID], DurationSeconds: 4, Resolution: "1080p",
		}) {
			t.Fatal("Nitro must reject MAGI before any charge")
		}
		return
	}
	seed := int64(42)
	off := false
	for _, mode := range []string{"text", "image", "reference"} {
		t.Run(mode, func(t *testing.T) {
			input := CreateRequest{Model: "sand-ai/magi-2", Prompt: "a boat", Duration: 4, Seed: &seed, GenerateAudio: &off}
			want := map[string]any{
				"prompt": "a boat", "duration": float64(4), "aspect_ratio": "16:9", "seed": float64(42),
				"enable_safety_checker": true, "generate_audio": false,
			}
			const a, b, c = "https://example.org/a.png", "https://example.org/b.png", "https://example.org/c.mp4"
			switch mode {
			case "image":
				input.FrameImages = []FrameImage{{ImageURL: a}, {FrameType: "last", ImageURL: b}}
				want["image_url"], want["end_image_url"] = a, b
			case "reference":
				input.InputReferences = []InputReference{{URL: a}, {Type: "audio", URL: "https://example.org/a.mp3"}, {Type: "video", URL: c}}
				want["reference_image_urls"] = []any{a}
				want["reference_audio_urls"] = []any{"https://example.org/a.mp3"}
				want["reference_video_urls"] = []any{c}
			}
			resolved := resolvedVideoRequest(t, input)
			registry := NewRegistry(ProviderKeys{FAL: "test", Venice: "test"}, nil)
			if routes := registry.Supporting(resolved); len(routes) != 1 || routes[0].ID() != "fal" {
				t.Fatal("must route only to fal")
			}
			endpoint := "sand-ai/magi-2/" + mode + "-to-video"
			client := NewFALVideoClient("test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host == "v3b.fal.media" {
					if r.URL.String() != magiResultURL || r.Method != "GET" || r.Header.Get("Authorization") != "" {
						t.Fatal("unsafe result download")
					}
					res := response(200, "video/mp4", "test")
					res.ContentLength = 4
					return res, nil
				}
				if r.URL.Host != "queue.fal.run" || r.Header.Get("Authorization") != "Key test" {
					t.Fatal("wrong queue host or auth")
				}
				switch r.Method + " " + r.URL.Path {
				case "POST /" + endpoint:
					if r.Header.Get("X-Fal-Store-IO") != "0" || r.Header.Get("X-Fal-Object-Lifecycle-Preference") != `{"expiration_duration_seconds":86400}` {
						t.Fatal("missing MAGI-2 retention controls")
					}
					var got map[string]any
					if json.NewDecoder(r.Body).Decode(&got) != nil || !reflect.DeepEqual(got, want) {
						t.Fatalf("payload=%v, want %v", got, want)
					}
					return response(200, "application/json", `{"request_id":"job-123"}`), nil
				case "GET /sand-ai/magi-2/requests/job-123/status":
					return response(200, "application/json", `{"status":"COMPLETED"}`), nil
				case "GET /sand-ai/magi-2/requests/job-123":
					return response(200, "application/json", `{"video":{"url":"`+magiResultURL+`","content_type":"video/mp4","file_size":4}}`), nil
				default:
					t.Fatalf("unexpected call %v", r.URL)
					return nil, nil
				}
			})})
			ctx := context.Background()
			if quote, err := client.QuoteResolved(ctx, resolved); err != nil || quote != 480_000 {
				t.Fatalf("quote=%d err=%v", quote, err)
			}
			job, err := client.QueueResolved(ctx, resolved)
			if err != nil || job.ProviderModel != endpoint {
				t.Fatalf("job=%v err=%v", job, err)
			}
			result, err := client.Retrieve(ctx, job.ProviderModel, job.QueueID)
			if err != nil || result.State != PollCompleted || result.DownloadURL != magiResultURL {
				t.Fatalf("poll=%v err=%v", result, err)
			}
			file, err := client.Download(ctx, result.DownloadURL)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Body.Close()
			if data, err := io.ReadAll(file.Body); err != nil || string(data) != "test" {
				t.Fatal("missing video content")
			}
		})
	}
}

func TestMagiConstraints(t *testing.T) {
	if !falMediaAvailable {
		return
	}
	client := NewFALVideoClient("test", nil)
	for _, seconds := range []int{0, 30} {
		req := resolvedVideoRequest(t, CreateRequest{Model: falMagiID, Prompt: "x", Duration: seconds})
		quote, err := client.QuoteResolved(context.Background(), req)
		if seconds == 0 {
			seconds = 5
		}
		if err != nil || quote != 120_000*seconds || !req.GenerateAudio {
			t.Fatalf("quote=%d audio=%t err=%v", quote, req.GenerateAudio, err)
		}
		req.UpstreamModel = "minimax/h3-max/text-to-video"
		if client.Supports(req) {
			t.Fatal("wrong upstream accepted")
		}
	}
	invalidSeed := int64(1 << 32)
	frame := FrameImage{URL: "https://example.org/a.png"}
	refs := make([]InputReference, 11)
	for i := range refs {
		refs[i].URL = frame.URL
	}
	for _, in := range []CreateRequest{
		{Duration: 3}, {Duration: 31}, {Seed: &invalidSeed}, {Resolution: "720p"}, {NegativePrompt: "x"},
		{FrameImages: []FrameImage{{FrameType: "last", URL: frame.URL}}},
		{FrameImages: []FrameImage{frame}, InputReferences: refs[:1]}, {InputReferences: refs},
	} {
		in.Model, in.Prompt = falMagiID, "test"
		if _, err := ResolveRequest(&in); err == nil {
			t.Fatalf("accepted invalid request %+v", in)
		}
	}
}

func TestMagiArtifactLimits(t *testing.T) {
	calls := 0
	client := NewFALVideoClient("test", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		res := response(200, "video/mp4", "test")
		res.ContentLength = 4
		switch calls {
		case 1:
			res.StatusCode = 302
			res.Header.Set("Location", magiResultURL)
		case 2:
			res.ContentLength = maxMagiBytes + 1
		case 3:
			res.Header.Set("Content-Type", "text/plain")
		}
		return res, nil
	})})
	ctx := context.Background()
	for _, raw := range []string{"https://example.com/files/a/v.mp4", "https://v3b.fal.media.evil.invalid/files/a/b.mp4", magiResultURL + "?url=test", "https://v3b.fal.media/files/../bad.mp4", "https://user@v3b.fal.media/files/a/b.mp4", "http://v3b.fal.media/files/a/b.mp4"} {
		if _, err := client.Download(ctx, raw); err == nil {
			t.Fatal("unsafe URL accepted")
		}
	}
	if calls != 0 {
		t.Fatal("invalid URL reached transport")
	}
	for i := 1; i <= 3; i++ {
		if _, err := client.Download(ctx, magiResultURL); err == nil || (falMediaAvailable && calls != i) || (!falMediaAvailable && calls != 0) {
			t.Fatalf("bad response accepted or redirect followed, calls=%d", calls)
		}
	}
}
