package video

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestTencentVideoBoundAndMeter(t *testing.T) {
	for id, p := range tencentVideos {
		t.Run(id, func(t *testing.T) {
			req := &CreateRequest{Model: id, Prompt: "blue square"}
			if p.image {
				if _, err := ResolveRequest(req); err == nil {
					t.Fatal("missing frame accepted")
				}
				req.FrameImages = []FrameImage{{FrameType: "first_frame", ImageURL: "https://example.org/square.png"}}
			}
			r, err := ResolveRequest(req)
			if err != nil {
				t.Fatal(err)
			}
			n := strings.TrimPrefix(id, "tencent/")
			tokens := p.tokens
			if p.family == "motion" {
				tokens = 128455
			}
			host := tencentVideoOrigin
			if p.family == "rtc" {
				host = rtcOrigin
			}
			if p.family == "vega" {
				host = vegaVideoOrigin
			}
			if p.family == "motion" {
				host = motionOrigin
			}
			servedID := "sample"
			c := newTencentClient("fixture", &http.Client{Transport: bytePlusTestTransport(func(request *http.Request) (*http.Response, error) {
				_, path := p.path(n)
				if request.Method != "GET" || request.Header.Get("Authorization") != "Bearer fixture" || request.URL.String() != wandBaseURL+path+"sample" {
					t.Fatal("unexpected request")
				}
				link := "https://" + host + "/out.mp4"
				media := map[string]any{"url": link, "type": "video"}
				data := map[string]any{"id": servedID, "status": "succeeded", "outputs": []any{media}, "content": media}
				j := map[string]any{"status": "succeeded", "state": "success", "task_id": servedID, "id": servedID,
					"content": map[string]string{"video_url": link}, "creations": []any{media}, "data": []any{data}, "task": data,
					"Resp": map[string]any{"status": 1, "id": servedID, "url": link}, "tokenhub_usage": map[string]int{"total_tokens": tokens},
				}
				if p.family == "motion" {
					j["model"] = n
					j["result"] = map[string]any{"total_tokens": tokens, "video_url": link}
				}
				if p.family == "rtc" {
					delete(j, "tokenhub_usage")
					data["model"], data["duration"], data["resolution"], data["ratio"] = n, 4, "480P", "16:9"
					data["usage"] = map[string]int{"total_tokens": tokens}
				}
				raw, err := json.Marshal(j)
				if err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
			})})
			limit, err := c.OutputTokenLimit(r)
			if err != nil || limit != p.tokens || limit > 2000000 || !r.Model.DirectOnly {
				t.Fatal(limit, err)
			}
			result, err := c.Retrieve(context.Background(), n, "sample")
			if err != nil || result.State != PollCompleted || result.OutputTokens != tokens {
				t.Fatal(result, err)
			}
			for _, bad := range []string{"../bad", "?x", "x/y", "x%2fy"} {
				if _, err := c.Retrieve(context.Background(), n, bad); err == nil {
					t.Fatal("bad task accepted")
				}
			}
			for _, field := range []string{"usage", "over", "id", "origin"} {
				servedID = "sample"
				tokens = p.tokens
				switch field {
				case "usage":
					tokens = 0
				case "over":
					tokens++
				case "id":
					servedID = "wrong"
				case "origin":
					host += ".invalid"
				}
				if _, err := c.Retrieve(context.Background(), n, "sample"); err == nil {
					t.Fatal(fmt.Sprintf("accepted bad %s", field))
				}
			}
			r.UpstreamModel = "unexpected"
			if c.Supports(r) {
				t.Fatal("upstream mismatch")
			}
		})
	}
}
