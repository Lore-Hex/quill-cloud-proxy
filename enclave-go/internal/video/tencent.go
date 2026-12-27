package video

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
)

const wandBaseURL = "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/"
const tencentVideoOrigin = "aigc-output-video-hk-1326893053.cos.ap-hongkong.myqcloud.com"
const vegaVideoOrigin = "wandagentworker-singapore-1326893053.cos.ap-singapore.myqcloud.com"

var tencentID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,160}$`)

type tencentProfile struct {
	title, family string
	seconds       int
	resolution    string
	tokens        int
	image         bool
}

// Only combinations with a qualified native request and a bounded meter.
// These are TokenHub billing units for a whole job, not generated frames.
var tencentVideos = map[string]tencentProfile{
	"tencent/wand-vega-motion-1.0-lite":     {"WAND Vega Motion 1.0 Lite", "motion", 10, "1080p", 500000, false},
	"tencent/kling-video-v4":                {"Kling Video 4", "kling", 3, "720p", 294375, false},
	"tencent/kling-video-v4-flash":          {"Kling Video 4 Flash", "kling", 3, "720p", 176250, false},
	"tencent/kling-video-v4.5-preview":      {"Kling Video 4.5 Preview", "kling", 3, "480p", 123750, false},
	"tencent/minimax-video-h3-highspeed":    {"MiniMax H3 Highspeed", "minimax", 4, "480p", 100000, false},
	"tencent/minimax-video-h3-lite":         {"MiniMax H3 Lite", "minimax", 4, "480p", 62500, false},
	"tencent/pixverse-video-v6.0-max":       {"PixVerse V6 Max", "pixverse", 1, "360p", 16667, false},
	"tencent/pixverse-video-v7":             {"PixVerse V7", "pixverse", 3, "480p", 66669, false},
	"tencent/vidu-video-q3-pro":             {"Vidu Q3 Pro", "vidu", 1, "540p", 28125, false},
	"tencent/vidu-video-q3-turbo":           {"Vidu Q3 Turbo", "vidu", 1, "540p", 21875, false},
	"tencent/vidu-video-q3":                 {"Vidu Q3", "vidu", 3, "540p", 65625, true},
	"tencent/vidu-video-q4-preview":         {"Vidu Q4 Preview", "vidu", 3, "540p", 90000, true},
	"tencent/wand-vega-video-1.0-lite":      {"WAND Vega 1.0 lite", "vega", 4, "480p", 114250, false},
	"tencent/wand-vega-video-1.0-rtc":       {"WAND Vega 1.0 RTC", "rtc", 4, "480p", 125000, false},
	"tencent/wand-vega-video-1.5-lite":      {"WAND Vega 1.5 lite", "vega", 4, "480p", 112500, false},
	"tencent/wand-vega-video-1.8-flash":     {"WAND Vega 1.8 flash", "vega", 4, "480p", 112500, false},
	"tencent/wand-vega-video-1.8-flash-hw":  {"WAND Vega 1.8 flash hw", "vega", 4, "480p", 112500, false},
	"tencent/wand-vega-video-1.8-flash-hwp": {"WAND Vega 1.8 flash hwp", "vega", 4, "480p", 153000, false},
}

var tencentVideoIDs []string

func init() {
	for id, p := range tencentVideos {
		n := strings.TrimPrefix(id, "tencent/")
		m := Model{ID: id, Name: p.title, Description: p.title + " via Tencent TokenHub.", DefaultDuration: p.seconds, DefaultAspectRatio: "16:9", DefaultResolution: p.resolution, AllowedDurations: []int{p.seconds}, AllowedAspectRatios: []string{"16:9"}, AllowedResolutions: []string{p.resolution}, PromptCharacterLimit: 512, TextProviderModel: n, DirectOnly: true}
		if p.image {
			m.SupportsImage = true
			m.ImageProviderModel = n
			m.Description += " Requires one first frame."
		}
		models[id] = m
		tencentVideoIDs = append(tencentVideoIDs, id)
	}
	slices.Sort(tencentVideoIDs)
}

type tencentClient struct {
	key    string
	client *http.Client
}

func newTencentClient(key string, client *http.Client) *tencentClient {
	if client == nil {
		client = llm.NewProviderHTTPClient()
	}
	cp := *client
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &tencentClient{key, &cp}
}
func (c *tencentClient) ID() string    { return "tencent" }
func (c *tencentClient) Enabled() bool { return c.key != "" }
func (c *tencentClient) Supports(r *ResolvedRequest) bool {
	if r == nil {
		return false
	}
	p, ok := tencentVideos[r.Model.ID]
	return ok && (r.UpstreamModel == "" || "tencent/"+r.UpstreamModel == r.Model.ID) &&
		r.DurationSeconds == p.seconds && r.Resolution == p.resolution && r.AspectRatio == "16:9" &&
		r.Seed == nil && !r.GenerateAudio && r.NegativePrompt == "" &&
		(r.FirstFrame != "") == p.image && r.LastFrame == "" && r.VideoReference == "" && r.AudioReference == "" && len(r.ReferenceImages) == 0
}
func (c *tencentClient) OutputTokenLimit(r *ResolvedRequest) (int, error) {
	if !c.Supports(r) {
		return 0, errors.New("unsupported Tencent video profile")
	}
	return tencentVideos[r.Model.ID].tokens, nil
}
func (c *tencentClient) QuoteResolved(_ context.Context, r *ResolvedRequest) (int, error) {
	_, err := c.OutputTokenLimit(r)
	return 0, err
}

func (p tencentProfile) path(native string) (string, string) {
	switch p.family {
	case "kling":
		return "kling/text-to-video", "kling/tasks/"
	case "vidu":
		switch native {
		case "vidu-video-q4-preview":
			return "vidu/image-to-video", "vidu/tasks/"
		case "vidu-video-q3":
			return "vidu/reference-to-video", "vidu/tasks/"
		default:
			return "vidu/text-to-video", "vidu/tasks/"
		}
	case "pixverse":
		return "pixverse/text-to-video", "pixverse/tasks/"
	case "minimax":
		return "minimax-video-v2/generation", "minimax-video-v2/tasks/"
	case "vega":
		return "vega-videos/tasks", "vega-videos/tasks/"
	case "rtc":
		return "vega-videos-rtc/generation/async", "vega-videos-rtc/tasks/"
	case "motion":
		return "vega-motion", "vega-motion/tasks/"
	}
	return "", ""
}

func (c *tencentClient) request(ctx context.Context, path string, body map[string]any, out any) error {
	if !c.Enabled() || path == "" {
		return errors.New("missing Tencent configuration")
	}
	method := http.MethodGet
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		method = http.MethodPost
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, wandBaseURL+path, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return errors.New("Tencent video request failed")
	}
	defer resp.Body.Close()
	if err := requireProviderSuccess(c.ID(), resp); err != nil {
		return err
	}
	const limit = 256 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, out) != nil {
		return errors.New("invalid Tencent video response")
	}
	return nil
}

func (c *tencentClient) QueueResolved(ctx context.Context, r *ResolvedRequest) (*QueueResult, error) {
	if !c.Supports(r) {
		return nil, errors.New("unsupported Tencent video profile")
	}
	n := strings.TrimPrefix(r.Model.ID, "tencent/")
	p := tencentVideos[r.Model.ID]
	path, _ := p.path(n)
	b := map[string]any{"model": n, "prompt": r.Prompt, "duration": p.seconds, "aspect_ratio": r.AspectRatio}
	switch p.family {
	case "motion":
		b = map[string]any{"model": n, "prompt": r.Prompt, "type": 0, "mode": 0, "target_seconds": p.seconds, "resolution": p.resolution, "aspect": r.AspectRatio}
	case "kling":
		b = map[string]any{"model": n, "prompt": r.Prompt, "settings": map[string]any{"duration": p.seconds, "aspect_ratio": r.AspectRatio, "resolution": p.resolution}}
	case "pixverse":
		b["quality"], b["generate_audio_switch"] = p.resolution, false
	case "vidu":
		b["resolution"], b["audio"] = p.resolution, false
		if p.image {
			mime, raw, err := llm.LoadNormalizedImage(ctx, r.FirstFrame)
			if err != nil {
				return nil, &InputError{Message: "invalid Tencent source frame"}
			}
			b["images"] = []string{"data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw)}
			if n == "vidu-video-q4-preview" {
				delete(b, "aspect_ratio")
			}
		}
	case "minimax", "vega", "rtc":
		b = map[string]any{"model": n, "content": []map[string]string{{"type": "text", "text": r.Prompt}}, "duration": p.seconds, "ratio": r.AspectRatio, "resolution": strings.ToUpper(p.resolution)}
	}
	var j struct {
		ID     string
		TaskID string `json:"task_id"`
		Data   struct{ ID string }
		Resp   struct {
			VideoID string `json:"video_id"`
		}
		Code, ErrCode, RespCode int
		Error                   json.RawMessage
	}
	if err := c.request(ctx, path, b, &j); err != nil {
		return nil, err
	}
	id := j.TaskID
	switch p.family {
	case "vega":
		id = j.ID
	case "kling":
		id = j.Data.ID
	case "pixverse":
		id = j.Resp.VideoID
	}
	if j.Code != 0 || j.ErrCode != 0 || j.RespCode != 0 || len(j.Error) > 0 || !tencentID.MatchString(id) {
		return nil, errors.New("invalid Tencent submission")
	}
	return &QueueResult{ProviderModel: n, QueueID: id}, nil
}

func (c *tencentClient) Complete(context.Context, string, string) error { return nil }

func tencentURL(raw, origin string) bool {
	u, err := validateDownloadURL(raw)
	return err == nil && u.Host == origin && u.Fragment == "" && u.Path != ""
}
func (c *tencentClient) Download(ctx context.Context, raw string) (*PollResult, error) {
	if !tencentURL(raw, tencentVideoOrigin) && !tencentURL(raw, vegaVideoOrigin) &&
		!tencentURL(raw, motionOrigin) && !tencentURL(raw, rtcOrigin) {
		return nil, errors.New("incorrect Tencent video origin")
	}
	return downloadVideo(ctx, c.client, raw, c.ID(), nil)
}
