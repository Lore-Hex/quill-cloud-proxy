package video

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

const motionOrigin = "motion-sg-1306165765.cos.ap-singapore.myqcloud.com"
const rtcOrigin = "platform-wand-aigc-vega-videogen-ue-1326893053.cos.na-ashburn.myqcloud.com"

type tencentPoll struct {
	Result struct {
		VideoURL string `json:"video_url"`
		Tokens   int    `json:"total_tokens"`
	}
	ID, Status, State, Model string
	TaskID                   string `json:"task_id"`
	Error                    json.RawMessage
	Code, ErrCode, RespCode  int
	Usage                    struct {
		Tokens int `json:"total_tokens"`
	} `json:"tokenhub_usage"`
	Content struct {
		VideoURL string `json:"video_url"`
	}
	Task struct {
		ID, Status, Model string
		Resolution, Ratio string
		Duration          int
		Usage             struct {
			Tokens int `json:"total_tokens"`
		}
		Content struct{ URL string }
	}
	Data []struct {
		Status, ID string
		Outputs    []struct{ Type, URL string }
	}
	Resp struct {
		ID, URL string
		Status  int
	}
	Creations []struct{ URL string }
}

func (c *tencentClient) Retrieve(ctx context.Context, n, id string) (*PollResult, error) {
	p, ok := tencentVideos["tencent/"+n]
	if !ok || !tencentID.MatchString(id) {
		return nil, errors.New("invalid Tencent task")
	}
	_, query := p.path(n)
	var j tencentPoll
	if err := c.request(ctx, query+id, nil, &j); err != nil {
		return nil, err
	}
	if j.Code != 0 || j.ErrCode != 0 || j.RespCode != 0 || (len(j.Error) > 0 && string(j.Error) != "null") {
		return nil, errors.New("Tencent query error")
	}
	status, task, origin, raw := j.Status, j.ID, tencentVideoOrigin, ""
	switch p.family {
	case "motion":
		if j.Model != n {
			return nil, errors.New("incorrect Motion model")
		}
		status, task, origin, raw = strings.ToLower(j.Status), j.TaskID, motionOrigin, j.Result.VideoURL
		j.Usage.Tokens = j.Result.Tokens
	case "vega":
		if j.Model != "" && j.Model != n {
			return nil, errors.New("incorrect Vega model")
		}
		origin, raw = vegaVideoOrigin, j.Content.VideoURL
	case "rtc":
		t := j.Task
		if t.Model != n || (t.Status == "succeeded" && (!strings.EqualFold(t.Resolution, p.resolution) ||
			t.Duration != p.seconds || t.Ratio != "16:9")) {
			return nil, errors.New("incorrect RTC result profile")
		}
		status, task, origin, raw = t.Status, t.ID, rtcOrigin, t.Content.URL
		j.Usage.Tokens = t.Usage.Tokens
	case "minimax":
		if j.Task.Model != "" && !strings.EqualFold(j.Task.Model, strings.Replace(n, "-video-", "-", 1)) {
			return nil, errors.New("incorrect MiniMax model")
		}
		status, task, raw = j.Task.Status, j.Task.ID, j.Task.Content.URL
	case "vidu":
		if j.Model != "" && j.Model != strings.Replace(n, "-video-", "", 1) {
			return nil, errors.New("incorrect Vidu model")
		}
		status, task = j.State, j.TaskID
		if len(j.Creations) == 1 {
			raw = j.Creations[0].URL
		}
	case "kling":
		if len(j.Data) != 1 {
			return nil, errors.New("unexpected Kling task count")
		}
		data := j.Data[0]
		status, task = data.Status, data.ID
		if len(data.Outputs) == 1 && data.Outputs[0].Type == "video" {
			raw = data.Outputs[0].URL
		}
	case "pixverse":
		task, raw = j.Resp.ID, j.Resp.URL
		switch j.Resp.Status {
		case 1:
			status = "succeeded"
		case 5:
			status = "processing"
		case 6, 7, 8:
			status = "failed"
		default:
			return nil, errors.New("unexpected PixVerse status")
		}
	}
	if task != id {
		return nil, errors.New("incorrect Tencent task identity")
	}
	switch status {
	case "submitted", "pending", "created", "queueing", "queued", "processing", "running", "in_progress":
		return &PollResult{State: PollProcessing, ProviderStatus: status}, nil
	case "failed", "failure", "canceled", "cancelled", "expired":
		return &PollResult{State: PollFailed, ProviderStatus: status}, nil
	case "succeeded", "success":
		// Motion is variable-rate: the bound is not a price. Only its actual
		// reported usage settles. Other profiles have an exact per-clip tariff.
		variable := p.family == "motion" || n == "vidu-video-q4-preview"
		if j.Usage.Tokens <= 0 || j.Usage.Tokens > p.tokens || (!variable && j.Usage.Tokens != p.tokens) || !tencentURL(raw, origin) {
			return nil, errors.New("Tencent video result does not match authorized tariff or origin")
		}
		return &PollResult{State: PollCompleted, ProviderStatus: status, DownloadURL: raw, OutputTokens: j.Usage.Tokens}, nil
	default:
		return nil, errors.New("unknown Tencent task state")
	}
}
