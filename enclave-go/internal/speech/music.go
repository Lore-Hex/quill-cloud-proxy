package speech

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"unicode/utf8"
)

const musicOrigin = "aigc-output-audio-hk-1326893053.cos.ap-hongkong.myqcloud.com"

func (s Spec) Music() bool {
	return s.Provider == "tencent" && s.Upstream == "mureka-music-v9.5"
}

// Music shares the prepaid single-result audio ledger, not a per-character
// rate. Only the instrumental product is priced; do not forward arbitrary
// options to the lyrics, vocals, or remix APIs.
func (c *Client) generateMusic(ctx context.Context, spec Spec, r *Request, key string) (*Result, error) {
	if c.artifactClient == nil || !spec.Music() || r.Voice != "instrumental" || r.Format != "mp3" || r.Speed == nil || *r.Speed != 1 || utf8.RuneCountInString(r.Input) > spec.MaxCharacters {
		return nil, errors.New("invalid music request")
	}
	body, err := json.Marshal(map[string]any{"model": spec.Upstream, "prompt": r.Input, "n": 1, "duration": 120})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://tokenhub-intl.tencentcloudmaas.com/v1/wand/mureka-music/instrumental-generation", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errors.New("music generation failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &ProviderError{Status: resp.StatusCode}
	}
	var reply struct {
		Status, Model string
		Error         json.RawMessage
		Choices       []struct {
			URL      string
			Duration int
		}
		Usage struct {
			Tokens int `json:"total_tokens"`
		} `json:"tokenhub_usage"`
	}
	const limit = 128 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &reply) != nil || len(reply.Error) != 0 || reply.Status != "succeeded" || reply.Model != "mureka-9.5" || reply.Usage.Tokens != 93750 || len(reply.Choices) != 1 || reply.Choices[0].Duration <= 0 {
		return nil, &ResponseError{Err: errors.New("unexpected music result or tariff")}
	}
	u, err := url.Parse(reply.Choices[0].URL)
	if err != nil || u.Scheme != "https" || u.Host != musicOrigin || u.User != nil || u.Path == "" || u.Fragment != "" {
		return nil, &ResponseError{Err: errors.New("unexpected music origin")}
	}
	artifact, err := c.artifactClient(c.http, u.String())
	if err != nil {
		return nil, errors.New("unavailable music origin")
	}
	defer artifact.CloseIdleConnections()
	get, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("invalid music location")
	}
	file, err := artifact.Do(get)
	if err != nil {
		return nil, errors.New("music download failed")
	}
	defer file.Body.Close()
	if file.StatusCode != http.StatusOK || file.ContentLength > MaxAudioBytes {
		return nil, errors.New("unavailable music artifact")
	}
	audio, err := io.ReadAll(io.LimitReader(file.Body, MaxAudioBytes+1))
	if err != nil || len(audio) < 4096 || len(audio) > MaxAudioBytes || !validMP3(audio, 0) {
		return nil, &ResponseError{Err: errors.New("invalid music artifact")}
	}
	return &Result{Audio: audio, ContentType: "audio/mpeg"}, nil
}
