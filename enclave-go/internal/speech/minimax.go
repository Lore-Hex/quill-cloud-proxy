package speech

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/hajimehoshi/go-mp3"
)

const miniMaxVoice = "English_expressive_narrator"
const miniMaxAudioLimit = 2 << 20

// Admission reserves one unit per character. Do not promise the same meter
// for Unicode or provider markup until both have been qualified.
func miniMaxBillableText(s string) bool {
	if strings.TrimSpace(s) == "" || len(s) > 256 || strings.ContainsAny(s, "<>") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 32 || s[i] > 126 {
			return false
		}
	}
	return true
}

func (c *Client) generateMiniMax(ctx context.Context, spec Spec, req *Request, key string) (*Result, error) {
	if req.Voice != miniMaxVoice || req.Format != "mp3" || req.Speed == nil || *req.Speed != 1 || !miniMaxBillableText(req.Input) {
		return nil, errors.New("unsupported MiniMax speech settings")
	}
	payload, err := json.Marshal(map[string]any{
		"model": spec.Upstream, "text": req.Input, "stream": false, "output_format": "hex",
		"voice_setting": map[string]string{"voice_id": miniMaxVoice},
		"audio_setting": map[string]any{"sample_rate": 32000, "format": "mp3", "bitrate": 128000, "channel": 1},
	})
	if err != nil {
		return nil, errors.New("invalid MiniMax speech request")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.minimax.io/v1/t2a_v2", bytes.NewReader(payload))
	if err != nil {
		return nil, errors.New("invalid MiniMax speech endpoint")
	}
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(r)
	if err != nil {
		return nil, errors.New("MiniMax speech unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &ProviderError{Status: resp.StatusCode}
	}
	audio, err := readMiniMaxAudio(resp, req)
	if err != nil {
		return nil, &ResponseError{Err: err}
	}
	return &Result{Audio: audio, ContentType: "audio/mpeg"}, nil
}

// readMiniMaxAudio checks a 200 answer. MiniMax reports its own errors, such
// as an empty balance, inside one.
func readMiniMaxAudio(resp *http.Response, req *Request) ([]byte, error) {
	mtype, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mtype != "application/json" {
		return nil, errors.New("invalid MiniMax speech content type")
	}
	const maxBody = 2*miniMaxAudioLimit + 16384
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(body) > maxBody {
		return nil, errors.New("invalid MiniMax speech response size")
	}
	var msg struct {
		Base struct {
			Code *int `json:"status_code"`
		} `json:"base_resp"`
		Data struct {
			Audio  string `json:"audio"`
			Status int    `json:"status"`
		} `json:"data"`
		Extra struct {
			Characters int    `json:"usage_characters"`
			Bytes      int    `json:"audio_size"`
			Format     string `json:"audio_format"`
			Rate       int    `json:"audio_sample_rate"`
			Channels   int    `json:"audio_channel"`
		} `json:"extra_info"`
	}
	if json.Unmarshal(body, &msg) != nil || msg.Base.Code == nil || *msg.Base.Code != 0 || msg.Data.Status != 2 ||
		msg.Extra.Characters != len(req.Input) || msg.Extra.Format != "mp3" || msg.Extra.Rate != 32000 ||
		msg.Extra.Channels != 1 || msg.Extra.Bytes < 4 || msg.Extra.Bytes > miniMaxAudioLimit || len(msg.Data.Audio) != 2*msg.Extra.Bytes {
		return nil, errors.New("invalid MiniMax speech meter or output")
	}
	audio, err := hex.DecodeString(msg.Data.Audio)
	if err != nil || !validMiniMaxMP3(audio) {
		return nil, errors.New("invalid MiniMax MP3")
	}
	return audio, nil
}

func validMiniMaxMP3(audio []byte) bool {
	return validMP3(audio, 32000)
}

func validMP3(audio []byte, requiredRate int) bool {
	// Strip the bounded ID3 tag before feeding the upstream decoder; it
	// may otherwise allocate the declared tag length from untrusted input.
	if bytes.HasPrefix(audio, []byte("ID3")) {
		if len(audio) < 10 {
			return false
		}
		size := 0
		for _, b := range audio[6:10] {
			if b >= 128 {
				return false
			}
			size = size<<7 | int(b)
		}
		if size > len(audio)-10 {
			return false
		}
		audio = audio[10+size:]
	}
	if len(audio) < 4 || audio[0] != 0xff || audio[1]&0xe0 != 0xe0 {
		return false
	}
	decoder, err := mp3.NewDecoder(bytes.NewBuffer(audio))
	if err != nil || (requiredRate != 0 && decoder.SampleRate() != requiredRate) {
		return false
	}
	var pcm [4096]byte
	_, err = io.ReadFull(decoder, pcm[:])
	return err == nil
}
