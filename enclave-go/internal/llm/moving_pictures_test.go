package llm

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/png"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// colours of the pictures, which are told apart by them however they are encoded.
var pictureColours = map[string]color.NRGBA{"red": {R: 255, A: 255}, "green": {G: 255, A: 255}, "blue": {B: 255, A: 255}}

func pictureOf(t *testing.T, colour string) []byte {
	t.Helper()
	picture := image.NewNRGBA(image.Rect(0, 0, 2, 3))
	draw.Draw(picture, picture.Bounds(), image.NewUniform(pictureColours[colour]), image.Point{}, draw.Src)
	var out bytes.Buffer
	if err := png.Encode(&out, picture); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

var pngOnTheWire = regexp.MustCompile(`(data:image/png;base64,|"data":")([A-Za-z0-9+/=]+)`)

type pictureHost func(*http.Request) (*http.Response, error)

func (f pictureHost) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// namedPictures is the JSON of value with each PNG's data replaced by its colour.
func namedPictures(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return pngOnTheWire.ReplaceAllStringFunc(string(encoded), func(found string) string {
		part := pngOnTheWire.FindStringSubmatch(found)
		data, err := base64.StdEncoding.DecodeString(part[2])
		if err != nil {
			t.Fatal(err)
		}
		picture, format, err := image.Decode(bytes.NewReader(data))
		if err != nil || format != "png" {
			t.Fatalf("a %s where a PNG is named: %v", format, err)
		}
		for name, colour := range pictureColours {
			if color.NRGBAModel.Convert(picture.At(1, 2)) == colour {
				return part[1] + name
			}
		}
		return part[1] + "another picture"
	})
}

func redPictures(t *testing.T, body string) int {
	t.Helper()
	var wire any
	if err := json.Unmarshal([]byte(body), &wire); err != nil {
		t.Errorf("%q: %v", body, err)
	}
	named := namedPictures(t, wire)
	return strings.Count(named, `base64,red"`) + strings.Count(named, `"data":"red"`)
}

func claudeImage(mediaType string, data []byte) string {
	return `{"type":"image","source":{"type":"base64","media_type":"` + mediaType + `","data":"` + base64.StdEncoding.EncodeToString(data) + `"}}`
}

func claudeRequest(t *testing.T, messages string) (*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) {
	t.Helper()
	native := adapter.AnthropicNativeRequest{Model: "test", MaxTokens: 64}
	if err := json.Unmarshal([]byte(messages), &native.Messages); err != nil {
		t.Fatal(err)
	}
	body, err := adapter.MessagesToAnthropic(&native)
	if err != nil {
		t.Fatal(err)
	}
	return adapter.MessagesToChatShim(&native), body
}

func sameJSON(t *testing.T, got any, want string) {
	t.Helper()
	named := namedPictures(t, got)
	var g, w any
	if json.Unmarshal([]byte(named), &g) != nil || json.Unmarshal([]byte(want), &w) != nil {
		t.Fatalf("not JSON: %s or %s", named, want)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("got  %s\nwant %s", named, want)
	}
}

// movingGIF is 4 by 4 and has two frames: a red one of 2 by 2 in its middle, and
// a blue one. It is data and not made here, because to import the encoder would
// give the code under test the decoder that it has to bring itself.
const movingGIF = "R0lGODlhBAAEAAAAACH/C05FVFNDQVBFMi4wAwEAAAAh+QQAAQAAACwBAAEAAgACAID/AAAAAAACAoRRACH5BAABAAAALAAAAAAEAAQAgAAA/wAAAAIEhI8JBQA7"

// A picture that was generated, or that one is made from, is no GIF, also not under
// another format's name.
func TestMovingPictureIsNoPictureToGenerateFrom(t *testing.T) {
	for _, declared := range []string{"image/gif", "IMAGE/GIF; x=1", "image/png", "image/jpeg", "image/webp", ""} {
		_, _, err := LoadNormalizedImage(t.Context(), "data:"+declared+";base64,"+movingGIF)
		var refused interface{ ClientInputMessage() string }
		if !errors.As(err, &refused) || refused.ClientInputMessage() != "invalid image input" {
			t.Errorf("%q: err = %v", declared, err)
		}
	}
	mediaType, data, err := LoadNormalizedImage(t.Context(), "data:image/png;base64,"+base64.StdEncoding.EncodeToString(pictureOf(t, "red")))
	if err != nil || mediaType != "image/png" || len(data) == 0 {
		t.Errorf("a PNG: %q of %d, %v", mediaType, len(data), err)
	}
}

// movingFrom are the requests that may hold a GIF: a Claude-style one alone, and
// not if its model draws. A model may draw from what it is shown, so it would be
// shown a first frame as if that were the whole.
var movingFrom = map[string]struct {
	model                 string
	native, images, takes bool
}{
	"a Claude-style request":         {"", true, false, true},
	"one to a model that draws":      {"gemini-3.1-flash-image", true, false, false},
	"a chat":                         {"", false, false, false},
	"a chat with a model that draws": {"gemini-3.1-flash-image", false, false, false},
	"the images route":               {"gemini-3.1-flash-image", false, true, false},
	"the images route, another name": {"", false, true, false},
}

func requestWithPicture(t *testing.T, native, images bool, picture string) (*qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) {
	t.Helper()
	if native {
		return claudeRequest(t, `[{"role":"user","content":[{"type":"image_url","image_url":{"url":"`+picture+`"}}]}]`)
	}
	req := &qtypes.OpenAIChatRequest{Model: "test", ImageGeneration: images, Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: []qtypes.ChatContentPart{
		{Type: "text", Text: "draw"}, {Type: "image_url", ImageURL: &qtypes.ChatImageURL{URL: picture}},
	}}}}
	body, err := adapter.ToAnthropic(req, "test")
	if err != nil {
		t.Fatal(err)
	}
	return req, body
}

func refusesPicture(err error) bool {
	var refused interface{ ClientInputMessage() string }
	return errors.As(err, &refused) && refused.ClientInputMessage() == "invalid image input"
}

// A build with one provider of its own asks Gemini in the format of Chat Completions.
func TestMovingPictureOverChatCompletions(t *testing.T) {
	for name, tc := range movingFrom {
		for picture, taken := range map[string]bool{
			"data:image/png;base64," + base64.StdEncoding.EncodeToString(pictureOf(t, "red")): true,
			"data:image/gif;base64," + movingGIF:                                              tc.takes,
			"data:image/png;base64," + movingGIF:                                              tc.takes,
		} {
			sent := ""
			host := &http.Client{Transport: pictureHost(func(r *http.Request) (*http.Response, error) {
				wire, err := io.ReadAll(r.Body)
				sent = string(wire)
				return nil, cmp.Or(err, errors.New("no provider"))
			})}
			req, body := requestWithPicture(t, tc.native, tc.images, picture)
			err := invokeOpenAICompatibleStreamingWithClientOptions(t.Context(), host, "google-ai-studio", "https://provider.test/v1", "key", req, body, io.Discard, cmp.Or(tc.model, "gemini-3.1-pro"), openAICompatibleInvocationOptions{})
			if taken && (sent == "" || redPictures(t, sent) != 1) || !taken && (sent != "" || !refusesPicture(err)) {
				t.Errorf("%s, %.16s: err = %v, sent %q", name, picture, err, sent)
			}
		}
	}
}

// Claude is sent a chat's picture in its own format, by every build.
func TestMovingPictureOfAChatDoesNotGoToClaude(t *testing.T) {
	for picture, taken := range map[string]bool{base64.StdEncoding.EncodeToString(pictureOf(t, "red")): true, movingGIF: false} {
		_, body := requestWithPicture(t, false, false, "data:image/png;base64,"+picture)
		sent, err := anthropicBodyWithFetchedImages(t.Context(), body)
		if taken && (err != nil || strings.Count(namedPictures(t, sent.Messages), `"data":"red"`) != 1) || !taken && !refusesPicture(err) {
			t.Errorf("%.8s: err = %v", picture, err)
		}
	}
}

// The picture that goes on is the first frame, in its place on the whole.
func TestMovingPictureIsSentAsItsFirstFrame(t *testing.T) {
	data, err := base64.StdEncoding.DecodeString(movingGIF)
	if err != nil {
		t.Fatal(err)
	}
	mediaType, data, err := normalizeImageBytes("image/gif", data)
	if err != nil || mediaType != "image/png" {
		t.Fatalf("got %q, %v", mediaType, err)
	}
	picture, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if picture.Bounds() != image.Rect(0, 0, 4, 4) {
		t.Fatalf("it is %v", picture.Bounds())
	}
	for y := range 4 {
		for x := range 4 {
			want := color.NRGBA{}
			if x >= 1 && x < 3 && y >= 1 && y < 3 {
				want = pictureColours["red"]
			}
			if got := color.NRGBAModel.Convert(picture.At(x, y)); got != want {
				t.Errorf("(%d, %d) is %v, want %v", x, y, got, want)
			}
		}
	}
}
