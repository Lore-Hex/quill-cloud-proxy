//go:build llm_multi

package llm

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/png"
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

// A picture of a /v1/messages request reaches a provider that speaks Chat
// Completions, Responses or Gemini, in that provider's own form, also when it
// came back from a tool. Tool messages hold text alone, so it follows the last
// of them, and each says by number which picture is its own.
func TestClaudePicturesReachEveryKindOfProvider(t *testing.T) {
	red, green, blue := claudeImage("image/png", pictureOf(t, "red")), claudeImage("image/png", pictureOf(t, "green")), claudeImage("image/png", pictureOf(t, "blue"))
	chatPicture := func(colour string) string {
		return `{"type":"image_url","image_url":{"url":"data:image/png;base64,` + colour + `"}}`
	}
	inputPicture := func(colour string) string {
		return `{"type":"input_image","image_url":"data:image/png;base64,` + colour + `"}`
	}
	geminiPicture := func(colour string) string {
		return `{"inlineData":{"mimeType":"image/png","data":"` + colour + `"}}`
	}
	// Two calls, whose IDs hold the signature that a Gemini host gave with them.
	id1, id2 := "t1"+qtypes.AIStudioSignatureMarker+"c2lnbmVk", "t2"
	result := func(id, content string) string {
		return `{"type":"tool_result","tool_use_id":"` + id + `","content":[` + content + `]}`
	}
	text := func(text string) string { return `{"type":"text","text":"` + text + `"}` }
	inputText := func(text string) string { return `{"type":"input_text","text":"` + text + `"}` }
	geminiText := func(text string) string { return `{"text":"` + text + `"}` }
	user := func(blocks ...string) string { return `{"role":"user","content":[` + strings.Join(blocks, ",") + `]}` }
	geminiUser := func(parts ...string) string { return `{"role":"user","parts":[` + strings.Join(parts, ",") + `]}` }
	chatTool := func(id, text string) string {
		return `{"role":"tool","tool_call_id":"` + id + `","content":"` + text + `"}`
	}
	output := func(id, text string) string {
		return `{"type":"function_call_output","call_id":"` + id + `","output":"` + text + `"}`
	}
	response := func(name, text string) string {
		return `{"functionResponse":{"name":"` + name + `","response":{"result":"` + text + `"}}}`
	}
	call := `{"role":"assistant","content":[{"type":"tool_use","id":"` + id1 + `","name":"read","input":{}},{"type":"tool_use","id":"` + id2 + `","name":"shot","input":{}}]}`
	chatCall := `{"role":"assistant","content":"","tool_calls":[{"id":"` + id1 + `","type":"function","function":{"name":"read","arguments":"{}"}},{"id":"` + id2 + `","type":"function","function":{"name":"shot","arguments":"{}"}}]}`
	calls := `{"type":"function_call","call_id":"` + id1 + `","name":"read","arguments":"{}"},{"type":"function_call","call_id":"` + id2 + `","name":"shot","arguments":"{}"}`
	geminiCalls := `{"role":"model","parts":[{"functionCall":{"name":"read","args":{}},"thoughtSignature":"skip_thought_signature_validator"},{"functionCall":{"name":"shot","args":{}}}]}`
	const image1, image2, image3 = "Image 1 is in the next user message.", "Image 2 is in the next user message.", "Image 3 is in the next user message."
	for name, tc := range map[string]struct{ messages, chat, responses, gemini []string }{
		"in a question": {
			[]string{user(text("what?"), red)},
			[]string{user(text("what?"), chatPicture("red"))},
			[]string{user(inputText("what?"), inputPicture("red"))},
			[]string{geminiUser(geminiText("what?"), geminiPicture("red"))},
		},
		"in one message of tool results": {
			[]string{call, user(result(id1, text("  a file")+","+red+","+green), result(id2, blue), text("go on"), green)},
			[]string{chatCall, chatTool(id1, `  a file\n`+image1+`\n`+image2), chatTool(id2, image3),
				user(text("Image 1:"), chatPicture("red"), text("Image 2:"), chatPicture("green"), text("Image 3:"), chatPicture("blue"), text("go on"), chatPicture("green"))},
			[]string{calls, output(id1, `  a file\n`+image1+`\n`+image2), output(id2, image3),
				user(inputText("Image 1:"), inputPicture("red"), inputText("Image 2:"), inputPicture("green"), inputText("Image 3:"), inputPicture("blue"), inputText("go on"), inputPicture("green"))},
			[]string{geminiCalls, geminiUser(response("read", `  a file\n`+image1+`\n`+image2), response("shot", image3)),
				geminiUser(geminiText("Image 1:"), geminiPicture("red"), geminiText("Image 2:"), geminiPicture("green"), geminiText("Image 3:"), geminiPicture("blue"), geminiText("go on"), geminiPicture("green"))},
		},
		// Gemini is given the results in the order of the calls, and no IDs.
		"in a message for each result, in another order": {
			[]string{call, user(result(id2, green)), user(result(id1, text("a file")), text("go on")), user(text("well?"))},
			[]string{chatCall, chatTool(id2, image1), chatTool(id1, "a file"),
				user(text("Image 1:"), chatPicture("green"), text("go on")), user(text("well?"))},
			[]string{calls, output(id2, image1), output(id1, "a file"),
				user(inputText("Image 1:"), inputPicture("green"), inputText("go on")), user(inputText("well?"))},
			[]string{geminiCalls, geminiUser(response("read", "a file"), response("shot", image1)),
				geminiUser(geminiText("Image 1:"), geminiPicture("green"), geminiText("go on")), geminiUser(geminiText("well?"))},
		},
		// A picture stays where it was when the conversation grows.
		"in two turns": {
			[]string{call, user(result(id1, red), result(id2, text("2"))), call, user(result(id1, text("1")), result(id2, blue))},
			[]string{chatCall, chatTool(id1, image1), chatTool(id2, "2"), user(text("Image 1:"), chatPicture("red")),
				chatCall, chatTool(id1, "1"), chatTool(id2, image2), user(text("Image 2:"), chatPicture("blue"))},
			[]string{calls, output(id1, image1), output(id2, "2"), user(inputText("Image 1:"), inputPicture("red")),
				calls, output(id1, "1"), output(id2, image2), user(inputText("Image 2:"), inputPicture("blue"))},
			[]string{geminiCalls, geminiUser(response("read", image1), response("shot", "2")), geminiUser(geminiText("Image 1:"), geminiPicture("red")),
				geminiCalls, geminiUser(response("read", "1"), response("shot", image2)), geminiUser(geminiText("Image 2:"), geminiPicture("blue"))},
		},
		// What only Claude reads is no turn of its own, so it splits no results.
		"in results with a thought between them": {
			[]string{call, user(result(id1, red)), `{"role":"assistant","content":[{"type":"thinking","thinking":"hm","signature":"s"}]}`, user(result(id2, text("2")))},
			[]string{chatCall, chatTool(id1, image1), chatTool(id2, "2"), user(text("Image 1:"), chatPicture("red"))},
			[]string{calls, output(id1, image1), output(id2, "2"), user(inputText("Image 1:"), inputPicture("red"))},
			[]string{geminiCalls, geminiUser(response("read", image1), response("shot", "2")), geminiUser(geminiText("Image 1:"), geminiPicture("red"))},
		},
		// The adapter takes such a text out of what Claude is sent, and not here.
		"in a tool result beside a blank text": {
			[]string{call, user(result(id1, red), result(id2, text("2")), text(" "))},
			[]string{chatCall, chatTool(id1, image1), chatTool(id2, "2"), user(text("Image 1:"), chatPicture("red"))},
			[]string{calls, output(id1, image1), output(id2, "2"), user(inputText("Image 1:"), inputPicture("red"))},
			[]string{geminiCalls, geminiUser(response("read", image1), response("shot", "2")), geminiUser(geminiText("Image 1:"), geminiPicture("red"))},
		},
		"in no tool result": {
			[]string{call, user(result(id1, text("1")), result(id2, text("2")), text("go on"))},
			[]string{chatCall, chatTool(id1, "1"), chatTool(id2, "2"), `{"role":"user","content":"go on"}`},
			[]string{calls, output(id1, "1"), output(id2, "2"), `{"role":"user","content":"go on"}`},
			[]string{geminiCalls, geminiUser(response("read", "1"), response("shot", "2")), geminiUser(geminiText("go on"))},
		},
	} {
		t.Run(name, func(t *testing.T) {
			list := func(items []string) string { return "[" + strings.Join(items, ",") + "]" }
			req, body := claudeRequest(t, list(tc.messages))
			before := namedPictures(t, []any{req.Messages, body.Messages})
			wire, err := BuildOpenAICompatibleRequestShape(t.Context(), req, body, "test", false)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, wire["messages"], list(tc.chat))
			encoded, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			var chat openAICompatibleRequest
			if err := json.Unmarshal(encoded, &chat); err != nil {
				t.Fatal(err)
			}
			responses, err := buildOpenAIResponsesRequest(chat)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, responses["input"], list(tc.responses))
			gemini, err := vertexGeminiPayload(t.Context(), req, body, "gemini-test")
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, gemini["contents"], list(tc.gemini))
			if namedPictures(t, []any{req.Messages, body.Messages}) != before {
				t.Error("the request itself was changed")
			}
		})
	}
}

// What no provider reads is left out of a turn of tools, with a picture or not.
func TestToolPicturesLastTakesTextAndPicturesAlone(t *testing.T) {
	var messages []qtypes.AnthropicMessage
	picture := claudeImage("image/png", pictureOf(t, "red"))
	if err := json.Unmarshal([]byte(`[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"1"},{"type":"widget"},`+picture+`]}]`), &messages); err != nil {
		t.Fatal(err)
	}
	named := claudeImage("image/png", nil)
	sameJSON(t, toolPicturesLast(messages), `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"1"}]},{"role":"user","content":[`+strings.Replace(named, `"data":""`, `"data":"red"`, 1)+`]}]`)
}

// A Claude route is sent the blocks as they came.
func TestClaudePicturesReachClaudeUnchanged(t *testing.T) {
	picture := claudeImage("image/png", pictureOf(t, "red"))
	messages := `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[` + picture + `]},` + picture + `]}]`
	_, body := claudeRequest(t, messages)
	got, err := anthropicMessagesWithFetchedImages(t.Context(), body)
	if err != nil {
		t.Fatal(err)
	}
	var want any
	if err := json.Unmarshal([]byte(messages), &want); err != nil {
		t.Fatal(err)
	}
	sameJSON(t, got, namedPictures(t, want))
}

// movingGIF is 4 by 4 and has two frames: a red one of 2 by 2 in its middle, and
// a blue one. It is data and not made here, because to import the encoder would
// give the code under test the decoder that it has to bring itself.
const movingGIF = "R0lGODlhBAAEAAAAACH/C05FVFNDQVBFMi4wAwEAAAAh+QQAAQAAACwBAAEAAgACAID/AAAAAAACAoRRACH5BAABAAAALAAAAAAEAAQAgAAA/wAAAAIEhI8JBQA7"

// One is sent in a conversation alone. A picture that was generated, or that one is
// made from, is refused as before, also under another format's name.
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

// A note that stands for a picture, beside a result or in one, holds back what
// is no result as the picture would: nothing stands between the answers to
// parallel calls.
func TestNotesForPicturesSplitNoResults(t *testing.T) {
	const note = `[An image was here. This model does not accept images.]`
	picture := claudeImage("image/png", pictureOf(t, "red"))
	for name, tc := range map[string]struct{ first, result, behind string }{
		"beside a result": {`{"type":"tool_result","tool_use_id":"t1","content":"1"},` + picture, "1", note},
		"in a result":     {`{"type":"tool_result","tool_use_id":"t1","content":[` + picture + `]},{"type":"text","text":"look"}`, note, "look"},
		"beside a blank":  {`{"type":"tool_result","tool_use_id":"t1","content":[` + picture + `]},{"type":"text","text":"\n"}`, note, ""},
	} {
		t.Run(name, func(t *testing.T) {
			var messages []qtypes.AnthropicMessage
			if err := json.Unmarshal([]byte(`[{"role":"user","content":[`+tc.first+`]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t2","content":"2"}]}]`), &messages); err != nil {
				t.Fatal(err)
			}
			for i := range messages {
				messages[i].Content, _ = qtypes.WithoutToolResultImages(messages[i].Role, messages[i].Content)
			}
			behind := ""
			if tc.behind != "" {
				behind = `,{"role":"user","content":[{"type":"text","text":"` + tc.behind + `"}]}`
			}
			sameJSON(t, toolPicturesLast(messages), `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"`+tc.result+`"}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t2","content":"2"}]}`+behind+`]`)
		})
	}
}

// A picture in a result that is not made as Anthropic has it is refused, and
// not left out without a word. A result without pictures is read as before.
func TestPicturesInMalformedResults(t *testing.T) {
	picture := claudeImage("image/png", pictureOf(t, "red"))
	const refusal = "a tool result with an image must hold content blocks alone, and no other tool result"
	for name, tc := range map[string]struct{ inside, refusal string }{
		"beside a bare text":     {picture + `,"text"`, refusal},
		"in a result in it":      {`{"type":"tool_result","tool_use_id":"t9","content":[` + picture + `]}`, refusal},
		"a bare text alone":      {`"text"`, ""},
		"a result in it, text":   {`{"type":"tool_result","tool_use_id":"t9","content":"9"}`, ""},
		"beside another block":   {picture + `,{"type":"search_result","title":"x"}`, ""},
		"beside a block of text": {picture + `,{"type":"text","text":"x"}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			req, body := claudeRequest(t, `[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[`+tc.inside+`]}]}]`)
			_, chat := openAICompatibleMessagesWithFetchedImages(t.Context(), body)
			_, gemini := vertexGeminiPayload(t.Context(), req, body, "gemini-test")
			for form, err := range map[string]error{"chat": chat, "gemini": gemini} {
				var refused interface{ ClientInputMessage() string }
				if tc.refusal == "" && err != nil || tc.refusal != "" && (!errors.As(err, &refused) || refused.ClientInputMessage() != tc.refusal) {
					t.Errorf("%s: err = %v, want %q", form, err, tc.refusal)
				}
			}
		})
	}
}

func TestClaudePictureSources(t *testing.T) {
	red := pictureOf(t, "red")
	moving, err := base64.StdEncoding.DecodeString(movingGIF)
	if err != nil {
		t.Fatal(err)
	}
	noSuchAddress := "invalid image input"
	if !fetchesClaudePictures {
		noSuchAddress = "image source must be base64 data here; this gateway fetches no image by its url"
	}
	for name, tc := range map[string]struct{ block, refusal string }{
		"its address":      {`{"type":"image","source":{"type":"url","url":"data:image/png;base64,` + base64.StdEncoding.EncodeToString(red) + `"}}`, ""},
		"a GIF":            {claudeImage("image/gif", moving), ""},
		"a stored file":    {`{"type":"image","source":{"type":"file","file_id":"file_1"}}`, "image source must be base64 data or a url"},
		"no source":        {`{"type":"image"}`, "image source must be base64 data or a url"},
		"a blank address":  {`{"type":"image","source":{"type":"url","url":" "}}`, "image source must be base64 data or a url"},
		"no data":          {`{"type":"image","source":{"type":"base64","media_type":"image/png","data":" "}}`, "image source must be base64 data or a url"},
		"another format":   {claudeImage("image/tiff", red), "invalid image input"},
		"a GIF named WebP": {claudeImage("image/webp", moving), "invalid image input"},
		"a GIF named JPEG": {claudeImage("image/jpeg", moving), "invalid image input"},
		"not a picture":    {claudeImage("image/png", []byte("text")), "invalid image input"},
		"no such address":  {`{"type":"image","source":{"type":"url","url":"file:///etc/hosts"}}`, noSuchAddress},
		"broken data":      {`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"?"}}`, "invalid image input"},
		"a chat one":       {`{"type":"image_url","image_url":{"url":"data:image/png;base64,` + base64.StdEncoding.EncodeToString(red) + `"}}`, ""},
		"a chat one's own": {`{"type":"image_url","image_url":{}}`, "image source must be base64 data or a url"},
		"a responses one":  {`{"type":"input_image","image_url":"data:image/png;base64,` + base64.StdEncoding.EncodeToString(red) + `"}`, ""},
		"none in it":       {`{"type":"input_image"}`, "image source must be base64 data or a url"},
	} {
		for _, place := range []string{"question", "tool result"} {
			t.Run(name+"/"+place, func(t *testing.T) {
				content := tc.block
				if place == "tool result" {
					content = `{"type":"tool_result","tool_use_id":"t1","content":[` + tc.block + `]}`
				}
				_, body := claudeRequest(t, `[{"role":"user","content":[`+content+`]}]`)
				messages, err := openAICompatibleMessagesWithFetchedImages(t.Context(), body)
				if tc.refusal != "" {
					var refused interface{ ClientInputMessage() string }
					if !errors.As(err, &refused) || refused.ClientInputMessage() != tc.refusal {
						t.Fatalf("err = %v, want %q", err, tc.refusal)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				sent := namedPictures(t, messages[len(messages)-1].Content)
				if strings.Count(sent, `"url":"data:image/png;base64,red"`) != 1 || strings.Count(sent, "base64") != 1 {
					t.Fatalf("not the red picture, once, in %s", sent)
				}
			})
		}
	}
}
