//go:build llm_multi && !cloud_aws

package llm

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/adapter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/maple"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

type pictureHost func(*http.Request) (*http.Response, error)

func (f pictureHost) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A picture that is named by its address is fetched once and sent on itself. The
// address may be signed. No provider is given it, nor a host it leads on to.
func TestClaudePictureIsFetchedFromItsAddress(t *testing.T) {
	const address, moved = "https://pictures.example/red.png?signed=yes", "https://store.example/7"
	for name, content := range map[string]string{
		"question":    `{"type":"image","source":{"type":"url","url":"` + address + `"}}`,
		"tool result": `{"type":"tool_result","tool_use_id":"t1","content":[{"type":"image","source":{"type":"url","url":"` + address + `"}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			var asked []string
			previous := imageFetchTransportForTest
			t.Cleanup(func() { imageFetchTransportForTest = previous })
			imageFetchTransportForTest = pictureHost(func(r *http.Request) (*http.Response, error) {
				asked = append(asked, r.URL.String())
				if from := r.Header.Get("Referer"); from != "" {
					t.Errorf("%s was told of %s", r.URL, from)
				}
				if !strings.Contains(r.Header.Get("Accept"), "image/gif") {
					t.Errorf("asked for %q", r.Header.Get("Accept"))
				}
				if r.URL.String() == address {
					return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {moved}}, Body: http.NoBody, Request: r}, nil
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"image/png"}}, Body: io.NopCloser(bytes.NewReader(pictureOf(t, "red"))), Request: r}, nil
			})
			req, body := claudeRequest(t, `[{"role":"user","content":[`+content+`]}]`)
			wire, err := BuildOpenAICompatibleRequestShape(t.Context(), req, body, "test", false)
			if err != nil {
				t.Fatal(err)
			}
			gemini, err := vertexGeminiPayload(t.Context(), req, body, "gemini-test")
			if err != nil {
				t.Fatal(err)
			}
			for form, sent := range map[string]string{"chat": namedPictures(t, wire), "gemini": namedPictures(t, gemini)} {
				if strings.Count(sent, `base64,red"`)+strings.Count(sent, `"data":"red"`) != 1 || strings.Contains(sent, "example") {
					t.Errorf("%s: sent %s", form, sent)
				}
			}
			if !slices.Equal(asked, []string{address, moved, address, moved}) {
				t.Errorf("asked %q", asked)
			}
		})
	}
}

// sentOver is what came of a request on one route: the pictures that were fetched
// for it, and what its provider was sent. No provider answers here.
type sentOver struct {
	fetched []string
	asked   bool
	path    string
	body    string
	err     error
}

// routePaths is where each route sends a request with a tool: OpenAI's own models
// are asked over Responses only then. Maple names no path here.
var routePaths = map[string]string{"chat": "/v1/chat/completions", "chutes": "/e2e/invoke", "responses": "/v1/responses", "gemini": "/v1/models/gemini-3.1-pro:streamGenerateContent", "maple": ""}

const chutesTestID = "aac09863-35b4-5d9b-9b67-6e6a9d54273a"

// chutesMachine is Chutes with one machine, which opens what is sealed for it.
func chutesMachine(t *testing.T, sent *sentOver) pictureHost {
	t.Helper()
	machine, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return func(r *http.Request) (*http.Response, error) {
		sent.asked = true
		answer := []byte("{}")
		switch r.URL.Path {
		case "/e2e/invoke":
			sealed, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			opened := decryptChutesTestRequest(t, sealed, machine)
			delete(opened, "e2e_response_pk") // which is another one each time
			wire, err := json.Marshal(opened)
			if err != nil {
				t.Error(err)
			}
			sent.path, sent.body = r.URL.Path, string(wire)
			return nil, errors.New("no provider")
		case "/e2e/instances/" + chutesTestID:
			if answer, err = json.Marshal(chutesDiscoveryResponse{NonceExpiresIn: 60, Instances: []chutesInstance{{
				InstanceID: "machine", E2EPubkey: base64.StdEncoding.EncodeToString(machine.EncapsulationKey().Bytes()), Nonces: []string{"1"},
			}}}); err != nil {
				t.Error(err)
			}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(answer)), Request: r}, nil
	}
}

// overRoutes sends a /v1/messages request over each kind of route as production does.
func overRoutes(t *testing.T, request string) map[string]sentOver {
	t.Helper()
	compatible := func(provider, model string) func(*http.Client, *sentOver, *qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) error {
		return func(host *http.Client, _ *sentOver, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) error {
			return invokeOpenAICompatibleStreamingWithClientOptions(t.Context(), host, provider, "https://provider.test/v1", "key", req, body, io.Discard, model, openAICompatibleInvocationOptions{})
		}
	}
	previous := imageFetchTransportForTest
	defer func() { imageFetchTransportForTest = previous }()
	out := map[string]sentOver{}
	for route, send := range map[string]func(*http.Client, *sentOver, *qtypes.OpenAIChatRequest, *qtypes.AnthropicMessagesRequest) error{
		"chat":      compatible("fixture-provider", "test"),
		"responses": compatible("openai", "gpt-5.5"),
		"maple": func(_ *http.Client, sent *sentOver, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) error {
			var plaintext []byte
			err := invokeMapleWith(t.Context(), "key", req, body, io.Discard, InvokeOptions{Provider: "maple", UpstreamModel: maple.Model}, func(_ context.Context, _, _ string, wire []byte) (int, io.ReadCloser, error) {
				sent.asked, sent.body, plaintext = true, string(wire), wire
				return 0, nil, errors.New("no provider")
			})
			if len(bytes.Trim(plaintext, "\x00")) != 0 {
				t.Error("what was sent is still in memory")
			}
			return err
		},
		"chutes": func(_ *http.Client, sent *sentOver, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) error {
			client := newChutesE2EE("key")
			client.now = func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) } // a nonce lasts a minute
			client.httpc = &http.Client{Transport: chutesMachine(t, sent)}
			client.verifyEvidence = func(context.Context, *chutesEvidenceEnvelope) (*chutesVerificationResult, error) {
				return &chutesVerificationResult{ExpiresAt: client.now().Add(time.Hour)}, nil
			}
			return client.InvokeStreaming(t.Context(), req, body, io.Discard, InvokeOptions{UpstreamModel: chutesTestID})
		},
		"gemini": func(host *http.Client, _ *sentOver, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest) error {
			client := &aiStudioGeminiClient{apiKey: "key", baseURL: "https://provider.test/v1", httpc: host}
			return client.InvokeStreaming(t.Context(), req, body, io.Discard, InvokeOptions{UpstreamModel: "gemini-3.1-pro"})
		},
	} {
		var native adapter.AnthropicNativeRequest
		if err := json.Unmarshal([]byte(request), &native); err != nil {
			t.Fatal(err)
		}
		body, err := adapter.MessagesToAnthropic(&native)
		if err != nil {
			t.Fatal(err)
		}
		var sent sentOver
		imageFetchTransportForTest = pictureHost(func(r *http.Request) (*http.Response, error) {
			sent.fetched = append(sent.fetched, r.URL.String())
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"image/png"}}, Body: io.NopCloser(bytes.NewReader(pictureOf(t, "red"))), Request: r}, nil
		})
		sent.err = send(&http.Client{Transport: pictureHost(func(r *http.Request) (*http.Response, error) {
			sent.asked, sent.path = true, r.URL.Path
			if r.Body != nil {
				wire, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				sent.body = string(wire)
			}
			return nil, errors.New("no provider")
		})}, &sent, adapter.MessagesToChatShim(&native), body)
		out[route] = sent
	}
	return out
}

// What can be seen to be wrong with a request is refused before a picture of it
// is fetched, also when that is what comes after it: another picture's place,
// since other providers have no form for one that the assistant sent, its address,
// its data, or a block that has no form there at all.
func TestNoPictureIsFetchedForARequestThatIsRefused(t *testing.T) {
	const picture = `{"type":"image","source":{"type":"url","url":"https://pictures.example/red.png"}}`
	red := pictureOf(t, "red")
	for name, tc := range map[string]struct{ role, block, refusal string }{
		"from the assistant":       {"assistant", picture, "an assistant message must not contain an image"},
		"a chat one from it":       {"assistant", `{"type":"image_url","image_url":{"url":"https://pictures.example/red.png"}}`, "an assistant message must not contain an image"},
		"of another scheme":        {"user", `{"type":"image","source":{"type":"url","url":"ftp://pictures.example/red.png"}}`, "invalid image input"},
		"of no address":            {"user", `{"type":"image","source":{"type":"url","url":"https://[pictures"}}`, "invalid image input"},
		"of another kind":          {"user", claudeImage("image/tiff", []byte("II*")), "invalid image input"},
		"that is none":             {"user", claudeImage("image/png", []byte("text")), "invalid image input"},
		"that breaks off":          {"user", claudeImage("image/png", red[:len(red)-20]), "invalid image input"},
		"none, in a result":        {"user", `{"type":"tool_result","tool_use_id":"t1","content":[` + claudeImage("image/png", []byte("text")) + `]}`, "invalid image input"},
		"of no host":               {"user", `{"type":"image","source":{"type":"url","url":"https:///red.png"}}`, "invalid image input"},
		"of a host of ours":        {"user", `{"type":"image","source":{"type":"url","url":"http://10.0.0.7/red.png"}}`, "invalid image input"},
		"of a zone":                {"user", `{"type":"image","source":{"type":"url","url":"http://[2606:4700::1%25en0]/red.png"}}`, "invalid image input"},
		"of no port":               {"user", `{"type":"image","source":{"type":"url","url":"https://pictures.example:65536/red.png"}}`, "invalid image input"},
		"beside another block":     {"user", `{"type":"document","source":{"type":"text","data":"x"}}`, `unsupported content block type "document"`},
		"of broken data":           {"user", `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"?"}}`, "invalid image input"},
		"a chat one of a scheme":   {"user", `{"type":"image_url","image_url":{"url":"ftp://pictures.example/red.png"}}`, "invalid image input"},
		"beside a call":            {"user", `{"type":"tool_use","id":"t1","name":"read","input":{}},` + picture, "a user message with an image must not contain a tool call"},
		"in a result, and a call":  {"user", `{"type":"tool_use","id":"t1","name":"read","input":{}},{"type":"tool_result","tool_use_id":"t1","content":[` + picture + `]}`, "a user message with an image must not contain a tool call"},
		"no picture, and a call":   {"user", `{"type":"tool_use","id":"t1","name":"read","input":{}}`, ""},
		"in a result, of a scheme": {"user", `{"type":"tool_result","tool_use_id":"t1","content":[{"type":"input_image","image_url":"ftp://pictures.example/red.png"}]}`, "invalid image input"},
	} {
		t.Run(name, func(t *testing.T) {
			for route, sent := range overRoutes(t, `{"model":"test","max_tokens":64,"messages":[{"role":"user","content":[`+picture+`]},{"role":"`+tc.role+`","content":[{"type":"text","text":"here"},`+tc.block+`]},{"role":"user","content":"go on"}]}`) {
				var refused interface{ ClientInputMessage() string }
				if tc.refusal == "" {
					if errors.As(sent.err, &refused) || len(sent.fetched) != 1 || !sent.asked {
						t.Errorf("%s: fetched %q, asked %t, err = %v", route, sent.fetched, sent.asked, sent.err)
					}
				} else if !errors.As(sent.err, &refused) || refused.ClientInputMessage() != tc.refusal || len(sent.fetched) != 0 || sent.asked {
					t.Errorf("%s: fetched %q, asked %t, err = %v", route, sent.fetched, sent.asked, sent.err)
				}
			}
		})
	}
}

// So is what the provider's own form doesn't take, which is seen when all of what
// it is sent is made. Without that the picture is fetched, and the provider asked.
func TestNoPictureIsFetchedForARequestThatItsProviderDoesNotTake(t *testing.T) {
	request := func(id, more string) string {
		return `{"model":"openai/gpt-5.5","max_tokens":64,` + more + `"tools":[{"name":"read","input_schema":{"type":"object"}}],"messages":[
			{"role":"user","content":[{"type":"image","source":{"type":"url","url":"https://pictures.example/red.png"}}]},
			{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"read","input":{}}]},
			{"role":"user","content":[{"type":"tool_result",` + id + `"content":"42"}]}]}`
	}
	for name, tc := range map[string]struct{ id, more, refused string }{
		"nothing":                     {`"tool_use_id":"t1",`, "", ""},
		"a word to stop at":           {`"tool_use_id":"t1",`, `"stop_sequences":["end"],`, "stop"},
		"a budget of thinking":        {`"tool_use_id":"t1",`, `"thinking":{"type":"enabled","budget_tokens":1024},`, "thinking"},
		"a result that names no call": {"", "", "result"},
	} {
		t.Run(name, func(t *testing.T) {
			sent := overRoutes(t, request(tc.id, tc.more))["responses"]
			if tc.refused == "" {
				if len(sent.fetched) != 1 || !sent.asked {
					t.Errorf("fetched %q, asked %t, err = %v", sent.fetched, sent.asked, sent.err)
				}
				return
			}
			var refused *upstreamHTTPError
			if len(sent.fetched) != 0 || sent.asked || !errors.As(sent.err, &refused) || refused.status != http.StatusBadRequest || !strings.HasSuffix(refused.body, " "+tc.refused) {
				t.Errorf("fetched %q, asked %t, err = %v", sent.fetched, sent.asked, sent.err)
			}
		})
	}
}

// Each address is fetched once, whatever else the request holds, and also when
// one is of an address in numbers or has a port.
func TestEachPictureOfARequestIsFetchedOnce(t *testing.T) {
	addresses := []string{"https://pictures.example:8443/1.png", "http://93.184.216.34/2.png", "https://[2606:4700::1]/3.png"}
	content := []string{claudeImage("image/png", pictureOf(t, "blue"))}
	for _, address := range addresses {
		content = append(content, `{"type":"image","source":{"type":"url","url":"`+address+`"}}`)
	}
	for route, sent := range overRoutes(t, `{"model":"test","max_tokens":64,"tools":[{"name":"look","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":[`+strings.Join(content, ",")+`]}]}`) {
		if sent.path != routePaths[route] {
			t.Errorf("%s: sent to %q, want %q", route, sent.path, routePaths[route])
		}
		if !slices.Equal(sent.fetched, addresses) || !sent.asked {
			t.Errorf("%s: fetched %q, asked %t, err = %v", route, sent.fetched, sent.asked, sent.err)
		}
		var wire any
		if err := json.Unmarshal([]byte(sent.body), &wire); err != nil {
			t.Fatalf("%s: %v", route, err)
		}
		named := namedPictures(t, wire)
		for colour, want := range map[string]int{"red": 3, "blue": 1} {
			if got := strings.Count(named, `base64,`+colour+`"`) + strings.Count(named, `"data":"`+colour+`"`); got != want {
				t.Errorf("%s: %d %s pictures in %s", route, got, colour, named)
			}
		}
	}
}

// A moving picture goes on over every route, and from a chat request to Claude.
func TestMovingPictureReachesEveryKindOfProvider(t *testing.T) {
	moving, err := base64.StdEncoding.DecodeString(movingGIF)
	if err != nil {
		t.Fatal(err)
	}
	for route, sent := range overRoutes(t, `{"model":"test","max_tokens":64,"tools":[{"name":"look","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":[`+claudeImage("image/gif", moving)+`]}]}`) {
		if got := redPictures(t, sent.body); !sent.asked || got != 1 || sent.path != routePaths[route] {
			t.Errorf("%s: asked %t at %q, err = %v, %d red pictures", route, sent.asked, sent.path, sent.err, got)
		}
	}
	content, err := anthropicContentWithFetchedImages(t.Context(), []any{map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/gif;base64," + movingGIF}}})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(content)
	if got := redPictures(t, string(wire)); err != nil || got != 1 {
		t.Errorf("claude: %d red pictures, %v", got, err)
	}
}

// A model that draws may draw from what it is shown, so it is shown no first frame
// as if that were the whole: not from the images route, nor in a chat.
func TestMovingPictureIsNotDrawnFrom(t *testing.T) {
	red := base64.StdEncoding.EncodeToString(pictureOf(t, "red"))
	for name, tc := range map[string]struct {
		model    string
		generate bool
		takes    bool
	}{
		"the images route":             {"gemini-3.1-pro", true, false},
		"a chat with a model of these": {"google/gemini-3.1-flash-image", false, false},
		"a chat with another":          {"gemini-3.1-pro", false, true},
	} {
		for picture, taken := range map[string]bool{
			"data:image/png;base64," + red:       true,
			"data:image/gif;base64," + movingGIF: tc.takes,
			"data:image/png;base64," + movingGIF: tc.takes,
		} {
			req := &qtypes.OpenAIChatRequest{Model: tc.model, ImageGeneration: tc.generate, Messages: []qtypes.OpenAIChatMessage{{Role: "user", Content: []qtypes.ChatContentPart{
				{Type: "text", Text: "draw"}, {Type: "image_url", ImageURL: &qtypes.ChatImageURL{URL: picture}},
			}}}}
			payload, err := vertexGeminiPayload(t.Context(), req, nil, tc.model)
			if !taken {
				var refused interface{ ClientInputMessage() string }
				if !errors.As(err, &refused) || refused.ClientInputMessage() != "invalid image input" {
					t.Errorf("%s, %.16s: err = %v, want a refusal", name, picture, err)
				}
				continue
			}
			wire, encodeErr := json.Marshal(payload)
			if err != nil || encodeErr != nil || redPictures(t, string(wire)) != 1 {
				t.Errorf("%s, %.16s: %v, %v, sent %s", name, picture, err, encodeErr, wire)
			}
		}
	}
}

// A host that has a picture in several formats is asked for a GIF only where one
// is taken: elsewhere it would be refused, and the picture there is be lost.
func TestMovingPictureIsAskedForWhereItIsTaken(t *testing.T) {
	moving, err := base64.StdEncoding.DecodeString(movingGIF)
	if err != nil {
		t.Fatal(err)
	}
	previous := imageFetchTransportForTest
	t.Cleanup(func() { imageFetchTransportForTest = previous })
	var gave []string
	imageFetchTransportForTest = pictureHost(func(r *http.Request) (*http.Response, error) {
		kind, data := "image/png", pictureOf(t, "red")
		if strings.Contains(r.Header.Get("Accept"), "image/gif") {
			kind, data = "image/gif", moving
		}
		gave = append(gave, kind)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {kind}}, Body: io.NopCloser(bytes.NewReader(data)), Request: r}, nil
	})
	const address = "https://pictures.example/red"
	for _, load := range []imageLoader{loadConversationImage, LoadNormalizedImage} {
		kind, data, err := load(t.Context(), address)
		if sent := `{"url":"data:` + kind + `;base64,` + base64.StdEncoding.EncodeToString(data) + `"}`; err != nil || redPictures(t, sent) != 1 {
			t.Errorf("err = %v, got %s", err, kind)
		}
	}
	if !slices.Equal(gave, []string{"image/gif", "image/png"}) {
		t.Errorf("the host gave %q", gave)
	}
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

// A picture in a tool result has no detail to ask for, in whatever form it is: no
// provider is told of one, and the estimate is the same.
func TestPictureInAResultHasNoDetail(t *testing.T) {
	request := func(detail string) string {
		data := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pictureOf(t, "red"))
		return `{"model":"test","max_tokens":64,"messages":[{"role":"user","content":"look"},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"look","input":{}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[
			{"type":"input_image",` + detail + `"image_url":"` + data + `"},{"type":"image_url","image_url":{` + detail + `"url":"` + data + `"}},{"type":"image_url",` + detail + `"image_url":{"url":"` + data + `"}}]}]}]}`
	}
	estimate := func(body string) int {
		var native adapter.AnthropicNativeRequest
		if err := json.Unmarshal([]byte(body), &native); err != nil {
			t.Fatal(err)
		}
		return trustedrouter.EstimateInputTokens(adapter.MessagesToChatShim(&native))
	}
	plain := overRoutes(t, request(""))
	for _, detail := range []string{"low", "auto", "high", "original"} {
		asks := request(`"detail":"` + detail + `",`)
		if got, want := estimate(asks), estimate(request("")); got != want || got < 3*1024 {
			t.Errorf("%s: an estimate of %d, want %d", detail, got, want)
		}
		for route, sent := range overRoutes(t, asks) {
			if !sent.asked || sent.path != routePaths[route] || sent.body == "" || sent.body != plain[route].body || strings.Count(sent.body, "detail") != 0 {
				t.Errorf("%s, %s: asked %t, err = %v, sent %s", route, detail, sent.asked, sent.err, namedPictures(t, sent.body))
			}
		}
	}
}

// What a provider is sent is made once where no picture has to be fetched, and for
// a chat request, and a second time only for the pictures.
func TestPicturesAreFetchedLast(t *testing.T) {
	const address = "https://pictures.example/red.png"
	data := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pictureOf(t, "blue"))
	wrong := errors.New("wrong")
	for name, tc := range map[string]struct {
		native      bool
		picture     string
		err         error
		made, asked int
	}{
		"data":                      {true, data, nil, 1, 0},
		"an address":                {true, address, nil, 2, 1},
		"an address, and a fault":   {true, address, wrong, 1, 0},
		"a chat one's address":      {false, address, nil, 1, 1},
		"a chat one's, and a fault": {false, address, wrong, 1, 1},
	} {
		t.Run(name, func(t *testing.T) {
			previous := imageFetchTransportForTest
			t.Cleanup(func() { imageFetchTransportForTest = previous })
			made, asked := 0, 0
			imageFetchTransportForTest = pictureHost(func(r *http.Request) (*http.Response, error) {
				asked++
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"image/png"}}, Body: io.NopCloser(bytes.NewReader(pictureOf(t, "red"))), Request: r}, nil
			})
			err := fetchedLast(t.Context(), &qtypes.AnthropicMessagesRequest{NativeContent: tc.native}, func(ctx context.Context) error {
				made++
				if _, _, err := loadImageBytes(ctx, tc.picture, true); err != nil {
					t.Error(err)
				}
				return tc.err
			})
			if err != tc.err || made != tc.made || asked != tc.asked {
				t.Errorf("made %d times, fetched %d, err = %v", made, asked, err)
			}
		})
	}
}
