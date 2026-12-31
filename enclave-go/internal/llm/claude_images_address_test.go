//go:build llm_multi && !cloud_aws

package llm

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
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

// What can be seen to be wrong with a picture is refused before another one of
// the request is fetched: its place, since other providers have no form for one
// that the assistant sent, its address, and its data.
func TestNoPictureIsFetchedForARequestThatIsRefused(t *testing.T) {
	previous := imageFetchTransportForTest
	t.Cleanup(func() { imageFetchTransportForTest = previous })
	imageFetchTransportForTest = noPictureHost{t}
	const picture = `{"type":"image","source":{"type":"url","url":"https://pictures.example/red.png"}}`
	for name, tc := range map[string]struct{ role, block, refusal string }{
		"from the assistant":       {"assistant", picture, "an assistant message must not contain an image"},
		"a chat one from it":       {"assistant", `{"type":"image_url","image_url":{"url":"https://pictures.example/red.png"}}`, "an assistant message must not contain an image"},
		"of another scheme":        {"user", `{"type":"image","source":{"type":"url","url":"ftp://pictures.example/red.png"}}`, "invalid image input"},
		"of no address":            {"user", `{"type":"image","source":{"type":"url","url":"https://[pictures"}}`, "invalid image input"},
		"of another kind":          {"user", claudeImage("image/tiff", []byte("II*")), "invalid image input"},
		"of broken data":           {"user", `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"?"}}`, "invalid image input"},
		"a chat one of a scheme":   {"user", `{"type":"image_url","image_url":{"url":"ftp://pictures.example/red.png"}}`, "invalid image input"},
		"in a result, of a scheme": {"user", `{"type":"tool_result","tool_use_id":"t1","content":[{"type":"input_image","image_url":"ftp://pictures.example/red.png"}]}`, "invalid image input"},
	} {
		t.Run(name, func(t *testing.T) {
			req, body := claudeRequest(t, `[{"role":"user","content":[`+picture+`]},{"role":"`+tc.role+`","content":[{"type":"text","text":"here"},`+tc.block+`]},{"role":"user","content":"go on"}]`)
			_, chat := openAICompatibleMessagesWithFetchedImages(t.Context(), body)
			_, gemini := vertexGeminiPayload(t.Context(), req, body, "gemini-test")
			for form, err := range map[string]error{"chat": chat, "gemini": gemini} {
				var refused interface{ ClientInputMessage() string }
				if !errors.As(err, &refused) || refused.ClientInputMessage() != tc.refusal {
					t.Errorf("%s: err = %v", form, err)
				}
			}
		})
	}
}
