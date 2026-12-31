//go:build cloud_aws && llm_multi

package llm

import (
	"encoding/base64"
	"errors"
	"net/http"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type noRouter struct{ t *testing.T }

func (r noRouter) RoundTrip(req *http.Request) (*http.Response, error) {
	r.t.Errorf("the router was asked for %s", req.URL)
	return nil, errors.New("no network")
}

// An enclave of this build has no network of its own. It refuses a picture's
// address, and tells neither the router of it nor the provider, also when it
// could ask the router. A picture's own data it takes.
func TestAWSRefusesAPicturesAddress(t *testing.T) {
	imageFetchTrustedRouter() // so that it is not made after the test's own
	previous := imageFetchClient
	t.Cleanup(func() { imageFetchClient = previous })
	imageFetchClient = trustedrouter.New("https://router.example", "a-token", &http.Client{Transport: noRouter{t}})
	if !imageFetchTrustedRouter().Enabled() {
		t.Fatal("the router cannot be asked, so this proves nothing")
	}
	const picture = `{"type":"image","source":{"type":"url","url":"https://pictures.example/red.png?signed=yes"}}`
	for name, content := range map[string]string{"question": picture, "tool result": `{"type":"tool_result","tool_use_id":"t1","content":[` + picture + `]}`} {
		req, body := claudeRequest(t, `[{"role":"user","content":[`+content+`]}]`)
		_, chat := openAICompatibleMessagesWithFetchedImages(t.Context(), body)
		_, gemini := vertexGeminiPayload(t.Context(), req, body, "gemini-test")
		for form, err := range map[string]error{"chat": chat, "gemini": gemini} {
			var refused interface{ ClientInputMessage() string }
			if !errors.As(err, &refused) || refused.ClientInputMessage() != "image source must be base64 data here; this gateway fetches no image by its url" {
				t.Errorf("%s, %s: err = %v", name, form, err)
			}
		}
	}
	_, body := claudeRequest(t, `[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"data:image/png;base64,`+base64.StdEncoding.EncodeToString(pictureOf(t, "red"))+`"}}]}]`)
	if _, err := openAICompatibleMessagesWithFetchedImages(t.Context(), body); err != nil {
		t.Errorf("its data: %v", err)
	}
}
