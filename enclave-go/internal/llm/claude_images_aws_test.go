//go:build cloud_aws

package llm

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
)

type pictureTransport func(*http.Request) (*http.Response, error)

func (f pictureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// An enclave of this build reaches no address itself. It asks for the picture
// through the client that the gateway was started with, whose token it needs.
func TestAWSFetchesPicturesThroughTheGatewaysClient(t *testing.T) {
	const address = "https://example.com/a.png"
	t.Cleanup(func() { FetchImagesThrough(nil) })
	FetchImagesThrough(nil)
	if _, _, err := fetchHTTPImage(t.Context(), address); err == nil {
		t.Fatal("a picture was fetched through no client")
	}
	FetchImagesThrough(trustedrouter.New("http://127.0.0.1", "boot-token", &http.Client{Transport: pictureTransport(func(r *http.Request) (*http.Response, error) {
		var asked map[string]any
		if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
			t.Error(err)
		}
		if r.URL.Path != "/internal/gateway/fetch-image" || asked["url"] != address || !strings.Contains(r.Header.Get("Authorization")+r.Header.Get("X-TrustedRouter-Internal-Token"), "boot-token") {
			t.Errorf("asked %s for %v with %v", r.URL.Path, asked, r.Header)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"data":{"media_type":"image/png","data_base64":"AAEC"}}`))}, nil
	})}))
	mediaType, data, err := fetchHTTPImage(t.Context(), address)
	if err != nil || mediaType != "image/png" || string(data) != "\x00\x01\x02" {
		t.Fatalf("got %q, %v, %v", mediaType, data, err)
	}
}
