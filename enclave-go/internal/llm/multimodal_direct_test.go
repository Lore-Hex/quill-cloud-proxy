//go:build !cloud_aws

package llm

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
)

func TestNewImageFetchRequestSetsPublicFetcherHeaders(t *testing.T) {
	req, err := newImageFetchRequest(context.WithValue(t.Context(), gifKey{}, true), "https://example.com/image.jpg")
	if err != nil {
		t.Fatalf("newImageFetchRequest: %v", err)
	}
	if got := req.Header.Get("Accept"); !strings.Contains(got, "image/jpeg") ||
		!strings.Contains(got, "image/png") || !strings.Contains(got, "image/webp") {
		t.Fatalf("Accept = %q, want jpeg, png, and webp", got)
	} else if !strings.Contains(got, "image/gif") {
		t.Fatalf("Accept = %q, want a GIF too where one is taken", got)
	}
	if req, err = newImageFetchRequest(t.Context(), "https://example.com/image.jpg"); err != nil {
		t.Fatalf("newImageFetchRequest: %v", err)
	}
	if got := req.Header.Get("Accept"); got != "image/png,image/jpeg,image/webp" {
		t.Fatalf("Accept = %q where a GIF is refused", got)
	}
	if got := req.Header.Get("User-Agent"); !strings.Contains(got, "TrustedRouter-ImageFetcher") {
		t.Fatalf("User-Agent = %q, want TrustedRouter image fetcher", got)
	}
	if got := safeImageHTTPClient().Timeout; got != imageFetchTimeout {
		t.Fatalf("safeImageHTTPClient().Timeout = %s, want %s", got, imageFetchTimeout)
	}
}

// A host that accepts a connection and then says nothing does not keep it: the handshake
// ends with the fetch that began it.
func TestAPictureHostThatSaysNothingIsLeft(t *testing.T) {
	onTestClock(func(t *testing.T) {
		raw, stop := silentPeer()
		defer stop()
		client := safeImageHTTPClient()
		client.Transport.(sendcheck.Transport).Base.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) {
			time.Sleep(100 * time.Millisecond) // so the fetch ends before the handshake's limit, not with it
			return raw, nil
		}
		request, err := newImageFetchRequest(t.Context(), "https://a.example/image.png")
		if err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		response, err := client.Do(request)
		if err == nil {
			_ = response.Body.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(began) != imageFetchTimeout {
			t.Errorf("err=%v after %v", err, time.Since(began))
		}
		time.Sleep(time.Second)
		if !isClosed(raw) {
			t.Error("the connection is still open after its fetch")
		}
	})(t)
}

// A host may keep its connection open after the picture. The gateway does not.
func TestAPictureLeavesNoConnection(t *testing.T) {
	previous := imageFetchTransportForTest
	defer func() { imageFetchTransportForTest = previous }()
	onTestClock(func(t *testing.T) {
		near, far := net.Pipe()
		defer far.Close()
		go func() {
			reader := bufio.NewReader(far)
			if _, err := http.ReadRequest(reader); err == nil {
				_, _ = io.WriteString(far, "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: 7\r\n\r\npicture")
			}
			_, _ = io.Copy(io.Discard, reader)
		}()
		imageFetchTransportForTest = &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return near, nil }}
		kind, picture, err := fetchHTTPImage(t.Context(), "http://a.example/image.png")
		if kind != "image/png" || string(picture) != "picture" || err != nil {
			t.Errorf("kind=%q picture=%q err=%v", kind, picture, err)
		}
		time.Sleep(time.Second)
		if !isClosed(near) {
			t.Error("the connection is still open after its picture")
		}
	})(t)
}
