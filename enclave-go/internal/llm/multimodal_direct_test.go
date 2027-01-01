//go:build !cloud_aws

package llm

import (
	"context"
	"strings"
	"testing"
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
