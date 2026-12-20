//go:build !cloud_aws

package llm

import (
	"strings"
	"testing"
)

func TestNewImageFetchRequestSetsPublicFetcherHeaders(t *testing.T) {
	req, err := newImageFetchRequest(t.Context(), "https://example.com/image.jpg")
	if err != nil {
		t.Fatalf("newImageFetchRequest: %v", err)
	}
	if got := req.Header.Get("Accept"); !strings.Contains(got, "image/jpeg") ||
		!strings.Contains(got, "image/png") || !strings.Contains(got, "image/webp") {
		t.Fatalf("Accept = %q, want jpeg, png, and webp", got)
	}
	if got := req.Header.Get("User-Agent"); !strings.Contains(got, "TrustedRouter-ImageFetcher") {
		t.Fatalf("User-Agent = %q, want TrustedRouter image fetcher", got)
	}
	if got := safeImageHTTPClient().Timeout; got != imageFetchTimeout {
		t.Fatalf("safeImageHTTPClient().Timeout = %s, want %s", got, imageFetchTimeout)
	}
}
