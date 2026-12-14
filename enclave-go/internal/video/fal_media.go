package video

import (
	"context"
	"fmt"
	"net/http"
	"regexp"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
)

const maxMagiBytes = 128 << 20

var magiFilePath = regexp.MustCompile(`^/files/([a-zA-Z0-9_-]+/)+[a-zA-Z0-9_-]+[.]mp4$`)

func validMagiURL(raw string) bool {
	u, err := validateDownloadURL(raw)
	return falMediaAvailable && err == nil && u.Host == "v3b.fal.media" &&
		magiFilePath.MatchString(u.Path) && raw == "https://v3b.fal.media"+u.Path
}

// Only MAGI-2 uses the separate credential-free artifact transport. H3 Max
// still requires an inline result, including on Nitro's fixed tunnels.
func (c *FALVideoClient) Download(ctx context.Context, raw string) (*PollResult, error) {
	if !validMagiURL(raw) {
		return nil, falPermanentResultError()
	}
	artifact, err := llm.ProviderArtifactHTTPClient(c.httpc, raw)
	if err != nil {
		return nil, falPermanentResultError()
	}
	client := *artifact
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, falPermanentResultError()
	}
	resp, err := client.Do(req)
	if err != nil {
		// The secret-bearing result URL must not appear in errors.
		return nil, fmt.Errorf("fal video download failed")
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "video/mp4" ||
		resp.ContentLength <= 0 || resp.ContentLength > maxMagiBytes {
		resp.Body.Close()
		return nil, falPermanentResultError()
	}
	return &PollResult{State: PollCompleted, ProviderStatus: "COMPLETED", Body: resp.Body, ContentType: "video/mp4"}, nil
}
