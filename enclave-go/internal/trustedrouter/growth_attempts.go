package trustedrouter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// GrowthFrame is metadata only. The sender selects an enumerated route,
// creates the attempt ID, and hashes identifiers before enqueueing anything.
type GrowthFrame struct {
	Attempt            string `json:"attempt_id"`
	Stage              string `json:"stage"`
	Route              string `json:"route"`
	At                 int64  `json:"at_ms"`
	Workspace          string `json:"workspace_fingerprint"`
	MarketingWorkspace string `json:"marketing_workspace_fingerprint"`
	Credential         string `json:"credential_fingerprint"`
	Status             int    `json:"http_status"`
	Elapsed            int64  `json:"elapsed_ms"`
}

type GrowthDelivery struct {
	Source    string `json:"source"`
	Observed  uint64 `json:"observed"`
	Delivered uint64 `json:"delivered"`
	Lost      uint64 `json:"lost"`
}

// DeliverGrowthAttempts only talks to the existing primary internal endpoint.
// Do not forward the gateway token across even a same-origin redirect.
func (c *Client) DeliverGrowthAttempts(ctx context.Context, frames []GrowthFrame, report *GrowthDelivery) error {
	if c == nil || !c.Enabled() || c.configurationError != nil || len(frames) > 128 || (len(frames) == 0 && report == nil) {
		return errors.New("invalid growth delivery")
	}
	if frames == nil {
		frames = []GrowthFrame{}
	}
	body, err := json.Marshal(struct {
		Frames []GrowthFrame   `json:"frames"`
		Report *GrowthDelivery `json:"report,omitempty"`
	}{frames, report})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURLs[0]+"/internal/gateway/growth-attempts", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set(internalTokenHeader, c.internalToken)
	req.Header.Set("Content-Type", "application/json")
	client := *c.httpc
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return errors.New("growth delivery not acknowledged")
	}
	return nil
}
