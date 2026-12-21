package trustedrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/design"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const DesignModel = "magicpath/juice-1"
const DesignEndpoint = DesignModel + "@juice/prepaid"

var designID = regexp.MustCompile(`^design_[a-f0-9]{64}$`)

func ValidDesignID(id string) bool { return designID.MatchString(id) }

type DesignPurchase struct {
	ID              string `json:"id"`
	AuthorizationID string `json:"authorization_id"`
	WorkspaceID     string `json:"workspace_id"`
	KeyHash         string `json:"key_hash"`
	Status          string `json:"status"`
	ProviderID      string `json:"provider_id"`
	Created         bool   `json:"created"`
	Held            int    `json:"held_microdollars"`
	Tariff          string `json:"tariff_version"`
	Prompt          int    `json:"prompt_tokens"`
	Completion      int    `json:"completion_tokens"`
	Images          int    `json:"images_generated"`
	Cost            int    `json:"cost"`
}

func (j *DesignPurchase) validate() error {
	if j == nil || !ValidDesignID(j.ID) || j.ID != designPurchaseID(j.AuthorizationID) || j.WorkspaceID == "" ||
		j.KeyHash == "" || j.AuthorizationID == "" || j.Tariff != "juice-1:retail-v1" || j.Held != design.JobHoldMicroUSD || j.Cost < 0 || j.Cost > j.Held {
		return errors.New("invalid design purchase identity or tariff")
	}
	return nil
}

func designPurchaseID(auth string) string {
	sum := sha256.Sum256([]byte("juice-v1:" + auth))
	return "design_" + hex.EncodeToString(sum[:])
}

type designReplay struct {
	auth      Authorization
	authority int
}

func (*designReplay) Error() string { return "design purchase already authorized" }

// Juice launches on GCP only. Metadata operations pin endpoint zero (the local
// billing authority); never move an ambiguous purchase to a different ledger.
func (c *Client) designJob(ctx context.Context, path string, body any) (*DesignPurchase, error) {
	var response struct {
		Data *DesignPurchase `json:"data"`
	}
	_, err := c.postJSONAtEndpoint(ctx, "/internal/gateway/designs/"+path, body, &response, 0)
	if err != nil {
		return nil, err
	}
	return response.Data, response.Data.validate()
}

func (c *Client) PurchaseDesign(ctx context.Context, bearer, key, fingerprint string) (*DesignPurchase, error) {
	if _, _, sealed := SealedItem(ctx); sealed {
		return nil, sealedRouteUnavailableError("/internal/gateway/authorize")
	}
	limit := 1
	no := false
	req := &qtypes.OpenAIChatRequest{Model: DesignModel, MaxTokens: &limit, IdempotencyKey: key, RequestFingerprint: fingerprint,
		Provider: &qtypes.ProviderRouting{Only: []string{"juice"}, AllowFallbacks: &no}}
	auth, err := c.AuthorizeWithRoute(ctx, bearer, req, "designs")
	var replay *designReplay
	if errors.As(err, &replay) {
		if replay.authority != 0 || replay.auth.Model != DesignModel {
			return nil, idempotencyReplayConflict()
		}
		j, e := c.LookupDesign(ctx, bearer, designPurchaseID(replay.auth.AuthorizationID))
		if e != nil {
			return nil, e
		}
		j.Created = false
		return j, nil
	}
	if err != nil {
		return nil, err
	}
	if auth.pinnedControlPlaneEndpoint() != 0 || auth.EndpointID != DesignEndpoint || auth.Provider != "juice" ||
		auth.Model != DesignModel || auth.EstimatedCostMicrodollars != design.JobHoldMicroUSD ||
		auth.AdditionalCostReservationMicrodollars != design.JobHoldMicroUSD {
		return nil, errors.New("design billing authority or hold mismatch")
	}
	lookup := requestLookupHash(ctx, bearer)
	j, err := c.designJob(ctx, "prepare", map[string]string{"authorization_id": auth.AuthorizationID, "api_key_lookup_hash": lookup})
	if err != nil {
		return nil, err
	}
	if j.ID != designPurchaseID(auth.AuthorizationID) || j.WorkspaceID != auth.WorkspaceID || j.KeyHash != auth.APIKeyHash {
		return nil, errors.New("design purchase not owned by authorized key")
	}
	return j, nil
}

func (c *Client) LookupDesign(ctx context.Context, bearer, id string) (*DesignPurchase, error) {
	if !ValidDesignID(id) {
		return nil, errors.New("invalid design id")
	}
	lookup, err := c.beforeCredentialCheck(ctx, bearer)
	if err != nil {
		return nil, err
	}
	j, err := c.designJob(ctx, id+"/lookup", map[string]string{"api_key_lookup_hash": lookup})
	c.afterCredentialCheck(ctx, lookup, err)
	if err == nil && j.ID != id {
		return nil, errors.New("design lookup returned another purchase")
	}
	return j, err
}

func (c *Client) ObserveDesign(ctx context.Context, j *DesignPurchase, receipt *design.Job) (*DesignPurchase, error) {
	if err := j.validate(); err != nil {
		return nil, err
	}
	// Only the initial submitter may pass nil, for a confirmed rejection.
	path, body := j.ID+"/rejected", map[string]any{}
	if receipt != nil {
		path = j.ID + "/receipt"
		body = map[string]any{"id": receipt.ID, "object": receipt.Object, "model": receipt.Model, "status": receipt.Status,
			"client_user_id": receipt.ClientTag, "external_reference": receipt.Reference, "usage": receipt.Usage}
	}
	next, err := c.designJob(ctx, path, body)
	if err == nil && next.ID != j.ID {
		return nil, errors.New("design observation returned another purchase")
	}
	return next, err
}

func (c *Client) ClaimDesigns(ctx context.Context) ([]DesignPurchase, error) {
	var result struct {
		Data []DesignPurchase `json:"data"`
	}
	_, err := c.postJSONAtEndpoint(ctx, "/internal/gateway/designs/claim", struct{}{}, &result, 0)
	if err != nil {
		return nil, err
	}
	for i := range result.Data {
		if err := result.Data[i].validate(); err != nil {
			return nil, err
		}
	}
	return result.Data, nil
}

func (c *Client) FinalizeDesign(ctx context.Context, j *DesignPurchase) error {
	if err := j.validate(); err != nil {
		return err
	}
	auth := &Authorization{AuthorizationID: j.AuthorizationID, WorkspaceID: j.WorkspaceID, APIKeyHash: j.KeyHash, Model: DesignModel, EndpointID: DesignEndpoint, Provider: "juice", RouteType: "designs"}
	auth.pinControlPlaneEndpoint(0)
	switch j.Status {
	case "refund_due":
		return c.Refund(ctx, auth, 502, "design_provider_rejected", 0.001, nil)
	case "settle_due":
		paid, err := c.Settle(ctx, auth, Usage{RequestID: j.ID, InputTokens: j.Prompt, OutputTokens: j.Completion, ElapsedSeconds: 0.001, FinishReason: "completed", RouteType: "designs", SelectedModel: DesignModel, SelectedEndpoint: DesignEndpoint})
		if err != nil {
			return err
		}
		if paid == nil || paid.CostMicrodollars != j.Cost {
			return fmt.Errorf("design ledger amount mismatch")
		}
	}
	return nil
}
