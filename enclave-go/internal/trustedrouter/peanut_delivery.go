package trustedrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

// Keep the envelope anonymous: encoding/json includes its name in legacy
// decoding errors, which are part of the existing control-plane contract.
type authorizeReply = struct {
	Data     Authorization   `json:"data"`
	Opening  json.RawMessage `json:"peanut_open_v1"`
	Delivery json.RawMessage `json:"peanut_delivery_v1"`
}

type peanutAuthorizeKey struct{}

// A delivery decision has no hold, pricing or reusable dispatch rights. Its
// single funding attempt stays with this invocation and this billing authority.
type peanutDelivery struct {
	once    sync.Once
	reserve func() *Authorization
	done    chan struct{}
	paid    *Authorization
}

func (a *Authorization) PeanutDelivery() bool { return a != nil && a.delivery != nil }

// StartPeanutPayment never blocks the stream. Only the terminal cost and
// cleanup paths join the bounded request. Copies share one attempt.
func (a *Authorization) StartPeanutPayment() func() *Authorization {
	if !a.PeanutDelivery() {
		return nil
	}
	d := a.delivery
	d.once.Do(func() {
		go func() {
			defer close(d.done)
			d.paid = d.reserve()
		}()
	})
	return func() *Authorization { <-d.done; return d.paid }
}

type peanutGrant struct {
	Digest    string `json:"request_sha256"`
	Nonce     string `json:"invocation_nonce"`
	Region    string `json:"region"`
	Workspace string `json:"workspace_id"`
	Key       string `json:"api_key_hash"`
	Model     string `json:"model"`
	Provider  string `json:"provider"`
	Endpoint  string `json:"endpoint_id"`
	Native    string `json:"upstream_model"`
	Usage     string `json:"usage_type"`
	Estimate  int64  `json:"estimate_micro"`
}

func (c *Client) bindPeanutDelivery(o *opening, raw json.RawMessage, body map[string]any, signed []byte, nonce string, authority int) (*Authorization, error) {
	var grant peanutGrant
	h := sha256.Sum256(signed)
	if json.Unmarshal(raw, &grant) != nil ||
		authority < 0 || len(nonce) != 32 || grant.Digest != hex.EncodeToString(h[:]) || grant.Nonce != nonce ||
		grant.Key == "" || grant.Workspace == "" || grant.Region == "" || grant.Region != c.region ||
		grant.Estimate <= 0 || grant.Estimate > 32 || o == nil || time.Since(o.start) > 5*time.Second {
		return nil, errOpening
	}
	return c.peanutPayment(o, grant, body, nonce, authority)
}

func (c *Client) peanutPayment(o *opening, grant peanutGrant, body map[string]any, nonce string, authority int) (*Authorization, error) {
	// Both a fresh grant and a one-use repeat must name this exact worker.
	if o == nil || body["model"] != grant.Model || o.offer.SelectedEndpointID != grant.Endpoint ||
		!LocalIdentity(grant.Provider, grant.Model, grant.Native, grant.Endpoint, grant.Usage) {
		return nil, errOpening
	}
	// Freeze the ordinary payment request before returning control to the
	// handler. Do not retain the user's bearer or any mutable request state.
	delete(body, "peanut_delivery_v1")
	payload, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	d := &peanutDelivery{done: make(chan struct{})}
	d.reserve = func() *Authorization {
		// No transport retries, redirects, shadow work or async tickets.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		ctx = context.WithValue(ctx, peanutAuthorizeKey{}, true)
		signer := c.stageDBootDigestSigner()
		if signer == nil {
			return nil
		}
		sig, err := spendlease.SignAuthorize(signer, http.MethodPost, spendlease.AuthorizePath, payload)
		if err != nil {
			return nil
		}
		var reply authorizeReply
		_, err = c.postJSONBytesWithBootAuthAtEndpoint(ctx, spendlease.AuthorizePath, payload, &reply, authority, sig.HeaderValue())
		a := &reply.Data
		if err != nil || a.AuthorizationID == "" || a.CreditReservationID == "" || a.IdempotentReplay ||
			a.InvocationNonce != nonce || a.WorkspaceID != grant.Workspace || a.APIKeyHash != grant.Key ||
			a.Model != grant.Model || a.EndpointID != grant.Endpoint || a.Region != grant.Region || !validLocalAuthorization(a) {
			// An indeterminate hold has no delivery heartbeat; the ordinary
			// reaper refunds it. Never send a terminal for an unrelated ID.
			return nil
		}
		a.pinControlPlaneEndpoint(authority)
		a.GatewayRegion = c.region
		a.RouteType = "chat.completions"
		a.trackHold()
		if reply.Delivery != nil || a.CapMicro != grant.Estimate || a.AdditionalCostReservationMicrodollars != 0 ||
			a.ReceiptFeeBasisPoints != 0 || a.RampartFeeBasisPoints != 0 || o.bind(a, payload, nonce, reply.Opening) != nil {
			_ = c.Refund(ctx, a, 503, "peanut_funding_unconfirmed", 0.001, nil)
			return nil
		}
		return a
	}
	return &Authorization{delivery: d, InvocationNonce: nonce, WorkspaceID: grant.Workspace, APIKeyHash: grant.Key,
		Model: grant.Model, RequestedModel: grant.Model, Provider: grant.Provider, ProviderName: "Hixtube",
		UpstreamModel: grant.Native, EndpointID: grant.Endpoint, UsageType: grant.Usage, LimitUsageType: grant.Usage,
		Region: grant.Region, GatewayRegion: c.region, RouteType: "chat.completions"}, nil
}

// Never debit an estimate, an overrun or an unapproved route. The caller
// closes any unused hold and reports zero only before attempting settlement.
func (a *Authorization) CoversPeanutUsage(u Usage) bool {
	if a == nil || !a.HoldUnclosed() || a.peanutOpen == nil ||
		!LocalIdentity(a.Provider, a.Model, a.UpstreamModel, a.EndpointID, a.UsageType) ||
		a.peanutOpen.offer.SelectedEndpointID != a.EndpointID ||
		u.SelectedEndpoint != a.EndpointID || u.SelectedModel != a.Model || u.UsageEstimated ||
		u.InputTokens <= 0 || u.InputTokens > 2048 || u.OutputTokens <= 0 || u.OutputTokens > 1024 ||
		u.AdditionalCostMicrodollars != 0 || u.CacheReadInputTokens != 0 || u.CacheCreationInputTokens != 0 ||
		u.CacheCreation1hInputTokens != 0 || u.PriceTierInputTokens != 0 {
		return false
	}
	price, ok := a.CandidatePrice(a.EndpointID)
	if !ok {
		return false
	}
	cost, ok := price.CostMicrodollars(u.InputTokens, u.OutputTokens, 0, 0, 0, 0)
	return ok && cost >= 0 && int64(cost) <= a.CapMicro
}
