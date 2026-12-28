package trustedrouter

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"sync/atomic"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/receipt"
)

// One slot per live connection. The next HTTP request burns the slot even
// on a malformed request, an unrelated endpoint, or a rejected credential.
type PeanutConnection struct {
	next atomic.Pointer[peanutPermit]
}

type peanutRequestKey struct{}
type peanutRequest struct {
	connection *PeanutConnection
	prior      atomic.Pointer[peanutPermit]
	checked    atomic.Bool
}

func (p *PeanutConnection) Begin(ctx context.Context) context.Context {
	request := &peanutRequest{connection: p}
	request.prior.Store(p.next.Swap(nil))
	return context.WithValue(ctx, peanutRequestKey{}, request)
}

const repeatLifetime = time.Second

// The permission never leaves the measured process. It carries no credit,
// authorization ID, user text or API key. The signature is boot-local; the
// permission to issue it comes from the authenticated payment response.
type peanutPermit struct {
	Grant     peanutGrant
	Shape     [32]byte
	Authority int
	Started   int64
	start     time.Time
	owner     *PeanutConnection
	client    *Client
	signature []byte
}

func (p *peanutPermit) digest() [32]byte {
	b, _ := json.Marshal(p) // fixed string, integer and digest fields only
	return sha256.Sum256(append([]byte("tr-peanut-repeat-v1\x00"), b...))
}

// Hash the signed routing projection, including the lookup hash, token
// estimate, host floor and all provider filters. A new invocation must name
// its own nonce, request ID, idempotency key and opening timestamp.
func repeatShape(ctx context.Context, body map[string]any) ([32]byte, bool) {
	fields := maps.Clone(body)
	for _, name := range []string{"invocation_nonce", "idempotency_key", "gateway_request_id", "peanut_open_ms"} {
		delete(fields, name)
	}
	// Implicit text affinity only ranks candidates. Each local model has exactly one.
	if fields["cache_affinity_explicit"] == false {
		delete(fields, "cache_affinity_key")
	}
	data, err := json.Marshal([]any{TrustedOnly(ctx), ConfidentialOnly(ctx), StandardOnly(ctx), fields})
	return sha256.Sum256(data), err == nil
}

func (c *Client) takePeanutRepeat(ctx context.Context, o *opening, body map[string]any, nonce string) *peanutPermit {
	request, _ := ctx.Value(peanutRequestKey{}).(*peanutRequest)
	signer, _ := c.stageDBootDigestSigner().(*receipt.Signer)
	key, _ := body["api_key_lookup_hash"].(string)
	id, _ := body["idempotency_key"].(string)
	if request == nil || signer == nil || key == "" || id == "" || len(nonce) != 32 || ctx.Err() != nil ||
		!request.checked.CompareAndSwap(false, true) {
		return nil
	}
	shape, ok := repeatShape(ctx, body)
	if !ok {
		return nil
	}
	o.repeatShape = shape
	p := request.prior.Swap(nil)
	if p == nil || p.owner != request.connection || p.client != c || p.Shape != shape ||
		p.Grant.Nonce == nonce || p.Grant.Region != c.region || p.Authority < 0 || p.Authority >= len(c.baseURLs) ||
		p.Started != p.start.UnixNano() || !p.validAt(time.Now()) {
		return nil
	}
	pub, err := base64.RawURLEncoding.DecodeString(signer.JWK().X)
	hash := p.digest()
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, hash[:], p.signature) {
		return nil
	}
	return p
}

func (p *peanutPermit) validAt(now time.Time) bool {
	age := now.Sub(p.start)
	return age >= 0 && age < repeatLifetime
}

// ConfirmPeanutRepeat is called only after a complete stream, a fresh
// matching paid opening and final settlement. Never extend the old deadline:
// only a newly verified authorization can delegate another single delivery.
func (c *Client) ConfirmPeanutRepeat(ctx context.Context, a *Authorization, paid *SettleResult) {
	request, _ := ctx.Value(peanutRequestKey{}).(*peanutRequest)
	signer, _ := c.stageDBootDigestSigner().(*receipt.Signer)
	if request == nil || signer == nil || ctx.Err() != nil || a == nil || a.peanutOpen == nil ||
		paid == nil || !paid.Settled || paid.AlreadySettled || paid.Disposition != DispositionFinalized ||
		paid.FinalizationOutcome != "settled" || !paid.HasCost() || paid.CostMicrodollars <= 0 ||
		int64(paid.CostMicrodollars) > a.CapMicro || paid.TrustedRouterSettlement != nil {
		return
	}
	o := a.peanutOpen
	proof := o.proof
	if proof == nil || proof.RepeatWindowMS != repeatLifetime.Milliseconds() || o.repeatShape == ([32]byte{}) ||
		a.EndpointID == "" || a.EndpointID != LocalEndpoint(a.Model) || a.EndpointID != proof.Endpoint ||
		a.EndpointID != o.offer.SelectedEndpointID || a.InvocationNonce != proof.Nonce ||
		a.AuthorizationID != proof.AuthorizationID || a.Region != c.region || !validLocalAuthorization(a) ||
		!o.repeatIssued.CompareAndSwap(false, true) {
		return
	}
	p := &peanutPermit{owner: request.connection, client: c, Shape: o.repeatShape, Authority: a.pinnedControlPlaneEndpoint(),
		start: o.start, Started: o.start.UnixNano(), Grant: peanutGrant{
			Digest: proof.Digest, Nonce: proof.Nonce, Workspace: a.WorkspaceID, Key: a.APIKeyHash, Region: c.region,
			Model: a.Model, Provider: a.Provider, Endpoint: a.EndpointID, Native: a.UpstreamModel, Usage: a.UsageType, Estimate: a.CapMicro,
		}}
	if !p.validAt(time.Now()) {
		return
	}
	signature, err := signer.SignDigest(p.digest())
	if err == nil {
		p.signature = signature
		request.connection.next.CompareAndSwap(nil, p)
	}
}
