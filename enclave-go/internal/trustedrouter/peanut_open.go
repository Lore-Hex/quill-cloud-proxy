package trustedrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"
)

// This is a conditional opening of the one stream for this
// gateway-generated nonce. It is inside the exact signed authorization bytes.
// No client-supplied authorization ID, price, endpoint or sequence.
type openKey struct{}
type opening struct {
	start time.Time
	offer HeartbeatRequest
	proof *openProof
	used  atomic.Bool
}
type openProof struct {
	HeartbeatResponse
	AuthorizationID string         `json:"authorization_id"`
	StartedAtMS     int64          `json:"started_at_ms"`
	Endpoint        string         `json:"selected_endpoint_id"`
	Nonce           string         `json:"invocation_nonce"`
	Digest          string         `json:"request_sha256"`
	Usage           HeartbeatUsage `json:"usage"`
}

var errOpening = errors.New("peanut: combined authorization not confirmed")

// WithPeanutOpening offers a sequence-one reservation, never authorization to send text.
func WithPeanutOpening(ctx context.Context, start time.Time, prompt int) context.Context {
	return context.WithValue(ctx, openKey{}, &opening{start: start, offer: HeartbeatRequest{
		Seq: 1, StartedAtMS: start.UnixMilli(), SelectedEndpointID: PeanutEndpoint,
		Usage: HeartbeatUsage{InputTokens: prompt}, Stream: true,
	}})
}

func (o *opening) bind(a *Authorization, payload []byte, nonce string, ack json.RawMessage) error {
	var proof openProof
	digest := sha256.Sum256(payload)
	if a == nil || a.AuthorizationID == "" || a.IdempotentReplay || a.InvocationNonce != nonce || a.CreditReservationID == "" || !a.StageD.Eligible ||
		a.CapMicro <= 0 || a.Model != PeanutModel || !validPeanutAuthorization(a) ||
		o.proof != nil || len(nonce) != 32 || json.Unmarshal(ack, &proof) != nil ||
		!proof.Accepted || proof.Seq != 1 || proof.Endpoint != PeanutEndpoint ||
		proof.StartedAtMS != o.offer.StartedAtMS || proof.Digest != hex.EncodeToString(digest[:]) || proof.Nonce != nonce ||
		proof.AuthorizationID != a.AuthorizationID || proof.Usage != o.offer.Usage ||
		proof.CapMicro != a.CapMicro || proof.RunningMicro <= 0 || proof.RunningMicro > a.CapMicro ||
		proof.ExpiresAtMS <= time.Now().Add(10*time.Second).UnixMilli() {
		return errOpening
	}
	price, ok := a.CandidatePrice(PeanutEndpoint)
	if !ok || price.Rounding != "half_up_per_million" || price.incompleteSnapshot || price.PriceHistoryVersion != 1 {
		return errOpening
	}
	expected, ok := price.CostMicrodollars(proof.Usage.InputTokens, 0, 0, 0, 0, 0)
	if !ok || int64(expected) != proof.RunningMicro {
		return errOpening
	}
	o.proof = &proof
	a.peanutOpen = o
	return nil
}

// Reconcile the real pre-header meter with the accepted record. Preserve
// the ordinary cap, cadence and settlement code, including sequence 2+.
func (o *opening) consume(ctx context.Context, a *Authorization, req HeartbeatRequest) (*HeartbeatResponse, error) {
	expected := o.offer
	expected.AuthorizationID = a.AuthorizationID
	expected.ElapsedMS = req.ElapsedMS
	if ctx.Err() != nil || ctx.Value(openKey{}) != o || req != expected || o.proof == nil ||
		o.proof.AuthorizationID != a.AuthorizationID || o.proof.CapMicro != a.CapMicro ||
		o.proof.ExpiresAtMS <= time.Now().Add(10*time.Second).UnixMilli() ||
		time.Since(o.start) > 5*time.Second || !o.used.CompareAndSwap(false, true) {
		return nil, errOpening
	}
	ack := o.proof.HeartbeatResponse
	return &ack, nil
}
