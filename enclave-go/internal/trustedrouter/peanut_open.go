package trustedrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"time"
)

// This is a conditional opening of the one stream for this
// gateway-generated nonce. It is inside the exact signed authorization bytes.
// No client-supplied authorization ID, price, endpoint or sequence.
type openKey struct{}
type opening struct {
	repeatShape  [32]byte
	repeatIssued atomic.Bool
	start        time.Time
	offer        HeartbeatRequest
	proof        *openProof
	used         atomic.Bool
}
type openProof struct {
	HeartbeatResponse
	RepeatWindowMS  int64          `json:"repeat_window_ms"`
	AuthorizationID string         `json:"authorization_id"`
	StartedAtMS     int64          `json:"started_at_ms"`
	Endpoint        string         `json:"selected_endpoint_id"`
	Nonce           string         `json:"invocation_nonce"`
	Digest          string         `json:"request_sha256"`
	Usage           HeartbeatUsage `json:"usage"`
}

var errOpening = errors.New("peanut: combined authorization not confirmed")

// The guest clock can lag the billing authority by several seconds. Use
// only a recent, direct HTTPS Date from that client's signed authorize path
// to name a Peanut opening. Never adjust timeouts, elapsed time or the OS.
type peanutClock struct {
	sample atomic.Pointer[peanutTimeSample]
}

type peanutTimeSample struct {
	at     time.Time
	offset time.Duration
}

func (c *peanutClock) due() bool {
	s := c.sample.Load()
	return s == nil || time.Since(s.at) >= 30*time.Second
}

func (c *peanutClock) observe(resp *http.Response, target string, sent, now time.Time) {
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 ||
		resp.Request == nil || resp.Request.Response != nil || resp.Request.Method != http.MethodPost ||
		resp.Request.URL == nil || resp.Request.URL.Scheme != "https" || resp.Request.URL.String() != target ||
		now.Before(sent) || now.Sub(sent) > time.Second || len(resp.Header.Values("Date")) != 1 {
		return
	}
	date, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return
	}
	// Date is truncated to seconds and predates receipt. Don't round up
	// or shift an old start forward by the time spent on this RPC.
	offset := date.Sub(now)
	if offset < 3*time.Second || offset > 15*time.Second {
		offset = 0
	}
	c.sample.Store(&peanutTimeSample{at: now, offset: offset})
}

func (c *peanutClock) offset(start time.Time) time.Duration {
	s := c.sample.Load()
	if s == nil || start.Before(s.at) || start.Sub(s.at) > 2*time.Minute {
		return 0
	}
	return s.offset
}

// WithLocalOpening offers a sequence-one reservation, never authorization to send text.
func (c *Client) WithLocalOpening(ctx context.Context, model string, start time.Time, prompt int) context.Context {
	endpoint := LocalEndpoint(model)
	if endpoint == "" {
		return ctx
	}
	wireStart := start.Add(c.peanutTime.offset(start))
	return context.WithValue(ctx, openKey{}, &opening{start: start, offer: HeartbeatRequest{
		Seq: 1, StartedAtMS: wireStart.UnixMilli(), SelectedEndpointID: endpoint,
		Usage: HeartbeatUsage{InputTokens: prompt}, Stream: true,
	}})
}

func (o *opening) expiresTooSoon(expiresMS int64) bool {
	margin := 10 * time.Second
	if delta := o.offer.StartedAtMS - o.start.UnixMilli(); delta > 0 {
		// Account for Date precision and at most one second in flight.
		margin += time.Duration(delta)*time.Millisecond + 2*time.Second
	}
	return expiresMS <= time.Now().Add(margin).UnixMilli()
}

func (o *opening) bind(a *Authorization, payload []byte, nonce string, ack json.RawMessage) error {
	var proof openProof
	digest := sha256.Sum256(payload)
	if a == nil || a.AuthorizationID == "" || a.IdempotentReplay || a.InvocationNonce != nonce || a.CreditReservationID == "" || !a.StageD.Eligible ||
		a.CapMicro <= 0 || LocalEndpoint(a.Model) == "" || a.EndpointID != o.offer.SelectedEndpointID || !validLocalAuthorization(a) ||
		o.proof != nil || len(nonce) != 32 || json.Unmarshal(ack, &proof) != nil ||
		!proof.Accepted || proof.Seq != 1 || proof.Endpoint != o.offer.SelectedEndpointID ||
		proof.StartedAtMS != o.offer.StartedAtMS || proof.Digest != hex.EncodeToString(digest[:]) || proof.Nonce != nonce ||
		proof.AuthorizationID != a.AuthorizationID || proof.Usage != o.offer.Usage ||
		proof.CapMicro != a.CapMicro || proof.RunningMicro <= 0 || proof.RunningMicro > a.CapMicro ||
		o.expiresTooSoon(proof.ExpiresAtMS) {
		return errOpening
	}
	price, ok := a.CandidatePrice(o.offer.SelectedEndpointID)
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
		o.expiresTooSoon(o.proof.ExpiresAtMS) ||
		time.Since(o.start) > 5*time.Second || !o.used.CompareAndSwap(false, true) {
		return nil, errOpening
	}
	ack := o.proof.HeartbeatResponse
	return &ack, nil
}
