package trustedrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestPeanutOpening(t *testing.T) {
	a := Authorization{Provider: "trustedrouter", Model: PeanutModel, EndpointID: PeanutEndpoint, UsageType: "Credits", UpstreamModel: PeanutNative, AuthorizationID: "fixture", CreditReservationID: "hold", InvocationNonce: "aabbccddaabbccddaabbccddaabbccdd", StageD: StageDEligibility{Eligible: true}, CapMicro: 300,
		CandidatePrices: []CandidatePrice{{EndpointID: PeanutEndpoint, PriceHistoryVersion: 1, Rounding: "half_up_per_million", Rates: PriceRates{InputMicroPerMillion: 10000}}}}
	ctx := WithPeanutOpening(t.Context(), time.Now(), 79)
	offer := ctx.Value(openKey{}).(*opening)
	b := []byte("synthetic")
	h := sha256.Sum256(b)
	nonce := "aabbccddaabbccddaabbccddaabbccdd"
	ok := openProof{StartedAtMS: offer.offer.StartedAtMS, AuthorizationID: "fixture", Endpoint: PeanutEndpoint, Nonce: nonce, Digest: hex.EncodeToString(h[:]), Usage: offer.offer.Usage, HeartbeatResponse: HeartbeatResponse{Accepted: true, Seq: 1, ExpiresAtMS: time.Now().Add(time.Hour).UnixMilli(), CapMicro: 300, RunningMicro: 1}}
	if offer.bind(&a, b, nonce, nil) == nil {
		t.Fatal("missing proof")
	}
	for _, mutate := range []func(*openProof){
		func(p *openProof) { p.Nonce = "wrong" }, func(p *openProof) { p.Digest = "wrong" }, func(p *openProof) { p.Endpoint = "other" },
		func(p *openProof) { p.AuthorizationID = "other" }, func(p *openProof) { p.Accepted = false }, func(p *openProof) { p.Seq = 2 },
		func(p *openProof) { p.StartedAtMS++ }, func(p *openProof) { p.CapMicro++ }, func(p *openProof) { p.RunningMicro++ }, func(p *openProof) { p.ExpiresAtMS = 1 },
		func(p *openProof) { p.Usage.InputTokens++ }, func(p *openProof) { p.Usage.OutputTokens++ },
	} {
		bad := ok
		mutate(&bad)
		data, _ := json.Marshal(bad)
		if offer.bind(&a, b, nonce, data) == nil || a.peanutOpen != nil {
			t.Fatal("bad ack accepted")
		}
	}
	data, _ := json.Marshal(ok)
	if err := offer.bind(&a, b, nonce, data); err != nil {
		t.Fatal(err)
	}
	req := offer.offer
	req.AuthorizationID = a.AuthorizationID
	if _, err := offer.consume(context.Background(), &a, req); err == nil {
		t.Fatal("wrong context")
	}
	bad := req
	bad.Usage.InputTokens++
	if _, err := offer.consume(ctx, &a, bad); err == nil {
		t.Fatal("different meter")
	}
	if _, err := offer.consume(ctx, &a, req); err != nil {
		t.Fatal(err)
	}
	if _, err := offer.consume(ctx, &a, req); err == nil {
		t.Fatal("reused opening")
	}
}
