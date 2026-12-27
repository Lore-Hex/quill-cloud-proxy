package trustedrouter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/spendlease"
)

func TestPeanutClockInSignedFlow(t *testing.T) {
	beats := make(chan HeartbeatRequest, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Date", time.Now().Add(8250*time.Millisecond).UTC().Format(http.TimeFormat))
		if r.URL.Path == HeartbeatPath {
			var received HeartbeatRequest
			if r.Header.Get(spendlease.BootAuthHeader) == "" || json.NewDecoder(r.Body).Decode(&received) != nil {
				t.Error("missing signed heartbeat")
			}
			select {
			case beats <- received:
			default:
				t.Error("duplicate heartbeat")
			}
		}
		_, _ = w.Write([]byte(`{"accepted":true,"seq":2}`))
	}))
	defer srv.Close()
	c, _ := stageDTestClient(t, nil)
	c.httpc, c.baseURLs = srv.Client(), []string{srv.URL}
	send := func(header string) {
		t.Helper()
		_, err := c.postJSONBytesWithBootAuthAtEndpoint(t.Context(), spendlease.AuthorizePath, []byte("{}"), &struct{}{}, 0, header)
		if err != nil {
			t.Fatal(err)
		}
	}
	send("")
	if c.peanutTime.offset(time.Now()) != 0 {
		t.Fatal("unsigned call changed time")
	}
	send("test")
	start := time.Now()
	ctx := c.WithLocalOpening(t.Context(), PeanutModel, start, 8)
	o := ctx.Value(openKey{}).(*opening)
	if d := o.offer.StartedAtMS - start.UnixMilli(); d < 6200 || d > 8251 || o.start != start {
		t.Fatalf("unexpected wire offset: %d", d)
	}
	if !o.expiresTooSoon(start.Add(15 * time.Second).UnixMilli()) {
		t.Fatal("clock adjustment extended the proof lifetime")
	}
	a := &Authorization{AuthorizationID: "test", CapMicro: 1, CreditReservationID: "hold",
		InvocationNonce: "aabbccddaabbccddaabbccddaabbccdd", Provider: "trustedrouter", Model: PeanutModel,
		EndpointID: PeanutEndpoint, UsageType: "Credits", UpstreamModel: PeanutNative, StageD: StageDEligibility{Eligible: true},
		CandidatePrices: []CandidatePrice{{EndpointID: PeanutEndpoint, PriceHistoryVersion: 1,
			Rounding: "half_up_per_million", Rates: PriceRates{InputMicroPerMillion: 10000}}}}
	payload, _ := json.Marshal(map[string]int64{"peanut_open_ms": o.offer.StartedAtMS})
	hash := sha256.Sum256(payload)
	proof, _ := json.Marshal(openProof{AuthorizationID: a.AuthorizationID, Endpoint: PeanutEndpoint,
		StartedAtMS: o.offer.StartedAtMS, Usage: o.offer.Usage, Nonce: a.InvocationNonce, Digest: hex.EncodeToString(hash[:]),
		HeartbeatResponse: HeartbeatResponse{Accepted: true, Seq: 1, ExpiresAtMS: start.Add(time.Hour).UnixMilli(), CapMicro: 1, RunningMicro: 1}})
	if err := o.bind(a, payload, a.InvocationNonce, proof); err != nil {
		t.Fatal(err)
	}
	req := o.offer
	req.StartedAtMS = start.UnixMilli()
	req.ElapsedMS = 109
	bad := req
	bad.StartedAtMS++
	if _, err := c.Heartbeat(ctx, a, bad); err == nil {
		t.Fatal("accepted a different local start")
	}
	if resp, err := c.Heartbeat(ctx, a, req); err != nil || resp.Seq != 1 {
		t.Fatalf("first heartbeat: %v", err)
	}
	c.peanutTime.sample.Store(nil)
	req.Seq++
	req.ElapsedMS = 235
	if _, err := c.Heartbeat(ctx, a, req); err != nil {
		t.Fatal(err)
	}
	select {
	case received := <-beats:
		if received.StartedAtMS != o.offer.StartedAtMS || received.ElapsedMS != req.ElapsedMS || received.Seq != 2 {
			t.Fatal("continuation lost its signed start or changed measured duration")
		}
	default:
		t.Fatal("missing continuation")
	}
}

func TestPeanutClockKeepsLocalDeadline(t *testing.T) {
	c := new(Client)
	start := time.Now().Add(-6 * time.Second)
	c.peanutTime.sample.Store(&peanutTimeSample{at: start.Add(-time.Second), offset: 8 * time.Second})
	ctx := c.WithLocalOpening(t.Context(), PeanutModel, start, 8)
	o := ctx.Value(openKey{}).(*opening)
	a := &Authorization{AuthorizationID: "test", CapMicro: 1, peanutOpen: o}
	o.proof = &openProof{AuthorizationID: a.AuthorizationID, HeartbeatResponse: HeartbeatResponse{
		Accepted: true, Seq: 1, ExpiresAtMS: start.Add(time.Hour).UnixMilli(), CapMicro: 1, RunningMicro: 1}}
	req := o.offer
	req.StartedAtMS = start.UnixMilli()
	if _, err := c.Heartbeat(ctx, a, req); err == nil {
		t.Fatal("wire timestamp extended the local deadline")
	}
}

func TestPeanutClockSources(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	res, err := srv.Client().Post(srv.URL+"/", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	now := time.Now()
	for _, ms := range []int{8252, 9333} {
		var c peanutClock
		res.Header.Set("Date", now.Add(time.Duration(ms)*time.Millisecond).UTC().Format(http.TimeFormat))
		c.observe(res, srv.URL+"/", now.Add(-100*time.Millisecond), now)
		delta := c.offset(now)
		if delta.Milliseconds() > int64(ms) || delta.Milliseconds() < int64(ms-1000) ||
			c.offset(now.Add(-time.Millisecond)) != 0 || c.offset(now.Add(121*time.Second)) != 0 {
			t.Fatalf("bad offset or sample bounds for %dms", ms)
		}
	}
	for _, modify := range []func(*http.Response){
		func(r *http.Response) { r.TLS = nil },
		func(r *http.Response) { r.Request = nil },
		func(r *http.Response) { r.StatusCode = 403 },
		func(r *http.Response) { r.Header.Del("Date") },
		func(r *http.Response) { r.Header.Add("Date", r.Header.Get("Date")) },
		func(r *http.Response) { r.Header.Set("Date", "broken") },
		func(r *http.Response) { r.Header.Set("Date", now.Add(20*time.Second).UTC().Format(http.TimeFormat)) },
		func(r *http.Response) { r.Header.Set("Date", now.Add(-8*time.Second).UTC().Format(http.TimeFormat)) },
		func(r *http.Response) { r.Request = r.Request.Clone(t.Context()); r.Request.Response = res },
	} {
		var c peanutClock
		r := *res
		r.Header = res.Header.Clone()
		modify(&r)
		c.observe(&r, srv.URL+"/", now, now)
		if c.offset(now) != 0 {
			t.Fatal("accepted an invalid time reference")
		}
	}
	var c peanutClock
	c.observe(res, srv.URL+"/", now.Add(-2*time.Second), now)
	c.observe(res, srv.URL+"/other", now, now)
	if c.offset(now) != 0 {
		t.Fatal("accepted a slow sample or wrong origin")
	}
}

func TestPeanutOpening(t *testing.T) {
	for _, model := range []string{PeanutModel, WalnutModel} {
		t.Run(model, func(t *testing.T) { checkLocalOpening(t, model) })
	}
}

func checkLocalOpening(t *testing.T, model string) {
	endpoint := LocalEndpoint(model)
	a := Authorization{Provider: "trustedrouter", Model: model, EndpointID: endpoint, UsageType: "Credits", UpstreamModel: LocalNative(model), AuthorizationID: "fixture", CreditReservationID: "hold", InvocationNonce: "aabbccddaabbccddaabbccddaabbccdd", StageD: StageDEligibility{Eligible: true}, CapMicro: 300,
		CandidatePrices: []CandidatePrice{{EndpointID: endpoint, PriceHistoryVersion: 1, Rounding: "half_up_per_million", Rates: PriceRates{InputMicroPerMillion: 10000}}}}
	ctx := new(Client).WithLocalOpening(t.Context(), model, time.Now(), 79)
	offer := ctx.Value(openKey{}).(*opening)
	b := []byte("synthetic")
	h := sha256.Sum256(b)
	nonce := "aabbccddaabbccddaabbccddaabbccdd"
	ok := openProof{StartedAtMS: offer.offer.StartedAtMS, AuthorizationID: "fixture", Endpoint: endpoint, Nonce: nonce, Digest: hex.EncodeToString(h[:]), Usage: offer.offer.Usage, HeartbeatResponse: HeartbeatResponse{Accepted: true, Seq: 1, ExpiresAtMS: time.Now().Add(time.Hour).UnixMilli(), CapMicro: 300, RunningMicro: 1}}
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
	other := WalnutModel
	if model == WalnutModel {
		other = PeanutModel
	}
	otherCtx := new(Client).WithLocalOpening(t.Context(), other, offer.start, 79)
	if otherCtx.Value(openKey{}).(*opening).bind(&a, b, nonce, data) == nil {
		t.Fatal("accepted the other model's offer")
	}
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
