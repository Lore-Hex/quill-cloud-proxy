//go:build llm_multi && cloud_gcp && !cloud_aws && !cloud_azure

package llm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/panicguard"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/sendcheck"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestPhalaReceiptBindsExactExchange(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p := phalaProof{Session: "session", KeyID: "key", PublicKey: hex.EncodeToString(pub), Digest: "digest", NotAfter: now.Unix() + 60}
	req, res := []byte("input"), []byte("result")
	events := []map[string]any{
		{"type": "request.received", "body_hash": phalaHash(req)}, {"type": "middleware.forwarded"},
		{"type": "route.selected", "target_route_id": "phala-434:" + phalaEmbeddingModel},
		{"type": "request.forwarded"},
		{"type": "upstream.verified", "session_id": p.Session, "model_id": phalaRevision, "result": "verified", "required": true},
		{"type": "response.received"}, {"type": "response.returned", "body_hash": phalaHash(res)},
	}
	r := map[string]any{"key_id": p.KeyID, "workload_keyset_digest": p.Digest, "api_version": "aci/1", "receipt_id": "rid",
		"method": "POST", "endpoint": "/v1/embeddings", "model": phalaEmbeddingModel, "served_at": now.Unix(), "event_log": events}
	sign := func() []byte {
		delete(r, "signature")
		data, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		r["signature"] = hex.EncodeToString(ed25519.Sign(priv, data))
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	good := sign()
	if p.verifyReceipt(good, "rid", req, res, now, now) != nil {
		t.Fatal("valid receipt rejected")
	}
	if p.verifyReceipt(good, "other", req, res, now, now) != phalaReceiptScope ||
		p.verifyReceipt(good, "rid", res, req, now, now) != phalaReceiptRequest ||
		p.verifyReceipt(good, "rid", req, res, now, now.Add(time.Minute)) != phalaReceiptExpired ||
		p.verifyReceipt(nil, "rid", req, res, now, now) != phalaReceiptFormat ||
		p.verifyReceipt(bytes.Replace(good, []byte("digest\":\"digest"), []byte("digest\":\"wrong"), 1), "rid", req, res, now, now) != phalaReceiptSignature {
		t.Fatal("mismatched exchange or tampering not rejected at expected boundary")
	}
	for _, tc := range []struct {
		m     map[string]any
		field string
		value any
		want  phalaFailure
	}{
		{r, "model", "other", phalaReceiptModel},
		{r, "endpoint", "/v1/chat/completions", phalaReceiptScope},
		{r, "served_at", now.Unix() - 30, phalaReceiptEarly},
		{r, "served_at", now.Unix() + 4, phalaReceiptLate},
		{r, "served_at", "other", phalaReceiptStamp},
		{r, "key_id", "other", phalaReceiptKey},
		{r, "workload_keyset_digest", "other", phalaReceiptKeyset},
		{r, "event_log", events[:6], phalaReceiptEvents},
		{events[0], "body_hash", "other", phalaReceiptRequest},
		{events[2], "target_route_id", "other", phalaReceiptRoute},
		{events[3], "type", "request.retried", phalaReceiptEvents},
		{events[4], "session_id", "other", phalaReceiptSession},
		{events[4], "model_id", phalaEmbeddingModel, phalaReceiptRevision},
		{events[4], "result", "unknown", phalaReceiptUpstream},
		{events[4], "required", false, phalaReceiptUpstream},
		{events[6], "body_hash", "other", phalaReceiptResponse},
	} {
		old := tc.m[tc.field]
		tc.m[tc.field] = tc.value
		if err := p.verifyReceipt(sign(), "rid", req, res, now, now); err != tc.want {
			t.Errorf("signed mismatch %s: got %q, want %q", tc.field, PhalaEmbeddingFailure(err), PhalaEmbeddingFailure(tc.want))
		}
		tc.m[tc.field] = old
	}
	t.Run("signed clock corroborates only matching slow-clock exchanges", func(t *testing.T) {
		calls := 0
		before := now.Add(time.Second)
		after := before.Add(time.Second)
		stamp := time.Unix(now.Unix()+11, 0)
		clock := &phalaClock{read: func(context.Context) (time.Time, time.Time, time.Time, error) {
			calls++
			return before, after, stamp, nil
		}}
		b := phalaBinding{phalaProof: p, expires: now.Add(time.Minute), clock: clock}
		check := func(want error) {
			t.Helper()
			err := b.verifyExchange(t.Context(), sign(), "rid", req, res, now, now.Add(500*time.Millisecond))
			if err != want {
				t.Fatalf("got %q, want %q", PhalaEmbeddingFailure(err), PhalaEmbeddingFailure(want))
			}
		}
		check(nil)
		r["served_at"] = now.Unix() + 10
		events[6]["body_hash"] = "wrong"
		check(phalaReceiptResponse)
		events[6]["body_hash"] = phalaHash(res)
		if calls != 0 {
			t.Fatal("mint on ordinary receipt or body mismatch")
		}
		check(nil)
		check(nil)
		r["served_at"] = now.Unix() + 13
		check(phalaReceiptLate) // must not include the time spent obtaining the sample
		r["served_at"] = now.Unix() + 5
		check(phalaReceiptEarly)
		r["served_at"] = now.Unix()
		check(phalaReceiptEarly) // stale even though the guest alone would accept it
		if calls != 1 {
			t.Fatal("unexpected extra clock mint")
		}
		r["served_at"] = now.Unix() + 10
		b.NotAfter = now.Unix() + 11
		if b.live(now.Add(2 * time.Second)) {
			t.Fatal("expired signed session usable for send")
		}
		b.NotAfter = p.NotAfter
		for _, tc := range []struct {
			after, issued time.Time
			err           error
		}{
			{after, stamp, errPhalaACI},
			{after, now, nil},
			{before.Add(3 * time.Second), stamp, nil},
			{after, before.Add(16 * time.Second), nil},
		} {
			b.clock = &phalaClock{read: func(context.Context) (time.Time, time.Time, time.Time, error) {
				return before, tc.after, tc.issued, tc.err
			}}
			check(phalaReceiptLate)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if b.verifyExchange(ctx, sign(), "rid", req, res, now, now) != phalaExpired {
			t.Fatal("canceled exchange accepted")
		}
	})
	// Every receipt here is ten seconds ahead of the guest, and needs the clock.
	r["served_at"] = now.Unix() + 10
	for _, tc := range []struct {
		name     string
		canceled bool // the first caller, during its reading; which gives nothing
		later    error
		calls    int
	}{
		{name: "a reading that its caller's end cut off does not count", canceled: true, calls: 2},
		{name: "a reading that failed counts", later: phalaReceiptLate, calls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls, before := 0, now.Add(time.Second)
			b := phalaBinding{phalaProof: p, expires: now.Add(time.Minute), clock: &phalaClock{read: func(ctx context.Context) (time.Time, time.Time, time.Time, error) {
				if calls++; calls > 1 {
					return before, before.Add(time.Second), time.Unix(now.Unix()+11, 0), nil
				}
				if tc.canceled {
					cancel()
				}
				return time.Time{}, time.Time{}, time.Time{}, errors.Join(errPhalaACI, ctx.Err())
			}}}
			for i, want := range []error{phalaReceiptLate, tc.later, tc.later} {
				ctx := t.Context()
				if i == 0 {
					ctx = first
				}
				if err := b.verifyExchange(ctx, sign(), "rid", req, res, now, now.Add(500*time.Millisecond)); err != want {
					t.Errorf("exchange %d: got %q, want %q", i+1, PhalaEmbeddingFailure(err), PhalaEmbeddingFailure(want))
				}
			}
			if calls != tc.calls {
				t.Errorf("the clock was read %d times, want %d", calls, tc.calls)
			}
		})
	}
}

func TestPhalaVectorValidation(t *testing.T) {
	data := `{"model":"` + phalaEmbeddingModel + `","data":[{"index":0,"embedding":[` + strings.Repeat("0.1,", 4095) + `0.1]}],"usage":{"prompt_tokens":2,"total_tokens":2,"completion_tokens":0}}`
	v, err := decodePhalaVectors([]byte(data), 1)
	if err != nil || len(v.Data) != 1 || v.Usage.PromptTokens != 2 {
		t.Fatal("valid result rejected")
	}
	for _, bad := range [][2]string{
		{"0.1,", ""}, {"0.1,", "null,"}, {`"index":0`, `"index":1`}, {phalaEmbeddingModel, "other"},
		{`"total_tokens":2`, `"total_tokens":3`}, {`"completion_tokens":0`, `"completion_tokens":1`},
	} {
		if _, err = decodePhalaVectors([]byte(strings.Replace(data, bad[0], bad[1], 1)), 1); err == nil {
			t.Fatal("malformed vector or usage accepted")
		}
	}
}

func phalaSynthetic() (*qtypes.EmbeddingRequest, InvokeOptions) {
	fallback := false
	req := &qtypes.EmbeddingRequest{Model: phalaEmbeddingID, Input: "synthetic embedding verification", Provider: &qtypes.ProviderRouting{
		Only: qtypes.StringList{"phala"}, MinPrivacy: "confidential", AllowFallbacks: &fallback,
	}}
	return req, InvokeOptions{Provider: "phala", Model: req.Model, UpstreamModel: phalaEmbeddingModel, UsageType: "Credits", EndpointID: req.Model + "@phala/prepaid"}
}

func TestPhalaManagedEmbeddingOnly(t *testing.T) {
	m := &multiClient{phala: newOpenAICompatible("phala", "placeholder")}
	req, o := phalaSynthetic()
	ctx := trustedrouter.WithConfidentialOnly(t.Context())
	if _, ok := trustedrouter.ConfidentialAuctionRoute(o.Provider, o.Model); ok {
		t.Fatal("embedding offered for chat auction")
	}
	if !trustedrouter.PrivateDispatchAllowed(ctx, o.Provider, o.Model, o.UpstreamModel, o.UsageType, false) {
		t.Fatal("missing route")
	}
	if _, err := m.phala.InvokeEmbedding(ctx, req, o); err == nil {
		t.Fatal("ordinary client allowed")
	}
	for _, change := range []func(*qtypes.EmbeddingRequest, *InvokeOptions){
		func(_ *qtypes.EmbeddingRequest, o *InvokeOptions) { o.UsageType = "BYOK"; o.ProviderAPIKey = "other" },
		func(_ *qtypes.EmbeddingRequest, o *InvokeOptions) { o.EndpointID = "other" },
		func(_ *qtypes.EmbeddingRequest, o *InvokeOptions) { o.UpstreamModel = "other" },
		func(r *qtypes.EmbeddingRequest, _ *InvokeOptions) { r.EncodingFormat = "base64" },
		func(r *qtypes.EmbeddingRequest, _ *InvokeOptions) { r.Provider.MinPrivacy = "trusted" },
	} {
		req, o := phalaSynthetic()
		change(req, &o)
		if _, err := m.InvokeEmbedding(t.Context(), req, o); err == nil {
			t.Fatal("unexpected dispatch")
		}
	}
}

// All requests are sent under one binding. The end of one of them, by the check
// on its context or by the context, says nothing about the provider, so the
// others go on with the binding. A failure of the provider ends it.
func TestPhalaBindingOutlivesOneRequest(t *testing.T) {
	m := &multiClient{phala: newOpenAICompatible("phala", "fixture")}
	oldDial := providerTLSDial
	t.Cleanup(func() { providerTLSDial = oldDial })
	for _, tc := range []struct {
		name  string
		check func(cancel func()) error
		dials int
		keeps bool
	}{
		{name: "refused", check: func(func()) error { return errors.New("the claim has ended") }, keeps: true},
		{name: "canceled", check: func(cancel func()) error { cancel(); return nil }, keeps: true},
		{name: "the provider fails", check: func(func()) error { return nil }, dials: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dials := 0
			providerTLSDial = func(context.Context, string, string) (net.Conn, error) {
				dials++
				return nil, errors.New("connection refused")
			}
			set := func(p phalaBinding) phalaBinding {
				phalaSessions.mu.Lock()
				defer phalaSessions.mu.Unlock()
				return phalaSessions.replaceLocked(p)
			}
			end := time.Now().Add(time.Minute)
			binding := set(phalaBinding{phalaProof: phalaProof{Session: "session", NotAfter: end.Unix()}, expires: end, clock: newPhalaClock()})
			t.Cleanup(func() { set(phalaBinding{}) })

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req, o := phalaSynthetic()
			res, err := m.invokePhalaEmbedding(sendcheck.With(ctx, func() error { return tc.check(cancel) }), req, o)
			if res != nil || !errors.Is(err, phalaTransport) || dials != tc.dials {
				t.Fatalf("control: %v, %v after %d connections, want a request that did not get through after %d", res, err, dials, tc.dials)
			}
			if got := phalaSessions.valid(binding); got != tc.keeps {
				t.Fatalf("the binding is still good for the others: %v, want %v", got, tc.keeps)
			}
		})
	}
}

// Opt-in local canary. The production executable never accepts a helper path.
func TestPhalaLiveEmbedding(t *testing.T) {
	verifier := os.Getenv("TR_PHALA_VERIFY_BINARY")
	if verifier == "" {
		t.Skip("requires public verifier and managed credential")
	}
	key := os.Getenv("PHALA_API_KEY")
	if key == "" {
		t.Fatal("credential not provided")
	}
	old := phalaSessions.verify
	phalaSessions.verify = func(ctx context.Context, data []byte) ([]byte, error) {
		cmd := exec.CommandContext(ctx, verifier)
		cmd.Env = []string{}
		cmd.Stdin = bytes.NewReader(data)
		return cmd.Output()
	}
	defer func() { phalaSessions.verify = old }()
	m := &multiClient{phala: newOpenAICompatible("phala", key)}
	req, o := phalaSynthetic()
	v, err := m.InvokeEmbedding(t.Context(), req, o)
	if err != nil || v.Model != req.Model || len(v.Data) != 1 || v.Usage.PromptTokens <= 0 {
		t.Fatal("verified embedding unavailable")
	}
	t.Logf("signed exchange, dimensions=4096, prompt tokens=%d", v.Usage.PromptTokens)
}

// singleflight panics again in a goroutine of its own, which nobody could recover.
func TestAPhalaVerifierThatPanicsIsAProofThatFailed(t *testing.T) {
	session, verified := strings.Repeat("a", 64), false
	cache := phalaCache{
		call: func(_ context.Context, path, _ string, _ []byte, _ int64) ([]byte, string, error) {
			if strings.HasPrefix(path, "/aci/sessions?") {
				return []byte(`{"sessions":[{"session_id":"` + session + `"}]}`), "", nil
			}
			return []byte(`{}`), "", nil
		},
		verify: func(context.Context, []byte) ([]byte, error) { verified = true; panic("private-content") },
	}
	_, err := cache.get(t.Context())
	var fault *panicguard.Report
	if !verified || !errors.As(err, &fault) || strings.Contains(err.Error(), "private-content") {
		t.Fatalf("verified=%t err=%v", verified, err)
	}
}
