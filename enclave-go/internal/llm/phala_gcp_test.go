//go:build llm_multi && cloud_gcp && !cloud_aws && !cloud_azure

package llm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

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
