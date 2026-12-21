package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestUpstreamStapleWire(t *testing.T) {
	enableReceiptEmissionForTest(t)
	for _, tc := range []struct {
		name, provider, policy               string
		opt, hidden, expired, fallback, want bool
	}{
		{"tinfoil_v2_retired", "tinfoil", "tinfoil-snp-dual-source-v1", true, false, false, false, false},
		{"tinfoil_v3", "tinfoil", "tinfoil-v3-dual-source-v1", true, false, false, false, true},
		{"chutes", "chutes", "chutes-tdx-nvidia-e2e-v1", true, false, false, false, true},
		{"ordinary_receipt", "chutes", "chutes-tdx-nvidia-e2e-v1", false, false, false, false, false},
		{"hidden_v3", "tinfoil", "tinfoil-v3-dual-source-v1", true, true, false, false, false},
		{"expired", "chutes", "chutes-tdx-nvidia-e2e-v1", true, false, true, false, false},
		{"expired_tinfoil_v3", "tinfoil", "tinfoil-v3-dual-source-v1", true, false, true, false, false},
		{"wrong_provider_v3", "openai", "tinfoil-v3-dual-source-v1", true, false, false, false, false},
		{"fallback", "chutes", "chutes-tdx-nvidia-e2e-v1", true, false, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := llm.WithUpstreamVerification(context.Background(), "", time.Time{}, time.Time{})
			if tc.opt {
				ctx = llm.WithStapleRequest(ctx)
			}
			now := time.Now().Add(-time.Second)
			end := now.Add(time.Minute)
			if tc.expired {
				end = now
			}
			const doc = `{"fixture":"public report"}`
			llm.RecordProviderProof(ctx, tc.policy, now.Add(-time.Minute), end, doc)
			if tc.fallback {
				ctx = llm.WithUpstreamVerification(ctx, "", time.Time{}, time.Time{})
			}
			req := &types.OpenAIChatRequest{Model: "fixture", InferenceReceipt: types.InferenceReceiptRequest{Requested: true, UpstreamStaple: tc.opt}}
			tracker := newSelectedRouteTracker()
			tracker.Select(llm.InvokeOptions{Model: "fixture", Provider: tc.provider})
			auth := &trustedrouter.Authorization{Model: "fixture", Provider: tc.provider, HidePublicMetadata: tc.hidden}
			check := func(encoded, claim string, tier string) {
				t.Helper()
				if (tc.expired || tc.policy == "tinfoil-snp-dual-source-v1") && tier != "tls-webpki" {
					t.Fatalf("unexpected tier %q for expired or retired policy", tier)
				}
				if !tc.want {
					if encoded != "" || claim != "" {
						t.Fatal("unexpected disclosure")
					}
					return
				}
				b, e := receiptBase64.DecodeString(encoded)
				if e != nil || string(b) != doc {
					t.Fatal("missing original report")
				}
				assertReceiptHash(t, claim, b)
			}
			var w bytes.Buffer
			writeJSONResponseWithReceipt(ctx, &w, []byte(`{"id":"completion"}`), req, "chat.completions", "id", "", "fixture", tracker, auth)
			response, body := readRawHTTPResponse(t, w.Bytes())
			claims := decodeReceiptClaims(t, []byte(response.Header.Get("X-Inference-Receipt")))
			var wire struct {
				Staple  string          `json:"upstream_attestation"`
				Receipt json.RawMessage `json:"inference_receipt"`
			}
			if err := json.Unmarshal(body, &wire); err != nil {
				t.Fatal(err)
			}
			check(wire.Staple, claims.Upstream.EvidenceSHA256, claims.Upstream.Tier)
			assertReceiptHash(t, claims.Response.Hash, body)
			if strings.Contains(response.Header.Get("X-Inference-Receipt"), receiptBase64.EncodeToString([]byte(doc))) {
				t.Fatal("large report in header")
			}
			w.Reset()
			state, _ := receiptState(req)
			if err := writeStreamingReceiptEvent(ctx, &w, state, req, "chat.completions", "id", "fixture", "fixture", tracker, auth, sha256.Sum256(nil), "sse-data-v1", 0, time.Now().Unix()); err != nil {
				t.Fatal(err)
			}
			wire.Staple = ""
			if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(w.String(), "data: "))), &wire); err != nil {
				t.Fatal(err)
			}
			claims = decodeReceiptClaims(t, wire.Receipt)
			check(wire.Staple, claims.Upstream.EvidenceSHA256, claims.Upstream.Tier)
		})
	}
}
