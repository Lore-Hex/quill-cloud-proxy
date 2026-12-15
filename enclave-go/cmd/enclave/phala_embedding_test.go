//go:build llm_multi && cloud_gcp && !cloud_aws && !cloud_azure

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/llm"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const phalaEmbeddingCandidates = `[{"model":"qwen/qwen3-embedding-8b-phala","provider":"phala","endpoint_id":"qwen/qwen3-embedding-8b-phala@phala/prepaid","upstream_model":"qwen/qwen3-embedding-8b","usage_type":"Credits"}]`

func TestPhalaEmbeddingDispatchFailure(t *testing.T) {
	plane := &faultyControlPlane{nativeCandidates: phalaEmbeddingCandidates}
	var out bytes.Buffer
	// No managed credential: stop before network I/O, return a stable diagnostic.
	stderr := captureStderr(t, func() {
		serveEmbeddings(context.Background(), &out, llm.New(&types.BootstrapData{}),
			[]byte(`{"model":"qwen/qwen3-embedding-8b-phala","provider":{"only":["phala"],"allow_fallbacks":false,"usage":"credits"},"input":"PRIVATE-STATE"}`),
			plane.serve(t), true, "test-key", nil, "idem-embed", requestAttributionHeaders{}, "log-embed")
	})
	resp := strings.ToLower(out.String())
	if !strings.HasPrefix(resp, "http/1.1 502 ") || !strings.Contains(resp, "x-trustedrouter-verification-stage: dispatch\r\n") ||
		!strings.Contains(resp, "x-should-retry: false\r\n") || !strings.Contains(resp, `"code":"upstream_error"`) ||
		plane.log.refund != 1 || len(plane.log.settle) != 0 || len(plane.log.authorize) != 1 {
		t.Fatalf("unexpected failure %q, refunds %d", resp, plane.log.refund)
	}
	if strings.Contains(stderr+out.String(), "PRIVATE-STATE") {
		t.Fatal("input exposed")
	}
}

type usageEmbeddingLLM struct {
	fakeStreamingLLM
	result types.EmbeddingResponse
}

func (m *usageEmbeddingLLM) InvokeEmbedding(context.Context, *types.EmbeddingRequest, ...llm.InvokeOptions) (*types.EmbeddingResponse, error) {
	return &m.result, nil
}

func TestEmbeddingVerifiedUsageSettlement(t *testing.T) {
	for _, tc := range []struct {
		label     string
		verified  bool
		count     int
		estimated bool
	}{
		{"signed", true, 42, false},
		{"unsigned", false, 42, true},
		{"estimated", true, 0, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			plane := &faultyControlPlane{nativeCandidates: phalaEmbeddingCandidates}
			var out bytes.Buffer
			m := &usageEmbeddingLLM{}
			if err := json.Unmarshal([]byte(`{"UsageVerified":true,"usage_verified":true}`), &m.result); err != nil || m.result.UsageVerified {
				t.Fatal("wire cannot assert a verified usage")
			}
			m.result.UsageVerified = tc.verified
			m.result.Usage.PromptTokens = tc.count
			m.result.Usage.TotalTokens = tc.count
			serveEmbeddings(context.Background(), &out, m, []byte(`{"model":"qwen/qwen3-embedding-8b-phala","input":"PRIVATE-STATE"}`),
				plane.serve(t), true, "test-key", nil, "idem-embed", requestAttributionHeaders{}, "log-embed")
			if !strings.HasPrefix(out.String(), "HTTP/1.1 200 ") || plane.log.refund != 0 || len(plane.log.settle) != 1 ||
				strings.Contains(out.String(), "UsageVerified") || strings.Contains(out.String(), "usage_verified") {
				t.Fatal("wrong response or settlement")
			}
			usage := plane.log.settle[0]
			if usage["usage_estimated"] != tc.estimated || usage["actual_output_tokens"] != float64(0) ||
				(tc.count > 0 && usage["actual_input_tokens"] != float64(tc.count)) {
				t.Fatal("unexpected usage metadata")
			}
		})
	}
}
