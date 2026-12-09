//go:build llm_bedrock

package llm

import (
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestAWSClientCanDispatchPrepaid(t *testing.T) {
	configured := New(&qtypes.BootstrapData{
		Region:           "us-east-1",
		BedrockAccessKey: "ak",
		BedrockSecretKey: "sk",
	})
	for _, p := range []string{"amazon-bedrock", " Amazon-Bedrock ", "amazon_bedrock"} {
		if !CanDispatchPrepaid(configured, p) {
			t.Errorf("configured CanDispatchPrepaid(%q) = false, want true", p)
		}
	}
	for _, other := range []string{"", "   ", "openai", "anthropic", "vertex", "google-vertex", "gemini", "bedrock", "future-provider"} {
		if CanDispatchPrepaid(configured, other) {
			t.Errorf("configured CanDispatchPrepaid(%q) = true, want false", other)
		}
	}

	unconfigured := &awsClient{}
	var nilClient *awsClient
	for _, client := range []*awsClient{unconfigured, nilClient} {
		for _, p := range []string{"amazon-bedrock", "openai", "anthropic", "vertex"} {
			if CanDispatchPrepaid(client, p) {
				t.Errorf("unconfigured/nil CanDispatchPrepaid(%q) = true, want false", p)
			}
		}
	}
}
