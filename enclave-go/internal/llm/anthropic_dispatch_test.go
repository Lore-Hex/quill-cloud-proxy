//go:build llm_anthropic || llm_multi

package llm

import (
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestAnthropicClientCanDispatchPrepaid(t *testing.T) {
	configured := newAnthropic(&qtypes.BootstrapData{AnthropicAPIKey: "anth-key"})
	for _, p := range []string{"anthropic", " Anthropic "} {
		if !CanDispatchPrepaid(configured, p) {
			t.Errorf("configured CanDispatchPrepaid(%q) = false, want true", p)
		}
	}
	for _, other := range []string{"", "   ", "openai", "vertex", "google-vertex", "gemini", "amazon-bedrock", "future-provider"} {
		if CanDispatchPrepaid(configured, other) {
			t.Errorf("configured CanDispatchPrepaid(%q) = true, want false", other)
		}
	}

	unconfigured := newAnthropic(&qtypes.BootstrapData{})
	var nilClient *anthropicClient
	for _, client := range []*anthropicClient{unconfigured, nilClient} {
		for _, p := range []string{"anthropic", "openai", "vertex", "amazon-bedrock"} {
			if CanDispatchPrepaid(client, p) {
				t.Errorf("unconfigured/nil CanDispatchPrepaid(%q) = true, want false", p)
			}
		}
	}
}
