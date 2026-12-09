//go:build llm_vertex || llm_multi

package llm

import (
	"testing"

	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestGCPClientCanDispatchPrepaid(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		t.Setenv("QUILL_GCP_PROJECT_ID", "test-gcp-project")
		configured := newVertex(&qtypes.BootstrapData{})
		for _, p := range []string{"google-vertex", " Google-Vertex ", "google_vertex", "google-vertex-ai", "vertex-ai"} {
			if !CanDispatchPrepaid(configured, p) {
				t.Errorf("configured CanDispatchPrepaid(%q) = false, want true", p)
			}
		}
		// The client sends everything to the Anthropic publisher under the
		// fixed name "google-vertex": the Gemini names and the bare "vertex"
		// are not that name.
		for _, other := range []string{"", "   ", "vertex", "gemini", "google", "openai", "anthropic", "amazon-bedrock", "google-ai-studio", "future-provider"} {
			if CanDispatchPrepaid(configured, other) {
				t.Errorf("configured CanDispatchPrepaid(%q) = true, want false", other)
			}
		}
	})

	t.Run("unconfigured", func(t *testing.T) {
		t.Setenv("QUILL_GCP_PROJECT_ID", "")
		unconfigured := newVertex(&qtypes.BootstrapData{})
		t.Setenv("QUILL_GCP_PROJECT_ID", "   ")
		blankProject := newVertex(&qtypes.BootstrapData{})
		var nilClient *gcpClient
		for _, client := range []*gcpClient{unconfigured, blankProject, nilClient} {
			for _, p := range []string{"vertex", "google-vertex", "gemini", "openai", "anthropic", "amazon-bedrock"} {
				if CanDispatchPrepaid(client, p) {
					t.Errorf("unconfigured/nil CanDispatchPrepaid(%q) = true, want false", p)
				}
			}
		}
	})
}
