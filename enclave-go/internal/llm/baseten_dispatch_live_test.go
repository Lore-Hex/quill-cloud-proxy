//go:build llm_multi && live_provider_wave

package llm

import (
	"os"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestLiveBootstrapBasetenDecisions(t *testing.T) {
	key := os.Getenv("BASETEN_API_KEY")
	if key == "" || os.Getenv("TR_LIVE_BASETEN_DECIDE") != "1" {
		t.Skip("paid Baseten dispatch smoke is opt-in")
	}
	m := New(&qtypes.BootstrapData{BasetenAPIKey: key}).(DecideClient)
	for _, model := range []string{"decision-models/baseten-bison-latest", "decision-models/baseten-groundhog-latest", "decision-models/baseten-joey-2b-latest"} {
		t.Run(model, func(t *testing.T) {
			req := basetenDecideRequest()
			req.Model = model
			req.Questions = map[string]decide.Question{"color": req.Questions["color"]}
			answer, err := m.InvokeDecide(t.Context(), req, InvokeOptions{Provider: basetenProvider, Model: model, UpstreamModel: model, UsageType: "Credits"})
			if err != nil {
				t.Fatalf("decision: %s", DecideErrorClass(err))
			}
			specs, err := decide.Parse(req.Questions)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = decide.Verify(specs, answer.Answers); err != nil {
				t.Fatalf("verification: %s", decide.ViolationKind(err))
			}
			if answer.InputTokens <= 0 || answer.Answers["color"].Choice == nil || *answer.Answers["color"].Choice != "red" {
				t.Fatal("incorrect decision or missing usage")
			}
		})
	}
}
