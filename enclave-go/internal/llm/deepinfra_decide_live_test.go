//go:build llm_multi && live_provider_wave

package llm

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

func TestLiveDrexDispatch(t *testing.T) {
	key := os.Getenv("DEEPINFRA_API_KEY")
	if key == "" || os.Getenv("TR_LIVE_DREX_DECIDE") != "1" {
		t.Skip("paid DeepInfra decision smoke is opt-in")
	}
	m := New(&qtypes.BootstrapData{DeepInfraAPIKey: key}).(DecideClient)
	for _, model := range drexTestModels {
		t.Run(model, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			req := basetenDecideRequest()
			req.Model = model
			got, err := m.InvokeDecide(ctx, req, InvokeOptions{Provider: "deepinfra", Model: model, UpstreamModel: model, UsageType: "Credits"})
			if err != nil {
				t.Fatal(DecideErrorClass(err))
			}
			specs, err := decide.Parse(req.Questions)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = decide.Verify(specs, got.Answers); err != nil {
				t.Fatal(decide.ViolationKind(err))
			}
			color := got.Answers["color"].Choice
			if color == nil || *color != "red" || got.InputTokens <= 0 {
				t.Fatal("unexpected answer or missing usage")
			}
			t.Logf("verified boolean/choice/score; input=%d output=%d", got.InputTokens, got.OutputTokens)
		})
	}
}
