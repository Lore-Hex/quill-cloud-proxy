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

func TestLiveManagedDecisions(t *testing.T) {
	var models []string
	boot := &qtypes.BootstrapData{}
	if os.Getenv("TR_LIVE_DREX_DECIDE") == "1" {
		models = append(models, drexTestModels...)
	}
	if os.Getenv("TR_LIVE_NEMOTRON_DECIDE") == "1" {
		models = append(models, "nvidia/nemotron-3.5-decision-8b")
	}
	if len(models) > 0 {
		boot.DeepInfraAPIKey = os.Getenv("DEEPINFRA_API_KEY")
	}
	if os.Getenv("TR_LIVE_SOLAR_DECIDE") == "1" {
		models = append(models, "upstage/solar-decide", "upstage/solar-decide-flash")
		boot.ProviderAPIKeys = map[string]string{"upstage": os.Getenv("UPSTAGE_API_KEY")}
	}
	if os.Getenv("TR_LIVE_KEV_DECIDE") == "1" {
		models = append(models, "jaredpalmer/kev-4b")
		boot.SiliconFlowAPIKey = os.Getenv("SILICONFLOW_API_KEY")
	}
	if len(models) == 0 {
		t.Skip("paid decision probes require explicit provider opt-in")
	}
	m := New(boot).(DecideClient)
	for _, model := range models {
		t.Run(model, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			req := basetenDecideRequest()
			req.Model = model
			host, native := decide.ManagedDecision(model)
			got, err := m.InvokeDecide(ctx, req, InvokeOptions{Provider: host, Model: model, UpstreamModel: native, UsageType: "Credits"})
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
