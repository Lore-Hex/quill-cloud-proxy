//go:build llm_multi

package llm

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// Phala direct chat routes are not verified by this gateway, so none is a
// Confidential route and a Confidential request never reaches one.
func TestPhalaDirectRoutesAreNotConfidential(t *testing.T) {
	m := &multiClient{phala: newOpenAICompatible("phala", "placeholder")}
	for model, native := range phalaDirectRoutes {
		if _, ok := trustedrouter.ConfidentialAuctionRoute("phala", model); ok {
			t.Errorf("%s is a Confidential route", model)
		}
		ctx := trustedrouter.WithConfidentialOnly(t.Context())
		if trustedrouter.PrivateDispatchAllowed(ctx, "phala", model, native, "Credits", false) {
			t.Errorf("%s: Confidential dispatch allowed", model)
		}
		err := m.InvokeStreaming(ctx, &qtypes.OpenAIChatRequest{Model: model}, nil, new(bytes.Buffer),
			InvokeOptions{Provider: "phala", Model: model, UpstreamModel: native, UsageType: "Credits", EndpointID: model + "@phala/prepaid"})
		if err == nil || (err.Error() != "llm: private dispatch not approved" && !errors.Is(err, errPhalaACI)) {
			t.Errorf("%s: Confidential request not refused by the Confidential guard: %v", model, err)
		}
	}
}
