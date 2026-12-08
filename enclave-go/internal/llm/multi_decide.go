//go:build llm_multi

package llm

import (
	"context"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/decide"
)

// InvokeDecide dispatches a hosted decision request to the direct provider the
// control plane assigned. Regolo also accepts the authorized BYOK credential
// without requiring an operator-funded client.
// A provider with no client is one whose key this cloud was not given: a
// config failure, which the route answers by moving to the next host.
func (m *multiClient) InvokeDecide(ctx context.Context, req *DecideRequest, options ...InvokeOptions) (*DecideResponse, error) {
	option := firstOptions(options)
	provider := normalizeDirectProvider(option.Provider)
	if provider == "deepinfra" || (req != nil && decide.IsDrexModel(req.Model)) {
		if provider != "deepinfra" || m.deepinfra == nil || req == nil || !decide.IsDrexModel(req.Model) {
			return nil, &DecideError{Provider: "deepinfra", Class: DecideErrConfig}
		}
		return m.deepinfra.InvokeDecide(ctx, req, options...)
	}
	if req != nil && req.Model == googleDecisionModel {
		if provider != googleDecisionHost || m.googleAIStudio == nil {
			return nil, &DecideError{Provider: googleDecisionHost, Class: DecideErrConfig}
		}
		return m.googleAIStudio.InvokeDecide(ctx, req, options...)
	}
	if provider == "tinfoil" {
		if m.tinfoil == nil {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
		return m.tinfoil.InvokeDecide(ctx, req, options...)
	}
	if provider == "regolo" && (option.ProviderAPIKey != "" || strings.EqualFold(option.UsageType, "BYOK")) {
		return newOpenAICompatible(provider, "").InvokeDecide(ctx, req, options...)
	}
	if provider == "azure" {
		return m.azure.InvokeDecide(ctx, req, options...)
	}
	if provider == basetenProvider {
		if m.baseten == nil || req == nil || !isBasetenSystemOneModel(req.Model) ||
			(option.UpstreamModel != "" && option.UpstreamModel != req.Model) {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
		return m.baseten.InvokeDecide(ctx, req, options...)
	}
	if client := m.direct[provider]; client != nil {
		return client.InvokeDecide(ctx, req, options...)
	}
	return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
}
