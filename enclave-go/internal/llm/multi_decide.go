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
	if req == nil {
		return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
	}
	if host, _ := decide.ManagedDecision(req.Model); host != "" || managedDecisionBase(provider) != "" {
		client := m.direct[host]
		switch host {
		case "near-ai":
			client = m.nearDecision
		case "fireworks":
			client = m.fireworks
		case "cloudflare-workers-ai":
			client = m.cloudflareWorkersAI
		case "deepinfra":
			client = m.deepinfra
		case "siliconflow":
			client = m.siliconflow
		}
		if host == "" || host != provider || client == nil {
			return nil, &DecideError{Provider: provider, Class: DecideErrConfig}
		}
		return client.InvokeDecide(ctx, req, options...)
	}
	if req != nil && req.Model == googleDecisionModel {
		if provider != googleDecisionHost || m.googleAIStudio == nil {
			return nil, &DecideError{Provider: googleDecisionHost, Class: DecideErrConfig}
		}
		return m.googleAIStudio.InvokeDecide(ctx, req, options...)
	}
	if provider == "tinfoil" || decide.IsTinfoilModel(req.Model) {
		if provider != "tinfoil" || m.tinfoil == nil {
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
