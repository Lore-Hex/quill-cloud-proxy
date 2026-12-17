//go:build llm_multi

package llm

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const redDolphin = "stealth/red-dolphin"

// Translate only the already-authorized public tuple. The caller's options
// remain the identity used for provider pinning, settlement and receipts.
func (m *multiClient) invokeRedDolphin(ctx context.Context, req *qtypes.OpenAIChatRequest, body *qtypes.AnthropicMessagesRequest, out io.Writer, opt InvokeOptions) error {
	client := m.direct["onton"]
	if client == nil || req == nil || opt.Model != redDolphin || opt.UpstreamModel != redDolphin ||
		opt.EndpointID != redDolphin+"@stealth/prepaid" || opt.ProviderAPIKey != "" ||
		!strings.EqualFold(opt.UsageType, "Credits") || trustedrouter.ConfidentialOnly(ctx) || !allowsOpenPreview(req.Provider) {
		return errors.New("llm/stealth: open managed text route required")
	}
	opt.Provider = "onton"
	opt.Model, opt.UpstreamModel = ontonNative, ontonNative
	opt.EndpointID = ontonNative + "@onton/prepaid"
	err := client.InvokeStreaming(ctx, req, body, out, opt)
	if err == nil {
		return nil
	}
	// Never forward provider error text, request IDs or transport URLs.
	if status, ok := HTTPStatusFromError(err); ok {
		return &upstreamHTTPError{status: status, body: "Preview model request failed"}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("llm/stealth: preview model request failed")
}

func allowsOpenPreview(p *qtypes.ProviderRouting) bool {
	if p == nil {
		return true
	}
	if p.ZDR != nil && *p.ZDR {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(p.MinPrivacy)) {
	case "", "open", "standard", "any":
	default:
		return false
	}
	for _, name := range p.Ignore {
		switch normalizeDirectProvider(name) {
		case "onton", "stealth":
			return false
		}
	}
	return true
}
