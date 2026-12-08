//go:build llm_anthropic || llm_multi

// Direct Anthropic provider — hand-rolled minimal client.
//
// Why direct Anthropic (vs Bedrock / Vertex / OpenRouter)?
//
//   - **No third-party hops.** Bytes flow enclave → api.anthropic.com,
//     TLS terminated at both ends. No OpenRouter middlebox, no Vertex
//     wrapping, no Bedrock proxying. The only extra trust party is
//     Anthropic themselves — same as Bedrock or Vertex transitively.
//   - **Lowest latency.** One HTTP hop instead of two. Saves the
//     OpenRouter→Vertex bounce (~150ms) we observed.
//   - **No region quota dance.** Anthropic's API is globally available
//     from day one; no need for Vertex Anthropic quota approval per
//     project.
//
// Trust caveats (also documented on the trust page):
//
//   - Anthropic sees prompt bytes in plaintext (their TLS endpoint
//     decrypts them). This is true for Bedrock and Vertex too —
//     "the model provider sees the prompt" is intrinsic.
//   - The Anthropic API key is released to the enclave through the
//     same KMS-attested bootstrap channel as the OpenRouter key on
//     other builds.
//
// Wire layout:
//
//	The enclave egresses directly. POST https://api.anthropic.com/v1/messages
//	with Anthropic Messages JSON, header `x-api-key`, header
//	`anthropic-version: 2023-06-01`. Response is native Anthropic SSE
//	bytes which the existing adapter package downstream parses without
//	changes.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/streamhttp"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamerror"
)

const (
	anthropicURL           = "https://api.anthropic.com/v1/messages"
	anthropicVersionHeader = "2023-06-01" // stable; bump only when Anthropic deprecates this version
)

// modelIDMap turns the Quill-public model name into Anthropic's official
// model id. Anthropic's id scheme uses dashes everywhere ("claude-opus-4-7",
// not "claude-opus-4.7"); the catalog ids in trusted-router use dots for
// human-readable versioning. We translate at the boundary.
//
// Update this list when Anthropic releases or deprecates models. Sending
// an unknown id to api.anthropic.com returns a 404 with a "Did you mean..."
// hint that you can paste in here.
var modelIDMap = map[string]string{
	"anthropic/claude-sonnet-5":   "claude-sonnet-5",
	"anthropic/claude-opus-4.7":   "claude-opus-4-7",
	"anthropic/claude-sonnet-4.6": "claude-sonnet-4-6",
	"anthropic/claude-haiku-4.5":  "claude-haiku-4-5",
	"anthropic/claude-3-5-sonnet": "claude-3-5-sonnet-20241022",
	// Original Claude 4.0 GA models: Anthropic serves these ONLY under the
	// dated snapshot id (the undated "claude-opus-4"/"claude-sonnet-4" 404).
	// 4.5-4.8 use undated ids and resolve via the dot->dash fallback; the
	// 4.0s need this explicit map. Verified vs api.anthropic.com/v1/models
	// 2026-06-04.
	"anthropic/claude-opus-4":   "claude-opus-4-20250514",
	"anthropic/claude-sonnet-4": "claude-sonnet-4-20250514",
	"claude-opus-4-7":           "claude-opus-4-7",
	"claude-sonnet-5":           "claude-sonnet-5",
	"claude-sonnet-4-6":         "claude-sonnet-4-6",
	"claude-haiku-4-5":          "claude-haiku-4-5",
}

type anthropicClient struct {
	provider               string
	url                    string
	apiKey                 string
	httpc                  *http.Client
	useAuthorizedModelName bool
	// wireModel, when set, is the name sent as "model" (an Azure BYOK
	// deployment); the request is still built for the authorized model.
	wireModel string
}

// newAnthropic constructs the Anthropic-direct client. Used as THE Client
// in single-backend builds (see register_anthropic.go) and as ONE OF the
// available clients in multi-backend builds (see multi.go).
func newAnthropic(boot *qtypes.BootstrapData) *anthropicClient {
	return newAnthropicAt("anthropic", anthropicURL, boot.AnthropicAPIKey, false)
}

// newAnthropicAt constructs a native Messages client for an explicitly pinned
// endpoint. Azure Foundry exposes Anthropic deployments on this wire protocol,
// but the deployment name on the signed authorization is already the complete
// upstream model identifier and must not be remapped through Anthropic's
// direct-model aliases.
func newAnthropicAt(provider, url, apiKey string, useAuthorizedModelName bool) *anthropicClient {
	// Route through defaultHTTPClient() so the cloud_aws build picks
	// up the vsock-tunneled transport (api.anthropic.com → vsock-proxy
	// 8003 → upstream). Direct pooledHTTPClient() would use net.Dialer
	// and fail in Nitro with "lookup api.anthropic.com on [::1]:53".
	// Override Timeout to match the streaming default this client used
	// to set inline.
	httpc := defaultHTTPClient()
	httpc.Timeout = defaultStreamingHTTPTimeout
	return &anthropicClient{
		provider:               normalizeDirectProvider(provider),
		url:                    strings.TrimSpace(url),
		apiKey:                 strings.TrimSpace(apiKey),
		httpc:                  httpc,
		useAuthorizedModelName: useAuthorizedModelName,
	}
}

func (c *anthropicClient) CanDispatchPrepaid(provider string) bool {
	return c != nil && c.apiKey != "" && normalizeDirectProvider(provider) == c.provider
}

func (c *anthropicClient) InvokeStreaming(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	body *qtypes.AnthropicMessagesRequest,
	out io.Writer,
	options ...InvokeOptions,
) error {
	if err := rejectFixedProviderPrivate(ctx, req, c.provider, firstOptions(options)); err != nil {
		return err
	}
	if handled, err := invokeBYOKStreaming(ctx, req, body, out, firstOptions(options)); handled {
		return err
	}
	if c.apiKey == "" {
		return fmt.Errorf("llm/%s: no api key", c.provider)
	}
	model := directModelID(c.provider, req.Model, firstOptions(options).UpstreamModel)
	if !c.useAuthorizedModelName {
		if mapped := mapModelID(model); mapped != "" {
			model = mapped
		}
	}
	if model == "" {
		return fmt.Errorf("llm/%s: unmapped model %q", c.provider, req.Model)
	}
	messages, err := anthropicUpstreamMessages(ctx, body)
	if err != nil {
		return err
	}

	// Build the Anthropic Messages API body. Same shape as `body` but with
	// the resolved upstream model id and `stream: true`.
	// Credits and BYOK share one explicit provider projection so router-only
	// metadata cannot diverge across the two Anthropic paths.
	reqBody := buildAnthropicWireRequest(model, messages, anthropicChatReasoningBody(model, req, body))
	if c.wireModel != "" {
		reqBody.Model = c.wireModel
	}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("llm/%s: marshal body: %w", c.provider, err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", c.url, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	httpReq.Header.Set("x-api-key", c.apiKey)
	httpReq.Header.Set("anthropic-version", anthropicVersionHeader)
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "text/event-stream")

	resp, err := streamhttp.Do(c.httpc, httpReq)
	if err != nil {
		return fmt.Errorf("llm/%s: invoke: %w", c.provider, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if readErr != nil {
			return fmt.Errorf("llm/%s: read error body: %w", c.provider, readErr)
		}
		return &upstreamHTTPError{status: resp.StatusCode, body: string(errBody)}
	}

	// Response is native Anthropic SSE bytes. Pump them through to the
	// adapter — no re-emission needed.
	upstreamerror.Open(out)
	return relayAnthropicStream(resp.Body, out)
}

func mapModelID(quillModel string) string {
	quillModel = strings.TrimSpace(quillModel)
	if mapped, ok := modelIDMap[quillModel]; ok {
		return mapped
	}
	if strings.HasPrefix(quillModel, "anthropic/") {
		return mapModelID(strings.TrimPrefix(quillModel, "anthropic/"))
	}
	// Fall through: maybe the caller already passed a raw Anthropic id like
	// "claude-3-5-sonnet-20241022". Normalize catalog-style dotted Claude
	// names at the boundary because Anthropic's API uses dash-separated
	// version ids.
	if strings.HasPrefix(quillModel, "claude-") {
		return strings.ReplaceAll(quillModel, ".", "-")
	}
	return ""
}
