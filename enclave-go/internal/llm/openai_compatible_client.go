package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/orderedkey"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/upstreamtrace"
)

type openAICompatibleClient struct {
	standbyKey string
	provider   string
	baseURL    string
	apiKey     string
	httpc      *http.Client
	// httpcGetter, when non-nil, is consulted instead of the static httpc
	// field on every InvokeStreaming call. Used by the tinfoil path so the
	// per-request client comes from the attested-and-pinned cache and
	// gets rebuilt automatically after cert rotation. nil for every
	// other provider (which use the static pooled httpc).
	httpcGetter func() (*http.Client, error)
}

func newOpenAICompatible(provider string, apiKey string) *openAICompatibleClient {
	provider = normalizeDirectProvider(provider)
	return newOpenAICompatibleAt(provider, directBaseURL(provider), apiKey)
}

func newOpenAICompatibleAt(provider string, baseURL string, apiKey string) *openAICompatibleClient {
	provider = normalizeDirectProvider(provider)
	httpc := defaultHTTPClient()
	if provider == "confidential-ai" {
		httpc = newConfAIClient()
	}
	if provider == "hixtube" {
		// Keep the cloud's TLS/egress transport. Full-output requests can take
		// longer than ten minutes, but a stalled stream must still fail promptly.
		httpc.Timeout = hixtubeCompletionTimeout
		httpc.Transport = &progressDeadlineTransport{base: httpc.Transport, timeout: hixtubeProgressTimeout}
	}
	return &openAICompatibleClient{
		provider: provider,
		baseURL:  strings.TrimRight(baseURL, "/"),
		apiKey:   strings.TrimSpace(apiKey),
		httpc:    httpc,
	}
}

// newTinfoilAttested mirrors newOpenAICompatible but routes every request
// through the attested, TLS-pinned transport built in tinfoil_attest.go.
// On TLS-pin or attestation-verify failure the request hard-fails — there
// is no fall-through to a plain HTTP client, because that would silently
// defeat the confidential-compute guarantee tinfoil's whole product
// promises.
func newTinfoilAttested(apiKey string) *openAICompatibleClient {
	return &openAICompatibleClient{
		provider:    "tinfoil",
		baseURL:     directBaseURL("tinfoil"),
		apiKey:      strings.TrimSpace(apiKey),
		httpc:       nil, // resolved lazily via tinfoilAttestedHTTPClient
		httpcGetter: tinfoilHTTPClientGetter,
	}
}

func tinfoilHTTPClientGetter() (*http.Client, error) {
	return tinfoilAttestedHTTPClient(defaultStreamingHTTPTimeout)
}

// resolveHTTPClient returns the client for ctx's invocation. A lazily built
// client (Tinfoil's attested one) is built on a context of its own and may
// fetch the provider's attestation while it is built, so a failure to build
// it marks ctx as having reached the provider: it is the provider's failure,
// not a refusal of the gateway's own.
func (c *openAICompatibleClient) resolveHTTPClient(ctx context.Context) (*http.Client, error) {
	if c.provider == "maple" {
		return nil, fmt.Errorf("llm/maple: ordinary HTTP transport is forbidden")
	}
	if c.httpcGetter != nil {
		httpc, err := c.httpcGetter()
		if err != nil {
			upstreamtrace.MarkAsked(ctx)
		}
		return httpc, err
	}
	return c.httpc, nil
}

func (c *openAICompatibleClient) managedKey(option InvokeOptions) (string, error) {
	if c.provider != "minimax" {
		return c.apiKey, nil
	}
	if strings.EqualFold(option.UsageType, "BYOK") ||
		(option.Provider != "" && normalizeDirectProvider(option.Provider) != c.provider) {
		return "", orderedkey.ErrUnavailable
	}
	return orderedkey.Select(c.provider, c.apiKey, c.standbyKey, option.ManagedKeyGeneration)
}

var friendliTeamID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// Older installations use a bare token and the account default. Never fall
// back to that default if a team-scoped secret is malformed.
func friendliCredentials(raw string) (string, string, error) {
	if !strings.HasPrefix(raw, "{") {
		return raw, "", nil
	}
	var cfg struct {
		Key  string `json:"api_key"`
		Team string `json:"team_id"`
	}
	if json.Unmarshal([]byte(raw), &cfg) != nil || !friendliTeamID.MatchString(cfg.Team) ||
		cfg.Key == "" || strings.ContainsAny(cfg.Key, " \t\r\n") {
		return "", "", fmt.Errorf("llm/friendli: invalid billing configuration")
	}
	return cfg.Key, cfg.Team, nil
}

func (c *openAICompatibleClient) InvokeStreaming(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	body *qtypes.AnthropicMessagesRequest,
	out io.Writer,
	options ...InvokeOptions,
) error {
	if c.provider == "maple" {
		return invokeMaple(ctx, c.apiKey, req, body, out, firstOptions(options))
	}
	if c.provider == "privatemode" {
		return c.invokePrivatemode(ctx, req, body, out, firstOptions(options))
	}
	if c.provider == "scaledown" {
		return c.invokeScaleDown(ctx, req, out, firstOptions(options))
	}
	option := firstOptions(options)
	if c.provider == "confidential-ai" {
		if req == nil || c.baseURL != confAIBase || !confAIRoute(option, body) {
			return errConfAI
		}
	}
	if c.provider == "cloudflare-workers-ai" && (option.UpstreamModel == clairicUpstream ||
		option.UpstreamModel == clairicFlashUpstream || option.Model == clairicFlashModel ||
		(req != nil && (req.Model == clairicFlashModel || (option.UpstreamModel == "" && req.Model == clairicModel)))) {
		return c.invokeClairic(ctx, req, out, option)
	}
	if handled, err := invokeBYOKStreaming(ctx, req, body, out, firstOptions(options)); handled {
		return err
	}
	provider := c.provider
	if option.Provider != "" {
		provider = normalizeDirectProvider(option.Provider)
	}
	// This client sends to its configured base URL. A provider override
	// alone must never send OpenAI's pseudonym to a compatible backend.
	var safetyIdentifier string
	if c.provider == "openai" && provider == "openai" {
		safetyIdentifier = option.OpenAISafetyIdentifier
	}
	httpc, err := c.resolveHTTPClient(ctx)
	if err != nil {
		return fmt.Errorf("llm/%s: http client unavailable: %w", c.provider, err)
	}
	key, err := c.managedKey(option)
	if err != nil {
		return err
	}
	var team string
	if c.provider == "friendli" {
		if provider != c.provider || strings.EqualFold(option.UsageType, "BYOK") {
			return fmt.Errorf("llm/friendli: invalid billing route")
		}
		key, team, err = friendliCredentials(key)
		if err != nil {
			return err
		}
		if team != "" {
			scoped := *httpc
			scoped.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			httpc = &scoped
		}
	}
	return invokeOpenAICompatibleStreamingWithClientOptions(
		ctx,
		httpc,
		provider,
		c.baseURL,
		key,
		req,
		body,
		out,
		option.UpstreamModel,
		openAICompatibleInvocationOptions{
			friendliTeam:           team,
			providerCacheScope:     option.ProviderCacheScope,
			openAISafetyIdentifier: safetyIdentifier,
			callerSafety:           safetyIdentifier != "" && option.OpenAICallerSafety,
			waferZDRRequired:       option.WaferZDRRequired,
		},
	)
}
