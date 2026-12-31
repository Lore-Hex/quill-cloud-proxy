// Package types holds the on-the-wire JSON shapes used by the enclave.
// Kept minimal — every type expands the binary's auditable surface.
package types

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

// SyntheticStopReasonContentFilter is the Anthropic-valid stop_reason used
// internally for upstream safety/content-filter stops. OpenAI-facing adapters
// translate it back to finish_reason=content_filter.
const SyntheticStopReasonContentFilter = "refusal"

// DeviceConfig is one entry in the sealed device-key blob.
type DeviceConfig struct {
	KeyHash  string `json:"key_hash"`  // hex sha256 of the bearer
	Owner    string `json:"owner"`     // human-readable identifier
	DeviceID string `json:"device_id"` // opaque ID, used for usage counters
}

// AWSBootstrapEvidence is produced by the enclave after bootstrap succeeds.
// It contains no credentials and is never accepted from bootstrap JSON.
type AWSBootstrapEvidence struct {
	Policy        string `json:"policy"`
	Mode          string `json:"mode"`
	BundleVersion uint64 `json:"bundle_version,omitempty"`
}

// BootstrapData contains credentials and configuration loaded inside the enclave.
// On the strict AWS path, the parent transports a signed encrypted bundle;
// KMS releases its data key only to an accepted attested enclave. The legacy
// migration path instead exposes plaintext to the parent and is not a fallback
// permitted by the strict measured binary.
type BootstrapData struct {
	MiniMaxStandbyKey string                `json:"minimax_standby_key,omitempty"`
	FALStandbyKey     string                `json:"fal_standby_key,omitempty"`
	AWSBootstrap      *AWSBootstrapEvidence `json:"-"`
	Devices           []DeviceConfig        `json:"devices"`
	BedrockAccessKey  string                `json:"bedrock_access_key"`
	BedrockSecretKey  string                `json:"bedrock_secret_key"`
	BedrockSessionTok string                `json:"bedrock_session_token,omitempty"` // present if creds are short-lived
	Region            string                `json:"region"`
	BedrockVsockProxy string                `json:"bedrock_vsock_proxy"` // e.g. "3:8003"

	// OpenRouter credentials, when configured, use the same cloud-specific
	// secret-release boundary as the other provider credentials.
	OpenRouterAPIKey     string `json:"openrouter_api_key,omitempty"`
	OpenRouterVsockProxy string `json:"openrouter_vsock_proxy,omitempty"` // e.g. "3:8004"

	// TrustedRouter control-plane metadata API. The internal token is fetched
	// from Secret Manager inside the attested GCP workload, not injected as
	// plaintext VM metadata.
	TrustedRouterBaseURL       string `json:"trustedrouter_base_url,omitempty"`
	TrustedRouterInternalToken string `json:"trustedrouter_internal_token,omitempty"`
	// Spend-lease Stage A configuration is fetched from each cloud's native
	// secret path. Only GCP currently sets SpendLeaseShadow; Azure and AWS carry
	// the issuer config inertly until their attestation verifiers reach parity.
	// GCP fetch/parse failures are carried as dormant-feature diagnostics and
	// must never turn an additive shadow feature into a boot failure.
	// TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS: JSON {"kid":"issuer~base64url_key"}; empty disables negotiation.
	AsyncSettleTicketPublicKeys string          `json:"async_settle_ticket_public_keys,omitempty"`
	AsyncSettleNegotiate        bool            `json:"async_settle_negotiate,omitempty"`
	SpendLeaseShadow            bool            `json:"spend_lease_shadow,omitempty"`
	SpendLeaseLocalAdmission    bool            `json:"spend_lease_local_admission,omitempty"`
	SpendLeaseIssuerConfig      json.RawMessage `json:"spend_lease_issuer_config,omitempty"`
	SpendLeaseConfigError       string          `json:"spend_lease_config_error,omitempty"`
	SynthPanelPrompt            string          `json:"synth_panel_prompt,omitempty"`
	SynthSynthesisPrompt        string          `json:"synth_synthesis_prompt,omitempty"`
	SynthCodePanelPrompt        string          `json:"synth_code_panel_prompt,omitempty"`
	SynthCodeSynthesisPrompt    string          `json:"synth_code_synthesis_prompt,omitempty"`
	AdvisorWorkerPrompt         string          `json:"advisor_worker_prompt,omitempty"`
	AdvisorPrompt               string          `json:"advisor_prompt,omitempty"`
	ExaAPIKey                   string          `json:"exa_api_key,omitempty"`
	ContextDevAPIKey            string          `json:"context_dev_api_key,omitempty"`
	NimblewayAPIKey             string          `json:"nimbleway_api_key,omitempty"`

	// Anthropic direct (only populated for the llm_anthropic build target).
	// Same trust posture as the OpenRouter key — pulled from Secret Manager
	// inside the attested workload.
	AnthropicAPIKey string `json:"anthropic_api_key,omitempty"`

	// Additional OpenAI-compatible providers wired into the llm_multi build.
	// Each is independently optional — only the providers compiled in for
	// the running image read these. Same Secret-Manager-fetched-in-workload
	// trust posture as the rest of these credentials.
	OpenAIAPIKey      string `json:"openai_api_key,omitempty"`
	OpenAIVideoAPIKey string `json:"openai_video_api_key,omitempty"`
	GeminiAPIKey      string `json:"gemini_api_key,omitempty"`
	CerebrasAPIKey    string `json:"cerebras_api_key,omitempty"`
	DeepSeekAPIKey    string `json:"deepseek_api_key,omitempty"`
	MistralAPIKey     string `json:"mistral_api_key,omitempty"`
	KimiAPIKey        string `json:"kimi_api_key,omitempty"`
	ZAIAPIKey         string `json:"zai_api_key,omitempty"`
	TogetherAPIKey    string `json:"together_api_key,omitempty"`
	FireworksAPIKey   string `json:"fireworks_api_key,omitempty"`

	// Cohere — native embeddings and text rerank. Optional like
	// every other provider key; only the llm_multi build reads it.
	CohereAPIKey string `json:"cohere_api_key,omitempty"`

	// Voyage AI — embeddings and text rerank. Optional;
	// only the llm_multi build reads it.
	VoyageAPIKey string `json:"voyage_api_key,omitempty"`

	// 2026-05 — six new backend providers, all OpenAI-compatible.
	// Phala / Tinfoil are TEE-attested; Phala/Tinfoil/Venice are
	// privacy-aligned and reinforce TR's no-logs trust story.
	GrokAPIKey        string `json:"grok_api_key,omitempty"`
	NovitaAPIKey      string `json:"novita_api_key,omitempty"`
	PhalaAPIKey       string `json:"phala_api_key,omitempty"`
	SiliconFlowAPIKey string `json:"siliconflow_api_key,omitempty"`
	TinfoilAPIKey     string `json:"tinfoil_api_key,omitempty"`
	VeniceAPIKey      string `json:"venice_api_key,omitempty"`

	// 2026-05-11 batch — all three serve google/gemma-4 family
	// alongside an open-weight catalog. OpenAI-compatible base URLs:
	//   parasail:  api.parasail.io/v1
	//   lightning: lightning.ai/api/v1
	//   gmi:       api.gmi-serving.com/v1
	ParasailAPIKey               string `json:"parasail_api_key,omitempty"`
	LightningAPIKey              string `json:"lightning_api_key,omitempty"`
	GMIAPIKey                    string `json:"gmi_api_key,omitempty"`
	DeepInfraAPIKey              string `json:"deepinfra_api_key,omitempty"`
	FriendliAPIKey               string `json:"friendli_api_key,omitempty"`
	BasetenAPIKey                string `json:"baseten_api_key,omitempty"`
	TelnyxAPIKey                 string `json:"telnyx_api_key,omitempty"`
	ThinkingMachinesAPIKey       string `json:"thinking_machines_api_key,omitempty"`
	WaferAPIKey                  string `json:"wafer_api_key,omitempty"`
	CrusoeAPIKey                 string `json:"crusoe_api_key,omitempty"`
	MakoraAPIKey                 string `json:"makora_api_key,omitempty"`
	NebiusAPIKey                 string `json:"nebius_api_key,omitempty"`
	MiniMaxAPIKey                string `json:"minimax_api_key,omitempty"`
	ChutesAPIKey                 string `json:"chutes_api_key,omitempty"`
	NearAIAPIKey                 string `json:"near_ai_api_key,omitempty"`
	DigitalOceanAPIKey           string `json:"digitalocean_api_key,omitempty"`
	CloudflareWorkersAIAPIKey    string `json:"cloudflare_workers_ai_api_key,omitempty"`
	CloudflareWorkersAIAccountID string `json:"cloudflare_workers_ai_account_id,omitempty"`
	InceptronAPIKey              string `json:"inceptron_api_key,omitempty"`
	MorphAPIKey                  string `json:"morph_api_key,omitempty"`
	AtlasCloudAPIKey             string `json:"atlas_cloud_api_key,omitempty"`
	StreamLakeAPIKey             string `json:"streamlake_api_key,omitempty"`
	NeurometricAPIKey            string `json:"neurometric_api_key,omitempty"`
	PearlAPIKey                  string `json:"pearl_api_key,omitempty"`
	EngyAPIKey                   string `json:"engy_api_key,omitempty"`
	StepFunAPIKey                string `json:"stepfun_api_key,omitempty"`
	RelaceAPIKey                 string `json:"relace_api_key,omitempty"`
	// ProviderAPIKeys carries credentials for the bounded set of simple,
	// provider-owned OpenAI-compatible endpoints. Provider names are accepted
	// only when the enclave has a compiled-in base URL; bootstrap data can never
	// supply an arbitrary upstream hostname.
	ProviderAPIKeys      map[string]string `json:"provider_api_keys,omitempty"`
	DecartAPIKey         string            `json:"decart_api_key,omitempty"`
	RecraftAPIKey        string            `json:"recraft_api_key,omitempty"`
	BFLAPIKey            string            `json:"bfl_api_key,omitempty"`
	DatabricksToken      string            `json:"databricks_token,omitempty"`
	DatabricksUnityToken string            `json:"databricks_unity_token,omitempty"`
	DatabricksHost       string            `json:"databricks_host,omitempty"`
	ZeroGAPIKey          string            `json:"zero_g_api_key,omitempty"`
	AlibabaAPIKey        string            `json:"alibaba_api_key,omitempty"`
	AzureAPIKey          string            `json:"azure_api_key,omitempty"`
	LTXAPIKey            string            `json:"ltx_api_key,omitempty"`
	RunwayAPIKey         string            `json:"runway_api_key,omitempty"`
	KlingAPIKey          string            `json:"kling_api_key,omitempty"`

	// Xiaomi MiMo — OpenAI-compatible chat completions at api.xiaomimimo.com/v1.
	XiaomiAPIKey string `json:"xiaomi_api_key,omitempty"`

	// Cross-cloud GCP service-account key (JSON, plaintext).
	//
	// AWS still uses this key for its shared ACME cache and BYOK KMS unwrapper.
	// On the strict path it is sealed with the other bootstrap credentials,
	// signed off-host, and decrypted only inside an accepted attested enclave.
	// The legacy migration path instead fetched and decrypted it on the parent;
	// retirement of that path does not rotate previously readable credentials.
	//
	// Azure explicitly rejects this field. Its provider secrets and ACME cache
	// key are cloud-local and released from Key Vault under attestation.
	//
	// On GCP-side enclaves this stays empty — Confidential Space uses
	// metadata-server tokens, not an SA key.
	//
	// This field existing at all is what keeps AWS from being fully
	// Google-independent at runtime.
	GCPServiceAccountKeyJSON string `json:"gcp_service_account_key_json,omitempty"`

	// AzureACMECacheKey is a 32-byte key encoded as base64. Azure releases it
	// inside the attested bundle, and the enclave uses it to encrypt ACME cache
	// objects before the managed identity writes them to Blob Storage. The
	// identity can transport ciphertext but cannot recover TLS private keys.
	AzureACMECacheKey string `json:"azure_acme_cache_key,omitempty"`

	// Cloudflare DNS API token for the DNS-01 ACME fallback path
	// (enclavetls/dns01.go). Scoped to `Zone:DNS:Edit` on the
	// quillrouter.com zone so the renewer can add/remove the
	// `_acme-challenge.api.quillrouter.com` TXT record during a
	// renewal that can't go through TLS-ALPN-01 (e.g., sustained
	// GCP outage that takes the shared-cache validation path down).
	//
	// Populated on AWS-side and GCP-side both — DNS-01 works the
	// same way regardless of cloud, and having it on GCP gives
	// belt-and-suspenders renewal in case Cloudflare's edge
	// validation route ever has its own issues. Empty disables
	// the renewer goroutine.
	CloudflareAPIToken string `json:"cloudflare_api_token,omitempty"`

	// Cloudflare Zone ID for the DNS-01 ACME fallback. The CF API's
	// DNS-record endpoints are zone-scoped. The zone for
	// quillrouter.com is currently eba5653b08f4483d9c496c41c3a7393b
	// It is loaded with the other cloud-specific bootstrap configuration.
	// On AWS a change requires a newly signed encrypted bundle and a restart,
	// not an unsigned parent environment override.
	CloudflareZoneID string `json:"cloudflare_zone_id,omitempty"`

	// External Account Binding for the FALLBACK ACME CA (task: a Let's
	// Encrypt outage must not be a total TLS outage). One secret value in
	// "<kid>:<base64url-hmac>" form — a single Secret Manager entry so the
	// two halves cannot be rotated out of step (EAB fails as an opaque
	// signature error when they are). Rides the same hardened secret
	// bootstrap as provider keys on every cloud; empty means the fallback
	// directory (if configured) registers without EAB, which only
	// Buypass-class CAs accept.
	ACMEFallbackEAB string `json:"acme_fallback_eab,omitempty"`
}

// OpenAIChatMessage is one message in an inbound /v1/chat/completions request.
type OpenAIChatMessage struct {
	Role       string           `json:"role"` // "system" | "user" | "assistant" | "tool"
	Content    any              `json:"content"`
	ToolCalls  []OpenAIToolCall `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
	Name       string           `json:"name,omitempty"`
}

type OpenAIToolCall struct {
	ID       string             `json:"id"`
	Type     string             `json:"type,omitempty"`
	Function OpenAIToolFunction `json:"function"`
}

type OpenAIToolFunction struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// UnmarshalJSON normalizes alternate tool-call shapes without changing the
// standard function shape used when marshaling requests to upstream providers.
func (c *OpenAIToolCall) UnmarshalJSON(data []byte) error {
	type toolCall OpenAIToolCall
	decoded := toolCall(*c)
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	// Recovery is best-effort: fields ignored by the standard decoder must
	// never make an otherwise valid call fail to decode.
	*c = OpenAIToolCall(decoded)
	var alternate struct {
		Name      json.RawMessage `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		Function  json.RawMessage `json:"function"`
		Custom    json.RawMessage `json:"custom"`
	}
	if err := json.Unmarshal(data, &alternate); err != nil {
		return nil
	}
	readString := func(raw json.RawMessage) string {
		var value string
		_ = json.Unmarshal(raw, &value)
		return value
	}
	var custom map[string]json.RawMessage
	_ = json.Unmarshal(alternate.Custom, &custom)
	customName := readString(custom["name"])
	input, hasInput := custom["input"]
	usableCustom := strings.TrimSpace(customName) != "" || hasInput
	if usableCustom && (decoded.Type == "custom" || strings.TrimSpace(decoded.Function.Name) == "") {
		arguments, err := json.Marshal(struct {
			Input json.RawMessage `json:"input"`
		}{Input: input})
		if err != nil {
			return nil
		}
		if strings.TrimSpace(customName) != "" {
			decoded.Function.Name = customName
		}
		decoded.Function.Arguments = string(arguments)
		decoded.Type = "function"
	} else {
		var function map[string]json.RawMessage
		_ = json.Unmarshal(alternate.Function, &function)
		if arguments := function["arguments"]; len(arguments) == 0 || bytes.Equal(bytes.TrimSpace(arguments), []byte("null")) {
			var arguments string
			if err := json.Unmarshal(alternate.Arguments, &arguments); err == nil && !bytes.Equal(bytes.TrimSpace(alternate.Arguments), []byte("null")) {
				decoded.Function.Arguments = arguments
			}
		}
	}
	if strings.TrimSpace(decoded.Function.Name) == "" {
		if name := readString(alternate.Name); strings.TrimSpace(name) != "" {
			decoded.Function.Name = name
		}
	}
	if decoded.Type == "custom" && strings.TrimSpace(decoded.Function.Name) != "" {
		decoded.Type = "function"
	}
	*c = OpenAIToolCall(decoded)
	return nil
}

// RecoverToolCallNames fills missing assistant tool-call names from the tool
// results immediately following that assistant. Unmatched calls stay unchanged.
func RecoverToolCallNames(messages []OpenAIChatMessage) {
	for i := range messages {
		if messages[i].Role != "assistant" {
			continue
		}
		names := make(map[string]string)
		for j := i + 1; j < len(messages) && messages[j].Role == "tool"; j++ {
			message := messages[j]
			if message.ToolCallID != "" && strings.TrimSpace(message.Name) != "" {
				names[message.ToolCallID] = message.Name
			}
		}
		for j := range messages[i].ToolCalls {
			call := &messages[i].ToolCalls[j]
			if name, ok := names[call.ID]; ok && strings.TrimSpace(call.Function.Name) == "" {
				call.Function.Name = name
			}
		}
	}
}

// ChatStreamOptions mirrors OpenAI's chat-completions stream_options
// object. include_usage=true asks for a final usage-bearing chunk
// (choices: []) right before `data: [DONE]`.
type ChatStreamOptions struct {
	IncludeUsage bool `json:"include_usage,omitempty"`
}

// InferenceReceiptRequest carries enclave-owned receipt opt-in state. It is
// populated from the HTTP header and exact raw request bytes, never from JSON,
// and therefore cannot be forwarded to a model provider by request marshaling.
type InferenceReceiptRequest struct {
	UpstreamStaple    bool
	NonceEcho         string
	RequestBodySHA256 [32]byte
	Requested         bool
}

// OpenAIChatRequest is the inbound shape we accept.
type OpenAIChatRequest struct {
	// NativeContent is AnthropicMessagesRequest.NativeContent: the messages of a
	// /v1/messages request hold Anthropic's blocks, pictures among them.
	NativeContent bool `json:"-"`

	CallerSafetyDigest string         `json:"-"`
	Deidentify         DeidentifyFlag `json:"deidentify,omitempty"`
	Model              string         `json:"model"`
	Models             []string       `json:"models,omitempty"`
	// AllowFallbacks accepts the top-level compatibility spelling used by
	// several OpenAI-compatible clients. NormalizeFallbackRouting consumes it
	// into Provider before authorization so it cannot leak to an upstream API.
	AllowFallbacks      *bool               `json:"allow_fallbacks,omitempty"`
	Messages            []OpenAIChatMessage `json:"messages"`
	Stream              bool                `json:"stream,omitempty"`
	StreamOptions       *ChatStreamOptions  `json:"stream_options,omitempty"`
	Temperature         *float64            `json:"temperature,omitempty"`
	TopP                *float64            `json:"top_p,omitempty"`
	TopK                *int                `json:"top_k,omitempty"`
	TopA                *float64            `json:"top_a,omitempty"`
	MinP                *float64            `json:"min_p,omitempty"`
	RepetitionPenalty   *float64            `json:"repetition_penalty,omitempty"`
	MaxTokens           *int                `json:"max_tokens,omitempty"`
	MaxCompletionTokens *int                `json:"max_completion_tokens,omitempty"`
	MaxOutputTokens     *int                `json:"max_output_tokens,omitempty"`
	Stop                any                 `json:"stop,omitempty"` // string | []string
	Seed                *int                `json:"seed,omitempty"`
	FrequencyPenalty    *float64            `json:"frequency_penalty,omitempty"`
	PresencePenalty     *float64            `json:"presence_penalty,omitempty"`
	N                   *int                `json:"n,omitempty"`
	LogitBias           map[string]float64  `json:"logit_bias,omitempty"`
	Logprobs            *bool               `json:"logprobs,omitempty"`
	TopLogprobs         *int                `json:"top_logprobs,omitempty"`
	Prediction          any                 `json:"prediction,omitempty"`
	PromptCacheKey      string              `json:"prompt_cache_key,omitempty"`
	PromptCacheOptions  map[string]any      `json:"prompt_cache_options,omitempty"`
	Reasoning           any                 `json:"reasoning,omitempty"`
	ReasoningEffort     string              `json:"reasoning_effort,omitempty"`
	ServiceTier         string              `json:"service_tier,omitempty"`
	Provider            *ProviderRouting    `json:"provider,omitempty"`
	Metadata            map[string]any      `json:"metadata,omitempty"`
	Trace               map[string]any      `json:"trace,omitempty"`
	User                string              `json:"user,omitempty"`
	SessionID           string              `json:"session_id,omitempty"`
	Tags                *RequestTags        `json:"tags,omitempty"`
	// Polyphemus carries the caller's selector controls. It is consumed by model
	// selection and cleared before the chosen model is called. Never JSON-decoded:
	// adapter.PolyphemusOptionsFromRaw builds it from the validated raw object.
	Polyphemus       *PolyphemusOptions   `json:"-"`
	ResponseFormat   map[string]any       `json:"response_format,omitempty"`
	Tools            []any                `json:"tools,omitempty"`
	Plugins          []any                `json:"plugins,omitempty"`
	ToolChoice       any                  `json:"tool_choice,omitempty"`
	MaxToolCalls     *int                 `json:"max_tool_calls,omitempty"`
	WebSearchOptions map[string]any       `json:"web_search_options,omitempty"`
	ParallelTools    *bool                `json:"parallel_tool_calls,omitempty"`
	Depth            *int                 `json:"depth,omitempty"`
	Response         *ResponseRequestMeta `json:"-"`
	ResponseModel    string               `json:"-"`
	ExcludeReasoning bool                 `json:"-"` // Output-only; retain internal thinking and usage.
	IdempotencyKey   string               `json:"-"`
	// MintedIdempotencyKey is the authorize idempotency key the enclave
	// minted for this request because the caller sent none (the
	// tr-gateway-<32 hex> form). It is read only while it still equals
	// IdempotencyKey: a copy that replaces the key (a fusion sub-request, a
	// decide retry) is no longer gateway-minted and carries no mark.
	MintedIdempotencyKey string `json:"-"`
	// RequestFingerprint is an enclave-generated, keyed digest used to bind
	// asynchronous idempotency keys to content without exposing that content.
	RequestFingerprint string                  `json:"-"`
	InferenceReceipt   InferenceReceiptRequest `json:"-"`
	// Set only after the enclave successfully prepares the protected request.
	RampartApplied     bool     `json:"-"`
	App                string   `json:"-"`
	HTTPReferer        string   `json:"-"`
	AppCategories      []string `json:"-"`
	OpenRouterMetadata bool     `json:"-"`
	// RequestedParameters is derived by the enclave's strict request validator
	// and sent only to the control plane for require_parameters routing.
	RequestedParameters []string `json:"-"`
	// Image-generation controls are enclave-owned. They are populated only by
	// POST /v1/images after strict validation and never accepted through the
	// chat-completions JSON surface.
	ImageGeneration  bool   `json:"-"`
	ImageResolution  string `json:"-"`
	ImageAspectRatio string `json:"-"`
	// VideoResolution requests a frozen output-resolution tariff. Only video
	// orchestration sets it, and authorization forwards it only for videos.
	VideoResolution string `json:"video_resolution,omitempty"`
	// Internal hosted-tool billing fields. They are never decoded from or
	// encoded into the caller's JSON request; only enclave-owned orchestration
	// sets them before authorize/settle.
	AdditionalCostReservationMicrodollars int `json:"-"`
	// HostedToolPromptTokens is what a hosted tool may add to the prompt. It is
	// reserved with the prompt estimate and never settled as an estimate.
	HostedToolPromptTokens     int `json:"-"`
	SpeechInputCharacters      int `json:"-"`
	SpeechInputBytes           int `json:"-"`
	TranscriptionDurationMS    int `json:"-"`
	AdditionalCostMicrodollars int `json:"-"`
	// Internal partner-route controls are set only by enclave-owned presets.
	// They never cross the public request JSON boundary.
	InternalPreferredProviders []string `json:"-"`
	InternalBillingProfile     string   `json:"-"`
	// Inherited by nested calls; only named, enclave-owned 1M presets enable it.
	InternalLongContextCombo bool `json:"-"`
	// InternalDecisionHosts is a tuned decision model's pinned chain, set only
	// when the gateway, not the caller, chose the request's hosts. The gateway
	// dispatches it only to authorized candidates the chain names.
	InternalDecisionHosts []string `json:"-"`

	// InternalOutputTokenLimit marks a funded orchestration allowance that
	// includes reasoning. Adapters must fit derived thinking budgets inside it.
	// Never accepted from the public wire.
	InternalOutputTokenLimit int `json:"-"`
}

// NormalizeMaxTokens folds the OpenAI-chat (`max_completion_tokens`) and
// Responses/Gemini (`max_output_tokens`) output-limit spellings into the
// canonical MaxTokens so every downstream reader (Anthropic default,
// MaxTokensExplicit, byok/openrouter passthrough) honors a client's cap
// regardless of which name they used. Precedence: max_tokens (legacy/explicit)
// > max_completion_tokens (modern OpenAI chat) > max_output_tokens.
func (r *OpenAIChatRequest) NormalizeMaxTokens() {
	if r.MaxTokens != nil {
		return
	}
	if r.MaxCompletionTokens != nil {
		r.MaxTokens = r.MaxCompletionTokens
		return
	}
	if r.MaxOutputTokens != nil {
		r.MaxTokens = r.MaxOutputTokens
	}
}

// NormalizeFallbackRouting turns the top-level compatibility field into the
// canonical provider-routing control and removes disabled fallback models
// before authorization. Applying this before model validation is essential:
// a stale fallback must not reject or replace an explicitly requested primary.
func (r *OpenAIChatRequest) NormalizeFallbackRouting() error {
	if r == nil {
		return nil
	}
	if r.AllowFallbacks != nil && r.Provider != nil && r.Provider.AllowFallbacks != nil &&
		*r.AllowFallbacks != *r.Provider.AllowFallbacks {
		return errors.New("allow_fallbacks conflicts with provider.allow_fallbacks")
	}
	if r.AllowFallbacks != nil {
		if r.Provider == nil {
			r.Provider = &ProviderRouting{}
		}
		value := *r.AllowFallbacks
		r.Provider.AllowFallbacks = &value
		// This is an enclave-only compatibility input. Provider routing already
		// carries the canonical value for authorization and invocation policy.
		r.AllowFallbacks = nil
	}
	r.Model, r.Models = r.RunnableModels()
	return nil
}

// RunnableModels returns the model and the fallbacks that the request can run.
// Without fallbacks that is one model: its own, or else the first that it lists.
func (r *OpenAIChatRequest) RunnableModels() (string, []string) {
	if r.FallbacksAllowed() {
		return r.Model, r.Models
	}
	if strings.TrimSpace(r.Model) == "" && len(r.Models) > 0 {
		return strings.TrimSpace(r.Models[0]), nil
	}
	return r.Model, nil
}

// FallbacksAllowed returns the effective caller policy. The default remains
// true for OpenRouter compatibility; an explicit false is fail-closed.
func (r *OpenAIChatRequest) FallbacksAllowed() bool {
	if r == nil {
		return true
	}
	if r.Provider != nil && r.Provider.AllowFallbacks != nil {
		return *r.Provider.AllowFallbacks
	}
	if r.AllowFallbacks != nil {
		return *r.AllowFallbacks
	}
	return true
}

// StopSequences normalizes OpenAI's chat-completions stop value into the
// provider shapes that require []string. Non-string array members are ignored.
func (r *OpenAIChatRequest) StopSequences() []string {
	if r == nil {
		return nil
	}
	switch stop := r.Stop.(type) {
	case nil:
		return nil
	case string:
		return []string{stop}
	case []string:
		return append([]string(nil), stop...)
	case []any:
		var out []string
		for _, item := range stop {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// ResponsesInputItem is the text-only subset of the OpenAI Responses input
// item shape that V1 supports.
type ResponsesInputItem struct {
	Role    string             `json:"role,omitempty"`
	Content []ResponsesContent `json:"content,omitempty"`
	Text    string             `json:"text,omitempty"`
	Type    string             `json:"type,omitempty"`
}

// ResponsesContent is one text content part in a Responses input item.
type ResponsesContent struct {
	Type string `json:"type,omitempty"`
	Text string `json:"text,omitempty"`
}

// ChatContentPart is the canonical multimodal content-part shape carried
// inside the enclave. OpenAI-compatible providers can receive it directly;
// Anthropic-family providers convert image_url parts to base64 inside the
// attested runtime immediately before the upstream request.
type ChatContentPart struct {
	Type     string        `json:"type"`
	Text     string        `json:"text,omitempty"`
	ImageURL *ChatImageURL `json:"image_url,omitempty"`
	// CacheControl carries a client-sent Anthropic prompt-cache breakpoint
	// (e.g. {"type":"ephemeral"}) attached to this content block. OpenAI-
	// format clients targeting Anthropic models set it to pin a cache prefix;
	// the chat->anthropic translation must forward it onto the upstream
	// /v1/messages content block or the marker is silently dropped and prompt
	// caching never engages on the /v1/chat/completions path. Opaque
	// passthrough (any, omitempty): the enclave does not interpret it —
	// Anthropic validates the shape and enforces the 4-breakpoint cap.
	CacheControl any `json:"cache_control,omitempty"`
}

type ChatImageURL struct {
	URL    string `json:"url"`
	Detail string `json:"detail,omitempty"`
}

// OpenAIResponsesRequest is the stateless /v1/responses shape accepted by
// the attested gateway. Text and image inputs are supported; stateful and
// hosted-tool fields are validated before this struct is used so callers get
// stable compatibility errors instead of silent no-ops.
type OpenAIResponsesRequest struct {
	Deidentify           DeidentifyFlag     `json:"deidentify,omitempty"`
	Model                string             `json:"model"`
	Models               []string           `json:"models,omitempty"`
	Input                any                `json:"input"`
	Instructions         string             `json:"instructions,omitempty"`
	Stream               bool               `json:"stream,omitempty"`
	Temperature          *float64           `json:"temperature,omitempty"`
	TopP                 *float64           `json:"top_p,omitempty"`
	TopK                 *int               `json:"top_k,omitempty"`
	FrequencyPenalty     *float64           `json:"frequency_penalty,omitempty"`
	PresencePenalty      *float64           `json:"presence_penalty,omitempty"`
	MaxOutputTokens      *int               `json:"max_output_tokens,omitempty"`
	MaxTokens            *int               `json:"max_tokens,omitempty"`
	Provider             *ProviderRouting   `json:"provider,omitempty"`
	Metadata             map[string]any     `json:"metadata,omitempty"`
	Trace                map[string]any     `json:"trace,omitempty"`
	User                 string             `json:"user,omitempty"`
	SessionID            string             `json:"session_id,omitempty"`
	Tags                 *RequestTags       `json:"tags,omitempty"`
	Polyphemus           *PolyphemusOptions `json:"-"` // see OpenAIChatRequest.Polyphemus
	Store                *bool              `json:"store,omitempty"`
	Background           *bool              `json:"background,omitempty"`
	Conversation         any                `json:"conversation,omitempty"`
	Include              []string           `json:"include,omitempty"`
	MaxToolCalls         *int               `json:"max_tool_calls,omitempty"`
	Modalities           []string           `json:"modalities,omitempty"`
	N                    *int               `json:"n,omitempty"`
	ParallelToolCalls    *bool              `json:"parallel_tool_calls,omitempty"`
	Plugins              []any              `json:"plugins,omitempty"`
	PreviousResponseID   string             `json:"previous_response_id,omitempty"`
	Prompt               any                `json:"prompt,omitempty"`
	PromptCacheKey       string             `json:"prompt_cache_key,omitempty"`
	PromptCacheOptions   map[string]any     `json:"prompt_cache_options,omitempty"`
	PromptCacheRetention string             `json:"prompt_cache_retention,omitempty"`
	Reasoning            any                `json:"reasoning,omitempty"`
	CallerSafetyDigest   string             `json:"-"`
	ServiceTier          string             `json:"service_tier,omitempty"`
	StreamOptions        map[string]any     `json:"stream_options,omitempty"`
	Text                 map[string]any     `json:"text,omitempty"`
	ToolChoice           any                `json:"tool_choice,omitempty"`
	Tools                []any              `json:"tools,omitempty"`
	TopLogprobs          *int               `json:"top_logprobs,omitempty"`
	Truncation           string             `json:"truncation,omitempty"`
}

type ResponseRequestMeta struct {
	NativeCustom         *NativeCustomTools
	Include              []string
	Modalities           []string
	InputModalities      []string
	ParallelToolCalls    *bool
	PromptCacheKey       string
	ServiceTier          string
	ActualServiceTier    string
	StreamOptions        map[string]any
	Text                 map[string]any
	ToolChoice           any
	Tools                []any
	TopLogprobs          *int
	Truncation           string
	MaxOutputTokens      *int
	MaxToolCalls         *int
	PromptCacheRetention string
	Reasoning            any
	Store                bool
	OpenRouterMetadata   map[string]any
	WebSearch            *ResponseWebSearchConfig
	WebSearchCalls       []ResponseWebSearchCall
	OutputAnnotations    []map[string]any
	// FunctionNamespaces maps the name a namespaced function is sent to the
	// provider under to the namespace and name the caller declared it with,
	// or replayed a call to it with when the tools no longer declare it.
	FunctionNamespaces map[string]ResponseNamespacedFunction
}

type ResponseNamespacedFunction struct {
	Namespace string
	Name      string
}

type ResponseWebSearchConfig struct {
	ToolType          string
	RouteType         string
	Engine            string
	Mode              string
	SearchContextSize string
	MaxResults        int
	MaxTotalResults   int
	MaxCharacters     int
	AllowedDomains    []string
	BlockedDomains    []string
	UserCountry       string
	UserCity          string
	UserRegion        string
	UserTimezone      string
	MaxCalls          int
	IncludeSources    bool
	ForceSearch       bool
	SearchPrompt      string
}

type ResponseWebSearchCall struct {
	ID      string
	Query   string
	Sources []ResponseWebSearchSource
}

type ResponseWebSearchSource struct {
	Title   string
	URL     string
	Content string
}

// ProviderSearchResult is provenance returned beside an OpenAI-compatible
// completion by search-native providers such as Perplexity. It is carried only
// inside the attested request path and surfaced to the caller; it is never sent
// to the control plane or durable telemetry.
type ProviderSearchResult struct {
	Title       string `json:"title,omitempty"`
	URL         string `json:"url"`
	Date        string `json:"date,omitempty"`
	LastUpdated string `json:"last_updated,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
	Source      string `json:"source,omitempty"`
}

type ToolCall struct {
	Incomplete bool `json:"-"`
	ID         string
	CallID     string
	Name       string
	Arguments  string
}

// ProviderRouting mirrors the OpenRouter provider-routing object closely
// enough to preserve caller intent. The HTTP boundary validates this object
// against an explicit allowlist before unmarshalling, so unknown fields never
// become silent no-ops.
type ProviderRouting struct {
	Order                  StringList     `json:"order,omitempty"`
	AllowFallbacks         *bool          `json:"allow_fallbacks,omitempty"`
	RequireParameters      *bool          `json:"require_parameters,omitempty"`
	DataCollection         string         `json:"data_collection,omitempty"`
	MinPrivacy             string         `json:"min_privacy,omitempty"`
	Jurisdiction           string         `json:"jurisdiction,omitempty"`
	Country                string         `json:"country,omitempty"`
	HeadquartersCountry    string         `json:"headquarters_country,omitempty"`
	ProviderCountry        string         `json:"provider_country,omitempty"`
	Usage                  string         `json:"usage,omitempty"`
	UsageType              string         `json:"usage_type,omitempty"`
	Billing                string         `json:"billing,omitempty"`
	Only                   StringList     `json:"only,omitempty"`
	Ignore                 StringList     `json:"ignore,omitempty"`
	Quantizations          StringList     `json:"quantizations,omitempty"`
	PreferredMaxLatency    any            `json:"preferred_max_latency,omitempty"`
	PreferredMinThroughput any            `json:"preferred_min_throughput,omitempty"`
	Sort                   any            `json:"sort,omitempty"`
	MaxPrice               map[string]any `json:"max_price,omitempty"`
	ZDR                    *bool          `json:"zdr,omitempty"`
	Options                map[string]any `json:"options,omitempty"`
}

// StringList accepts either OpenRouter's normal array form or a
// comma-separated string from hand-written configs. It marshals back as an
// array before the gateway forwards metadata to the control plane.
type StringList []string

func (s *StringList) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*s = nil
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err == nil {
		*s = cleanStringList(list)
		return nil
	}
	var one string
	if err := json.Unmarshal(trimmed, &one); err != nil {
		return err
	}
	*s = cleanStringList(strings.Split(one, ","))
	return nil
}

func cleanStringList(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		item := strings.TrimSpace(value)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

// AnthropicMessage is one user/assistant turn for Bedrock's Anthropic body.
type AnthropicMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

// AnthropicMessagesRequest is the body we POST to Bedrock's
// InvokeModelWithResponseStream endpoint. Bedrock's body is identical to
// native Anthropic; we just include the bedrock-specific anthropic_version.
type AnthropicMessagesRequest struct {
	AnthropicVersion string               `json:"anthropic_version"`
	System           string               `json:"system,omitempty"`
	Messages         []AnthropicMessage   `json:"messages"`
	MaxTokens        int                  `json:"max_tokens"`
	Temperature      *float64             `json:"temperature,omitempty"`
	TopP             *float64             `json:"top_p,omitempty"`
	Tools            []AnthropicTool      `json:"tools,omitempty"`
	ToolChoice       *AnthropicToolChoice `json:"tool_choice,omitempty"`
	StopSequences    []string             `json:"stop_sequences,omitempty"`
	Thinking         any                  `json:"thinking,omitempty"`
	Metadata         map[string]any       `json:"metadata,omitempty"`
	TopK             *int                 `json:"top_k,omitempty"`
	// OutputConfig carries the newer Anthropic effort control
	// (e.g. {"effort":"xhigh"}). opus-4.7+ rejects the legacy
	// thinking.type=enabled+budget_tokens form and requires
	// thinking.type=adaptive PLUS output_config.effort, so this must be
	// forwarded alongside Thinking or adaptive thinking stays minimal.
	OutputConfig any `json:"output_config,omitempty"`

	// NativeContent marks a request that arrived on /v1/messages with
	// already-Anthropic-shaped content. The anthropic-direct path must
	// NOT run the OpenAI-part transforms over these messages (native
	// blocks like tool_result / image / cache_control would be mangled
	// by chatPartFromAny) — it marshals Messages verbatim instead.
	NativeContent bool `json:"-"`
	// SystemRaw carries the native `system` field exactly as the client
	// sent it (string OR content-block array, possibly with
	// cache_control blocks). When non-nil the anthropic-direct path
	// sends it verbatim; System above holds the flattened string for
	// every other consumer (token estimation, OpenAI-compatible paths).
	SystemRaw any `json:"-"`

	// MaxTokensExplicit records whether the CLIENT set an output-token cap
	// (max_tokens, max_completion_tokens, or max_output_tokens), or whether
	// MaxTokens above is adapter.DefaultMaxTokens filled in because the
	// Anthropic/Bedrock wire format requires the field.
	// OpenAI-compatible upstreams treat max_tokens as optional, and
	// silently capping reasoning models at the 4096 default truncated
	// them mid-think (finish_reason=length) when direct calls with no
	// max_tokens ran to the model maximum — so the OpenAI-compatible
	// path OMITS max_tokens entirely unless the client asked for one.
	// json:"-" keeps the Anthropic/Bedrock wire bodies byte-identical.
	MaxTokensExplicit bool `json:"-"`

	// AnthropicMaxTokens is an Anthropic-only wire override used when native
	// thinking needs max_tokens to exceed the thinking budget. Shared downstreams
	// such as OpenAI-compatible and Gemini must continue reading MaxTokens above.
	AnthropicMaxTokens int `json:"-"`
}

func (r AnthropicMessagesRequest) AnthropicDispatchMaxTokens() int {
	if r.AnthropicMaxTokens > 0 {
		return r.AnthropicMaxTokens
	}
	return r.MaxTokens
}

// MarshalJSON emits the `system` field from SystemRaw when it is set (native
// /v1/messages, or a chat request that carried a system-block cache_control
// breakpoint), falling back to the flattened System string otherwise. SystemRaw
// stays json:"-" so ONLY this method surfaces it — that way providers which
// marshal this struct directly (Bedrock) send prompt-cache markers on the system
// prompt identically to the clients that resolve the field themselves
// (Anthropic-direct, BYOK, Vertex via anthropicSystemField). All other fields
// marshal via the struct tags unchanged.
func (r AnthropicMessagesRequest) MarshalJSON() ([]byte, error) {
	type alias AnthropicMessagesRequest // no methods -> no recursion
	shadow := struct {
		alias
		System any `json:"system,omitempty"` // shadows alias.System (shallower wins)
	}{alias: alias(r)}
	shadow.alias.System = ""
	shadow.alias.MaxTokens = r.AnthropicDispatchMaxTokens()
	switch {
	case r.SystemRaw != nil:
		shadow.System = r.SystemRaw
	case r.System != "":
		shadow.System = r.System
	}
	return json.Marshal(shadow)
}

// AnthropicTool is a tool the caller describes with a schema, or one of
// Anthropic's own, such as bash_20250124, which has a type and no schema.
type AnthropicTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"input_schema"`

	// Builtin is the whole definition of one of Anthropic's own tools, but for
	// its cache_control, which is not forwarded for any tool. Only it is sent.
	Builtin map[string]any `json:"-"`
}

func (t *AnthropicTool) UnmarshalJSON(data []byte) error {
	type plain AnthropicTool // no methods -> no recursion
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*t = AnthropicTool(decoded)
	if t.InputSchema != nil {
		return nil
	}
	var definition map[string]any
	if err := json.Unmarshal(data, &definition); err != nil {
		return err
	}
	if kind, _ := definition["type"].(string); kind != "" && kind != "custom" {
		delete(definition, "cache_control")
		t.Builtin = definition
	}
	return nil
}

func (t AnthropicTool) MarshalJSON() ([]byte, error) {
	if t.Builtin != nil {
		return json.Marshal(t.Builtin)
	}
	type plain AnthropicTool
	return json.Marshal(plain(t))
}

type AnthropicToolChoice struct {
	Type string `json:"type"`
	Name string `json:"name,omitempty"`
}
