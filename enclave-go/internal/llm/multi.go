//go:build llm_multi

// Multi-provider gateway. Compiled with `-tags 'cloud_gcp,llm_multi'` so
// the binary contains both the Anthropic-direct client and the Vertex-direct
// client. At request time, the dispatcher picks one based on the provider
// the trustedrouter control plane assigned to the request (carried in the
// authorization → InvokeOptions.Provider field).
//
// Adding a new provider here is two lines:
//  1. add a *yourClient to multiClient
//  2. add a case in the switch on opts.Provider
//
// The build tag system keeps single-backend builds (llm_anthropic,
// llm_vertex) untouched — those keep their smaller binaries and tighter
// audit surfaces. Multi exists for product flexibility ("user can pick
// the upstream provider") at the cost of a larger PCR0/image_digest
// surface.
package llm

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/trustedrouter"
	qtypes "github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

// New returns the multi-provider dispatcher. Each backend is constructed
// up-front so connection pools and any cached state warm up at boot.
func New(boot *qtypes.BootstrapData) Client {
	minimax := newOpenAICompatible("minimax", boot.MiniMaxAPIKey)
	minimax.standbyKey = boot.MiniMaxStandbyKey
	return &multiClient{
		bedrockRuntime: newBedrockRuntime(boot.ProviderAPIKeys["amazon-bedrock"]),
		direct:         newBootstrapDirectClients(boot.ProviderAPIKeys),
		anthropic:      newAnthropic(boot),
		vertex:         newVertex(boot),
		openai:         newOpenAICompatible("openai", boot.OpenAIAPIKey),
		openRouterExclusive: newOpenAICompatible(
			"openrouter-exclusive",
			boot.OpenRouterAPIKey,
		),
		googleVertex:     newVertexGemini(boot),
		googleAIStudio:   newOpenAICompatible("google-ai-studio", boot.GeminiAPIKey),
		aiStudioNative:   newAIStudioGemini(boot),
		cerebras:         newOpenAICompatible("cerebras", boot.CerebrasAPIKey),
		deepseek:         newOpenAICompatible("deepseek", boot.DeepSeekAPIKey),
		mistral:          newOpenAICompatible("mistral", boot.MistralAPIKey),
		kimi:             newKimi(boot),
		zai:              newZAI(boot),
		together:         newOpenAICompatible("together", boot.TogetherAPIKey),
		fireworks:        newOpenAICompatible("fireworks", boot.FireworksAPIKey),
		grok:             newOpenAICompatible("grok", boot.GrokAPIKey),
		novita:           newOpenAICompatible("novita", boot.NovitaAPIKey),
		phala:            newOpenAICompatible("phala", boot.PhalaAPIKey),
		siliconflow:      newOpenAICompatible("siliconflow", boot.SiliconFlowAPIKey),
		tinfoil:          newTinfoilAttested(boot.TinfoilAPIKey),
		nearAI:           newNearAI(boot.NearAIAPIKey),
		venice:           newOpenAICompatible("venice", boot.VeniceAPIKey),
		parasail:         newOpenAICompatible("parasail", boot.ParasailAPIKey),
		lightning:        newOpenAICompatible("lightning", boot.LightningAPIKey),
		gmi:              newOpenAICompatible("gmi", boot.GMIAPIKey),
		deepinfra:        newOpenAICompatible("deepinfra", boot.DeepInfraAPIKey),
		friendli:         newOpenAICompatible("friendli", boot.FriendliAPIKey),
		baseten:          newOpenAICompatible("baseten", boot.BasetenAPIKey),
		telnyx:           newOpenAICompatible("telnyx", boot.TelnyxAPIKey),
		thinkingmachines: newOpenAICompatible("thinkingmachines", boot.ThinkingMachinesAPIKey),
		wafer:            newOpenAICompatible("wafer", boot.WaferAPIKey),
		crusoe:           newOpenAICompatible("crusoe", boot.CrusoeAPIKey),
		makora:           newOpenAICompatible("makora", boot.MakoraAPIKey),
		nebius:           newOpenAICompatible("nebius", boot.NebiusAPIKey),
		minimax:          minimax,
		chutes:           newChutesE2EE(boot.ChutesAPIKey),
		digitalocean:     newOpenAICompatible("digitalocean", boot.DigitalOceanAPIKey),
		cloudflareWorkersAI: newOpenAICompatibleAt(
			"cloudflare-workers-ai",
			fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/ai/v1", boot.CloudflareWorkersAIAccountID),
			boot.CloudflareWorkersAIAPIKey,
		),
		inceptron:  newOpenAICompatible("inceptron", boot.InceptronAPIKey),
		morph:      newOpenAICompatible("morph", boot.MorphAPIKey),
		atlasCloud: newOpenAICompatible("atlas-cloud", boot.AtlasCloudAPIKey),
		streamLake: newOpenAICompatible("streamlake", boot.StreamLakeAPIKey),
		neurometric: newOpenAICompatible(
			"neurometric",
			boot.NeurometricAPIKey,
		),
		pearl:   newOpenAICompatible("pearl", boot.PearlAPIKey),
		engy:    newOpenAICompatible("engy", boot.EngyAPIKey),
		stepfun: newOpenAICompatible("stepfun", boot.StepFunAPIKey),
		relace:  newOpenAICompatible("relace", boot.RelaceAPIKey),
		databricks: newDatabricks(
			boot.DatabricksHost,
			boot.DatabricksToken,
		),
		databricksUnity: newDatabricksUnity(boot.DatabricksHost, boot.DatabricksUnityToken),
		zeroG:           newZeroG(boot.ZeroGAPIKey),
		alibaba:         newOpenAICompatible("alibaba", boot.AlibabaAPIKey),
		azure:           newAzure(boot.AzureAPIKey),
		// Xiaomi MiMo — OpenAI-compatible chat completions at api.xiaomimimo.com/v1.
		xiaomi: newOpenAICompatible("xiaomi", boot.XiaomiAPIKey),
		// Cohere — native embeddings and text rerank. Chat is not served.
		cohere: newCohere(boot.CohereAPIKey),
		// Voyage — OpenAI-shaped embeddings and native text rerank.
		voyage: newOpenAICompatible("voyage", boot.VoyageAPIKey),
	}
}

type multiClient struct {
	bedrockRuntime      *bedrockRuntimeClient
	direct              map[string]*openAICompatibleClient
	anthropic           *anthropicClient
	vertex              *gcpClient
	openai              *openAICompatibleClient
	openRouterExclusive *openAICompatibleClient
	googleVertex        *vertexGeminiClient
	googleAIStudio      *openAICompatibleClient
	aiStudioNative      *aiStudioGeminiClient
	cerebras            *openAICompatibleClient
	deepseek            *openAICompatibleClient
	mistral             *openAICompatibleClient
	kimi                *kimiClient
	zai                 *zaiClient
	together            *openAICompatibleClient
	fireworks           *openAICompatibleClient
	grok                *openAICompatibleClient
	novita              *openAICompatibleClient
	phala               *openAICompatibleClient
	siliconflow         *openAICompatibleClient
	tinfoil             *openAICompatibleClient
	nearAI              *nearAIClient
	venice              *openAICompatibleClient
	parasail            *openAICompatibleClient
	lightning           *openAICompatibleClient
	gmi                 *openAICompatibleClient
	deepinfra           *openAICompatibleClient
	friendli            *openAICompatibleClient
	baseten             *openAICompatibleClient
	telnyx              *openAICompatibleClient
	thinkingmachines    *openAICompatibleClient
	wafer               *openAICompatibleClient
	crusoe              *openAICompatibleClient
	makora              *openAICompatibleClient
	nebius              *openAICompatibleClient
	minimax             *openAICompatibleClient
	chutes              *chutesE2EEClient
	digitalocean        *openAICompatibleClient
	cloudflareWorkersAI *openAICompatibleClient
	inceptron           *openAICompatibleClient
	morph               *openAICompatibleClient
	atlasCloud          *openAICompatibleClient
	streamLake          *openAICompatibleClient
	neurometric         *openAICompatibleClient
	pearl               *openAICompatibleClient
	engy                *openAICompatibleClient
	stepfun             *openAICompatibleClient
	relace              *openAICompatibleClient
	databricks          *openAICompatibleClient
	databricksUnity     *openAICompatibleClient
	zeroG               *zeroGClient
	alibaba             *openAICompatibleClient
	azure               *azureClient
	xiaomi              *openAICompatibleClient
	cohere              *cohereClient
	voyage              *openAICompatibleClient
}

func (m *multiClient) InvokeStreaming(
	ctx context.Context,
	req *qtypes.OpenAIChatRequest,
	body *qtypes.AnthropicMessagesRequest,
	out io.Writer,
	options ...InvokeOptions,
) error {
	option := firstOptions(options)
	if req != nil && req.Provider != nil && len(req.Provider.Only) > 0 {
		ctx = trustedrouter.WithRequestPrivacy(ctx, req.Model, req.Models, req.Provider)
	}
	if !trustedrouter.PrivateDispatchAllowed(ctx, option.Provider, option.Model, option.UpstreamModel, option.UsageType, option.ProviderAPIKey != "") {
		return fmt.Errorf("llm: private dispatch not approved")
	}
	provider := normalizeDirectProvider(option.Provider)
	if provider == "doubleword" {
		client := m.direct[provider]
		if client == nil || req == nil || option.UpstreamModel != doublewordKimi ||
			!strings.EqualFold(option.UsageType, "Credits") || option.ProviderAPIKey != "" {
			return fmt.Errorf("llm/doubleword: managed realtime Kimi route required")
		}
		return client.InvokeStreaming(ctx, req, body, out, options...)
	}
	if provider == "perceptron-inc" {
		client := m.direct[provider]
		if client == nil || req == nil || option.UpstreamModel != "perceptron-mk1.5" ||
			!strings.EqualFold(option.UsageType, "Credits") || option.ProviderAPIKey != "" {
			return fmt.Errorf("llm/perceptron-inc: reviewed managed Mk1.5 route required")
		}
		return client.InvokeStreaming(ctx, req, body, out, options...)
	}
	// A cloud provider's BYOK route carries the workspace's own credential;
	// it must never reach a managed client built on TrustedRouter's.
	if strings.TrimSpace(option.ProviderAPIKey) != "" && (provider == "amazon-bedrock" || provider == "google-vertex" || provider == "azure") {
		_, err := invokeBYOKStreaming(ctx, req, body, out, option)
		return err
	}
	if provider == "amazon-bedrock" && strings.HasPrefix(option.UpstreamModel, "us.anthropic.") {
		return m.bedrockRuntime.InvokeStreaming(ctx, req, body, out, options...)
	}
	if provider == "scaledown" || provider == "privatemode" || provider == "maple" {
		client := m.direct[provider]
		if client == nil {
			return fmt.Errorf("llm/%s: missing provider credentials", provider)
		}
		return client.InvokeStreaming(ctx, req, body, out, options...)
	}
	if googleAIStudioNeedsNativeImage(req, option) &&
		(provider == "google-ai-studio" || (provider == "gemini" && strings.TrimSpace(option.ProviderAPIKey) != "")) {
		return m.aiStudioNative.InvokeStreaming(ctx, req, body, out, options...)
	}
	// Chutes BYOK must use the same attested ML-KEM path as prepaid traffic.
	// Never let its per-workspace key fall through to the generic HTTPS
	// OpenAI-compatible adapter, which would expose prompt plaintext to the
	// Chutes API edge and silently lose the E2E guarantee.
	if provider == "chutes" && strings.TrimSpace(option.ProviderAPIKey) != "" {
		return m.chutes.InvokeStreaming(ctx, req, body, out, options...)
	}
	if handled, err := invokeBYOKStreaming(ctx, req, body, out, option); handled {
		return err
	}
	if client := m.direct[provider]; client != nil {
		return client.InvokeStreaming(ctx, req, body, out, options...)
	}
	if client := m.standardChatAdapter(provider); client != nil {
		return client.InvokeStreaming(ctx, req, body, out, options...)
	}
	switch provider {
	case "anthropic", "":
		// Empty provider falls through to anthropic for backward compatibility
		// — earlier deploys didn't always populate options.Provider, and the
		// anthropic-direct path is the safest default for Claude requests.
		return m.anthropic.InvokeStreaming(ctx, req, body, out, options...)
	case "vertex":
		return m.vertex.InvokeStreaming(ctx, req, body, out, options...)
	case "openrouter", "openrouter-exclusive":
		// The public catalog uses openrouter; older authorizations used the
		// exclusive slug. Both share the same explicitly restricted adapter.
		modelID := ""
		if req != nil {
			modelID = req.Model
		}
		if !openRouterExclusiveModelAllowed(modelID, option.UpstreamModel) {
			return fmt.Errorf("llm/openrouter-exclusive: model is not allowlisted")
		}
		return m.openRouterExclusive.InvokeStreaming(ctx, req, body, out, options...)
	case "google-vertex", "gemini":
		if provider == "google-vertex" && strings.HasPrefix(directModelID(provider, req.Model, option.UpstreamModel), "claude-") {
			if err := validateVertexClaudeCacheTTL(body); err != nil {
				return err
			}
			// The public Vertex provider hosts both publishers. Reuse its
			// global OAuth client, not the legacy `vertex` client's gateway
			// region: Claude is not served in every gateway region.
			return m.googleVertex.auth.InvokeStreaming(ctx, req, body, out, options...)
		}
		// `gemini` is the pre-split compatibility slug. It intentionally keeps
		// the old prepaid behavior (Vertex OAuth) for in-flight/replayed
		// authorizations while new control planes emit google-vertex explicitly.
		return m.googleVertex.InvokeStreaming(ctx, req, body, out, options...)
	case "kimi":
		return m.kimi.InvokeStreaming(ctx, req, body, out, options...)
	case "zai":
		return m.zai.InvokeStreaming(ctx, req, body, out, options...)
	case "tinfoil":
		// Tinfoil's TEE attestation verification happens once at boot
		// in newOpenAICompatible(); the verified TLS session pool is
		// reused per-request. See newOpenAICompatible + tinfoil_attest.go
		// for the verifier wiring.
		return m.tinfoil.InvokeStreaming(ctx, req, body, out, options...)
	case "near-ai":
		return m.nearAI.InvokeStreaming(ctx, req, body, out, options...)
	case "chutes":
		return m.chutes.InvokeStreaming(ctx, req, body, out, options...)
	case "cloudflare-workers-ai":
		return m.cloudflareWorkersAI.InvokeStreaming(ctx, req, body, out, options...)
	case "databricks":
		if service, ok := databricksUnityModel(option.UpstreamModel); ok && m.databricksUnity != nil {
			option.UpstreamModel = service
			return m.databricksUnity.InvokeStreaming(ctx, req, body, out, option)
		}
		return m.databricks.InvokeStreaming(ctx, req, body, out, options...)
	case "zero-g":
		return m.zeroG.InvokeStreaming(ctx, req, body, out, options...)
	case "azure":
		return m.azure.InvokeStreaming(ctx, req, body, out, options...)
	case "cohere":
		return m.cohere.InvokeStreaming(ctx, req, body, out, options...)
	default:
		return fmt.Errorf("llm/multi: unsupported provider %q (provider is not compiled or its prepaid credential is unavailable)", provider)
	}
}

// These managed text routes use their configured OpenAI-compatible client
// without a second dispatcher. Both ordinary and strict selection use it.
func (m *multiClient) standardChatAdapter(provider string) *openAICompatibleClient {
	switch provider {
	case "openai":
		return m.openai
	case "google-ai-studio":
		return m.googleAIStudio
	case "cerebras":
		return m.cerebras
	case "deepseek":
		return m.deepseek
	case "mistral":
		return m.mistral
	case "together":
		return m.together
	case "fireworks":
		return m.fireworks
	case "grok":
		return m.grok
	case "novita":
		return m.novita
	case "phala":
		return m.phala
	case "siliconflow":
		return m.siliconflow
	case "venice":
		return m.venice
	case "parasail":
		return m.parasail
	case "lightning":
		return m.lightning
	case "gmi":
		return m.gmi
	case "deepinfra":
		return m.deepinfra
	case "friendli":
		return m.friendli
	case "baseten":
		return m.baseten
	case "telnyx":
		return m.telnyx
	case "thinkingmachines":
		return m.thinkingmachines
	case "wafer":
		return m.wafer
	case "crusoe":
		return m.crusoe
	case "makora":
		return m.makora
	case "nebius":
		return m.nebius
	case "minimax":
		return m.minimax
	case "digitalocean":
		return m.digitalocean
	case "inceptron":
		return m.inceptron
	case "morph":
		return m.morph
	case "atlas-cloud":
		return m.atlasCloud
	case "streamlake":
		return m.streamLake
	case "neurometric":
		return m.neurometric
	case "pearl":
		return m.pearl
	case "engy":
		return m.engy
	case "stepfun":
		return m.stepfun
	case "relace":
		return m.relace
	case "alibaba":
		return m.alibaba
	case "xiaomi":
		return m.xiaomi
	default:
		return nil
	}
}

var compiledDirectChatSpecs = func() map[string]directproviders.Spec {
	specs := make(map[string]directproviders.Spec)
	for _, spec := range compiledEgressSpecs() {
		if !spec.MediaOnly {
			specs[spec.Provider] = spec
		}
	}
	return specs
}()

func newBootstrapDirectClients(keys map[string]string) map[string]*openAICompatibleClient {
	clients := make(map[string]*openAICompatibleClient)
	for rawProvider, apiKey := range keys {
		provider := strings.TrimSpace(rawProvider)
		spec, ok := compiledDirectChatSpecs[provider]
		if !ok || strings.TrimSpace(apiKey) == "" {
			continue
		}
		if provider == "perceptron-inc" && strings.HasPrefix(strings.TrimSpace(apiKey), "pct-") {
			continue
		}
		clients[provider] = newOpenAICompatibleAt(provider, spec.BaseURL, apiKey)
	}
	return clients
}
