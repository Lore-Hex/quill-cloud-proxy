//go:build cloud_gcp

// Package bootstrap: GCP Confidential Space variant.
//
// See bootstrap_aws.go for the per-cloud-file layout pattern this
// package follows. Each cloud has its own bootstrap_<cloud>.go with a
// matching `//go:build` tag; the linker picks one at compile time
// based on the `-tags cloud_<cloud>` build flag.
//
// Trust posture differs from the AWS variant in an important way:
//
// AWS:
//
//	The parent (a separate process on the EC2 host) reads the sealed
//	device blob from S3 + KMS-decrypts on behalf of the enclave, then
//	ships plaintext over vsock. The parent therefore *sees* the device
//	list and the Bedrock credentials in plaintext for ~ms at boot.
//	V1 trust caveat documented on the trust page.
//
// GCP:
//
//	The workload IS the only thing on the box (Confidential Space is a
//	single-container model — no sidecar, no parent). It calls Google
//	Secret Manager directly via the metadata-server-issued workload
//	identity token. The KMS attestation condition gates secret access
//	to "only an attested workload at the published image digest can
//	read this secret" — strictly stronger than the V1 AWS posture.
//
// Wire layout:
//  1. GET http://metadata.google.internal/computeMetadata/v1/instance/
//     service-accounts/default/identity?audience=...
//     → returns an OIDC ID token (NOT an access token; see attestation_gcp.go).
//  2. GET .../instance/service-accounts/default/token
//     → returns an access token usable as a Bearer.
//  3. GET https://secretmanager.googleapis.com/v1/projects/$PROJECT/
//     secrets/$NAME/versions/latest:access  Authorization: Bearer ...
//     → returns {"payload":{"data":"<base64>"}}
//
// Required env (set in the workload spec / Confidential Space metadata):
//
//	QUILL_GCP_PROJECT_ID         e.g. "quill-cloud-proxy"
//	QUILL_DEVICE_KEYS_SECRET     name of the secret holding the device-key JSON
//	QUILL_OPENROUTER_SECRET      name of the OpenRouter key secret (llm_openrouter and Muse-on-multi)
//	QUILL_ANTHROPIC_SECRET       name of the secret holding the direct Anthropic API key (llm_anthropic builds)
//	QUILL_OPENAI_SECRET          name of the secret holding the OpenAI API key (llm_multi builds)
//	QUILL_OPENAI_VIDEO_SECRET    optional separate OpenAI Sora key; the text key may be ZDR-restricted
//	QUILL_GEMINI_SECRET          name of the secret holding the Gemini API key (llm_multi builds)
//	QUILL_CEREBRAS_SECRET        name of the secret holding the Cerebras API key (llm_multi builds)
//	QUILL_DEEPSEEK_SECRET        name of the secret holding the DeepSeek API key (llm_multi builds)
//	QUILL_MISTRAL_SECRET         name of the secret holding the Mistral API key (llm_multi builds)
//	QUILL_FIREWORKS_SECRET       name of the secret holding the Fireworks API key (llm_multi builds)
//	QUILL_FRIENDLI_SECRET        name of the secret holding the Friendli API key (llm_multi builds)
//	QUILL_BASETEN_SECRET         name of the secret holding the Baseten API key (llm_multi builds)
//	QUILL_TELNYX_SECRET          name of the secret holding the Telnyx API key (llm_multi builds)
//	QUILL_WAFER_SECRET           name of the secret holding the Wafer API key (llm_multi builds)
//	QUILL_CRUSOE_SECRET          name of the secret holding the Crusoe API key (llm_multi builds)
//	QUILL_MAKORA_SECRET          name of the secret holding the Makora API key (llm_multi builds)
//	QUILL_NEUROMETRIC_SECRET     name of the secret holding the Neurometric API key (llm_multi builds)
//	QUILL_ENGY_SECRET            name of the secret holding the Engy API key (llm_multi builds)
//	QUILL_STEPFUN_SECRET         name of the secret holding the StepFun API key (llm_multi builds)
//	QUILL_RELACE_SECRET          name of the secret holding the Relace API key (llm_multi builds)
//	QUILL_DECART_SECRET          name of the secret holding the Decart API key (image generation)
//	QUILL_RECRAFT_SECRET         name of the secret holding the Recraft API key (image generation)
//	QUILL_BFL_SECRET             name of the secret holding the Black Forest Labs API key (image generation)
//	QUILL_ZERO_G_SECRET          name of the secret holding the unrestricted 0G router API key (llm_multi builds)
//	QUILL_ALIBABA_SECRET         name of the secret holding the Alibaba Model Studio API key (llm_multi builds)
//	QUILL_AZURE_SECRET           name of the Azure AI Foundry account key (llm_multi builds)
//	QUILL_LTX_SECRET             name of the secret holding the LTX API key (llm_multi builds)
//	QUILL_RUNWAY_SECRET          name of the secret holding the Runway API key (llm_multi builds)
//	QUILL_KLING_SECRET           name of the secret holding the Kling API key (llm_multi builds)
//	QUILL_SYNTH_PANEL_PROMPT_SECRET           name of the secret holding the default synth panel prompt
//	QUILL_SYNTH_SYNTHESIS_PROMPT_SECRET       name of the secret holding the default synth synthesis prompt
//	QUILL_SYNTH_CODE_PANEL_PROMPT_SECRET      name of the secret holding the synth-code panel prompt
//	QUILL_SYNTH_CODE_SYNTHESIS_PROMPT_SECRET  name of the secret holding the synth-code synthesis prompt
//	QUILL_ADVISOR_WORKER_PROMPT_SECRET        name of the secret holding the advisor worker prompt
//	QUILL_ADVISOR_PROMPT_SECRET               name of the secret holding the advisor prompt
//	QUILL_TRUSTEDROUTER_INTERNAL_SECRET optional Secret Manager secret name
//	QUILL_SPEND_LEASE_SHADOW             "on" enables Stage A shadow protocol
//	SPEND_LEASE_LOCAL_ADMISSION           "on" enables Stage C local admission
//	QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET optional issuer-manifest secret name
package bootstrap

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/shadowobserve"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/directproviders"
	"github.com/Lore-Hex/quill-cloud-proxy/enclave-go/internal/types"
)

const (
	metadataTokenURL  = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token" // #nosec G101 -- metadata endpoint URL, not a secret.
	secretManagerHost = "secretmanager.googleapis.com"
)

// Fetch builds BootstrapData by pulling secrets from Google Secret
// Manager. Returns an error if the workload is missing the env vars
// (so a misconfigured deploy fails loudly instead of silently running
// with no devices).
func Fetch(ctx context.Context) (*types.BootstrapData, error) {
	speculationMode, err := shadowobserve.ParseMode(os.Getenv("QUILL_SPECULATIVE_PROVIDER_MODE"))
	if err != nil {
		return nil, err
	}
	project := os.Getenv("QUILL_GCP_PROJECT_ID")
	if project == "" {
		return nil, fmt.Errorf("bootstrap/gcp: QUILL_GCP_PROJECT_ID not set")
	}
	devicesSecret := os.Getenv("QUILL_DEVICE_KEYS_SECRET")
	if devicesSecret == "" {
		return nil, fmt.Errorf("bootstrap/gcp: QUILL_DEVICE_KEYS_SECRET not set")
	}
	spendLeaseShadow := strings.EqualFold(strings.TrimSpace(os.Getenv("QUILL_SPEND_LEASE_SHADOW")), "on")
	spendLeaseLocalAdmission := strings.EqualFold(strings.TrimSpace(os.Getenv("SPEND_LEASE_LOCAL_ADMISSION")), "on")
	spendLeaseConfigSecret := ""
	if speculationMode == shadowobserve.Shadow {
		spendLeaseShadow = false
		spendLeaseLocalAdmission = false
	}
	if spendLeaseShadow || spendLeaseLocalAdmission {
		spendLeaseConfigSecret = strings.TrimSpace(os.Getenv("QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET"))
	}
	// Each build target needs at least one provider secret set, but bootstrap
	// doesn't know which build it's serving — so we fetch whatever env vars
	// happen to be set. multi builds can set multiple at once; single-backend
	// builds set exactly one. Failing loud below if literally none are set.
	openrouterSecret := os.Getenv("QUILL_OPENROUTER_SECRET")
	anthropicSecret := os.Getenv("QUILL_ANTHROPIC_SECRET")
	openaiSecret := os.Getenv("QUILL_OPENAI_SECRET")
	openaiVideoSecret := os.Getenv("QUILL_OPENAI_VIDEO_SECRET")
	geminiSecret := os.Getenv("QUILL_GEMINI_SECRET")
	cerebrasSecret := os.Getenv("QUILL_CEREBRAS_SECRET")
	deepseekSecret := os.Getenv("QUILL_DEEPSEEK_SECRET")
	mistralSecret := os.Getenv("QUILL_MISTRAL_SECRET")
	kimiSecret := os.Getenv("QUILL_KIMI_SECRET")
	zaiSecret := os.Getenv("QUILL_ZAI_SECRET")
	togetherSecret := os.Getenv("QUILL_TOGETHER_SECRET")
	fireworksSecret := os.Getenv("QUILL_FIREWORKS_SECRET")
	cohereSecret := os.Getenv("QUILL_COHERE_SECRET")
	voyageSecret := os.Getenv("QUILL_VOYAGE_SECRET")
	grokSecret := os.Getenv("QUILL_GROK_SECRET")
	novitaSecret := os.Getenv("QUILL_NOVITA_SECRET")
	phalaSecret := os.Getenv("QUILL_PHALA_SECRET")
	siliconflowSecret := os.Getenv("QUILL_SILICONFLOW_SECRET")
	tinfoilSecret := os.Getenv("QUILL_TINFOIL_SECRET")
	nearAISecret := os.Getenv("QUILL_NEAR_AI_SECRET")
	veniceSecret := os.Getenv("QUILL_VENICE_SECRET")
	// 2026-05-11 batch: parasail / lightning / gmi / deepinfra
	parasailSecret := os.Getenv("QUILL_PARASAIL_SECRET")
	lightningSecret := os.Getenv("QUILL_LIGHTNING_SECRET")
	gmiSecret := os.Getenv("QUILL_GMI_SECRET")
	deepinfraSecret := os.Getenv("QUILL_DEEPINFRA_SECRET")
	friendliSecret := os.Getenv("QUILL_FRIENDLI_SECRET")
	basetenSecret := os.Getenv("QUILL_BASETEN_SECRET")
	telnyxSecret := os.Getenv("QUILL_TELNYX_SECRET")
	thinkingMachinesSecret := os.Getenv("QUILL_THINKING_MACHINES_SECRET")
	waferSecret := os.Getenv("QUILL_WAFER_SECRET")
	crusoeSecret := os.Getenv("QUILL_CRUSOE_SECRET")
	makoraSecret := os.Getenv("QUILL_MAKORA_SECRET")
	nebiusSecret := os.Getenv("QUILL_NEBIUS_SECRET")
	minimaxSecret := os.Getenv("QUILL_MINIMAX_SECRET")
	minimaxStandbySecret := os.Getenv("QUILL_MINIMAX_STANDBY_SECRET")
	falStandbySecret := os.Getenv("QUILL_FAL_STANDBY_SECRET")
	chutesSecret := os.Getenv("QUILL_CHUTES_SECRET")
	digitalOceanSecret := os.Getenv("QUILL_DIGITALOCEAN_SECRET")
	cloudflareWorkersAISecret := os.Getenv("QUILL_CLOUDFLARE_WORKERS_AI_SECRET")
	cloudflareWorkersAIAccountID := strings.TrimSpace(os.Getenv("QUILL_CLOUDFLARE_WORKERS_AI_ACCOUNT_ID"))
	inceptronSecret := os.Getenv("QUILL_INCEPTRON_SECRET")
	morphSecret := os.Getenv("QUILL_MORPH_SECRET")
	atlasCloudSecret := os.Getenv("QUILL_ATLAS_CLOUD_SECRET")
	streamLakeSecret := os.Getenv("QUILL_STREAMLAKE_SECRET")
	neurometricSecret := os.Getenv("QUILL_NEUROMETRIC_SECRET")
	pearlSecret := os.Getenv("QUILL_PEARL_SECRET")
	engySecret := os.Getenv("QUILL_ENGY_SECRET")
	stepfunSecret := os.Getenv("QUILL_STEPFUN_SECRET")
	relaceSecret := os.Getenv("QUILL_RELACE_SECRET")
	decartSecret := os.Getenv("QUILL_DECART_SECRET")
	recraftSecret := os.Getenv("QUILL_RECRAFT_SECRET")
	bflSecret := os.Getenv("QUILL_BFL_SECRET")
	databricksSecret := os.Getenv("QUILL_DATABRICKS_SECRET")
	databricksUnitySecret := os.Getenv("QUILL_DATABRICKS_UNITY_SECRET")
	databricksHostSecret := os.Getenv("QUILL_DATABRICKS_HOST_SECRET")
	zeroGSecret := os.Getenv("QUILL_ZERO_G_SECRET")
	alibabaSecret := os.Getenv("QUILL_ALIBABA_SECRET")
	azureSecret := os.Getenv("QUILL_AZURE_SECRET")
	ltxSecret := os.Getenv("QUILL_LTX_SECRET")
	runwaySecret := os.Getenv("QUILL_RUNWAY_SECRET")
	klingSecret := os.Getenv("QUILL_KLING_SECRET")
	xiaomiSecret := os.Getenv("QUILL_XIAOMI_SECRET")
	exaSecret := os.Getenv("QUILL_EXA_SECRET")
	contextDevSecret := os.Getenv("QUILL_CONTEXT_DEV_SECRET")
	nimblewaySecret := os.Getenv("QUILL_NIMBLEWAY_SECRET")
	synthPanelPromptSecret := os.Getenv("QUILL_SYNTH_PANEL_PROMPT_SECRET")
	synthSynthesisPromptSecret := os.Getenv("QUILL_SYNTH_SYNTHESIS_PROMPT_SECRET")
	synthCodePanelPromptSecret := os.Getenv("QUILL_SYNTH_CODE_PANEL_PROMPT_SECRET")
	synthCodeSynthesisPromptSecret := os.Getenv("QUILL_SYNTH_CODE_SYNTHESIS_PROMPT_SECRET")
	advisorWorkerPromptSecret := firstSet(
		os.Getenv("QUILL_ADVISOR_WORKER_PROMPT_SECRET"),
		os.Getenv("QUILL_SOCRATES_WORKER_PROMPT_SECRET"),
	)
	advisorPromptSecret := firstSet(
		os.Getenv("QUILL_ADVISOR_PROMPT_SECRET"),
		os.Getenv("QUILL_SOCRATES_ADVISOR_PROMPT_SECRET"),
	)
	directProviderSecretNames, err := resolveDirectProviderSecretNames("bootstrap/gcp")
	if err != nil {
		return nil, err
	}
	if !anySet(
		openrouterSecret,
		anthropicSecret,
		openaiSecret,
		openaiVideoSecret,
		geminiSecret,
		cerebrasSecret,
		deepseekSecret,
		mistralSecret,
		kimiSecret,
		zaiSecret,
		togetherSecret,
		fireworksSecret,
		cohereSecret,
		voyageSecret,
		grokSecret,
		novitaSecret,
		phalaSecret,
		siliconflowSecret,
		tinfoilSecret,
		nearAISecret,
		veniceSecret,
		parasailSecret,
		lightningSecret,
		gmiSecret,
		deepinfraSecret,
		friendliSecret,
		basetenSecret,
		telnyxSecret,
		thinkingMachinesSecret,
		waferSecret,
		crusoeSecret,
		makoraSecret,
		nebiusSecret,
		minimaxSecret,
		chutesSecret,
		digitalOceanSecret,
		cloudflareWorkersAISecret,
		inceptronSecret,
		morphSecret,
		atlasCloudSecret,
		streamLakeSecret,
		neurometricSecret,
		pearlSecret,
		engySecret,
		stepfunSecret,
		relaceSecret,
		decartSecret,
		recraftSecret,
		bflSecret,
		databricksSecret,
		databricksUnitySecret,
		zeroGSecret,
		alibabaSecret,
		azureSecret,
		ltxSecret,
		runwaySecret,
		klingSecret,
		xiaomiSecret,
	) && len(directProviderSecretNames) == 0 {
		return nil, fmt.Errorf("bootstrap/gcp: at least one provider secret env must be set")
	}

	httpc := &http.Client{Timeout: 10 * time.Second}

	token, err := fetchAccessToken(ctx, httpc)
	if err != nil {
		return nil, err
	}

	devicesJSON, err := fetchSecret(ctx, httpc, token, project, devicesSecret)
	if err != nil {
		return nil, fmt.Errorf("bootstrap/gcp: device-keys: %w", err)
	}
	var devices []types.DeviceConfig
	if err := json.Unmarshal(devicesJSON, &devices); err != nil {
		return nil, fmt.Errorf("bootstrap/gcp: parse device-keys JSON: %w", err)
	}
	directProviderAPIKeys, err := fetchDirectProviderAPIKeys(
		ctx,
		httpc,
		token,
		project,
		directProviderSecretNames,
	)
	if err != nil {
		return nil, err
	}

	var openrouterKey []byte
	if openrouterSecret != "" {
		openrouterKey, err = fetchSecret(ctx, httpc, token, project, openrouterSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: openrouter key: %w", err)
		}
	}
	var anthropicKey []byte
	if anthropicSecret != "" {
		anthropicKey, err = fetchSecret(ctx, httpc, token, project, anthropicSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: anthropic key: %w", err)
		}
	}
	var openaiKey []byte
	if openaiSecret != "" {
		openaiKey, err = fetchSecret(ctx, httpc, token, project, openaiSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: openai key: %w", err)
		}
	}
	var openaiVideoKey []byte
	if openaiVideoSecret != "" {
		openaiVideoKey, err = fetchSecret(ctx, httpc, token, project, openaiVideoSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: openai video key: %w", err)
		}
	}
	var geminiKey []byte
	if geminiSecret != "" {
		geminiKey, err = fetchSecret(ctx, httpc, token, project, geminiSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: gemini key: %w", err)
		}
	}
	var cerebrasKey []byte
	if cerebrasSecret != "" {
		cerebrasKey, err = fetchSecret(ctx, httpc, token, project, cerebrasSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: cerebras key: %w", err)
		}
	}
	var deepseekKey []byte
	if deepseekSecret != "" {
		deepseekKey, err = fetchSecret(ctx, httpc, token, project, deepseekSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: deepseek key: %w", err)
		}
	}
	var mistralKey []byte
	if mistralSecret != "" {
		mistralKey, err = fetchSecret(ctx, httpc, token, project, mistralSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: mistral key: %w", err)
		}
	}
	var kimiKey []byte
	if kimiSecret != "" {
		kimiKey, err = fetchSecret(ctx, httpc, token, project, kimiSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: kimi key: %w", err)
		}
	}
	var zaiKey []byte
	if zaiSecret != "" {
		zaiKey, err = fetchSecret(ctx, httpc, token, project, zaiSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: zai key: %w", err)
		}
	}
	var togetherKey []byte
	if togetherSecret != "" {
		togetherKey, err = fetchSecret(ctx, httpc, token, project, togetherSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: together key: %w", err)
		}
	}
	var fireworksKey []byte
	if fireworksSecret != "" {
		fireworksKey, err = fetchSecret(ctx, httpc, token, project, fireworksSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: fireworks key: %w", err)
		}
	}
	var cohereKey []byte
	if cohereSecret != "" {
		cohereKey, err = fetchSecret(ctx, httpc, token, project, cohereSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: cohere key: %w", err)
		}
	}
	var voyageKey []byte
	if voyageSecret != "" {
		voyageKey, err = fetchSecret(ctx, httpc, token, project, voyageSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: voyage key: %w", err)
		}
	}
	var grokKey []byte
	if grokSecret != "" {
		grokKey, err = fetchSecret(ctx, httpc, token, project, grokSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: grok key: %w", err)
		}
	}
	var novitaKey []byte
	if novitaSecret != "" {
		novitaKey, err = fetchSecret(ctx, httpc, token, project, novitaSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: novita key: %w", err)
		}
	}
	var phalaKey []byte
	if phalaSecret != "" {
		phalaKey, err = fetchSecret(ctx, httpc, token, project, phalaSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: phala key: %w", err)
		}
	}
	var siliconflowKey []byte
	if siliconflowSecret != "" {
		siliconflowKey, err = fetchSecret(ctx, httpc, token, project, siliconflowSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: siliconflow key: %w", err)
		}
	}
	var tinfoilKey []byte
	if tinfoilSecret != "" {
		tinfoilKey, err = fetchSecret(ctx, httpc, token, project, tinfoilSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: tinfoil key: %w", err)
		}
	}
	var nearAIKey []byte
	if nearAISecret != "" {
		nearAIKey, err = fetchSecret(ctx, httpc, token, project, nearAISecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: near ai key: %w", err)
		}
	}
	var veniceKey []byte
	if veniceSecret != "" {
		veniceKey, err = fetchSecret(ctx, httpc, token, project, veniceSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: venice key: %w", err)
		}
	}
	var parasailKey []byte
	if parasailSecret != "" {
		parasailKey, err = fetchSecret(ctx, httpc, token, project, parasailSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: parasail key: %w", err)
		}
	}
	var lightningKey []byte
	if lightningSecret != "" {
		lightningKey, err = fetchSecret(ctx, httpc, token, project, lightningSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: lightning key: %w", err)
		}
	}
	var gmiKey []byte
	if gmiSecret != "" {
		gmiKey, err = fetchSecret(ctx, httpc, token, project, gmiSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: gmi key: %w", err)
		}
	}
	var deepinfraKey []byte
	if deepinfraSecret != "" {
		deepinfraKey, err = fetchSecret(ctx, httpc, token, project, deepinfraSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: deepinfra key: %w", err)
		}
	}
	var friendliKey []byte
	if friendliSecret != "" {
		friendliKey, err = fetchSecret(ctx, httpc, token, project, friendliSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: friendli key: %w", err)
		}
	}
	var basetenKey []byte
	if basetenSecret != "" {
		basetenKey, err = fetchSecret(ctx, httpc, token, project, basetenSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: baseten key: %w", err)
		}
	}
	var telnyxKey []byte
	if telnyxSecret != "" {
		telnyxKey, err = fetchSecret(ctx, httpc, token, project, telnyxSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: telnyx key: %w", err)
		}
	}
	var thinkingMachinesKey []byte
	if thinkingMachinesSecret != "" {
		thinkingMachinesKey, err = fetchSecret(ctx, httpc, token, project, thinkingMachinesSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: thinking machines key: %w", err)
		}
	}
	var waferKey []byte
	if waferSecret != "" {
		waferKey, err = fetchSecret(ctx, httpc, token, project, waferSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: wafer key: %w", err)
		}
	}
	var crusoeKey []byte
	if crusoeSecret != "" {
		crusoeKey, err = fetchSecret(ctx, httpc, token, project, crusoeSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: crusoe key: %w", err)
		}
	}
	var makoraKey []byte
	if makoraSecret != "" {
		makoraKey, err = fetchSecret(ctx, httpc, token, project, makoraSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: makora key: %w", err)
		}
	}
	var nebiusKey []byte
	if nebiusSecret != "" {
		nebiusKey, err = fetchSecret(ctx, httpc, token, project, nebiusSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: nebius key: %w", err)
		}
	}
	var minimaxKey []byte
	if minimaxSecret != "" {
		minimaxKey, err = fetchSecret(ctx, httpc, token, project, minimaxSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: minimax key: %w", err)
		}
	}
	var chutesKey []byte
	var minimaxStandby, falStandby []byte
	if minimaxStandbySecret != "" {
		minimaxStandby, err = fetchSecret(ctx, httpc, token, project, minimaxStandbySecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: minimax standby: %w", err)
		}
	}
	if falStandbySecret != "" {
		falStandby, err = fetchSecret(ctx, httpc, token, project, falStandbySecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: fal standby: %w", err)
		}
	}
	if chutesSecret != "" {
		chutesKey, err = fetchSecret(ctx, httpc, token, project, chutesSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: chutes key: %w", err)
		}
	}
	var digitalOceanKey []byte
	if digitalOceanSecret != "" {
		digitalOceanKey, err = fetchSecret(ctx, httpc, token, project, digitalOceanSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: digitalocean key: %w", err)
		}
	}
	var cloudflareWorkersAIKey []byte
	if cloudflareWorkersAISecret != "" {
		cloudflareWorkersAIKey, err = fetchSecret(ctx, httpc, token, project, cloudflareWorkersAISecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: cloudflare workers ai key: %w", err)
		}
		if cloudflareWorkersAIAccountID == "" {
			return nil, fmt.Errorf("bootstrap/gcp: QUILL_CLOUDFLARE_WORKERS_AI_ACCOUNT_ID not set")
		}
	}
	var inceptronKey []byte
	if inceptronSecret != "" {
		inceptronKey, err = fetchSecret(ctx, httpc, token, project, inceptronSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: inceptron key: %w", err)
		}
	}
	var morphKey []byte
	if morphSecret != "" {
		morphKey, err = fetchSecret(ctx, httpc, token, project, morphSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: morph key: %w", err)
		}
	}
	var atlasCloudKey []byte
	if atlasCloudSecret != "" {
		atlasCloudKey, err = fetchSecret(ctx, httpc, token, project, atlasCloudSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: atlas cloud key: %w", err)
		}
	}
	var streamLakeKey []byte
	if streamLakeSecret != "" {
		streamLakeKey, err = fetchSecret(ctx, httpc, token, project, streamLakeSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: streamlake key: %w", err)
		}
	}
	var neurometricKey []byte
	if neurometricSecret != "" {
		neurometricKey, err = fetchSecret(ctx, httpc, token, project, neurometricSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: neurometric key: %w", err)
		}
	}
	var pearlKey []byte
	if pearlSecret != "" {
		pearlKey, err = fetchSecret(ctx, httpc, token, project, pearlSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: pearl key: %w", err)
		}
	}
	var engyKey []byte
	if engySecret != "" {
		engyKey, err = fetchSecret(ctx, httpc, token, project, engySecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: engy key: %w", err)
		}
	}
	var stepfunKey []byte
	if stepfunSecret != "" {
		stepfunKey, err = fetchSecret(ctx, httpc, token, project, stepfunSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: stepfun key: %w", err)
		}
	}
	var relaceKey []byte
	if relaceSecret != "" {
		relaceKey, err = fetchSecret(ctx, httpc, token, project, relaceSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: relace key: %w", err)
		}
	}
	var decartKey []byte
	if decartSecret != "" {
		decartKey, err = fetchSecret(ctx, httpc, token, project, decartSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: decart key: %w", err)
		}
	}
	var recraftKey []byte
	if recraftSecret != "" {
		recraftKey, err = fetchSecret(ctx, httpc, token, project, recraftSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: recraft key: %w", err)
		}
	}
	var bflKey []byte
	if bflSecret != "" {
		bflKey, err = fetchSecret(ctx, httpc, token, project, bflSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: bfl key: %w", err)
		}
	}
	var databricksToken []byte
	if databricksSecret != "" {
		databricksToken, err = fetchSecret(ctx, httpc, token, project, databricksSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: databricks token: %w", err)
		}
	}
	var databricksHost []byte
	var databricksUnityToken []byte
	if databricksUnitySecret != "" {
		databricksUnityToken, err = fetchSecret(ctx, httpc, token, project, databricksUnitySecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: databricks unity token: %w", err)
		}
	}
	if databricksHostSecret != "" {
		databricksHost, err = fetchSecret(ctx, httpc, token, project, databricksHostSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: databricks host: %w", err)
		}
	}
	var zeroGKey []byte
	if zeroGSecret != "" {
		zeroGKey, err = fetchSecret(ctx, httpc, token, project, zeroGSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: 0g private computer key: %w", err)
		}
	}
	var alibabaKey []byte
	if alibabaSecret != "" {
		alibabaKey, err = fetchSecret(ctx, httpc, token, project, alibabaSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: alibaba key: %w", err)
		}
	}
	var azureKey []byte
	if azureSecret != "" {
		azureKey, err = fetchSecret(ctx, httpc, token, project, azureSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: azure key: %w", err)
		}
	}
	var ltxKey []byte
	if ltxSecret != "" {
		ltxKey, err = fetchSecret(ctx, httpc, token, project, ltxSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: ltx key: %w", err)
		}
	}
	var runwayKey []byte
	if runwaySecret != "" {
		runwayKey, err = fetchSecret(ctx, httpc, token, project, runwaySecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: runway key: %w", err)
		}
	}
	var klingKey []byte
	if klingSecret != "" {
		klingKey, err = fetchSecret(ctx, httpc, token, project, klingSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: kling key: %w", err)
		}
	}
	var xiaomiKey []byte
	if xiaomiSecret != "" {
		xiaomiKey, err = fetchSecret(ctx, httpc, token, project, xiaomiSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: xiaomi key: %w", err)
		}
	}
	var exaKey []byte
	if exaSecret != "" {
		exaKey, err = fetchSecret(ctx, httpc, token, project, exaSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: exa key: %w", err)
		}
	}
	var nimblewayKey []byte
	if nimblewaySecret != "" {
		nimblewayKey, err = fetchSecret(ctx, httpc, token, project, nimblewaySecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: nimbleway key: %w", err)
		}
	}
	var synthPanelPrompt []byte
	var contextDevKey []byte
	if contextDevSecret != "" {
		contextDevKey, err = fetchSecret(ctx, httpc, token, project, contextDevSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: context.dev key: %w", err)
		}
	}
	if synthPanelPromptSecret != "" {
		synthPanelPrompt, err = fetchSecret(ctx, httpc, token, project, synthPanelPromptSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: synth panel prompt: %w", err)
		}
	}
	var synthSynthesisPrompt []byte
	if synthSynthesisPromptSecret != "" {
		synthSynthesisPrompt, err = fetchSecret(ctx, httpc, token, project, synthSynthesisPromptSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: synth synthesis prompt: %w", err)
		}
	}
	var synthCodePanelPrompt []byte
	if synthCodePanelPromptSecret != "" {
		synthCodePanelPrompt, err = fetchSecret(ctx, httpc, token, project, synthCodePanelPromptSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: synth-code panel prompt: %w", err)
		}
	}
	var synthCodeSynthesisPrompt []byte
	if synthCodeSynthesisPromptSecret != "" {
		synthCodeSynthesisPrompt, err = fetchSecret(ctx, httpc, token, project, synthCodeSynthesisPromptSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: synth-code synthesis prompt: %w", err)
		}
	}
	var advisorWorkerPrompt []byte
	if advisorWorkerPromptSecret != "" {
		advisorWorkerPrompt, err = fetchSecret(ctx, httpc, token, project, advisorWorkerPromptSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: advisor worker prompt: %w", err)
		}
	}
	var advisorPrompt []byte
	if advisorPromptSecret != "" {
		advisorPrompt, err = fetchSecret(ctx, httpc, token, project, advisorPromptSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: advisor prompt: %w", err)
		}
	}
	var internalGatewayToken string
	if internalSecret := os.Getenv("QUILL_TRUSTEDROUTER_INTERNAL_SECRET"); internalSecret != "" {
		value, err := fetchSecret(ctx, httpc, token, project, internalSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: trustedrouter internal token: %w", err)
		}
		internalGatewayToken = string(value)
	}
	var spendLeaseIssuerConfig []byte
	var spendLeaseConfigError string
	if spendLeaseShadow || spendLeaseLocalAdmission {
		if spendLeaseConfigSecret == "" {
			spendLeaseConfigError = "QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET not set"
		} else {
			spendLeaseIssuerConfig, err = fetchSecret(ctx, httpc, token, project, spendLeaseConfigSecret)
			if err != nil {
				spendLeaseConfigError = fmt.Sprintf("issuer config: %v", err)
				spendLeaseIssuerConfig = nil
			}
		}
	}
	// "<kid>:<hmac>" for the fallback ACME CA (see types.ACMEFallbackEAB).
	// Optional, same shape as the internal token above: unset env means no
	// fallback EAB; a SET env with a missing secret fails the boot loudly.
	var acmeFallbackEAB string
	if eabSecret := os.Getenv("QUILL_ACME_FALLBACK_EAB_SECRET"); eabSecret != "" {
		value, err := fetchSecret(ctx, httpc, token, project, eabSecret)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: acme fallback eab: %w", err)
		}
		acmeFallbackEAB = string(value)
	}

	// TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS: JSON {"kid":"issuer~base64url_key"}; empty disables negotiation.
	data := &types.BootstrapData{
		Devices:                      devices,
		Region:                       os.Getenv("QUILL_GCP_REGION"),
		OpenRouterAPIKey:             strings.TrimSpace(string(openrouterKey)),
		AnthropicAPIKey:              strings.TrimSpace(string(anthropicKey)),
		OpenAIAPIKey:                 strings.TrimSpace(string(openaiKey)),
		OpenAIVideoAPIKey:            strings.TrimSpace(string(openaiVideoKey)),
		GeminiAPIKey:                 strings.TrimSpace(string(geminiKey)),
		CerebrasAPIKey:               strings.TrimSpace(string(cerebrasKey)),
		DeepSeekAPIKey:               strings.TrimSpace(string(deepseekKey)),
		MistralAPIKey:                strings.TrimSpace(string(mistralKey)),
		KimiAPIKey:                   strings.TrimSpace(string(kimiKey)),
		ZAIAPIKey:                    strings.TrimSpace(string(zaiKey)),
		TogetherAPIKey:               strings.TrimSpace(string(togetherKey)),
		FireworksAPIKey:              strings.TrimSpace(string(fireworksKey)),
		CohereAPIKey:                 strings.TrimSpace(string(cohereKey)),
		VoyageAPIKey:                 strings.TrimSpace(string(voyageKey)),
		GrokAPIKey:                   strings.TrimSpace(string(grokKey)),
		NovitaAPIKey:                 strings.TrimSpace(string(novitaKey)),
		PhalaAPIKey:                  strings.TrimSpace(string(phalaKey)),
		SiliconFlowAPIKey:            strings.TrimSpace(string(siliconflowKey)),
		TinfoilAPIKey:                strings.TrimSpace(string(tinfoilKey)),
		NearAIAPIKey:                 strings.TrimSpace(string(nearAIKey)),
		VeniceAPIKey:                 strings.TrimSpace(string(veniceKey)),
		ParasailAPIKey:               strings.TrimSpace(string(parasailKey)),
		LightningAPIKey:              strings.TrimSpace(string(lightningKey)),
		GMIAPIKey:                    strings.TrimSpace(string(gmiKey)),
		DeepInfraAPIKey:              strings.TrimSpace(string(deepinfraKey)),
		FriendliAPIKey:               strings.TrimSpace(string(friendliKey)),
		BasetenAPIKey:                strings.TrimSpace(string(basetenKey)),
		TelnyxAPIKey:                 strings.TrimSpace(string(telnyxKey)),
		ThinkingMachinesAPIKey:       strings.TrimSpace(string(thinkingMachinesKey)),
		WaferAPIKey:                  strings.TrimSpace(string(waferKey)),
		CrusoeAPIKey:                 strings.TrimSpace(string(crusoeKey)),
		MakoraAPIKey:                 strings.TrimSpace(string(makoraKey)),
		NebiusAPIKey:                 strings.TrimSpace(string(nebiusKey)),
		MiniMaxAPIKey:                strings.TrimSpace(string(minimaxKey)),
		MiniMaxStandbyKey:            strings.TrimSpace(string(minimaxStandby)),
		FALStandbyKey:                strings.TrimSpace(string(falStandby)),
		ChutesAPIKey:                 strings.TrimSpace(string(chutesKey)),
		DigitalOceanAPIKey:           strings.TrimSpace(string(digitalOceanKey)),
		CloudflareWorkersAIAPIKey:    strings.TrimSpace(string(cloudflareWorkersAIKey)),
		CloudflareWorkersAIAccountID: cloudflareWorkersAIAccountID,
		InceptronAPIKey:              strings.TrimSpace(string(inceptronKey)),
		MorphAPIKey:                  strings.TrimSpace(string(morphKey)),
		AtlasCloudAPIKey:             strings.TrimSpace(string(atlasCloudKey)),
		StreamLakeAPIKey:             strings.TrimSpace(string(streamLakeKey)),
		NeurometricAPIKey:            strings.TrimSpace(string(neurometricKey)),
		PearlAPIKey:                  strings.TrimSpace(string(pearlKey)),
		EngyAPIKey:                   strings.TrimSpace(string(engyKey)),
		StepFunAPIKey:                strings.TrimSpace(string(stepfunKey)),
		RelaceAPIKey:                 strings.TrimSpace(string(relaceKey)),
		ProviderAPIKeys:              directProviderAPIKeys,
		DecartAPIKey:                 strings.TrimSpace(string(decartKey)),
		RecraftAPIKey:                strings.TrimSpace(string(recraftKey)),
		BFLAPIKey:                    strings.TrimSpace(string(bflKey)),
		DatabricksToken:              strings.TrimSpace(string(databricksToken)),
		DatabricksUnityToken:         strings.TrimSpace(string(databricksUnityToken)),
		DatabricksHost:               strings.TrimSpace(string(databricksHost)),
		ZeroGAPIKey:                  strings.TrimSpace(string(zeroGKey)),
		AlibabaAPIKey:                strings.TrimSpace(string(alibabaKey)),
		AzureAPIKey:                  strings.TrimSpace(string(azureKey)),
		LTXAPIKey:                    strings.TrimSpace(string(ltxKey)),
		RunwayAPIKey:                 strings.TrimSpace(string(runwayKey)),
		KlingAPIKey:                  strings.TrimSpace(string(klingKey)),
		XiaomiAPIKey:                 strings.TrimSpace(string(xiaomiKey)),
		ExaAPIKey:                    strings.TrimSpace(string(exaKey)),
		ContextDevAPIKey:             strings.TrimSpace(string(contextDevKey)),
		NimblewayAPIKey:              strings.TrimSpace(string(nimblewayKey)),
		TrustedRouterBaseURL:         os.Getenv("TR_CONTROL_PLANE_BASE_URL"),
		TrustedRouterInternalToken:   strings.TrimSpace(internalGatewayToken),
		AsyncSettleTicketPublicKeys:  os.Getenv("TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS"),
		AsyncSettleShadow:            os.Getenv("TR_ASYNC_SETTLE_SHADOW") == "on",
		AsyncSettleNegotiate:         strings.EqualFold(strings.TrimSpace(os.Getenv("TR_ASYNC_SETTLE_NEGOTIATE")), "on"),
		SpendLeaseShadow:             spendLeaseShadow,
		SpendLeaseLocalAdmission:     spendLeaseLocalAdmission,
		SpendLeaseIssuerConfig:       append(json.RawMessage(nil), spendLeaseIssuerConfig...),
		SpendLeaseConfigError:        spendLeaseConfigError,
		ACMEFallbackEAB:              strings.TrimSpace(acmeFallbackEAB),
		SynthPanelPrompt:             strings.TrimSpace(string(synthPanelPrompt)),
		SynthSynthesisPrompt:         strings.TrimSpace(string(synthSynthesisPrompt)),
		SynthCodePanelPrompt:         strings.TrimSpace(string(synthCodePanelPrompt)),
		SynthCodeSynthesisPrompt:     strings.TrimSpace(string(synthCodeSynthesisPrompt)),
		AdvisorWorkerPrompt:          strings.TrimSpace(string(advisorWorkerPrompt)),
		AdvisorPrompt:                strings.TrimSpace(string(advisorPrompt)),
		// Legacy proxy fields unused on GCP — direct egress.
	}
	if err := validateDatabricksBootstrap(data); err != nil {
		return nil, fmt.Errorf("bootstrap/gcp: %w", err)
	}
	return data, nil
}

func anySet(values ...string) bool {
	for _, value := range values {
		if value != "" {
			return true
		}
	}
	return false
}

func fetchDirectProviderAPIKeys(
	ctx context.Context,
	httpc *http.Client,
	token string,
	project string,
	names map[string]string,
) (map[string]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	keys := make(map[string]string, len(names))
	for _, spec := range directproviders.GCP() {
		name := names[spec.Provider]
		if name == "" {
			continue
		}
		value, err := fetchSecret(ctx, httpc, token, project, name)
		if err != nil {
			return nil, fmt.Errorf("bootstrap/gcp: %s: %w", spec.SecretLabel, err)
		}
		key := strings.TrimSpace(string(value))
		if key == "" {
			return nil, fmt.Errorf("bootstrap/gcp: %s secret is empty", spec.SecretLabel)
		}
		keys[spec.Provider] = key
	}
	return keys, nil
}

func firstSet(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	TokenType   string `json:"token_type"`
}

func fetchAccessToken(ctx context.Context, c *http.Client) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", metadataTokenURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("bootstrap/gcp: metadata token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return "", fmt.Errorf("bootstrap/gcp: read metadata token error body: %w", readErr)
		}
		return "", fmt.Errorf("bootstrap/gcp: metadata token http %d: %s", resp.StatusCode, body)
	}
	var tr tokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", fmt.Errorf("bootstrap/gcp: decode token: %w", err)
	}
	return tr.AccessToken, nil
}

type secretResponse struct {
	Name    string `json:"name"`
	Payload struct {
		Data string `json:"data"` // base64-encoded
	} `json:"payload"`
}

func fetchSecret(ctx context.Context, c *http.Client, token, project, secretName string) ([]byte, error) {
	url := fmt.Sprintf(
		"https://%s/v1/projects/%s/secrets/%s/versions/latest:access",
		secretManagerHost, project, secretName,
	)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("secret fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, readErr := io.ReadAll(resp.Body)
		if readErr != nil {
			return nil, fmt.Errorf("secret fetch: read error body: %w", readErr)
		}
		return nil, fmt.Errorf("secret fetch http %d: %s", resp.StatusCode, body)
	}
	var sr secretResponse
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return nil, fmt.Errorf("decode secret: %w", err)
	}
	plaintext, err := base64.StdEncoding.DecodeString(sr.Payload.Data)
	if err != nil {
		return nil, fmt.Errorf("base64 decode secret payload: %w", err)
	}
	return plaintext, nil
}
