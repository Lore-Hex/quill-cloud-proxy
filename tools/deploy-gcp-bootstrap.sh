#!/usr/bin/env bash
# One-time per-project bootstrap for the GCP quill-enclave deploy.
# Idempotent: re-running produces no changes when state matches.
#
# Creates / verifies, in this order:
#
#   1. The KMS key that encrypts the shared autocert cache.
#   2. The GCS bucket that holds the shared autocert cache (CMEK with the
#      key from step 1).
#   3. The Bigtable secondary cluster (europe-west4) and switches the
#      default app profile to multi-cluster routing so writes go to
#      the nearest cluster and replicate async.
#   4. IAM bindings the workload service account needs:
#        - storage.objectAdmin on gs://quill-acme-cache
#        - secretmanager.secretAccessor on the Anthropic key
#        - secretmanager.secretAccessor on the trustedrouter internal
#          gateway token
#
# Things this script does NOT create (manual prerequisites):
#
#   - The Bigtable instance + primary us-central1 cluster
#   - Secret Manager secrets (trustedrouter-anthropic-api-key,
#     quill-device-keys, trustedrouter-internal-gateway-token)
#   - The Cloud Run trusted-router service (deployed by quill-router)
#   - The global LB in front of trusted-router
#   - Cloudflare DNS records (set out of band)
#
# After this script runs, deploy each region with:
#
#   IMAGE_REF=us-central1-docker.pkg.dev/.../enclave-anthropic:gcp-release-XXX \
#   API_HOST=api.quillrouter.com \
#     ./tools/deploy-gcp-mig.sh us-central1
#
#   IMAGE_REF=us-central1-docker.pkg.dev/.../enclave-anthropic:gcp-release-XXX \
#   API_HOST=api-europe-west4.quillrouter.com \
#     ./tools/deploy-gcp-mig.sh europe-west4

set -euo pipefail

PROJECT_ID="${PROJECT_ID:-quill-cloud-proxy}"
KMS_LOCATION="${KMS_LOCATION:-us-central1}"
KMS_KEYRING="${KMS_KEYRING:-trusted-router}"
ACME_KMS_KEY="${ACME_KMS_KEY:-acme-cache-envelope}"
ACME_BUCKET="${ACME_BUCKET:-quill-acme-cache}"
BIGTABLE_INSTANCE="${BIGTABLE_INSTANCE:-trusted-router-logs}"
BIGTABLE_EU_CLUSTER="${BIGTABLE_EU_CLUSTER:-trusted-router-logs-eu}"
BIGTABLE_EU_ZONE="${BIGTABLE_EU_ZONE:-europe-west4-a}"
WORKLOAD_SA="${WORKLOAD_SA:-quill-workload@${PROJECT_ID}.iam.gserviceaccount.com}"
OPENROUTER_SECRET="${OPENROUTER_SECRET:-quill-openrouter-key}"
ANTHROPIC_SECRET="${ANTHROPIC_SECRET:-trustedrouter-anthropic-api-key}"
OPENAI_SECRET="${OPENAI_SECRET:-trustedrouter-openai-api-key}"
OPENAI_VIDEO_SECRET="${OPENAI_VIDEO_SECRET:-}"
GEMINI_SECRET="${GEMINI_SECRET:-trustedrouter-gemini-api-key}"
CEREBRAS_SECRET="${CEREBRAS_SECRET:-trustedrouter-cerebras-api-key}"
DEEPSEEK_SECRET="${DEEPSEEK_SECRET:-trustedrouter-deepseek-api-key}"
MISTRAL_SECRET="${MISTRAL_SECRET:-trustedrouter-mistral-api-key}"
KIMI_SECRET="${KIMI_SECRET:-trustedrouter-kimi-api-key}"
ZAI_SECRET="${ZAI_SECRET:-trustedrouter-zai-api-key}"
TOGETHER_SECRET="${TOGETHER_SECRET:-trustedrouter-together-api-key}"
FIREWORKS_SECRET="${FIREWORKS_SECRET:-trustedrouter-fireworks-api-key}"
COHERE_SECRET="${COHERE_SECRET:-trustedrouter-cohere-api-key}"
VOYAGE_SECRET="${VOYAGE_SECRET:-trustedrouter-voyage-api-key}"
GROK_SECRET="${GROK_SECRET:-trustedrouter-grok-api-key}"
NOVITA_SECRET="${NOVITA_SECRET:-trustedrouter-novita-api-key}"
PHALA_SECRET="${PHALA_SECRET:-trustedrouter-phala-confidential-api-key}"
SILICONFLOW_SECRET="${SILICONFLOW_SECRET:-trustedrouter-siliconflow-api-key}"
TINFOIL_SECRET="${TINFOIL_SECRET:-trustedrouter-tinfoil-api-key}"
NEAR_AI_SECRET="${NEAR_AI_SECRET:-trustedrouter-near-ai-api-key}"
VENICE_SECRET="${VENICE_SECRET:-trustedrouter-venice-api-key}"
PARASAIL_SECRET="${PARASAIL_SECRET:-trustedrouter-parasail-api-key}"
LIGHTNING_SECRET="${LIGHTNING_SECRET:-trustedrouter-lightning-api-key}"
GMI_SECRET="${GMI_SECRET:-trustedrouter-gmi-api-key}"
DEEPINFRA_SECRET="${DEEPINFRA_SECRET:-trustedrouter-deepinfra-api-key}"
FRIENDLI_SECRET="${FRIENDLI_SECRET:-trustedrouter-friendli-api-key}"
BASETEN_SECRET="${BASETEN_SECRET:-trustedrouter-baseten-api-key}"
TELNYX_SECRET="${TELNYX_SECRET:-trustedrouter-telnyx-api-key}"
THINKING_MACHINES_SECRET="${THINKING_MACHINES_SECRET:-trustedrouter-thinking-machines-api-key}"
WAFER_SECRET="${WAFER_SECRET:-trustedrouter-wafer-api-key}"
CRUSOE_SECRET="${CRUSOE_SECRET:-trustedrouter-crusoe-api-key}"
MAKORA_SECRET="${MAKORA_SECRET:-trustedrouter-makora-api-key}"
NEBIUS_SECRET="${NEBIUS_SECRET:-trustedrouter-nebius-api-key}"
MINIMAX_SECRET="${MINIMAX_SECRET:-trustedrouter-minimax-api-key}"
CHUTES_SECRET="${CHUTES_SECRET:-trustedrouter-chutes-api-key}"
DIGITALOCEAN_SECRET="${DIGITALOCEAN_SECRET:-trustedrouter-digitalocean-api-key}"
CLOUDFLARE_WORKERS_AI_SECRET="${CLOUDFLARE_WORKERS_AI_SECRET:-trustedrouter-cloudflare-workers-ai-api-token}"
INCEPTRON_SECRET="${INCEPTRON_SECRET:-trustedrouter-inceptron-api-key}"
MORPH_SECRET="${MORPH_SECRET:-trustedrouter-morph-api-key}"
ATLAS_CLOUD_SECRET="${ATLAS_CLOUD_SECRET:-trustedrouter-atlas-cloud-api-key}"
STREAMLAKE_SECRET="${STREAMLAKE_SECRET:-trustedrouter-streamlake-api-key}"
NEUROMETRIC_SECRET="${NEUROMETRIC_SECRET:-trustedrouter-neurometric-api-key}"
PEARL_SECRET="${PEARL_SECRET:-trustedrouter-pearl-api-key}"
ENGY_SECRET="${ENGY_SECRET:-trustedrouter-engy-api-key}"
STEPFUN_SECRET="${STEPFUN_SECRET:-trustedrouter-stepfun-api-key}"
RELACE_SECRET="${RELACE_SECRET:-trustedrouter-relace-api-key}"
DECART_SECRET="${DECART_SECRET:-trustedrouter-decart-api-key}"
RECRAFT_SECRET="${RECRAFT_SECRET:-trustedrouter-recraft-api-key}"
BFL_SECRET="${BFL_SECRET:-trustedrouter-bfl-api-key}"
NEXTBIT_SECRET="${NEXTBIT_SECRET:-trustedrouter-nextbit-api-key}"
NEXTBIT_EU_SECRET="${NEXTBIT_EU_SECRET:-trustedrouter-nextbit-eu-api-key}"
AION_LABS_SECRET="${AION_LABS_SECRET:-trustedrouter-aion-labs-api-key}"
SAMBANOVA_SECRET="${SAMBANOVA_SECRET:-trustedrouter-sambanova-api-key}"
INCEPTION_SECRET="${INCEPTION_SECRET:-trustedrouter-inception-api-key}"
AKASHML_SECRET="${AKASHML_SECRET:-trustedrouter-akashml-api-key}"
ARCEE_SECRET="${ARCEE_SECRET:-trustedrouter-arcee-api-key}"
UPSTAGE_SECRET="${UPSTAGE_SECRET:-trustedrouter-upstage-api-key}"
REKA_SECRET="${REKA_SECRET:-trustedrouter-reka-api-key}"
SAIL_RESEARCH_SECRET="${SAIL_RESEARCH_SECRET:-trustedrouter-sail-research-api-key}"
MANCER_SECRET="${MANCER_SECRET:-trustedrouter-mancer-api-key}"
ABLITERATE_SECRET="${ABLITERATE_SECRET:-trustedrouter-abliterate-api-key}"
META_SECRET="${META_SECRET:-trustedrouter-meta-api-key}"
IO_NET_SECRET="${IO_NET_SECRET:-trustedrouter-io-net-api-key}"
SCALEWAY_SECRET="${SCALEWAY_SECRET:-trustedrouter-scaleway-api-key}"
FEATHERLESS_SECRET="${FEATHERLESS_SECRET:-trustedrouter-featherless-api-key}"
JINA_SECRET="${JINA_SECRET:-trustedrouter-jina-api-key}"
SAKANA_SECRET="${SAKANA_SECRET:-trustedrouter-sakana-api-key}"
NVIDIA_NIM_SECRET="${NVIDIA_NIM_SECRET:-trustedrouter-nvidia-nim-api-key}"
WANDB_SECRET="${WANDB_SECRET:-trustedrouter-wandb-api-key}"
NSCALE_SECRET="${NSCALE_SECRET:-trustedrouter-nscale-api-key}"
REGOLO_SECRET="${REGOLO_SECRET:-trustedrouter-regolo-api-key}"
LYCEUM_SECRET="${LYCEUM_SECRET:-trustedrouter-lyceum-api-key}"
BEDROCK_SECRET="${BEDROCK_SECRET:-trustedrouter-bedrock-api-key}"
ELEVENLABS_SECRET="${ELEVENLABS_SECRET:-trustedrouter-elevenlabs-api-key}"
FISH_AUDIO_SECRET="${FISH_AUDIO_SECRET:-trustedrouter-fish-audio-api-key}"
GREENFERENCE_SECRET="${GREENFERENCE_SECRET:-trustedrouter-greenference-api-key}"
HIXTUBE_SECRET="${HIXTUBE_SECRET:-trustedrouter-hixtube-api-key}"
MUNA_SECRET="${MUNA_SECRET:-trustedrouter-muna-api-key}"
NEGBETA_SECRET="${NEGBETA_SECRET:-trustedrouter-negbeta-api-key}"
LYBER_SECRET="${LYBER_SECRET:-trustedrouter-lyber-api-key}"
ABLITERATION_SECRET="${ABLITERATION_SECRET:-trustedrouter-abliteration-api-key}"
CORALBRICKS_SECRET="${CORALBRICKS_SECRET:-trustedrouter-coralbricks-api-key}"
FORTANIX_SECRET="${FORTANIX_SECRET:-trustedrouter-fortanix-api-key}"
BOUNDLESS_SECRET="${BOUNDLESS_SECRET:-trustedrouter-boundless-api-key}"
ZRO_SECRET="${ZRO_SECRET:-trustedrouter-zro-api-key}"
SYSTEM1MODELS_GLOBAL_SECRET="${SYSTEM1MODELS_GLOBAL_SECRET:-trustedrouter-system1models-global-api-key}"
SYSTEM1MODELS_EU_SECRET="${SYSTEM1MODELS_EU_SECRET:-trustedrouter-system1models-eu-api-key}"
PRIVATEMODE_SECRET="${PRIVATEMODE_SECRET:-trustedrouter-privatemode-api-key}"
MAPLE_SECRET="${MAPLE_SECRET:-trustedrouter-maple-api-key}"
CONFIDENTIAL_AI_SECRET="${CONFIDENTIAL_AI_SECRET:-trustedrouter-confidential-ai-api-key}"
SCALEDOWN_SECRET="${SCALEDOWN_SECRET:-trustedrouter-scaledown-api-key}"
PERPLEXITY_SECRET="${PERPLEXITY_SECRET:-trustedrouter-perplexity-api-key}"
KREA_SECRET="${KREA_SECRET:-trustedrouter-krea-api-key}"
FAL_SECRET="${FAL_SECRET:-trustedrouter-fal-api-key}"
FAL_STANDBY_SECRET="${FAL_STANDBY_SECRET:-trustedrouter-fal-standby-api-key}"
MINIMAX_STANDBY_SECRET="${MINIMAX_STANDBY_SECRET:-trustedrouter-minimax-standby-api-key}"
BYTEPLUS_SECRET="${BYTEPLUS_SECRET:-trustedrouter-byteplus-api-key}"
TENCENT_SECRET="${TENCENT_SECRET:-trustedrouter-tencent-tokenhub-api-key}"
VULTR_SECRET="${VULTR_SECRET:-trustedrouter-vultr-api-key}"
HUGGING_FACE_SECRET="${HUGGING_FACE_SECRET:-trustedrouter-huggingface-api-key}"
VERCEL_AI_GATEWAY_SECRET="${VERCEL_AI_GATEWAY_SECRET:-trustedrouter-vercel-ai-gateway-api-key}"
TYPESAFE_SECRET="${TYPESAFE_SECRET:-trustedrouter-typesafe-api-key}"
TELLUVIAN_SECRET="${TELLUVIAN_SECRET:-trustedrouter-telluvian-api-key}"
DARKBLOOM_SECRET="${DARKBLOOM_SECRET:-trustedrouter-darkbloom-api-key}"
BAIDU_SECRET="${BAIDU_SECRET:-trustedrouter-baidu-api-key}"
RIVERFLOW_SECRET="${RIVERFLOW_SECRET:-trustedrouter-riverflow-api-key}"
DATABRICKS_SECRET="${DATABRICKS_SECRET:-trustedrouter-databricks-token}"
DATABRICKS_UNITY_SECRET="${DATABRICKS_UNITY_SECRET:-trustedrouter-databricks-unity-token}"
DATABRICKS_HOST_SECRET="${DATABRICKS_HOST_SECRET:-trustedrouter-databricks-host}"
ALIBABA_SECRET="${ALIBABA_SECRET:-trustedrouter-alibaba-api-key}"
AZURE_SECRET="${AZURE_SECRET:-trustedrouter-azure-api-key}"
LTX_SECRET="${LTX_SECRET:-trustedrouter-ltx-api-key}"
RUNWAY_SECRET="${RUNWAY_SECRET:-trustedrouter-runway-api-key}"
KLING_SECRET="${KLING_SECRET:-trustedrouter-kling-api-key}"
EXA_SECRET="${EXA_SECRET:-trustedrouter-exa-api-key}"
CONTEXT_DEV_SECRET="${CONTEXT_DEV_SECRET-trustedrouter-context-dev-api-key}"
XIAOMI_SECRET="${XIAOMI_SECRET:-trustedrouter-xiaomi-api-key}"
SYNTH_PANEL_PROMPT_SECRET="${SYNTH_PANEL_PROMPT_SECRET:-trustedrouter-synth-panel-prompt-v1}"
SYNTH_SYNTHESIS_PROMPT_SECRET="${SYNTH_SYNTHESIS_PROMPT_SECRET:-trustedrouter-synth-synthesis-prompt-v1}"
SYNTH_CODE_PANEL_PROMPT_SECRET="${SYNTH_CODE_PANEL_PROMPT_SECRET:-trustedrouter-synth-code-panel-prompt-v1}"
SYNTH_CODE_SYNTHESIS_PROMPT_SECRET="${SYNTH_CODE_SYNTHESIS_PROMPT_SECRET:-trustedrouter-synth-code-synthesis-prompt-v1}"
ADVISOR_WORKER_PROMPT_SECRET="${ADVISOR_WORKER_PROMPT_SECRET:-trustedrouter-advisor-worker-prompt-v1}"
ADVISOR_PROMPT_SECRET="${ADVISOR_PROMPT_SECRET:-trustedrouter-advisor-prompt-v1}"
INTERNAL_GATEWAY_SECRET="${INTERNAL_GATEWAY_SECRET:-trustedrouter-internal-gateway-token}"
# Retired Stage A-C pilot: grant issuer access only when explicitly configured.
SPEND_LEASE_ISSUER_CONFIG_SECRET="${SPEND_LEASE_ISSUER_CONFIG_SECRET:-}"
DEVICE_KEYS_SECRET="${DEVICE_KEYS_SECRET:-quill-device-keys}"

log() { echo "[$(date +%H:%M:%S)] $*" >&2; }
gc() { gcloud --project "$PROJECT_ID" "$@"; }

PROJECT_NUMBER=$(gc projects describe "$PROJECT_ID" --format='value(projectNumber)')
GCS_AGENT="service-${PROJECT_NUMBER}@gs-project-accounts.iam.gserviceaccount.com"

# 1. KMS key for ACME cache encryption.
if ! gc kms keys describe "$ACME_KMS_KEY" --keyring="$KMS_KEYRING" --location="$KMS_LOCATION" >/dev/null 2>&1; then
  log "creating KMS key $ACME_KMS_KEY"
  gc kms keys create "$ACME_KMS_KEY" \
    --keyring="$KMS_KEYRING" \
    --location="$KMS_LOCATION" \
    --purpose=encryption
fi

# Cloud Storage service agent needs Encrypter/Decrypter on the KMS key
# before we can put a CMEK-encrypted bucket on top of it.
log "ensuring GCS service agent has access to KMS key"
gc kms keys add-iam-policy-binding "$ACME_KMS_KEY" \
  --keyring="$KMS_KEYRING" \
  --location="$KMS_LOCATION" \
  --member="serviceAccount:${GCS_AGENT}" \
  --role=roles/cloudkms.cryptoKeyEncrypterDecrypter \
  --quiet >/dev/null

# 2. GCS bucket for shared autocert cache.
if ! gc storage buckets describe "gs://${ACME_BUCKET}" >/dev/null 2>&1; then
  log "creating bucket gs://${ACME_BUCKET}"
  gc storage buckets create "gs://${ACME_BUCKET}" \
    --location="$KMS_LOCATION" \
    --default-storage-class=STANDARD \
    --uniform-bucket-level-access \
    --default-encryption-key="projects/${PROJECT_ID}/locations/${KMS_LOCATION}/keyRings/${KMS_KEYRING}/cryptoKeys/${ACME_KMS_KEY}"
fi
log "ensuring workload SA has objectAdmin on gs://${ACME_BUCKET}"
gc storage buckets add-iam-policy-binding "gs://${ACME_BUCKET}" \
  --member="serviceAccount:${WORKLOAD_SA}" \
  --role=roles/storage.objectAdmin \
  --quiet >/dev/null

# 3. Bigtable secondary cluster + multi-cluster routing.
if ! gc bigtable clusters describe "$BIGTABLE_EU_CLUSTER" --instance="$BIGTABLE_INSTANCE" >/dev/null 2>&1; then
  log "creating Bigtable EU cluster $BIGTABLE_EU_CLUSTER (provisioning takes ~5-10 min)"
  gc bigtable clusters create "$BIGTABLE_EU_CLUSTER" \
    --instance="$BIGTABLE_INSTANCE" \
    --zone="$BIGTABLE_EU_ZONE" \
    --num-nodes=1
fi
# Switch the default profile to multi-cluster routing. Loses transactional
# writes (single-cluster only) — fine for the append-only activity logs
# trusted-router stores in this instance.
log "ensuring default app profile uses multi-cluster routing"
CURRENT_ROUTING=$(gc bigtable app-profiles describe default --instance="$BIGTABLE_INSTANCE" --format='value(multiClusterRoutingUseAny)' 2>/dev/null || true)
if [ -z "$CURRENT_ROUTING" ]; then
  gc bigtable app-profiles update default \
    --instance="$BIGTABLE_INSTANCE" \
    --route-any \
    --force >/dev/null
fi

# 4. IAM bindings on the secrets the workload reads at boot.
for secret in \
  "$OPENROUTER_SECRET" \
  "$ANTHROPIC_SECRET" \
  "$OPENAI_SECRET" \
  "$OPENAI_VIDEO_SECRET" \
  "$GEMINI_SECRET" \
  "$CEREBRAS_SECRET" \
  "$DEEPSEEK_SECRET" \
  "$MISTRAL_SECRET" \
  "$KIMI_SECRET" \
  "$ZAI_SECRET" \
  "$TOGETHER_SECRET" \
  "$FIREWORKS_SECRET" \
  "$COHERE_SECRET" \
  "$VOYAGE_SECRET" \
  "$GROK_SECRET" \
  "$NOVITA_SECRET" \
  "$PHALA_SECRET" \
  "$SILICONFLOW_SECRET" \
  "$TINFOIL_SECRET" \
  "$NEAR_AI_SECRET" \
  "$VENICE_SECRET" \
  "$PARASAIL_SECRET" \
  "$LIGHTNING_SECRET" \
  "$GMI_SECRET" \
  "$DEEPINFRA_SECRET" \
  "$FRIENDLI_SECRET" \
  "$BASETEN_SECRET" \
  "$TELNYX_SECRET" \
  "$THINKING_MACHINES_SECRET" \
  "$WAFER_SECRET" \
  "$CRUSOE_SECRET" \
  "$MAKORA_SECRET" \
  "$NEBIUS_SECRET" \
  "$MINIMAX_SECRET" \
  "$CHUTES_SECRET" \
  "$DIGITALOCEAN_SECRET" \
  "$CLOUDFLARE_WORKERS_AI_SECRET" \
  "$INCEPTRON_SECRET" \
  "$MORPH_SECRET" \
  "$ATLAS_CLOUD_SECRET" \
  "$STREAMLAKE_SECRET" \
  "$NEUROMETRIC_SECRET" \
  "$PEARL_SECRET" \
  "$ENGY_SECRET" \
  "$STEPFUN_SECRET" \
  "$RELACE_SECRET" \
  "$DECART_SECRET" \
  "$RECRAFT_SECRET" \
  "$BFL_SECRET" \
  "$NEXTBIT_SECRET" \
  "$NEXTBIT_EU_SECRET" \
  "$AION_LABS_SECRET" \
  "$SAMBANOVA_SECRET" \
  "$INCEPTION_SECRET" \
  "$AKASHML_SECRET" \
  "$ARCEE_SECRET" \
  "$UPSTAGE_SECRET" \
  "$REKA_SECRET" \
  "$SAIL_RESEARCH_SECRET" \
  "$MANCER_SECRET" \
  "$ABLITERATE_SECRET" \
  "$META_SECRET" \
  "$IO_NET_SECRET" \
  "$SCALEWAY_SECRET" \
  "$FEATHERLESS_SECRET" \
  "$JINA_SECRET" \
  "$SAKANA_SECRET" \
  "$NVIDIA_NIM_SECRET" \
  "$WANDB_SECRET" \
  "$NSCALE_SECRET" \
  "$REGOLO_SECRET" \
  "$LYCEUM_SECRET" \
  "$BEDROCK_SECRET" \
  "$ELEVENLABS_SECRET" \
  "$FISH_AUDIO_SECRET" \
  "$GREENFERENCE_SECRET" \
  "$HIXTUBE_SECRET" \
  "$MUNA_SECRET" \
  "$NEGBETA_SECRET" \
  "$LYBER_SECRET" \
  "$ABLITERATION_SECRET" \
  "$CORALBRICKS_SECRET" \
  "$FORTANIX_SECRET" \
  "$BOUNDLESS_SECRET" \
  "$ZRO_SECRET" \
  "$SYSTEM1MODELS_GLOBAL_SECRET" \
  "$SYSTEM1MODELS_EU_SECRET" \
  "$PRIVATEMODE_SECRET" \
  "$MAPLE_SECRET" \
  "$CONFIDENTIAL_AI_SECRET" \
  "$SCALEDOWN_SECRET" \
  "$PERPLEXITY_SECRET" \
  "$KREA_SECRET" \
  "$FAL_SECRET" \
  "$FAL_STANDBY_SECRET" "$MINIMAX_STANDBY_SECRET" \
  "$BYTEPLUS_SECRET" \
  "$TENCENT_SECRET" \
  "$VULTR_SECRET" \
  "$HUGGING_FACE_SECRET" \
  "$VERCEL_AI_GATEWAY_SECRET" \
  "$TYPESAFE_SECRET" \
  "$TELLUVIAN_SECRET" \
  "$DARKBLOOM_SECRET" \
  "$BAIDU_SECRET" \
  "$RIVERFLOW_SECRET" \
  "$DATABRICKS_SECRET" \
  "$DATABRICKS_UNITY_SECRET" \
  "$DATABRICKS_HOST_SECRET" \
  "$ALIBABA_SECRET" \
  "$AZURE_SECRET" \
  "$LTX_SECRET" \
  "$RUNWAY_SECRET" \
  "$KLING_SECRET" \
  "$EXA_SECRET" \
  "$CONTEXT_DEV_SECRET" \
  "$XIAOMI_SECRET" \
  "$SYNTH_PANEL_PROMPT_SECRET" \
  "$SYNTH_SYNTHESIS_PROMPT_SECRET" \
  "$SYNTH_CODE_PANEL_PROMPT_SECRET" \
  "$SYNTH_CODE_SYNTHESIS_PROMPT_SECRET" \
  "$ADVISOR_WORKER_PROMPT_SECRET" \
  "$ADVISOR_PROMPT_SECRET" \
  "$INTERNAL_GATEWAY_SECRET" \
  "$SPEND_LEASE_ISSUER_CONFIG_SECRET" \
  "$DEVICE_KEYS_SECRET"; do
  if [ -z "$secret" ]; then
    continue
  elif gc secrets describe "$secret" >/dev/null 2>&1; then
    log "ensuring workload SA can access secret $secret"
    gc secrets add-iam-policy-binding "$secret" \
      --member="serviceAccount:${WORKLOAD_SA}" \
      --role=roles/secretmanager.secretAccessor \
      --quiet >/dev/null
  else
    echo "WARNING: secret $secret does not exist — create it before running deploy-gcp-mig.sh" >&2
  fi
done

cat <<EOF

quill-enclave per-project bootstrap complete.

  KMS key:        projects/${PROJECT_ID}/locations/${KMS_LOCATION}/keyRings/${KMS_KEYRING}/cryptoKeys/${ACME_KMS_KEY}
  ACME bucket:    gs://${ACME_BUCKET}
  Bigtable EU:    ${BIGTABLE_EU_CLUSTER} in ${BIGTABLE_EU_ZONE}
  Workload SA:    ${WORKLOAD_SA}

Next: per-region deploy via tools/deploy-gcp-mig.sh
EOF
