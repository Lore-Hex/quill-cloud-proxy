#!/usr/bin/env bash
# Deploy (or refresh) one regional gateway MIG.
#
# What this script provisions, idempotently, in $REGION:
#
#   - quill-enclave-tpl-${REGION}-NNN     instance template (confidential-space
#                                          production image, metadata wired to
#                                          the multi-provider workload)
#   - quill-enclave-mig-${REGION}          regional MIG, NO autohealing,
#                                          created at size 2 (HA across zones),
#                                          with the named port tls:443
#
# Fleet membership is owned by the attesting control-plane reconciler
# (tools/reconcile-enclave-dns.py), which attests every instance and publishes
# only the healthy ones into the api.trustedrouter.com / api.quillrouter.com A
# records. Each instance serves TLS directly on its own public IP:443 — TLS
# terminates *inside* the attested workload (autocert on :443), with the ACME
# cache shared across replicas via gs://quill-acme-cache so any replica can
# answer Let's Encrypt's TLS-ALPN-01 challenge for the same hostname. A cloud
# health check cannot say what a Confidential Space instance IS: only
# attestation can, so no health check decides membership or heals this group.
#
# THE GATEWAY LOAD BALANCER. This script creates no load balancer and never
# will: the 2026-06 passthrough trials were torn down and stay that way. A
# proxy Network Load Balancer over the gateway groups does exist, defined in
# quill-router (infra/gateway_lb.tf, docs/design/gateway-load-balancer.md). It
# relays TCP, holds no key, and is unpublished: no API name resolves to it, and
# whether one ever does is the reconciler's setting, `off` by default
# (docs/runbooks/gateway-balancer.md). What this script owes it:
#
#   - the named port. The balancer resolves each backend group's port by the
#     name `tls`. A new group gets tls:443; an existing group that lacks it
#     gets it; a group whose `tls` is another port refuses the roll.
#   - no roll into live balancer traffic. If the reconciler's setting publishes
#     the balancer and this region's backend is not at capacity 0, the roll is
#     refused: a new instance would take callers as soon as its liveness port
#     answers, before any gate. A drain (--set-drain-region) takes the region
#     out first.
#
# AUTOSCALING. A group may carry an autoscaler (all four do; the policy is
# quill-router's). This script never resizes an autoscaled group, and rolls
# one with a surge that replaces up to three VMs in one readiness hold and a
# grown group in two. Suspending and resuming the autoscaler around a roll
# belongs to the callers (tools/gcp-mig-autoscaler.sh).
#
# Per-region ACME account: each region's template sets
# QUILL_ACME_EMAIL=acme-${REGION}@trustedrouter.com. Let's Encrypt's
# "5 failed validations per account per hostname per hour" rate limit
# is scoped per ACME-account; using a unique email per region means
# us-east4's autocert failures (e.g. AMD stockout → switch to Intel
# TDX → new IP → failed validations) don't poison the rate-limit
# budget for europe-west4 or us-central1. Recovery from a stuck
# region is also faster — bump the region's email to a fresh
# `acme-${REGION}-002@…` and the next deploy gets a clean account.
#
# DNS for api{,-${REGION}}.{trustedrouter,quillrouter}.com is managed by the
# enclave-dns-reconciler (it publishes attested instance IPs). This deploy
# script does NOT modify DNS, and no longer reserves any static IP.
#
# Usage:
#   IMAGE_REF=us-central1-docker.pkg.dev/.../enclave-anthropic:gcp-release-XXX \
#   API_HOST=api.quillrouter.com \
#     ./tools/deploy-gcp-mig.sh us-central1
#
#   IMAGE_REF=... API_HOST=api-europe-west4.quillrouter.com \
#     ./tools/deploy-gcp-mig.sh europe-west4
#
#   # A region whose MIG does not exist yet: name its zones (see MIG_ZONES).
#   IMAGE_REF=... API_HOST=api-us-west1.quillrouter.com \
#   MIG_ZONES=us-west1-a,us-west1-b \
#     ./tools/deploy-gcp-mig.sh us-west1

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/cloud-rollout-guard.sh"
require_cloud_rollout gcp

REGION="${1:-}"
if [ -z "$REGION" ]; then
  echo "usage: $0 <region>" >&2
  exit 1
fi
PROJECT_ID="${PROJECT_ID:-quill-cloud-proxy}"
NETWORK="${NETWORK:-default}"
SUBNET="${SUBNET:-default}"
# REGION_SHORT lets you keep names stable when GCP region names shift (and
# avoids the ugly `uscentral1` if you'd rather have `us`). Defaults to the
# dashes-stripped region — override per-region to match existing live
# resources, e.g. REGION_SHORT=us for us-central1, REGION_SHORT=eu for
# europe-west4.
REGION_SHORT="${REGION_SHORT:-${REGION//-/}}"
TEMPLATE_PREFIX="${TEMPLATE_PREFIX:-quill-enclave-tpl-${REGION_SHORT}}"
MIG_NAME="${MIG_NAME:-quill-enclave-mig-${REGION_SHORT}}"
# The enclave binds a plaintext liveness listener on QUILL_HEALTH_PORT (image
# default 8081): 200 while serving, 503 once told to stop. The gateway load
# balancer's health check reads it (quill-router infra/gateway_lb.tf). It says
# an instance is up, nothing more: fleet health is the reconciler's
# attestation, and nothing here heals a group by it.
HEALTH_PORT="${HEALTH_PORT:-8081}"
TARGET_SIZE="${TARGET_SIZE:-2}"
MAX_SURGE="${MAX_SURGE:-3}"
MAX_UNAVAILABLE="${MAX_UNAVAILABLE:-0}"
# A Confidential Space VM reaches RUNNING well before the enclave has fetched
# secrets, obtained its ACME certificates, and started serving attested TLS.
# Without a readiness hold the MIG deletes the old generation about 10-20s
# after creating replacements, leaving regional DNS pointed only at dead IPs
# until the reconciler catches up. The reconciler runs throughout this window
# and publishes each replacement only after real attestation succeeds.
MIN_READY="${MIN_READY:-600s}"
# Zones for a NEW regional MIG, comma-separated (MIG_ZONES=us-west1-a,us-west1-b).
# Without --zones Google picks three zones for a regional group and does not
# look at what the template needs. That is how us-central1 came to span zone f,
# which has no Intel TDX hosts at all, and on 2026-09-20/21 one stocked-out zone
# blocked every deploy for 22 hours. Name only zones that offer the confidential
# machine type. Read on CREATE only: this script never changes the zones of a
# MIG that already exists.
MIG_ZONES="${MIG_ZONES:-}"
MIG_ZONE_ARGS=()
if [ -n "${MIG_ZONES}" ]; then
  IFS=, read -r -a mig_zone_list <<<"${MIG_ZONES}"
  for mig_zone in "${mig_zone_list[@]}"; do
    if ! [[ "${mig_zone}" =~ ^${REGION}-[a-z]$ ]]; then
      echo "MIG_ZONES entry '${mig_zone}' is not a zone of ${REGION}" >&2
      exit 1
    fi
  done
  # Compute Engine rejects a fixed surge that is neither 0 nor at least one VM
  # per zone. Say so here, before a template is created for a MIG that cannot be.
  if [[ "${MAX_SURGE}" =~ ^[1-9][0-9]*$ ]] && \
      [ "${MAX_SURGE}" -lt "${#mig_zone_list[@]}" ]; then
    echo "MAX_SURGE=${MAX_SURGE} is below the ${#mig_zone_list[@]} zones in MIG_ZONES" >&2
    exit 1
  fi
  MIG_ZONE_ARGS+=(--zones="$(IFS=,; printf '%s' "${mig_zone_list[*]}")")
fi

IMAGE_REF="${IMAGE_REF:?set IMAGE_REF=us-central1-docker.pkg.dev/.../enclave-anthropic:gcp-release-XXX}"
API_HOST="${API_HOST:?set API_HOST=api.quillrouter.com (or api-${REGION}.quillrouter.com)}"

# Per-build env vars wired into VM metadata.
# QUILL_ANTHROPIC_SECRET names the Secret Manager secret that holds the
# api.anthropic.com api key — the value is fetched inside the workload,
# never injected as plaintext metadata.
QUILL_ANTHROPIC_SECRET="${QUILL_ANTHROPIC_SECRET:-trustedrouter-anthropic-api-key}"
QUILL_OPENROUTER_SECRET="${QUILL_OPENROUTER_SECRET:-quill-openrouter-key}"
# Additional providers compiled into the multi build. Each is independently
# optional — leaving the Secret Manager name blank skips fetching it; the
# corresponding case in the multi dispatcher will fail with "missing api
# key" if a request actually reaches that backend without one configured.
# Default to the canonical Secret Manager names created by the
# trusted-router setup. Override with an empty value only for a deliberately
# disabled provider; the catalog publishes prepaid routes for these.
#
# DEFERRED (review 2026-06-21): the ~20 QUILL_*_SECRET defaults below + their
# per-provider `if [ -n ... ]` fetch blocks are copy-paste; they could collapse
# into one data-driven loop (a name->secret table) with a single empty-skip
# guard. Intentionally NOT done yet — won't refactor a just-stabilized
# production deploy script without a dedicated test-deploy. Bundle the DRY +
# the resize guard (below) into the next real edit to this script.
QUILL_OPENAI_SECRET="${QUILL_OPENAI_SECRET:-trustedrouter-openai-api-key}"
QUILL_OPENAI_VIDEO_SECRET="${QUILL_OPENAI_VIDEO_SECRET:-}"
OPENAI_VIDEO_TEE_ENV=""
if [ -n "${QUILL_OPENAI_VIDEO_SECRET}" ]; then
  OPENAI_VIDEO_TEE_ENV="|tee-env-QUILL_OPENAI_VIDEO_SECRET=${QUILL_OPENAI_VIDEO_SECRET}"
fi
QUILL_GEMINI_SECRET="${QUILL_GEMINI_SECRET:-trustedrouter-gemini-api-key}"
QUILL_GEMINI_VERTEX_REGION="${QUILL_GEMINI_VERTEX_REGION:-global}"
QUILL_CEREBRAS_SECRET="${QUILL_CEREBRAS_SECRET:-trustedrouter-cerebras-api-key}"
QUILL_DEEPSEEK_SECRET="${QUILL_DEEPSEEK_SECRET:-trustedrouter-deepseek-api-key}"
QUILL_MISTRAL_SECRET="${QUILL_MISTRAL_SECRET:-trustedrouter-mistral-api-key}"
QUILL_KIMI_SECRET="${QUILL_KIMI_SECRET:-trustedrouter-kimi-api-key}"
QUILL_ZAI_SECRET="${QUILL_ZAI_SECRET:-trustedrouter-zai-api-key}"
QUILL_TOGETHER_SECRET="${QUILL_TOGETHER_SECRET:-trustedrouter-together-api-key}"
QUILL_FIREWORKS_SECRET="${QUILL_FIREWORKS_SECRET:-trustedrouter-fireworks-api-key}"
QUILL_GROK_SECRET="${QUILL_GROK_SECRET:-trustedrouter-grok-api-key}"
QUILL_NOVITA_SECRET="${QUILL_NOVITA_SECRET:-trustedrouter-novita-api-key}"
QUILL_PHALA_SECRET="${QUILL_PHALA_SECRET:-trustedrouter-phala-confidential-api-key}"
QUILL_SILICONFLOW_SECRET="${QUILL_SILICONFLOW_SECRET:-trustedrouter-siliconflow-api-key}"
QUILL_TINFOIL_SECRET="${QUILL_TINFOIL_SECRET:-trustedrouter-tinfoil-api-key}"
QUILL_NEAR_AI_SECRET="${QUILL_NEAR_AI_SECRET:-trustedrouter-near-ai-api-key}"
QUILL_VENICE_SECRET="${QUILL_VENICE_SECRET:-trustedrouter-venice-api-key}"
QUILL_PARASAIL_SECRET="${QUILL_PARASAIL_SECRET:-trustedrouter-parasail-api-key}"
QUILL_LIGHTNING_SECRET="${QUILL_LIGHTNING_SECRET:-trustedrouter-lightning-api-key}"
QUILL_GMI_SECRET="${QUILL_GMI_SECRET:-trustedrouter-gmi-api-key}"
QUILL_DEEPINFRA_SECRET="${QUILL_DEEPINFRA_SECRET:-trustedrouter-deepinfra-api-key}"
QUILL_FRIENDLI_SECRET="${QUILL_FRIENDLI_SECRET:-trustedrouter-friendli-api-key}"
QUILL_BASETEN_SECRET="${QUILL_BASETEN_SECRET:-trustedrouter-baseten-api-key}"
QUILL_TELNYX_SECRET="${QUILL_TELNYX_SECRET:-trustedrouter-telnyx-api-key}"
QUILL_THINKING_MACHINES_SECRET="${QUILL_THINKING_MACHINES_SECRET:-trustedrouter-thinking-machines-api-key}"
QUILL_WAFER_SECRET="${QUILL_WAFER_SECRET:-trustedrouter-wafer-api-key}"
QUILL_CRUSOE_SECRET="${QUILL_CRUSOE_SECRET:-trustedrouter-crusoe-api-key}"
QUILL_MAKORA_SECRET="${QUILL_MAKORA_SECRET:-trustedrouter-makora-api-key}"
QUILL_NEBIUS_SECRET="${QUILL_NEBIUS_SECRET:-trustedrouter-nebius-api-key}"
QUILL_MINIMAX_SECRET="${QUILL_MINIMAX_SECRET:-trustedrouter-minimax-api-key}"
QUILL_CHUTES_SECRET="${QUILL_CHUTES_SECRET:-trustedrouter-chutes-api-key}"
QUILL_DIGITALOCEAN_SECRET="${QUILL_DIGITALOCEAN_SECRET:-trustedrouter-digitalocean-api-key}"
QUILL_CLOUDFLARE_WORKERS_AI_SECRET="${QUILL_CLOUDFLARE_WORKERS_AI_SECRET:-trustedrouter-cloudflare-workers-ai-api-token}"
QUILL_CLOUDFLARE_WORKERS_AI_ACCOUNT_ID="${QUILL_CLOUDFLARE_WORKERS_AI_ACCOUNT_ID:-2698c706fd4793c818af14adad4e1a39}"
QUILL_INCEPTRON_SECRET="${QUILL_INCEPTRON_SECRET:-trustedrouter-inceptron-api-key}"
QUILL_MORPH_SECRET="${QUILL_MORPH_SECRET:-trustedrouter-morph-api-key}"
QUILL_ATLAS_CLOUD_SECRET="${QUILL_ATLAS_CLOUD_SECRET:-trustedrouter-atlas-cloud-api-key}"
QUILL_STREAMLAKE_SECRET="${QUILL_STREAMLAKE_SECRET:-trustedrouter-streamlake-api-key}"
QUILL_NEUROMETRIC_SECRET="${QUILL_NEUROMETRIC_SECRET:-trustedrouter-neurometric-api-key}"
QUILL_ALIBABA_SECRET="${QUILL_ALIBABA_SECRET:-trustedrouter-alibaba-api-key}"
QUILL_LTX_SECRET="${QUILL_LTX_SECRET:-trustedrouter-ltx-api-key}"
QUILL_RUNWAY_SECRET="${QUILL_RUNWAY_SECRET:-trustedrouter-runway-api-key}"
QUILL_KLING_SECRET="${QUILL_KLING_SECRET:-trustedrouter-kling-api-key}"
QUILL_EXA_SECRET="${QUILL_EXA_SECRET:-trustedrouter-exa-api-key}"
QUILL_CONTEXT_DEV_SECRET="${QUILL_CONTEXT_DEV_SECRET-trustedrouter-context-dev-api-key}"
QUILL_SYNTH_PANEL_PROMPT_SECRET="${QUILL_SYNTH_PANEL_PROMPT_SECRET:-trustedrouter-synth-panel-prompt-v1}"
QUILL_SYNTH_SYNTHESIS_PROMPT_SECRET="${QUILL_SYNTH_SYNTHESIS_PROMPT_SECRET:-trustedrouter-synth-synthesis-prompt-v1}"
QUILL_SYNTH_CODE_PANEL_PROMPT_SECRET="${QUILL_SYNTH_CODE_PANEL_PROMPT_SECRET:-trustedrouter-synth-code-panel-prompt-v1}"
QUILL_SYNTH_CODE_SYNTHESIS_PROMPT_SECRET="${QUILL_SYNTH_CODE_SYNTHESIS_PROMPT_SECRET:-trustedrouter-synth-code-synthesis-prompt-v1}"
QUILL_SOCRATES_WORKER_PROMPT_SECRET="${QUILL_SOCRATES_WORKER_PROMPT_SECRET:-trustedrouter-advisor-worker-prompt-v1}"
QUILL_SOCRATES_ADVISOR_PROMPT_SECRET="${QUILL_SOCRATES_ADVISOR_PROMPT_SECRET:-trustedrouter-advisor-prompt-v1}"
# Cohere — embeddings only (native /v2/embed). The secret
# trustedrouter-cohere-api-key was provisioned in Secret Manager on
# 2026-06-07, so the enclave can fetch it at boot. NOTE: the bootstrap
# HARD-FAILS if a named secret can't be fetched — keep this pointed only at
# a secret that actually exists (set to "" to disable if it's ever removed).
QUILL_COHERE_SECRET="${QUILL_COHERE_SECRET:-trustedrouter-cohere-api-key}"
# Optional tee-env segment: only injected when QUILL_COHERE_SECRET is set, so
# an empty value never produces a malformed/empty metadata entry.
COHERE_TEE_ENV=""
if [ -n "${QUILL_COHERE_SECRET}" ]; then
  COHERE_TEE_ENV="|tee-env-QUILL_COHERE_SECRET=${QUILL_COHERE_SECRET}"
fi
# Voyage AI — embeddings only (OpenAI-shaped /v1/embeddings). Provision
# trustedrouter-voyage-api-key in Secret Manager (scripts/deploy/secrets.sh)
# before pointing here; bootstrap HARD-FAILS on a named-but-missing secret.
QUILL_VOYAGE_SECRET="${QUILL_VOYAGE_SECRET:-trustedrouter-voyage-api-key}"
VOYAGE_TEE_ENV=""
if [ -n "${QUILL_VOYAGE_SECRET}" ]; then
  VOYAGE_TEE_ENV="|tee-env-QUILL_VOYAGE_SECRET=${QUILL_VOYAGE_SECRET}"
fi
# Xiaomi MiMo — OpenAI-compatible chat (api.xiaomimimo.com/v1). Provision
# trustedrouter-xiaomi-api-key + grant the workload SA accessor BEFORE pointing
# here; bootstrap HARD-FAILS on a named-but-missing secret. Set
# QUILL_XIAOMI_SECRET="" to skip until then.
QUILL_XIAOMI_SECRET="${QUILL_XIAOMI_SECRET:-trustedrouter-xiaomi-api-key}"
XIAOMI_TEE_ENV=""
if [ -n "${QUILL_XIAOMI_SECRET}" ]; then
  XIAOMI_TEE_ENV="|tee-env-QUILL_XIAOMI_SECRET=${QUILL_XIAOMI_SECRET}"
fi
QUILL_DEVICE_KEYS_SECRET="${QUILL_DEVICE_KEYS_SECRET:-quill-device-keys}"
QUILL_TRUSTEDROUTER_INTERNAL_SECRET="${QUILL_TRUSTEDROUTER_INTERNAL_SECRET:-trustedrouter-internal-gateway-token}"
# Rerank is on for the GCP multi-provider fleet. Rollback requires false and a rollout.
TR_RERANK_ENABLED="${TR_RERANK_ENABLED-true}"
case "${TR_RERANK_ENABLED}" in
  true|false) ;;
  *)
    echo "unsupported TR_RERANK_ENABLED=${TR_RERANK_ENABLED}; expected true or false" >&2
    exit 1
    ;;
esac
# Stages A-C retired with quill-router #1418. Never implicitly reactivate the
# pilot or require its deleted issuer secret; Stage D remains independent.
QUILL_SPEND_LEASE_SHADOW="${QUILL_SPEND_LEASE_SHADOW:-off}"
# Stage C is opt-in per deploy and intentionally absent from workflows. Omit
# the tee env entirely while off, matching the existing Stage D flag pattern.
SPEND_LEASE_LOCAL_ADMISSION="${SPEND_LEASE_LOCAL_ADMISSION:-off}"
SPEND_LEASE_LOCAL_ADMISSION_TEE_ENV=""
if [ "${SPEND_LEASE_LOCAL_ADMISSION}" = "on" ]; then
  SPEND_LEASE_LOCAL_ADMISSION_TEE_ENV="|tee-env-SPEND_LEASE_LOCAL_ADMISSION=${SPEND_LEASE_LOCAL_ADMISSION}"
fi
# Stage D flags are opt-in. To revert either flag, set it to off and redeploy.
QUILL_USAGE_HEARTBEAT="${QUILL_USAGE_HEARTBEAT:-off}"
USAGE_HEARTBEAT_TEE_ENV=""
if [ "${QUILL_USAGE_HEARTBEAT}" = "on" ]; then
  USAGE_HEARTBEAT_TEE_ENV="|tee-env-QUILL_USAGE_HEARTBEAT=${QUILL_USAGE_HEARTBEAT}"
fi
USAGE_HEARTBEAT_TEE_ENV="${SPEND_LEASE_LOCAL_ADMISSION_TEE_ENV}${USAGE_HEARTBEAT_TEE_ENV}"
QUILL_TERMINATE_AT_CAP="${QUILL_TERMINATE_AT_CAP:-off}"
TERMINATE_AT_CAP_TEE_ENV=""
if [ "${QUILL_TERMINATE_AT_CAP}" = "on" ]; then
  TERMINATE_AT_CAP_TEE_ENV="|tee-env-QUILL_TERMINATE_AT_CAP=${QUILL_TERMINATE_AT_CAP}"
fi
# This value is a Secret Manager NAME, not the issuer manifest itself.
# Explicit pilot activation still requires configuration and the IAM preflight.
QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET="${QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET:-}"
if { [[ "${QUILL_SPEND_LEASE_SHADOW}" =~ ^[[:space:]]*[Oo][Nn][[:space:]]*$ ]] ||
     [[ "${SPEND_LEASE_LOCAL_ADMISSION}" =~ ^[[:space:]]*[Oo][Nn][[:space:]]*$ ]]; } &&
   [[ "${QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET}" =~ ^[[:space:]]*$ ]]; then
  echo "QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET is required for explicit spend-lease activation" >&2
  exit 1
fi
SPEND_LEASE_ISSUER_CONFIG_TEE_ENV=""
if [ -n "${QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET}" ]; then
  SPEND_LEASE_ISSUER_CONFIG_TEE_ENV="|tee-env-QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET=${QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET}"
fi
QUILL_ACME_CACHE_GCS_BUCKET="${QUILL_ACME_CACHE_GCS_BUCKET:-quill-acme-cache}"
# Settle outbox store (infra/gcp/settle-outbox/main.tf): the bucket an enclave
# parks an undeliverable settle or refund into. On by default; the bucket and
# its IAM must be applied before a template carries this entry. An explicitly
# empty value leaves the entry out (needed to redeploy an image older than the
# label that allows it). The sweeper (QUILL_SETTLE_OUTBOX_SWEEP) replays parked
# entries to the router; it is on by default and the gates in
# docs/runbooks/settle-outbox.md must hold before a template carries it. Same
# no-colon default: an explicitly empty export leaves the entry out (rollback,
# or an image whose label does not list the name).
QUILL_SETTLE_OUTBOX_BUCKET="${QUILL_SETTLE_OUTBOX_BUCKET-quill-cloud-proxy-settle-outbox}"
SETTLE_OUTBOX_TEE_ENV=""
if [ -n "${QUILL_SETTLE_OUTBOX_BUCKET}" ]; then
  SETTLE_OUTBOX_TEE_ENV="|tee-env-QUILL_SETTLE_OUTBOX_BUCKET=${QUILL_SETTLE_OUTBOX_BUCKET}"
fi
QUILL_SETTLE_OUTBOX_SWEEP="${QUILL_SETTLE_OUTBOX_SWEEP-on}"
SETTLE_OUTBOX_SWEEP_TEE_ENV=""
if [ -n "${QUILL_SETTLE_OUTBOX_SWEEP}" ]; then
  SETTLE_OUTBOX_SWEEP_TEE_ENV="|tee-env-QUILL_SETTLE_OUTBOX_SWEEP=${QUILL_SETTLE_OUTBOX_SWEEP}"
fi
# DNS-01 renewer + fallback CA (task #56: an LE outage must not be a total
# TLS outage). Cloud DNS project/zone make the DNS-01 renewer actually START
# on GCP — before this it only looked configured (no provider env, so the
# main.go gate never passed). The fallback directory is Google Trust
# Services; its EAB rides Secret Manager as "<kid>:<hmac>" under the secret
# named here (mint with `gcloud publicca external-account-keys create` —
# keys are single-use and expire ~7 days unused, so mint at rollout).
ACME_DNS_GCP_PROJECT="${ACME_DNS_GCP_PROJECT:-quill-cloud-proxy}"
ACME_DNS_MANAGED_ZONE="${ACME_DNS_MANAGED_ZONE:-trustedrouter-com}"
# ACTIVATED 2026-08-11: trustedrouter-acme-gts-eab exists in Secret Manager
# ("<kid>:<hmac>", minted via `gcloud publicca external-account-keys create`)
# and quill-workload@ holds secretAccessor on exactly that secret. Because
# bootstrap FAILS HARD on a set-but-missing/unreadable secret, a healthy
# rollout of this template is itself positive proof the fallback EAB
# resolves — no separate "is it wired" check can silently pass while the
# real thing is broken. If GTS ever needs a fresh EAB (keys are single-use
# per ACME account), mint a new version into the SAME secret name.
ACME_FALLBACK_DIRECTORY_URL="${ACME_FALLBACK_DIRECTORY_URL:-https://dv.acme-v02.api.pki.goog/directory}"
ACME_FALLBACK_EAB_SECRET="${ACME_FALLBACK_EAB_SECRET:-trustedrouter-acme-gts-eab}"
TR_CONTROL_PLANE_BASE_URL="${TR_CONTROL_PLANE_BASE_URL:-https://trustedrouter.com}"
CONTROL_PLANE_VALIDATOR="$SCRIPT_DIR/validate-control-plane-endpoints.py"
python3 "$CONTROL_PLANE_VALIDATOR" \
  "$TR_CONTROL_PLANE_BASE_URL"
if [ "$TR_CONTROL_PLANE_BASE_URL" != "https://trustedrouter.com" ]; then
  echo "the GCP image pins the production control-plane URL" >&2
  exit 1
fi
# Time-to-first-byte budget per upstream attempt before the enclave cancels
# and fails over. Default bumped 8s -> 20s on 2026-06-04: ~16 real Novita
# models (baidu/ernie, deepseek-r1-distill, etc.) are served but cold-start
# slower than 8s to first token, and the 8s budget was killing them
# (err=ttfb_exceeded). 20s lets them through; the tradeoff is a dead provider
# now waits up to 20s before failover instead of 8s.
QUILL_FIRST_BYTE_TIMEOUT_SECONDS="${QUILL_FIRST_BYTE_TIMEOUT_SECONDS:-20}"
# FLIPPED 2026-08-27: activate dormant #250 connection reuse. To revert to
# legacy behavior, set QUILL_KEEPALIVE=legacy and redeploy. The parser enables
# on/true/1, disables off/false/0, and safely treats any other value as legacy.
QUILL_KEEPALIVE="${QUILL_KEEPALIVE:-on}"
# Optional tee-env segment: absence keeps the image default (5000 ms). Never send it
# unconditionally: an image whose launch policy predates this variable refuses to
# launch with it, which would break redeploying (rolling back to) an older image.
BILLING_402_BACKOFF_TEE_ENV=""
if [ -n "${QUILL_BILLING_402_BACKOFF_MS:-}" ]; then
  BILLING_402_BACKOFF_TEE_ENV="|tee-env-QUILL_BILLING_402_BACKOFF_MS=${QUILL_BILLING_402_BACKOFF_MS}"
fi
# Optional tee-env segment: absence preserves the enclave's default of TLS
# resumption on; set a non-empty value (notably "off") to inject the override.
TLS_RESUMPTION_TEE_ENV=""
if [ -n "${QUILL_TLS_RESUMPTION:-}" ]; then
  TLS_RESUMPTION_TEE_ENV="|tee-env-QUILL_TLS_RESUMPTION=${QUILL_TLS_RESUMPTION}"
fi
WORKLOAD_SA="${WORKLOAD_SA:-quill-workload@${PROJECT_ID}.iam.gserviceaccount.com}"
# Confidential flavor defaults to Intel TDX on c3. Google Cloud Attestation now
# supports BOTH Intel TDX and AMD SEV for Confidential Space, but it still does
# not support SEV-SNP for this workload. São Paulo has no TDX machine family, so
# its release profile is n2d-standard-4 + SEV on AMD Milan. The other live GCP
# regions remain c3-standard-4 + TDX.
#
# SEV and SEV-SNP are different Compute API values. Never set
# CONF_COMPUTE_TYPE=SEV_SNP: GCA rejects it with
# UNSUPPORTED_CC_TECHNOLOGY and the workload cannot mint an attestation token.
default_machine_type="c3-standard-4"
default_conf_compute_type="TDX"
MACHINE_TYPE="${MACHINE_TYPE:-$default_machine_type}"
CONF_COMPUTE_TYPE="${CONF_COMPUTE_TYPE:-$default_conf_compute_type}"
case "${CONF_COMPUTE_TYPE}" in
  TDX|SEV) ;;
  SEV_SNP)
    echo "CONF_COMPUTE_TYPE=SEV_SNP is not supported by Google Cloud Attestation" >&2
    exit 1
    ;;
  *)
    echo "unsupported CONF_COMPUTE_TYPE=${CONF_COMPUTE_TYPE}; expected TDX or SEV" >&2
    exit 1
    ;;
esac
if [ "${REGION}" = "southamerica-east1" ]; then
  if [ "${CONF_COMPUTE_TYPE}" != "SEV" ] || [[ "${MACHINE_TYPE}" != n2d-* ]]; then
    echo "southamerica-east1 requires an n2d machine with CONF_COMPUTE_TYPE=SEV" >&2
    exit 1
  fi
fi
CPU_PLATFORM_ARGS=()
if [ "${CONF_COMPUTE_TYPE}" = "SEV" ]; then
  CPU_PLATFORM_ARGS+=(--min-cpu-platform="AMD Milan")
fi
CSP_IMAGE_FAMILY="${CSP_IMAGE_FAMILY:-confidential-space}"
CSP_IMAGE_PROJECT="${CSP_IMAGE_PROJECT:-confidential-space-images}"
# Production never exports the workload's stdout/stderr, even on serial.
TEE_CONTAINER_LOG_REDIRECT="${TEE_CONTAINER_LOG_REDIRECT:-false}"
case "${TEE_CONTAINER_LOG_REDIRECT}" in
  false) ;;
  *)
    echo "unsupported TEE_CONTAINER_LOG_REDIRECT: must be false" >&2
    exit 1
    ;;
esac

log() { echo "[$(date +%H:%M:%S)] $*" >&2; }
gc() { gcloud --project "$PROJECT_ID" "$@"; }

# Read the secret inventory once. Secret Manager records a failed GetSecret as
# an ERROR audit entry, so probing every optional provider with `describe`
# makes an intentionally dark provider look like a production failure. Keep
# this read fail-closed: under `set -e`, a permission or API failure aborts the
# rollout before any template or MIG is changed.
SECRET_MANAGER_INVENTORY="$(gc secrets list --format='value(name)')"
secret_inventory_has() {
  local requested="$1"
  local listed
  while IFS= read -r listed; do
    if [ "${listed##*/}" = "$requested" ]; then
      return 0
    fi
  done <<< "$SECRET_MANAGER_INVENTORY"
  return 1
}

# 0G is a dark onboarding until its key exists. An explicitly supplied empty
# value disables it; otherwise deployments discover the canonical secret once
# scripts/deploy/secrets.sh provisions it.
if [ "${QUILL_ZERO_G_SECRET+x}" != "x" ]; then
  QUILL_ZERO_G_SECRET=""
  if secret_inventory_has trustedrouter-zero-g-api-key; then
    QUILL_ZERO_G_SECRET="trustedrouter-zero-g-api-key"
  fi
fi
ZERO_G_TEE_ENV=""
if [ -n "${QUILL_ZERO_G_SECRET}" ]; then
  ZERO_G_TEE_ENV="|tee-env-QUILL_ZERO_G_SECRET=${QUILL_ZERO_G_SECRET}"
fi

# Engy stays dark until its operator key exists. This keeps ordinary gateway
# deploys healthy while provider onboarding is prepared or credentials rotate.
if [ "${QUILL_ENGY_SECRET+x}" != "x" ]; then
  QUILL_ENGY_SECRET=""
  if secret_inventory_has trustedrouter-engy-api-key; then
    QUILL_ENGY_SECRET="trustedrouter-engy-api-key"
  fi
fi
ENGY_TEE_ENV=""
if [ -n "${QUILL_ENGY_SECRET}" ]; then
  ENGY_TEE_ENV="|tee-env-QUILL_ENGY_SECRET=${QUILL_ENGY_SECRET}"
fi

# Pearl stays dark until its operator key exists. The control plane only
# publishes Pearl routes after this secret-backed gateway support is deployed.
if [ "${QUILL_PEARL_SECRET+x}" != "x" ]; then
  QUILL_PEARL_SECRET=""
  if secret_inventory_has trustedrouter-pearl-api-key; then
    QUILL_PEARL_SECRET="trustedrouter-pearl-api-key"
  fi
fi
PEARL_TEE_ENV=""
if [ -n "${QUILL_PEARL_SECRET}" ]; then
  PEARL_TEE_ENV="|tee-env-QUILL_PEARL_SECRET=${QUILL_PEARL_SECRET}"
fi
# The template metadata has one composite segment for these independently
# optional providers, so either can remain dark without emitting an empty name.
ENGY_TEE_ENV="${PEARL_TEE_ENV}${ENGY_TEE_ENV}"

# Provider-wave secrets are independently optional. A named-but-missing secret
# makes Confidential Space fail closed at boot, so only place a pointer in VM
# metadata after Secret Manager confirms that secret exists. Explicitly setting
# an environment variable to the empty string keeps that provider dark.
PROVIDER_WAVE_TEE_ENV=""
configure_optional_provider_secret() {
  local env_name="$1"
  local default_secret="$2"
  local configured=""
  if [ "${!env_name+x}" = "x" ]; then
    configured="${!env_name}"
  elif secret_inventory_has "$default_secret"; then
    configured="$default_secret"
  fi
  printf -v "$env_name" '%s' "$configured"
  if [ -n "$configured" ]; then
    PROVIDER_WAVE_TEE_ENV="${PROVIDER_WAVE_TEE_ENV}|tee-env-${env_name}=${configured}"
  fi
}
configure_optional_provider_secret QUILL_STEPFUN_SECRET trustedrouter-stepfun-api-key
configure_optional_provider_secret QUILL_RELACE_SECRET trustedrouter-relace-api-key
configure_optional_provider_secret QUILL_DECART_SECRET trustedrouter-decart-api-key
configure_optional_provider_secret QUILL_RECRAFT_SECRET trustedrouter-recraft-api-key
configure_optional_provider_secret QUILL_BFL_SECRET trustedrouter-bfl-api-key
configure_optional_provider_secret QUILL_NEXTBIT_SECRET trustedrouter-nextbit-api-key
configure_optional_provider_secret QUILL_NEXTBIT_EU_SECRET trustedrouter-nextbit-eu-api-key
configure_optional_provider_secret QUILL_AION_LABS_SECRET trustedrouter-aion-labs-api-key
configure_optional_provider_secret QUILL_SAMBANOVA_SECRET trustedrouter-sambanova-api-key
configure_optional_provider_secret QUILL_INCEPTION_SECRET trustedrouter-inception-api-key
configure_optional_provider_secret QUILL_AKASHML_SECRET trustedrouter-akashml-api-key
configure_optional_provider_secret QUILL_ARCEE_SECRET trustedrouter-arcee-api-key
configure_optional_provider_secret QUILL_UPSTAGE_SECRET trustedrouter-upstage-api-key
configure_optional_provider_secret QUILL_REKA_SECRET trustedrouter-reka-api-key
configure_optional_provider_secret QUILL_SAIL_RESEARCH_SECRET trustedrouter-sail-research-api-key
configure_optional_provider_secret QUILL_MANCER_SECRET trustedrouter-mancer-api-key
configure_optional_provider_secret QUILL_ABLITERATE_SECRET trustedrouter-abliterate-api-key
configure_optional_provider_secret QUILL_META_SECRET trustedrouter-meta-api-key
configure_optional_provider_secret QUILL_IO_NET_SECRET trustedrouter-io-net-api-key
configure_optional_provider_secret QUILL_SCALEWAY_SECRET trustedrouter-scaleway-api-key
configure_optional_provider_secret QUILL_FEATHERLESS_SECRET trustedrouter-featherless-api-key
configure_optional_provider_secret QUILL_JINA_SECRET trustedrouter-jina-api-key
configure_optional_provider_secret QUILL_SAKANA_SECRET trustedrouter-sakana-api-key
configure_optional_provider_secret QUILL_NVIDIA_NIM_SECRET trustedrouter-nvidia-nim-api-key
configure_optional_provider_secret QUILL_WANDB_SECRET trustedrouter-wandb-api-key
configure_optional_provider_secret QUILL_NSCALE_SECRET trustedrouter-nscale-api-key
configure_optional_provider_secret QUILL_REGOLO_SECRET trustedrouter-regolo-api-key
configure_optional_provider_secret QUILL_LYCEUM_SECRET trustedrouter-lyceum-api-key
configure_optional_provider_secret QUILL_BEDROCK_SECRET trustedrouter-bedrock-api-key
configure_optional_provider_secret QUILL_ELEVENLABS_SECRET trustedrouter-elevenlabs-api-key
configure_optional_provider_secret QUILL_FISH_AUDIO_SECRET trustedrouter-fish-audio-api-key
configure_optional_provider_secret QUILL_GREENFERENCE_SECRET trustedrouter-greenference-api-key
configure_optional_provider_secret QUILL_HIXTUBE_SECRET trustedrouter-hixtube-api-key
configure_optional_provider_secret QUILL_MUNA_SECRET trustedrouter-muna-api-key
configure_optional_provider_secret QUILL_NEGBETA_SECRET trustedrouter-negbeta-api-key
configure_optional_provider_secret QUILL_GENERAL_REASONING_SECRET trustedrouter-general-reasoning-api-key
configure_optional_provider_secret QUILL_ONTON_SECRET trustedrouter-onton-api-key
configure_optional_provider_secret QUILL_LYBER_SECRET trustedrouter-lyber-api-key
configure_optional_provider_secret QUILL_ABLITERATION_SECRET trustedrouter-abliteration-api-key
configure_optional_provider_secret QUILL_CORALBRICKS_SECRET trustedrouter-coralbricks-api-key
configure_optional_provider_secret QUILL_FORTANIX_SECRET trustedrouter-fortanix-api-key
configure_optional_provider_secret QUILL_BOUNDLESS_SECRET trustedrouter-boundless-api-key
configure_optional_provider_secret QUILL_ZRO_SECRET trustedrouter-zro-api-key
configure_optional_provider_secret QUILL_SYSTEM1MODELS_GLOBAL_SECRET trustedrouter-system1models-global-api-key
configure_optional_provider_secret QUILL_SYSTEM1MODELS_EU_SECRET trustedrouter-system1models-eu-api-key
configure_optional_provider_secret QUILL_PRIVATEMODE_SECRET trustedrouter-privatemode-api-key
configure_optional_provider_secret QUILL_MAPLE_SECRET trustedrouter-maple-api-key
configure_optional_provider_secret QUILL_CONFIDENTIAL_AI_SECRET trustedrouter-confidential-ai-api-key
configure_optional_provider_secret QUILL_SCALEDOWN_SECRET trustedrouter-scaledown-api-key
configure_optional_provider_secret QUILL_PERPLEXITY_SECRET trustedrouter-perplexity-api-key
configure_optional_provider_secret QUILL_KREA_SECRET trustedrouter-krea-api-key
configure_optional_provider_secret QUILL_FAL_SECRET trustedrouter-fal-api-key
configure_optional_provider_secret QUILL_FAL_STANDBY_SECRET trustedrouter-fal-standby-api-key
configure_optional_provider_secret QUILL_MINIMAX_STANDBY_SECRET trustedrouter-minimax-standby-api-key
configure_optional_provider_secret QUILL_BYTEPLUS_SECRET trustedrouter-byteplus-api-key
configure_optional_provider_secret QUILL_TENCENT_SECRET trustedrouter-tencent-tokenhub-api-key
configure_optional_provider_secret QUILL_VULTR_SECRET trustedrouter-vultr-api-key
configure_optional_provider_secret QUILL_HUGGING_FACE_SECRET trustedrouter-huggingface-api-key
configure_optional_provider_secret QUILL_VERCEL_AI_GATEWAY_SECRET trustedrouter-vercel-ai-gateway-api-key
configure_optional_provider_secret QUILL_TYPESAFE_SECRET trustedrouter-typesafe-api-key
configure_optional_provider_secret QUILL_TELLUVIAN_SECRET trustedrouter-telluvian-api-key
configure_optional_provider_secret QUILL_DARKBLOOM_SECRET trustedrouter-darkbloom-api-key
configure_optional_provider_secret QUILL_BAIDU_SECRET trustedrouter-baidu-api-key
configure_optional_provider_secret QUILL_RIVERFLOW_SECRET trustedrouter-riverflow-api-key
configure_optional_provider_secret QUILL_JUICE_SECRET trustedrouter-juice-api-key
configure_optional_provider_secret QUILL_PERCEPTRON_INC_SECRET trustedrouter-perceptron-inc-api-key
configure_optional_provider_secret QUILL_PARTICLE_SECRET trustedrouter-particle-api-key
configure_optional_provider_secret QUILL_PRIMALABS_SECRET trustedrouter-primalabs-api-key
configure_optional_provider_secret QUILL_LIQUID_SECRET trustedrouter-liquid-api-key
configure_optional_provider_secret QUILL_DOUBLEWORD_SECRET trustedrouter-doubleword-api-key
configure_optional_provider_secret QUILL_HETZNER_SECRET trustedrouter-hetzner-api-key
configure_optional_provider_secret QUILL_LITHOS_SECRET trustedrouter-lithosai-api-key
configure_optional_provider_secret QUILL_HEABSY_SECRET trustedrouter-heabsy-api-key
configure_optional_provider_secret QUILL_REFUSELESS_SECRET trustedrouter-refuseless-api-key
configure_optional_provider_secret QUILL_OPENUNCENSORED_SECRET trustedrouter-openuncensored-api-key
configure_optional_provider_secret QUILL_LEBREL_SECRET trustedrouter-lebrel-api-key
configure_optional_provider_secret QUILL_RIVER_SECRET trustedrouter-river-api-key
configure_optional_provider_secret QUILL_SUBQUADRATIC_SECRET trustedrouter-subquadratic-api-key
configure_optional_provider_secret QUILL_NIMBLEWAY_SECRET trustedrouter-nimbleway-api-key

# Azure Foundry stays dark until its account key exists. An explicitly supplied
# empty value also keeps it disabled; this prevents an unrelated gateway roll
# from failing at bootstrap while provider credentials are being provisioned.
if [ "${QUILL_AZURE_SECRET+x}" != "x" ]; then
  QUILL_AZURE_SECRET=""
  if secret_inventory_has trustedrouter-azure-api-key; then
    QUILL_AZURE_SECRET="trustedrouter-azure-api-key"
  fi
fi
AZURE_TEE_ENV=""
if [ -n "${QUILL_AZURE_SECRET}" ]; then
  AZURE_TEE_ENV="|tee-env-QUILL_AZURE_SECRET=${QUILL_AZURE_SECRET}"
fi

# Databricks requires both a workspace-scoped token and its workspace host.
# Keep the provider dark until the pair exists, and never deploy a partial pair.
if [ "${QUILL_DATABRICKS_SECRET+x}" != "x" ]; then
  QUILL_DATABRICKS_SECRET=""
  if secret_inventory_has trustedrouter-databricks-token; then
    QUILL_DATABRICKS_SECRET="trustedrouter-databricks-token"
  fi
fi
if [ "${QUILL_DATABRICKS_HOST_SECRET+x}" != "x" ]; then
  QUILL_DATABRICKS_HOST_SECRET=""
  if secret_inventory_has trustedrouter-databricks-host; then
    QUILL_DATABRICKS_HOST_SECRET="trustedrouter-databricks-host"
  fi
fi
if { [ -n "${QUILL_DATABRICKS_SECRET}" ] && [ -z "${QUILL_DATABRICKS_HOST_SECRET}" ]; } ||
   { [ -z "${QUILL_DATABRICKS_SECRET}" ] && [ -n "${QUILL_DATABRICKS_HOST_SECRET}" ]; }; then
  echo "Databricks token and host secrets must be configured together" >&2
  exit 1
fi
DATABRICKS_TEE_ENV=""
if [ -n "${QUILL_DATABRICKS_SECRET}" ]; then
  DATABRICKS_TEE_ENV="|tee-env-QUILL_DATABRICKS_SECRET=${QUILL_DATABRICKS_SECRET}|tee-env-QUILL_DATABRICKS_HOST_SECRET=${QUILL_DATABRICKS_HOST_SECRET}"
  if [ "${QUILL_DATABRICKS_UNITY_SECRET+x}" != "x" ] && secret_inventory_has trustedrouter-databricks-unity-token; then
    QUILL_DATABRICKS_UNITY_SECRET=trustedrouter-databricks-unity-token
  fi
  if [ -n "${QUILL_DATABRICKS_UNITY_SECRET:-}" ]; then
    DATABRICKS_TEE_ENV+="|tee-env-QUILL_DATABRICKS_UNITY_SECRET=${QUILL_DATABRICKS_UNITY_SECRET}"
  fi
fi

# Bootstrap treats every named secret as required. Prove the runtime service
# account can read every referenced secret before creating a template or
# touching a MIG; a deploy-only binding is not sufficient.
runtime_secret_args=()
while IFS= read -r variable_name; do
  case "${variable_name}" in
    QUILL_*_SECRET|ACME_FALLBACK_EAB_SECRET)
      secret_name="${!variable_name:-}"
      if [ -n "${secret_name}" ]; then
        runtime_secret_args+=(--secret "${secret_name}")
      fi
      ;;
  esac
done < <(compgen -A variable | LC_ALL=C sort)
python3 "${SCRIPT_DIR}/verify-gcp-runtime-secret-access.py" \
  --project "${PROJECT_ID}" \
  --service-account "${WORKLOAD_SA}" \
  "${runtime_secret_args[@]}"

# Pick the next template suffix by listing existing templates with our prefix.
next_template_name() {
  local existing
  existing=$(gc compute instance-templates list --filter="name~^${TEMPLATE_PREFIX}-[0-9]+\$" --format="value(name)" 2>/dev/null | sort -V | tail -1 || true)
  if [ -z "$existing" ]; then
    printf '%s-001' "$TEMPLATE_PREFIX"
  else
    local suffix=${existing##*-}
    # strip leading zeros and increment, then pad
    local n=$((10#$suffix + 1))
    printf '%s-%03d' "$TEMPLATE_PREFIX" "$n"
  fi
}

# What the group is now, read before anything is created, pruned or changed.
# These reads are new with the gateway load balancer and autoscaled groups
# (see the header). Each is retried, so that a transient read error does not
# fail a rollout; one that keeps failing refuses the roll here.
retry_read() {
  local attempt output
  for attempt in 1 2 3; do
    # Every read here asks for a value: an empty answer is a read that
    # failed, and is tried again.
    if output="$("$@")" && [[ "$output" == *[![:space:]]* ]]; then
      printf '%s' "$output"
      return 0
    fi
    if [ "$attempt" -lt 3 ]; then
      sleep $((attempt * 2))
    fi
  done
  return 1
}
# A JSON listing, retried as retry_read is. gcloud answers one with JSON ([]
# for a listing of nothing), never with nothing: an empty answer is a read
# that failed, and is tried again too. A listing that could not reach some
# of what it lists still exits 0 with what it did reach, and says so on
# stderr (tools/check_gcp_balancer_proxy_header.py, INCOMPLETE_LISTING):
# that is a listing that failed too, never one of fewer groups. So each
# listing here asks only for the region it reads: one across every region
# would be refused for a zone elsewhere that could not be reached. What
# gcloud says on stderr is passed on.
#
# Its answer and its stderr go to files in TMPDIR (a bare mktemp on macOS
# ignores TMPDIR). It is always called in a command substitution, and the
# trap removes both files when that subshell ends, interrupted or not: the
# command writes to them directly, as a nested command substitution would
# keep bash 3.2 from running the trap on SIGTERM. Every return removes them
# itself (the trap runs after the function's locals are gone), the one for
# a second file that cannot be made included.
retry_read_json() {
  local attempt output="" errors="" answer=""
  trap 'rm -f -- ${errors:+"$errors"} ${answer:+"$answer"}' EXIT
  errors="$(mktemp "${TMPDIR:-/tmp}/deploy-gcp-mig.XXXXXX")" || return 1
  answer="$(mktemp "${TMPDIR:-/tmp}/deploy-gcp-mig.XXXXXX")" || { rm -f -- "$errors"; return 1; }
  for attempt in 1 2 3; do
    if "$@" >"$answer" 2>"$errors" && output="$(cat "$answer")" && [[ "$output" == *[![:space:]]* ]] \
        && ! grep -q -i -E 'did not succeed|unreachable|partial' "$errors"; then
      cat "$errors" >&2
      rm -f -- "$errors" "$answer"
      printf '%s' "$output"
      return 0
    fi
    cat "$errors" >&2
    if [ "$attempt" -lt 3 ]; then
      sleep $((attempt * 2))
    fi
  done
  rm -f -- "$errors" "$answer"
  return 1
}
if ! mig_listing="$(retry_read_json gc compute instance-groups managed list \
    --regions="${REGION}" --filter="name=${MIG_NAME}" --format=json)"; then
  echo "could not read whether ${MIG_NAME} exists; refusing to roll" >&2
  exit 1
fi
# exists(0/1) tls-port(-|N) autoscaled(0/1) size zones redistribution(-|NONE|PROACTIVE|...)
# other-named-ports(-|a:1,b:2). A group whose update policy names no
# redistribution type has the API's default, PROACTIVE.
# gcloud lists no group as []. An answer that is empty, not a list, or holds
# an entry that is not a group (an object with a name, and a region or zone,
# each text that is not blank), or one group twice, says nothing about
# whether this one exists: it refuses the roll, as it would otherwise skip
# the balancer check below. Read by the value rule every reader here shares
# (tools/cloud_dns_records.py): a name is not blank, a list that is there is
# not empty, nothing keyed by a name is listed twice, a type is one it knows.
mig_facts="$(python3 -c '
import json, sys
name, region = sys.argv[1], sys.argv[2]
sys.path.insert(0, sys.argv[3])
from cloud_dns_records import identity, members, one_of, unique
def place(g):
    # A region or zone is listed as its URL; its last part is its name.
    url = g.get("region", g.get("zone"))
    if not isinstance(url, str):
        raise ValueError("a region or zone that is not text")
    return identity(url.rsplit("/", 1)[-1])
try:
    listed = json.load(sys.stdin)
except ValueError:
    raise SystemExit("the group listing is not JSON") from None
try:
    if not isinstance(listed, list) or not all(isinstance(g, dict) for g in listed):
        raise ValueError("not a list of objects")
    unique((identity(g.get("name")), place(g)) for g in listed)
except ValueError:
    raise SystemExit("the group listing is not a list of groups") from None
# No two entries share a name and a place (above): at most one is this group.
groups = [g for g in listed if g["name"] == name and "region" in g and place(g) == region]
if not groups:
    print("0 - 0 0 0 - -")
    raise SystemExit(0)
group = groups[0]
def part(key):
    # The API leaves out what a group does not have: an absent part is
    # empty, one of another shape is unreadable.
    value = group.get(key, {})
    if not isinstance(value, dict):
        raise SystemExit(f"unreadable {key}")
    return value
def number(value):
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0
def listed_if_any(mapping, key):
    # What the API leaves out is absent; a list it lists is not empty.
    return members(mapping[key]) if key in mapping else []
def port(value):
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535
try:
    # Ports may share a name (tls:443,app:8080,app:8081); no name and port is
    # listed twice, and each port is one a connection can be sent to.
    listed_ports = listed_if_any(group, "namedPorts")
    if not all(isinstance(p, dict) and port(p.get("port")) for p in listed_ports):
        raise ValueError("a port that is not one")
    ports = unique((identity(p.get("name")), p["port"]) for p in listed_ports)
except ValueError:
    raise SystemExit("unreadable named ports") from None
tls = [port_number for port_name, port_number in ports if port_name == "tls"]
if len(tls) > 1:
    raise SystemExit("the named port tls names more than one port; the gateway load balancer needs tls:443 alone")
others = ",".join(f"{port_name}:{port_number}" for port_name, port_number in ports if port_name != "tls")
try:
    # Where a group has an autoscaler, gcloud adds it to the group (an object
    # with a name) and the API names it by its URL in the status.
    autoscalers = []
    if "autoscaler" in group:
        if not isinstance(group["autoscaler"], dict):
            raise ValueError("not an object")
        autoscalers.append(identity(group["autoscaler"].get("name")))
    if "autoscaler" in part("status"):
        autoscalers.append(identity(part("status")["autoscaler"]))
except ValueError:
    raise SystemExit("unreadable autoscaler") from None
autoscaled = bool(autoscalers)
try:
    zones = listed_if_any(part("distributionPolicy"), "zones")
    if not all(isinstance(z, dict) for z in zones):
        raise ValueError("a zone that is not one")
    unique(identity(z.get("zone")) for z in zones)
except ValueError:
    raise SystemExit("unreadable zones") from None
try:
    redistribution = one_of(part("updatePolicy").get("instanceRedistributionType", "PROACTIVE"),
                            ("NONE", "PROACTIVE"))
except ValueError:
    raise SystemExit("unreadable instance redistribution type") from None
if not number(group.get("targetSize")):
    raise SystemExit("unreadable target size")
print(1, tls[0] if tls else "-", int(autoscaled), group["targetSize"], len(zones), redistribution,
      others or "-")
' "$MIG_NAME" "$REGION" "$SCRIPT_DIR" <<<"$mig_listing")" || {
  echo "could not understand the listing of ${MIG_NAME}; refusing to roll" >&2
  exit 1
}
read -r mig_exists mig_tls_port mig_autoscaled mig_size mig_zone_count mig_redistribution mig_other_ports \
  <<<"$mig_facts"
if ! [[ "$mig_exists" =~ ^[01]$ && "$mig_tls_port" =~ ^(-|[0-9]+)$ && "$mig_autoscaled" =~ ^[01]$ \
    && "$mig_size" =~ ^[0-9]+$ && "$mig_zone_count" =~ ^[0-9]+$ \
    && "$mig_redistribution" =~ ^(-|[A-Z_]+)$ ]]; then
  echo "could not understand the listing of ${MIG_NAME}: '${mig_facts}'; refusing to roll" >&2
  exit 1
fi
# Set once the balancer check below has passed for an existing group: the
# update branch rolls nothing without it.
prerolled=0
if [ "$mig_exists" = 1 ]; then
  if [ "$mig_tls_port" != "-" ] && [ "$mig_tls_port" != "443" ]; then
    echo "${MIG_NAME} has the named port tls:${mig_tls_port}; the gateway load balancer needs tls:443. Refusing to roll" >&2
    exit 1
  fi
  # Refuses when the balancer is published and still sends this region
  # callers. With the reconciler's setting off it reads the setting, the
  # balancer's address and the canonical records, and stops there once no
  # record holds the address (until then callers still reach the balancer).
  python3 "${SCRIPT_DIR}/gcp_gateway_balancer.py" preroll "$REGION" || exit 1
  prerolled=1
fi

# Keep the project under its global instance-template quota before adding one.
bash "${SCRIPT_DIR}/prune-gcp-instance-templates.sh" "$PROJECT_ID" "$TEMPLATE_PREFIX" 20 || true

# 1. Instance template (always create new; rolling-replace handles the swap).
TEMPLATE=$(next_template_name)
log "creating instance template $TEMPLATE"
log "confidential profile: region=${REGION} machine=${MACHINE_TYPE} technology=${CONF_COMPUTE_TYPE}"
# Async-settle runbook step 8: release only after router protection, fast drain,
# signer/keyring, pilot workspace list, cap and admission are verified. This
# template serves all four GCP pilot regions in tools/gcp-enclave-migs.txt;
# workspace admission stays router-owned.
# TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS: JSON {"kid":"issuer~base64url_key"}; empty disables negotiation.
# Verify the requested fleet configuration before constructing any template.
# Secret access preflight above still covers every activated provider.
requested_metadata() {
  printf '%s\n' "^|^tee-container-log-redirect=${TEE_CONTAINER_LOG_REDIRECT}|tee-env-QUILL_API_HOST=${API_HOST}|tee-env-QUILL_RECEIPT_ISS=https://api.trustedrouter.com|tee-env-QUILL_HEALTH_PORT=${HEALTH_PORT}|tee-env-QUILL_DEVICE_KEYS_SECRET=${QUILL_DEVICE_KEYS_SECRET}|tee-env-TR_RERANK_ENABLED=${TR_RERANK_ENABLED}|tee-env-TR_ASYNC_SETTLE_NEGOTIATE=on|tee-env-TR_ASYNC_SETTLE_TICKET_PUBLIC_KEYS={\"tr-async-settle-2026-10a\":\"https://api.trustedrouter.com~7zJCBn9dfwXC1cTBqLYY0rGzvuESaM-JxHBQ66oRzzQ\"}|tee-env-QUILL_SPEND_LEASE_SHADOW=${QUILL_SPEND_LEASE_SHADOW}${USAGE_HEARTBEAT_TEE_ENV}${TERMINATE_AT_CAP_TEE_ENV}${SPEND_LEASE_ISSUER_CONFIG_TEE_ENV}|tee-env-QUILL_GCP_PROJECT_ID=${PROJECT_ID}|tee-env-QUILL_GCP_REGION=${REGION}|tee-env-QUILL_GEMINI_VERTEX_REGION=${QUILL_GEMINI_VERTEX_REGION}|tee-env-QUILL_OPENROUTER_SECRET=${QUILL_OPENROUTER_SECRET}|tee-env-QUILL_ANTHROPIC_SECRET=${QUILL_ANTHROPIC_SECRET}|tee-env-QUILL_OPENAI_SECRET=${QUILL_OPENAI_SECRET}${OPENAI_VIDEO_TEE_ENV}|tee-env-QUILL_GEMINI_SECRET=${QUILL_GEMINI_SECRET}|tee-env-QUILL_CEREBRAS_SECRET=${QUILL_CEREBRAS_SECRET}|tee-env-QUILL_DEEPSEEK_SECRET=${QUILL_DEEPSEEK_SECRET}|tee-env-QUILL_MISTRAL_SECRET=${QUILL_MISTRAL_SECRET}|tee-env-QUILL_KIMI_SECRET=${QUILL_KIMI_SECRET}|tee-env-QUILL_ZAI_SECRET=${QUILL_ZAI_SECRET}|tee-env-QUILL_TOGETHER_SECRET=${QUILL_TOGETHER_SECRET}|tee-env-QUILL_FIREWORKS_SECRET=${QUILL_FIREWORKS_SECRET}${COHERE_TEE_ENV}${VOYAGE_TEE_ENV}${XIAOMI_TEE_ENV}${ZERO_G_TEE_ENV}|tee-env-QUILL_GROK_SECRET=${QUILL_GROK_SECRET}|tee-env-QUILL_NOVITA_SECRET=${QUILL_NOVITA_SECRET}|tee-env-QUILL_PHALA_SECRET=${QUILL_PHALA_SECRET}|tee-env-QUILL_SILICONFLOW_SECRET=${QUILL_SILICONFLOW_SECRET}|tee-env-QUILL_TINFOIL_SECRET=${QUILL_TINFOIL_SECRET}|tee-env-QUILL_NEAR_AI_SECRET=${QUILL_NEAR_AI_SECRET}|tee-env-QUILL_VENICE_SECRET=${QUILL_VENICE_SECRET}|tee-env-QUILL_PARASAIL_SECRET=${QUILL_PARASAIL_SECRET}|tee-env-QUILL_LIGHTNING_SECRET=${QUILL_LIGHTNING_SECRET}|tee-env-QUILL_GMI_SECRET=${QUILL_GMI_SECRET}|tee-env-QUILL_DEEPINFRA_SECRET=${QUILL_DEEPINFRA_SECRET}|tee-env-QUILL_FRIENDLI_SECRET=${QUILL_FRIENDLI_SECRET}|tee-env-QUILL_BASETEN_SECRET=${QUILL_BASETEN_SECRET}|tee-env-QUILL_TELNYX_SECRET=${QUILL_TELNYX_SECRET}|tee-env-QUILL_THINKING_MACHINES_SECRET=${QUILL_THINKING_MACHINES_SECRET}|tee-env-QUILL_WAFER_SECRET=${QUILL_WAFER_SECRET}|tee-env-QUILL_CRUSOE_SECRET=${QUILL_CRUSOE_SECRET}|tee-env-QUILL_MAKORA_SECRET=${QUILL_MAKORA_SECRET}|tee-env-QUILL_NEBIUS_SECRET=${QUILL_NEBIUS_SECRET}|tee-env-QUILL_MINIMAX_SECRET=${QUILL_MINIMAX_SECRET}|tee-env-QUILL_CHUTES_SECRET=${QUILL_CHUTES_SECRET}|tee-env-QUILL_DIGITALOCEAN_SECRET=${QUILL_DIGITALOCEAN_SECRET}|tee-env-QUILL_CLOUDFLARE_WORKERS_AI_SECRET=${QUILL_CLOUDFLARE_WORKERS_AI_SECRET}|tee-env-QUILL_CLOUDFLARE_WORKERS_AI_ACCOUNT_ID=${QUILL_CLOUDFLARE_WORKERS_AI_ACCOUNT_ID}|tee-env-QUILL_INCEPTRON_SECRET=${QUILL_INCEPTRON_SECRET}|tee-env-QUILL_MORPH_SECRET=${QUILL_MORPH_SECRET}|tee-env-QUILL_ATLAS_CLOUD_SECRET=${QUILL_ATLAS_CLOUD_SECRET}|tee-env-QUILL_STREAMLAKE_SECRET=${QUILL_STREAMLAKE_SECRET}|tee-env-QUILL_NEUROMETRIC_SECRET=${QUILL_NEUROMETRIC_SECRET}${ENGY_TEE_ENV}${PROVIDER_WAVE_TEE_ENV}${DATABRICKS_TEE_ENV}|tee-env-QUILL_ALIBABA_SECRET=${QUILL_ALIBABA_SECRET}${AZURE_TEE_ENV}|tee-env-QUILL_LTX_SECRET=${QUILL_LTX_SECRET}|tee-env-QUILL_RUNWAY_SECRET=${QUILL_RUNWAY_SECRET}|tee-env-QUILL_KLING_SECRET=${QUILL_KLING_SECRET}|tee-env-QUILL_EXA_SECRET=${QUILL_EXA_SECRET}|tee-env-QUILL_CONTEXT_DEV_SECRET=${QUILL_CONTEXT_DEV_SECRET}|tee-env-QUILL_SYNTH_PANEL_PROMPT_SECRET=${QUILL_SYNTH_PANEL_PROMPT_SECRET}|tee-env-QUILL_SYNTH_SYNTHESIS_PROMPT_SECRET=${QUILL_SYNTH_SYNTHESIS_PROMPT_SECRET}|tee-env-QUILL_SYNTH_CODE_PANEL_PROMPT_SECRET=${QUILL_SYNTH_CODE_PANEL_PROMPT_SECRET}|tee-env-QUILL_SYNTH_CODE_SYNTHESIS_PROMPT_SECRET=${QUILL_SYNTH_CODE_SYNTHESIS_PROMPT_SECRET}|tee-env-QUILL_SOCRATES_WORKER_PROMPT_SECRET=${QUILL_SOCRATES_WORKER_PROMPT_SECRET}|tee-env-QUILL_SOCRATES_ADVISOR_PROMPT_SECRET=${QUILL_SOCRATES_ADVISOR_PROMPT_SECRET}|tee-env-QUILL_ACME_CACHE_GCS_BUCKET=${QUILL_ACME_CACHE_GCS_BUCKET}|tee-env-QUILL_ACME_EMAIL=acme-${REGION}@trustedrouter.com|tee-env-QUILL_TRUSTEDROUTER_INTERNAL_SECRET=${QUILL_TRUSTEDROUTER_INTERNAL_SECRET}|tee-env-QUILL_ACME_DNS_GCP_PROJECT=${ACME_DNS_GCP_PROJECT}|tee-env-QUILL_ACME_DNS_MANAGED_ZONE=${ACME_DNS_MANAGED_ZONE}|tee-env-QUILL_ACME_FALLBACK_DIRECTORY_URL=${ACME_FALLBACK_DIRECTORY_URL}|tee-env-QUILL_ACME_FALLBACK_EAB_SECRET=${ACME_FALLBACK_EAB_SECRET}|tee-env-QUILL_FIRST_BYTE_TIMEOUT_SECONDS=${QUILL_FIRST_BYTE_TIMEOUT_SECONDS}${BILLING_402_BACKOFF_TEE_ENV}|tee-env-QUILL_KEEPALIVE=${QUILL_KEEPALIVE}${TLS_RESUMPTION_TEE_ENV}${SETTLE_OUTBOX_TEE_ENV}${SETTLE_OUTBOX_SWEEP_TEE_ENV}|tee-image-reference=${IMAGE_REF}|tee-restart-policy=Always"
}
serving_metadata="$(requested_metadata | python3 "${SCRIPT_DIR}/gcp_serving_metadata.py" "${REGION}" "${IMAGE_DIGEST:?qualified image digest required}")"
gc compute instance-templates create "$TEMPLATE" \
  --machine-type="$MACHINE_TYPE" \
  "${CPU_PLATFORM_ARGS[@]}" \
  --image-family="$CSP_IMAGE_FAMILY" \
  --image-project="$CSP_IMAGE_PROJECT" \
  --boot-disk-size=11GB --boot-disk-type=pd-balanced \
  --network="$NETWORK" --subnet="$SUBNET" --region="$REGION" \
  --service-account="$WORKLOAD_SA" \
  --scopes=cloud-platform \
  --tags=quill-enclave \
  --confidential-compute-type="$CONF_COMPUTE_TYPE" \
  --maintenance-policy=TERMINATE \
  --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
  --metadata="${serving_metadata}" \
  >/dev/null

# Read back after a set: configured is not the same as there.
require_tls_named_port() {
  local ports
  if ! ports="$(retry_read gc compute instance-groups get-named-ports "$MIG_NAME" \
      --region="$REGION" --format='value(name,port)')" || \
      ! grep -q -x -E 'tls[[:space:]]+443' <<<"$ports"; then
    echo "${MIG_NAME} does not read back the named port tls:443" >&2
    exit 1
  fi
}

# 2. Create or update the MIG.
if gc compute instance-groups managed describe "$MIG_NAME" --region="$REGION" >/dev/null 2>&1; then
  # The group is there now. It is rolled only if the listing read before
  # anything was created showed it, and its balancer check passed: a group
  # that listing missed was never checked, and may still serve the balancer.
  if [ "$mig_exists" != 1 ] || [ "$prerolled" != 1 ]; then
    echo "${MIG_NAME} exists, but the group listing read before the roll did not show it, so the balancer check did not run; refusing to roll" >&2
    exit 1
  fi
  log "updating MIG $MIG_NAME -> template $TEMPLATE (target size $TARGET_SIZE)"
  if [ "$mig_tls_port" = "-" ]; then
    # The balancer sends this group's connections to the port named `tls`.
    named_ports="tls:443"
    if [ "$mig_other_ports" != "-" ]; then
      named_ports="${named_ports},${mig_other_ports}"
    fi
    log "setting the named port tls:443 on $MIG_NAME (it had none)"
    gc compute instance-groups set-named-ports "$MIG_NAME" \
      --region="$REGION" --named-ports="$named_ports" >/dev/null
    require_tls_named_port
  fi
  # A regional group divides a fixed surge evenly among its zones, so MAX_SURGE
  # alone replaces two VMs that share a zone one after the other, a readiness
  # hold each. An autoscaled group gets enough for every zone to replace three
  # at once, or half the group if that is more: a group of up to three rolls in
  # one hold wherever its VMs are (all three of us-east4's are in one zone, and
  # with two at once every rollout there held twice), and a grown group in two
  # holds. A roll never makes more new VMs than the group has. The stable
  # waits and
  # tools/recover-gcp-region.sh budget for two: a zone short of capacity still
  # replaces one VM at a time. A group with no autoscaler keeps MAX_SURGE,
  # whatever its size.
  ROLLOUT_SURGE="$MAX_SURGE"
  surge_per_zone=$(((mig_size + 1) / 2))
  if [ "$surge_per_zone" -lt 3 ]; then
    surge_per_zone=3
  fi
  if [ "$mig_autoscaled" = 1 ] && [[ "$MAX_SURGE" =~ ^[1-9][0-9]*$ ]] && \
      [ $((mig_zone_count * surge_per_zone)) -gt "$MAX_SURGE" ]; then
    ROLLOUT_SURGE=$((mig_zone_count * surge_per_zone))
    log "autoscaled group of $mig_size in $mig_zone_count zones: max surge $ROLLOUT_SURGE"
  fi
  # NO MIG autohealing. No cloud health check can say what a Confidential
  # Space instance is, and one that misjudged a serving instance would
  # kill-loop the (capacity-scarce) Confidential VMs. Fleet health is owned by
  # the control-plane reconciler (tools/reconcile-enclave-dns.py), which
  # attests every instance and publishes only healthy ones into
  # api.quillrouter.com DNS. Actively CLEAR any autohealing a prior deploy
  # attached.
  # Instance redistribution off. PROACTIVE redistribution deletes a serving
  # VM, with no drain before it, to even the zones out: its callers by
  # address are cut until the next pass, and the balancer loses the seconds
  # of connections it would have sent it (docs/runbooks/gateway-balancer.md).
  # Groups this script created never had it (the create branch below); the
  # older EU group still does. gcloud sets the type only on a group with no
  # autoscaler, so an autoscaled group that has it is left as it is and said.
  REDISTRIBUTION_ARGS=()
  if [ "$mig_redistribution" != "NONE" ]; then
    if [ "$mig_autoscaled" = 1 ]; then
      log "WARNING: $MIG_NAME has instance redistribution $mig_redistribution and an autoscaler; left as it is"
    else
      log "turning instance redistribution off on $MIG_NAME (was $mig_redistribution)"
      REDISTRIBUTION_ARGS=(--instance-redistribution-type=none)
    fi
  fi
  # minReadySec is currently exposed by the beta Compute API. It delays old-VM
  # deletion; it does not enable MIG autohealing or change the trust signal.
  gc beta compute instance-groups managed update "$MIG_NAME" \
    --region="$REGION" \
    --clear-autohealing \
    --description="quill enclave gateway in $REGION (DNS via attestation reconciler; $MIN_READY rollout readiness hold; no MIG autohealing)." \
    --update-policy-type=proactive \
    --update-policy-max-surge="$ROLLOUT_SURGE" \
    --update-policy-max-unavailable="$MAX_UNAVAILABLE" \
    --update-policy-min-ready="$MIN_READY" \
    --update-policy-minimal-action=replace \
    --update-policy-replacement-method=substitute \
    ${REDISTRIBUTION_ARGS[@]+"${REDISTRIBUTION_ARGS[@]}"} >/dev/null
  # Read back after a set: configured is not the same as there.
  if [ "${#REDISTRIBUTION_ARGS[@]}" -gt 0 ]; then
    if ! redistribution_now="$(retry_read gc compute instance-groups managed describe "$MIG_NAME" \
        --region="$REGION" --format='value(updatePolicy.instanceRedistributionType)')" || \
        [ "$redistribution_now" != "NONE" ]; then
      echo "${MIG_NAME} does not read back instance redistribution NONE; refusing to roll" >&2
      exit 1
    fi
  fi
  # The proactive policy above makes this single template change start exactly
  # one surge rollout.
  gc compute instance-groups managed set-instance-template "$MIG_NAME" \
    --region="$REGION" --template="$TEMPLATE" >/dev/null
  # Reconcile size on every deploy — lets us raise TARGET_SIZE for a
  # region (e.g. eu went 2→3 to absorb the 2026-05-11 watchdog-flap
  # pattern) without a one-shot operator step.
  current_size=$(gc compute instance-groups managed describe "$MIG_NAME" \
    --region="$REGION" --format='value(targetSize)' 2>/dev/null || echo "")
  # DEFERRED (review 2026-06-21): add a resize guard — refuse to apply when
  # TARGET_SIZE is empty/unset or would drop the MIG below a safe floor (a bad
  # or empty TARGET_SIZE reaching here could scale a region to 0). Deferred with
  # the provider-loop DRY above; land both in the next deploy-script test-deploy.
  if [ "$mig_autoscaled" = 1 ]; then
    # An autoscaled group's size is its autoscaler's. Its floor is the
    # autoscaler's minimum, not TARGET_SIZE.
    log "MIG $MIG_NAME is autoscaled: it keeps its size of ${current_size:-?}"
  elif [ "$current_size" != "$TARGET_SIZE" ]; then
    log "resizing MIG $MIG_NAME: ${current_size:-?} -> $TARGET_SIZE"
    gc compute instance-groups managed resize "$MIG_NAME" \
      --region="$REGION" --size="$TARGET_SIZE" >/dev/null
  fi
  # This MIG's update policy is PROACTIVE with maxUnavailable=0 and surge
  # capacity. set-instance-template starts that rollout itself. An additional
  # `rolling-action replace` after it recreates the newly rolled instances a
  # second time, doubling deployment time and capacity pressure.
else
  log "creating MIG $MIG_NAME (size=$TARGET_SIZE, zones=${MIG_ZONES:-chosen by Google})"
  if [ -z "${MIG_ZONES}" ]; then
    log "WARNING: MIG_ZONES is unset; Google may place $MIG_NAME in a zone that cannot host ${CONF_COMPUTE_TYPE} ${MACHINE_TYPE}"
  fi
  # No --health-check / autohealing on create — see the update branch above.
  # Health is owned by the attesting DNS reconciler, not the MIG.
  #
  # BALANCED with redistribution off is the capacity-tolerant pair, the same
  # one tools/relieve-mig-stockout.py sets: when the group creates or adds a VM
  # it uses a listed zone that has Confidential VM capacity instead of insisting
  # on an even spread (EVEN, the default), and it never moves a serving VM to
  # even the zones out. It does not rescue a rolling update, where SUBSTITUTE
  # still makes each replacement in the old VM's zone; that is what
  # relieve-mig-stockout.py is for. us-central1 was switched to this shape by
  # hand after 2026-09-20; new regions start with it.
  gc beta compute instance-groups managed create "$MIG_NAME" \
    --base-instance-name="$MIG_NAME" \
    --template="$TEMPLATE" \
    --size="$TARGET_SIZE" \
    --region="$REGION" \
    "${MIG_ZONE_ARGS[@]}" \
    --target-distribution-shape=balanced \
    --instance-redistribution-type=none \
    --update-policy-type=proactive \
    --update-policy-max-surge="$MAX_SURGE" \
    --update-policy-max-unavailable="$MAX_UNAVAILABLE" \
    --update-policy-min-ready="$MIN_READY" \
    --update-policy-minimal-action=replace \
    --update-policy-replacement-method=substitute \
    --description="quill enclave gateway in $REGION (DNS via attestation reconciler; $MIN_READY rollout readiness hold; no MIG autohealing)." >/dev/null
  # The port the gateway load balancer would send this group's connections
  # to, should the group ever be made one of its backends.
  gc compute instance-groups set-named-ports "$MIG_NAME" \
    --region="$REGION" --named-ports=tls:443 >/dev/null
  require_tls_named_port
fi

cat <<EOF

quill-enclave gateway in $REGION is provisioned (DNS via reconciler).

  hostname (SNI):   $API_HOST
  template:         $TEMPLATE
  image:            $IMAGE_REF
  MIG size:         $TARGET_SIZE

EOF
