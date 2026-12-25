#!/usr/bin/env bash
set -euo pipefail

# Grant the current attested enclave digest access to Batch ciphertext and its
# envelope key. During a rollout, grant the new digest before touching a region.
# tools/prune_batch_image_access.py takes the access from images that nothing
# needs any more.

PROJECT_ID="${PROJECT_ID:-quill-cloud-proxy}"
PROJECT_NUMBER="${PROJECT_NUMBER:-44325983244}"
# This is the bucket compiled into the measured workload. Require its
# explicit URI so a caller expecting another destination cannot silently
# operate on this one. Reporting and its archive have separate policies.
readonly BATCH_BUCKET="quill-cloud-proxy-batch-artifacts"
if [[ $# -ne 3 || "${3:-}" != "gs://${BATCH_BUCKET}" ]]; then
  echo "expected the compiled Batch bucket as the final argument" >&2
  exit 2
fi
KMS_LOCATION="${KMS_LOCATION:-us-central1}"
KMS_KEYRING="${KMS_KEYRING:-trusted-router}"
KMS_KEY="${KMS_KEY:-batch-envelope}"
WIF_POOL="${WIF_POOL:-trustedrouter-batch}"

MODE="${1:-}"
IMAGE_DIGEST="${2:-}"
if [[ "${MODE}" != "grant" ]]; then
  echo "usage: $0 grant sha256:<64 lowercase hex characters> gs://${BATCH_BUCKET}" >&2
  exit 2
fi
if [[ ! "${IMAGE_DIGEST}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "invalid image digest: ${IMAGE_DIGEST}" >&2
  exit 2
fi

MEMBER_PREFIX="principalSet://iam.googleapis.com/projects/${PROJECT_NUMBER}/locations/global/workloadIdentityPools/${WIF_POOL}/attribute.image_digest/"
CURRENT_MEMBER="${MEMBER_PREFIX}${IMAGE_DIGEST}"
KMS_RESOURCE="projects/${PROJECT_ID}/locations/${KMS_LOCATION}/keyRings/${KMS_KEYRING}/cryptoKeys/${KMS_KEY}"

grant_current() {
  gcloud storage buckets add-iam-policy-binding "gs://${BATCH_BUCKET}" \
    --project="${PROJECT_ID}" \
    --member="${CURRENT_MEMBER}" \
    --role=roles/storage.objectAdmin \
    --condition=None \
    --quiet >/dev/null
  gcloud kms keys add-iam-policy-binding "${KMS_RESOURCE}" \
    --project="${PROJECT_ID}" \
    --member="${CURRENT_MEMBER}" \
    --role=roles/cloudkms.cryptoKeyEncrypterDecrypter \
    --condition=None \
    --quiet >/dev/null
}

grant_current
echo "Granted attested Batch access to ${IMAGE_DIGEST}."
