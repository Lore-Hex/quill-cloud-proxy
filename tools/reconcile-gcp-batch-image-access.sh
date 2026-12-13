#!/usr/bin/env bash
set -euo pipefail

# Grant the current attested enclave digest access to Batch ciphertext and its
# envelope key. During a rollout, grant the new digest before touching a region
# and prune old digests only after every region has passed its smoke checks.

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
if [[ "${MODE}" != "grant" && "${MODE}" != "prune" ]]; then
  echo "usage: $0 grant|prune sha256:<64 lowercase hex characters> gs://${BATCH_BUCKET}" >&2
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

# Only these two exact resources participate in pruning.
batch_resource() {
  [[ "$1" == "gs://${BATCH_BUCKET}" || "$1" == "${KMS_RESOURCE}" ]]
}

policy_members() {
  local resource="$1"
  batch_resource "${resource}" || return 2
  if [[ "${resource}" == "gs://${BATCH_BUCKET}" ]]; then
    gcloud storage buckets get-iam-policy "${resource}" --project="${PROJECT_ID}" --format=json
  else
    gcloud kms keys get-iam-policy "${resource}" --project="${PROJECT_ID}" --format=json
  fi | python3 -c '
import json
import sys

prefix, role = sys.argv[1:]
policy = json.load(sys.stdin)
for binding in policy.get("bindings", []):
    if binding.get("role") != role:
        continue
    for member in binding.get("members", []):
        if member.startswith(prefix):
            print(member)
' "${MEMBER_PREFIX}" "$2"
}

remove_member() {
  local resource="$1"
  local role="$2"
  local member="$3"
  batch_resource "${resource}" || return 2
  if [[ "${resource}" == "gs://${BATCH_BUCKET}" ]]; then
    gcloud storage buckets remove-iam-policy-binding "${resource}" \
      --project="${PROJECT_ID}" --member="${member}" --role="${role}" --condition=None --quiet >/dev/null
  else
    gcloud kms keys remove-iam-policy-binding "${resource}" \
      --project="${PROJECT_ID}" --member="${member}" --role="${role}" --condition=None --quiet >/dev/null
  fi
}

grant_current
if [[ "${MODE}" == "grant" ]]; then
  echo "Granted attested Batch access to ${IMAGE_DIGEST}."
  exit 0
fi

bucket_members="$(policy_members "gs://${BATCH_BUCKET}" roles/storage.objectAdmin)"
while IFS= read -r member; do
	[[ -z "${member}" || "${member}" == "${CURRENT_MEMBER}" ]] && continue
	remove_member "gs://${BATCH_BUCKET}" roles/storage.objectAdmin "${member}"
done <<<"${bucket_members}"

kms_members="$(policy_members "${KMS_RESOURCE}" roles/cloudkms.cryptoKeyEncrypterDecrypter)"
while IFS= read -r member; do
	[[ -z "${member}" || "${member}" == "${CURRENT_MEMBER}" ]] && continue
	remove_member "${KMS_RESOURCE}" roles/cloudkms.cryptoKeyEncrypterDecrypter "${member}"
done <<<"${kms_members}"

echo "Pruned stale attested Batch digests; ${IMAGE_DIGEST} remains authorized."
