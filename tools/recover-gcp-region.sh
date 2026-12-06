#!/usr/bin/env bash
# Restore one drained GCP gateway region to its previously verified template.
set -euo pipefail

if [ "$#" -lt 5 ] || [ "$#" -gt 7 ]; then
  echo "usage: $0 <region> <mig> <instance-filter> <api-hosts> <previous-template> [active|drained] [none|operator|rollout:run-id]" >&2
  exit 2
fi

region="$1"
mig="$2"
instance_filter="$3"
api_hosts="$4"
previous_template="$5"
final_drain_state="${6-active}"
final_drain_origin="${7-none}"
membership_dir=""
project="${QUILL_GCP_PROJECT_ID:-quill-cloud-proxy}"
primary_host="${QUILL_API_HOST:-api.trustedrouter.com}"
dns_zone="${QUILL_DNS_ZONE:-trustedrouter-com}"
recovery_complete=0

if [ -z "${previous_template}" ]; then
  echo "${region}: no previous template recorded; refusing to mutate DNS or the MIG" >&2
  exit 1
fi
# shellcheck source=tools/enclave-rollout-drain-lib.sh
source tools/enclave-rollout-drain-lib.sh
restore_drain_operation="$(rollout_restore_drain_operation \
  "${region}" "${final_drain_state}" "${final_drain_origin}")" || exit $?
: "${GITHUB_RUN_ID:?GITHUB_RUN_ID is required}"

# Inside a secondary wave (tools/roll-secondary-wave.sh) several regions, and
# their recoveries, run at once. The persistent drain is a read-modify-write of
# one TXT record, so every drain change and DNS reconcile takes the wave's
# shared lock. Run alone, nothing changes.
with_wave_dns_lock() {
  if [ -n "${TR_SECONDARY_WAVE_DIR:-}" ]; then
    (
      flock 9
      "$@"
    ) 9>"${TR_SECONDARY_WAVE_DIR}/dns-reconcile.lock"
  else
    "$@"
  fi
}

update_drain() {
  with_wave_dns_lock update_drain_unlocked "$@"
}

update_drain_unlocked() {
  local operation="$1"
  local origin="${2:-rollout}"
  local -a drain_args
  if [ "${operation}" = "set" ]; then
    drain_args=(--set-drain-region "${region}" --drain-origin "${origin}")
    if [ "${origin}" = "rollout" ]; then
      drain_args+=(--github-run-id "${GITHUB_RUN_ID}")
    fi
  else
    drain_args=(--clear-drain-region "${region}")
  fi
  QUILL_API_HOST="${primary_host}" QUILL_DNS_ZONE="${dns_zone}" \
    uv run --script tools/reconcile-enclave-dns.py "${drain_args[@]}"
}

reconcile_gcp_dns() {
  with_wave_dns_lock reconcile_gcp_dns_unlocked
}

reconcile_gcp_dns_unlocked() {
  QUILL_RECONCILE_APPLY=1 \
  QUILL_API_HOST="${primary_host}" \
  QUILL_DNS_ZONE="${dns_zone}" \
  QUILL_PUBLISH_REGIONAL=1 \
  QUILL_REGIONAL_ZONE=quillrouter-com \
  QUILL_REGIONAL_SUFFIX=quillrouter.com \
    uv run --script tools/reconcile-enclave-dns.py --apply
}

# A pass and the copy after it, under one hold of the wave's lock: the copy
# takes the attested membership that very pass handed over (one file for the
# whole wave), and a peer's pass or drain change in between would replace it
# or stop the copy. A failed pass fails the caller; a failed copy only warns
# with "$1": backup-domain reconciliation must not prevent restoration.
reconcile_gcp_dns_and_sync_backup_dns() {
  with_wave_dns_lock reconcile_gcp_dns_and_sync_backup_dns_unlocked "$@"
}

reconcile_gcp_dns_and_sync_backup_dns_unlocked() {
  reconcile_gcp_dns_unlocked || return $?
  python3 tools/sync-route53-api-aliases.py --apply || echo "$1" >&2
}

# After a failure: the same hold, for the pass and the withdrawal after it.
reconcile_gcp_dns_and_follow_withdrawal_unlocked() {
  reconcile_gcp_dns_unlocked >/dev/null 2>&1 || true
  follow_backup_dns_withdrawal
}

resolve_template_digest() {
  local template="$1"
  local template_json image_ref digest
  template_json="$(gcloud compute instance-templates describe "${template}" \
    --project="${project}" --format=json)"
  image_ref="$(jq -er '.properties.metadata.items[] | select(.key == "tee-image-reference") | .value' \
    <<<"${template_json}")"
  if [[ "${image_ref}" == *@sha256:* ]]; then
    digest="${image_ref##*@}"
  else
    digest="$(gcloud artifacts docker images describe "${image_ref}" \
      --project="${project}" --format='value(image_summary.digest)')"
  fi
  if [[ ! "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "could not resolve an immutable digest for ${template}" >&2
    return 1
  fi
  printf '%s\n' "${digest}"
}

on_exit() {
  local status="$?"
  trap - EXIT
  if [ "${status}" -ne 0 ] && [ "${recovery_complete}" -ne 1 ]; then
    echo "${region}: recovery failed; preserving the canonical rollout drain" >&2
    if [ "${status}" -eq 65 ]; then
      # tools/verify-region-before-dns.sh: a request-path check failed. The
      # restored template attested; the control plane may be the cause.
      echo "${region}: the restored template's request-path check failed (exit 65), which a control-plane fault causes as readily as a gateway one; the region stays drained until a re-run of this recovery verifies it" >&2
    fi
    update_drain set rollout >/dev/null 2>&1 || true
    # Whatever failed, a pass may have taken the balancer's address out of
    # the canonical record, and no copy follows a failure here: the backup
    # domains are only checked for that address.
    with_wave_dns_lock reconcile_gcp_dns_and_follow_withdrawal_unlocked || true
  fi
  if [ -n "${membership_dir}" ]; then
    rm -rf "${membership_dir}"
  fi
  exit "${status}"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Run by hand, with neither a workflow's RUNNER_TEMP nor QUILL_MEMBERSHIP_FILE,
# a pass would hand the copy after it no attested membership, and under
# `only` the copy would refuse the canonical record. A private directory of
# this run's own, removed on the way out.
if [ -z "${QUILL_MEMBERSHIP_FILE:-}" ] && [ -z "${RUNNER_TEMP:-}" ]; then
  membership_dir="$(mktemp -d "${TMPDIR:-/tmp}/quill-membership-XXXXXX")"
  export QUILL_MEMBERSHIP_FILE="${membership_dir}/membership.json"
fi

# Hold the group's size still through the rollback and its gates. Failing to
# do so must not stop the rollback; a group with no autoscaler is read once.
if ! PROJECT_ID="${project}" bash tools/gcp-mig-autoscaler.sh suspend "${region}" "${mig}"; then
  echo "::warning::${region}: could not suspend the autoscaler of ${mig}; rolling back anyway" >&2
fi

echo "${region}: enforcing canonical drain before rollback"
update_drain set rollout
# Backup-domain reconciliation must not prevent restoration of the enclave.
reconcile_gcp_dns_and_sync_backup_dns "${region}: backup DNS drain sync failed; continuing rollback"
bash tools/wait-canonical-drained.sh "${region}"

current_template="$(gcloud compute instance-groups managed describe "${mig}" \
  --region="${region}" --project="${project}" \
  --format='value(instanceTemplate.basename())')"
if [ "${current_template}" != "${previous_template}" ]; then
  echo "${region}: restoring ${previous_template}"
  gcloud compute instance-groups managed set-instance-template "${mig}" \
    --region="${region}" --project="${project}" \
    --template="${previous_template}" --quiet
else
  echo "${region}: previous template is already selected"
fi

# Two readiness holds in a row: a group whose VMs share a zone is rolled back
# one VM at a time (one surge VM per zone), about 23 minutes. 1200 seconds only
# fit a rollback that could replace both VMs in parallel, so for a same-zone
# pair (us-east4 since before 2026-09, us-central1 since 2026-09-21) this wait
# used to give up while the rollback was still on its way to succeeding.
#
# NOT solved here: the secondary regions run this script from the EXIT trap of
# tools/roll-secondary-region.sh, inside that workflow step's 55-minute cap. A
# secondary that fails late (after about minute 28) cannot finish a sequential
# rollback before the cap kills the step, with this value or the old one; the
# group still finishes rolling back on its own and the region stays drained
# until a later run's drain finalizer clears it. The fix is to give secondary
# recovery its own workflow step with fresh AWS credentials.
gcloud compute instance-groups managed wait-until "${mig}" \
  --region="${region}" --project="${project}" \
  --stable --timeout="${ROLLBACK_STABLE_TIMEOUT:-2400}"
bash tools/wait-region-attested.sh "${instance_filter}" "${region} rollback"

previous_digest="$(resolve_template_digest "${previous_template}")"
export API_HOST="${api_hosts}"
bash tools/verify-region-before-dns.sh \
  "${region}" "${instance_filter}" "${previous_digest}"

# Prove the accepted-digest reconciler also accepts the restored fleet while it
# remains excluded from canonical traffic, then restore its pre-rollout drain
# state. An intentionally drained region must never be enabled by recovery.
reconcile_gcp_dns
if [ "${restore_drain_operation}" = "set" ]; then
  echo "${region}: rollback verified; restoring operator canonical drain"
  update_drain set operator
else
  echo "${region}: rollback verified; clearing rollout drain"
  update_drain clear
fi
# A wave's recovery can outlive the one-hour AWS session refreshed before the
# wave. Backup domains were synced when the region was drained, so a failed
# sync here leaves them still excluding this region: less capacity on the
# backup names, never an unverified image. The scheduled DNS reconciler
# (.github/workflows/reconcile-enclave-dns.yml, every five minutes, which runs
# sync-route53-api-aliases.py) or the next rollout's sync re-adds it; the
# rollout's drain finalizer does not touch Route 53.
reconcile_gcp_dns_and_sync_backup_dns "::warning::${region}: backup-domain DNS sync failed after recovery; backup names keep excluding ${region} until the next sync"
recovery_complete=1
# Only after the rollback is verified and the drain state restored.
if ! PROJECT_ID="${project}" bash tools/gcp-mig-autoscaler.sh resume "${region}" "${mig}"; then
  echo "::warning::${region}: rollback verified, but the autoscaler of ${mig} could not be resumed: run bash tools/gcp-mig-autoscaler.sh resume ${region} ${mig}" >&2
fi
echo "${region}: previous template restored, attested, and drain state restored to ${final_drain_state}/${final_drain_origin}"
