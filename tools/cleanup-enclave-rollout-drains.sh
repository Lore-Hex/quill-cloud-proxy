#!/usr/bin/env bash
# Clear healthy rollout-created drains at the end of every enclave rollout job.
set -uo pipefail

project="${QUILL_GCP_PROJECT_ID:-quill-cloud-proxy}"
current_run_id="${GITHUB_RUN_ID:?GITHUB_RUN_ID is required}"
cleanup_failed=0

region_mig() {
  case "$1" in
    us-central1) printf '%s\t%s\n' quill-enclave-mig-us quill-enclave-mig-us- ;;
    europe-west4) printf '%s\t%s\n' quill-enclave-mig-eu quill-enclave-mig-eu- ;;
    us-east4) printf '%s\t%s\n' quill-enclave-mig-useast4 quill-enclave-mig-useast4- ;;
    us-west1) printf '%s\t%s\n' quill-enclave-mig-uswest1 quill-enclave-mig-uswest1- ;;
    southamerica-east1) printf '%s\t%s\n' quill-enclave-mig-sa quill-enclave-mig-sa- ;;
    *) return 1 ;;
  esac
}

# A region still listed here is being bootstrapped (docs/runbooks/README.md,
# "Adding a gateway region").
pending_inventory="${QUILL_GCP_ENCLAVE_PENDING_INVENTORY:-tools/gcp-enclave-migs-pending.txt}"

is_pending_region() {
  [ -f "${pending_inventory}" ] && \
    grep -q -x -E "$1:[a-z][a-z0-9-]*" "${pending_inventory}"
}

list_drains() {
  QUILL_API_HOST="${QUILL_API_HOST:-api.trustedrouter.com}" \
  QUILL_DNS_ZONE="${QUILL_DNS_ZONE:-trustedrouter-com}" \
    uv run --script tools/reconcile-enclave-dns.py --list-drain-regions
}

clear_drain() {
  local region="$1"
  QUILL_API_HOST="${QUILL_API_HOST:-api.trustedrouter.com}" \
  QUILL_DNS_ZONE="${QUILL_DNS_ZONE:-trustedrouter-com}" \
    uv run --script tools/reconcile-enclave-dns.py \
      --clear-drain-region "${region}"
}

# The rollout gate before a clear (tools/enclave-rollout-drain-lib.sh,
# check_dark_path_before_clear): the region through its own test listener.
check_dark_path() {
  local region="$1"
  QUILL_API_HOST="${QUILL_API_HOST:-api.trustedrouter.com}" \
  QUILL_DNS_ZONE="${QUILL_DNS_ZONE:-trustedrouter-com}" \
    uv run --script tools/reconcile-enclave-dns.py \
      --check-dark-path "${region}"
}

report_uncleared() {
  local region="$1"
  local origin="$2"
  # Both variables matter: without them the reconciler reads and writes the
  # drain record of another name, which no production writer uses.
  echo "::error::${region} remains drained (origin ${origin}): clear with \`QUILL_API_HOST=api.trustedrouter.com QUILL_DNS_ZONE=trustedrouter-com uv run --script tools/reconcile-enclave-dns.py --clear-drain-region ${region}\` followed by the same command with \`--apply\` in place of the flag"
  cleanup_failed=1
}

if ! drains="$(list_drains)"; then
  echo "::error::could not read persistent enclave drain state"
  exit 1
fi

while IFS=$'\t' read -r region origin extra; do
  [ -z "${region}" ] && continue
  if [ -n "${extra}" ] || ! [[ "${region}" =~ ^[a-z][a-z0-9-]{1,62}$ ]] || \
      ! [[ "${origin}" =~ ^(operator|rollout:[1-9][0-9]*)$ ]]; then
    echo "::error::invalid persistent drain-list entry '${region}' '${origin}'"
    cleanup_failed=1
    continue
  fi
  [[ "${origin}" == rollout:* ]] || continue

  if is_pending_region "${region}"; then
    # This finalizer's idea of healthy is a stable MIG whose VMs answer
    # /attestation. A first-time region's bootstrap gate asks for more (a
    # settled stream and Stage D evidence through the regional SNI), and the
    # rollout drain is what makes the reconciler hold the region's cold CNAME.
    # The region's own rollout step clears the drain when that gate passes, so
    # a drain that is still here belongs to a rollout that did not finish:
    # clearing it would publish VMs that failed the gate. It costs nothing to
    # keep, because a pending region never serves canonical traffic.
    echo "::warning::${region} is pending; keeping its ${origin} drain until its own rollout step succeeds"
    continue
  fi

  # A secondary rolled by this run records how it ended. One still at
  # "started" was killed mid-rollout (for example a runner SIGKILL during a
  # cancel), possibly on the new template without passing its gates; one at
  # "recovery-failed" could not prove its old template. Stable and attested is
  # not enough for either, so keep the drain for an operator.
  #
  # A secondary this run rolled with no state file at all is kept too: "Re-run
  # failed jobs" starts on a fresh runner with the same run id, so the earlier
  # attempt's record is gone and its drain cannot be told apart from one left
  # on an unverified template.
  state_file="${TR_ROLLOUT_STATE_DIR:-}/${region}"
  if [ -n "${TR_ROLLOUT_STATE_DIR:-}" ] && [ "${origin}" = "rollout:${current_run_id}" ]; then
    if [ -f "${state_file}" ]; then
      case "$(cat "${state_file}")" in
        promoted|recovered) ;;
        *)
          echo "::error::${region} did not finish its rollout or recovery in this run ($(cat "${state_file}")); keeping its drain"
          report_uncleared "${region}" "${origin}"
          continue
          ;;
      esac
    elif [[ " ${TR_ROLLOUT_SECONDARY_REGIONS:-} " == *" ${region} "* ]]; then
      echo "::error::${region} has a drain from this run but no rollout record on this runner (a re-run?); keeping its drain"
      report_uncleared "${region}" "${origin}"
      continue
    fi
  fi

  if ! mapping="$(region_mig "${region}")"; then
    report_uncleared "${region}" "${origin}"
    continue
  fi
  IFS=$'\t' read -r mig instance_filter <<<"${mapping}"

  if ! gcloud compute instance-groups managed wait-until "${mig}" \
      --region="${region}" --project="${project}" --stable \
      --timeout="${ROLLOUT_DRAIN_STABLE_TIMEOUT:-30}"; then
    report_uncleared "${region}" "${origin}"
    continue
  fi
  if ! WAIT_ATTEST_ROUNDS="${ROLLOUT_DRAIN_ATTEST_ROUNDS:-1}" \
      WAIT_ATTEST_SLEEP="${ROLLOUT_DRAIN_ATTEST_SLEEP:-0}" \
      bash tools/wait-region-attested.sh "${instance_filter}" \
        "${region} rollout-drain cleanup"; then
    report_uncleared "${region}" "${origin}"
    continue
  fi

  if [ "${origin}" != "rollout:${current_run_id}" ]; then
    echo "::warning::clearing stale ${origin} drain for healthy ${region}"
  fi
  if ! check_dark_path "${region}"; then
    echo "::error::${region} failed its check through its test listener; keeping its drain"
    report_uncleared "${region}" "${origin}"
    continue
  fi
  if ! clear_drain "${region}"; then
    report_uncleared "${region}" "${origin}"
    continue
  fi
  # The region serves again: let go of an autoscaler its rollout suspended.
  # A group with no autoscaler is read once and left alone.
  if ! PROJECT_ID="${project}" bash tools/gcp-mig-autoscaler.sh resume "${region}" "${mig}"; then
    echo "::warning::${region}: drain cleared, but the autoscaler of ${mig} could not be resumed: run bash tools/gcp-mig-autoscaler.sh resume ${region} ${mig}"
  fi
done <<<"${drains}"

# Reconcile even when no rollout drain was clearable: this makes the finalizer
# a last fail-closed check that persisted drain state and canonical DNS agree.
if ! QUILL_RECONCILE_APPLY=1 \
    QUILL_API_HOST="${QUILL_API_HOST:-api.trustedrouter.com}" \
    QUILL_DNS_ZONE="${QUILL_DNS_ZONE:-trustedrouter-com}" \
    QUILL_PUBLISH_REGIONAL=1 \
    QUILL_REGIONAL_ZONE="${QUILL_REGIONAL_ZONE:-quillrouter-com}" \
    QUILL_REGIONAL_SUFFIX="${QUILL_REGIONAL_SUFFIX:-quillrouter.com}" \
      uv run --script tools/reconcile-enclave-dns.py --apply; then
  echo "::error::failed to apply canonical DNS after rollout-drain cleanup"
  cleanup_failed=1
fi

exit "${cleanup_failed}"
