#!/usr/bin/env bash
# Roll one secondary attested gateway region while it is drained from canonical
# traffic. The workflow refreshes its short-lived Route53 credentials before
# each invocation so a long multi-region deploy cannot outlive one AWS session.
set -euo pipefail

if [ "$#" -ne 10 ]; then
  echo "usage: $0 <region> <mig> <instance-filter> <short-name> <api-hosts> <previous-template> <machine-type> <confidential-type> <active|drained> <none|operator|rollout:run-id>" >&2
  exit 2
fi

region="$1"
mig="$2"
instance_filter="$3"
region_short="$4"
api_hosts="$5"
previous_template="$6"
machine_type="$7"
confidential_type="$8"
prior_drain_state="$9"
prior_drain_origin="${10}"

# shellcheck source=tools/enclave-rollout-drain-lib.sh
source tools/enclave-rollout-drain-lib.sh
restore_drain_operation="$(rollout_restore_drain_operation \
  "${region}" "${prior_drain_state}" "${prior_drain_origin}")" || exit $?

: "${IMAGE_REF:?IMAGE_REF is required}"
: "${IMAGE_DIGEST:?IMAGE_DIGEST is required}"
: "${GITHUB_RUN_ID:?GITHUB_RUN_ID is required}"
source "$(dirname "${BASH_SOURCE[0]}")/cloud-rollout-guard.sh"
require_cloud_rollout gcp
# shellcheck source=tools/gate-hold-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/gate-hold-lib.sh"

# Run alone, this script owns a private lock directory. Run by
# tools/roll-secondary-wave.sh, every region in the wave shares one directory:
# its lock serializes the persistent-drain read-modify-write and DNS
# reconciles across regions (and their recoveries), and its abort file tells
# every peer that one region failed, so none of them promotes afterwards.
wave_dir="${TR_SECONDARY_WAVE_DIR:-}"
if [ -n "${wave_dir}" ]; then
  if [ ! -d "${wave_dir}" ]; then
    echo "${region}: TR_SECONDARY_WAVE_DIR ${wave_dir} is not a directory" >&2
    exit 2
  fi
  lock_dir="${wave_dir}"
  owns_lock_dir=0
else
  lock_dir="$(mktemp -d "${TMPDIR:-/tmp}/tr-secondary-rollout-XXXXXX")"
  owns_lock_dir=1
fi
abort_file="${lock_dir}/abort"
# Exit status reserved for "stopped because a peer region failed".
peer_abort_status=75
# Exit status for "this region's own deadline passed before promotion".
deadline_status=76
# Forward-only deadline (epoch seconds) for the rollout itself, set by the
# wave. It stops rollout steps; it never bounds the recovery that follows.
# Not named "deadline": gate-hold-lib.sh's functions declare locals of that
# name, and bash locals are visible to the stop hook they call, which would
# then read the gate attempt's deadline instead of this one.
forward_deadline="${TR_SECONDARY_DEADLINE:-}"
if [ -n "${forward_deadline}" ] && ! [[ "${forward_deadline}" =~ ^[0-9]+$ ]]; then
  echo "${region}: TR_SECONDARY_DEADLINE must be epoch seconds" >&2
  exit 2
fi
# Time this region spent holding a control-plane-dependent gate does not count
# against the deadline: the job's hold budget bounds it separately
# (tools/gate-hold-lib.sh), so every other step keeps the time it always had.
forward_deadline_passed() {
  [ -n "${forward_deadline}" ] || return 1
  local held=0 budget="${TR_CP_HOLD_BUDGET_SECONDS:-1200}"
  if [ -n "${TR_CP_HOLD_STATE_DIR:-}" ]; then
    held="$(gate_hold_region_spent "${TR_CP_HOLD_STATE_DIR}" "${region}")"
  fi
  # Never more than the job's hold budget: a hold record that could not be
  # closed (a failed write) must not extend the deadline forever.
  [[ "${budget}" =~ ^[0-9]+$ ]] || budget=1200
  if [ "${held}" -gt "${budget}" ]; then held="${budget}"; fi
  [ "$(date +%s)" -ge "$((forward_deadline + held))" ]
}
# Where the rollout job's drain finalizer learns how this region ended:
# started -> promoted | recovered | recovery-failed. A region left at
# "started" (killed mid-rollout) is never re-added by the finalizer.
state_dir="${TR_ROLLOUT_STATE_DIR:-}"
drain_started=0
rollout_complete=0
promoted=0

record_state() {
  [ -n "${state_dir}" ] || return 0
  mkdir -p "${state_dir}" && printf '%s\n' "$1" > "${state_dir}/${region}"
}
echo "${region}: pre-rollout canonical drain state is ${prior_drain_state}"

# Record the first failing region in the wave. Peers check it before every
# further step and, under the DNS lock, before promotion.
signal_abort() {
  [ -n "${wave_dir}" ] || return 0
  (
    flock 9
    if [ ! -s "${abort_file}" ]; then
      printf '%s\n' "${region}" > "${abort_file}"
    fi
  ) 9>"${lock_dir}/dns-reconcile.lock"
}

peer_failed() {
  [ -n "${wave_dir}" ] && [ -s "${abort_file}" ] && [ "$(cat "${abort_file}")" != "${region}" ]
}

check_not_aborted() {
  # Once this region is back in canonical DNS a later peer failure cannot
  # undo it, exactly as a later region's failure could not in the serial run.
  [ "${promoted}" -eq 1 ] && return 0
  if peer_failed; then
    echo "${region}: stopping before promotion because $(cat "${abort_file}") failed in this wave" >&2
    exit "${peer_abort_status}"
  fi
  if forward_deadline_passed; then
    echo "${region}: rollout deadline passed before promotion; stopping" >&2
    exit "${deadline_status}"
  fi
}

# Run a long, read-only wait in its own process group and stop it as soon as
# a peer fails or the deadline passes, instead of at the next step boundary.
interruptible() {
  local pid status
  set -m
  "$@" &
  pid=$!
  set +m
  while kill -0 "${pid}" 2>/dev/null; do
    if [ "${promoted}" -eq 0 ] && { peer_failed || forward_deadline_passed; }; then
      kill -TERM -- "-${pid}" 2>/dev/null || kill -TERM "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
      check_not_aborted
    fi
    sleep 1
  done
  status=0
  wait "${pid}" || status=$?
  return "${status}"
}

on_exit() {
  local status="$?"
  trap - EXIT
  # Recovery must finish once started: no TERM/INT (a wave's forward, a peer)
  # and no SIGPIPE (a dead log reader) may cut it short. Children inherit the
  # ignored dispositions. A runner's SIGKILL still can; see the finalizer.
  trap '' TERM INT PIPE
  local aborted_by_peer=0
  if [ "${status}" -eq "${peer_abort_status}" ] && peer_failed; then
    aborted_by_peer=1
  fi
  if [ "${status}" -ne 0 ] && [ "${aborted_by_peer}" -ne 1 ]; then
    signal_abort || echo "${region}: could not record the wave abort" >&2
  fi
  if [ "${status}" -ne 0 ] && [ "${drain_started}" -eq 1 ] && [ "${rollout_complete}" -ne 1 ]; then
    if [ "${aborted_by_peer}" -eq 1 ]; then
      echo "${region}: not promoted; restoring and verifying the previous template" >&2
    else
      echo "${region}: rollout failed; restoring and verifying the previous template" >&2
    fi
    local recovery_status=0
    bash tools/recover-gcp-region.sh \
      "${region}" "${mig}" "${instance_filter}" "${api_hosts}" \
      "${previous_template}" "${prior_drain_state}" \
      "${prior_drain_origin}" || recovery_status=$?
    if [ "${recovery_status}" -eq 0 ]; then
      record_state recovered
    else
      record_state recovery-failed
      echo "${region}: automatic recovery failed; region remains drained" >&2
      if [ "${recovery_status}" -eq 65 ]; then
        echo "::error::${region}: the previous template is restored and attested, but its request-path check (inference, streaming or settled evidence through trustedrouter.com) failed, which a control-plane fault causes as readily as a gateway one. The region stays out of canonical DNS. Once trustedrouter.com is healthy, re-run tools/recover-gcp-region.sh for ${region} to verify and re-add it." >&2
      fi
    fi
  fi
  if [ "${owns_lock_dir}" -eq 1 ]; then
    rm -rf "${lock_dir}"
  fi
  exit "${status}"
}
trap on_exit EXIT
# Ignore further signals before exiting, not only inside on_exit: a group
# TERM followed at once by the wave's forwarded TERM must not land in on_exit
# before its own ignore and skip the recovery.
trap "trap '' TERM INT PIPE; exit 130" INT
trap "trap '' TERM INT PIPE; exit 143" TERM

# A pass that fails does not fail the roll, as it never has (every caller
# runs this through rollout_step, reconcile_dns or `|| true`); only the copy
# after it can (enclave-rollout-drain-lib.sh,
# reconcile_and_copy_backup_dns_going_on). `draining`, right after the drain:
# there a copy that left any backup name as it was fails the roll too, before
# the region is touched. A second argument makes this reconcile_dns's second
# try: the status the first one failed with, returned as it is if there may
# be none.
reconcile_dns_once() {
  local lock="${lock_dir}/dns-reconcile.lock"
  local mode="${1-}"
  local failed="${2-}"
  (
    flock 9
    if [ -n "${failed}" ]; then
      if forward_deadline_passed || { [ "${promoted}" -eq 0 ] && peer_failed; }; then
        exit "${failed}"
      fi
      echo "::warning::${region}: the copy to the backup domains failed (${failed}); reconciling and copying once more" >&2
    fi
    QUILL_RECONCILE_APPLY=1 \
    QUILL_API_HOST=api.trustedrouter.com \
    QUILL_DNS_ZONE=trustedrouter-com \
    QUILL_PUBLISH_REGIONAL=1 \
    QUILL_REGIONAL_ZONE=quillrouter-com \
    QUILL_REGIONAL_SUFFIX=quillrouter.com \
    QUILL_ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS="${QUILL_ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS:-}" \
      reconcile_and_copy_backup_dns_going_on "${mode}"
  ) 9>"${lock}"
}

# reconcile_dns_once, and once more if its copy failed. The scheduled
# reconciler is not under this lock: when it changes a record between this
# pass and its copy (as it does when it withdraws the balancer), the copy
# finds nothing of what its pass published and refuses. On 2026-12-08 that
# rolled two healthy regions back. A second pass publishes to the record as
# it is now. Not past the deadline, nor before promotion once a peer failed,
# both read with the lock held: the wait for it can be long, and the time a
# roll can take after its deadline stays what it was.
reconcile_dns() {
  local status=0 failed
  reconcile_dns_once "$@" || status=$?
  if [ "${status}" -ne 0 ]; then
    failed="${status}"
    status=0
    reconcile_dns_once "${1-}" "${failed}" || status=$?
    if [ "${status}" -ne 0 ]; then check_not_aborted; fi
  fi
  return "${status}"
}

# In a wave, ahead of `update_drain set`: takes the region out of the balancer
# under the lock, then waits out the balancer's settle time with the lock free,
# so that the regions of a wave wait at the same time and not one after the
# other. update_drain then finds the region out and records its drain at once.
# No drain is recorded before the wait is over, as in `--set-drain-region`.
take_out_of_balancer() {
  local lock="${lock_dir}/dns-reconcile.lock"
  local settle
  settle="$(
    (
      flock 9
      QUILL_API_HOST=api.trustedrouter.com \
      QUILL_DNS_ZONE=trustedrouter-com \
        uv run --script tools/reconcile-enclave-dns.py --start-drain-region "${region}"
    ) 9>"${lock}"
  )" || return
  if ! [[ "${settle}" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    echo "${region}: --start-drain-region did not print the seconds to wait" >&2
    return 1
  fi
  interruptible sleep "${settle}"
}

update_drain() {
  local operation="$1"
  local target_region="$2"
  local origin="${3:-rollout}"
  local lock="${lock_dir}/dns-reconcile.lock"
  local -a drain_args
  (
    flock 9
    # Every end-of-rollout drain change (re-adding the region, or restoring
    # an operator drain) is a promotion decision: refuse it, under the same
    # lock a failing peer takes to record its failure, once any peer failed.
    if ! { [ "${operation}" = "set" ] && [ "${origin}" = "rollout" ]; } && peer_failed; then
      exit "${peer_abort_status}"
    fi
    if [ "${operation}" = "set" ]; then
      drain_args=(--set-drain-region "${target_region}" --drain-origin "${origin}")
      if [ "${origin}" = "rollout" ]; then
        drain_args+=(--github-run-id "${GITHUB_RUN_ID}")
      fi
    else
      drain_args=(--clear-drain-region "${target_region}")
    fi
    QUILL_API_HOST=api.trustedrouter.com \
    QUILL_DNS_ZONE=trustedrouter-com \
      uv run --script tools/reconcile-enclave-dns.py "${drain_args[@]}"
  ) 9>"${lock}"
}

wait_region_stable_with_dns_refresh() {
  local target_mig="$1"
  local target_region="$2"
  # A size-two MIG can hold each replacement for the full 600s minReady
  # window. Ninety rounds expired seconds before the second replacement
  # became stable in production; 120 leaves bounded provisioning headroom
  # while remaining below the workflow step's 55-minute timeout.
  local wait_rounds=120
  for i in $(seq 1 "${wait_rounds}"); do
    # The longest wait in a rollout (about 25 minutes): a peer's failure or
    # this region's deadline ends it within one round.
    check_not_aborted
    if gcloud compute instance-groups managed wait-until "${target_mig}" \
      --region="${target_region}" --project=quill-cloud-proxy \
      --stable --timeout=10; then
      reconcile_dns_once
      return 0
    fi
    echo "${target_region} still rolling; refreshing attested DNS membership (${i}/${wait_rounds})"
    reconcile_dns_once || true
    sleep 5
  done
  echo "${target_region} MIG did not stabilize before timeout" >&2
  return 1
}

rollout_step() {
  local step_status=0
  "$@" || {
    step_status=$?
    if [ "${step_status}" -eq "${peer_abort_status}" ] && peer_failed; then
      check_not_aborted
    fi
    if [ "${step_status}" -eq "${deadline_status}" ]; then
      check_not_aborted
    fi
    echo "${region} rollout step failed (${step_status}): $*" >&2
    exit "${step_status}"
  }
  # A drain change decides under the DNS lock itself; checking again after a
  # promotion succeeded would roll back a region that is already serving.
  case "$1" in
    update_drain) ;;
    *) check_not_aborted ;;
  esac
}

export API_HOST="${api_hosts}"
export REGION_SHORT="${region_short}"
export MACHINE_TYPE="${machine_type}"
export CONF_COMPUTE_TYPE="${confidential_type}"

echo "::group::secondary rollout ${region}"
# A region whose peer already failed is never touched.
check_not_aborted
# Hold the group's size still through the roll and its every-instance gates.
# A group with no autoscaler (every group today) is read once and left alone;
# a first deployment has no group yet.
if [ -n "${previous_template}" ]; then
  rollout_step bash tools/gcp-mig-autoscaler.sh suspend "${region}" "${mig}"
fi
echo "draining ${region} from canonical API DNS"
record_state started
drain_started=1
if [ -n "${wave_dir}" ]; then
  rollout_step take_out_of_balancer
fi
rollout_step update_drain set "${region}" rollout
rollout_step reconcile_dns draining
rollout_step interruptible bash tools/wait-canonical-drained.sh "${region}"
rollout_step bash tools/deploy-gcp-mig.sh "${region}"
rollout_step wait_region_stable_with_dns_refresh "${mig}" "${region}"
rollout_step interruptible bash tools/wait-region-attested.sh "${instance_filter}" "${region}"
# Gates that go through the control plane hold, never pass, while it may be
# the cause, and fail closed at hard deadlines (tools/gate-hold-lib.sh). A gate
# in flight or holding stops at once when a peer fails or the deadline passes,
# exactly as interruptible does.
gate_should_stop() {
  [ "${promoted}" -eq 0 ] && { peer_failed || forward_deadline_passed; }
}
GATE_HOLD_STOP=gate_should_stop
GATE_HOLD_ON_STOP=check_not_aborted
if [ -z "${previous_template}" ]; then
  # A first deployment's gate swaps the cold CNAME, waits for propagation and
  # mints a certificate: never re-run it. It fails as it always did.
  rollout_step bash tools/verify-region-before-dns.sh \
    "${region}" "${instance_filter}" "${IMAGE_DIGEST}"
else
  TR_CP_HOLD_ATTEMPT_SECONDS=720 \
    rollout_step gate_hold pre-dns "${region}" bash tools/verify-region-before-dns.sh \
      "${region}" "${instance_filter}" "${IMAGE_DIGEST}"
fi

# A first-time region still has a cold CNAME. Only this post-canary reconcile
# may promote it to a region-only A record while canonical traffic stays drained.
QUILL_ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS="${region}" \
  rollout_step reconcile_dns

presence_mode=hold
if [ -z "${previous_template}" ]; then presence_mode=once; fi
presence="$(gate_status_presence "${region}" "${presence_mode}")"
check_not_aborted
if [ "${presence}" = present ]; then
  # Run both monitors (tools/gate-hold-lib.sh) so the PONG gate does not wait
  # for a stale peer row: once, before the gate.
  trigger_synthetic_workers
  WAIT_UP_SLEEP=10 WAIT_UP_ROUNDS=72 TR_CP_HOLD_ATTEMPT_SECONDS=1500 \
    rollout_step gate_hold pong "${region}" bash tools/wait-region-synthetic-up.sh "${region}" "${region}"
  # The canary runs them again at the start of every attempt, so the fresh
  # rows it may need from every monitor usually land inside the first one.
  if ! TR_CP_HOLD_ATTEMPT_SECONDS=600 GATE_HOLD_BEFORE_ATTEMPT=trigger_synthetic_workers \
      gate_hold canary "${region}" python3 tools/watchdog.py \
      --regions "${region}" \
      --duration-min 3 \
      --rollback-after 3 \
      --skip-baseline \
      --initial-grace-sec 120; then
    exit 1
  fi
  check_not_aborted
elif [ -z "${previous_template}" ]; then
  echo "${region}: first deployment has no synthetic target yet; direct per-instance attestation + PONG is the bootstrap gate"
elif [ "${presence}" = missing ]; then
  echo "${region}: existing region is missing from synthetic status; failing closed" >&2
  exit 1
else
  echo "${region}: status.json stayed unreadable through the hold bound; failing closed" >&2
  exit 1
fi

if [ "${restore_drain_operation}" = "set" ]; then
  echo "restoring operator drain for ${region}"
  rollout_step update_drain set "${region}" operator
else
  echo "re-adding ${region} to canonical API DNS"
  rollout_step update_drain clear "${region}"
fi
promoted=1
rollout_step reconcile_dns
rollout_complete=1
record_state promoted
# The region is promoted: a failure to let its autoscaler go again must not
# fail it or stop a peer. The group then keeps a fixed size, as it always had.
bash tools/gcp-mig-autoscaler.sh resume "${region}" "${mig}" ||
  echo "::warning::${region}: promoted, but the autoscaler of ${mig} could not be resumed: run bash tools/gcp-mig-autoscaler.sh resume ${region} ${mig}" >&2
echo "${region} rollout healthy"
echo "::endgroup::"
