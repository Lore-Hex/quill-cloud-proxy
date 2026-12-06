#!/usr/bin/env bash
# Shared policy for restoring a region's pre-rollout canonical drain state,
# and the one way every step and script runs a reconcile pass followed by the
# Route 53 copy to the backup domains.

rollout_restore_drain_operation() {
  local region="${1-}"
  local prior_state="${2-}"
  local prior_origin="${3-}"

  if [ "${prior_state}" = "drained" ] && \
      [[ "${prior_origin}" =~ ^rollout:[1-9][0-9]*$ ]]; then
    echo "::warning::${region} was drained by stale ${prior_origin}; restoring active and dropping the stale rollout drain" >&2
    printf '%s\n' clear
    return 0
  fi

  case "${prior_state}:${prior_origin}" in
    active:none)
      printf '%s\n' clear
      ;;
    drained:operator)
      printf '%s\n' set
      ;;
    *)
      echo "${region}: invalid pre-rollout drain state/origin '${prior_state}/${prior_origin}'; refusing to mutate DNS" >&2
      return 2
      ;;
  esac
}

# After a reconcile pass that failed, nothing is copied to the backup domains,
# but the gateway load balancer's address still follows the canonical record
# out of them: below the floor, or after the B7 emergency, the pass takes it
# out of the canonical record and then fails (docs/runbooks/
# gateway-balancer.md, "Below the floor"). Also after a full copy that
# failed. Copies nothing else; a failure here is a warning, because the
# caller is already failing with the pass's or the copy's status.
follow_backup_dns_withdrawal() {
  python3 tools/sync-route53-api-aliases.py --apply --withdrawal-only ||
    echo "::warning::the backup domains could not be checked for the balancer's address" >&2
}

# The reconciler's exit status for a pass whose one failure is the gateway
# membership records (tools/reconcile-enclave-dns.py, MEMBERSHIP_FAILED_STATUS).
# Every name customers resolve was reconciled, and the backup domains copy
# those names, so the copy treats it as a pass that succeeded.
RECONCILE_MEMBERSHIP_FAILED_STATUS=4

# One reconcile pass. A pass whose one failure is the membership records
# (RECONCILE_MEMBERSHIP_FAILED_STATUS) is a warning and returns 0, so that a
# rollout, a recovery, the five-minute workflow or an operator's change goes
# on: those records are secondary, and failing over them would stop a roll
# with its region drained, a recovery before its template is restored, a
# drain clearing with the region drained again, or the five-minute
# workflow's later checks. With --fail-on-membership (the mode workflow
# entering `only`, alone) the pass runs with --strict-membership, so that any
# membership record it could not reconcile fails it, whatever the record's
# marker's age, and the status is returned as it is. What pages on it is the
# scheduled Cloud Run reconciler's own `[FAIL] ` line and exit status
# (docs/runbooks/gateway-balancer.md, "The membership record"). Every other
# status is returned as it is. Variables the caller puts in front of the
# call reach the pass.
reconcile_dns_pass() {
  local status=0 strict=""
  if [ "${1-}" = "--fail-on-membership" ]; then
    strict="--strict-membership"
  fi
  uv run --script tools/reconcile-enclave-dns.py --apply ${strict:+"${strict}"} || status=$?
  if [ "${status}" -eq "${RECONCILE_MEMBERSHIP_FAILED_STATUS}" ] && \
      [ -z "${strict}" ]; then
    echo "::warning::the gateway membership records were not all reconciled (the reconciler's ERROR lines say why); every name customers resolve was, so this goes on" >&2
    return 0
  fi
  return "${status}"
}

# One reconcile pass (reconcile_dns_pass, given this function's argument),
# then the backup domains: the full copy after a pass that succeeded, only
# the withdrawal after one that failed. A pass whose one failure is the
# membership records gets the full copy: as a pass that succeeded, or, with
# --fail-on-membership, followed by that pass's status, so the caller fails
# after the copy rather than instead of it. A full copy that
# fails is followed by the withdrawal too. The copy withdraws on its own only
# with the setting on and the address read, and only for a failure inside
# its loop over the names: with `off` (a backup name can still hold the
# address from before the way back), with the address unreadable, for a
# failure before the loop, or when the copy's own process is killed, the
# names it did not reach would keep the address. (A kill of the whole step
# or job runs nothing after it, this included.) Returns the status of a copy
# that failed, and otherwise the pass's own. Variables the caller puts in
# front of the call reach the pass.
reconcile_and_copy_backup_dns() {
  local status=0
  reconcile_dns_pass "$@" || status=$?
  if [ "${status}" -eq 0 ] || [ "${status}" -eq "${RECONCILE_MEMBERSHIP_FAILED_STATUS}" ]; then
    local copied=0
    python3 tools/sync-route53-api-aliases.py --apply || copied=$?
    if [ "${copied}" -ne 0 ]; then
      follow_backup_dns_withdrawal
      return "${copied}"
    fi
    return "${status}"
  fi
  follow_backup_dns_withdrawal
  return "${status}"
}

# The one caller that has always gone on after a failed pass: the secondary
# rolls (tools/roll-secondary-region.sh). There a failed pass was hidden
# whenever the copy after it succeeded, and the roll went on; failing it would
# roll a healthy region back over a transient DNS error. So this is the copy
# as it always ran there, after the pass whatever its status, and the status
# returned is the copy's: the roll fails only where it failed before. The copy
# itself follows a withdrawal of the balancer's address: it copies a canonical
# record that lost it, or refuses a source that is too small and takes the
# address out of the backup names (sync-route53-api-aliases.py,
# follow_withdrawal). With the setting `off` it is what it always was. A
# pass whose one failure is the membership records is a failed pass like any
# other here: the roll goes on.
# No withdrawal follows a copy that fails here. Not every failed copy fails
# the roll: wait_region_stable_with_dns_refresh ignores it, as it always has.
# What covers the names such a copy did not reach is the next copy: the
# wait's next round, the roll's next reconcile step (which fails the roll if
# its copy fails, and a recovery that then fails runs the withdrawal on its
# way out), or the five-minute workflow, which runs the withdrawal after a
# failed copy (reconcile_and_copy_backup_dns).
reconcile_and_copy_backup_dns_going_on() {
  uv run --script tools/reconcile-enclave-dns.py --apply || true
  python3 tools/sync-route53-api-aliases.py --apply
}
