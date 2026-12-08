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

# Every pass that a copy follows hands the copy what it published in a file
# of its own, new for that pass (QUILL_MEMBERSHIP_FILE,
# gcp_gateway_balancer.membership_file): in a private directory made for it
# and removed after the copy. A copy never reads what an earlier pass wrote,
# not even a file that pass could not remove. Prints the file's name.
new_pass_handover() {
  local directory
  directory="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/quill-handover-XXXXXX")" || return 1
  printf '%s\n' "${directory}/handover.json"
}

# Removes the directory new_pass_handover made for the pass, and nothing else:
# a QUILL_MEMBERSHIP_FILE of any other shape (a caller's own, a folder shared
# with anything else, none at all, under set -u too) is left where it is, with
# a warning.
end_pass_handover() {
  local file="${QUILL_MEMBERSHIP_FILE-}"
  local directory="${file%/*}"
  case "${directory##*/}/${file##*/}" in
    quill-handover-??????/handover.json) rm -rf -- "${directory}" ;;
    *) echo "::warning::${file:-QUILL_MEMBERSHIP_FILE} is not a handover new_pass_handover made; left as it is" >&2 ;;
  esac
}

# After a reconcile pass that failed, nothing is copied to the backup domains,
# but the gateway load balancer's address still follows the canonical record
# out of them: below the floor, or after the B7 emergency, the pass takes it
# out of the canonical record and then fails (docs/runbooks/
# gateway-balancer.md, "Below the floor"). Also after a full copy that
# failed. Copies nothing else; a failure here is a warning, because the
# caller is already failing with the pass's or the copy's status. A name
# that is the balancer's address alone gets the attested membership the pass
# before it handed over (QUILL_MEMBERSHIP_FILE, the caller's), if any.
follow_backup_dns_withdrawal() {
  python3 tools/sync-route53-api-aliases.py --apply --withdrawal-only ||
    echo "::warning::the backup domains could not be checked for the balancer's address" >&2
}

# The reconciler's exit status for a pass whose one failure is the gateway
# membership records (tools/reconcile-enclave-dns.py, MEMBERSHIP_FAILED_STATUS).
# Every name customers resolve was reconciled, and the backup domains copy
# those names, so the copy treats it as a pass that succeeded.
RECONCILE_MEMBERSHIP_FAILED_STATUS=4

# The Route 53 copy's exit status when every source was copied but those the
# pass published nothing current in (tools/sync-route53-api-aliases.py,
# NOTHING_HANDED_OVER_STATUS). A status of the copy, never of a pass: it is
# not RECONCILE_MEMBERSHIP_FAILED_STATUS, and no function here turns one into
# the other.
COPY_NOTHING_HANDED_OVER_STATUS=5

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
# after the copy rather than instead of it. A full copy that fails is
# followed by the withdrawal too. The copy withdraws on its own only with
# the address read, in any setting: with the address unreadable, for a
# failure before it reads any source, or when the copy's own process is
# killed, the names it did not reach would keep the address. (A kill of the
# whole step or job runs nothing after it, this included.) Returns the
# status of a copy that failed, and otherwise the pass's own. Variables the
# caller puts in front of the call reach the pass. The pass hands the copy
# what it published in a file new for this call (new_pass_handover).
reconcile_and_copy_backup_dns() {
  local status=0
  local -x QUILL_MEMBERSHIP_FILE
  QUILL_MEMBERSHIP_FILE="$(new_pass_handover)" || return 1
  reconcile_dns_pass "$@" || status=$?
  if [ "${status}" -eq 0 ] || [ "${status}" -eq "${RECONCILE_MEMBERSHIP_FAILED_STATUS}" ]; then
    local copied=0
    python3 tools/sync-route53-api-aliases.py --apply || copied=$?
    if [ "${copied}" -ne 0 ]; then
      follow_backup_dns_withdrawal
      status="${copied}"
    fi
  else
    follow_backup_dns_withdrawal
  fi
  end_pass_handover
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
# follow_withdrawal), in every setting. A pass whose one failure is the
# membership records is a failed pass like any other here: the roll goes on.
# One copy that fails does not fail the roll either: one that copied every
# source but those the pass published nothing current in
# (COPY_NOTHING_HANDED_OVER_STATUS): a pass that failed before its records
# were published, below the floor (the canonical record), or under `only`
# with no attested membership. Their names keep what they hold, less the
# balancer's address, as after a pass that failed before the copy was bound
# to what passes publish. Except with `draining` as the first argument: the
# call right after the roll drains its region. There such a copy may have
# left the region's instances in the backup names, and the roll must not
# touch the region (the canonical wait, wait-canonical-drained.sh, reads no
# backup name), so that status is returned as it is and fails the roll
# before anything is rolled.
# No withdrawal follows a copy that fails here. Not every failed copy fails
# the roll: wait_region_stable_with_dns_refresh ignores it, as it always has.
# What covers the names such a copy did not reach is the next copy: the
# wait's next round, the roll's next reconcile step (which fails the roll if
# its copy fails, and a recovery that then fails runs the withdrawal on its
# way out), or the five-minute workflow, which runs the withdrawal after a
# failed copy (reconcile_and_copy_backup_dns).
reconcile_and_copy_backup_dns_going_on() {
  local status=0
  local -x QUILL_MEMBERSHIP_FILE
  QUILL_MEMBERSHIP_FILE="$(new_pass_handover)" || return 1
  uv run --script tools/reconcile-enclave-dns.py --apply || true
  python3 tools/sync-route53-api-aliases.py --apply || status=$?
  end_pass_handover
  if [ "${status}" -eq "${COPY_NOTHING_HANDED_OVER_STATUS}" ] && [ "${1-}" = draining ]; then
    echo "::error::the backup domains were not all copied from the pass that drained this region, so they may still send callers to it; unless a second pass copies them all, the roll stops before the region is touched" >&2
    return "${COPY_NOTHING_HANDED_OVER_STATUS}"
  fi
  if [ "${status}" -eq "${COPY_NOTHING_HANDED_OVER_STATUS}" ]; then
    echo "::warning::the pass published nothing current for some backup names; they keep what they hold, and the roll goes on" >&2
    return 0
  fi
  return "${status}"
}
