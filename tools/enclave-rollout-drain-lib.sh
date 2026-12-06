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
# with anything else) is left where it is, with a warning.
end_pass_handover() {
  local directory="${QUILL_MEMBERSHIP_FILE%/*}"
  case "${directory##*/}/${QUILL_MEMBERSHIP_FILE##*/}" in
    quill-handover-??????/handover.json) rm -rf "${directory}" ;;
    *) echo "::warning::${QUILL_MEMBERSHIP_FILE:-QUILL_MEMBERSHIP_FILE} is not a handover new_pass_handover made; left as it is" >&2 ;;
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

# One reconcile pass, then the backup domains: the full copy after a pass that
# succeeded, only the withdrawal after one that failed. A full copy that fails
# is followed by the withdrawal too. The copy withdraws on its own only with
# the address read, in any setting: with the address unreadable, for a
# failure before it reads any source, or when the copy's own process is
# killed, the names it did not reach would keep the address. (A kill of the
# whole step or job runs nothing after it, this included.) Returns the
# pass's own status when it failed, and the copy's when it did not.
# Variables the caller puts in front of the call reach the pass. The pass
# hands the copy what it published in a file new for this call
# (new_pass_handover).
reconcile_and_copy_backup_dns() {
  local status=0
  local -x QUILL_MEMBERSHIP_FILE
  QUILL_MEMBERSHIP_FILE="$(new_pass_handover)" || return 1
  uv run --script tools/reconcile-enclave-dns.py --apply || status=$?
  if [ "${status}" -eq 0 ]; then
    python3 tools/sync-route53-api-aliases.py --apply || status=$?
    if [ "${status}" -ne 0 ]; then
      follow_backup_dns_withdrawal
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
# follow_withdrawal), in every setting.
# One copy that fails does not fail the roll either: one that copied every
# source but those the pass published nothing current in (status 4,
# sync-route53-api-aliases.py NO_MEMBERSHIP_STATUS): a pass that failed
# before its records were published, below the floor (the canonical
# record), or under `only` with no attested membership. Their names keep
# what they hold, less the balancer's address, as after a pass that failed
# before the copy was bound to what passes publish. Except with `draining`
# as the first argument: the call right after the roll drains its region.
# There such a copy may have left the region's instances in the backup
# names, and the roll must not touch the region (the canonical wait,
# wait-canonical-drained.sh, reads no backup name), so status 4 is returned
# as it is and fails the roll before anything is rolled.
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
  if [ "${status}" -eq 4 ] && [ "${1-}" = draining ]; then
    echo "::error::the backup domains were not all copied from the pass that drained this region, so they may still send callers to it; the roll stops before the region is touched" >&2
    return 4
  fi
  if [ "${status}" -eq 4 ]; then
    echo "::warning::the pass published nothing current for some backup names; they keep what they hold, and the roll goes on" >&2
    return 0
  fi
  return "${status}"
}
