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
# gateway-balancer.md, "Below the floor"). Copies nothing else; a failure here
# is a warning, because the caller is already failing with the pass's status.
follow_backup_dns_withdrawal() {
  python3 tools/sync-route53-api-aliases.py --apply --withdrawal-only ||
    echo "::warning::the backup domains could not be checked for the balancer's address" >&2
}

# One reconcile pass, then the backup domains: the full copy after a pass that
# succeeded, only the withdrawal after one that failed. Returns the pass's own
# status when it failed, and the copy's when it did not. Variables the caller
# puts in front of the call reach the pass.
reconcile_and_copy_backup_dns() {
  local status=0
  uv run --script tools/reconcile-enclave-dns.py --apply || status=$?
  if [ "${status}" -eq 0 ]; then
    python3 tools/sync-route53-api-aliases.py --apply
    return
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
# follow_withdrawal). With the setting `off` it is what it always was.
reconcile_and_copy_backup_dns_going_on() {
  uv run --script tools/reconcile-enclave-dns.py --apply || true
  python3 tools/sync-route53-api-aliases.py --apply
}
