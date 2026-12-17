#!/usr/bin/env bash
# The check before the last wave of a release
# (docs/design/sealed-batches-first-launch.md, "The release interlock").
# Before anything of the last region is replaced, every instance of that
# region gives a complete signed answer, and every epoch that was live at the
# release's entry, and every epoch one of those instances holds, is proven by
# two instances outside the region. It reads, and changes nothing.
#
#   last-wave-continuity.sh mark                 prints where the step stands
#                                                as it starts
#   last-wave-continuity.sh check <region>...    runs the check, with that line
#                                                in LAST_WAVE_MARK and the
#                                                baseline in BASELINE; the
#                                                regions are the ones its step
#                                                rolled
#
# The rollout job runs it at the end of the step that rolls the regions before
# the last one: they are promoted, nothing of the last region is touched yet,
# and the other cloud's credentials for the last region's step are renewed
# only afterwards. So the check takes nothing from that step, neither from its
# forward deadline nor from the lifetime of those credentials.
#
# The job has no minutes left for a step of its own: tools/test_gate_hold.py
# recomputes its worst case against the limit of a hosted job, and counts a
# step whose regions were promoted at its forward deadline, the minutes after
# it, and what its regions held from the job's hold budget. A wave is done
# well before that. The check ends where that count ends, and after ten
# minutes at most: every part below has a limit of its own, and no limit and
# no wait reaches past that end. So this script also brings what the two
# continuity jobs get from steps of their own, the pinned cosign and the
# verifier's runtime. The whole takes well under a minute when nothing has to
# be waited for. It ends with 0 when the check passed and with 1 otherwise,
# also when its step left it no time. What a refusal costs is the step's to
# say.
set -euo pipefail

# What tools/test_gate_hold.py counts after a region's forward deadline, in
# seconds; the time this script's own lines may take outside a limit; and the
# most the check takes whatever the step left.
TAIL_SECONDS=240
MARGIN_SECONDS=30
MAX_SECONDS=600

# shellcheck source=tools/gate-hold-lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/gate-hold-lib.sh"

usage() {
  echo "usage: $0 mark | check <region>..." >&2
  exit 2
}

# What is printed for a hold budget that is all spent, whatever its size.
SPENT_ALL=999999999

# The seconds the job's hold budget has spent so far, by the records of all
# its gates (tools/gate-hold-lib.sh). A total that is no number of seconds a
# job can have held says the records are not to be relied on, and then
# nothing of the budget is taken to be left: the step gets no time from it.
spent_so_far() {
  local spent=0
  if [[ -n "${TR_CP_HOLD_STATE_DIR:-}" ]]; then
    spent="$(gate_hold_spent "${TR_CP_HOLD_STATE_DIR}")"
  fi
  [[ "$spent" =~ ^[0-9]{1,9}$ ]] || spent="$SPENT_ALL"
  printf '%s\n' "$spent"
}

# held_by <region>...: the seconds these regions held. A region holds under
# its own name, and under the names of the step's regions nothing holds
# before their step (tools/test_gate_hold.py). A region whose records give no
# such number adds nothing, which leaves the check less time and not more.
held_by() {
  local total=0 region seconds
  if [[ -n "${TR_CP_HOLD_STATE_DIR:-}" ]]; then
    for region in "$@"; do
      seconds="$(gate_hold_region_spent "${TR_CP_HOLD_STATE_DIR}" "$region")"
      [[ "$seconds" =~ ^[0-9]{1,9}$ ]] || seconds=0
      total="$(( total + seconds ))"
    done
  fi
  printf '%s\n' "$total"
}

case "${1:-}" in
  mark)
    [[ "$#" -eq 1 ]] || usage
    printf '%s %s\n' "$(date +%s)" "$(spent_so_far)"
    exit 0
    ;;
  check)
    shift
    [[ "$#" -ge 1 ]] || usage
    for region in "$@"; do
      [[ "$region" =~ ^[a-z]+-[a-z]+[0-9]+$ ]] || usage
    done
    regions=("$@")
    ;;
  *)
    usage
    ;;
esac

: "${RUNNER_TEMP:?}" "${GITHUB_RUN_ID:?}" "${GITHUB_RUN_ATTEMPT:?}" "${GITHUB_SHA:?}" "${IMAGE_DIGEST:?}"

baseline="${BASELINE:-}"
if (( ${#baseline} < 1 || ${#baseline} > 65536 )) || [[ ! "$baseline" =~ ^[0-9a-fA-F]+$ ]]; then
  echo "missing or invalid continuity baseline" >&2
  exit 1
fi
# The checker reads the baseline from its input. Nothing started here needs
# it in its environment.
unset BASELINE

# Where the check has to end: where the count of its step ends. The step's
# forward deadline runs from its start, and grows by what its regions held
# (tools/roll-secondary-region.sh). The job's worst case counts the hold
# budget once, so the step has no more of it than was left when it started:
# what the records of an earlier region say, also one that was never closed
# and still grows, was spent before, and is not counted here a second time.
if [[ ! "${LAST_WAVE_MARK:-}" =~ ^([0-9]{1,12})\ ([0-9]{1,9})$ ]]; then
  echo "last-wave check: the start of its step is not known" >&2
  exit 1
fi
started="${BASH_REMATCH[1]}"
spent_before="${BASH_REMATCH[2]}"
forward="${TR_SECONDARY_WORKER_TIMEOUT:-}"
if [[ ! "$forward" =~ ^[0-9]{1,6}$ ]]; then
  echo "last-wave check: the forward deadline of its step is not known" >&2
  exit 1
fi
budget="${TR_CP_HOLD_BUDGET_SECONDS:-1200}"
[[ "$budget" =~ ^[0-9]{1,6}$ ]] || budget=1200
unspent="$(( budget - spent_before ))"
if (( unspent < 0 )); then unspent=0; fi
held="$(held_by "${regions[@]}")"
if (( held > unspent )); then held="$unspent"; fi
now="$(date +%s)"
deadline="$(( started + forward + TAIL_SECONDS + held - MARGIN_SECONDS ))"
if (( deadline > now + MAX_SECONDS )); then
  deadline="$(( now + MAX_SECONDS ))"
fi

# The seconds left until the check has to end.
left() {
  printf '%s\n' "$(( deadline - $(date +%s) ))"
}

# bounded <seconds> <command...>: the command, under its own limit or what is
# left, whichever is less. With nothing left it is not started.
bounded() {
  local limit="$1" remaining
  shift
  remaining="$(left)"
  if (( remaining < 1 )); then
    return 124
  fi
  if (( remaining < limit )); then
    limit="$remaining"
  fi
  timeout -s 9 "${limit}s" "$@"
}

# pause <seconds>: the wait before another try, cut to what is left. With
# nothing left there is no other try.
pause() {
  local seconds="$1" remaining
  remaining="$(left)"
  if (( remaining < 1 )); then
    return 1
  fi
  if (( remaining < seconds )); then
    seconds="$remaining"
  fi
  sleep "$seconds"
}

# fail <what>: the reason the check did not run to its end, on one line.
fail() {
  if (( $(left) < 1 )); then
    echo "last-wave check: its step left it no time" >&2
  else
    echo "last-wave check: $1" >&2
  fi
  exit 1
}

cd "$(dirname "${BASH_SOURCE[0]}")/.."
if [[ "$(git rev-parse HEAD)" != "$GITHUB_SHA" ]]; then
  echo "last-wave check: the checkout is not the release's commit" >&2
  exit 1
fi

work="${RUNNER_TEMP}/last-wave-continuity"
mkdir -p "$work"

# cosign, by the release and the checksum that .github/actions/cosign-install
# pins for it. tools/test_continuity_workflow.py holds the two to each other.
COSIGN_RELEASE=v2.6.5
COSIGN_SHA256=c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644
if [[ "$(uname -s)/$(uname -m)" != "Linux/x86_64" ]]; then
  echo "last-wave check: no pinned cosign for this machine" >&2
  exit 1
fi
ready=""
for try in 1 2 3; do
  if (( try > 1 )) && ! pause 2; then
    break
  fi
  if bounded 25 curl -fsSL --connect-timeout 10 -o "${work}/cosign.download" \
      "https://github.com/sigstore/cosign/releases/download/${COSIGN_RELEASE}/cosign-linux-amd64" \
      && echo "${COSIGN_SHA256}  ${work}/cosign.download" | bounded 10 sha256sum --check --strict --quiet -; then
    ready=1
    break
  fi
  # What was fetched and is not the pinned file does not stay.
  rm -f "${work}/cosign.download"
done
if [[ -z "$ready" ]]; then
  fail "no cosign with the pinned checksum"
fi
chmod 0755 "${work}/cosign.download"
mv -f "${work}/cosign.download" "${work}/cosign"

# The verifier's runtime, from the hashes of tools/verify-attestation.py.lock.
# A second try starts in a directory of its own.
runtime=""
for try in 1 2; do
  if (( try > 1 )) && ! pause 2; then
    break
  fi
  if bounded 90 python3 tools/release_possession.py prepare-runtime "${work}/proof-verifier-${try}"; then
    runtime="${work}/proof-verifier-${try}"
    break
  fi
done
if [[ -z "$runtime" ]]; then
  fail "the verifier's runtime could not be prepared"
fi

# The checker gets the release's identity and its baseline. It gets none of
# what this job holds for GitHub, for the probes or for the other cloud.
if ! bounded 320 env -u GH_TOKEN -u STAGE_D_PROBE_API_KEY \
    -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN \
    PATH="${work}:${PATH}" \
    "${runtime}/bin/python" -m tools.release_continuity last-wave \
    --run "$GITHUB_RUN_ID" --attempt "$GITHUB_RUN_ATTEMPT" --source "$GITHUB_SHA" \
    --incoming "$IMAGE_DIGEST" <<< "$baseline"; then
  fail "did not pass"
fi
