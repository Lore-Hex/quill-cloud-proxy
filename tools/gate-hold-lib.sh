# shellcheck shell=bash
# Hold a gateway gate, rather than fail it, while the control plane may be the
# cause; fail closed at a hard deadline. Rules and reasons: tools/gate_hold.py.
#
#   source tools/gate-hold-lib.sh
#   gate_hold <pong|pre-dns|canary|discovery> <region> <command> [args...]
#   gate_status_presence <region> [hold|once]
#                                    prints present, missing or unreadable
#   trigger_synthetic_workers        runs both synthetic monitors now; bounded
#                                    and never fatal
#
# The gate command runs exactly as it would without this library, in its own
# process group so that a deadline or a stop can end it with its children.
#
# Every attempt is judged on its own window, which starts when the attempt
# does, with one exception: the canary's evidence. A canary that passed while
# the control plane moved also needs fresh enclave-only rows from every
# monitor (tools/gate_hold.py), and for those rows the window starts when the
# PREVIOUS attempt of this gate_hold call began (the first attempt has only its
# own). A canary attempt is about four minutes. Each monitor publishes a given
# probe for a region only every three to six minutes, and the monitors are not
# in step, so one attempt's window usually holds one monitor's rows and not the
# other's. A window that started again with every re-run threw the earlier rows
# away, and the gate stayed inconclusive until its deadline while every monitor
# reported the region up. Two attempts are enough for both monitors to report.
# The window goes back no further, so that the rows are at most about two
# attempts old: older rows must not confirm a region that broke after them.
# Each re-run is still a whole new canary, the lane snapshots are still per
# attempt, and no other gate kind is given anything but its attempt's window.
# The window belongs to one gate_hold call; the next call starts with none.
#
# A re-run is costly: about five minutes of the job's hold budget, which all
# the regions share. So the canary gates do not wait for the monitors' own
# schedule. They set GATE_HOLD_BEFORE_ATTEMPT=trigger_synthetic_workers, and
# every canary attempt begins, once its window is open, by running both
# monitors, so that fresh rows from each usually land inside the first attempt.
# No other gate sets it: the PONG gates run the monitors once, before they
# start, as they always did.
#
# Time limits, all hard (an attempt in flight is killed at them):
#   TR_CP_HOLD_ATTEMPT_SECONDS  cap on any one attempt (0: none; default 0)
#   TR_CP_HOLD_MAX_SECONDS      per gate: how long one gate may hold, from its
#                               first inconclusive verdict (default 1200). The
#                               clock is per gate; a gate that passed leaves
#                               nothing behind for the next one.
#   TR_CP_HOLD_BUDGET_SECONDS   per job: total seconds held by all gates of all
#                               regions sharing TR_CP_HOLD_STATE_DIR (default
#                               1200). It keeps the job's worst case inside
#                               GitHub's six-hour limit. Concurrent holds both
#                               count, so a wave spends it twice as fast.
#   TR_CP_HOLD_SLEEP_SECONDS    pause between attempts while holding (60)
# A gate's worst case is therefore one capped attempt, its hold (at most the
# smaller of the two bounds), and two bounded journal reads plus one status
# read (GATE_HOLD_READ_SECONDS each, default 60; status.json 15).
#
# While a gate holds, the job budget is re-read on every poll, so holds that
# overlap (a wave's two regions) stop when their combined spend reaches it.
# A killed attempt gets GATE_HOLD_KILL_GRACE seconds (default 30) after TERM to
# run its own cleanup (verify-region-before-dns.sh restores a cold CNAME).
#
# A gate that writes the file named by GATE_HOLD_NO_RERUN_MARK (exported for
# each attempt) is never re-run: verify-region-before-dns.sh does when it
# swaps a first deployment's cold CNAME.
#
# gate_hold_region_spent <dir> <region> prints the seconds that region has held
# (finished plus open); roll-secondary-region.sh adds it to its forward
# deadline, so holding never eats the time its other steps are allowed.
#
# GATE_HOLD_STOP names a function that returns 0 when the gate must stop now
# (a peer region failed, the forward deadline passed). The attempt is then
# killed, the hold is recorded, and GATE_HOLD_ON_STOP runs (it may exit).
#
# GATE_HOLD_BEFORE_ATTEMPT names a function that the loop calls at the start of
# every attempt, after the attempt's window has opened and before the gate
# command runs. It is given the attempt's deadline (epoch seconds, or "" when
# there is none) and must return by then. Its exit status is ignored, so a
# failing hook never fails a gate. Its time is not free: it is spent inside the
# attempt, whose cap and deadlines do not move, so a slow hook leaves the gate
# command less of them. The gate command and its process group are exactly as
# without the hook. Unset, the loop calls nothing.
#
# trigger_synthetic_workers cuts each of its two calls off after
# GATE_HOLD_TRIGGER_SECONDS (default 20), and at the deadline it is given if
# that is sooner. A call that ignores TERM is killed 5 seconds later (it has
# nothing to clean up), so the two calls cost an attempt about 50 seconds at
# most. A stop (GATE_HOLD_STOP) that arrives during a call ends that call at
# once and takes effect when the gate command starts.

GATE_HOLD_TOOLS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GATE_HOLD_TIMEOUT_STATUS=124

gate_hold_number() {
  # gate_hold_number <name> <default> [allow-zero]: print a validated setting.
  local name="$1" default="$2" zero="${3:-}" value
  value="${!name:-${default}}"
  if [[ "${value}" =~ ^[1-9][0-9]*$ ]] || { [ -n "${zero}" ] && [ "${value}" = 0 ]; }; then
    printf '%s\n' "${value}"
    return 0
  fi
  echo "::error::${name} must be a positive whole number of seconds, not '${value}'" >&2
  return 2
}

gate_hold_monitors() {
  local monitors="${WAIT_UP_MONITOR_REGIONS-us-central1,europe-west4}"
  if ! [[ "${monitors//[[:space:],]/}" =~ [a-z] ]]; then
    echo "::error::WAIT_UP_MONITOR_REGIONS names no monitor region" >&2
    return 2
  fi
  printf '%s\n' "${monitors}"
}

gate_hold_status_url() {
  # Defeat the status page's s-maxage and stale-while-revalidate caching, the
  # way tools/watchdog.py does.
  printf '%s?gate_hold=%s%s%s\n' "${STATUS_URL:-https://trustedrouter.com/status.json}" \
    "$(date +%s)" "$$" "${RANDOM}"
}

gate_hold_curl_status() {
  curl -sS --max-time 15 -H 'Cache-Control: no-cache' -H 'Pragma: no-cache' \
    "$(gate_hold_status_url)" 2>/dev/null
}

# gate_hold_run <deadline|""> <command...>: run a command in its own process
# group. Kill the group at the deadline (status 124) or when GATE_HOLD_STOP
# says so (then GATE_HOLD_ON_STOP runs; status 75 if it returns).
gate_hold_run() {
  local deadline="$1" pid status=0 grace polls=0 cut
  shift
  grace="$(gate_hold_number GATE_HOLD_KILL_GRACE 30)" || return 2
  set -m
  "$@" &
  pid=$!
  set +m
  while kill -0 "${pid}" 2>/dev/null; do
    cut=0
    if [ -n "${deadline}" ] && [ "$(date +%s)" -ge "${deadline}" ]; then cut=1; fi
    # Overlapping holds spend the job budget together: re-read it every second.
    if [ "${cut}" -eq 0 ] && [ -n "${_gh_budget_state:-}" ] && [ $((polls % 5)) -eq 0 ] \
        && [ "$(gate_hold_spent "${_gh_budget_state}")" -ge "${_gh_budget}" ]; then cut=1; fi
    polls=$((polls + 1))
    if [ "${cut}" -eq 1 ] || { [ -n "${GATE_HOLD_STOP:-}" ] && "${GATE_HOLD_STOP}"; }; then
      if ! kill -0 "${pid}" 2>/dev/null; then
        break  # it finished on its own just now: its status stands
      fi
      kill -TERM -- "-${pid}" 2>/dev/null || kill -TERM "${pid}" 2>/dev/null || true
      for _ in $(seq 1 "${grace}"); do
        kill -0 "${pid}" 2>/dev/null || break
        sleep 1
      done
      kill -KILL -- "-${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
      if [ "${cut}" -eq 1 ]; then
        return "${GATE_HOLD_TIMEOUT_STATUS}"
      fi
      return 75
    fi
    sleep 0.2
  done
  wait "${pid}" || status=$?
  return "${status}"
}

gate_hold_min() {
  local best="" value
  for value in "$@"; do
    [ -n "${value}" ] || continue
    if [ -z "${best}" ] || [ "${value}" -lt "${best}" ]; then best="${value}"; fi
  done
  printf '%s\n' "${best}"
}

# Job budget bookkeeping. held-<region> lists finished holds in seconds;
# holding-<region> holds the start of the region's open hold (a region runs one
# gate at a time). Any write that fails makes the caller fail closed. An open
# hold whose record starts after now has held nothing: it adds nothing, and it
# takes nothing back from what the other records say was spent.
#
# Every record is read whole before any of it is added: a line of digits that
# its write finished, of at most nine digits for a hold and eighteen for a
# start, so that no sum wraps, and the job's total is at most
# GATE_HOLD_SPENT_ALL. Records that are not all such lines cannot be
# relied on, and each reader then errs its own safe way: the job's total says
# that all of any budget is spent, and a region's own spend, which only ever
# lengthens a deadline, says that the region held nothing. So does a region
# whose sum no job can have held, such as an open hold that lost its last
# digits.
GATE_HOLD_SPENT_ALL=999999999

# gate_hold_held <file>: the sum of a held-<region> file; 0 for a file that is
# not there. Fails for a file with any other line, or whose last line its
# write did not finish. With lines of nine digits at most, no file of fewer
# than nine billion lines wraps the sum.
gate_hold_held() {
  local file="$1" total=0 value=""
  [ -e "${file}" ] || { printf '0\n'; return 0; }
  [ -f "${file}" ] && [ -r "${file}" ] || return 1
  while IFS= read -r value; do
    [[ "${value}" =~ ^[0-9]{1,9}$ ]] || return 1
    total=$(( total + 10#${value} ))
  done < "${file}"
  [ -z "${value}" ] || return 1
  printf '%s\n' "${total}"
}

# gate_hold_started <file>: the start a holding-<region> file records. Fails
# unless the file is that one finished line.
gate_hold_started() {
  local value="" rest=""
  { IFS= read -r value && ! IFS= read -r rest && [ -z "${rest}" ]; } 2>/dev/null < "$1" || return 1
  [[ "${value}" =~ ^[0-9]{1,18}$ ]] || return 1
  printf '%s\n' "$(( 10#${value} ))"
}

gate_hold_spent() {
  local dir="$1" now total=0 file value
  now="$(date +%s)"
  for file in "${dir}"/held-*; do
    [ -e "${file}" ] || continue
    value="$(gate_hold_held "${file}")" || { printf '%s\n' "${GATE_HOLD_SPENT_ALL}"; return 0; }
    total=$(( total + value ))
  done
  for file in "${dir}"/holding-*; do
    [ -e "${file}" ] || continue
    value="$(gate_hold_started "${file}")" || { printf '%s\n' "${GATE_HOLD_SPENT_ALL}"; return 0; }
    if (( now > value )); then total=$(( total + now - value )); fi
  done
  if (( total > GATE_HOLD_SPENT_ALL )); then total=${GATE_HOLD_SPENT_ALL}; fi
  printf '%s\n' "${total}"
}

gate_hold_region_spent() {
  local dir="$1" region="$2" now total value
  now="$(date +%s)"
  total="$(gate_hold_held "${dir}/held-${region}")" || { printf '0\n'; return 0; }
  if [ -e "${dir}/holding-${region}" ]; then
    value="$(gate_hold_started "${dir}/holding-${region}")" || { printf '0\n'; return 0; }
    if (( now > value )); then total=$(( total + now - value )); fi
  fi
  if (( total >= GATE_HOLD_SPENT_ALL )); then total=0; fi
  printf '%s\n' "${total}"
}

# gate_hold_open <dir> <region>: records the start of the region's hold. A hold
# of an earlier gate of the region that could not be closed is closed first,
# so what it held stays counted; one that cannot be closed fails the open.
gate_hold_open() {
  local dir="$1" region="$2"
  mkdir -p "${dir}" 2>/dev/null || return 1
  if [ -e "${dir}/holding-${region}" ]; then
    gate_hold_close "${dir}" "${region}" || return 1
  fi
  printf '%s\n' "$(date +%s)" > "${dir}/holding-${region}" 2>/dev/null
}

# gate_hold_close <dir> <region>: moves the region's open hold to its finished
# holds. A start that cannot be read is left where it is, where it still says
# to the job's total that the budget is spent; a start after now held nothing.
gate_hold_close() {
  local dir="$1" region="$2" started held
  [ -e "${dir}/holding-${region}" ] || return 0
  started="$(gate_hold_started "${dir}/holding-${region}")" || return 1
  held=$(( $(date +%s) - started ))
  if (( held < 0 )); then held=0; fi
  printf '%s\n' "${held}" >> "${dir}/held-${region}" || return 1
  rm -f "${dir}/holding-${region}"
}

gate_hold_lanes() {
  # gate_hold_lanes <file> <deadline|"">: a bounded read of the lane state.
  local out="$1" deadline="$2" read_seconds
  read_seconds="$(gate_hold_number GATE_HOLD_READ_SECONDS 60)" || return 2
  deadline="$(gate_hold_min "$(( $(date +%s) + read_seconds ))" "${deadline}")"
  GATE_HOLD_STOP="" gate_hold_run "${deadline}" \
    gate_hold_write "${out}" python3 "${GATE_HOLD_TOOLS}/cloud-rollout.py" lanes --cloud gcp \
    || : > "${out}"
}

gate_hold_write() {
  local out="$1"
  shift
  "$@" > "${out}" 2>/dev/null
}

# gate_hold_trigger <job> <location> <cut|"">: run one Cloud Scheduler job now.
# Never fatal. Cut off after GATE_HOLD_TRIGGER_SECONDS, or at <cut> (epoch
# seconds) if that is sooner. gcloud has nothing to clean up, so it gets a
# grace of 5 seconds after TERM, not an attempt's 30. A stop ends the call at
# once and is acted on when the gate command starts.
gate_hold_trigger() {
  local job="$1" location="$2" cut="$3" seconds status=0
  seconds="$(gate_hold_number GATE_HOLD_TRIGGER_SECONDS 20)" || seconds=20
  GATE_HOLD_KILL_GRACE=5 gate_hold_run "$(gate_hold_min "$(( $(date +%s) + seconds ))" "${cut}")" \
    gcloud scheduler jobs run "${job}" \
      --location="${location}" --project=quill-cloud-proxy || status=$?
  if [ "${status}" -eq "${GATE_HOLD_TIMEOUT_STATUS}" ]; then
    echo "${job}: the trigger was cut off; continuing without it" >&2
  fi
  return 0
}

# Run both active monitors now, so that a gate does not wait for a stale row
# from either. The only copy of these calls: the PONG gates run it once before
# they start, and the canary gates before every attempt (as
# GATE_HOLD_BEFORE_ATTEMPT, which passes the attempt's deadline).
trigger_synthetic_workers() {
  gate_hold_trigger trusted-router-synthetic-us-central1-every-three-minutes us-central1 "${1:-}"
  gate_hold_trigger trusted-router-synthetic-europe-west4-every-three-minutes europe-west4 "${1:-}"
}

gate_hold() {
  local kind="$1" region="$2" max pause cap budget monitors state own_state=0 work
  local since previous_since="" judged_since attempt_deadline cut_deadline hold_deadline=""
  local status=1 decision remaining status_after_pause _gh_budget_state="" _gh_budget
  shift 2
  max="$(gate_hold_number TR_CP_HOLD_MAX_SECONDS 1200)" || return 2
  pause="$(gate_hold_number TR_CP_HOLD_SLEEP_SECONDS 60)" || return 2
  cap="$(gate_hold_number TR_CP_HOLD_ATTEMPT_SECONDS 0 zero)" || return 2
  budget="$(gate_hold_number TR_CP_HOLD_BUDGET_SECONDS 1200)" || return 2
  monitors="$(gate_hold_monitors)" || return 2
  state="${TR_CP_HOLD_STATE_DIR:-}"
  if [ -z "${state}" ]; then
    state="$(mktemp -d "${TMPDIR:-/tmp}/tr-cp-hold-XXXXXX")" || return 1
    own_state=1
  fi
  work="$(mktemp -d "${TMPDIR:-/tmp}/tr-gate-hold-XXXXXX")" || return 1
  _gh_budget="${budget}"
  while true; do
    since="$(date +%s)"
    attempt_deadline=""
    if [ "${cap}" -gt 0 ]; then attempt_deadline=$((since + cap)); fi
    # While holding, the gate's own deadline and the job budget cut the attempt.
    cut_deadline=""
    if [ -n "${hold_deadline}" ]; then
      remaining=$((budget - $(gate_hold_spent "${state}")))
      cut_deadline="$(gate_hold_min "${hold_deadline}" "$((since + remaining))")"
      if [ "${since}" -ge "${cut_deadline}" ]; then
        # Never start an attempt that has no time left.
        echo "::error::${region}: ${kind} gate still inconclusive when its hold bound or the job's ran out; failing closed" >&2
        gate_hold_close "${state}" "${region}" || true
        rm -rf "${work}"
        [ "${own_state}" -eq 1 ] && rm -rf "${state}"
        [ "${status}" -ne 0 ] && return "${status}"
        return 1
      fi
    fi
    attempt_deadline="$(gate_hold_min "${attempt_deadline}" "${cut_deadline}")"
    # The optional hook, inside this attempt's window. Its exit status is
    # ignored; its time is spent out of this attempt's cap and deadlines.
    if [ -n "${GATE_HOLD_BEFORE_ATTEMPT:-}" ]; then
      "${GATE_HOLD_BEFORE_ATTEMPT}" "${attempt_deadline}" || true
    fi
    gate_hold_lanes "${work}/before.json" "${attempt_deadline}"
    status=0
    # The PONG gate and the classifier judge the same window.
    export WAIT_UP_STARTED_AT="${since}" GATE_HOLD_NO_RERUN_MARK="${work}/no-rerun"
    gate_hold_run "${attempt_deadline}" "$@" || status=$?
    unset WAIT_UP_STARTED_AT GATE_HOLD_NO_RERUN_MARK
    if [ "${status}" -eq 75 ] && [ -n "${GATE_HOLD_STOP:-}" ]; then
      gate_hold_close "${state}" "${region}" || true
      rm -rf "${work}"
      [ "${own_state}" -eq 1 ] && rm -rf "${state}"
      "${GATE_HOLD_ON_STOP:-:}"
      return 75
    fi
    if [ -e "${work}/no-rerun" ] && [ "${status}" -ne 0 ]; then
      echo "::error::${region}: ${kind} gate failed after changing DNS (a first deployment's bootstrap); it is never re-run" >&2
      gate_hold_close "${state}" "${region}" || true
      rm -rf "${work}"
      [ "${own_state}" -eq 1 ] && rm -rf "${state}"
      return "${status}"
    fi
    if [ -n "${hold_deadline}" ] && [ "${status}" -eq "${GATE_HOLD_TIMEOUT_STATUS}" ] \
        && { [ "$(date +%s)" -ge "${cut_deadline}" ] \
             || [ "$(gate_hold_spent "${state}")" -ge "${budget}" ]; }; then
      echo "::error::${region}: ${kind} gate still inconclusive at its hold deadline; the attempt in flight was stopped; failing closed" >&2
      gate_hold_close "${state}" "${region}" || true
      rm -rf "${work}"
      [ "${own_state}" -eq 1 ] && rm -rf "${state}"
      return "${status}"
    fi
    if [ "${status}" -eq 0 ] && [ "${kind}" != canary ]; then
      gate_hold_close "${state}" "${region}" || true
      rm -rf "${work}"
      [ "${own_state}" -eq 1 ] && rm -rf "${state}"
      return 0
    fi
    gate_hold_lanes "${work}/after.json" "${cut_deadline}"
    gate_hold_curl_status > "${work}/status.json" || true
    # A canary pass is confirmed by the rows since the previous attempt began,
    # or since its own start on the first attempt (see the header). Every other
    # verdict reads this attempt's own window.
    judged_since="${since}"
    if [ "${kind}" = canary ] && [ "${status}" -eq 0 ]; then judged_since="${previous_since:-${since}}"; fi
    previous_since="${since}"
    decision="$(WAIT_UP_MONITOR_REGIONS="${monitors}" python3 "${GATE_HOLD_TOOLS}/gate_hold.py" decide \
      --kind "${kind}" --region "${region}" --status "${status}" --since "${judged_since}" \
      --before "${work}/before.json" --after "${work}/after.json" \
      --status-json "${work}/status.json")" || decision=""
    case "${decision}" in
      pass)
        gate_hold_close "${state}" "${region}" || true
        rm -rf "${work}"
        [ "${own_state}" -eq 1 ] && rm -rf "${state}"
        return 0 ;;
      gateway:*)
        echo "${region}: ${kind} gate failed; attributed to the gateway: ${decision#gateway:}" >&2
        gate_hold_close "${state}" "${region}" || true
        rm -rf "${work}"
        [ "${own_state}" -eq 1 ] && rm -rf "${state}"
        [ "${status}" -ne 0 ] && return "${status}"
        return 1 ;;
      inconclusive:*)
        if [ -z "${hold_deadline}" ]; then
          if ! gate_hold_open "${state}" "${region}"; then
            echo "::error::${region}: cannot record the control-plane hold in ${state}; failing closed" >&2
            rm -rf "${work}"
            [ "${status}" -ne 0 ] && return "${status}"
            return 1
          fi
          hold_deadline=$(( $(date +%s) + max ))
          _gh_budget_state="${state}"
        fi
        status_after_pause=0
        gate_hold_pause "${region}" "${kind} gate inconclusive: ${decision#inconclusive:}" \
          "${hold_deadline}" "${state}" "${budget}" "${pause}" "${max}" || status_after_pause=$?
        if [ "${status_after_pause}" -eq 0 ]; then
          continue
        fi
        gate_hold_close "${state}" "${region}" || true
        rm -rf "${work}"
        [ "${own_state}" -eq 1 ] && rm -rf "${state}"
        if [ "${status_after_pause}" -eq 75 ]; then
          "${GATE_HOLD_ON_STOP:-:}"
          return 75
        fi
        [ "${status}" -ne 0 ] && return "${status}"
        return 1 ;;
      *)
        gate_hold_close "${state}" "${region}" || true
        rm -rf "${work}"
        [ "${own_state}" -eq 1 ] && rm -rf "${state}"
        if [ "${status}" -eq 0 ]; then
          # Only a canary pass reaches here; without a decision it cannot be
          # confirmed against a moving control plane.
          echo "::error::${region}: the classifier could not decide a ${kind} pass; failing closed" >&2
          return 1
        fi
        return "${status}" ;;
    esac
  done
}

# gate_hold_pause <region> <reason> <deadline> <state> <budget> <pause> <max>:
# 0 to run the gate again, 1 when the bound is spent, 75 when told to stop.
gate_hold_pause() {
  local region="$1" reason="$2" deadline="$3" state="$4" budget="$5" pause="$6" max="$7"
  local now spent
  now="$(date +%s)"
  spent="$(gate_hold_spent "${state}")"
  if [ "${now}" -ge "${deadline}" ] || [ "${spent}" -ge "${budget}" ]; then
    echo "::error::${region}: ${reason}; this gate's hold bound (${max}s) or the job's (${budget}s, ${spent}s spent) is reached; failing closed" >&2
    return 1
  fi
  echo "::warning::${region}: ${reason}; the region stays out of canonical DNS and the gate re-runs in ${pause}s (hold ends at $(( deadline - now ))s from now; job budget ${spent}s of ${budget}s)" >&2
  for _ in $(seq 1 "${pause}"); do
    if [ -n "${GATE_HOLD_STOP:-}" ] && "${GATE_HOLD_STOP}"; then return 75; fi
    [ "$(date +%s)" -ge "${deadline}" ] && break
    # Another region's hold may spend the rest of the budget meanwhile.
    [ "$(gate_hold_spent "${state}")" -ge "${budget}" ] && break
    sleep 1
  done
  return 0
}

# An unreadable status page is the control plane's failure: re-read it within
# the hold bounds instead of failing a healthy region at once. A readable page
# that does not list the region is reported as missing, as before. `once`
# reads a single time (a first deployment has no synthetic gate to wait for).
# Its hold counts against the job budget like any gate's.
gate_status_presence() {
  local region="$1" mode="${2:-hold}" body max pause budget state deadline="" result
  max="$(gate_hold_number TR_CP_HOLD_MAX_SECONDS 1200)" || { echo unreadable; return 0; }
  pause="$(gate_hold_number TR_CP_HOLD_SLEEP_SECONDS 60)" || { echo unreadable; return 0; }
  budget="$(gate_hold_number TR_CP_HOLD_BUDGET_SECONDS 1200)" || { echo unreadable; return 0; }
  state="${TR_CP_HOLD_STATE_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/tr-cp-hold-XXXXXX")}"
  while true; do
    if body="$(curl -fsS --max-time 15 -H 'Cache-Control: no-cache' -H 'Pragma: no-cache' \
          "$(gate_hold_status_url)")" \
        && jq -e 'type == "object"' >/dev/null 2>&1 <<<"${body}"; then
      if jq -e --arg region "${region}" \
          '[.. | objects | select(.target_region? == $region)] | length > 0' \
          >/dev/null <<<"${body}"; then
        result=present
      else
        result=missing
      fi
      break
    fi
    result=unreadable
    [ "${mode}" = once ] && break
    if [ -z "${deadline}" ]; then
      if ! gate_hold_open "${state}" "${region}"; then
        echo "::error::${region}: cannot record the control-plane hold in ${state}; failing closed" >&2
        break
      fi
      deadline=$(( $(date +%s) + max ))
    fi
    gate_hold_pause "${region}" "status.json is unreadable" "${deadline}" \
      "${state}" "${budget}" "${pause}" "${max}" || break
  done
  gate_hold_close "${state}" "${region}" || true
  echo "${result}"
}
