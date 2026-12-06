#!/usr/bin/env bash
# Hold a gateway group's autoscaler still while the group is drained, rolled,
# recovered or relieved, and let it go afterwards.
#
# Every gateway group has an autoscaler (quill-router infra/gateway_autoscalers.tf).
# On a group with none, as after the stockout workflow detached it, every
# command here reads the group once and changes nothing.
#
# The autoscaler's policy (size bounds, target, initialization period) is not
# set here: it is quill-router's Terraform (the design note there,
# docs/design/gateway-load-balancer.md, step 5, and its "The ceiling" for the
# size bounds). This script owns one thing, the autoscaler's MODE, which
# Terraform leaves alone:
#
#   suspend  Mode OFF, which freezes the group's size. Callers run it before a
#            region is drained or its template changes: every instance in the
#            region must pass the rollout's gates, including one added
#            mid-rollout, and the rollout's waits are sized for the group it
#            starts with.
#   resume   The steady mode, for an autoscaler that exists. It never creates
#            one and never changes the policy. The steady mode is
#            ONLY_SCALE_OUT in every balancer setting, `only` included: an
#            autoscaler's scale-in deletes an instance with no drain before
#            it, which cuts the callers of a DNS record that still names it
#            and, through the balancer, loses the connections it would have
#            sent that instance for some seconds (docs/runbooks/
#            gateway-balancer.md). An autoscaler found ON is set back to
#            ONLY_SCALE_OUT; nothing here ever sets ON.
#   detach   Delete the autoscaler and keep the group's current size, for
#            tools/relieve-mig-stockout.py, which resizes the group and deletes
#            instances by name. Terraform recreates it on its next apply.
#   mode     Print the autoscaler's mode (OFF, ONLY_SCALE_OUT, ON) or "none".
#
# Usage: gcp-mig-autoscaler.sh <suspend|resume|detach|mode> <region> <mig>
set -euo pipefail

usage() {
  echo "usage: $0 <suspend|resume|detach|mode> <region> <mig>" >&2
  exit 2
}

[ "$#" -eq 3 ] || usage
command_name="$1"
region="$2"
mig="$3"
case "${command_name}" in
  suspend|resume|detach|mode) ;;
  *) usage ;;
esac
if ! [[ "${region}" =~ ^[a-z]+-[a-z]+[0-9]+$ ]]; then
  echo "invalid region '${region}'" >&2
  exit 2
fi
if ! [[ "${mig}" =~ ^[a-z]([-a-z0-9]*[a-z0-9])?$ ]]; then
  echo "invalid MIG name '${mig}'" >&2
  exit 2
fi

PROJECT_ID="${PROJECT_ID:-quill-cloud-proxy}"
READ_ATTEMPTS="${AUTOSCALER_READ_ATTEMPTS:-3}"
READ_SLEEP_SECONDS="${AUTOSCALER_READ_SLEEP_SECONDS:-2}"
READBACK_ATTEMPTS="${AUTOSCALER_READBACK_ATTEMPTS:-6}"
READBACK_SLEEP_SECONDS="${AUTOSCALER_READBACK_SLEEP_SECONDS:-5}"
for setting in READ_ATTEMPTS READBACK_ATTEMPTS; do
  if ! [[ "${!setting}" =~ ^[1-9][0-9]*$ ]]; then
    echo "AUTOSCALER_${setting} must be a positive integer" >&2
    exit 2
  fi
done
for setting in READ_SLEEP_SECONDS READBACK_SLEEP_SECONDS; do
  if ! [[ "${!setting}" =~ ^[0-9]+$ ]]; then
    echo "AUTOSCALER_${setting} must be a whole number of seconds" >&2
    exit 2
  fi
done

log() { echo "[gcp-mig-autoscaler] ${region}/${mig}: $*" >&2; }
fail() {
  log "$*"
  exit 1
}

# Reads `gcloud ... managed describe --format=json`, which embeds the attached
# autoscaler under "autoscaler" (the group's own status names it too). Prints
# "<attached> <mode> <name>":
#   attached  present | none
#   mode      the autoscaler's mode | UNKNOWN | -   (the API's default is ON)
#   name      the autoscaler's name | -
STATE_PY="$(cat <<'PY'
import json
import sys

group = json.loads(sys.stdin.read())
autoscaler = group.get("autoscaler")
url = (group.get("status") or {}).get("autoscaler") or ""
if not autoscaler and not url:
    print("none - -")
    raise SystemExit(0)
if not isinstance(autoscaler, dict):
    print("present UNKNOWN", url.rsplit("/", 1)[-1] or "-")
    raise SystemExit(0)
policy = autoscaler.get("autoscalingPolicy") or {}
print("present", policy.get("mode") or "ON", autoscaler.get("name") or "-")
PY
)"

attached=""
mode=""
name=""

# One read of the group, retried: a transient read error must not fail a
# rollout. One that keeps failing does, before anything is changed.
load_state() {
  local described state_line attempt=1
  while :; do
    if described="$(gcloud --project "${PROJECT_ID}" compute instance-groups managed describe "${mig}" \
        --region="${region}" --format=json)" && \
        state_line="$(python3 -c "${STATE_PY}" <<<"${described}")"; then
      read -r attached mode name <<<"${state_line}"
      return 0
    fi
    if [ "${attempt}" -ge "${READ_ATTEMPTS}" ]; then
      fail "could not read the group after ${READ_ATTEMPTS} attempts"
    fi
    attempt=$((attempt + 1))
    sleep "${READ_SLEEP_SECONDS}"
  done
}

# A change counts only once it reads back: configured is not working.
# Usage: read_back <attached> <mode|any>
read_back() {
  local want_attached="$1" want_mode="$2" attempt=1
  while :; do
    load_state
    if [ "${attached}" = "${want_attached}" ] &&
        { [ "${want_mode}" = any ] || [ "${mode}" = "${want_mode}" ]; }; then
      return 0
    fi
    if [ "${attempt}" -ge "${READBACK_ATTEMPTS}" ]; then
      return 1
    fi
    attempt=$((attempt + 1))
    sleep "${READBACK_SLEEP_SECONDS}"
  done
}

cmd_suspend() {
  load_state
  if [ "${attached}" = none ]; then
    log "no autoscaler is attached; the group's size is already fixed"
    return 0
  fi
  if [ "${mode}" = OFF ]; then
    log "autoscaler ${name} is already off; the group's size is fixed"
    return 0
  fi
  log "turning autoscaler ${name} off (was ${mode}); the group's size is fixed until resume"
  gcloud --project "${PROJECT_ID}" compute instance-groups managed update-autoscaling "${mig}" \
    --region="${region}" --mode=off --quiet >/dev/null
  read_back present OFF || fail "autoscaler ${name} does not read back as off"
}

# The one steady mode, whatever the balancer setting (the header says why).
STEADY_MODE=ONLY_SCALE_OUT
STEADY_FLAG=only-scale-out

cmd_resume() {
  load_state
  if [ "${attached}" = none ]; then
    log "no autoscaler is attached; nothing to resume"
    return 0
  fi
  if [ "${mode}" = "${STEADY_MODE}" ]; then
    log "autoscaler ${name} is already ${STEADY_MODE}"
    return 0
  fi
  log "setting autoscaler ${name} to ${STEADY_MODE} (was ${mode}); scale-in stays off in every balancer setting"
  gcloud --project "${PROJECT_ID}" compute instance-groups managed update-autoscaling "${mig}" \
    --region="${region}" --mode="${STEADY_FLAG}" --quiet >/dev/null
  read_back present "${STEADY_MODE}" || fail "autoscaler ${name} does not read back as ${STEADY_MODE}"
}

cmd_detach() {
  load_state
  if [ "${attached}" = none ]; then
    log "no autoscaler is attached; nothing to detach"
    return 0
  fi
  log "deleting autoscaler ${name} (mode ${mode}); the group keeps its current size"
  gcloud --project "${PROJECT_ID}" compute instance-groups managed stop-autoscaling "${mig}" \
    --region="${region}" --quiet >/dev/null
  read_back none any || fail "the group still reads as autoscaled after stop-autoscaling"
}

cmd_mode() {
  load_state
  if [ "${attached}" = none ]; then
    echo none
  else
    echo "${mode}"
  fi
}

case "${command_name}" in
  suspend) cmd_suspend ;;
  resume) cmd_resume ;;
  detach) cmd_detach ;;
  mode) cmd_mode ;;
esac
