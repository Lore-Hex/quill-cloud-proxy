#!/usr/bin/env bash
# Offline tests for tools/gcp-mig-autoscaler.sh.
#
# gcloud is a stateful fake: one regional group, its autoscaler if it has one,
# and the drain record that carries the reconciler's balancer setting (there
# to show that no command reads it). Unknown calls and flags are errors. How the rollout scripts call this script, and
# that a group with no autoscaler is rolled with the commands it always was,
# is tested in tools/test_balancer_off_is_today.py.
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "${root}"

python="$(command -v python3)"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/gcp-mig-autoscaler-test-XXXXXX")"
trap 'rm -rf "${tmp}"' EXIT
mkdir "${tmp}/fake"
ln -s "${python}" "${tmp}/fake/python3"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

cat >"${tmp}/fake/gcloud" <<'EOF'
#!/usr/bin/env python3
import json
import os
import sys

argv = sys.argv[1:]
with open(os.environ["GCLOUD_LOG"], "a", encoding="utf-8") as log:
    log.write("gcloud " + " ".join(argv) + "\n")
with open(os.environ["GCLOUD_STATE"], encoding="utf-8") as handle:
    state = json.load(handle)
mig = state["mig"]
faults = state["faults"]
API = "https://www.googleapis.com/compute/v1/projects/quill-cloud-proxy"


def die(message, code=1):
    print(f"ERROR: (fake gcloud) {message}", file=sys.stderr)
    sys.exit(code)


def save():
    with open(os.environ["GCLOUD_STATE"], "w", encoding="utf-8") as handle:
        json.dump(state, handle)


def parse(rest, allowed):
    flags = {}
    for arg in rest:
        if not arg.startswith("--"):
            die(f"unexpected argument {arg!r}", 2)
        key, _, value = arg[2:].partition("=")
        if key not in allowed:
            die(f"unrecognized arguments: {arg}", 2)
        flags[key] = value
    return flags


# The reconciler's setting, read by tools/gcp_gateway_balancer.py.
if argv[:3] == ["dns", "record-sets", "list"]:
    if faults.get("setting_unreadable"):
        die("the drain record could not be listed")
    record = "_rollout-drain.api.trustedrouter.com."
    if argv[3:] != ["--zone", "trustedrouter-com", "--name", record, "--type", "TXT",
                    "--project", "quill-cloud-proxy", "--format=json"]:
        die(f"unexpected drain record read: {argv}", 3)
    payload = state.get("setting")
    print(json.dumps([{"name": record, "type": "TXT", "rrdatas": [payload]}] if payload else []))
    sys.exit(0)

if argv[:2] != ["--project", "quill-cloud-proxy"]:
    die(f"unexpected project in {argv}", 3)
args = argv[2:]
if args[:3] != ["compute", "instance-groups", "managed"] or len(args) < 5:
    die(f"unexpected gcloud call: {argv}", 3)
verb, name, rest = args[3], args[4], args[5:]
if name != mig["name"]:
    die(f"The resource '{API}/regions/us-west1/instanceGroupManagers/{name}' was not found")
if verb == "describe":
    flags = parse(rest, {"region", "format"})
    if flags != {"region": mig["region"], "format": "json"}:
        die(f"unexpected describe flags {flags}", 2)
    failures = faults.get("describe_failures", 0)
    if failures:
        faults["describe_failures"] = failures - 1
        save()
        die("the group could not be read (transient)")
    group = {"name": mig["name"], "targetSize": mig["targetSize"], "status": {"isStable": True}}
    autoscaler = mig.get("autoscaler")
    if autoscaler:
        group["status"]["autoscaler"] = f"{API}/regions/{mig['region']}/autoscalers/{autoscaler['name']}"
        group["autoscaler"] = {"name": autoscaler["name"], "autoscalingPolicy": autoscaler["policy"]}
    print(json.dumps(group))
elif verb == "update-autoscaling":
    flags = parse(rest, {"region", "mode", "quiet"})
    if not mig.get("autoscaler"):
        die(f"no autoscaler targets {mig['name']}")
    if flags.get("mode") not in {"off", "on", "only-scale-out"}:
        die(f"invalid mode {flags.get('mode')!r}", 2)
    if not faults.get("mode_updates_are_lost"):
        mig["autoscaler"]["policy"]["mode"] = flags["mode"].upper().replace("-", "_")
elif verb == "stop-autoscaling":
    parse(rest, {"region", "quiet"})
    if not mig.get("autoscaler"):
        die(f"no autoscaler targets {mig['name']}")
    mig["autoscaler"] = None
else:
    die(f"unexpected gcloud call: {argv}", 3)
save()
EOF
chmod +x "${tmp}/fake/gcloud"

state="${tmp}/state.json"
gcloud_log="${tmp}/gcloud.log"
export GCLOUD_STATE="${state}" GCLOUD_LOG="${gcloud_log}"
# A policy as quill-router's Terraform would declare it. Only its mode is ours.
policy='{"minNumReplicas": 2, "maxNumReplicas": 16, "coolDownPeriodSec": 480, "cpuUtilization": {"utilizationTarget": 0.6}'

# set_state <autoscaler mode|none> [setting payload] [faults JSON]
set_state() {
  local autoscaler=null faults="${3:-}"
  if [ -z "${faults}" ]; then
    faults='{}'
  fi
  if [ "$1" != none ]; then
    autoscaler="{\"name\": \"quill-enclave-mig-uswest1-x7k2\", \"policy\": ${policy}, \"mode\": \"$1\"}}"
  fi
  "${python}" -c '
import json, sys
autoscaler, setting, faults = json.loads(sys.argv[1]), sys.argv[2] or None, json.loads(sys.argv[3])
mig = {"name": "quill-enclave-mig-uswest1", "region": "us-west1", "targetSize": 4, "autoscaler": autoscaler}
print(json.dumps({"mig": mig, "setting": setting, "faults": faults}))
' "${autoscaler}" "${2:-}" "${faults}" >"${state}"
  : >"${gcloud_log}"
}

state_get() {
  "${python}" -c '
import json, sys
mig = json.load(open(sys.argv[2], encoding="utf-8"))["mig"]
value = eval(sys.argv[1], {"mig": mig})
print(value if isinstance(value, str) else json.dumps(value))
' "$1" "${state}"
}

expect_state() {
  local actual
  actual="$(state_get "$1")"
  [ "${actual}" = "$2" ] || fail "${3:-state}: $1 reads '${actual}', want '$2'"
}

mutations() {
  grep -E 'managed (set-autoscaling|update-autoscaling|stop-autoscaling|resize|update|delete-instances) ' "${gcloud_log}" || true
}

expect_mutations() {
  local count
  count="$(mutations | grep -c . || true)"
  [ "${count}" -eq "$1" ] || fail "$2: expected $1 mutating call(s), saw ${count}: $(mutations)"
}

expect_calls() {
  local count
  count="$(grep -c . "${gcloud_log}" || true)"
  [ "${count}" -eq "$1" ] || fail "$2: expected $1 gcloud call(s), saw ${count}: $(cat "${gcloud_log}")"
}

expect_status() {
  [ "${status}" -eq "$1" ] || fail "$2: exit ${status}, want $1; stderr: $(cat "${tmp}/err")"
}

# run_autoscaler <command> [VAR=value ...]
run_autoscaler() {
  local command_name="$1"
  shift
  status=0
  env PATH="${tmp}/fake:/usr/bin:/bin" AUTOSCALER_READBACK_SLEEP_SECONDS=0 AUTOSCALER_READ_SLEEP_SECONDS=0 \
    ${1+"$@"} \
    /bin/bash tools/gcp-mig-autoscaler.sh "${command_name}" us-west1 quill-enclave-mig-uswest1 \
    >"${tmp}/out" 2>"${tmp}/err" || status=$?
}

describe='gcloud --project quill-cloud-proxy compute instance-groups managed describe quill-enclave-mig-uswest1 --region=us-west1 --format=json'

# --- 1. A group with no autoscaler: every command reads once, changes nothing.
set_state none
run_autoscaler mode
expect_status 0 "mode without an autoscaler"
[ "$(cat "${tmp}/out")" = none ] || fail "mode printed '$(cat "${tmp}/out")', want none"
for command_name in suspend resume detach; do
  set_state none
  run_autoscaler "${command_name}"
  expect_status 0 "${command_name} without an autoscaler"
  expect_mutations 0 "${command_name} without an autoscaler"
  # One read of the group, and not even the balancer setting.
  expect_calls 1 "${command_name} without an autoscaler"
  grep -Fxq "${describe}" "${gcloud_log}" || fail "${command_name} read something else: $(cat "${gcloud_log}")"
  [ ! -s "${tmp}/out" ] || fail "${command_name} wrote to stdout: $(cat "${tmp}/out")"
done

# --- 2. suspend: mode OFF, read back; a second suspend is a no-op.
set_state ONLY_SCALE_OUT
run_autoscaler suspend
expect_status 0 "suspend"
expect_mutations 1 "suspend"
grep -Fxq 'gcloud --project quill-cloud-proxy compute instance-groups managed update-autoscaling quill-enclave-mig-uswest1 --region=us-west1 --mode=off --quiet' \
  "${gcloud_log}" || fail "suspend did not turn the autoscaler off: $(mutations)"
expect_state 'mig["autoscaler"]["policy"]["mode"]' OFF
: >"${gcloud_log}"
run_autoscaler suspend
expect_status 0 "suspend (second run)"
expect_mutations 0 "suspend (second run)"
run_autoscaler mode
[ "$(cat "${tmp}/out")" = OFF ] || fail "mode printed '$(cat "${tmp}/out")', want OFF"
# The policy is not ours: nothing but the mode moved.
expect_state 'mig["autoscaler"]["policy"]["maxNumReplicas"]' 16
expect_state 'mig["targetSize"]' 4

set_state ON
run_autoscaler suspend
expect_status 0 "suspend from ON"
expect_state 'mig["autoscaler"]["policy"]["mode"]' OFF

# A change that does not read back is a failure.
set_state ONLY_SCALE_OUT "" '{"mode_updates_are_lost": true}'
run_autoscaler suspend AUTOSCALER_READBACK_ATTEMPTS=2
expect_status 1 "suspend whose change is lost"
grep -Fq 'does not read back as off' "${tmp}/err" || fail "suspend did not report the lost change"

# --- 3. resume: ONLY_SCALE_OUT in every balancer setting, `only` included.
# Scale-in deletes an instance with no drain before it, which the balancer
# cannot hide either, so no setting earns it. The setting is not even read:
# one that cannot be read, or that this script does not know, changes nothing.
for setting in '' '"v2;us-east4=operator"' '"v3;balancer=mixed"' '"v3;balancer=only"' \
    '"v3;balancer=only;us-east4=operator"' '"v3;balancer=sideways"'; do
  for start in OFF ON; do
    set_state "${start}" "${setting}"
    run_autoscaler resume
    expect_status 0 "resume from ${start} under setting '${setting}'"
    expect_mutations 1 "resume from ${start} under setting '${setting}'"
    grep -Fxq "gcloud --project quill-cloud-proxy compute instance-groups managed update-autoscaling quill-enclave-mig-uswest1 --region=us-west1 --mode=only-scale-out --quiet" \
      "${gcloud_log}" || fail "resume from ${start} under '${setting}' did not set only-scale-out: $(mutations)"
    expect_state 'mig["autoscaler"]["policy"]["mode"]' ONLY_SCALE_OUT "resume from ${start} under '${setting}'"
    ! grep -Fq -- '--mode=on ' "${gcloud_log}" || fail "resume under '${setting}' set the autoscaler on: $(mutations)"
    ! grep -Fq 'dns record-sets' "${gcloud_log}" || fail "resume read the balancer setting: $(cat "${gcloud_log}")"
    : >"${gcloud_log}"
    run_autoscaler resume
    expect_mutations 0 "resume from ${start} under setting '${setting}' (second run)"
  done
done

# A setting that cannot be read does not stop a resume either.
set_state OFF '"v3;balancer=only"' '{"setting_unreadable": true}'
run_autoscaler resume
expect_status 0 "resume with an unreadable setting"
expect_state 'mig["autoscaler"]["policy"]["mode"]' ONLY_SCALE_OUT "resume with an unreadable setting"

# A resume whose change does not read back is a failure.
set_state OFF '"v3;balancer=only"' '{"mode_updates_are_lost": true}'
run_autoscaler resume AUTOSCALER_READBACK_ATTEMPTS=2
expect_status 1 "resume whose change is lost"
grep -Fq 'does not read back as ONLY_SCALE_OUT' "${tmp}/err" || fail "resume did not report the lost change"

# --- 4. detach: delete the autoscaler, keep the size.
set_state ONLY_SCALE_OUT
run_autoscaler detach
expect_status 0 "detach"
grep -Fxq 'gcloud --project quill-cloud-proxy compute instance-groups managed stop-autoscaling quill-enclave-mig-uswest1 --region=us-west1 --quiet' \
  "${gcloud_log}" || fail "detach did not delete the autoscaler: $(mutations)"
expect_state 'mig["autoscaler"]' null
expect_state 'mig["targetSize"]' 4

# --- 5. Reads are retried; one that keeps failing fails before any change.
set_state ONLY_SCALE_OUT "" '{"describe_failures": 2}'
run_autoscaler suspend
expect_status 0 "suspend after two failed reads"
expect_state 'mig["autoscaler"]["policy"]["mode"]' OFF
set_state ONLY_SCALE_OUT "" '{"describe_failures": 9}'
run_autoscaler suspend
expect_status 1 "suspend when the group cannot be read"
expect_mutations 0 "suspend when the group cannot be read"
grep -Fq 'could not read the group after 3 attempts' "${tmp}/err" || fail "the failed read was not reported"
set_state none "" '{"describe_failures": 1}'
run_autoscaler suspend
expect_status 0 "suspend without an autoscaler after one failed read"
expect_mutations 0 "suspend without an autoscaler after one failed read"

# --- 6. Arguments are checked before anything is read.
: >"${gcloud_log}"
for arguments in "apply us-west1 quill-enclave-mig-uswest1" "suspend us-west1" \
    "suspend US_WEST1 quill-enclave-mig-uswest1" "suspend us-west1 Quill_Group"; do
  status=0
  # shellcheck disable=SC2086 # the arguments are split on purpose
  env PATH="${tmp}/fake:/usr/bin:/bin" /bin/bash tools/gcp-mig-autoscaler.sh ${arguments} \
    >"${tmp}/out" 2>"${tmp}/err" || status=$?
  [ "${status}" -eq 2 ] || fail "arguments '${arguments}' exited ${status}, want 2"
done
expect_calls 0 "invalid arguments"

echo "gcp MIG autoscaler tests passed"
