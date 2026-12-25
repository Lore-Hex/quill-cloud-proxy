#!/usr/bin/env python3
"""With the reconciler's balancer setting off, a rollout is the rollout it was.

The rollout scripts are run for real against stub programs and a stateful fake
gcloud, and every command they issue is recorded. The same harness, pointed at
the tree from before the gateway load balancer tooling, produced the fixtures
under tools/testdata/balancer-off/ (see its README; `--capture <commit>`
regenerates them from git). Each test then requires:

  * every command that changes anything is the fixture's, in the fixture's
    order, with the fixture's arguments; and
  * the only additions are read-only commands from an explicit list.

The fixtures assume what production holds today: every gateway group carries
the named port tls:443 and none has an autoscaler. The classes at the end test
what the same scripts do when that is not so, and when the balancer is
published.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
# A mutation run's watch (check_balancer_mutations.run_gate), carried into
# every environment a test makes from nothing, so that what it starts runs
# under the watch too, and writes no bytecode where none is to be written
# (check_fresh_environments). Empty outside a run that asks for neither.
WATCH = {key: os.environ[key] for key in ("PYTHONPATH", "BALANCER_MUTANT_WATCH", "PYTHONDONTWRITEBYTECODE")
         if key in os.environ and ("BALANCER_MUTANT_WATCH" in os.environ or key == "PYTHONDONTWRITEBYTECODE")}
FIXTURES = ROOT / "tools/testdata/balancer-off"
BEFORE = "2e4f4d10d236c92e495a78475bf3d9d0f2a4a17c"
TEST_BASH = os.environ.get("TR_TEST_BASH", "/bin/bash")
RUN_ID = "33807667585"
REGION, MIG, SHORT = "us-west1", "quill-enclave-mig-uswest1", "uswest1"
DESCRIBE_GROUP = (
    "gcloud --project quill-cloud-proxy compute instance-groups managed describe {mig} "
    "--region={region} --format=json"
)
# Every read the balancer and autoscaler tooling adds to a roll. Nothing else
# may differ from the fixtures, and none of these changes anything.
LIST_GROUP = (f"gcloud --project quill-cloud-proxy compute instance-groups managed list --regions={REGION} "
              f"--filter=name={MIG} --format=json")
READ_SETTING = (
    "gcloud dns record-sets list --zone trustedrouter-com --name _rollout-drain.api.trustedrouter.com. "
    "--type TXT --project quill-cloud-proxy --format=json"
)
# With the setting off, the roll guard also asks whether the canonical name,
# its mirror or the NYTE name (which carries what the canonical record does)
# still holds the balancer's address (the way back from `only` is not
# finished until none does): its address and the three A records.
READ_ADDRESS = "gcloud compute addresses describe tr-gateway-lb --global --project quill-cloud-proxy --format=json"
READ_CANONICAL = (
    "gcloud dns record-sets list --zone trustedrouter-com --name api.trustedrouter.com. "
    "--type A --project quill-cloud-proxy --format=json"
)
READ_MIRROR = (
    "gcloud dns record-sets list --zone quillrouter-com --name api.quillrouter.com. "
    "--type A --project quill-cloud-proxy --format=json"
)
READ_NYTE = (
    "gcloud dns record-sets list --zone exchange-nytokenexchange-com --name api.nytokenexchange.com. "
    "--type A --project quill-cloud-proxy --format=json"
)
READ_ONLY_VERBS = (" describe ", " list ", " get-named-ports ", " get-health ", " wait-until ")

FAKE_GCLOUD = r'''
import json, os, sys

argv = sys.argv[1:]
with open(os.environ["COMMAND_LOG"], "a", encoding="utf-8") as log:
    log.write("gcloud " + " ".join(argv) + "\n")
with open(os.environ["FAKE_STATE"], encoding="utf-8") as handle:
    state = json.load(handle)
words = " " + " ".join(argv) + " "
API = "https://www.googleapis.com/compute/v1/projects/quill-cloud-proxy"


def save():
    with open(os.environ["FAKE_STATE"], "w", encoding="utf-8") as handle:
        json.dump(state, handle)


def flag(name, default=None):
    for arg in argv:
        if arg.startswith(f"--{name}="):
            return arg.split("=", 1)[1]
    if f"--{name}" in argv:
        return argv[argv.index(f"--{name}") + 1]
    return default


def group():
    document = {
        "name": state["mig"], "region": f"{API}/regions/{state['region']}",
        "targetSize": state["size"],
        "instanceTemplate": f"{API}/global/instanceTemplates/{state['template']}",
        "distributionPolicy": {"zones": [{"zone": f"{API}/zones/{zone}"} for zone in state["zones"]]},
        "status": {"isStable": True},
    }
    # The API leaves out a list a group does not have, as gcloud prints it:
    # a group with no named ports has no namedPorts.
    if state["named_ports"]:
        document["namedPorts"] = state["named_ports"]
    # A redistribution of None stands for a group whose describe omits the
    # field, which the deploy reads as the API's default, PROACTIVE.
    if state.get("redistribution", "NONE") is not None:
        document["updatePolicy"] = {"instanceRedistributionType": state.get("redistribution", "NONE")}
    if state.get("autoscaler"):
        document["status"]["autoscaler"] = f"{API}/regions/{state['region']}/autoscalers/a"
        document["autoscaler"] = {"name": "a", "autoscalingPolicy": {"mode": state["autoscaler"]}}
    return document


failing = state.get("fail") or {}
for needle in list(failing):
    if needle in words and failing[needle]:
        failing[needle] -= 1
        save()
        print("ERROR: (fake gcloud) transient failure", file=sys.stderr)
        sys.exit(1)
# A read that exits 0 with nothing but whitespace.
blanks = state.get("blank") or {}
for needle in list(blanks):
    if needle in words and blanks[needle]:
        blanks[needle] -= 1
        save()
        print(" ")
        sys.exit(0)

if " instance-groups managed describe " in words:
    if not state["exists"]:
        print("ERROR: (fake gcloud) the group was not found", file=sys.stderr)
        sys.exit(1)
    fmt = flag("format")
    if fmt == "json":
        print(json.dumps(group()))
    elif fmt == "value(targetSize)":
        print(state["size"])
    elif fmt in ("value(instanceTemplate.basename())",):
        print(state["template"])
    elif fmt in ("value(instanceTemplate)", "value(versions[0].instanceTemplate)"):
        print(f"{API}/global/instanceTemplates/{state['template']}")
    elif fmt == "value(updatePolicy.instanceRedistributionType)":
        print(state.get("redistribution", "NONE"))
elif " instance-groups managed update " in words:
    wanted = flag("instance-redistribution-type")
    if wanted is not None and not state.get("redistribution_is_lost"):
        state["redistribution"] = wanted.upper()
elif " instance-groups managed list " in words:
    regions = flag("regions")
    if state.get("group_listing_hangs"):
        # A listing still under way when the deploy is interrupted.
        open(os.environ["FAKE_STATE"] + ".listing", "w").close()
        import time
        time.sleep(60)
    if state.get("group_listing_warning"):
        # What gcloud says when a listing could not reach some of what it
        # lists: it still exits 0, with what it did reach.
        print(state["group_listing_warning"], file=sys.stderr)
    if regions is None and state.get("zone_elsewhere_unreachable"):
        # Without --regions gcloud lists every region and zone (an
        # aggregated list), and one it could not reach anywhere is said so.
        print("WARNING: Some requests did not succeed:\n - unreachable: zones/asia-south2-c", file=sys.stderr)
    if "group_listing" in state:
        # What gcloud printed, as it is (StrictListingTests).
        sys.stdout.write(state["group_listing"])
    else:
        shown = state["exists"] and (regions is None or state["region"] in regions.split(","))
        print(json.dumps([group()] if shown else []))
elif " instance-groups get-named-ports " in words:
    for port in state["named_ports"]:
        print(f"{port['name']}\t{port['port']}")
elif " instance-groups set-named-ports " in words:
    if not state.get("named_ports_are_lost"):
        state["named_ports"] = [
            {"name": pair.split(":")[0], "port": int(pair.split(":")[1])}
            for pair in flag("named-ports").split(",")]
elif " instance-groups managed set-instance-template " in words:
    state["template"] = flag("template")
elif " instance-groups managed resize " in words:
    state["size"] = int(flag("size"))
elif " instance-groups managed create " in words:
    state["exists"] = True
    state["named_ports"] = []
elif " instance-groups managed update-autoscaling " in words:
    state["autoscaler"] = flag("mode").upper().replace("-", "_")
elif " instance-templates list " in words:
    print(state["template"])
elif " instance-templates describe " in words:
    print(json.dumps({"name": argv[argv.index("describe") + 1], "properties": {"metadata": {"items": [
        {"key": "tee-image-reference", "value": "registry.example/enclave@sha256:" + "b" * 64}]}}}))
elif " dns record-sets list " in words and flag("type") == "A":
    record = flag("name")
    values = (state.get("a_records") or {}).get(record)
    print(json.dumps([{"name": record, "type": "A", "rrdatas": values}] if values else []))
elif " dns record-sets list " in words:
    record = flag("name")
    payload = state.get("setting")
    print(json.dumps([{"name": record, "type": "TXT", "rrdatas": [payload]}] if payload else []))
elif " compute addresses describe " in words:
    print(json.dumps({"name": "tr-gateway-lb", "address": "198.51.100.7"}))
elif " backend-services describe " in words:
    print(json.dumps({"name": "tr-gateway-backend", "backends": [
        {"group": f"{API}/regions/{state['region']}/instanceGroups/{state['mig']}",
         "capacityScaler": state.get("capacity", 1.0)}]}))
elif " compute instances list " in words:
    print("203.0.113.11\n203.0.113.12")
save()
'''

# Children of the script under test are recorded and not run, except the one
# this change adds, which runs for real against the fake gcloud so that what
# it reads and changes is recorded too.
BASH_STUB = r'''#!/bin/bash
case "$1" in
  tools/gcp-mig-autoscaler.sh) exec "${REAL_BASH}" "$@" ;;
esac
echo "bash $*" >> "${COMMAND_LOG}"
case "$1" in
  tools/verify-region-before-dns.sh) exit "${VERIFY_STATUS:-0}" ;;
  tools/recover-gcp-region.sh) exit "${RECOVER_STATUS:-0}" ;;
esac
exit 0
'''
PYTHON_STUB = r'''#!/bin/bash
case "$1" in
  -c|*/gate_hold.py|*/gcp_gateway_balancer.py) exec "${REAL_PYTHON}" "$@" ;;
esac
echo "python3 $*" >> "${COMMAND_LOG}"
case "$*" in
  *"cloud-rollout.py lanes"*) cat "${LANES_FILE}" ;;
  *--withdrawal-only*) exit "${WITHDRAWAL_STATUS:-0}" ;;
  *"sync-route53-api-aliases.py --apply") exit "${COPY_STATUS:-0}" ;;
esac
exit 0
'''
UV_STUB = r'''#!/bin/bash
echo "uv $*" >> "${COMMAND_LOG}"
case "$*" in
  *--list-drain-regions*) [ -z "${DRAIN_LIST_FIXTURE:-}" ] || cat "${DRAIN_LIST_FIXTURE}" ;;
  *" --apply") exit "${RECONCILE_STATUS:-0}" ;;
esac
exit 0
'''


def iso(epoch: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def healthy_status(region: str) -> dict:
    rows = []
    at = iso(time.time() + 3600)
    for monitor in ("us-central1", "europe-west4"):
        for probe, target in (("gateway_authorize", None), ("gateway_settle", None), ("tls_health", region),
                              ("attestation_nonce", region), ("openai_sdk_pong", region)):
            rows.append({"probe_type": probe, "monitor_region": monitor, "status": "up",
                         "target_region": target, "created_at": at})
    return {"data": {"current": {"checks": rows}, "samples": []}}


LANES = {"schema_version": 3, "cloud": "gcp", "journal_id": "j" * 32, "lanes": {
    lane: {"held": lane == "gateway", "state": "active" if lane == "gateway" else None, "epoch": 4}
    for lane in ("control-plane", "gateway", "public-surface")}}


class Harness:
    """One temporary directory of stubs and fake state for one run."""

    def __init__(self, test: unittest.TestCase | None, root: Path = ROOT, **state: object) -> None:
        self.root = root
        self.temp = Path(tempfile.mkdtemp(prefix="balancer-off-"))
        if test is not None:
            test.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)
        self.bin = self.temp / "bin"
        self.bin.mkdir()
        self.log = self.temp / "commands.log"
        self.state_file = self.temp / "state.json"
        full = {"exists": True, "mig": MIG, "region": REGION, "size": 2,
                "template": f"quill-enclave-tpl-{SHORT}-041",
                "named_ports": [{"name": "tls", "port": 443}], "autoscaler": None,
                "zones": [f"{REGION}-a", f"{REGION}-b"], "setting": None}
        full.update(state)
        self.state_file.write_text(json.dumps(full))
        (self.temp / "lanes.json").write_text(json.dumps(LANES))
        (self.temp / "status.json").write_text(json.dumps(healthy_status(REGION)))
        stubs = {
            "gcloud": f"#!{sys.executable}\n" + FAKE_GCLOUD,
            "bash": BASH_STUB, "python3": PYTHON_STUB, "uv": UV_STUB,
            "flock": "#!/bin/bash\nexit 0\n",
            "sleep": "#!/bin/bash\nexit 0\n",
            "curl": '#!/bin/bash\ncat "${STATUS_FILE}"\n',
        }
        for name, body in stubs.items():
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        jq = shutil.which("jq")
        assert jq is not None, "jq is required, as in CI"
        self.path = f"{self.bin}:{Path(jq).parent}:/usr/bin:/bin"

    def env(self, **extra: str) -> dict[str, str]:
        return {
            **WATCH, "PATH": self.path, "TMPDIR": str(self.temp), "HOME": str(self.temp),
            "COMMAND_LOG": str(self.log), "FAKE_STATE": str(self.state_file),
            "REAL_PYTHON": sys.executable, "REAL_BASH": TEST_BASH,
            "LANES_FILE": str(self.temp / "lanes.json"), "STATUS_FILE": str(self.temp / "status.json"),
            "GITHUB_RUN_ID": RUN_ID, "TR_DEPLOY_MUTEX_OPERATION": "a" * 32,
            "IMAGE_REF": "registry.example/enclave:new", "IMAGE_DIGEST": "sha256:" + "a" * 64,
            "TR_ROLLOUT_STATE_DIR": str(self.temp / "rollout-state"),
            "TR_CP_HOLD_STATE_DIR": str(self.temp / "hold"), "TR_CP_HOLD_MAX_SECONDS": "3",
            "TR_CP_HOLD_SLEEP_SECONDS": "1", "TR_CP_HOLD_BUDGET_SECONDS": "100",
            "AUTOSCALER_READ_SLEEP_SECONDS": "0", "AUTOSCALER_READBACK_SLEEP_SECONDS": "0",
            **extra,
        }

    def run(self, argv: list[str], **extra: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(argv, cwd=self.root, env=self.env(**extra), capture_output=True,
                              text=True, timeout=180)

    def commands(self) -> list[str]:
        lines = self.log.read_text().splitlines() if self.log.exists() else []
        # Where the tree and the temporary files are says nothing about the command.
        for path, name in ((self.temp, "<tmp>"), (self.root, "<root>")):
            for spelling in {str(path), str(path.resolve())}:
                lines = [line.replace(spelling, name) for line in lines]
        return lines

    def state(self) -> dict:
        return json.loads(self.state_file.read_text())


def changes(commands: list[str]) -> list[str]:
    """The gcloud commands that change something, in order."""
    return [line for line in commands
            if line.startswith("gcloud ") and not any(verb in line + " " for verb in READ_ONLY_VERBS)]


# The scenarios ----------------------------------------------------------------

SECONDARY_ARGS = [REGION, MIG, f"{MIG}-", SHORT, "api.quillrouter.com,api-us-west1.quillrouter.com",
                  "{previous}", "c3-standard-4", "TDX", "active", "none"]


def roll_secondary(harness: Harness, previous: str = f"quill-enclave-tpl-{SHORT}-041", **extra: str):
    args = [previous if arg == "{previous}" else arg for arg in SECONDARY_ARGS]
    return harness.run([TEST_BASH, str(harness.root / "tools/roll-secondary-region.sh"), *args], **extra)


def recover(harness: Harness, state: str = "active", origin: str = "none", **extra: str):
    return harness.run([TEST_BASH, str(harness.root / "tools/recover-gcp-region.sh"), REGION, MIG, f"{MIG}-",
                        "api.quillrouter.com,api-us-west1.quillrouter.com",
                        f"quill-enclave-tpl-{SHORT}-040", state, origin], **extra)


def cleanup(harness: Harness, **extra: str):
    listing = harness.temp / "drains.txt"
    listing.write_text(f"us-central1\trollout:{RUN_ID}\neurope-west4\toperator\nus-west1\trollout:1\n")
    return harness.run([TEST_BASH, str(harness.root / "tools/cleanup-enclave-rollout-drains.sh")],
                       DRAIN_LIST_FIXTURE=str(listing),
                       QUILL_GCP_ENCLAVE_PENDING_INVENTORY=str(harness.temp / "no-pending.txt"), **extra)


DEPLOY_PREAMBLE = r'''
set -euo pipefail
SCRIPT_DIR="${HARNESS_TOOLS}"
REGION=us-west1
PROJECT_ID=quill-cloud-proxy
NETWORK=default
SUBNET=default
REGION_SHORT=uswest1
TEMPLATE_PREFIX=quill-enclave-tpl-uswest1
MIG_NAME=quill-enclave-mig-uswest1
HEALTH_PORT=8081
TARGET_SIZE="${TARGET_SIZE:-2}"
MAX_SURGE="${MAX_SURGE:-3}"
MAX_UNAVAILABLE=0
MIN_READY=600s
MIG_ZONES="${MIG_ZONES:-}"
MIG_ZONE_ARGS=()
if [ -n "${MIG_ZONES}" ]; then MIG_ZONE_ARGS+=(--zones="${MIG_ZONES}"); fi
API_HOST=api.quillrouter.com
MACHINE_TYPE=c3-standard-4
CONF_COMPUTE_TYPE=TDX
CPU_PLATFORM_ARGS=(--harness-cpu-platform)
CSP_IMAGE_FAMILY=confidential-space
CSP_IMAGE_PROJECT=confidential-space-images
WORKLOAD_SA=quill-workload@quill-cloud-proxy.iam.gserviceaccount.com
TEE_CONTAINER_LOG_REDIRECT=false
log() { echo "[log] $*" >&2; }
gc() { gcloud --project "$PROJECT_ID" "$@"; }
'''


def deploy_mig_command(harness: Harness, **extra: str) -> tuple[list[str], dict[str, str]]:
    """Everything deploy-gcp-mig.sh does once its configuration is settled:
    from picking a template name to the end, with the real commands. The
    command that runs it and its environment."""
    source = (harness.root / "tools/deploy-gcp-mig.sh").read_text()
    tail = source[source.index("# Pick the next template suffix"):]
    head, rest = tail.split("requested_metadata() {", 1)
    rest = rest[rest.index('serving_metadata="$(requested_metadata'):]
    tools = harness.temp / "tools"
    tools.mkdir(exist_ok=True)
    (tools / "deploy-gcp-mig.sh").write_text(
        DEPLOY_PREAMBLE + head
        + 'requested_metadata() { printf "tee-image-reference=%s\\n" "${IMAGE_REF}"; }\n' + rest)
    (tools / "gcp_serving_metadata.py").write_text("import sys\nsys.stdout.write(sys.stdin.read().strip())\n")
    (tools / "prune-gcp-instance-templates.sh").write_text(
        '#!/bin/bash\necho "prune-gcp-instance-templates $*" >> "${COMMAND_LOG}"\n')
    module = harness.root / "tools/gcp_gateway_balancer.py"
    if module.exists():
        shutil.copyfile(module, tools / "gcp_gateway_balancer.py")
        # Which it imports, beside it in the checkout and in the image.
        shutil.copyfile(harness.root / "tools/cloud_dns_records.py", tools / "cloud_dns_records.py")
    (harness.bin / "python3").unlink()
    (harness.bin / "python3").symlink_to(sys.executable)
    (harness.bin / "bash").unlink()
    (harness.bin / "bash").symlink_to(TEST_BASH)
    return [TEST_BASH, str(tools / "deploy-gcp-mig.sh")], harness.env(HARNESS_TOOLS=str(tools), **extra)


def deploy_mig_block(harness: Harness, **extra: str):
    """deploy_mig_command, run to its end."""
    argv, env = deploy_mig_command(harness, **extra)
    return subprocess.run(argv, cwd=harness.root, env=env, capture_output=True, text=True, timeout=180)


def workflow_step(root: Path, name: str) -> dict:
    job = yaml.safe_load((root / ".github/workflows/deploy-enclave-gcp.yml").read_text())["jobs"]["rollout"]
    return next(step for step in job["steps"] if step.get("name") == name)


def primary_step(harness: Harness, name: str, **extra: str):
    """Run one step of the rollout job as the runner would: bash -e on its text."""
    script = harness.temp / "step.sh"
    script.write_text(workflow_step(harness.root, name)["run"])
    return harness.run([TEST_BASH, "-e", str(script)], **extra)


DRAIN_STEP = "Drain us-central1 from canonical API DNS"
RESTORE_STEP = "Restore us-central1 canonical drain state"
STABLE_STEP = "Wait for us-central1 MIG to be stable"
CANARY_STEP = "Reconcile DNS before us-central1 canary"
WAVE_STEP = "Roll Europe and US East GCP MIGs in parallel"
SCENARIOS = {
    "secondary-promoted": lambda h: roll_secondary(h),
    "secondary-first-deployment": lambda h: roll_secondary(h, previous=""),
    "secondary-gate-fails-and-recovers": lambda h: roll_secondary(h, VERIFY_STATUS="1"),
    "recovery-to-active": lambda h: recover(h),
    "recovery-to-operator-drain": lambda h: recover(h, "drained", "operator"),
    "drain-cleanup": lambda h: cleanup(h),
    "deploy-update": lambda h: deploy_mig_block(h),
    "deploy-update-and-resize": lambda h: deploy_mig_block(h, TARGET_SIZE="3"),
    "deploy-create": lambda h: deploy_mig_block(h, MIG_ZONES="us-west1-a,us-west1-b"),
    "primary-drain-step": lambda h: primary_step(h, DRAIN_STEP),
    "primary-restore-step": lambda h: primary_step(
        h, RESTORE_STEP, PREV_DRAIN_STATE="active", PREV_DRAIN_ORIGIN="none"),
    "primary-restore-step-operator-drain": lambda h: primary_step(
        h, RESTORE_STEP, PREV_DRAIN_STATE="drained", PREV_DRAIN_ORIGIN="operator"),
}
STATE_FOR = {
    "deploy-create": {"exists": False, "named_ports": []},
    "primary-drain-step": {"mig": "quill-enclave-mig-us", "region": "us-central1"},
    "primary-restore-step": {"mig": "quill-enclave-mig-us", "region": "us-central1"},
    "primary-restore-step-operator-drain": {"mig": "quill-enclave-mig-us", "region": "us-central1"},
    "drain-cleanup": {"mig": "quill-enclave-mig-us", "region": "us-central1"},
}
# What each scenario may add to the fixture, and nothing else: read-only, in
# this order among themselves. The named port on a NEW group is the one
# intended change to a rollout command sequence, and only on creation.
SUSPEND = DESCRIBE_GROUP.format(mig=MIG, region=REGION)
PRIMARY = DESCRIBE_GROUP.format(mig="quill-enclave-mig-us", region="us-central1")
ADDED_READS = {
    "secondary-promoted": [SUSPEND, SUSPEND],
    "secondary-first-deployment": [SUSPEND],
    "secondary-gate-fails-and-recovers": [SUSPEND],
    "recovery-to-active": [SUSPEND, SUSPEND],
    "recovery-to-operator-drain": [SUSPEND, SUSPEND],
    "drain-cleanup": [PRIMARY, SUSPEND],
    "deploy-update": [LIST_GROUP, READ_SETTING, READ_ADDRESS, READ_CANONICAL, READ_MIRROR, READ_NYTE],
    "deploy-update-and-resize": [LIST_GROUP, READ_SETTING, READ_ADDRESS, READ_CANONICAL, READ_MIRROR, READ_NYTE],
    "deploy-create": [LIST_GROUP],
    "primary-drain-step": [PRIMARY],
    "primary-restore-step": [PRIMARY],
    "primary-restore-step-operator-drain": [PRIMARY],
}
NAMED_PORT_ON_CREATE = [
    f"gcloud --project quill-cloud-proxy compute instance-groups set-named-ports {MIG} --region={REGION} "
    "--named-ports=tls:443",
    f"gcloud --project quill-cloud-proxy compute instance-groups get-named-ports {MIG} --region={REGION} "
    "--format=value(name,port)",
]


def run_scenario(name: str, root: Path = ROOT, test: unittest.TestCase | None = None):
    harness = Harness(test, root, **STATE_FOR.get(name, {}))
    result = SCENARIOS[name](harness)
    return harness, result


# Every reconcile pass failing, captured from the same commit as the fixtures
# above (under failed-passes/, which the comparison of SCENARIOS does not
# read). What a secondary roll did then, it must still do (FailedPassTests).
FAILED_PASSES = FIXTURES / "failed-passes"
FAILED_PASS_SCENARIOS = {
    "secondary-promoted": lambda h: roll_secondary(h, RECONCILE_STATUS="1"),
}


def capture(revision: str) -> None:
    """Regenerate the fixtures from the tree at `revision`."""
    tree = Path(tempfile.mkdtemp(prefix="before-balancer-"))
    try:
        archive = subprocess.run(["git", "archive", revision, "tools", ".github"], cwd=ROOT,
                                 check=True, capture_output=True).stdout
        subprocess.run(["tar", "-x", "-C", str(tree)], input=archive, check=True)
        FIXTURES.mkdir(parents=True, exist_ok=True)
        for name in SCENARIOS:
            harness, result = run_scenario(name, tree)
            (FIXTURES / f"{name}.log").write_text("\n".join(harness.commands()) + "\n")
            (FIXTURES / f"{name}.exit").write_text(f"{result.returncode}\n")
            shutil.rmtree(harness.temp, ignore_errors=True)
        FAILED_PASSES.mkdir(parents=True, exist_ok=True)
        for name, scenario in FAILED_PASS_SCENARIOS.items():
            harness = Harness(None, tree, **STATE_FOR.get(name, {}))
            result = scenario(harness)
            (FAILED_PASSES / f"{name}.log").write_text("\n".join(harness.commands()) + "\n")
            (FAILED_PASSES / f"{name}.exit").write_text(f"{result.returncode}\n")
            shutil.rmtree(harness.temp, ignore_errors=True)
        job = yaml.safe_load((tree / ".github/workflows/deploy-enclave-gcp.yml").read_text())["jobs"]["rollout"]
        (FIXTURES / "rollout-job.json").write_text(json.dumps(job, indent=1, sort_keys=True) + "\n")
        resolved = subprocess.run(["git", "rev-parse", revision], cwd=ROOT, check=True,
                                  capture_output=True, text=True).stdout.strip()
        (FIXTURES / "COMMIT").write_text(resolved + "\n")
    finally:
        shutil.rmtree(tree, ignore_errors=True)


class OffIsToday(unittest.TestCase):
    maxDiff = None

    def fixture(self, name: str) -> tuple[list[str], int]:
        return ((FIXTURES / f"{name}.log").read_text().splitlines(),
                int((FIXTURES / f"{name}.exit").read_text()))

    def test_the_fixtures_are_from_the_commit_before_this_change(self) -> None:
        self.assertEqual((FIXTURES / "COMMIT").read_text().strip(), BEFORE)
        self.assertEqual({path.stem for path in FIXTURES.glob("*.log")}, set(SCENARIOS))

    def test_every_scenario_issues_the_fixtures_commands_and_only_adds_listed_reads(self) -> None:
        for name in SCENARIOS:
            with self.subTest(scenario=name):
                harness, result = run_scenario(name, test=self)
                before, exit_before = self.fixture(name)
                after = harness.commands()
                self.assertEqual(result.returncode, exit_before, result.stderr[-2000:])
                expected_extra = list(ADDED_READS[name])
                if name == "deploy-create":
                    expected_extra += NAMED_PORT_ON_CREATE
                remaining = list(after)
                for line in expected_extra:
                    self.assertIn(line, remaining, f"{name} no longer makes the read {line}")
                    remaining.remove(line)
                self.assertEqual(remaining, before)
                if name != "deploy-create":
                    self.assertEqual(changes(after), changes(before))
                    self.assertEqual(changes(expected_extra), [])

    def test_the_fixtures_show_real_rollouts_not_empty_logs(self) -> None:
        # The comparison above would pass on two empty logs.
        promoted, _ = self.fixture("secondary-promoted")
        self.assertIn(f"uv run --script tools/reconcile-enclave-dns.py --set-drain-region {REGION} "
                      f"--drain-origin rollout --github-run-id {RUN_ID}", promoted)
        self.assertIn(f"bash tools/deploy-gcp-mig.sh {REGION}", promoted)
        self.assertIn(f"uv run --script tools/reconcile-enclave-dns.py --clear-drain-region {REGION}", promoted)
        failed, status = self.fixture("secondary-gate-fails-and-recovers")
        self.assertNotEqual(status, 0)
        self.assertTrue(any(line.startswith("bash tools/recover-gcp-region.sh") for line in failed))
        self.assertNotIn(f"uv run --script tools/reconcile-enclave-dns.py --clear-drain-region {REGION}", failed)
        update, _ = self.fixture("deploy-update")
        mutating = changes(update)
        self.assertEqual([line.split(" compute ")[1].split(" ")[0:4] for line in mutating], [
            ["instance-templates", "create", f"quill-enclave-tpl-{SHORT}-042", "--machine-type=c3-standard-4"],
            ["instance-groups", "managed", "update", MIG],
            ["instance-groups", "managed", "set-instance-template", MIG],
        ])
        self.assertIn("--update-policy-max-surge=3", mutating[1])
        self.assertIn("--update-policy-min-ready=600s", mutating[1])
        resized, _ = self.fixture("deploy-update-and-resize")
        self.assertTrue(changes(resized)[-1].endswith(f"managed resize {MIG} --region={REGION} --size=3"))
        created, _ = self.fixture("deploy-create")
        self.assertTrue(any(" managed create " in line for line in changes(created)))
        recovered, _ = self.fixture("recovery-to-active")
        self.assertTrue(any("set-instance-template" in line for line in changes(recovered)))
        cleaned, _ = self.fixture("drain-cleanup")
        self.assertIn("uv run --script tools/reconcile-enclave-dns.py --clear-drain-region us-central1", cleaned)

    def test_the_rollout_jobs_steps_and_gates_are_the_fixtures(self) -> None:
        before = json.loads((FIXTURES / "rollout-job.json").read_text())
        after = yaml.safe_load((ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text())["jobs"]["rollout"]
        added = {
            DRAIN_STEP: "bash tools/gcp-mig-autoscaler.sh suspend us-central1 quill-enclave-mig-us\n",
            RESTORE_STEP: (
                'bash tools/gcp-mig-autoscaler.sh resume us-central1 quill-enclave-mig-us || echo "::warning::'
                'us-central1: promoted, but the autoscaler of quill-enclave-mig-us could not be resumed"\n'),
        }
        # The reconcile pass and the Route 53 copy, two lines in each of these
        # steps, became one call of the shared function
        # (tools/enclave-rollout-drain-lib.sh): the same two commands after a
        # pass that succeeds (the scenarios above run them), and only the
        # withdrawal after one that fails (FailedPassTests below).
        pair = ("uv run --script tools/reconcile-enclave-dns.py --apply\n"
                "python3 tools/sync-route53-api-aliases.py --apply\n")
        sourced = "source tools/enclave-rollout-drain-lib.sh\nreconcile_and_copy_backup_dns\n"
        # And two passes that copy nothing became the shared pass
        # (reconcile_dns_pass): the same command, with a pass whose one
        # failure is the membership records a warning (MembershipFailureTests).
        alone = "uv run --script tools/reconcile-enclave-dns.py --apply\n"
        # The capture step requires a verified rollback template for every
        # existing group. Pin the full change before comparing to the original
        # job. The capture tests exercise both inventories and failed reads.
        capture_now = r'''# Publish only after every existing group has a rollback target.
# A later read failure must leave primary recovery no partial plan.
while IFS=: read -r region mig inventory_state; do
  tmpl=""
  # A pending MIG that does not exist yet has no previous template.
  # The empty value is what sends tools/roll-secondary-region.sh down
  # its first-deployment path, and what makes recovery refuse to
  # touch a region that has nothing to roll back to. Its drain state
  # is still captured below like every other region's.
  if [ "${inventory_state}" != "absent" ]; then
    # A failed read of an existing group must never select the
    # first-deployment path. Recovery can restore only one global
    # template in this project. Do not choose among versions.
    if ! group_json="$(gcloud compute instance-groups managed describe "$mig" \
        --region="$region" --project=quill-cloud-proxy \
        --format='json(name,region,versions)')" || \
        ! tmpl="$(jq -ers --arg mig "$mig" --arg region "$region" '
          def project_path:
            capture("\\Ahttps://(www|compute)\\.googleapis\\.com/compute/v1/projects/quill-cloud-proxy/(?<path>[^\\n]+)\\z").path;
          select(length == 1) | .[0]
          | select(.name == $mig)
          | select((.region | project_path) == ("regions/" + $region))
          | select(.versions | type == "array" and length == 1)
          | .versions[0].instanceTemplate | project_path
          | select(test("\\Aglobal/instanceTemplates/[a-z]([-a-z0-9]{0,61}[a-z0-9])?\\z"))
        ' <<<"$group_json")"; then
      echo "cannot establish a single rollback template for ${region}; refusing to roll" >&2
      exit 1
    fi
  fi
  tmpl_short="${tmpl##*/}"
  key="${region//-/_}_template"
  echo "${key}=${tmpl_short}" >> "${mig_dir}/previous"
  drain_state="active"
  drain_origin="${drain_origins[${region}]:-none}"
  if [ "${drain_origin}" != "none" ]; then
    drain_state="drained"
  fi
  echo "${region//-/_}_drain_state=${drain_state}" >> "${mig_dir}/previous"
  echo "${region//-/_}_drain_origin=${drain_origin}" >> "${mig_dir}/previous"
  echo "  pre-rollout ${region}: ${tmpl_short:-<none>}"
  echo "  pre-rollout ${region} drain state: ${drain_state}/${drain_origin}"
done < "${mig_dir}/rollout.txt"
cat "${mig_dir}/previous" >> "$GITHUB_OUTPUT"
'''
        capture_before = r'''while IFS=: read -r region mig inventory_state; do
  tmpl=""
  # A pending MIG that does not exist yet has no previous template.
  # The empty value is what sends tools/roll-secondary-region.sh down
  # its first-deployment path, and what makes recovery refuse to
  # touch a region that has nothing to roll back to. Its drain state
  # is still captured below like every other region's.
  if [ "${inventory_state}" != "absent" ]; then
    tmpl=$(gcloud compute instance-groups managed describe "$mig" \
      --region="$region" --project=quill-cloud-proxy \
      --format='value(versions[0].instanceTemplate)' 2>/dev/null || true)
  fi
  tmpl_short=$(basename "$tmpl")
  key="${region//-/_}_template"
  echo "${key}=${tmpl_short}" >> "$GITHUB_OUTPUT"
  drain_state="active"
  drain_origin="${drain_origins[${region}]:-none}"
  if [ "${drain_origin}" != "none" ]; then
    drain_state="drained"
  fi
  echo "${region//-/_}_drain_state=${drain_state}" >> "$GITHUB_OUTPUT"
  echo "${region//-/_}_drain_origin=${drain_origin}" >> "$GITHUB_OUTPUT"
  echo "  pre-rollout ${region}: ${tmpl_short:-<none>}"
  echo "  pre-rollout ${region} drain state: ${drain_state}/${drain_origin}"
done < "${mig_dir}/rollout.txt"
'''
        replaced = {
            "Capture pre-rollout templates (for rollback)": (capture_now, capture_before),
            "Reconcile enclave DNS": (sourced, pair),
            DRAIN_STEP: (sourced, pair),
            RESTORE_STEP: ("reconcile_and_copy_backup_dns\n", pair),
            STABLE_STEP: ("    source tools/enclave-rollout-drain-lib.sh\n    reconcile_dns_pass\n    exit 0\n",
                          "    " + alone + "    exit 0\n"),
            # A one-line step before, so with no newline at its end.
            CANARY_STEP: ("source tools/enclave-rollout-drain-lib.sh\nreconcile_dns_pass\n", alone.rstrip("\n")),
        }
        # Time limits changed since: the steps that reconcile DNS got longer ones
        # for a fleet the autoscalers have grown, out of the wait for the group.
        # Minutes now, and before.
        limits = {
            "Reconcile enclave DNS": (4, 3),
            STABLE_STEP: (36, 40),
            CANARY_STEP: (4, 3),
            RESTORE_STEP: (6, 5),
        }
        # The step that rolls the regions before the last one now carries the
        # read-only check before the last wave (tools/last-wave-continuity.sh).
        # It is handed the entry check's baseline, takes it out of the
        # environment and notes where it stands before the wave starts; the
        # wave is the fixture's. A refusal ends the step. Pin the whole
        # addition, then take it out before comparing
        # with the original job. The last region's step is the fixture's.
        wave_head = (
            "# The check before the last wave (tools/last-wave-continuity.sh)\n"
            "# runs at the end of this step: these regions are promoted, nothing\n"
            "# of the last region is touched yet, and the credentials for that\n"
            "# region's step are renewed only after it. It takes its time from\n"
            "# what this step is counted at and did not use, so the job's worst\n"
            "# case stays what it was. The baseline is the check's alone: the\n"
            "# wave never has it in its environment.\n"
            'baseline="${BASELINE}"\n'
            "unset BASELINE\n"
            'last_wave_mark="$(bash tools/last-wave-continuity.sh mark)" || exit 1\n'
        )
        wave_tail = (
            "# Every epoch the last region holds is proven by two instances\n"
            "# outside it. A refusal stops the rollout before that region.\n"
            'BASELINE="${baseline}" LAST_WAVE_MARK="${last_wave_mark}" '
            'bash tools/last-wave-continuity.sh check\n'
        )
        wave_seen = 0
        self.assertEqual([step.get("name") or step.get("uses") for step in after["steps"]],
                         [step.get("name") or step.get("uses") for step in before["steps"]])
        for step in after["steps"]:
            if step.get("name") == WAVE_STEP:
                wave_seen += 1
                run = step["run"]
                self.assertTrue(run.startswith(wave_head + "bash tools/roll-secondary-wave.sh \\\n"))
                self.assertTrue(run.endswith('"${US_EAST4_PREV_DRAIN_ORIGIN}"\n' + wave_tail))
                step["run"] = run[len(wave_head):len(run) - len(wave_tail)]
                self.assertNotIn("last-wave", step["run"])
                self.assertNotIn("BASELINE", step["run"])
                self.assertEqual(
                    step["env"].pop("BASELINE"), "${{ needs.continuity-before.outputs.baseline }}"
                )
            limit = limits.pop(step.get("name"), None)
            if limit is not None:
                self.assertEqual(step["timeout-minutes"], limit[0], step["name"])
                step["timeout-minutes"] = limit[1]
            line = added.get(step.get("name"))
            if line is not None:
                self.assertEqual(step["run"].count(line), 1, step["name"])
                step["run"] = step["run"].replace(line, "")
            swap = replaced.pop(step.get("name"), None)
            if swap is not None:
                self.assertEqual(step["run"].count(swap[0]), 1, step["name"])
                step["run"] = step["run"].replace(swap[0], swap[1])
        self.assertEqual(replaced, {})
        self.assertEqual(limits, {})
        self.assertEqual(wave_seen, 1)
        # Rollout now also requires the mandatory pre-rollout continuity check
        # (`continuity-before`) to succeed before draining or replacing VMs.
        # Pin both the original fixture values and this deliberate stronger
        # rollout dependency explicitly, then derive the two expected fields on
        # the fixture side before full job equality.
        old_needs = [
            "build-and-release",
            "grant-batch-image-access",
            "verify-transition-trust-page",
            "admit-cloud",
        ]
        old_if = (
            "${{ needs.grant-batch-image-access.result == 'success' "
            "&& needs.verify-transition-trust-page.result == 'success' }}"
        )
        new_needs = [*old_needs[:-1], "continuity-before", old_needs[-1]]
        new_if = old_if.removesuffix(" }}") + " && needs.continuity-before.result == 'success' }}"
        self.assertEqual(before["needs"], old_needs)
        self.assertEqual(before["if"], old_if)
        self.assertEqual(after["needs"], new_needs)
        self.assertEqual(after["if"], new_if)
        before["needs"] = new_needs
        before["if"] = new_if
        # Every step: name, condition, limit, environment and text. Every gate
        # is a step, so every gate is what it was.
        self.assertEqual(after, before)
        drain = workflow_step(ROOT, DRAIN_STEP)["run"]
        self.assertTrue(drain.startswith(added[DRAIN_STEP]))
        self.assertTrue(workflow_step(ROOT, RESTORE_STEP)["run"].endswith(added[RESTORE_STEP]))


RECONCILE = "uv run --script tools/reconcile-enclave-dns.py --apply"
COPY = "python3 tools/sync-route53-api-aliases.py --apply"
WITHDRAW = "python3 tools/sync-route53-api-aliases.py --apply --withdrawal-only"


class FailedPassTests(unittest.TestCase):
    """A reconcile pass that fails copies nothing to the backup domains, but the
    balancer's address still follows the canonical record out of them
    (docs/runbooks/gateway-balancer.md, "Below the floor"). Every step and
    script that runs the copy after a pass runs only the withdrawal after one
    that fails, and the primary region's steps and the recovery fail with the
    pass's own status, as they always did. A secondary roll goes on, as it
    always did, with the copy as it always ran there (which itself follows a
    withdrawal), and fails only if that copy fails."""

    def assert_followed(self, commands: list[str]) -> None:
        failed = commands.index(RECONCILE)
        self.assertEqual(commands[failed + 1], WITHDRAW, commands)
        self.assertNotIn(COPY, commands)

    def test_the_primary_steps_follow_and_keep_the_passes_status(self) -> None:
        for step, extra in ((DRAIN_STEP, {}), ("Reconcile enclave DNS", {}),
                            (RESTORE_STEP, {"PREV_DRAIN_STATE": "active", "PREV_DRAIN_ORIGIN": "none"})):
            for status in ("1", "3"):
                with self.subTest(step=step, status=status):
                    harness = Harness(self, mig="quill-enclave-mig-us", region="us-central1")
                    result = primary_step(harness, step, RECONCILE_STATUS=status, **extra)
                    self.assertEqual(result.returncode, int(status), result.stderr[-2000:])
                    commands = harness.commands()
                    self.assert_followed(commands)
                    # Nothing after the pass runs: not the drained wait, not the resume.
                    self.assertEqual(commands[-1], WITHDRAW)

    def test_a_secondary_roll_goes_on_after_a_failed_pass_as_it_always_did(self) -> None:
        # Every pass fails. The roll from before the balancer hid each failure
        # behind the copy that followed it and went on; this one issues the
        # same commands in the same order, the copy included, and nothing but
        # the autoscaler reads the other scenarios add. The copy is what
        # follows a withdrawal of the balancer's address there
        # (tools/test_sync_route53_balancer.py, WithdrawalTests).
        name = "secondary-promoted"
        before = (FAILED_PASSES / f"{name}.log").read_text().splitlines()
        exit_before = int((FAILED_PASSES / f"{name}.exit").read_text())
        self.assertEqual(exit_before, 0)
        self.assertGreaterEqual(before.count(COPY), 4)  # a real roll, every pass followed by a copy
        harness = Harness(self, **STATE_FOR.get(name, {}))
        result = FAILED_PASS_SCENARIOS[name](harness)
        self.assertEqual(result.returncode, exit_before, result.stderr[-2000:])
        after = harness.commands()
        for line in ADDED_READS[name]:
            self.assertIn(line, after)
            after.remove(line)
        self.assertEqual(after, before)
        self.assertNotIn(WITHDRAW, after)
        self.assertIn(f"bash tools/deploy-gcp-mig.sh {REGION}", after)
        self.assertIn(f"uv run --script tools/reconcile-enclave-dns.py --clear-drain-region {REGION}", after)
        self.assertFalse([line for line in after if line.startswith("bash tools/recover-gcp-region.sh")])

    def test_a_secondary_roll_fails_where_it_failed_before(self) -> None:
        # When the copy after a failed pass fails, the step fails and the
        # region goes to recovery, as it did then.
        harness = Harness(self)
        result = roll_secondary(harness, RECONCILE_STATUS="1", COPY_STATUS="1")
        self.assertNotEqual(result.returncode, 0)
        commands = harness.commands()
        # After one more pass and copy (tools/test_secondary_wave.py).
        first = commands.index(RECONCILE)
        self.assertEqual(commands[first:first + 4], [RECONCILE, COPY] * 2)
        self.assertEqual(commands.count(COPY), 2)
        self.assertNotIn(WITHDRAW, commands)
        self.assertNotIn(f"bash tools/deploy-gcp-mig.sh {REGION}", commands)
        self.assertTrue(any(line.startswith("bash tools/recover-gcp-region.sh") for line in commands))

    def test_a_recovery_that_fails_follows_on_its_way_out(self) -> None:
        harness = Harness(self)
        result = recover(harness, RECONCILE_STATUS="1")
        self.assertEqual(result.returncode, 1, result.stderr[-2000:])
        commands = harness.commands()
        self.assertNotIn(COPY, commands)
        self.assertEqual(commands[-1], WITHDRAW)
        # The recovery's own exit path still re-drained the region first.
        self.assertIn(f"uv run --script tools/reconcile-enclave-dns.py --set-drain-region {REGION} "
                      f"--drain-origin rollout --github-run-id {RUN_ID}", commands)

    def test_a_copy_that_fails_after_a_pass_that_succeeded_is_followed_and_keeps_its_status(self) -> None:
        # The one deliberate change to a pass that succeeds. Before, the step
        # stopped at the failed copy; the copy withdraws the balancer's
        # address on its own only under a published setting with the address
        # read, so the withdrawal follows it, in every setting, and the step
        # still fails with the copy's status, with nothing after it run.
        for step, extra in ((DRAIN_STEP, {}), ("Reconcile enclave DNS", {}),
                            (RESTORE_STEP, {"PREV_DRAIN_STATE": "active", "PREV_DRAIN_ORIGIN": "none"})):
            for status in ("1", "2"):
                with self.subTest(step=step, status=status):
                    harness = Harness(self, mig="quill-enclave-mig-us", region="us-central1")
                    result = primary_step(harness, step, COPY_STATUS=status, **extra)
                    self.assertEqual(result.returncode, int(status), result.stderr[-2000:])
                    commands = harness.commands()
                    copied = commands.index(COPY)
                    self.assertEqual(commands[copied - 1:], [RECONCILE, COPY, WITHDRAW])
        # A withdrawal that fails as well is a warning; the copy's status stands.
        harness = Harness(self, mig="quill-enclave-mig-us", region="us-central1")
        result = primary_step(harness, DRAIN_STEP, COPY_STATUS="2", WITHDRAWAL_STATUS="1")
        self.assertEqual(result.returncode, 2, result.stderr[-2000:])
        self.assertIn("::warning::the backup domains could not be checked for the balancer's address",
                      result.stderr)

    def test_a_pass_that_succeeds_copies_as_before(self) -> None:
        harness = Harness(self, mig="quill-enclave-mig-us", region="us-central1")
        self.assertEqual(primary_step(harness, DRAIN_STEP).returncode, 0)
        commands = harness.commands()
        self.assertEqual(commands[commands.index(RECONCILE) + 1], COPY)
        self.assertNotIn(WITHDRAW, commands)
        harness = Harness(self)
        self.assertEqual(recover(harness).returncode, 0)
        self.assertNotIn(WITHDRAW, harness.commands())


MEMBERSHIP_WARNING = (
    "::warning::the gateway membership records were not all reconciled (the reconciler's ERROR lines "
    "say why); every name customers resolve was, so this goes on")


class MembershipFailureTests(unittest.TestCase):
    """Status 4 (reconcile-enclave-dns.py, MEMBERSHIP_FAILED_STATUS): every name
    customers resolve was reconciled, and only the gateway membership records
    were not. In a rollout, a recovery and the drain cleanup that ends a
    rollout it is a warning, and everything after the pass runs, the full
    backup copy included. Every other failed pass, and every failed copy,
    still fails them. (So it is in the five-minute workflow and an
    operator's change; only the mode workflow entering `only` fails on it,
    with a strict pass: tools/test_sync_route53_balancer.py, CallerTests,
    and tools/test_reconcile_enclave_dns.py, StrictMembershipEndToEndTests.
    What pages on it is the scheduled job's `[FAIL]` line.)"""

    PRIMARY = {"mig": "quill-enclave-mig-us", "region": "us-central1"}
    STEPS = ((DRAIN_STEP, {}), ("Reconcile enclave DNS", {}),
             (RESTORE_STEP, {"PREV_DRAIN_STATE": "active", "PREV_DRAIN_ORIGIN": "none"}))

    def test_a_rollout_step_copies_and_goes_on(self) -> None:
        for step, extra in self.STEPS:
            with self.subTest(step=step):
                harness = Harness(self, **self.PRIMARY)
                result = primary_step(harness, step, RECONCILE_STATUS="4", **extra)
                self.assertEqual(result.returncode, 0, result.stderr[-2000:])
                self.assertIn(MEMBERSHIP_WARNING, result.stderr)
                commands = harness.commands()
                # Exactly what a pass that succeeded runs, from the pass on.
                ok = Harness(self, **self.PRIMARY)
                self.assertEqual(primary_step(ok, step, **extra).returncode, 0)
                self.assertEqual(commands, ok.commands())
                self.assertEqual(commands[commands.index(RECONCILE) + 1], COPY)
                self.assertNotIn(WITHDRAW, commands)
            with self.subTest(step=step, copy="fails"):
                # A copy that fails after it still fails the step, followed.
                harness = Harness(self, **self.PRIMARY)
                result = primary_step(harness, step, RECONCILE_STATUS="4", COPY_STATUS="2", **extra)
                self.assertEqual(result.returncode, 2, result.stderr[-2000:])
                commands = harness.commands()
                self.assertEqual(commands[commands.index(RECONCILE):], [RECONCILE, COPY, WITHDRAW])
            for status in ("1", "3", "5"):
                with self.subTest(step=step, status=status):
                    harness = Harness(self, **self.PRIMARY)
                    result = primary_step(harness, step, RECONCILE_STATUS=status, **extra)
                    self.assertEqual(result.returncode, int(status), result.stderr[-2000:])
                    self.assertNotIn(MEMBERSHIP_WARNING, result.stderr)
                    commands = harness.commands()
                    self.assertEqual(commands[commands.index(RECONCILE):], [RECONCILE, WITHDRAW])

    def test_the_rollouts_passes_that_copy_nothing_go_on(self) -> None:
        for step in (STABLE_STEP, CANARY_STEP):
            with self.subTest(step=step):
                harness = Harness(self, **self.PRIMARY)
                result = primary_step(harness, step, RECONCILE_STATUS="4")
                self.assertEqual(result.returncode, 0, result.stderr[-2000:])
                self.assertIn(MEMBERSHIP_WARNING, result.stderr)
                self.assertEqual(harness.commands().count(RECONCILE), 1)
            for status in ("1", "5"):
                with self.subTest(step=step, status=status):
                    harness = Harness(self, **self.PRIMARY)
                    result = primary_step(harness, step, RECONCILE_STATUS=status)
                    self.assertEqual(result.returncode, int(status), result.stderr[-2000:])
                    self.assertNotIn(MEMBERSHIP_WARNING, result.stderr)

    def test_a_recovery_restores_and_clears_its_drain(self) -> None:
        # Every pass of the recovery fails only on the membership. Before,
        # the first one stopped it before the template was restored, and its
        # exit path drained the region again.
        harness = Harness(self)
        result = recover(harness, RECONCILE_STATUS="4")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertEqual(result.stderr.count(MEMBERSHIP_WARNING), 3)
        commands = harness.commands()
        ok = Harness(self)
        self.assertEqual(recover(ok).returncode, 0)
        self.assertEqual(commands, ok.commands())
        self.assertTrue(any("set-instance-template" in line for line in changes(commands)))
        cleared = f"uv run --script tools/reconcile-enclave-dns.py --clear-drain-region {REGION}"
        self.assertIn(cleared, commands)
        drained = f"uv run --script tools/reconcile-enclave-dns.py --set-drain-region {REGION} "
        self.assertEqual(len([line for line in commands if line.startswith(drained)]), 1)
        # The full copy after the drain is cleared.
        self.assertGreater(len(commands) - 1 - commands[::-1].index(COPY), commands.index(cleared))
        self.assertEqual(harness.state()["template"], f"quill-enclave-tpl-{SHORT}-040")
        # Any other failed pass still stops it and re-drains on the way out.
        for status in ("1", "5"):
            with self.subTest(status=status):
                harness = Harness(self)
                result = recover(harness, RECONCILE_STATUS=status)
                self.assertEqual(result.returncode, int(status), result.stderr[-2000:])
                commands = harness.commands()
                self.assertNotIn(cleared, commands)
                self.assertEqual(len([line for line in commands if line.startswith(drained)]), 2)
                self.assertEqual(harness.state()["template"], f"quill-enclave-tpl-{SHORT}-041")

    def test_the_drain_cleanup_clears_and_passes(self) -> None:
        # The finalizer's last pass fails only on the membership: the drains
        # it cleared stay cleared, and it passes.
        ok = Harness(self, **self.PRIMARY)
        self.assertEqual(cleanup(ok).returncode, 0)
        harness = Harness(self, **self.PRIMARY)
        result = cleanup(harness, RECONCILE_STATUS="4")
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output[-2000:])
        self.assertIn(MEMBERSHIP_WARNING, result.stderr)
        self.assertNotIn("failed to apply canonical DNS", output)
        self.assertEqual(harness.commands(), ok.commands())
        self.assertIn("uv run --script tools/reconcile-enclave-dns.py --clear-drain-region us-central1",
                      harness.commands())
        self.assertEqual(harness.commands()[-1], RECONCILE)
        for status in ("1", "5"):
            with self.subTest(status=status):
                harness = Harness(self, **self.PRIMARY)
                result = cleanup(harness, RECONCILE_STATUS=status)
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 1, output[-2000:])
                self.assertIn("::error::failed to apply canonical DNS after rollout-drain cleanup", output)
                self.assertNotIn(MEMBERSHIP_WARNING, output)


class AutoscaledGroups(unittest.TestCase):
    """What the same scripts do for a group that has an autoscaler."""

    def test_a_roll_suspends_before_the_drain_and_resumes_after_promotion(self) -> None:
        harness = Harness(self, autoscaler="ONLY_SCALE_OUT")
        result = roll_secondary(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        commands = harness.commands()
        off = next(i for i, line in enumerate(commands) if "update-autoscaling" in line and "--mode=off" in line)
        drain = next(i for i, line in enumerate(commands) if f"--set-drain-region {REGION}" in line)
        deploy = commands.index(f"bash tools/deploy-gcp-mig.sh {REGION}")
        clear = next(i for i, line in enumerate(commands) if f"--clear-drain-region {REGION}" in line)
        back = next(i for i, line in enumerate(commands)
                    if "update-autoscaling" in line and "--mode=only-scale-out" in line)
        self.assertLess(off, drain)
        self.assertLess(drain, deploy)
        self.assertLess(deploy, clear)
        self.assertLess(clear, back)
        self.assertEqual(harness.state()["autoscaler"], "ONLY_SCALE_OUT")

    def test_a_failed_roll_leaves_the_autoscaler_off_for_its_recovery(self) -> None:
        harness = Harness(self, autoscaler="ONLY_SCALE_OUT")
        result = roll_secondary(harness, VERIFY_STATUS="1", RECOVER_STATUS="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(harness.state()["autoscaler"], "OFF")
        self.assertFalse([line for line in harness.commands() if "--mode=only-scale-out" in line])

    def test_a_suspend_that_fails_stops_the_roll_before_the_drain(self) -> None:
        harness = Harness(self, autoscaler="ONLY_SCALE_OUT", fail={" managed describe ": 9})
        result = roll_secondary(harness)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse([line for line in harness.commands() if "--set-drain-region" in line])
        self.assertFalse([line for line in harness.commands() if line.startswith("bash tools/")])

    def test_a_resume_that_fails_does_not_fail_a_promoted_region(self) -> None:
        # The autoscaler cannot be set back, so resume fails; the region is
        # promoted all the same.
        harness = Harness(self, autoscaler="ONLY_SCALE_OUT", fail={" --mode=only-scale-out ": 9})
        result = roll_secondary(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertIn("could not be resumed", result.stderr)
        self.assertEqual(harness.state()["autoscaler"], "OFF")

    def test_recovery_suspends_first_and_resumes_only_after_it_is_verified(self) -> None:
        harness = Harness(self, autoscaler="ONLY_SCALE_OUT")
        result = recover(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        commands = harness.commands()
        off = next(i for i, line in enumerate(commands) if "--mode=off" in line)
        drain = next(i for i, line in enumerate(commands) if "--set-drain-region" in line)
        clear = next(i for i, line in enumerate(commands) if "--clear-drain-region" in line)
        back = next(i for i, line in enumerate(commands) if "--mode=only-scale-out" in line)
        self.assertLess(off, drain)
        self.assertLess(clear, back)
        # A suspend that cannot be made must not stop a rollback.
        harness = Harness(self, autoscaler="ONLY_SCALE_OUT", fail={" managed describe ": 3})
        result = recover(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertIn("rolling back anyway", result.stderr)

    def test_cleanup_resumes_the_autoscaler_of_a_region_it_clears(self) -> None:
        harness = Harness(self, mig="quill-enclave-mig-us", region="us-central1", autoscaler="OFF")
        result = cleanup(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        commands = harness.commands()
        clear = next(i for i, line in enumerate(commands) if "--clear-drain-region us-central1" in line)
        back = next(i for i, line in enumerate(commands) if "--mode=only-scale-out" in line)
        self.assertLess(clear, back)

    def test_the_deploy_script_never_resizes_an_autoscaled_group(self) -> None:
        harness = Harness(self, autoscaler="OFF", size=6)
        result = deploy_mig_block(harness, TARGET_SIZE="2")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertFalse([line for line in harness.commands() if " resize " in line])
        self.assertEqual(harness.state()["size"], 6)
        self.assertIn("is autoscaled: it keeps its size of 6", result.stderr)

    def test_an_autoscaled_group_rolls_with_a_surge_of_three_or_half_of_it_per_zone(self) -> None:
        # Three per zone, so that three VMs in one zone roll together (Google
        # divides the surge evenly among the zones, also those with no VM), or
        # half of a grown group; never less than MAX_SURGE.
        for size, zones, surge in ((2, 3, 9), (2, 2, 6), (2, 1, 3), (4, 2, 6), (8, 3, 12), (5, 3, 9), (3, 3, 9), (5, 2, 6)):
            if size <= 3:
                self.assertGreaterEqual(surge // zones, size)
            harness = Harness(self, autoscaler="OFF", size=size,
                              zones=[f"{REGION}-{letter}" for letter in "abc"[:zones]])
            result = deploy_mig_block(harness)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            update = next(line for line in harness.commands() if " managed update " in line)
            self.assertIn(f"--update-policy-max-surge={surge} ", update, (size, zones))
        # A larger MAX_SURGE, set for one rollout, is not lowered.
        harness = Harness(self, autoscaler="OFF", size=2, zones=[f"{REGION}-{letter}" for letter in "abc"])
        deploy_mig_block(harness, MAX_SURGE="12")
        update = next(line for line in harness.commands() if " managed update " in line)
        self.assertIn("--update-policy-max-surge=12 ", update)
        # A group with no autoscaler keeps MAX_SURGE whatever its size.
        harness = Harness(self, size=8)
        deploy_mig_block(harness, TARGET_SIZE="8")
        update = next(line for line in harness.commands() if " managed update " in line)
        self.assertIn("--update-policy-max-surge=3 ", update)

    def test_the_stockout_workflow_detaches_before_the_tool_touches_the_group(self) -> None:
        workflow = (ROOT / ".github/workflows/relieve-mig-stockout.yml").read_text()
        detach = workflow.index('run: bash tools/gcp-mig-autoscaler.sh detach "${REGION}" "${MIG}"')
        self.assertLess(detach, workflow.index("python3 tools/relieve-mig-stockout.py relieve"))
        self.assertLess(detach, workflow.index("python3 tools/relieve-mig-stockout.py remove-vm"))
        self.assertLess(detach, workflow.index("--set-drain-region"))
        step = workflow[workflow.rindex("      - name:", 0, detach):detach]
        self.assertNotIn("if:", step)
        self.assertNotIn("continue-on-error", workflow)


class StockoutTool(unittest.TestCase):
    def test_both_modes_refuse_an_autoscaled_group_and_say_how_to_detach(self) -> None:
        import test_relieve_mig_stockout as stockout

        relieve = stockout.relieve
        cases = {
            "relieve": lambda fake, group: relieve.relieve(
                group, stockout.DEAD, 2, probe=fake.probe, poll_seconds=1, sleep=lambda _: None),
            "remove-vm": lambda fake, group: relieve.remove_vm(group, "mig-us-cccc", 2, probe=fake.probe),
        }
        for label, call in cases.items():
            with self.subTest(label):
                fake = stockout.FakeGroup(autoscaled=True)
                with self.assertRaises(relieve.Refused) as refused:
                    call(fake, relieve.Group("quill-enclave-mig-us", "us-central1", run=fake))
                self.assertIn("bash tools/gcp-mig-autoscaler.sh detach", str(refused.exception))
                self.assertEqual(fake.calls, [])
                # The same call on a group with no autoscaler is not refused for it.
                fake = stockout.FakeGroup()
                try:
                    call(fake, relieve.Group("quill-enclave-mig-us", "us-central1", run=fake))
                except relieve.Refused as other:
                    self.assertNotIn("autoscal", str(other))


class NamedPortAndBalancerGuard(unittest.TestCase):
    """deploy-gcp-mig.sh: tls:443, and no roll into live balancer traffic."""

    def test_a_group_without_the_port_gets_it_before_it_is_rolled(self) -> None:
        harness = Harness(self, named_ports=[{"name": "http", "port": 8080}])
        result = deploy_mig_block(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        mutating = changes(harness.commands())
        self.assertEqual(mutating[1], (
            f"gcloud --project quill-cloud-proxy compute instance-groups set-named-ports {MIG} "
            f"--region={REGION} --named-ports=tls:443,http:8080"))
        self.assertIn(" managed update ", mutating[2])
        self.assertEqual(harness.state()["named_ports"],
                         [{"name": "tls", "port": 443}, {"name": "http", "port": 8080}])
        # Ports that share a name are kept, each (both reviewers, round 8).
        harness = Harness(self, named_ports=[{"name": "app", "port": 8080}, {"name": "app", "port": 8081}])
        result = deploy_mig_block(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertEqual(changes(harness.commands())[1], (
            f"gcloud --project quill-cloud-proxy compute instance-groups set-named-ports {MIG} "
            f"--region={REGION} --named-ports=tls:443,app:8080,app:8081"))

    def test_a_port_that_does_not_read_back_stops_the_roll(self) -> None:
        harness = Harness(self, named_ports=[], named_ports_are_lost=True)
        result = deploy_mig_block(harness)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not read back the named port tls:443", result.stderr)
        self.assertFalse([line for line in harness.commands() if "set-instance-template" in line])

    def test_tls_on_another_port_refuses_before_anything_is_created(self) -> None:
        harness = Harness(self, named_ports=[{"name": "tls", "port": 8443}])
        result = deploy_mig_block(harness)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("named port tls:8443", result.stderr)
        self.assertEqual(changes(harness.commands()), [])
        self.assertFalse([line for line in harness.commands() if line.startswith("prune-")])

    def test_a_new_group_gets_the_port_and_it_is_read_back(self) -> None:
        harness = Harness(self, exists=False, named_ports=[])
        result = deploy_mig_block(harness, MIG_ZONES="us-west1-a,us-west1-b")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        commands = harness.commands()
        create = next(i for i, line in enumerate(commands) if " managed create " in line)
        self.assertEqual(commands[create + 1:create + 3], NAMED_PORT_ON_CREATE)
        # A new group is no backend yet: the balancer setting is not even read.
        self.assertNotIn(READ_SETTING, commands)

    def test_reads_are_retried_and_one_that_keeps_failing_refuses_before_any_change(self) -> None:
        # The group listing (retry_read_json), a record read (the balancer
        # module's own retries) and the read-back of a named port it sets
        # (retry_read).
        for needle in (" managed list ", " dns record-sets list ", " get-named-ports "):
            harness = Harness(self, named_ports=[], fail={needle: 2})
            result = deploy_mig_block(harness)
            self.assertEqual(result.returncode, 0, f"{needle}: {result.stderr[-2000:]}")
            self.assertIn(" instance-groups set-named-ports ", "\n".join(harness.commands()))
        for needle in (" managed list ", " dns record-sets list "):
            harness = Harness(self, fail={needle: 9})
            result = deploy_mig_block(harness)
            self.assertNotEqual(result.returncode, 0, needle)
            self.assertEqual(changes(harness.commands()), [], needle)
            self.assertFalse([line for line in harness.commands() if line.startswith("prune-")])
        # An answer of only whitespace is a read that failed too (round 7):
        # read again, never taken as the answer.
        for needle in (" managed list ", " get-named-ports "):
            harness = Harness(self, named_ports=[], blank={needle: 2})
            result = deploy_mig_block(harness)
            self.assertEqual(result.returncode, 0, f"blank {needle}: {result.stderr[-2000:]}")
            self.assertEqual(sum(needle in f" {line} " for line in harness.commands()), 3, needle)
        harness = Harness(self, blank={" managed list ": 9})
        result = deploy_mig_block(harness)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"could not read whether {MIG} exists", result.stderr)
        self.assertEqual(changes(harness.commands()), [])

    def test_a_published_balancer_refuses_a_roll_into_a_region_it_still_serves(self) -> None:
        for setting in ('"v3;balancer=mixed"', '"v3;balancer=only;us-east4=operator"'):
            harness = Harness(self, setting=setting, capacity=1.0)
            result = deploy_mig_block(harness)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not at capacity 0", result.stderr)
            self.assertEqual(changes(harness.commands()), [])
            harness = Harness(self, setting=setting, capacity=0.0)
            result = deploy_mig_block(harness)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            self.assertEqual(len(changes(harness.commands())), 3)

    def test_an_off_balancer_still_in_a_canonical_record_refuses_a_roll_into_a_region_it_serves(self) -> None:
        # The way back from `only` is not finished: callers still reach it.
        for records in ({"api.trustedrouter.com.": ["198.51.100.7"]},
                        {"api.quillrouter.com.": ["203.0.113.11", "198.51.100.7"]}):
            harness = Harness(self, setting='"v2"', capacity=1.0, a_records=records)
            result = deploy_mig_block(harness)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not at capacity 0", result.stderr)
            self.assertNotIn("198.51.100.7", result.stderr)
            self.assertEqual(changes(harness.commands()), [])
            harness = Harness(self, setting='"v2"', capacity=0.0, a_records=records)
            result = deploy_mig_block(harness)
            self.assertEqual(result.returncode, 0, result.stderr[-2000:])
            self.assertEqual(len(changes(harness.commands())), 3)
        # Neither holds it: the roll goes on whatever the capacity.
        harness = Harness(self, setting='"v2"', capacity=1.0,
                          a_records={"api.trustedrouter.com.": ["203.0.113.11", "203.0.113.12"]})
        result = deploy_mig_block(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])

    def test_a_group_listing_that_says_nothing_refuses_before_any_change(self) -> None:
        # Read as "no such group", it would skip the balancer check and then
        # update the group the describe finds: a roll into a region the
        # balancer still serves.
        from malformed_answers import NOTHING, SENTINEL, value_shapes

        API_BASE = "https://www.googleapis.com/compute/v1/projects/p"
        regional = {"name": MIG, "region": f"{API_BASE}/regions/{REGION}",
                    "targetSize": 2, "namedPorts": [{"name": "tls", "port": 443}]}
        shapes = [*NOTHING, ("null", "null"), ("an object", "{}"), ("a number", "5"), ("[null]", "[null]"),
                  ("[1]", "[1]"), ("[{}]", "[{}]"), ("a list of strings", json.dumps([SENTINEL]))]
        shapes += [(label, json.dumps(rows)) for label, rows in (
            ("a group without a name", [{key: value for key, value in regional.items() if key != "name"}]),
            ("a group without a region or zone", [{key: value for key, value in regional.items() if key != "region"}]),
            ("a name that is not text", [dict(regional, name=[MIG])]),
            ("a region that is not text", [dict(regional, region=5)]),
            ("the group beside an entry that is not one", [regional, 1]),
            ("named ports that are not a list", [dict(regional, namedPorts=SENTINEL)]),
            ("named ports null", [dict(regional, namedPorts=None)]),
            ("named ports a number", [dict(regional, namedPorts=5)]),
            ("a named port that is not an object", [dict(regional, namedPorts=[1])]),
            ("a named port without a name", [dict(regional, namedPorts=[{"port": 443}])]),
            ("a port that is text", [dict(regional, namedPorts=[{"name": "tls", "port": "443"}])]),
            ("a port that is true", [dict(regional, namedPorts=[{"name": "tls", "port": True}])]),
            ("the tls port twice", [dict(regional, namedPorts=[{"name": "tls", "port": 443}] * 2)]),
            # Both reviewers, round 8: a port no connection can be sent to,
            # and tls naming two ports.
            ("a port of 0", [dict(regional, namedPorts=[{"name": "tls", "port": 443}, {"name": "app", "port": 0}])]),
            ("a port above 65535", [dict(regional, namedPorts=[{"name": "tls", "port": 65536}])]),
            ("a port below 0", [dict(regional, namedPorts=[{"name": "app", "port": -1}])]),
            ("tls naming two ports", [dict(regional, namedPorts=[{"name": "tls", "port": 443},
                                                                 {"name": "tls", "port": 8443}])]),
            ("an app port twice", [dict(regional, namedPorts=[{"name": "tls", "port": 443}, {"name": "app", "port": 8080},
                                                              {"name": "app", "port": 8080}])]),
            ("a status that is not an object", [dict(regional, status=SENTINEL)]),
            ("an autoscaler that is not an object", [dict(regional, autoscaler=SENTINEL)]),
            ("an autoscaler null", [dict(regional, autoscaler=None)]),
            ("an autoscaler without a name", [dict(regional, autoscaler={"autoscalingPolicy": {}})]),
            ("a status autoscaler that is not text", [dict(regional, status={"autoscaler": 5})]),
            ("a distribution policy that is not an object", [dict(regional, distributionPolicy=SENTINEL)]),
            ("zones that are not a list", [dict(regional, distributionPolicy={"zones": SENTINEL})]),
            ("zones null", [dict(regional, distributionPolicy={"zones": None})]),
            ("zones a number", [dict(regional, distributionPolicy={"zones": 5})]),
            ("a zone that is not an object", [dict(regional, distributionPolicy={"zones": [SENTINEL]})]),
            ("a zone without its name", [dict(regional, distributionPolicy={"zones": [{"zone": 5}]})]),
            ("an update policy that is not an object", [dict(regional, updatePolicy=SENTINEL)]),
            ("a redistribution type that is not text",
             [dict(regional, updatePolicy={"instanceRedistributionType": 5})]),
            ("no target size", [{key: value for key, value in regional.items() if key != "targetSize"}]),
            ("a target size that is text", [dict(regional, targetSize="2")]),
            ("a target size that is true", [dict(regional, targetSize=True)]),
        )]
        # The value rule (malformed_answers.value_shapes): every listing one
        # value away from a well-formed one, with every part a group can
        # have: a name or a region that is blank (the reviewers' repro,
        # round 7), a list that is there and empty, a port, a zone or the
        # group itself listed twice, a redistribution type it does not know.
        full = dict(regional, distributionPolicy={"zones": [{"zone": f"{API_BASE}/zones/{REGION}-a"},
                                                            {"zone": f"{API_BASE}/zones/{REGION}-b"}]},
                    updatePolicy={"instanceRedistributionType": "NONE"},
                    status={"isStable": True, "autoscaler": f"{API_BASE}/regions/{REGION}/autoscalers/a"},
                    autoscaler={"name": "a", "autoscalingPolicy": {"mode": "ON"}})
        shapes += [(f"the value rule: {label}", json.dumps(answer)) for label, answer in value_shapes(
            [full], keys={"": ("name", "region"), "[].namedPorts": ("name", "port"),
                          "[].distributionPolicy.zones": ("zone",)},
            enums={"[].updatePolicy.instanceRedistributionType": frozenset({"NONE", "PROACTIVE"})},
            may_be_empty=frozenset({""}), unread=frozenset({"[].autoscaler.autoscalingPolicy"}))]
        for label, listing in shapes:
            with self.subTest(listing=label):
                harness = Harness(self, setting='"v3;balancer=mixed"', capacity=1.0, group_listing=listing)
                result = deploy_mig_block(harness)
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stderr, "could not (understand the listing|read whether)")
                # Refused by the reader's own check, not by a crash.
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn(SENTINEL, result.stdout + result.stderr)
                self.assertEqual(changes(harness.commands()), [])
                self.assertFalse([line for line in harness.commands() if line.startswith("prune-")])
                # An empty answer was read again.
                if not listing.strip():
                    self.assertEqual(harness.commands().count(LIST_GROUP), 3)
        # Positive controls: a zonal group of the same name is another
        # group; the regional one is read, and the balancer check refuses.
        # The API leaves out what a group does not have (no named ports,
        # status, zones or update policy): read as none, not as unreadable.
        zonal = {"name": MIG, "zone": f"https://www.googleapis.com/compute/v1/projects/p/zones/{REGION}-a"}
        bare = {key: value for key, value in regional.items() if key != "namedPorts"}
        # Ports may share a name (both reviewers, round 8).
        shared = dict(regional, namedPorts=[{"name": "tls", "port": 443}, {"name": "app", "port": 8080},
                                            {"name": "app", "port": 8081}, {"name": "top", "port": 65535}])
        for listing in ([zonal, regional], [bare], [full], [shared]):
            harness = Harness(self, setting='"v3;balancer=mixed"', capacity=1.0, group_listing=json.dumps(listing))
            result = deploy_mig_block(harness)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not at capacity 0", result.stderr)
        harness = Harness(self, exists=False, named_ports=[], group_listing=json.dumps([zonal]))
        result = deploy_mig_block(harness, MIG_ZONES="us-west1-a,us-west1-b")
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertTrue([line for line in harness.commands() if " managed create " in line])

    def test_the_round_7_reviewers_repros(self) -> None:
        """Each as the reviewers ran it: the group is there (the describe
        finds it), at capacity 1 in a balancer that serves its region, and
        the listing read before the roll does not show it. Each once
        skipped the balancer check and rolled the group."""
        url = f"https://www.googleapis.com/compute/v1/projects/p/regions/{REGION}"
        warning = f"WARNING: Some requests did not succeed:\n - unreachable: {REGION}"
        for label, state, refusal in (
            ("a blank name", {"group_listing": json.dumps([{"name": "", "region": url, "targetSize": 2}])},
             "could not understand the listing"),
            ("a blank region", {"group_listing": json.dumps([{"name": MIG, "region": " ", "targetSize": 2}])},
             "could not understand the listing"),
            ("an incomplete listing of nothing", {"group_listing": "[]", "group_listing_warning": warning},
             f"could not read whether {MIG} exists"),
            # A listing of nothing that says nothing more: the group the
            # describe then finds was never checked.
            ("a listing of nothing", {"group_listing": "[]"}, "the balancer check did not run"),
        ):
            with self.subTest(label):
                harness = Harness(self, setting='"v3;balancer=mixed"', capacity=1.0, **state)
                result = deploy_mig_block(harness)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(refusal, result.stderr)
                commands = "\n".join(harness.commands())
                for change in (" set-instance-template ", " managed resize ", " managed create ",
                               " rolling-action ", " set-named-ports "):
                    self.assertNotIn(change, commands)
        # Positive control: the same listing, complete, is read; the balancer
        # check runs and refuses the roll.
        harness = Harness(self, setting='"v3;balancer=mixed"', capacity=1.0)
        result = deploy_mig_block(harness)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not at capacity 0", result.stderr)

    @staticmethod
    def _end_group(pgid: int) -> None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def test_the_round_8_reviewers_repros(self) -> None:
        """A zone in another region that cannot be reached (review, round 8):
        the group listing asks for this region only, so it neither waits
        for nor is refused over what it does not read, and the roll goes on."""
        harness = Harness(self, zone_elsewhere_unreachable=True)
        result = deploy_mig_block(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertEqual(harness.commands().count(LIST_GROUP), 1)
        self.assertNotIn("did not succeed", result.stderr)
        # The temporary file a listing's stderr goes to is gone (review, round 8),
        # also when the deploy is interrupted while it lists.
        self.assertEqual([path.name for path in harness.temp.iterdir() if path.name.startswith("deploy-gcp-mig.")], [])
        harness = Harness(self, group_listing_hangs=True)
        argv, env = deploy_mig_command(harness)
        started = Path(f"{harness.state_file}.listing")
        process = subprocess.Popen(argv, cwd=harness.root, env=env, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
        self.addCleanup(self._end_group, process.pid)
        deadline = time.monotonic() + 60
        while not started.exists():
            self.assertIsNone(process.poll(), "the deploy ended before it listed the group")
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)
        self.assertTrue([path.name for path in harness.temp.iterdir() if path.name.startswith("deploy-gcp-mig.")])
        os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=60)
        # The subshell that made the files ends after the script does: wait
        # until nothing of the group is left running (on macOS a process that
        # has ended and waits for launchd to reap it answers EPERM).
        deadline = time.monotonic() + 60
        while True:
            try:
                os.killpg(process.pid, 0)
            except (ProcessLookupError, PermissionError):
                break
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)
        self.assertEqual([path.name for path in harness.temp.iterdir() if path.name.startswith("deploy-gcp-mig.")], [])

    def test_a_listing_file_that_cannot_be_made_leaves_none_behind(self) -> None:
        """The group listing's stderr file is made and its answer file
        cannot be (review, round 9): the roll is refused before any change,
        and the file that was made is removed."""
        real = shutil.which("mktemp", path="/usr/bin:/bin")
        assert real is not None
        harness = Harness(self)
        made = harness.temp / "mktemp.made"
        (harness.bin / "mktemp").write_text(
            "#!/bin/bash\n"
            "# A listing's second temporary file cannot be made; every other one is.\n"
            'case "${!#}" in\n'
            '  */deploy-gcp-mig.*)\n'
            '    if [ -s "${MADE}" ]; then echo "mktemp: no space left" >&2; exit 1; fi ;;\n'
            "esac\n"
            f'path="$({real} "$@")" || exit 1\n'
            'case "${!#}" in */deploy-gcp-mig.*) echo "${path}" >> "${MADE}" ;; esac\n'
            'printf "%s\\n" "${path}"\n')
        (harness.bin / "mktemp").chmod(0o755)
        result = deploy_mig_block(harness, MADE=str(made))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(f"could not read whether {MIG} exists; refusing to roll", result.stderr)
        self.assertNotIn(LIST_GROUP, harness.commands())
        self.assertEqual(len(made.read_text().splitlines()), 1, made.read_text())
        self.assertEqual([path.name for path in harness.temp.iterdir() if path.name.startswith("deploy-gcp-mig.")], [])

    def test_the_guard_reads_come_before_anything_is_pruned_or_created(self) -> None:
        harness = Harness(self)
        deploy_mig_block(harness)
        commands = harness.commands()
        first_effect = min(i for i, line in enumerate(commands)
                           if line.startswith("prune-") or line in changes(commands))
        self.assertLess(commands.index(LIST_GROUP), first_effect)
        self.assertLess(commands.index(READ_SETTING), first_effect)


class InstanceRedistribution(unittest.TestCase):
    """deploy-gcp-mig.sh turns instance redistribution off on an existing
    group that still has it (the EU group: PROACTIVE redistribution deletes a
    serving VM with no drain) and reads it back before the roll. gcloud sets
    the type only on a group with no autoscaler, so an autoscaled one is left
    as it is and said. The groups the fixtures stand for already have none,
    and roll with the fixtures' commands (OffIsToday)."""

    READ_BACK = (f"gcloud --project quill-cloud-proxy compute instance-groups managed describe {MIG} "
                 f"--region={REGION} --format=value(updatePolicy.instanceRedistributionType)")

    def test_a_group_with_redistribution_gets_none_and_it_is_read_back(self) -> None:
        harness = Harness(self, redistribution="PROACTIVE")
        result = deploy_mig_block(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertEqual(harness.state()["redistribution"], "NONE")
        self.assertIn("turning instance redistribution off on quill-enclave-mig-uswest1 (was PROACTIVE)",
                      result.stderr)
        before = changes((FIXTURES / "deploy-update.log").read_text().splitlines())
        commands = harness.commands()
        after = changes(commands)
        self.assertEqual(len(after), len(before))
        for old, new in zip(before, after):
            if " managed update " in old:
                self.assertEqual(new, old + " --instance-redistribution-type=none")
            else:
                self.assertEqual(new, old)
        update = next(i for i, line in enumerate(commands) if " managed update " in line)
        roll = next(i for i, line in enumerate(commands) if " set-instance-template " in line)
        self.assertEqual(commands.index(self.READ_BACK), update + 1)
        self.assertLess(update + 1, roll)

    def test_a_group_that_does_not_read_back_none_is_not_rolled(self) -> None:
        harness = Harness(self, redistribution="PROACTIVE", redistribution_is_lost=True)
        result = deploy_mig_block(harness)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not read back instance redistribution NONE; refusing to roll", result.stderr)
        self.assertFalse([line for line in harness.commands() if " set-instance-template " in line])

    def test_an_autoscaled_group_is_left_as_it_is_and_said(self) -> None:
        harness = Harness(self, redistribution="PROACTIVE", autoscaler="ONLY_SCALE_OUT")
        result = deploy_mig_block(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertIn("has instance redistribution PROACTIVE and an autoscaler; left as it is", result.stderr)
        self.assertEqual(harness.state()["redistribution"], "PROACTIVE")
        self.assertFalse([line for line in harness.commands() if "--instance-redistribution-type" in line])
        self.assertNotIn(self.READ_BACK, harness.commands())

    def test_a_group_with_none_is_not_touched(self) -> None:
        harness = Harness(self, redistribution="NONE")
        result = deploy_mig_block(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertFalse([line for line in harness.commands() if "redistribution" in line.lower()])
        self.assertEqual(changes(harness.commands()),
                         changes((FIXTURES / "deploy-update.log").read_text().splitlines()))

    def test_a_group_whose_describe_omits_the_field_is_read_as_proactive(self) -> None:
        # The API's default for a regional group is PROACTIVE, so a describe
        # with no updatePolicy.instanceRedistributionType is set to NONE and
        # read back, like an explicit PROACTIVE.
        harness = Harness(self, redistribution=None)
        result = deploy_mig_block(harness)
        self.assertEqual(result.returncode, 0, result.stderr[-2000:])
        self.assertIn("turning instance redistribution off on quill-enclave-mig-uswest1 (was PROACTIVE)",
                      result.stderr)
        self.assertEqual(harness.state()["redistribution"], "NONE")
        commands = harness.commands()
        update = next(line for line in commands if " managed update " in line)
        self.assertTrue(update.endswith(" --instance-redistribution-type=none"))
        self.assertEqual(commands.index(self.READ_BACK), commands.index(update) + 1)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--capture":
        capture(sys.argv[2])
    else:
        unittest.main()
