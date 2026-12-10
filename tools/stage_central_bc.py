"""Prepare an off-DNS, off-balancer US Central replacement. Never edits the old group."""

from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import tempfile
from pathlib import Path

import yaml

PROJECT = "quill-cloud-proxy"
REGION = "us-central1"
ZONES = {"us-central1-b", "us-central1-c"}
OLD = "quill-enclave-mig-us"
NEW = "tr-central-bc-standby"
TAG = "tr-central-bc-qualification"
ROOT = Path(__file__).resolve().parents[1]
POLICY = {
    "minNumReplicas": 2, "maxNumReplicas": 8, "coolDownPeriodSec": 480,
    "cpuUtilization": {"utilizationTarget": 0.6, "predictiveMethod": "NONE"},
    "scaleInControl": {"maxScaledInReplicas": {"fixed": 1}, "timeWindowSec": 600},
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def gc(*args):
    return subprocess.check_output(["gcloud", *args, f"--project={PROJECT}", "--quiet"], text=True)


def record(*args):
    return json.loads(gc(*args, "--format=json"))


def policy_matches(group, modes):
    policy = dict(group["autoscaler"]["autoscalingPolicy"])
    return policy.pop("mode", None) in modes and policy == POLICY


def needs_prediction_pin(group):
    policy = copy.deepcopy(group.get("autoscaler", {}).get("autoscalingPolicy", {}))
    cpu = policy.get("cpuUtilization", {})
    if "predictiveMethod" in cpu:
        return False
    cpu["predictiveMethod"] = "NONE"
    return policy == {**POLICY, "mode": "OFF"}


def clone(source, image_refs):
    name = source["name"]
    require(re.fullmatch(r"quill-enclave-tpl-us-[0-9]+", name), "unexpected source template")
    props = source["properties"]
    require(props["machineType"].split("/")[-1] == "c3-standard-4"
            and props["confidentialInstanceConfig"].get("confidentialInstanceType") == "TDX",
            "source is not the production TDX machine type")
    require(props["tags"] == {"items": ["quill-enclave"]}, "unexpected source network tags")
    refs = [item["value"] for item in props["metadata"]["items"] if item["key"] == "tee-image-reference"]
    require(len(refs) == 1 and refs[0] in image_refs and re.fullmatch(
        r"us-central1-docker\.pkg\.dev/quill-cloud-proxy/quill/enclave-multi:gcp-release-[0-9a-f]{8,40}", refs[0]),
        "measured image reference is not admitted")
    candidate = copy.deepcopy(source)
    candidate["name"] = NEW + "-" + name.split("-")[-1]
    candidate["properties"]["tags"] = {"items": [TAG]}
    return candidate, refs[0]


def accepted(kind):
    return set((ROOT / f"trust-page/accepted-image-{kind}-gcp.txt").read_text().strip().split(","))


def list_named(kind, name, *flags):
    rows = record("compute", *kind, "list", *flags, f"--filter=name={name}")
    require(isinstance(rows, list) and all(row["name"] == name for row in rows) and len(rows) <= 1,
            "ambiguous resource listing")
    return bool(rows)


def group(name):
    return record("compute", "instance-groups", "managed", "describe", name, "--region=" + REGION)


def exported(name):
    raw = gc("compute", "instance-templates", "export", name, "--global")
    obj = yaml.safe_load(raw)
    # GCE metadata is string-valued, even for unquoted YAML literals like
    # "on". Keep YAML types elsewhere (e.g. shielded VM settings).
    items = yaml.load(raw, Loader=yaml.BaseLoader)["properties"]["metadata"]["items"]
    live = record("compute", "instance-templates", "describe", name, "--global")["properties"]["metadata"]["items"]
    def values(rows):
        require(all(set(row) == {"key", "value"} and isinstance(row["key"], str)
                    and isinstance(row["value"], str) for row in rows), "invalid metadata shape")
        result = {row["key"]: row["value"] for row in rows}
        require(len(result) == len(rows), "duplicate metadata key")
        return result

    require(values(items) == values(live), "metadata export differs from the Compute API")
    obj["properties"]["metadata"]["items"] = items
    return obj


def check_candidate(g, template, size):
    require(g["name"] == NEW and g["baseInstanceName"] == NEW, "unexpected candidate identity")
    require(g["targetSize"] == size and g["instanceTemplate"].split("/")[-1] == template and g["versions"]
            and all(v["instanceTemplate"] == g["instanceTemplate"] for v in g["versions"]),
            "candidate size or template drift")
    require({z["zone"].split("/")[-1] for z in g["distributionPolicy"]["zones"]} == ZONES
            and g["distributionPolicy"]["targetShape"] == "BALANCED", "candidate placement drift")


def check_no_backend():
    services = record("compute", "backend-services", "list")
    require(isinstance(services, list) and services, "could not establish balancer isolation")
    require(not any(b["group"].endswith("/instanceGroups/" + NEW)
                    for s in services for b in s.get("backends", [])), "candidate already receives balancer traffic")


def verify_members():
    g = group(NEW)
    members = record("compute", "instance-groups", "managed", "list-instances", NEW, "--region=" + REGION)
    running = record("compute", "instances", "list", f"--filter=name~^{NEW}- AND status=RUNNING")
    require(g["status"]["isStable"] and len(members) == len(running) == g["targetSize"]
            and {i["instance"] for i in members} == {i["selfLink"] for i in running}
            and all(i["currentAction"] == "NONE" and i["version"]["instanceTemplate"] == g["instanceTemplate"]
                    for i in members)
            and all(i["tags"]["items"] == [TAG] for i in running)
            and {i["zone"].split("/")[-1] for i in running} == ZONES, "incomplete or mixed candidate fleet")
    require(policy_matches(g, {"OFF"}), "candidate autoscaler is not held during qualification")
    check_no_backend()
    return sorted((i["selfLink"], str(i["id"]), i["networkInterfaces"][0]["accessConfigs"][0]["natIP"])
                  for i in running)


def stage(template, digest, apply=False):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest) and digest in accepted("digests"),
            "digest is not in the release record")
    old = group(OLD)
    require(old["instanceTemplate"].split("/")[-1] == template and policy_matches(old, {"OFF", "ONLY_SCALE_OUT"}),
            "old group template or autoscaling policy changed")
    size = old["targetSize"]
    require(type(size) is int and 2 <= size <= 8, "unexpected source size")
    candidate, ref = clone(exported(template), accepted("references"))
    resolved = record("artifacts", "docker", "images", "describe", ref)["image_summary"]["digest"]
    require(resolved == digest, "source tag does not resolve to the expected digest")
    name = candidate["name"]
    check_no_backend()
    has_template = list_named(["instance-templates"], name)
    has_group = list_named(["instance-groups", "managed"], NEW, "--regions=" + REGION)
    if has_template:
        require(exported(name) == candidate, "candidate template differs from dark clone")
    if has_group:
        require(has_template, "candidate without expected template")
        check_candidate(group(NEW), name, size)
    print(f"{'stage' if apply else 'plan'}: {size} x c3-standard-4 TDX in b/c; {template} -> {name}; {digest}", flush=True)
    if not apply:
        return
    require(subprocess.run(["python3", str(ROOT / "tools/cloud-rollout.py"), "assert", "--cloud", "gcp"]).returncode == 0,
            "no GCP release lease")
    if not has_template:
        # Export/import round-trip; metadata never goes into a command argument, log, or artifact.
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "template.json"
            src.write_text(json.dumps(candidate))
            gc("compute", "instance-templates", "import", name, "--global", "--source=" + str(src))
    require(exported(name) == candidate, "imported template drift; no VM will be created")
    if not has_group:
        gc("beta", "compute", "instance-groups", "managed", "create", NEW,
           "--base-instance-name=" + NEW, "--template=" + name, "--zones=" + ",".join(sorted(ZONES)),
           "--target-distribution-shape=BALANCED", "--instance-redistribution-type=NONE", f"--size={size}")
    check_candidate(group(NEW), name, size)
    candidate_group = group(NEW)
    if "autoscaler" not in candidate_group:
        gc("compute", "instance-groups", "managed", "set-autoscaling", NEW, "--region=" + REGION,
           "--min-num-replicas=2", "--max-num-replicas=8", "--target-cpu-utilization=0.6",
           "--cpu-utilization-predictive-method=none", "--cool-down-period=480",
           "--scale-in-control=max-scaled-in-replicas=1,time-window=600", "--mode=off")
    elif needs_prediction_pin(candidate_group):
        gc("compute", "instance-groups", "managed", "update-autoscaling", NEW, "--region=" + REGION,
           "--cpu-utilization-predictive-method=none")
    require(policy_matches(group(NEW), {"OFF"}), "candidate autoscaler must be suspended with the production policy")
    check_no_backend()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("template")
    parser.add_argument("digest")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--verify-members", action="store_true")
    args = parser.parse_args()
    if args.verify_members:
        print(json.dumps(verify_members()))
    else:
        stage(args.template, args.digest, args.apply)
