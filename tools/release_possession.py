#!/usr/bin/env python3
"""Reporting-only possession gates, driven by the independent release observer."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time

try:
    from tools import release_custody as release
except ModuleNotFoundError:
    import release_custody as release

check = release.check
POSSESSION_BLOCKING = False  # Piece 3 requires a synchronous replacement interlock.
DRAIN = "tr-sealing-drain"
GATE_SECONDS = 240
READ_SECONDS = 20
ROUND_SECONDS = 30
CLEANUP_SECONDS = 100
MAX_INSTANCES = 256
MAX_ACTIONS = 12
MAX_BYTES = 4 * 1024 * 1024
RUNTIME_SECONDS = 180
AUDIT_SECONDS = 80
REGIONS = {"us-central1": "quill-enclave-mig-us", "europe-west4": "quill-enclave-mig-eu",
           "us-east4": "quill-enclave-mig-useast4", "us-west1": "quill-enclave-mig-uswest1"}
ACTIONS = {release.CENTRAL_STEP: ("us-central1",),
           release.ROLLOUT_STEPS[1]: ("europe-west4", "us-east4"),
           release.ROLLOUT_STEPS[2]: ("us-west1",),
           "Recover us-central1 after any failed rollout step": ("us-central1",)}


def prepare_runtime(directory):
    """Install only the proof checker dependencies, from the existing lock."""
    import tomllib
    lock = Path(__file__).with_name("verify-attestation.py.lock")
    with lock.open("rb") as source:
        raw = source.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("dependency lock bound")
    packages = {p["name"]: p for p in tomllib.loads(raw.decode())["package"]}
    requirements = []
    for name in ("cryptography", "cffi", "pycparser"):
        package = packages[name]
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", package["version"]):
            raise ValueError("dependency version")
        hashes = [w["hash"] for w in package["wheels"]]
        if not hashes or not all(re.fullmatch(r"sha256:[0-9a-f]{64}", h) for h in hashes):
            raise ValueError("dependency hashes")
        requirements.append(name + "==" + package["version"] + " "
                            + " ".join("--hash=" + h for h in hashes))
    subprocess.run([sys.executable, "-m", "venv", directory], check=True, timeout=45,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with tempfile.TemporaryDirectory(prefix="proof-runtime-") as temporary:
        path = Path(temporary) / "requirements.txt"
        path.write_text("\n".join(requirements) + "\n")
        subprocess.run([str(Path(directory) / "bin/python"), "-m", "pip", "--isolated", "install",
                        "--disable-pip-version-check", "--no-cache-dir", "--only-binary=:all:",
                        "--require-hashes", "--no-deps", "-r", str(path)], check=True, timeout=120,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cloud(args):
    """Finite command lifetime and bounded reads; stderr never enters evidence."""
    with tempfile.TemporaryFile() as output:
        subprocess.run(["gcloud", "compute", *args, f"--project={release.PROJECT}",
                        "--format=json", "--quiet"], stdout=output, stderr=subprocess.DEVNULL,
                       timeout=READ_SECONDS, check=True)
        output.seek(0)
        raw = output.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("cloud response bound")
    return json.loads(raw or b"null")


@dataclass(frozen=True)
class Member:
    vm: release.Instance
    region: str
    template: str
    action: str = "NONE"
    drain: str | None = None

    @property
    def key(self):
        return self.vm.zone + "/" + self.vm.instance_id


@dataclass
class Fleet:
    members: dict[str, Member]
    targets: dict[str, str]
    stable: dict[str, bool]


def inventory(*, strict=True):
    rows = cloud(["instances", "list", "--filter=name~^quill-enclave-mig-", "--limit=257"])
    if not isinstance(rows, list) or len(rows) > MAX_INSTANCES:
        raise ValueError("inventory bound")
    instances = {}
    for row in rows:
        name, zone, identity = row["name"], row["zone"].rsplit("/", 1)[-1], str(row["id"])
        if (not re.fullmatch(r"quill-enclave-mig-[a-z0-9-]{1,63}", name)
                or not re.fullmatch(r"[a-z]+-[a-z]+[0-9]-[a-z]", zone) or not identity.isdecimal()):
            raise ValueError("inventory identity")
        ips = [str(release.ipaddress.ip_address(c["natIP"])) for n in row.get("networkInterfaces", [])
               for c in n.get("accessConfigs", []) if c.get("natIP")]
        attrs = {v["key"]: v.get("value", "") for v in row.get("metadata", {}).get("items", [])}
        instances[(zone, name)] = (release.Instance(name, ips[0] if ips else None, identity, zone), attrs.get(DRAIN))
    calls = {}
    for region, group in REGIONS.items():
        calls[region] = lambda region=region, group=group: (
            cloud(["instance-groups", "managed", "describe", group, f"--region={region}"]),
            cloud(["instance-groups", "managed", "list-instances", group, f"--region={region}"]))
    groups = release.parallel(calls, READ_SECONDS * 2 + 1)
    members, targets, stable = {}, {}, {}
    for region, pair in groups.items():
        if pair is None:
            if strict:
                raise ValueError("group inventory incomplete")
            targets[region], stable[region] = "", False
            continue
        group, rows = pair
        target = group.get("instanceTemplate")
        if not target or len(group.get("versions", [])) > 1:
            raise ValueError("ambiguous target")
        targets[region] = target
        stable[region] = group.get("status", {}).get("isStable") is True
        for row in rows:
            parts = row["instance"].split("/")
            vm, drain = instances[(parts[-3], parts[-1])]
            member = Member(vm, region, row["version"]["instanceTemplate"], row["currentAction"], drain)
            if member.key in members:
                raise ValueError("duplicate VM")
            members[member.key] = member
    # A gateway outside the known groups cannot become an unaccounted keeper.
    if len(members) != len(instances):
        if strict:
            raise ValueError("unmapped gateway")
        for vm, drain in instances.values():
            key = vm.zone + "/" + vm.instance_id
            if key not in members:
                region = vm.zone.rsplit("-", 1)[0]
                members[key] = Member(vm, region, "", "UNKNOWN", drain)
                stable[region], targets[region] = False, ""
    return Fleet(members, targets, stable)


def metadata(member, value):
    if value is None:
        args = ["remove-metadata", f"--keys={DRAIN}"]
    else:
        args = ["add-metadata", f"--metadata={DRAIN}={value}"]
    cloud(["instances", args[0], member.vm.name, f"--zone={member.vm.zone}", *args[1:]])


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def deletions(since):
    rows = cloud(["operations", "list", "--filter=operationType=delete AND "
                  + f"insertTime>={datetime.fromtimestamp(since, timezone.utc).isoformat()}",
                  "--limit=1025"])
    if not isinstance(rows, list) or len(rows) > 1024:
        raise ValueError("deletion history incomplete")
    first = {}
    for row in rows:
        if "/instances/" in row.get("targetLink", "") and "targetId" in row:
            identity, at = str(row["targetId"]), timestamp(row["insertTime"])
            first[identity] = min(first.get(identity, at), at)
    return first


def template_changes(since):
    rows = cloud(["operations", "list", "--filter=operationType=setInstanceTemplate AND "
                  + f"insertTime>={datetime.fromtimestamp(since, timezone.utc).isoformat()}", "--limit=1025"])
    if not isinstance(rows, list) or len(rows) > 1024:
        raise ValueError("template history incomplete")
    changes = {r: [] for r in REGIONS}
    for row in rows:
        target = row.get("targetLink", "")
        for region, group in REGIONS.items():
            if target.endswith(f"/regions/{region}/instanceGroupManagers/{group}"):
                changes[region].append(timestamp(row["insertTime"]))
    return {r: sorted(times) for r, times in changes.items()}


def cohort(fleet, regions, outgoing=None):
    # Forward actions use the pre-action template. Recoveries keep instances
    # already on their restored target, and replace only the other templates.
    return {k: m for k, m in fleet.members.items() if m.region in regions and
            (m.template == outgoing[m.region] if outgoing is not None
             else m.template != fleet.targets[m.region])}


def verdict(cohort_members, members, answers, replaced, drain_set):
    reasons, held, holders = [], set(), {}
    for key, member in cohort_members.items():
        answer = answers.get(key)
        if key not in drain_set:
            reasons.append({"instance": member.vm.name, "reason": "drain_not_set"})
        if not answer or answer.get("verification") != "ok":
            reasons.append({"instance": member.vm.name, "reason": "complete_valid_answer_missing"})
            continue
        if answer["draining"] != 1:
            reasons.append({"instance": member.vm.name, "reason": "drain_not_applied"})
        held.update(answer["epochs"])
    for epoch in sorted(held):
        holders[epoch] = sorted({key for key, answer in answers.items()
                                if answer and answer.get("verification") == "ok"
                                and key in members and key not in cohort_members
                                and members[key].region not in replaced
                                and members[key].action == "NONE" and epoch in answer["epochs"]})
        if len(holders[epoch]) < 2:
            reasons.append({"epoch": epoch, "reason": "spreading_or_missing", "holders": len(holders[epoch])})
    return not reasons, reasons, holders


class ProofReader:
    """One in-flight request per VM, including reads that outlive a round."""
    def __init__(self):
        self.keys = release.SharedKeys()
        self.locks = {}

    def collect(self, members, nonce, seconds):
        deadline = time.monotonic() + seconds
        lists = release.parallel({h: lambda h=h: release.list_attempt(h) for h in release.TRUST_HOSTS},
                                 min(20, seconds))
        if (not all(isinstance(v, release.VerifiedList) for v in lists.values())
                or len({v.raw for v in lists.values()}) != 1):
            return {}, None
        listing = next(iter(lists.values()))
        documents = release.parallel({k: lambda m=m: check.check_envelope(
            check._proof_response(check.fetch_sealing_key(m.vm.ip, release.HOST)),
            custody_list=listing.raw, custody_list_integrated_time=listing.integrated_time,
            keys=self.keys) for k, m in members.items() if m.vm.ip},
            max(0, deadline - time.monotonic()) / 2)
        verified = [d for d in documents.values() if d is not None]

        def read(key, member):
            lock = self.locks.setdefault(key, threading.Lock())
            if not lock.acquire(blocking=False):
                return None
            try:
                if time.monotonic() >= deadline or not member.vm.ip:
                    return None
                start = int(time.time())
                raw = check._proof_response(check.fetch_possession(member.vm.ip, release.HOST, nonce))
                end = int(time.time())
                result = check.check_possession(raw, nonce=nonce, documents=verified,
                    custody_list=listing.raw, custody_list_integrated_time=listing.integrated_time,
                    keys=self.keys, request_interval=(start, end))
                if (result["instance_id"], result["zone"]) != (member.vm.instance_id, member.vm.zone):
                    return None
                if time.monotonic() >= deadline:
                    return None
                # No card, token, public key or signature is persisted.
                return dict(verification="ok", draining=result["draining"], epochs=result["epochs"],
                            answer_sha256=hashlib.sha256(raw).hexdigest(), collected_at=time.time())
            except Exception:
                return None
            finally:
                lock.release()
        answers = release.parallel({k: lambda k=k, m=m: read(k, m) for k, m in members.items()},
                                   max(0, deadline - time.monotonic()))
        return answers, hashlib.sha256(listing.raw).hexdigest()


@dataclass
class Gate:
    number: int
    regions: tuple
    step: str
    started: float
    members: dict
    nonce: str = field(default_factory=lambda: secrets.token_hex(32))
    deadline: float = field(default_factory=lambda: time.monotonic() + GATE_SECONDS)
    drain_set: dict = field(default_factory=dict)
    drain_applied: dict = field(default_factory=dict)
    answers: dict = field(default_factory=dict)
    holders: dict = field(default_factory=dict)
    reasons: list = field(default_factory=list)
    proofs_collected: float | None = None
    first_deletion: float | None = None
    list_hash: str | None = None
    passed: bool = False
    void: bool = False
    finished: bool = False
    parent: str = ""
    reported_deletion: float | None = None
    expired_reported: bool = False
    deletion_observed_at: float | None = None
    spreading_since: dict = field(default_factory=dict)

    def record(self):
        reasons = [dict(r) for r in self.reasons]
        for reason in reasons:
            if reason.get("reason") == "spreading_or_missing":
                since = self.spreading_since.get(reason["epoch"], time.monotonic())
                reason["waited_seconds"] = round(max(0, min(self.deadline, time.monotonic()) - since), 3)
        return dict(gate=self.number, regions=list(self.regions), action=self.step,
                    parent_action=self.parent, action_finished=self.finished,
                    verdict="void" if self.void else ("pass" if self.passed else "fail"),
                    reasons=reasons, cohort=[dict(instance=m.vm.name, vm=k) for k, m in self.members.items()],
                    outside_holders=self.holders, started=self.started, drain_set=self.drain_set,
                    drain_applied=self.drain_applied, proofs_collected=self.proofs_collected,
                    first_deletion_seen=self.first_deletion, first_deletion_observed_at=self.deletion_observed_at,
                    answers=self.answers,
                    custody_list_sha256=self.list_hash, nonce_sha256=hashlib.sha256(self.nonce.encode()).hexdigest(),
                    waited_seconds=round(min(GATE_SECONDS, max(0, time.monotonic() - (self.deadline - GATE_SECONDS))), 3))


class Reporter:
    def __init__(self, evidence, summary):
        self.directory = evidence.directory if evidence else None
        self.summary = Path(summary) if summary else None
        self.writes = 0
        self.bytes = 0

    def save(self, record, name):
        raw = json.dumps(record, sort_keys=True)
        if len(raw.encode()) > MAX_BYTES or self.writes >= 256 or self.bytes + len(raw.encode()) > 16 * MAX_BYTES:
            release.emit("warning", missing="possession evidence within bound")
            return
        self.writes += 1
        self.bytes += len(raw.encode())
        release.emit("possession", **record)
        if self.directory:
            self.directory.mkdir(parents=True, exist_ok=True)
            if name == "possession-cleanup":
                name += f"-{self.writes:03d}"
            (self.directory / (name + ".json")).write_text(raw + "\n")
        if self.summary:
            with self.summary.open("a") as output:
                output.write("\n```json\n" + raw + "\n```\n")


class Observer:
    def __init__(self, run_id, reporter):
        self.owner = "release:" + run_id
        self.reporter = reporter
        self.previous = None
        self.original_targets = None
        self.original_members = {}
        self.gates = []
        self.seen = set()
        self.reader = ProofReader()

    def start(self, step, regions, fleet, started, recovery=False, parent=None):
        if len(self.gates) >= MAX_ACTIONS:
            release.emit("warning", missing="possession action within bound")
            return
        outgoing = None if recovery else (self.original_targets or fleet.targets)
        restored = (self.original_targets if step.startswith("Recover ") else fleet.targets)
        selection_fleet = Fleet(fleet.members, restored or fleet.targets, fleet.stable)
        selected = cohort(selection_fleet, regions, outgoing)
        gate = Gate(len(self.gates) + 1, regions, step, started, dict(selected))
        gate.parent = parent or step
        self.seen.add(gate.parent)
        self.gates.append(gate)
        if (self.previous is None or (not recovery or step.startswith("Recover "))
                and self.original_targets is not None
                and any(self.original_targets.get(r) is None for r in regions)):
            gate.void = True
            gate.reasons.append(dict(reason="pre_action_inventory_missing"))
        elif recovery:
            gate.members.update(cohort(Fleet(self.previous.members, selection_fleet.targets,
                                             self.previous.stable), regions))
        else:
            # Include disappeared members so a late observer cannot silently
            # shrink its cohort to the surviving VMs.
            gate.members.update(cohort(self.previous, regions, outgoing))
            gate.members.update(cohort(Fleet(self.original_members, outgoing, fleet.stable), regions, outgoing))
        if gate.void:
            self.reporter.save(gate.record(), f"possession-{gate.number:02d}")
            return
        # Persist the candidate names before the first metadata write, so the
        # final job can name them even if a later inventory read fails.
        self.reporter.save(gate.record(), f"possession-{gate.number:02d}")
        for key, member in selected.items():
            if time.monotonic() + READ_SECONDS >= gate.deadline:
                break
            if member.action in ("DELETING", "RECREATING", "ABANDONING"):
                gate.void = True
                gate.reasons.append(dict(instance=member.vm.name, reason="deletion_already_started"))
                continue
            try:
                metadata(member, self.owner)
                gate.drain_set[key] = time.time()
            except Exception:
                gate.reasons.append(dict(instance=member.vm.name, reason="drain_write_unconfirmed"))
        self.reporter.save(gate.record(), f"possession-{gate.number:02d}")

    def tick(self, job):
        inventory_started = time.time()
        fleet = inventory()
        steps = {s.get("name"): s for s in job.get("steps", [])}
        if self.original_targets is None:
            self.original_targets = dict(fleet.targets)
            self.original_members = dict(fleet.members)
            for name, step in steps.items():
                if name in ACTIONS and step.get("status") in ("in_progress", "completed"):
                    for region in ACTIONS[name]:
                        self.original_targets[region] = None
        active = {name for name, s in steps.items() if name in ACTIONS and s.get("status") == "in_progress"}
        central = steps.get(release.CENTRAL_STEP, {})
        stable_step = steps.get("Wait for us-central1 MIG to be stable", {})
        if (central.get("status") == "completed" and central.get("conclusion") == "success"
                and stable_step.get("status") != "completed" and job.get("status") != "completed"):
            # The template-setting command can finish while the updater still
            # owns the deletion; the subsequent stable wait closes that action.
            active.add(release.CENTRAL_STEP)
        # Read template transitions on every tick: secondary recoveries happen
        # inside their original Actions step, independently in each region.
        for name in active:
            regions = ACTIONS[name]
            if name not in self.seen:
                self.seen.add(name)
                self.start(name, regions, fleet, timestamp(steps[name]["started_at"]),
                           recovery=name.startswith("Recover "))
            elif self.previous and not name.startswith("Recover "):
                for region in regions:
                    if fleet.targets[region] != self.previous.targets[region]:
                        previous_gates = [g for g in self.gates if region in g.regions]
                        # The first transition away from the initial outgoing
                        # template is the forward action already being observed.
                        initial = previous_gates[0] if previous_gates else None
                        outgoing = {m.template for m in initial.members.values() if m.region == region} if initial else set()
                        if outgoing and self.previous.targets[region] not in outgoing:
                            for g in previous_gates:
                                g.void = True
                                g.reasons.append(dict(reason="replacement_superseded"))
                                self.reporter.save(g.record(), f"possession-{g.number:02d}")
                            self.start("recovery:" + region, (region,), fleet,
                                       timestamp(steps[name]["started_at"]), recovery=True, parent=name)
        for name, step in steps.items():
            if (name in ACTIONS and name not in self.seen and step.get("status") == "completed"
                    and step.get("conclusion") != "skipped" and len(self.gates) < MAX_ACTIONS):
                self.seen.add(name)
                regions = ACTIONS[name]
                selected = cohort(fleet, regions, self.original_targets)
                missed = Gate(len(self.gates) + 1, regions, name, timestamp(step["started_at"]), selected)
                missed.void = True
                missed.parent = name
                missed.reasons.append(dict(reason="action_not_observed_before_completion"))
                self.gates.append(missed)
        # A forward change and its restoration can both occur between reads.
        # Operation history makes that gap explicit; it cannot reconstruct the
        # complete lost cohort, so it never produces a passing recovery gate.
        for name in self.seen & ACTIONS.keys():
            if name.startswith("Recover ") or name not in steps:
                continue
            relevant = [g for g in self.gates if g.parent == name and not g.finished]
            if not relevant:
                continue
            try:
                changes = template_changes(timestamp(steps[name]["started_at"]))
                for region in ACTIONS[name]:
                    if (len(changes[region]) >= 2 and not any(g.step == "recovery:" + region for g in relevant)
                            and len(self.gates) < MAX_ACTIONS):
                        missed = Gate(len(self.gates) + 1, (region,), "recovery:" + region,
                                      changes[region][1], cohort(fleet, (region,)))
                        missed.parent, missed.void = name, True
                        missed.reasons.append(dict(reason="recovery_transition_not_observed"))
                        self.gates.append(missed)
                        for g in relevant:
                            g.void = True
                            g.reasons.append(dict(reason="replacement_history_gap"))
                            self.reporter.save(g.record(), f"possession-{g.number:02d}")
                        self.reporter.save(missed.record(), f"possession-{missed.number:02d}")
            except Exception:
                for g in relevant:
                    g.void = True
                    if not any(r["reason"] == "template_history_unavailable" for r in g.reasons):
                        g.reasons.append(dict(reason="template_history_unavailable"))
                        self.reporter.save(g.record(), f"possession-{g.number:02d}")
        replaced = {r for name in active for r in ACTIONS[name]}
        replaced.update(r for r, stable in fleet.stable.items() if not stable)
        replaced.update(m.region for m in fleet.members.values() if m.action != "NONE")
        for gate in self.gates:
            if gate.finished:
                continue
            previous_verdict = gate.void, gate.passed
            parent = gate.parent
            ended = job.get("status") == "completed" or (
                steps.get(parent, {}).get("status") == "completed" and parent not in active)
            try:
                deleted = deletions(gate.started)
                times = [deleted[m.vm.instance_id] for m in gate.members.values() if m.vm.instance_id in deleted]
                if times:
                    gate.first_deletion = min(times)
                    gate.deletion_observed_at = gate.deletion_observed_at or time.time()
                if any(k not in fleet.members and m.vm.instance_id not in deleted
                       for k, m in gate.members.items()):
                    gate.void = True
                    if not any(r["reason"] == "deletion_time_unavailable" for r in gate.reasons):
                        gate.reasons.append(dict(reason="deletion_time_unavailable"))
            except Exception:
                gate.void = True
                if not any(r["reason"] == "deletion_history_unavailable" for r in gate.reasons):
                    gate.reasons.append(dict(reason="deletion_history_unavailable"))
            if any(k in fleet.members and fleet.members[k].drain != self.owner
                   and at < inventory_started for k, at in gate.drain_set.items()):
                gate.void = True
                if not any(r["reason"] == "drain_no_longer_set" for r in gate.reasons):
                    gate.reasons.append(dict(reason="drain_no_longer_set"))
            collected = False
            if gate.passed and any(k in fleet.members and fleet.members[k].region in replaced
                                   for holders in gate.holders.values() for k in holders):
                gate.passed = False
            if not gate.passed and not gate.void and not ended and time.monotonic() < gate.deadline:
                answers, list_hash = self.reader.collect(fleet.members, gate.nonce,
                                                        min(ROUND_SECONDS, gate.deadline - time.monotonic()))
                collected = True
                gate.answers = answers
                gate.list_hash = list_hash
                for key in gate.members:
                    if answers.get(key) and answers[key]["draining"] == 1:
                        gate.drain_applied.setdefault(key, answers[key]["collected_at"])
                passed, reasons, holders = verdict(gate.members, fleet.members, answers, replaced, gate.drain_set)
                if list_hash is None:
                    passed = False
                    reasons.append(dict(reason="verified_custody_list_missing"))
                gate.reasons = [r for r in gate.reasons if r["reason"] not in
                                ("complete_valid_answer_missing", "drain_not_applied", "spreading_or_missing",
                                 "drain_not_set", "verified_custody_list_missing")]
                gate.reasons.extend(reasons)
                for reason in reasons:
                    if reason["reason"] == "spreading_or_missing":
                        gate.spreading_since.setdefault(reason["epoch"], time.monotonic())
                gate.holders = holders
                gate.proofs_collected = time.time()
                gate.passed = passed
            if gate.first_deletion is not None and (gate.proofs_collected is None
                    or not gate.passed or gate.first_deletion <= gate.proofs_collected):
                gate.void = True
                if not any(r["reason"] == "gate_late" for r in gate.reasons):
                    gate.reasons.append(dict(reason="gate_late"))
            if ended:
                if any(k in fleet.members for k in gate.members):
                    gate.void = True
                    gate.reasons.append(dict(reason="action_ended_with_survivors"))
                gate.finished = True
            expired = time.monotonic() >= gate.deadline and not gate.expired_reported
            if expired:
                gate.expired_reported = True
                if not gate.passed:
                    gate.reasons.append(dict(reason="proof_deadline", waited_seconds=GATE_SECONDS))
            if (ended or collected or expired or previous_verdict != (gate.void, gate.passed)
                    or gate.first_deletion != gate.reported_deletion):
                self.reporter.save(gate.record(), f"possession-{gate.number:02d}")
                gate.reported_deletion = gate.first_deletion
            if ended:
                cleanup(self.owner, self.reporter, fleet=fleet, regions=gate.regions)
        self.previous = fleet


def known_cohort_names(directory):
    names = set()
    if directory:
        for number in range(1, MAX_ACTIONS + 1):
            path = Path(directory) / f"possession-{number:02d}.json"
            if not path.is_file():
                continue
            with path.open("rb") as source:
                raw = source.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                continue
            for row in json.loads(raw).get("cohort", [])[:MAX_INSTANCES]:
                name = row.get("instance", "")
                if re.fullmatch(r"quill-enclave-mig-[a-z0-9-]{1,63}", name):
                    names.add(name)
    return sorted(names)


def final_audit(job, directory, reporter):
    """Name missed actions and void provisional results after the observer ends."""
    deadline = time.monotonic() + AUDIT_SECONDS
    records = []
    for number in range(1, MAX_ACTIONS + 1):
        path = Path(directory) / f"possession-{number:02d}.json"
        try:
            with path.open("rb") as source:
                raw = source.read(MAX_BYTES + 1)
            if len(raw) <= MAX_BYTES:
                record = json.loads(raw)
                if isinstance(record, dict):
                    records.append(record)
        except (OSError, ValueError):
            continue
    actions = {r.get("action") for r in records}
    number = 0

    def absent(action, regions, started, reason, previous=None):
        nonlocal number
        number += 1
        record = Gate(number, regions, action, started, {}).record()
        if previous:
            record.update({key: previous[key] for key in record if key in previous})
        record.update(verdict="void", reasons=[*record["reasons"], dict(reason=reason)], cohort_complete=False,
                      action_finished=True)
        reporter.save(record, f"possession-audit-{number:02d}")

    for record in records:
        if not record.get("action_finished"):
            action = record.get("action")
            regions = ACTIONS.get(record.get("parent_action"), ())
            if regions and (action in ACTIONS or action in {"recovery:" + r for r in REGIONS}):
                absent(action, regions, record["started"], "final_action_result_not_observed", record)
    for step in job.get("steps", []):
        name = step.get("name")
        if name not in ACTIONS or step.get("status") != "completed" or step.get("conclusion") == "skipped":
            continue
        started, regions = timestamp(step["started_at"]), ACTIONS[name]
        if name not in actions:
            absent(name, regions, started, "action_outside_observation_window")
        if name.startswith("Recover "):
            continue
        try:
            if time.monotonic() + READ_SECONDS > deadline:
                raise TimeoutError
            changes = template_changes(started)
            for region in regions:
                action = "recovery:" + region
                if len(changes[region]) >= 2 and action not in actions:
                    absent(action, (region,), changes[region][1], "recovery_outside_observation_window")
        except Exception:
            absent(name, regions, started, "final_template_history_unavailable")


def cleanup(owner, reporter, *, fleet=None, regions=tuple(REGIONS), prior=None):
    """Only a quiescent MIG whose target keeps this VM permits clearing it."""
    deadline = time.monotonic() + CLEANUP_SECONDS
    try:
        fleet = fleet or inventory(strict=False)
        remaining = [m for m in fleet.members.values() if m.drain == owner and m.region in regions]
        uncleared, cleared = [], []
        for member in remaining:
            if (time.monotonic() + READ_SECONDS > deadline or not fleet.stable[member.region]
                    or member.action != "NONE" or member.template != fleet.targets[member.region]):
                uncleared.append(member.vm.name)
                continue
            try:
                metadata(member, None)
                cleared.append(member.vm.name)
            except Exception:
                uncleared.append(member.vm.name)
        reporter.save(dict(cleanup="complete" if not uncleared else "incomplete",
                           gate_results="void_for_surviving_cohorts",
                           surviving_instances=[m.vm.name for m in remaining],
                           cleared=cleared, uncleared=uncleared), "possession-cleanup")
        for name in uncleared:
            release.emit("warning", instance=name, missing="sealing drain cleared after replacement quiescence")
    except Exception:
        try:
            names = known_cohort_names(prior or reporter.directory)
        except Exception:
            names = []
        reporter.save(dict(cleanup="inventory_unavailable", cleared=[], uncleared=names,
                           gate_results="void_without_final_inventory"), "possession-cleanup")
        for name in names:
            release.emit("warning", instance=name, missing="sealing drain clearance or deletion confirmed")
        release.emit("warning", missing="sealing drain cleanup inventory")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3 or sys.argv[1] != "prepare-runtime":
            raise ValueError("runtime arguments")
        prepare_runtime(sys.argv[2])
    except BaseException:
        release.emit("warning", missing="proof verification runtime")
        sys.exit(1)
