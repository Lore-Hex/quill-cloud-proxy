#!/usr/bin/env python3
"""Reporting-only possession gates, driven by the independent release observer."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time

try:
    from tools import gcp_enclave_inventory as inventories
    from tools import release_custody as release
except ModuleNotFoundError:
    import gcp_enclave_inventory as inventories
    import release_custody as release

check = release.check
# Read in one place, Observer.status(). Piece 3 requires a synchronous
# replacement interlock before it may be True: a rollout step that runs the
# gate before replacing instances (tools/test_release_possession.py fails
# while it is True without one).
POSSESSION_BLOCKING = False
DRAIN = "tr-sealing-drain"
GATE_SECONDS = 240
READ_SECONDS = 20
# How long a read waits for gcloud to be reaped once it is signalled. Signal
# 9 cannot be caught, so a process that is not gone by then is one the
# system does not end, and the read fails rather than waits for it.
REAP_SECONDS = 2
ROUND_SECONDS = 30
DRAIN_WORKERS = 4
CLEANUP_SECONDS = 100
MAX_INSTANCES = 256
MAX_ACTIONS = 12
MAX_BYTES = 4 * 1024 * 1024
RUNTIME_SECONDS = 180
# The final audit has up to two attempts after the rollout read.
AUDIT_SECONDS = 30
RELEASE_VALUE = re.compile(r"release:[0-9]+")
# The metadata key under which the launcher of a confidential VM is told
# which workload image to start: every gateway has it, and so has any other
# machine that could run a gateway's image.
IMAGE_KEY = "tee-image-reference"
# A reference that ends in the digest of what it starts is judged by that
# digest alone. The image a launcher starts from such a reference is the one
# with that digest, and a name before it that is not well formed can only make
# the launcher start nothing: so a malformed name with a digest the list does
# not name makes no holder, and one with a listed digest refuses as any other.
# Only one '@' and the reference alphabet are kept of the grammar, and the
# part before '@' is sized by the grammar's own limits: a repository name of
# at most 255 characters and a tag of at most 128, so at most 384 with the
# ':'. A reference outside this form, such as one whose registry is written
# as a bracketed address or whose name before '@' is longer, is not read as
# pinned: it cannot be told, and counts as one the list names, which is the
# careful side. This pattern and the next are matched against the whole of a
# reference.
PINNED_REFERENCE = re.compile(r"[A-Za-z0-9._/:-]{0,384}@(sha256:[0-9a-f]{64})")
# A release's own tag, as the release workflow forms it. That workflow never
# moves one to another image, and it resolves the tags of the running
# templates in the same registry when it makes a release's list. No other
# reference without a digest is resolved.
RELEASE_REFERENCE = re.compile(
    r"us-central1-docker\.pkg\.dev/" + re.escape(release.PROJECT)
    + r"/quill/enclave-multi:gcp-release-[0-9a-f]{7,40}")
# What gcloud is told for the reads about machines outside the inventory: a
# listing that cannot reach a zone fails instead of leaving that zone out,
# gcloud keeps no file of what it read, and it sends no usage report. gcloud
# starts that report as a process of its own session, which the end of a read
# would not reach: a read ends its own process group, and no process that has
# left that group, in the same session or in another.
OBSERVER_SETTINGS = {
    "CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR": "false",
    "CLOUDSDK_CORE_DISABLE_FILE_LOGGING": "true",
    "CLOUDSDK_CORE_DISABLE_USAGE_REPORTING": "true",
}


def read_groups(path, source):
    with open(path, "rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("gateway inventory bound")
    return inventories.parse_migs(raw.decode("utf-8"), source)


def serving_groups(path=inventories.MAIN_INVENTORY, pending=inventories.PENDING_INVENTORY):
    """Each region's group: those of the main inventory, which the release
    rolls, and those of the pending one, whose group a first rollout creates."""
    main, new = read_groups(path, "main"), read_groups(pending, "pending")
    inventories.validate_inventories(main, new)
    return {mig.region: mig.name for mig in (*main, *new)}


# Read from the inventories, so that a region added there is inventoried
# here too, instead of leaving gateways no group accounts for, which stops
# every observation of the release.
REGIONS = serving_groups()
# A pending region's group may not exist yet. Until it does, the region has
# no members and nothing to replace: its first rollout has an empty cohort.
PENDING_REGIONS = frozenset(mig.region for mig in read_groups(inventories.PENDING_INVENTORY, "pending"))
PRIMARY_RECOVERY = "Recover us-central1 after any failed rollout step"
ACTIONS = {release.CENTRAL_STEP: ("us-central1",),
           release.ROLLOUT_STEPS[1]: ("europe-west4", "us-east4"),
           release.ROLLOUT_STEPS[2]: ("us-west1",),
           PRIMARY_RECOVERY: ("us-central1",)}
# Recoveries that run as steps of their own. Each is observed as its own
# action, so a template change it makes is never an unobserved recovery
# inside the forward action before it.
RECOVERY_STEPS = {PRIMARY_RECOVERY: ("us-central1",)}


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


def cloud(args, *, timeout=READ_SECONDS):
    """Finite command lifetime and bounded reads; stderr never enters evidence."""
    with tempfile.TemporaryFile() as output:
        subprocess.run(["gcloud", "compute", *args, f"--project={release.PROJECT}",
                        "--format=json", "--quiet"], stdout=output, stderr=subprocess.DEVNULL,
                       timeout=min(timeout, READ_SECONDS), check=True)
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
    # Managed instances whose VM does not exist yet, by region.
    without_vm: dict[str, list] = field(default_factory=dict)


_COMPUTE_PREFIXES = (
    "https://www.googleapis.com/compute/v1/",
    "https://compute.googleapis.com/compute/v1/",
    "",
)
_RFC3339 = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
_OP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_INVALID_DRAIN = object()
_CARRY_UNMAPPED: ContextVar[bool] = ContextVar("carry_unmapped", default=False)


class _UnmappedGateway(Exception):
    """Private mismatch payload carried only from strict inventory() to Observer.tick."""
    def __init__(self, fleet, unmapped):
        super().__init__("unmapped gateway")
        self.fleet = fleet
        self.unmapped = unmapped


def read_group(region, group):
    """A group's description and instances, at most two reads. A pending
    region's group that a listing shows absent is no group yet, (None, []);
    any other failure raises."""
    try:
        described = cloud(["instance-groups", "managed", "describe", group, f"--region={region}"])
    except Exception:
        if region not in PENDING_REGIONS:
            raise
        listed = cloud(["instance-groups", "managed", "list", f"--regions={region}",
                        f"--filter=name={group}", "--limit=2"])
        if not isinstance(listed, list) or any(row.get("name") == group for row in listed):
            raise
        return None, []
    return described, cloud(["instance-groups", "managed", "list-instances", group, f"--region={region}"])


def inventory(*, strict=True):
    """The gateway VMs and their groups.

    A managed instance whose VM does not exist yet (being created, or held by
    a capacity shortage) has nothing to drain, prove or delete: it is recorded
    and its region counts as unstable. Without `strict`, a problem in one
    region marks that region unstable and never stops the others.
    """
    rows = cloud(["instances", "list", "--filter=name~^quill-enclave-mig-", "--limit=257"])
    if not isinstance(rows, list) or len(rows) > MAX_INSTANCES:
        raise ValueError("inventory bound")
    instances = {}
    bad_drain = set()
    for row in rows:
        name, zone, identity = row["name"], row["zone"].rsplit("/", 1)[-1], str(row["id"])
        if (not re.fullmatch(r"quill-enclave-mig-[a-z0-9-]{1,63}", name)
                or not re.fullmatch(r"[a-z]+-[a-z]+[0-9]-[a-z]", zone) or not identity.isdecimal()):
            raise ValueError("inventory identity")
        ips = [str(release.ipaddress.ip_address(c["natIP"])) for n in row.get("networkInterfaces", [])
               for c in n.get("accessConfigs", []) if c.get("natIP")]
        items = row.get("metadata", {}).get("items", [])
        attrs = {v["key"]: v.get("value", "") for v in items}
        drain_values = [v.get("value", "") for v in items if v.get("key") == DRAIN]
        if len(drain_values) > 1 or (drain_values and type(drain_values[0]) is not str):
            bad_drain.add((zone, name))
        if (zone, name) in instances:
            raise ValueError("duplicate VM")
        instances[(zone, name)] = (release.Instance(name, ips[0] if ips else None, identity, zone), attrs.get(DRAIN))
    calls = {region: lambda region=region, group=group: read_group(region, group)
             for region, group in REGIONS.items()}
    groups = release.parallel(calls, READ_SECONDS * 2 + 1)
    members, targets, stable, without_vm = {}, {}, {}, {}
    for region, pair in groups.items():
        try:
            if pair is None:
                raise ValueError("group inventory incomplete")
            group, rows = pair
            if group is None:
                # A pending region before its first rollout creates the group.
                target, settled = "", True
            else:
                target = group.get("instanceTemplate")
                if not target or len(group.get("versions", [])) > 1:
                    raise ValueError("ambiguous target")
                settled = group.get("status", {}).get("isStable") is True
            if not isinstance(rows, list) or len(rows) > MAX_INSTANCES:
                raise ValueError("group inventory bound")
            found, missing = {}, []
            for row in rows:
                parts = row["instance"].split("/")
                if not re.fullmatch(r"quill-enclave-mig-[a-z0-9-]{1,63}", parts[-1]):
                    raise ValueError("inventory identity")
                if (parts[-3], parts[-1]) not in instances:
                    missing.append(parts[-1])
                    continue
                vm, drain = instances[(parts[-3], parts[-1])]
                action = row["currentAction"]
                version = row.get("version")
                template = version.get("instanceTemplate") if isinstance(version, dict) else None
                if action == "DELETING":
                    # A group may stop reporting the version before the VM
                    # disappears. Keep its identity and drain through deletion.
                    # An empty template never identifies a keeper.
                    settled = False
                    template = template if isinstance(template, str) else ""
                elif not isinstance(template, str) or not template:
                    raise ValueError("missing instance template")
                member = Member(vm, region, template, action, drain)
                if member.key in members or member.key in found:
                    raise ValueError("duplicate VM")
                found[member.key] = member
        except Exception:
            if strict:
                raise
            targets[region], stable[region] = "", False
            continue
        members.update(found)
        targets[region] = target
        stable[region] = settled and not missing
        if missing:
            without_vm[region] = sorted(missing)
    # A gateway outside the known groups cannot become an unaccounted keeper.
    if len(members) != len(instances):
        if strict:
            if _CARRY_UNMAPPED.get():
                mapped = {(m.vm.zone, m.vm.name) for m in members.values()}
                unmapped = tuple(
                    (vm, _INVALID_DRAIN if pair in bad_drain else drain)
                    for pair, (vm, drain) in instances.items() if pair not in mapped
                )
                raise _UnmappedGateway(Fleet(members, targets, stable, without_vm), unmapped)
            raise ValueError("unmapped gateway")
        for vm, drain in instances.values():
            key = vm.zone + "/" + vm.instance_id
            if key not in members:
                region = vm.zone.rsplit("-", 1)[0]
                members[key] = Member(vm, region, "", "UNKNOWN", drain)
                stable[region], targets[region] = False, ""
    return Fleet(members, targets, stable, without_vm)


def _observe(args, deadline, parse=None):
    """One gcloud read. Starting, reading and validating the answer share
    the earlier of the caller's deadline and this read's own limit."""
    deadline = min(deadline, time.monotonic() + READ_SECONDS)
    raw = read_observer_group(["gcloud", *args, f"--project={release.PROJECT}", "--quiet"], deadline)
    answer = parse(raw) if parse is not None else raw
    if not time.monotonic() <= deadline:
        raise subprocess.TimeoutExpired("gcloud", 0)
    return answer


def read_observer_group(command, deadline):
    """One process group under OBSERVER_SETTINGS, over by ``deadline`` (a
    ``time.monotonic()`` value). Stderr never enters the answer.

    What is left is reckoned right before the command starts and again before it
    is waited for, so that the time it takes to start counts too: with
    nothing left, nothing is started, or what was started is ended. The
    start itself is one call that nothing cuts short: a start that takes
    longer than what is left ends the read as soon as it returns. The child
    reads nothing on stdin and leads a process group of its own. Once it
    has exited, whatever its status, or its time is over, or anything is
    raised while it runs, the group is signalled and its leader reaped
    (``_end_group``). An unconfirmed cleanup fails the read. A process that has left
    the group, in the same session or in another, is not ended here: what is
    left of it is the runner's to clear at the end of the job. An answer that
    is whole only after ``deadline`` is refused as one that came too late.
    """
    with tempfile.TemporaryFile() as output:
        if not deadline - time.monotonic() > 0:
            raise subprocess.TimeoutExpired(command[0], 0)
        child = subprocess.Popen(command,
                                 stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                                 env={**os.environ, **OBSERVER_SETTINGS}, start_new_session=True)
        try:
            _await_exit(child.pid, deadline)
        finally:
            ended = _end_group(child)
        if not ended:
            raise OSError("process group cleanup unconfirmed")
        output.seek(0)
        raw = output.read(MAX_BYTES + 1)
    if not time.monotonic() <= deadline:
        raise subprocess.TimeoutExpired(command[0], 0)
    if child.returncode != 0:
        raise subprocess.CalledProcessError(child.returncode, command[0])
    if len(raw) > MAX_BYTES:
        raise ValueError("cloud response bound")
    return raw


def _await_exit(pid, deadline):
    """Return once the child ``pid`` has exited, leaving it unreaped, or
    raise TimeoutExpired once ``deadline`` has passed. What is left is
    reckoned before the child is first asked, and before every pause."""
    pause = 0.001
    while True:
        left = deadline - time.monotonic()
        if not left > 0:
            raise subprocess.TimeoutExpired("gcloud", 0)
        if os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
            return
        time.sleep(min(pause, left))
        pause = min(pause * 2, 0.05)


def _end_group(child):
    """Signal the group, retrying once while its leader is still unreaped.

    Signalling the leader alone may stop a stalled command but says nothing
    about helpers. Never deliver a signal once the number can be reused.
    Unconfirmed survivors are left to the runner's cleanup.
    """
    for attempt in range(2):
        try:
            os.killpg(child.pid, signal.SIGKILL)
            break
        except ProcessLookupError:
            break
        except OSError:
            if attempt == 0:
                try:
                    os.kill(child.pid, signal.SIGKILL)
                except OSError:
                    pass
    else:
        # Some systems deny the group signal when only the exited leader
        # remains. After reaping, signal 0 only queries existence. A reused
        # number can only make us refuse the read.
        child.wait(timeout=REAP_SECONDS)
        try:
            os.killpg(child.pid, 0)
        except ProcessLookupError:
            return True
        except OSError:
            return False
        return False
    child.wait(timeout=REAP_SECONDS)
    return True


def workload_machines(deadline=math.inf):
    """Every VM of the project that is told a workload image, as
    {zone/id: image reference}: one read, over by ``deadline`` (see
    ``_observe``) and bounded as the inventory's is.

    The listing is flattened to one row for each metadata item, filtered to
    the one key, and printed as the zone, the number and that one item, so
    that nothing else of any machine leaves gcloud. The filter is a pattern
    anchored at both ends, because gcloud's '=' matches a key in another
    case too; a row of any other key still fails the whole listing. It is
    whole or it fails (OBSERVER_SETTINGS). A caller checks besides that it
    shows every machine of the inventory. A listing that is read, parsed
    and checked only after ``deadline`` is refused as one that came too
    late.
    """
    return _observe([
        "compute", "instances", "list", "--flatten=metadata.items[]",
        f"--filter=metadata.items.key~^{IMAGE_KEY}$",
        "--format=json(zone,id,metadata.items.key,metadata.items.value)",
        f"--limit={MAX_INSTANCES + 1}"], deadline, _parse_machines)


def _parse_machines(raw):
    rows = json.loads(raw or b"null")
    if not isinstance(rows, list) or len(rows) > MAX_INSTANCES:
        raise ValueError("inventory bound")
    machines = {}
    for row in rows:
        zone, identity = row["zone"].rsplit("/", 1)[-1], str(row["id"])
        item = row["metadata"]["items"]
        if (not re.fullmatch(r"[a-z]+-[a-z]+[0-9]+-[a-z]", zone)
                or not re.fullmatch(r"[1-9][0-9]{0,19}", identity) or int(identity) >= 2 ** 64
                or not isinstance(item, dict) or item.get("key") != IMAGE_KEY
                or type(item.get("value")) is not str):
            raise ValueError("inventory identity")
        key = zone + "/" + identity
        if key in machines:
            raise ValueError("duplicate VM")
        machines[key] = item["value"]
    return machines


def pinned_digest(reference):
    """The digest that an image reference carries, or None."""
    found = PINNED_REFERENCE.fullmatch(reference) if type(reference) is str else None
    return found.group(1) if found else None


def image_digest(reference, deadline=math.inf):
    """The digest that a release's tag names in the registry, read by
    ``deadline`` (see ``_observe``). None when the reference is not a
    release's tag, and when the registry does not say, for whatever
    reason: an answer that is read and parsed only after ``deadline`` is
    one it did not say in time."""
    if type(reference) is not str or not RELEASE_REFERENCE.fullmatch(reference):
        return None
    try:
        return _observe(["artifacts", "docker", "images", "describe", reference,
                         "--format=value(image_summary.digest)"], deadline, _parse_digest)
    except Exception:
        return None


def _parse_digest(raw):
    digest = raw.decode("ascii")
    digest = digest[:-1] if digest.endswith("\n") else digest
    return digest if release.DIGEST.fullmatch(digest) else None


def current_drain(member):
    """The VM's drain value now, read just before a write so that a value set
    since the inventory read is seen. Raises if the read fails, or if the name
    now belongs to another VM."""
    row = cloud(["instances", "describe", member.vm.name, f"--zone={member.vm.zone}"])
    if not isinstance(row, dict) or str(row.get("id")) != member.vm.instance_id:
        raise ValueError("instance identity")
    items = row.get("metadata", {}).get("items", [])
    if not isinstance(items, list):
        raise ValueError("instance metadata")
    values = [item.get("value", "") for item in items if item.get("key") == DRAIN]
    if len(values) > 1 or (values and not isinstance(values[0], str)):
        raise ValueError("ambiguous drain")
    return values[0] if values else None


def metadata(member, value):
    if value is None:
        args = ["remove-metadata", f"--keys={DRAIN}"]
    else:
        args = ["add-metadata", f"--metadata={DRAIN}={value}"]
    cloud(["instances", args[0], member.vm.name, f"--zone={member.vm.zone}", *args[1:]])


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def history_filter(kind, since):
    # The gateway's own name prefix scopes the read at the server, with the
    # zones or regions the caller names; the row bound still applies.
    return (f"--filter=operationType={kind} AND targetLink~quill-enclave-mig- AND "
            f"insertTime>={datetime.fromtimestamp(since, timezone.utc).isoformat()}")


def _reliable_timestamp(value):
    if type(value) is not str or not _RFC3339.fullmatch(value):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    at = parsed.timestamp()
    return at if math.isfinite(at) else None


def _target_instance_name(link):
    if type(link) is not str or "/instances/" not in link:
        return None
    tail = link.split("/instances/", 1)[1]
    return tail.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]


def _deletion_rows(since, zones=None):
    scope = [f"--zones={','.join(sorted(zones))}"] if zones else []
    rows = cloud(["operations", "list", *scope, history_filter("delete", since), "--limit=1025"])
    if not isinstance(rows, list) or len(rows) > 1024:
        raise ValueError("deletion history incomplete")
    return rows


def _deletion_times(rows):
    first = {}
    for row in rows:
        if "/instances/" in row.get("targetLink", "") and "targetId" in row:
            identity, at = str(row["targetId"]), timestamp(row["insertTime"])
            first[identity] = min(first.get(identity, at), at)
    return first


def deletions(since, zones=None):
    return _deletion_times(_deletion_rows(since, zones))


def _verified_deletion_time(rows, vm, since, read_done):
    """Verify a unique, successful terminal VM deletion operation matching
    exact project, zone, path, targetId, operation name/selfLink, type and
    finite chronology completed by post-read wall time."""
    if not (math.isfinite(since) and math.isfinite(read_done) and since <= read_done):
        return None
    relevant = [row for row in rows
                if (row.get("targetId") is not None and str(row.get("targetId")) == vm.instance_id)
                or _target_instance_name(row.get("targetLink")) == vm.name]
    if len(relevant) != 1:
        return None
    row = relevant[0]
    if row.get("operationType") != "delete":
        return None
    target_id = row.get("targetId")
    if type(target_id) is not str or not target_id.isdecimal() or target_id != vm.instance_id:
        return None
    if "id" in row and (type(row["id"]) is not str or not row["id"].isdecimal()):
        return None
    op_name = row.get("name")
    if type(op_name) is not str or not _OP_NAME.fullmatch(op_name):
        return None
    project = release.PROJECT
    expected_target = f"projects/{project}/zones/{vm.zone}/instances/{vm.name}"
    expected_zone = f"projects/{project}/zones/{vm.zone}"
    expected_self = f"projects/{project}/zones/{vm.zone}/operations/{op_name}"
    if row.get("targetLink") not in {prefix + expected_target for prefix in _COMPUTE_PREFIXES}:
        return None
    if row.get("zone") not in {prefix + expected_zone for prefix in _COMPUTE_PREFIXES}:
        return None
    if row.get("selfLink") not in {prefix + expected_self for prefix in _COMPUTE_PREFIXES}:
        return None
    if "region" in row and row["region"] is not None:
        return None
    if "kind" in row and row["kind"] is not None and row["kind"] != "compute#operation":
        return None
    if row.get("status") != "DONE":
        return None
    if row.get("error") is not None:
        return None
    code = row.get("httpErrorStatusCode")
    if code is not None and (type(code) is not int or code != 0):
        return None
    message = row.get("httpErrorMessage")
    if message is not None and message != "":
        return None
    if "progress" in row and (type(row["progress"]) is not int or row["progress"] != 100):
        return None
    inserted_at = _reliable_timestamp(row.get("insertTime"))
    ended_at = _reliable_timestamp(row.get("endTime"))
    if (inserted_at is None or ended_at is None
            or inserted_at < since or ended_at < inserted_at or ended_at > read_done):
        return None
    if "startTime" in row:
        started_at = _reliable_timestamp(row["startTime"])
        if started_at is None or started_at < inserted_at or started_at > ended_at:
            return None
    return inserted_at


def _active_actions(steps, job):
    active = {name for name, s in steps.items() if name in ACTIONS and s.get("status") == "in_progress"}
    central = steps.get(release.CENTRAL_STEP, {})
    stable_step = steps.get("Wait for us-central1 MIG to be stable", {})
    if (central.get("status") == "completed" and central.get("conclusion") == "success"
            and stable_step.get("status") != "completed" and job.get("status") != "completed"):
        # The template-setting command can finish while the updater still
        # owns the deletion; the subsequent stable wait closes that action.
        active.add(release.CENTRAL_STEP)
    return active


def template_changes(since, *, timeout=READ_SECONDS):
    rows = cloud(["operations", "list", "--regions=" + ",".join(REGIONS),
                  history_filter("setInstanceTemplate", since), "--limit=1025"], timeout=timeout)
    if not isinstance(rows, list) or len(rows) > 1024:
        raise ValueError("template history incomplete")
    changes = {r: [] for r in REGIONS}
    for row in rows:
        target = row.get("targetLink", "")
        for region, group in REGIONS.items():
            if target.endswith(f"/regions/{region}/instanceGroupManagers/{group}"):
                changes[region].append(timestamp(row["insertTime"]))
    return {r: sorted(times) for r, times in changes.items()}


def recovered_by_step(region, at, steps):
    """A template change at or after the start of a recovery that runs as its
    own step belongs to that step: observed as an action of its own, or named
    as missed by the final audit."""
    for name, regions in RECOVERY_STEPS.items():
        step = steps.get(name) or {}
        if (region in regions and step.get("status") in ("in_progress", "completed")
                and step.get("conclusion") != "skipped" and step.get("started_at")
                and timestamp(step["started_at"]) <= at):
            return True
    return False


def cohort(fleet, regions, keep):
    """The VMs an action replaces: those of its regions not on the template
    it keeps. A forward action keeps only its incoming template (None until
    the target changes, when no VM is on it yet), so VMs an unfinished earlier
    update left on a third template are drained and checked too. A recovery
    keeps its restored target. A VM already being deleted is never
    considered safe to keep, even on that target."""
    return {k: m for k, m in fleet.members.items()
            if m.region in regions and (m.action == "DELETING" or m.template != keep.get(m.region))}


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


def _verified_boot_id(raw):
    """Extract card.boot_id strictly from bytes already authenticated by check_possession."""
    if type(raw) is not bytes:
        raise ValueError("invalid proof bytes")
    obj = check._loads_strict_object(
        raw, max_bytes=check.MAX_PROOF_BYTES, too_large_reason="proof_too_large"
    )
    card = check._proof_shape(obj.get("card"), {"boot_id", "sign_pub", "kem_pub", "token"})
    boot_id = card["boot_id"]
    check._proof_hex(boot_id, check._HEX32_RE)
    return boot_id


class EpochConflict(RuntimeError):
    """Two verified documents of one round describe one epoch differently."""


class ProofReader:
    """One in-flight request per VM, including reads that outlive a round."""
    def __init__(self):
        self.keys = release.SharedKeys()
        self.locks = {}

    def collect(self, members, nonce, seconds, *, include_boot_id=False, custody=False):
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
        known_expiries = {}
        if custody:
            # Two verified documents that give one epoch two possession keys
            # or two ends of its open window are a finding about the fleet,
            # not a read that failed. The verifier refuses every answer of
            # such a round, one by one, and a round without answers looks
            # like one that may be tried again. So it is said here, once and
            # outside the handler of a single answer, by the verifier's own
            # comparison.
            described = {}
            for doc_result in verified:
                doc = doc_result.document
                for entry in (*doc.epochs, *doc.pending, *doc.open_only):
                    value = (entry.possession_key.public_key, entry.open_not_after)
                    if described.setdefault(entry.epoch_id, value) != value:
                        raise EpochConflict("verified documents disagree about an epoch")
                    known_expiries[entry.epoch_id] = entry.open_not_after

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
                if custody:
                    expiries = {}
                    for epoch_id in result["epochs"]:
                        if epoch_id not in known_expiries:
                            return None
                        expiries[epoch_id] = known_expiries[epoch_id]
                    own = documents.get(key)
                    names_list = (
                        own is not None
                        and (own.claims.instance_id, own.claims.zone)
                        == (member.vm.instance_id, member.vm.zone)
                        and own.document.custody_list.issued_at == listing.parsed.issued_at
                        and hmac.compare_digest(own.document.custody_list.sha256, listing.parsed.sha256)
                    )
                boot_id = _verified_boot_id(raw) if include_boot_id else None
                if time.monotonic() >= deadline:
                    return None
                # No card, token, public key or signature is persisted.
                answer = dict(verification="ok", draining=result["draining"], epochs=result["epochs"],
                              image_digest=result["image_digest"],
                              answer_sha256=hashlib.sha256(raw).hexdigest(), collected_at=time.time())
                if include_boot_id:
                    answer["boot_id"] = boot_id
                if custody:
                    answer["names_list"] = names_list
                    answer["open_not_after"] = expiries
                return answer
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
    # Values no release wrote, found on cohort VMs and kept as found. Only
    # the VMs are evidence, never the values.
    drain_kept: dict = field(default_factory=dict)
    drain_applied: dict = field(default_factory=dict)
    answers: dict = field(default_factory=dict)
    holders: dict = field(default_factory=dict)
    reasons: list = field(default_factory=list)
    proofs_collected: float | None = None
    first_deletion: float | None = None
    # When the last deletion-history read that succeeded for this gate began.
    history_read: float | None = None
    # When the last template-history read that succeeded for this gate began.
    template_read: float | None = None
    list_hash: str | None = None
    passed: bool = False
    # When the deadline passed without a pass: the refusal is final from then.
    refused_at: float | None = None
    void: bool = False
    finished: bool = False
    parent: str = ""
    reported_deletion: float | None = None
    expired_reported: bool = False
    deletion_observed_at: float | None = None
    spreading_since: dict = field(default_factory=dict)
    survivors: list = field(default_factory=list)
    # Regions whose replacement a recovery ended, with when that was seen:
    # from then on the result permits nothing there.
    superseded: dict = field(default_factory=dict)
    # Fixed public diagnostics supplement the original gate reasons.
    drain_failures: dict = field(default_factory=dict)
    # Private, bounded by the cohort. A successful read before a member
    # disappeared or finished deleting may have no timing evidence for it.
    absent: set[str] = field(default_factory=set)
    deleting: set[str] = field(default_factory=set)
    deletion_times: dict[str, float] = field(default_factory=dict)
    unresolved_unmapped: set[str] = field(default_factory=set)

    def outcome(self):
        # A pass is final when recorded; a refusal when the deadline passes.
        if self.void:
            return "void"
        if self.passed:
            return "pass"
        return "fail" if self.refused_at is not None else "pending"

    def record(self):
        reasons = [dict(r) for r in self.reasons]
        reasons.extend(dict(instance=self.members[key].vm.name, reason=cause)
                       for key, cause in self.drain_failures.items())
        for reason in reasons:
            if reason.get("reason") == "spreading_or_missing":
                since = self.spreading_since.get(reason["epoch"], time.monotonic())
                reason["waited_seconds"] = round(max(0, min(self.deadline, time.monotonic()) - since), 3)
        return dict(gate=self.number, regions=list(self.regions), action=self.step,
                    parent_action=self.parent, action_finished=self.finished,
                    verdict=self.outcome(), passed_at=self.proofs_collected if self.passed else None,
                    refused_at=self.refused_at, superseded_at=self.superseded, surviving_cohort=self.survivors,
                    reasons=reasons, cohort=[dict(instance=m.vm.name, vm=k) for k, m in self.members.items()],
                    outside_holders=self.holders, started=self.started, drain_set=self.drain_set,
                    drain_kept=sorted(self.drain_kept),
                    drain_applied=self.drain_applied, proofs_collected=self.proofs_collected,
                    first_deletion_seen=self.first_deletion, first_deletion_observed_at=self.deletion_observed_at,
                    deletion_history_read_at=self.history_read, template_history_read_at=self.template_read,
                    answers=self.answers,
                    custody_list_sha256=self.list_hash, nonce_sha256=hashlib.sha256(self.nonce.encode()).hexdigest(),
                    waited_seconds=round(min(GATE_SECONDS, max(0, time.monotonic() - (self.deadline - GATE_SECONDS))), 3))


def void(gate, reason):
    gate.void = True
    if not any(r.get("reason") == reason for r in gate.reasons):
        gate.reasons.append(dict(reason=reason))


def supersede(gate, region, at, reason):
    """A recovery restored the region's template, ending its replacement.

    A verdict stands for the deletions made under it, since `late()` already
    voids a gate whose cohort lost a VM before the verdict, and the recovery's
    own gate covers what the recovery deletes: the time is recorded and the
    verdict kept. A gate keeps collecting while one of its regions is still
    being replaced; once every region was superseded before any verdict, it
    gates nothing and is void. Returns whether the gate's record changed.
    """
    if gate.void or region in gate.superseded:
        return False
    gate.superseded[region] = at
    decided = gate.proofs_collected if gate.passed else gate.refused_at
    if all(r in gate.superseded and (decided is None or gate.superseded[r] < decided) for r in gate.regions):
        void(gate, reason)
    return True


def late(gate):
    """Whether the first cohort deletion came before the gate's final word."""
    if gate.first_deletion is None:
        return False
    if gate.passed:
        return gate.proofs_collected is None or gate.first_deletion <= gate.proofs_collected
    if gate.refused_at is not None:
        return gate.first_deletion < gate.refused_at
    return True


def covered(gate):
    """Require a post-verdict read and a deletion time for every observed gap or deletion."""
    at = gate.proofs_collected if gate.passed else gate.refused_at
    return (at is not None and gate.history_read is not None and gate.history_read > at
            and not gate.unresolved_unmapped
            and (gate.absent | gate.deleting) <= gate.deletion_times.keys())


def observe_deletions(gate, deleted, read_at, *, closing=False):
    """Apply a successful deletion-history read that began at `read_at`."""
    gate.history_read = read_at
    since = {k: deleted[m.vm.instance_id] for k, m in gate.members.items()
             if deleted.get(m.vm.instance_id, gate.started - 1) >= gate.started}
    if since:
        for key, at in since.items():
            gate.deletion_times[key] = min(gate.deletion_times.get(key, at), at)
        gate.first_deletion = min(gate.deletion_times.values())
        gate.deletion_observed_at = gate.deletion_observed_at or time.time()
    if not gate.absent <= since.keys() or (closing and not gate.deleting <= gate.deletion_times.keys()):
        void(gate, "deletion_time_unavailable")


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


def _observe_drain(member, owner, deadline):
    """One local worker owns the read and at most one write for this VM."""
    found = member.drain
    try:
        if found is None or writer(found, owner) != "unrecognized":
            # Read just before writing. Only a timed-out describe is retried.
            # Allow a full proof round when spending time on the extra read.
            for attempt in range(2):
                if time.monotonic() + READ_SECONDS >= deadline:
                    return None, None, "drain_budget_exhausted"
                try:
                    found = current_drain(member)
                    break
                except subprocess.TimeoutExpired:
                    if attempt or time.monotonic() + 1 + 2 * READ_SECONDS + ROUND_SECONDS >= deadline:
                        raise
                    time.sleep(1)
        if time.monotonic() >= deadline:
            return None, None, "drain_budget_exhausted"
        if found is not None and writer(found, owner) == "unrecognized":
            # Keep even an empty marker. Only a signed answer can show that
            # the VM actually applied it.
            return time.time(), found, None
    except Exception:
        return None, None, "drain_read_unconfirmed"
    if time.monotonic() + READ_SECONDS >= deadline:
        return None, None, "drain_budget_exhausted"
    try:
        metadata(member, owner)
    except Exception:
        # A failed command may have changed the VM. Never retry or infer
        # success from a later answer.
        return None, None, "drain_write_indeterminate"
    if time.monotonic() >= deadline:
        return None, None, "drain_budget_exhausted"
    return time.time(), None, None


class Observer:
    def __init__(self, run_id, reporter):
        self.owner = "release:" + run_id
        self.reporter = reporter
        self.previous = None
        self.previous_started = None
        self.last_reconcile_wall = None
        self.last_reconcile_monotonic = None
        self.original_targets = None
        self.original_members = {}
        self.gates = []
        self.seen = set()
        self.reader = ProofReader()

    def status(self):
        """The observer's exit status, and the one place a blocking gate would
        act on the verdicts: it would refuse unless every cohort's gate passed.
        While POSSESSION_BLOCKING is False every verdict is reported and none
        changes this status, or the release's outcome."""
        return int(POSSESSION_BLOCKING and any(g.outcome() != "pass" for g in self.gates))

    def keep_forward(self, fleet, regions):
        # Before the target changes, no VM is on the incoming template.
        return {r: fleet.targets.get(r) if self.original_targets is not None
                and fleet.targets.get(r) != self.original_targets.get(r) else None for r in regions}

    def start(self, step, regions, fleet, started, recovery=False, parent=None):
        if len(self.gates) >= MAX_ACTIONS:
            release.emit("warning", missing="possession action within bound")
            return
        if recovery:
            restored = (self.original_targets if step.startswith("Recover ") else fleet.targets) or fleet.targets
            keep = {r: restored.get(r) for r in regions}
        else:
            keep = self.keep_forward(fleet, regions)
        selected = cohort(fleet, regions, keep)
        gate = Gate(len(self.gates) + 1, regions, step, started, dict(selected))
        gate.parent = parent or step
        self.seen.add(gate.parent)
        self.gates.append(gate)
        if (self.previous is None or (not recovery or step.startswith("Recover "))
                and self.original_targets is not None
                and any(self.original_targets.get(r) is None for r in regions)):
            gate.void = True
            gate.reasons.append(dict(reason="pre_action_inventory_missing"))
        else:
            # Include disappeared members so a late observer cannot silently
            # shrink its cohort to the surviving VMs.
            gate.members.update(cohort(self.previous, regions, keep))
            if not recovery:
                gate.members.update(cohort(Fleet(self.original_members, {}, {}), regions, keep))
        if gate.void:
            self.reporter.save(gate.record(), f"possession-{gate.number:02d}")
            return
        # Persist the candidate names before the first metadata write, so the
        # final job can name them even if a later inventory read fails.
        self.reporter.save(gate.record(), f"possession-{gate.number:02d}")
        # Join every worker before continuing. The observer alone updates
        # gate state, in cohort order, including after an individual failure.
        with ThreadPoolExecutor(max_workers=DRAIN_WORKERS) as pool:
            pending = {}
            for key, member in selected.items():
                if member.action in ("DELETING", "RECREATING", "ABANDONING"):
                    gate.void = True
                    gate.reasons.append(dict(instance=member.vm.name, reason="deletion_already_started"))
                    continue
                pending[key] = pool.submit(_observe_drain, member, self.owner, gate.deadline)
            for key, result in pending.items():
                at, kept, failure = result.result()
                if failure is not None:
                    gate.reasons.append(dict(instance=selected[key].vm.name, reason="drain_write_unconfirmed"))
                    gate.drain_failures[key] = failure
                    continue
                if kept is not None:
                    gate.drain_kept[key] = kept
                gate.drain_set[key] = at
        self.reporter.save(gate.record(), f"possession-{gate.number:02d}")

    def _gate_keep(self, gate, fleet):
        if gate.step in RECOVERY_STEPS:
            restored = self.original_targets or fleet.targets
            return {r: restored.get(r) for r in gate.regions}
        if gate.step.startswith("recovery:"):
            return {r: fleet.targets.get(r) for r in gate.regions}
        return self.keep_forward(fleet, gate.regions)

    def _record_unresolved_unmapped(self, mismatch):
        open_gates = [g for g in self.gates if not g.finished]
        for raw_vm, _ in mismatch.unmapped:
            key = raw_vm.zone + "/" + raw_vm.instance_id
            for gate in open_gates:
                for member_key, member in gate.members.items():
                    if (member_key == key or member.vm.instance_id == raw_vm.instance_id
                            or member.vm.name == raw_vm.name):
                        gate.unresolved_unmapped.add(member_key)

    def _reconcile_unmapped(self, mismatch, job, steps, inventory_started):
        if not math.isfinite(inventory_started):
            return None
        now_mono = time.monotonic()
        if not math.isfinite(now_mono):
            return None
        if self.previous_started is not None and inventory_started < self.previous_started:
            return None
        if self.last_reconcile_wall is not None and inventory_started < self.last_reconcile_wall:
            return None
        if self.last_reconcile_monotonic is not None and now_mono < self.last_reconcile_monotonic:
            return None
        if self.previous is None or self.original_targets is None or not mismatch.unmapped:
            return None
        open_gates = [g for g in self.gates if not g.finished]
        watched = [g for g in open_gates if g.members]
        if not watched:
            return None
        active = _active_actions(steps, job)
        # Never use reconstructed membership for any new, recovery, or missed action.
        if active - self.seen:
            return None
        if any(name in ACTIONS and name not in self.seen and step.get("status") == "completed"
               and step.get("conclusion") != "skipped" for name, step in steps.items()):
            return None
        if mismatch.fleet.targets != self.previous.targets:
            return None
        mapped_members = mismatch.fleet.members
        mapped_names = {m.vm.name for m in mapped_members.values()}
        mapped_ids = {m.vm.instance_id for m in mapped_members.values()}
        without_names = {name for names in mismatch.fleet.without_vm.values() for name in names}
        prev_names, prev_ids = set(), set()
        for member in self.previous.members.values():
            if member.vm.name in prev_names or member.vm.instance_id in prev_ids:
                return None
            prev_names.add(member.vm.name)
            prev_ids.add(member.vm.instance_id)

        candidates = []
        seen_keys, seen_names, seen_ids = set(), set(), set()
        affected_regions = {}
        for raw_vm, raw_drain in mismatch.unmapped:
            key = raw_vm.zone + "/" + raw_vm.instance_id
            if (key in mapped_members or key in seen_keys
                    or raw_vm.name in mapped_names or raw_vm.name in without_names or raw_vm.name in seen_names
                    or raw_vm.instance_id in mapped_ids or raw_vm.instance_id in seen_ids):
                return None
            seen_keys.add(key)
            seen_names.add(raw_vm.name)
            seen_ids.add(raw_vm.instance_id)

            prev = self.previous.members.get(key)
            if prev is None or prev.action not in ("NONE", "DELETING"):
                return None
            region = raw_vm.zone.rsplit("-", 1)[0]
            if region not in REGIONS or region != prev.region or not mismatch.fleet.targets.get(region):
                return None
            if ((raw_vm.name, raw_vm.instance_id, raw_vm.zone)
                    != (prev.vm.name, prev.vm.instance_id, prev.vm.zone)):
                return None
            if raw_vm.ip is not None and prev.vm.ip is not None and raw_vm.ip != prev.vm.ip:
                return None

            owners = [g for g in open_gates if key in g.members]
            if len(owners) != 1:
                return None
            owner = owners[0]
            if owner.void or owner.refused_at is not None or owner.unresolved_unmapped:
                return None
            if owner.passed:
                if owner.proofs_collected is None:
                    return None
            elif owner.expired_reported or now_mono >= owner.deadline:
                return None
            if (owner.parent not in self.seen or owner.parent not in steps
                    or region not in owner.regions or region in owner.superseded or key in owner.absent):
                return None
            owner_step = steps[owner.parent]
            if (owner_step.get("status") not in ("in_progress", "completed")
                    or owner_step.get("conclusion") == "skipped"):
                return None
            step_started = _reliable_timestamp(owner_step.get("started_at"))
            if step_started is None or not math.isfinite(owner.started) or step_started != owner.started:
                return None
            if owner.started > inventory_started:
                return None
            if any(g is not owner and region in g.regions and region not in g.superseded for g in open_gates):
                return None
            if any(name != owner.parent and region in ACTIONS[name] for name in active):
                return None
            if owner.parent not in RECOVERY_STEPS and any(
                    region in rs and steps.get(rname, {}).get("status") in ("in_progress", "completed")
                    and steps.get(rname, {}).get("conclusion") != "skipped"
                    for rname, rs in RECOVERY_STEPS.items()):
                return None

            gate_member = owner.members[key]
            if (gate_member.region != region
                    or (gate_member.vm.name, gate_member.vm.instance_id, gate_member.vm.zone)
                    != (raw_vm.name, raw_vm.instance_id, raw_vm.zone)):
                return None
            if self.original_targets.get(region) is None:
                return None
            keep_target = self._gate_keep(owner, mismatch.fleet).get(region)
            if type(keep_target) is not str or not keep_target:
                return None
            if type(gate_member.template) is not str or not gate_member.template or gate_member.template == keep_target:
                return None
            if prev.action != "DELETING" and prev.template == keep_target:
                return None
            if prev.action == "DELETING" and prev.template and prev.template == keep_target:
                return None

            if (key not in owner.drain_set or not math.isfinite(owner.drain_set[key])
                    or owner.drain_set[key] < owner.started or owner.drain_set[key] > inventory_started):
                return None
            for earlier in (owner.proofs_collected, owner.first_deletion):
                if earlier is not None and (not math.isfinite(earlier)
                                            or earlier < owner.started or earlier > inventory_started):
                    return None
            for earlier_read in (owner.history_read, owner.template_read):
                if earlier_read is not None and (not math.isfinite(earlier_read) or earlier_read > inventory_started):
                    return None
            expected_drain = owner.drain_kept.get(key, self.owner)
            if type(raw_drain) is not str or raw_drain != expected_drain:
                return None
            if (self.previous_started is not None and owner.drain_set[key] < self.previous_started
                    and prev.drain != expected_drain):
                return None
            if any(k in mapped_members and mapped_members[k].drain != owner.drain_kept.get(k, self.owner)
                   and at < inventory_started for k, at in owner.drain_set.items()):
                return None

            if region in affected_regions and affected_regions[region] != (owner, keep_target):
                return None
            affected_regions[region] = (owner, keep_target)
            candidates.append((key, raw_vm, raw_drain, region, owner))

        # Refuse unexpected newcomers or cohort name reuse in any affected region.
        for region, (owner, keep_target) in affected_regions.items():
            for key, current in mapped_members.items():
                if current.region != region:
                    continue
                if any(current.vm.name == m.vm.name and key != k for k, m in owner.members.items()):
                    return None
                if key not in self.previous.members:
                    if (current.template != keep_target
                            or current.action in ("DELETING", "RECREATING", "ABANDONING")):
                        return None

        # Check template history for unobserved recoveries in one shared read.
        shared_templates = None
        read_floor = inventory_started
        try:
            forward = {name: timestamp(steps[name]["started_at"]) for name in self.seen & ACTIONS.keys()
                       if name not in RECOVERY_STEPS and name in steps
                       and any(g.parent == name and not g.finished for g in self.gates)}
        except Exception:
            return None
        if forward:
            relevant = [g for g in self.gates if g.parent in forward and not g.finished]
            template_read_at = time.time()
            if not math.isfinite(template_read_at) or template_read_at < read_floor:
                return None
            try:
                changes = template_changes(min(forward.values()))
            except Exception:
                return None
            template_read_done = time.time()
            if not math.isfinite(template_read_done) or template_read_done < template_read_at:
                return None
            read_floor = template_read_done
            for name, since in forward.items():
                own = [g for g in relevant if g.parent == name]
                for region in ACTIONS[name]:
                    try:
                        times = [t for t in changes[region]
                                 if t >= since and not recovered_by_step(region, t, steps)]
                    except Exception:
                        return None
                    has_recovery = any(g.step == "recovery:" + region for g in own)
                    if len(times) >= 2 and not has_recovery:
                        return None
                    if region in affected_regions and has_recovery and len(times) >= 3:
                        return None
            shared_templates = (template_read_at, changes)

        # One shared bounded deletion-history read covering all watched gates.
        read_at = time.time()
        if not math.isfinite(read_at) or read_at < read_floor:
            return None
        try:
            rows = _deletion_rows(min(g.started for g in watched),
                                  {m.vm.zone for g in watched for m in g.members.values()})
            read_done = time.time()
            if not math.isfinite(read_done) or read_done < read_at:
                return None
            if not all(isinstance(row, dict) for row in rows):
                return None
            deleted = _deletion_times(rows)
        except Exception:
            return None

        for key, raw_vm, raw_drain, region, owner in candidates:
            verified_at = _verified_deletion_time(rows, raw_vm, owner.started, read_done)
            if verified_at is None or deleted.get(raw_vm.instance_id) != verified_at:
                return None

        self.last_reconcile_wall = read_done
        self.last_reconcile_monotonic = now_mono
        members = dict(mapped_members)
        stable = dict(mismatch.fleet.stable)
        for key, raw_vm, raw_drain, region, owner in candidates:
            members[key] = Member(raw_vm, region, "", "DELETING", raw_drain)
            stable[region] = False
        reconstructed = Fleet(members, dict(mismatch.fleet.targets), stable,
                              {r: list(v) for r, v in mismatch.fleet.without_vm.items()})
        return reconstructed, (read_at, deleted), shared_templates

    def tick(self, job):
        inventory_started = time.time()
        can_reconcile = any(not g.finished and g.members for g in self.gates)
        mismatch = None
        token = _CARRY_UNMAPPED.set(True) if can_reconcile else None
        try:
            fleet = inventory()
        except _UnmappedGateway as exc:
            mismatch = exc
        finally:
            if token is not None:
                _CARRY_UNMAPPED.reset(token)
        steps = {s.get("name"): s for s in job.get("steps", [])}
        reconciled = False
        shared_deletions = None
        shared_templates = None
        if mismatch is not None:
            resolved = self._reconcile_unmapped(mismatch, job, steps, inventory_started)
            if resolved is None:
                self._record_unresolved_unmapped(mismatch)
                raise ValueError("unmapped gateway")
            fleet, shared_deletions, shared_templates = resolved
            reconciled = True
        if self.original_targets is None:
            self.original_targets = dict(fleet.targets)
            self.original_members = dict(fleet.members)
            begun = set()
            for name, step in steps.items():
                if name in ACTIONS and step.get("status") in ("in_progress", "completed"):
                    for region in ACTIONS[name]:
                        self.original_targets[region] = None
                        begun.add(region)
            if job.get("status") != "completed":
                # Before this release drains anything: name every drained VM,
                # and clear what ended releases left where this one has not
                # begun. The final job does the same once the release ends.
                cleanup(self.owner, self.reporter, fleet=fleet, phase="start",
                        regions=tuple(r for r in REGIONS if r not in begun))
        active = _active_actions(steps, job)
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
                            # A recovery, seen by this read: it gets a gate of
                            # its own, and the earlier ones keep their verdicts.
                            seen_at = time.time()
                            for g in previous_gates:
                                if supersede(g, region, seen_at, "replacement_superseded"):
                                    self.reporter.save(g.record(), f"possession-{g.number:02d}")
                            self.start("recovery:" + region, (region,), fleet,
                                       timestamp(steps[name]["started_at"]), recovery=True, parent=name)
        for name, step in steps.items():
            if (name in ACTIONS and name not in self.seen and step.get("status") == "completed"
                    and step.get("conclusion") != "skipped" and len(self.gates) < MAX_ACTIONS):
                self.seen.add(name)
                regions = ACTIONS[name]
                selected = cohort(fleet, regions, self.keep_forward(fleet, regions))
                missed = Gate(len(self.gates) + 1, regions, name, timestamp(step["started_at"]), selected)
                missed.void = True
                missed.parent = name
                missed.reasons.append(dict(reason="action_not_observed_before_completion"))
                self.gates.append(missed)
        # A forward change and its restoration can both occur between reads.
        # Operation history makes that gap explicit; it cannot reconstruct the
        # complete lost cohort, so it never produces a passing recovery gate.
        # The action's own gates keep their verdicts, as for a recovery seen.
        # One read covers every open forward action.
        forward = {name: timestamp(steps[name]["started_at"]) for name in self.seen & ACTIONS.keys()
                   if name not in RECOVERY_STEPS and name in steps
                   and any(g.parent == name and not g.finished for g in self.gates)}
        if forward:
            relevant = [g for g in self.gates if g.parent in forward and not g.finished]
            try:
                if shared_templates is not None:
                    read_at, changes = shared_templates
                else:
                    read_at = time.time()
                    changes = template_changes(min(forward.values()))
                for name, since in forward.items():
                    own = [g for g in relevant if g.parent == name]
                    for region in ACTIONS[name]:
                        times = [t for t in changes[region] if t >= since and not recovered_by_step(region, t, steps)]
                        if (len(times) >= 2 and not any(g.step == "recovery:" + region for g in own)
                                and len(self.gates) < MAX_ACTIONS):
                            missed = Gate(len(self.gates) + 1, (region,), "recovery:" + region,
                                          times[1], cohort(fleet, (region,), {region: fleet.targets.get(region)}))
                            # Its cohort was replaced with no gate at all.
                            missed.parent, missed.void = name, True
                            missed.reasons.append(dict(reason="recovery_transition_not_observed"))
                            self.gates.append(missed)
                            for g in own:
                                if supersede(g, region, times[1], "replacement_history_gap"):
                                    self.reporter.save(g.record(), f"possession-{g.number:02d}")
                            self.reporter.save(missed.record(), f"possession-{missed.number:02d}")
                for g in relevant:
                    g.template_read = read_at
            except Exception:
                # A failed read voids nothing: the next one covers the same
                # time, and the final audit reads the history again after the
                # rollout and names any recovery the observer missed.
                pass
        replaced = {r for name in active for r in ACTIONS[name]}
        replaced.update(r for r, stable in fleet.stable.items() if not stable)
        replaced.update(m.region for m in fleet.members.values() if m.action != "NONE")
        replaced.update(g.members[k].region for g in self.gates for k in g.unresolved_unmapped if k in g.members)
        # One deletion-history read covers every open gate, from the earliest
        # start, so a read that fails loses nothing that a later one finds.
        open_gates = [g for g in self.gates if not g.finished]
        watched = [g for g in open_gates if g.members]

        def read_deletions():
            read_at = time.time()
            try:
                return read_at, deletions(min(g.started for g in watched),
                                          {m.vm.zone for g in watched for m in g.members.values()})
            except Exception:
                return read_at, None
        read_at, deleted = shared_deletions if shared_deletions is not None else (
            read_deletions() if watched else (None, None))
        # At most one more, at the end of an action, and only when needed.
        fresh = []
        ended_regions = set()
        for gate in open_gates:
            previous_verdict = gate.void, gate.passed, gate.refused_at
            parent = gate.parent
            ended = job.get("status") == "completed" or (
                steps.get(parent, {}).get("status") == "completed" and parent not in active)
            # A failed read voids nothing by itself; the end of the action
            # below decides whether the history after the verdict was read.
            gate.absent.update(gate.members.keys() - fleet.members.keys())
            gate.deleting.update(k for k in gate.members if k in fleet.members and fleet.members[k].action == "DELETING")
            if deleted is not None and gate.members:
                observe_deletions(gate, deleted, read_at)
            expired = time.monotonic() >= gate.deadline and not gate.expired_reported
            if expired:
                gate.expired_reported = True
                if not gate.passed:
                    gate.reasons.append(dict(reason="proof_deadline", waited_seconds=GATE_SECONDS))
                    if not gate.void:
                        # No answer read after the deadline counts.
                        gate.refused_at = time.time() - (time.monotonic() - gate.deadline)
            if late(gate):
                void(gate, "gate_late")
            if gate.unresolved_unmapped:
                void(gate, "unmapped_gateway_unresolved")
            # A pass permits deletion only while the cohort stays drained. A
            # final refusal permits nothing, so a later change cannot undo it.
            if gate.refused_at is None and any(
                    k in fleet.members and fleet.members[k].drain != gate.drain_kept.get(k, self.owner)
                    and at < inventory_started for k, at in gate.drain_set.items()):
                void(gate, "drain_no_longer_set")
            collected = False
            if (not reconciled and not gate.passed and gate.refused_at is None and not gate.void and not ended
                    and time.monotonic() < gate.deadline):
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
            if ended and not (reconciled and gate.passed and not gate.void):
                # Survivors keep this result for the deletions the action made;
                # any later replacement of them runs a gate of its own.
                if not gate.void and not gate.passed and gate.refused_at is None:
                    void(gate, "action_ended_before_verdict")
                # A verdict stands only once a read made after it has found
                # no cohort deletion before it. An earlier read also has to
                # account for each missing or deleting member. When evidence is
                # still missing, the one fresh read shared by closing gates decides.
                if not gate.void and gate.members and not covered(gate):
                    if not fresh:
                        fresh.append(read_deletions())
                    if fresh[0][1] is not None:
                        observe_deletions(gate, fresh[0][1], fresh[0][0], closing=True)
                        if late(gate):
                            void(gate, "gate_late")
                    if not gate.void and not covered(gate):
                        void(gate, "deletion_history_unavailable")
                gate.survivors = sorted(m.vm.name for k, m in gate.members.items() if k in fleet.members)
                gate.finished = True
                ended_regions.update(gate.regions)
            if (ended or collected or expired or previous_verdict != (gate.void, gate.passed, gate.refused_at)
                    or gate.first_deletion != gate.reported_deletion):
                self.reporter.save(gate.record(), f"possession-{gate.number:02d}")
                gate.reported_deletion = gate.first_deletion
        if ended_regions and job.get("status") != "completed" and not reconciled:
            # One cleanup per read, never on a VM an open gate holds drained.
            # Once the rollout completes, the final job clears what remains.
            cleanup(self.owner, self.reporter, fleet=fleet, regions=tuple(sorted(ended_regions)),
                    exclude={k for g in self.gates if not g.finished for k in g.members}
                    | {k for g in self.gates for k in g.unresolved_unmapped})
        if not reconciled:
            self.previous = fleet
            self.previous_started = inventory_started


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


def final_template_changes(since, deadline):
    """Retry a failed history read once within the original audit budget."""
    for attempt in range(2):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        try:
            changes = template_changes(since, timeout=min(READ_SECONDS, remaining))
        except Exception:
            if attempt:
                raise
            continue
        if time.monotonic() >= deadline:
            raise TimeoutError
        return changes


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
    steps = {s.get("name"): s for s in job.get("steps", [])}
    forward = {}
    for step in job.get("steps", []):
        name = step.get("name")
        if name not in ACTIONS or step.get("status") != "completed" or step.get("conclusion") == "skipped":
            continue
        started, regions = timestamp(step["started_at"]), ACTIONS[name]
        if name not in actions:
            absent(name, regions, started, "action_outside_observation_window")
        if name not in RECOVERY_STEPS:
            forward[name] = started
    if not forward:
        return
    try:
        # One history covers every forward action. A change made by a
        # recovery step of its own belongs to that step, named above.
        changes = final_template_changes(min(forward.values()), deadline)
        for name, started in forward.items():
            for region in ACTIONS[name]:
                times = [t for t in changes[region] if t >= started and not recovered_by_step(region, t, steps)]
                action = "recovery:" + region
                if len(times) >= 2 and action not in actions:
                    absent(action, (region,), times[1], "recovery_outside_observation_window")
    except Exception:
        for name, started in forward.items():
            absent(name, ACTIONS[name], started, "final_template_history_unavailable")


def writer(value, owner):
    if value == owner:
        return "this_release"
    return "ended_release" if RELEASE_VALUE.fullmatch(value) else "unrecognized"


def cleanup(owner, reporter, *, fleet=None, regions=None, prior=None, phase="action_end", exclude=()):
    """Clear sealing drains only where the replacement is over: a quiescent
    MIG whose target keeps the VM, no action on the VM, and no open gate of
    this release holding it drained.

    At "action_end", this release's own values in the regions whose actions
    ended. At "start", before this release drains anything, and at "final",
    once the rollout and its observer have both stopped, also values that
    other releases wrote: the concurrency group runs one release at a time,
    so their writers have ended. A value no release wrote is named, never
    cleared. Every VM that carries the attribute is reported.
    """
    deadline = time.monotonic() + CLEANUP_SECONDS
    regions = tuple(REGIONS) if regions is None else tuple(regions)
    clearable = ("this_release",) if phase == "action_end" else ("this_release", "ended_release")
    try:
        fleet = fleet or inventory(strict=False)
        drained = [m for m in fleet.members.values() if m.drain is not None]
        remaining = [m for m in drained if m.region in regions and m.key not in exclude
                     and writer(m.drain, owner) in clearable]
        uncleared, cleared = [], []
        for member in remaining:
            if (time.monotonic() + READ_SECONDS > deadline or not fleet.stable.get(member.region)
                    or member.action != "NONE" or member.template != fleet.targets.get(member.region)):
                uncleared.append(member.vm.name)
                continue
            try:
                metadata(member, None)
                cleared.append(member.vm.name)
            except Exception:
                uncleared.append(member.vm.name)
        report = []
        for member in drained:
            row = dict(instance=member.vm.name, region=member.region,
                       writer=writer(member.drain, owner), cleared=member.vm.name in cleared)
            if RELEASE_VALUE.fullmatch(member.drain):
                row["value"] = member.drain
            report.append(row)
        reporter.save(dict(cleanup="complete" if not uncleared else "incomplete", phase=phase,
                           gate_results="void_for_surviving_cohorts",
                           surviving_instances=[m.vm.name for m in remaining],
                           cleared=cleared, uncleared=uncleared, drained=report,
                           managed_without_vm=fleet.without_vm), "possession-cleanup")
        for name in uncleared:
            release.emit("warning", instance=name, missing="sealing drain cleared after replacement quiescence")
        if phase != "action_end":
            for row in report:
                if not row["cleared"] and row["instance"] not in uncleared:
                    release.emit("warning", instance=row["instance"], writer=row["writer"],
                                 missing="sealing drain cleared by a release")
    except Exception:
        try:
            names = known_cohort_names(prior or reporter.directory)
        except Exception:
            names = []
        reporter.save(dict(cleanup="inventory_unavailable", phase=phase, cleared=[], uncleared=names,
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
