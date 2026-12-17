#!/usr/bin/env python3
"""Bounded, public custody observations for the GCP release."""
from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

try:
    from tools import sealing_key_check as check
except ModuleNotFoundError:
    import sealing_key_check as check

PROJECT = "quill-cloud-proxy"
HOST = "api.trustedrouter.com"
TRUST_HOSTS = ("https://trust.trustedrouter.com", "https://trust.quill.lorehex.co")
POLICY_API = (
    "repos/Lore-Hex/quill-cloud-proxy/contents/"
    "trust-page/gcp/stage-d-accepted.json?ref={commit}"
)
MAX_POLICY_BYTES = 64 * 1024
POLICY_READ_SECONDS = 8
REPORT_SECONDS = 30
WAIT_SECONDS = 300
POLL_SECONDS = 15
# Match custody-report's job budget, setup limits (including the retry pause),
# upload limit and one minute of process/step overhead. A rollout using its full
# recovery budget can outlast this intermediate observer. The independent
# custody-final-report job captures rollout_finished after rollout ends.
OBSERVER_JOB_SECONDS = 360 * 60
OBSERVER_SETUP_SECONDS = (2 + 2 + 3 + 1 + 1) * 60 + 30
OBSERVER_RUNTIME_SECONDS = 180
OBSERVER_UPLOAD_SECONDS = 2 * 60
FOLLOW_SECONDS = (OBSERVER_JOB_SECONDS - OBSERVER_SETUP_SECONDS - OBSERVER_RUNTIME_SECONDS
                  - OBSERVER_UPLOAD_SECONDS - 60)
MAX_FAILED_READS = 3
CENTRAL_STEP = "Roll the GCP MIG (us-central1)"
CLEANUP_STEP = "Clear healthy rollout-created canonical drains"
FOLLOW_POLL_SECONDS = 30
API_SECONDS = 15
API_BYTES = 2 * 1024 * 1024
ROLLOUT_STEPS = (
    "Refresh AWS credentials for the Europe and US East wave",
    "Roll Europe and US East GCP MIGs in parallel",
    "Roll US West GCP MIG",
)
CONCLUSIONS = frozenset(("success", "failure", "cancelled", "skipped", "timed_out",
                         "neutral", "action_required", "stale", "startup_failure"))
INVENTORY_STATES = frozenset(("PROVISIONING", "STAGING", "RUNNING", "STOPPING",
                             "SUSPENDING", "SUSPENDED", "REPAIRING", "TERMINATED"))
STATES = frozenset(("ready", "starting", "no_manager", "no_document", "no_list", "no_request", "no_epoch"))
START_ERRORS = frozenset(("config", "token_source", "drop_store", "new_manager", "start_panic",
                          "new_identity", "mint_peer", "self_claims", "new_list_state",
                          "new_keyring", "new_handoff", "verify_self_token"))
MAX_SNAPSHOTS = 32
MAX_EVIDENCE_BYTES = 4 * 1024 * 1024
MAX_EVIDENCE_INSTANCES = 256
BOUNDARIES = frozenset(("report", "before_reservation", "start", "after_us_central1",
                        "after_europe_us_east", "after_us_west", "rollout_finished"))
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
COMMIT_SHA = re.compile(r"[0-9a-f]{40}\Z", re.ASCII)


@dataclass(frozen=True)
class Instance:
    name: str
    ip: str | None
    instance_id: str
    zone: str
    inventory_status: str = "unknown"


@dataclass(frozen=True)
class ListFailure:
    reason: str


@dataclass(frozen=True)
class VerifiedList:
    raw: bytes
    integrated_time: int
    parsed: check.CustodyList
    signer_commit: str | None = None


def emit(event: str, **fields) -> None:
    # Only callers' selected public fields enter stdout. Never exception text.
    print(json.dumps({"custody": event, **fields}, sort_keys=True), flush=True)
    if event == "warning":
        warning(json.dumps(fields, sort_keys=True))


def warning(message: str) -> None:
    encoded = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print("::warning::Custody: " + encoded, flush=True)


def discover() -> list[Instance]:
    proc = subprocess.run(
        ["gcloud", "compute", "instances", "list", f"--project={PROJECT}",
         "--filter=name~^quill-enclave-mig-", "--format=json"],
        capture_output=True, timeout=20, check=True,
    )
    rows = json.loads(proc.stdout)
    if not isinstance(rows, list) or not rows:
        raise ValueError("inventory unavailable")
    result = []
    for row in rows:
        name, instance_id = row["name"], str(row["id"])
        zone = row["zone"].rsplit("/", 1)[-1]
        if not re.fullmatch(r"quill-enclave-mig-[a-z0-9-]{1,63}", name):
            raise ValueError("invalid gateway name")
        if not instance_id.isdecimal() or not re.fullmatch(r"[a-z]+-[a-z]+[0-9]-[a-z]", zone):
            raise ValueError("invalid gateway identity")
        ips = [str(ipaddress.ip_address(config["natIP"]))
               for interface in row.get("networkInterfaces", [])
               for config in interface.get("accessConfigs", []) if config.get("natIP")]
        status = row.get("status")
        result.append(Instance(name, ips[0] if ips else None, instance_id, zone,
                               status if status in INVENTORY_STATES else "unknown"))
    if len({i.name for i in result}) != len(result):
        raise ValueError("duplicate gateway")
    return result


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("invalid arguments")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class HostUnavailable(Exception):
    pass


def fetch(url: str, limit: int) -> bytes:
    # Ignore ambient proxy settings. All URLs are compiled trust-host paths.
    opener = build_opener(ProxyHandler({}), NoRedirect())
    with opener.open(Request(url, headers={"Cache-Control": "no-cache"}), timeout=8) as response:
        if response.status != 200:
            raise HostUnavailable("HTTP status")
        data = response.read(limit + 1)
    if len(data) > limit:
        raise HostUnavailable("response size")
    return data


def read_policy(commit: str) -> bytes:
    # Through the authenticated API. An anonymous read of repository content
    # shares its address, and that address's limit, with every other tenant of
    # a hosted runner. gh takes its credential from the job; none passes here.
    proc = subprocess.run(
        ["gh", "api", "-H", "Accept: application/vnd.github.raw+json",
         POLICY_API.format(commit=commit)],
        capture_output=True, timeout=POLICY_READ_SECONDS, check=False,
    )
    if proc.returncode != 0 or not 0 < len(proc.stdout) <= MAX_POLICY_BYTES:
        raise HostUnavailable("policy unavailable")
    return proc.stdout


def policy_sha256_at(commit: str) -> str:
    if not isinstance(commit, str) or COMMIT_SHA.fullmatch(commit) is None:
        raise ValueError("invalid commit")
    return hashlib.sha256(read_policy(commit)).hexdigest()


def load_list(host: str, *, signer: bool = False) -> VerifiedList:
    base = host + "/gcp/custody-accepted.json"
    suffix = "?release=" + str(time.time_ns())
    commit: str | None = None
    with tempfile.TemporaryDirectory(prefix="release-custody-") as directory:
        payload = Path(directory) / "list.json"
        bundle = Path(directory) / "list.bundle"
        payload.write_bytes(fetch(base + suffix, check.MAX_CUSTODY_LIST_BYTES))
        bundle_bytes = fetch(base + ".bundle" + suffix, check.MAX_CUSTODY_BUNDLE_BYTES)
        bundle.write_bytes(bundle_bytes)
        if signer:
            commit = check.custody_list_signer_commit(bundle_bytes)
            raw, integrated = check.verify_custody_list_files(
                payload, bundle, signer_commit=commit
            )
        else:
            raw, integrated = check.verify_custody_list_files(payload, bundle)
    parsed = check.parse_custody_list(raw)
    now = int(time.time())
    if (now >= parsed.expires_at or parsed.issued_at > now + 300
            or parsed.issued_at > integrated + 300):
        raise ValueError("list time")
    return VerifiedList(raw, integrated, parsed, commit)


def list_attempt(host: str, *, signer: bool = False) -> VerifiedList | ListFailure:
    try:
        return load_list(host, signer=signer) if signer else load_list(host)
    except (check.CheckError, ValueError):
        return ListFailure("verification_failed")
    except Exception:
        return ListFailure("host_unavailable")


def parallel(calls: dict, seconds: float) -> dict:
    """A stalled read cannot extend the caller's monotonic budget."""
    output = queue.Queue()

    def run(key, call):
        try:
            value = call()
        except BaseException:
            value = None
        output.put((key, value))

    deadline = time.monotonic() + max(0, seconds)
    for key, call in calls.items():
        threading.Thread(target=run, args=(key, call), daemon=True).start()
    results = {}
    while len(results) < len(calls):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            key, value = output.get(timeout=remaining)
            results[key] = value
        except queue.Empty:
            break
    return {key: results.get(key) for key in calls}


class SharedKeys:
    """Serialize discovery once; subsequent instances use the reference cache."""
    def __init__(self):
        self.source = check.GoogleKeys(check.PRODUCTION_POLICY.issuer)
        self.lock = threading.Lock()

    def get_key(self, kid, *, now):
        with self.lock:
            return self.source.get_key(kid, now=now)


def public_document(doc) -> dict:
    # Reconstruct comparison evidence from parsed, attested fields. Never copy
    # the envelope, extension fields, free text or any key material.
    return dict(v=doc.v, as_of=doc.as_of,
                custody_list=dict(issued_at=doc.custody_list.issued_at,
                                  sha256=doc.custody_list.sha256.hex()),
                epochs=[dict(epoch_id=e.epoch_id, created_at=e.created_at,
                             seal_not_after=e.seal_not_after, open_not_after=e.open_not_after,
                             genesis_digest=e.genesis_digest,
                             genesis_list_issued_at=e.genesis_list_issued_at,
                             preferred=e.preferred) for e in doc.epochs],
                pending=[dict(epoch_id=e.epoch_id, open_not_after=e.open_not_after) for e in doc.pending],
                open_only=[dict(epoch_id=e.epoch_id, open_not_after=e.open_not_after) for e in doc.open_only])


def public_monitor(report) -> dict:
    # Keep the reference monitor JSON's per-instance results and full IDs.
    # Headers are public but not free-form text in saved evidence.
    result = json.loads(check.format_monitor_json(report))
    for item in result["instances"]:
        for field, allowed in (("custody_state", STATES), ("custody_error", START_ERRORS)):
            if field in item and item[field] not in allowed:
                item[field] = "unknown"
        # Detail/exception strings are deliberately absent from monitor JSON.
    return result


class Evidence:
    """Explicit destination; finite files, instances and bytes per invocation."""
    def __init__(self, directory: str):
        self.directory = Path(directory)
        self.count = 0

    def save(self, boundary, observed_at, rows, outcomes):
        try:
            if boundary not in BOUNDARIES or self.count >= MAX_SNAPSHOTS:
                raise ValueError("evidence bound")
            record = dict(boundary=boundary, observed_at=observed_at,
                          outcomes={k: v if v in CONCLUSIONS else "unknown"
                                    for k, v in outcomes.items() if k in ("conclusion", "step_conclusion")},
                          instances=[], truncated=False)
            for row in rows[:MAX_EVIDENCE_INSTANCES]:
                record["instances"].append(row)
                if len(json.dumps(record).encode()) > MAX_EVIDENCE_BYTES:
                    record["instances"].pop()
                    record["truncated"] = True
                    break
            record["truncated"] |= len(record["instances"]) != len(rows)
            self.directory.mkdir(parents=True, exist_ok=True)
            self.count += 1
            # Fixed filenames; no server-controlled path or raw response file.
            with (self.directory / f"snapshot-{self.count:02d}.json").open("x") as output:
                json.dump(record, output, sort_keys=True)
            if record["truncated"]:
                emit("warning", boundary=boundary, missing="complete evidence within size bound")
        except Exception:
            emit("warning", boundary=boundary if boundary in BOUNDARIES else "unknown",
                 missing="saved public evidence")


def observe(instance: Instance, lists: list[VerifiedList], keys) -> dict:
    row = dict(instance=instance.name, ip=instance.ip, inventory_status=instance.inventory_status, image_digest=None,
               state="unavailable", start_error=None, advertised=None,
               pending=None, open_only=None, list_issued_at=None,
               verification="unavailable", document=None, monitors=[])
    if instance.ip is None:
        row["verification"] = "no_public_ip"
        return row
    response = check.fetch_sealing_key(instance.ip, HOST)
    row["state"] = response.status
    if response.status == 503:
        headers = check.custody_status_headers(response.headers)
        state, error = headers.get("custody_state"), headers.get("custody_error")
        row["sealing_key_state"] = state if state in STATES else "unknown"
        row["start_error"] = error if error in START_ERRORS else ("unknown" if error else None)
    # Independently verify the document's binding and instance identity. This
    # retains an attested donor digest even when neither list names it yet.
    if response.status == 200:
        try:
            envelope = check._loads_strict_object(
                response.body, max_bytes=check.MAX_ENVELOPE_BYTES,
                too_large_reason="envelope_too_large")
            if set(envelope) != {"att_kind", "att", "document"} or envelope["att_kind"] != check.EXPECTED_ATT_KIND:
                raise ValueError("envelope shape")
            document = base64.b64decode(envelope["document"], validate=True)
            claims = check.verify_token(envelope["att"], audience=check.SEALING_KEY_AUDIENCE, keys=keys)
            if (claims.instance_id != instance.instance_id or claims.zone != instance.zone
                    or not hmac.compare_digest(claims.nonce, check.document_binding(document))):
                raise ValueError("instance or document binding")
            doc = check.parse_sealing_key_document(document)
            row.update(image_digest=claims.image_digest,
                       advertised=[e.epoch_id for e in doc.epochs],
                       pending=[e.epoch_id for e in doc.pending],
                       open_only=[e.epoch_id for e in doc.open_only],
                       list_issued_at=doc.custody_list.issued_at,
                       verification="attested_document_only", document=public_document(doc))
        except Exception:
            row["verification"] = "document_unverified"
    # The same monitor implementation as the reference CLI checks list order,
    # membership, epoch windows and the full envelope. Reuse the fetched reply.
    for listing in lists:
        report = check.monitor_instances(
            host=HOST, ips=[instance.ip], custody_list=listing.raw,
            custody_list_integrated_time=listing.integrated_time, keys=keys,
            fetcher=lambda ip, host: response,
        )
        item = report.instances[0]
        # Verified monitor identity must also match the discovered instance.
        if item.outcome in ("ok", "seal_window_expired") and not row["image_digest"]:
            continue
        row["monitors"].append(public_monitor(report))
        if item.outcome in ("ok", "seal_window_expired") and row["image_digest"]:
            row["verification"] = item.outcome
            break
    return row


def snapshot(seconds: float = REPORT_SECONDS, *, boundary: str = "report", evidence=None,
             outcomes=None) -> tuple[set[str], list[str]]:
    observed_at = int(time.time())
    deadline = time.monotonic() + seconds
    initial = parallel({"inventory": discover, **{h: lambda h=h: list_attempt(h) for h in TRUST_HOSTS}},
                       min(20, seconds))
    inventory = initial["inventory"]
    lists = [initial[h] for h in TRUST_HOSTS if isinstance(initial[h], VerifiedList)]
    for host in TRUST_HOSTS:
        if not isinstance(initial[host], VerifiedList):
            emit("warning", boundary=boundary, host=host, missing="verified custody list",
                 reason=initial[host].reason if isinstance(initial[host], ListFailure) else "deadline")
    if inventory is None:
        emit("warning", boundary=boundary, missing="complete gateway inventory")
        if evidence:
            evidence.save(boundary, observed_at, [], outcomes or {})
        return set(), ["complete gateway inventory"]
    keys = SharedKeys()
    results = parallel({i.name: lambda i=i: observe(i, lists, keys) for i in inventory},
                       max(0, deadline - time.monotonic()))
    donors, unknown = set(), []
    evidence_rows = []
    for instance in inventory:
        row = results[instance.name]
        if row is None:
            row = dict(instance=instance.name, ip=instance.ip, state="unavailable",
                       image_digest=None, advertised=None, pending=None, open_only=None,
                       list_issued_at=None, start_error=None, verification="observation_failed_or_timed_out")
        row["inventory_status"] = instance.inventory_status
        document = row.pop("document", None)
        monitors = row.pop("monitors", [])
        evidence_rows.append(dict(observation=dict(row), document=document, monitors=monitors))
        emit("instance", boundary=boundary, **row)
        if row["image_digest"]:
            donors.add(row["image_digest"])
        else:
            unknown.append(instance.name)
            emit("warning", boundary=boundary, instance=instance.name,
                 inventory_status=instance.inventory_status, missing="attested donor digest",
                 reason=row["verification"])
    if evidence:
        evidence.save(boundary, observed_at, evidence_rows, outcomes or {})
    return donors, unknown


def decision(lists: dict, incoming: str, donors: set[str], unknown: list[str]) -> list[dict]:
    missing = []
    if unknown:
        missing.append(dict(missing="attested donor digests", instances=unknown))
    for host in TRUST_HOSTS:
        listing = lists.get(host)
        if not isinstance(listing, VerifiedList):
            missing.append(dict(host=host, missing="verified current custody list",
                                reason=listing.reason if isinstance(listing, ListFailure) else "deadline",
                                incoming=[incoming], donors=sorted(donors)))
            continue
        absent = (donors | {incoming}) - set(listing.parsed.image_digests)
        if absent:
            missing.append(dict(host=host, missing="image digests",
                                incoming=[incoming] if incoming in absent else [],
                                donors=sorted(donors & absent), issued_at=listing.parsed.issued_at))
    left, right = (lists.get(h) for h in TRUST_HOSTS)
    if isinstance(left, VerifiedList) and isinstance(right, VerifiedList) and left.raw != right.raw:
        missing.append(dict(missing="agreement between trust hosts",
                            issue_times={h: lists[h].parsed.issued_at for h in TRUST_HOSTS}))
    return missing


def wait_for_list(incoming: str, seconds: float = WAIT_SECONDS, *, evidence=None) -> bool:
    if not DIGEST.fullmatch(incoming):
        emit("warning", missing="valid incoming image digest")
        return False
    deadline = time.monotonic() + seconds
    donors, unknown = snapshot(min(REPORT_SECONDS, seconds), boundary="before_reservation", evidence=evidence)
    last = [dict(missing="verified lists from both hosts", incoming=[incoming], donors=sorted(donors))]
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if unknown and remaining > REPORT_SECONDS:
            observed, unknown = snapshot(REPORT_SECONDS, boundary="before_reservation", evidence=evidence)
            donors |= observed
            remaining = max(0, deadline - time.monotonic())
        lists = parallel({h: lambda h=h: list_attempt(h) for h in TRUST_HOSTS}, min(30, remaining))
        last = decision(lists, incoming, donors, unknown)
        if not last:
            emit("list_ready", incoming=incoming, donors=sorted(donors),
                 issued_at=lists[TRUST_HOSTS[0]].parsed.issued_at)
            return True
        for problem in last:
            emit("waiting", **problem)
        time.sleep(min(POLL_SECONDS, max(0, deadline - time.monotonic())))
    for problem in last:
        emit("warning", bound_seconds=seconds, **problem)
    return False


def actions_page(repository: str, run_id: str, token: str, page: int) -> dict:
    # No redirects, ambient proxies, raw response logging or token in the URL.
    url = (f"https://api.github.com/repos/{repository}/actions/runs/{run_id}/jobs"
           f"?filter=latest&per_page=100&page={page}")
    request = Request(url, headers={"Authorization": "Bearer " + token,
                                  "Accept": "application/vnd.github+json",
                                  "X-GitHub-Api-Version": "2022-11-28"})
    opener = build_opener(ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=8) as response:
        if response.status != 200:
            raise HostUnavailable("jobs status")
        raw = response.read(API_BYTES + 1)
    if len(raw) > API_BYTES:
        raise HostUnavailable("jobs size")
    return json.loads(raw)


def rollout_job(repository: str, run_id: str, token: str) -> dict:
    # Pagination is bounded too; the caller bounds this entire read to 15 s.
    for page in range(1, 11):
        payload = actions_page(repository, run_id, token, page)
        for job in payload["jobs"]:
            if job.get("name") == "rollout":
                return job
        if page * 100 >= payload["total_count"]:
            return {}
    raise ValueError("jobs page bound")


def observation_error(exc: Exception) -> dict:
    """Public diagnostics only. Command arguments and cloud values can occur
    in both exception messages and missing dictionary keys."""
    kind = type(exc)
    if kind is ValueError and len(exc.args) == 1 and type(exc.args[0]) is str and exc.args[0] in (
            "cloud response bound", "inventory bound", "inventory identity", "group inventory incomplete",
            "ambiguous target", "group inventory bound", "missing instance template", "duplicate VM",
            "unmapped gateway"):
        return dict(error=kind.__name__, message=exc.args[0])
    if kind is KeyError and len(exc.args) == 1 and type(exc.args[0]) is str and exc.args[0] in (
            "instance", "currentAction", "version", "instanceTemplate", "zone", "name", "id"):
        return dict(error=kind.__name__, message="missing field " + exc.args[0])
    messages = {subprocess.TimeoutExpired: "cloud read timed out",
                subprocess.CalledProcessError: "cloud command failed",
                json.JSONDecodeError: "invalid JSON", KeyError: "missing field",
                ValueError: "invalid value", TypeError: "unexpected type",
                IndexError: "incomplete row", AttributeError: "unexpected field",
                TimeoutError: "operation timed out", OSError: "I/O error", RuntimeError: "operation failed"}
    if kind in messages:
        return dict(error=kind.__name__, message=messages[kind])
    return dict(error="Exception", message="observation failed")


def follow(repository: str, run_id: str, token: str, *, evidence=None, possession=None) -> int:
    if (not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)
            or not re.fullmatch(r"[0-9]+", run_id) or not token or len(token) > 4096):
        emit("warning", missing="valid explicit Actions arguments")
        return 0
    deadline = time.monotonic() + FOLLOW_SECONDS
    seen = set()
    failed_reads = 0

    def capture(boundary, **fields):
        if boundary in seen:
            return
        seen.add(boundary)
        emit("boundary", boundary=boundary, **fields)
        remaining = max(0, deadline - time.monotonic())
        if not remaining:
            emit("warning", boundary=boundary, missing="snapshot within report deadline")
            return
        try:
            snapshot(min(REPORT_SECONDS, remaining), boundary=boundary, evidence=evidence, outcomes=fields)
        except BaseException:
            emit("warning", boundary=boundary, missing="fleet snapshot completion")

    def ran(step):
        # A step the job skipped is "completed" without having run: after a
        # failed us-central1 the wave and US West steps are skipped, and no
        # region boundary may be claimed for them.
        return (step.get("status") in ("in_progress", "completed")
                and step.get("conclusion") != "skipped")

    capture("start")
    while time.monotonic() < deadline:
        result = parallel({"job": lambda: rollout_job(repository, run_id, token)},
                          min(API_SECONDS, deadline - time.monotonic()))["job"]
        valid_read = False
        if not result:
            emit("warning", missing="Actions rollout job read")
        else:
            try:
                if result.get("status") not in ("queued", "waiting", "pending", "in_progress", "completed"):
                    raise ValueError("job status")
                steps = result.get("steps", [])
                finished = result.get("status") == "completed"
                marker = next((i for i, s in enumerate(steps) if s.get("name") == ROLLOUT_STEPS[0]), len(steps))
                central = next((s for s in steps if s.get("name") == CENTRAL_STEP), {})
                # Cleanup runs even after an early failure and proves no progress.
                central_done = ran(central) and (finished or any(
                    ran(s) and s.get("name") != CLEANUP_STEP for s in steps[marker + 1:]))
                completed = {s.get("name"): s.get("conclusion") for s in steps
                             if s.get("status") == "completed" and ran(s)}
                if possession is not None:
                    try:
                        possession.tick(result)
                    except Exception as exc:
                        emit("warning", missing="possession gate observation", **observation_error(exc))
                if central_done:
                    conclusion = central.get("conclusion")
                    capture("after_us_central1", step_conclusion=conclusion if conclusion in CONCLUSIONS else "unknown")
                for boundary, name in (("after_europe_us_east", ROLLOUT_STEPS[1]),
                                       ("after_us_west", ROLLOUT_STEPS[2])):
                    if name in completed:
                        conclusion = completed[name]
                        capture(boundary, step_conclusion=conclusion if conclusion in CONCLUSIONS else "unknown")
                if finished:
                    return 0
                valid_read = True
            except Exception:
                emit("warning", missing="Actions rollout job fields")
        failed_reads = 0 if valid_read else failed_reads + 1
        if failed_reads >= MAX_FAILED_READS:
            emit("warning", missing="Actions rollout observation", consecutive_failed_reads=failed_reads)
            return 0
        time.sleep(min(FOLLOW_POLL_SECONDS, max(0, deadline - time.monotonic())))
    emit("warning", missing="rollout completion within report deadline", bound_seconds=FOLLOW_SECONDS)
    return 0


def possession_gates():
    try:
        from tools import release_possession as gate
    except ModuleNotFoundError:
        import release_possession as gate
    return gate


def main(argv=None) -> int:
    # Argument and runtime errors are contained too; the workflow supplies the
    # custody wait's reviewed blocking switch (the possession gates' is
    # compiled, and off) and also covers interpreter/startup errors.
    blocking = False
    try:
        parser = QuietParser()
        parser.add_argument("command", choices=("report", "wait", "follow", "final-report", "drain-cleanup", "gate-audit"))
        parser.add_argument("--incoming", default="")
        parser.add_argument("--blocking", choices=("true", "false"), default="false")
        parser.add_argument("--repository", default="")
        parser.add_argument("--run-id", default="")
        parser.add_argument("--token-stdin", action="store_true")
        parser.add_argument("--evidence-dir")
        parser.add_argument("--summary")
        parser.add_argument("--prior-evidence-dir")
        parser.add_argument("--possession", action="store_true")
        parser.add_argument("--rollout-result", choices=("success", "failure", "cancelled", "skipped"))
        args = parser.parse_args(argv)
        evidence = Evidence(args.evidence_dir) if args.evidence_dir else None
        blocking = args.command == "wait" and args.blocking == "true"
        possession = None
        if args.command in ("drain-cleanup", "gate-audit"):
            gate = possession_gates()
            if not re.fullmatch(r"[0-9]+", args.run_id):
                raise ValueError("explicit release identity required")
            reporter = gate.Reporter(evidence, args.summary)
            if args.command == "gate-audit":
                token = sys.stdin.read(4097) if args.token_stdin else ""
                if (not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repository)
                        or not token or len(token) > 4096 or not args.prior_evidence_dir):
                    raise ValueError("explicit final audit arguments required")
                job = parallel({"job": lambda: rollout_job(args.repository, args.run_id, token)}, API_SECONDS)["job"]
                if not job or job.get("status") != "completed":
                    reporter.save(dict(verdict="void", reasons=["final_actions_read_unavailable"]), "possession-audit")
                else:
                    gate.final_audit(job, args.prior_evidence_dir, reporter)
                return 0
            gate.cleanup("release:" + args.run_id, reporter, prior=args.prior_evidence_dir, phase="final")
            return 0
        if args.possession:
            # The stage 1b boundaries never depend on the possession gates.
            try:
                gate = possession_gates()
                if not re.fullmatch(r"[0-9]+", args.run_id):
                    raise ValueError("explicit release identity required")
                possession = gate.Observer(args.run_id, gate.Reporter(evidence, args.summary))
            except Exception:
                emit("warning", missing="possession gate setup")
        if args.command == "follow":
            kwargs = {"evidence": evidence}
            if possession is not None:
                kwargs["possession"] = possession
            status = follow(args.repository, args.run_id, sys.stdin.read(4097) if args.token_stdin else "", **kwargs)
            # The gates' verdicts become the observer's outcome here alone.
            return status if possession is None else max(status, possession.status())
        if args.command == "final-report":
            if args.rollout_result is None:
                raise ValueError("explicit rollout result required")
            emit("boundary", boundary="rollout_finished", conclusion=args.rollout_result)
            snapshot(boundary="rollout_finished", evidence=evidence,
                     outcomes={"conclusion": args.rollout_result})
            return 0
        if args.command == "report":
            snapshot(evidence=evidence)
            return 0
        ready = wait_for_list(args.incoming, evidence=evidence)
        return int(blocking and not ready)
    except BaseException:
        emit("warning", missing="custody check completion")
        return int(blocking)


if __name__ == "__main__":
    sys.exit(main())
