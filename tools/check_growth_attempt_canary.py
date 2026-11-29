"""Check only the isolated canary's response IDs in the production growth source view."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


HASH = re.compile(r"[0-9a-f]{64}")
KEYS = ("credential_fingerprint", "workspace_fingerprint", "marketing_workspace_fingerprint")
ROUTES = {"/v1/chat/completions", "/v1/responses", "/v1/messages", "/v1/embeddings",
          "/v1/images/generations", "/v1/audio/speech"}
EVENT = "growth.gateway_attempt_v1"


def expectations(manifest):
    instance = manifest["instance_id"]
    if not isinstance(instance, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", instance):
        raise ValueError("expected a numeric canary instance ID")
    rows = manifest["attempts"]
    if not isinstance(rows, list) or not 3 <= len(rows) <= 16:
        raise ValueError("expected 3 to 16 synthetic responses")
    wanted = {}
    for row in rows:
        if set(row) != {"request_id", "status", "route", *KEYS}:
            raise ValueError("unexpected manifest fields")
        rid = row["request_id"]
        if not re.fullmatch(r"rlog_[0-9a-f]{32}", rid) or row["route"] not in ROUTES:
            raise ValueError("invalid request identity")
        if type(row["status"]) is not int or not 100 <= row["status"] <= 599:
            raise ValueError("invalid observed status")
        if any(not isinstance(row[k], str) or (row[k] and not HASH.fullmatch(row[k])) for k in KEYS):
            raise ValueError("expected only precomputed fingerprints")
        if bool(row[KEYS[1]]) != bool(row[KEYS[2]]):
            raise ValueError("incomplete synthetic ownership evidence")
        aid = hashlib.sha256(f"gateway-attempt:gcp:{instance}:{rid}".encode()).hexdigest()
        if aid in wanted:
            raise ValueError("duplicate synthetic response ID")
        wanted[aid] = row
    if not (any(r["status"] == 401 and not any(r[k] for k in KEYS) for r in rows)
            and any(r["status"] == 400 and all(r[k] for k in KEYS) for r in rows)
            and any(200 <= r["status"] < 300 and all(r[k] for k in KEYS) for r in rows)):
        raise ValueError("need an anonymous 401, an owned pre-inference 400, and an owned success")
    return wanted


def verify(wanted, entries):
    seen = {}
    if len(entries) >= 257:
        raise ValueError("bounded log page saturated")
    for entry in entries:
        p = entry["jsonPayload"]
        aid, stage = p.get("attempt_id"), p.get("stage")
        r = wanted.get(aid)
        if not r or stage not in ("start", "end") or p.get("event") != EVENT:
            raise ValueError("unexpected event or attempt")
        terminal = stage == "end"
        if set(p) != {"event", "attempt_id", "stage", "route", "at_ms", "http_status", "elapsed_ms", *KEYS}:
            raise ValueError("unexpected fields on growth source")
        if p["route"] != r["route"] or p["http_status"] != (r["status"] if terminal else 0):
            raise ValueError("route or response mismatch")
        if any(p[k] != (r[k] if k == KEYS[0] or terminal else "") for k in KEYS):
            raise ValueError("ownership mismatch")
        if type(p["at_ms"]) is not int or type(p["elapsed_ms"]) is not int or not 0 <= p["elapsed_ms"] <= 86400000 or (not terminal and p["elapsed_ms"]):
            raise ValueError("invalid frame time")
        if seen.setdefault((aid, stage), p) != p:
            raise ValueError("conflicting duplicate")
    for aid in wanted:
        if (aid, "start") not in seen or (aid, "end") not in seen:
            raise ValueError("incomplete first-attempt coverage")
        if seen[aid, "start"]["at_ms"] > seen[aid, "end"]["at_ms"]:
            raise ValueError("reversed request boundaries")
    return len(wanted)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    wanted = expectations(json.loads(args.manifest.read_text()))
    ids = " OR ".join(f'jsonPayload.attempt_id="{aid}"' for aid in wanted)
    query = ('resource.type="cloud_run_revision" (resource.labels.service_name="trusted-router" OR '
             f'resource.labels.service_name="trusted-router-internal") jsonPayload.event="{EVENT}" ({ids})')
    output = subprocess.check_output(["gcloud", "logging", "read", query, "--project=quill-cloud-proxy",
                                      "--location=global", "--bucket=tr-growth-source", "--view=_AllLogs",
                                      "--freshness=30m", "--limit=257", "--format=json(jsonPayload)"], timeout=60)
    count = verify(wanted, json.loads(output))
    print(f"Verified both typed source boundaries and actual outcome for {count} synthetic attempts. "
          "Verify scheduled Axiom export and delivery counters separately.")


if __name__ == "__main__":
    main()
