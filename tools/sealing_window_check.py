#!/usr/bin/env python3
"""Fail early when clients may soon be unable to seal a batch.

A client seals to a key that a gateway hands out (GET /sealing-key), and it
checks that key against the signed custody list. Both run out. A key can be
sealed to for seven days; the next one is made during the last of them, and
only while the list names a single image, so a release that does not end can
keep it from being made. A list is good for two weeks and is renewed every day.

`check` reads both as a client does, from public addresses and without a
credential. It fails when

* the newest list that verifies was issued more than three days ago, or
* a region has gateways, and none of them hands out a key that verifies and
  can be sealed to for another twelve hours.

It looks up to four times in half an hour and fails only when the last look
still finds something. `report` keeps one GitHub issue in step with the outcome.
"""
from __future__ import annotations

import argparse
import http.client
import json
import socket
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

try:
    from tools import release_custody
    from tools import sealing_key_check as check
except ModuleNotFoundError:
    import release_custody
    import sealing_key_check as check

MAX_LIST_AGE_SECONDS = 3 * 86400
MIN_SEAL_SECONDS = 12 * 3600
LOOKS = 4
PAUSE_SECONDS = 600
# One "region:group" on each line: the regions whose gateways a release replaces.
GROUPS = Path(__file__).with_name("gcp-enclave-migs.txt")

REPOSITORY = "Lore-Hex/quill-cloud-proxy"
ISSUE_TITLE = "Sealing keys (gcp) need attention"
ISSUE_BODY = """The scheduled check of the sealing keys failed (tools/sealing_window_check.py):

{problems}

When the newest key can no longer be sealed to, no client can submit a sealed
batch. Jobs that were accepted before go on.

* The next key is made when the newest has a day left, and only while the
  custody list names a single image. After a release that did not end it names
  more: read what the last run of deploy-enclave-gcp.yml left, and let the next
  release end (docs/runbooks/enclave-deploy-debugging.md).
* A list that is too old means that custody-list-gcp.yml does not renew it.
* What each gateway holds: `tools/sealing_key_check.py monitor`.

This issue closes itself when the check passes again.

Run: {run_url}
"""


def wall_clock() -> int:
    return int(time.time())


def newest_list() -> release_custody.VerifiedList | None:
    found = []
    for host in release_custody.TRUST_HOSTS:
        listing = release_custody.list_attempt(host)
        if isinstance(listing, release_custody.VerifiedList):
            found.append(listing)
        else:
            print(f"{host}: no custody list ({listing.reason})")
    return max(found, key=lambda listing: listing.parsed.issued_at, default=None)


def gateways() -> dict[str, list[str]]:
    """The addresses that public DNS names for each region."""
    found = {}
    for line in GROUPS.read_text(encoding="utf-8").split():
        region = line.partition(":")[0]
        try:
            rows = socket.getaddrinfo(f"api-{region}.quillrouter.com", 443,
                                      socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror:
            rows = []
        found[region] = sorted({row[4][0] for row in rows})
    return found


def seal_seconds(ip: str, listing: release_custody.VerifiedList, keys: check.KeySource,
                 clock: Callable[[], int]) -> int | str:
    """How long the newest key that a gateway hands out can still be sealed to,
    or why it hands out none that verifies."""
    try:
        response = check.fetch_sealing_key(ip, release_custody.HOST)
        if response.status != 200:
            return f"HTTP {response.status}"
        result = check.check_envelope(
            response.body, custody_list=listing.raw,
            custody_list_integrated_time=listing.integrated_time, keys=keys, clock=clock)
    except check.CheckError as error:
        return error.reason
    except (OSError, ValueError, http.client.HTTPException) as error:
        return type(error).__name__
    ends = [epoch.seal_not_after for epoch in result.document.epochs]
    return max(ends) - clock() if ends else "no key"


def look(clock: Callable[[], int] = wall_clock) -> list[str]:
    """What is wrong now; empty when nothing is."""
    listing = newest_list()
    if listing is None:
        return ["no trust host serves a custody list that verifies"]
    problems = []
    age = clock() - listing.parsed.issued_at
    print(f"custody list: issued {age / 3600:.1f} hours ago")
    if age > MAX_LIST_AGE_SECONDS:
        problems.append(f"the newest custody list was issued {age / 3600:.1f} hours ago")

    keys = check.GoogleKeys(check.PRODUCTION_POLICY.issuer)
    regions = gateways()
    if not any(regions.values()):
        problems.append("public DNS names no gateway")
    for region, ips in regions.items():
        if not ips:
            print(f"{region}: public DNS names no gateway")
            continue
        left = []
        for ip in ips:
            answer = seal_seconds(ip, listing, keys, clock)
            if isinstance(answer, int):
                left.append(answer)
                print(f"{region} {ip}: newest key good for {answer / 3600:.1f} hours")
            else:
                print(f"{region} {ip}: {answer}")
        if not left:
            problems.append(f"{region}: none of {len(ips)} gateways hands out a key that verifies")
        elif max(left) < MIN_SEAL_SECONDS:
            problems.append(f"{region}: the newest key can be sealed to for "
                            f"{max(left) / 3600:.1f} hours more")
    return problems


def run_check() -> list[str]:
    for attempt in range(1, LOOKS + 1):
        problems = look()
        if not problems:
            return []
        print(f"look {attempt} of {LOOKS}:", *problems, sep="\n  - ")
        if attempt < LOOKS:
            time.sleep(PAUSE_SECONDS)
    return problems


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args, "--repo", REPOSITORY], capture_output=True,
                          check=True, text=True, timeout=120).stdout


def report(problems: list[str], run_url: str) -> str:
    # Anyone can open an issue with this title; only the workflow's own counts.
    rows = json.loads(gh("issue", "list", "--state", "open", "--app", "github-actions",
                         "--search", f"{ISSUE_TITLE} in:title", "--json", "number,title"))
    number = next((row["number"] for row in rows if row["title"] == ISSUE_TITLE), None)
    if not problems:
        if number is None:
            return "passing, and no issue is open"
        gh("issue", "close", str(number), "--comment", f"Passing again: {run_url}")
        return f"closed issue {number}"
    if number is not None:
        return f"issue {number} is open already"
    listed = "\n".join(f"* {problem}" for problem in problems)
    return gh("issue", "create", "--title", ISSUE_TITLE,
              "--body", ISSUE_BODY.format(problems=listed, run_url=run_url)).strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    checking = commands.add_parser("check")
    checking.add_argument("--output", type=Path, required=True)
    reporting = commands.add_parser("report")
    reporting.add_argument("--result", type=Path, required=True)
    reporting.add_argument("--run-url", required=True)
    args = parser.parse_args(argv)

    if args.command == "report":
        problems = (json.loads(args.result.read_text(encoding="utf-8")) if args.result.exists()
                    else ["the check broke off; its log says where"])
        print(report(problems, args.run_url))
        return 0
    problems = run_check()
    args.output.write_text(json.dumps(problems), encoding="utf-8")
    for problem in problems:
        print(f"::error::{problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
