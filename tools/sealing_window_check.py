#!/usr/bin/env python3
"""Fail early when clients may soon be unable to seal a batch.

A client seals to the key that a gateway's answer (GET /sealing-key) marks as
preferred, and it checks that answer against the signed custody list. Both run
out. A key can be sealed to for seven days; the next one is made during the last
of them, and only while the list names a single image, so a release that does not
end can keep it from being made. A list is good for two weeks and is renewed
every day.

This reads both without a credential:

* The list and its bundle from each trust host, with the plain requests that
  clients and gateways send, so that a cache that keeps an old file is seen, and
  in the ten seconds that a gateway gives each file. The newest list that
  verifies and is within its times may have been issued three days ago.
* The answer behind the API's name, and that of every gateway in the membership
  record that the DNS job keeps beside this name (docs/runbooks/
  gateway-balancer.md, "The membership record"). Each answer has to verify
  against that list, and its preferred key has to be good for another twelve
  hours.

It looks up to four times in half an hour. A look that finds nothing ends it well.
It fails for what the last two looks have both found, so that a few lost answers
do not fail it. A region that has just come back from a drain can be missing: it is
in the record some minutes later, and then the next hour's run asks it.

Not judged here is whether a public key has the form of its suite and goes with
its id: the tests of the gateways and of the clients hold both to shared vectors.
"""
from __future__ import annotations

import hashlib
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections.abc import Callable
from functools import partial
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

LIST_FILES = {"/gcp/custody-accepted.json": check.MAX_CUSTODY_LIST_BYTES,
              "/gcp/custody-accepted.json.bundle": check.MAX_CUSTODY_BUNDLE_BYTES}
FILE_SECONDS = 10
MEMBERS = "_gateway-vms." + release_custody.HOST
MAX_MARKER_AGE_SECONDS = 15 * 60
MAX_MARKER_AHEAD_SECONDS = 5 * 60

WHAT_TO_DO = """
Once the key that a gateway hands out has run out, a client that reaches this
gateway cannot submit a sealed batch. Jobs that were accepted before go on.

* A new key is due when the newest has a day left, and this can stall: it is made
  only while the custody list names a single image. After a release that did not
  end the list names more: read what the last run of deploy-enclave-gcp.yml left,
  and let the next release end (docs/runbooks/enclave-deploy-debugging.md).
* A list that is too old was not renewed (custody-list-gcp.yml, every day), or not
  published (publish-trust-page.yml, publish-trust-s3.yml), or a cache in front of
  a trust host keeps an old file.
* What each gateway holds: tools/sealing_key_check.py monitor
"""


def wall_clock() -> int:
    return int(time.time())


def ask(calls: dict, seconds: float) -> dict:
    """What each call returns, or a word for why it returned nothing, in `seconds`
    at most for all of them."""
    def attempt(call):
        try:
            return call()
        except check.CheckError as error:
            return error.reason
        except Exception as error:
            return type(error).__name__

    answers = release_custody.parallel(
        {key: partial(attempt, call) for key, call in calls.items()}, seconds)
    return {key: "no answer in time" if answer is None else answer
            for key, answer in answers.items()}


def fetch(url: str, limit: int) -> bytes:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), release_custody.NoRedirect())
    with opener.open(url, timeout=FILE_SECONDS) as response:
        data = response.read(limit + 1)
    if response.status != 200 or len(data) > limit:
        raise check.CheckError("unexpected_response")
    return data


def verified_list(listed: bytes | str, bundle: bytes | str,
                  clock: Callable[[], int]) -> release_custody.VerifiedList:
    """A trust host's list, when it verifies and is within its times."""
    with tempfile.TemporaryDirectory(prefix="sealing-window-") as directory:
        paths = []
        for name, data in (("list.json", listed), ("list.json.bundle", bundle)):
            if isinstance(data, str):  # why there is no file
                raise check.CheckError(data)
            paths.append(Path(directory, name))
            paths[-1].write_bytes(data)
        raw, logged = check.verify_custody_list_files(*paths)
    parsed = check.parse_custody_list(raw)
    if (clock() >= parsed.expires_at
            or parsed.issued_at > min(clock(), logged) + check.MAX_CUSTODY_LIST_SKEW_SECONDS):
        raise check.CheckError("not within its times")
    return release_custody.VerifiedList(raw, logged, parsed)


def custody_lists(clock: Callable[[], int]) -> dict:
    """Each trust host's list, or a word for why it has none."""
    files = ask({(host, path): partial(fetch, host + path, limit)
                 for host in release_custody.TRUST_HOSTS for path, limit in LIST_FILES.items()}, FILE_SECONDS)
    return ask({host: partial(verified_list, *(files[host, path] for path in LIST_FILES), clock)
                for host in release_custody.TRUST_HOSTS}, 60)


def api_addresses() -> set[str]:
    return {row[4][0] for row in socket.getaddrinfo(release_custody.HOST, 443, socket.AF_INET,
                                                    socket.SOCK_STREAM)}


def serving_addresses(clock: Callable[[], int]) -> set[str]:
    """The addresses of the membership record, if its marker says that the DNS job
    verified just these a short time ago."""
    addresses, marker = (
        subprocess.run(["dig", "+short", "+time=5", "+tries=2", kind, MEMBERS], capture_output=True,
                       check=True, text=True, timeout=30).stdout.split("\n")[:-1]
        for kind in ("A", "TXT"))
    digest = hashlib.sha256("\n".join(sorted(set(addresses))).encode()).hexdigest()[:16]
    said = re.fullmatch(r'"v2 at=([0-9]{1,12}) set=([0-9a-f]{16})"', "\n".join(marker))
    if not addresses or not said or said[2] != digest:
        raise check.CheckError("the membership record and its marker do not agree")
    if not -MAX_MARKER_AHEAD_SECONDS <= clock() - int(said[1]) <= MAX_MARKER_AGE_SECONDS:
        raise check.CheckError("the membership record is not kept up")
    return set(addresses)


def seal_seconds(ip: str, listing: release_custody.VerifiedList, keys: check.KeySource,
                 clock: Callable[[], int]) -> int:
    """How long a client that gets this gateway's answer now can go on sealing."""
    response = check.fetch_sealing_key(ip, release_custody.HOST)
    if response.status != 200:
        raise check.CheckError(f"HTTP {response.status}")
    result = check.check_envelope(
        response.body, custody_list=listing.raw,
        custody_list_integrated_time=listing.integrated_time, keys=keys, clock=clock)
    preferred = [epoch for epoch in result.document.epochs if epoch.preferred]
    if not preferred:
        raise check.CheckError("no preferred key")
    return preferred[0].seal_not_after - clock()


def look(clock: Callable[[], int] = wall_clock) -> dict[str, str]:
    """What is wrong now, by what it is wrong with; empty when nothing is."""
    lists = custody_lists(clock)
    for host, listing in lists.items():
        if isinstance(listing, str):
            print(f"{host}: no custody list ({listing})")
    usable = [listing for listing in lists.values() if not isinstance(listing, str)]
    if not usable:
        return {"list": "no trust host serves a custody list that verifies and is within its times"}
    newest = max(usable, key=lambda listing: listing.parsed.issued_at)
    wrong = {}
    age = clock() - newest.parsed.issued_at
    print(f"custody list: issued {age / 3600:.1f} hours ago")
    if age > MAX_LIST_AGE_SECONDS:
        wrong["list"] = f"the newest custody list was issued {age / 3600:.1f} hours ago"

    names = ask({release_custody.HOST: api_addresses, MEMBERS: partial(serving_addresses, clock)}, 75)
    wrong |= {name: f"{name}: {found}" for name, found in names.items() if isinstance(found, str)}
    behind, members = (set() if isinstance(found, str) else found for found in names.values())

    keys = release_custody.SharedKeys()
    answers = ask({ip: partial(seal_seconds, ip, newest, keys, clock) for ip in sorted(behind | members)}, 75)
    short = []
    for ip, left in answers.items():
        # The balancer's address is not for a public log. It is never in the record.
        name = ip if ip in members else release_custody.HOST
        if isinstance(left, str):
            wrong[ip] = f"{name}: {left}"
            print(wrong[ip])
            continue
        print(f"{name}: the preferred key can be sealed to for {left / 3600:.1f} hours more")
        if left < MIN_SEAL_SECONDS:
            short.append(left)
    if short:
        wrong["key"] = (f"{len(short)} of {len(answers)} addresses: the preferred key can be sealed to "
                        f"for {min(short) / 3600:.1f} hours more")
    return wrong


def main() -> int:
    found: dict[str, str] = {}
    for left in reversed(range(LOOKS)):
        before, found = found, look()
        if not found:
            print("clients can go on sealing batches")
            return 0
        print("found:", *found.values(), sep="\n  - ")
        if left:
            print(f"looking again in {PAUSE_SECONDS // 60} minutes")
            time.sleep(PAUSE_SECONDS)
    lasting = [said for what, said in found.items() if what in before]
    if not lasting:
        print("the last two looks found nothing in common")
        return 0
    for said in lasting:
        print(f"::error::{said}")
    print(WHAT_TO_DO)
    return 1


if __name__ == "__main__":
    sys.exit(main())
