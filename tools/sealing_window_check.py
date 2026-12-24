#!/usr/bin/env python3
"""Fail early when clients may soon be unable to seal a batch.

A client seals to the key that a gateway's answer (GET /sealing-key) marks as
preferred, and it checks that answer against the signed custody list. Both run
out. A key can be sealed to for seven days; the next one is made during the last
of them, and only while the list names a single image, so a release that does not
end can keep it from being made. A list is good for two weeks and is renewed
every day.

This reads both without a credential, by the rules of a client:

* The list and its bundle, with the plain requests that clients and gateways
  send, so that a cache that keeps an old file is seen. The newest list that
  verifies may be three days old.
* The answer behind the API's name, and that of every gateway that serves it.
  Each has to verify against that list, and its preferred key has to be good for
  another twelve hours.

Which gateways serve is read from the membership record that the DNS job keeps
beside the API's name (docs/runbooks/gateway-balancer.md, "The membership
record"). A region that a release has drained is not in it.

It looks up to four times in half an hour, and fails when the last look still
finds something. The public keys themselves are not judged here: the tests of
the gateways and of the clients hold them to the same vectors.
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
from collections import Counter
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

LIST_PATH = "/gcp/custody-accepted.json"
MEMBERS = "_gateway-vms." + release_custody.HOST
MAX_MARKER_AGE_SECONDS = 15 * 60

WHAT_TO_DO = """
When the preferred key runs out, no client can submit a sealed batch. Jobs that
were accepted before go on.

* The next key is due when the newest has a day left. It is made only while the
  custody list names a single image, and after a release that did not end the
  list names more: read what the last run of deploy-enclave-gcp.yml left, and let
  the next release end (docs/runbooks/enclave-deploy-debugging.md).
* A list that is too old was not renewed (custody-list-gcp.yml, every day) or not
  published (publish-trust-page.yml, publish-trust-s3.yml).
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
    with opener.open(url, timeout=10) as response:
        data = response.read(limit + 1)
    if response.status != 200 or len(data) > limit:
        raise check.CheckError("unexpected_response")
    return data


def custody_list(host: str) -> release_custody.VerifiedList:
    with tempfile.TemporaryDirectory(prefix="sealing-window-") as directory:
        listed, bundle = Path(directory, "list.json"), Path(directory, "list.json.bundle")
        listed.write_bytes(fetch(host + LIST_PATH, check.MAX_CUSTODY_LIST_BYTES))
        bundle.write_bytes(fetch(host + LIST_PATH + ".bundle", check.MAX_CUSTODY_BUNDLE_BYTES))
        raw, logged = check.verify_custody_list_files(listed, bundle)
    return release_custody.VerifiedList(raw, logged, check.parse_custody_list(raw))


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
    if clock() - int(said[1]) > MAX_MARKER_AGE_SECONDS:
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


def look(clock: Callable[[], int] = wall_clock) -> list[str]:
    """What is wrong now; empty when nothing is."""
    lists = ask({host: partial(custody_list, host) for host in release_custody.TRUST_HOSTS}, 60)
    for host, answer in lists.items():
        if isinstance(answer, str):
            print(f"{host}: no custody list ({answer})")
    verified = [answer for answer in lists.values() if not isinstance(answer, str)]
    if not verified:
        return ["no trust host serves a custody list that verifies"]
    newest = max(verified, key=lambda listing: listing.parsed.issued_at)
    problems = []
    age = clock() - newest.parsed.issued_at
    print(f"custody list: issued {age / 3600:.1f} hours ago")
    if age > MAX_LIST_AGE_SECONDS:
        problems.append(f"the newest custody list was issued {age / 3600:.1f} hours ago")

    names = ask({release_custody.HOST: api_addresses, MEMBERS: partial(serving_addresses, clock)}, 75)
    addresses: set[str] = set()
    for name, found in names.items():
        if isinstance(found, str):
            problems.append(f"{name}: {found}")
        else:
            addresses |= found

    keys = release_custody.SharedKeys()
    answers = ask({ip: partial(seal_seconds, ip, newest, keys, clock) for ip in sorted(addresses)}, 75)
    wrong: Counter = Counter()
    for ip, left in answers.items():
        said = left if isinstance(left, str) else (
            f"the preferred key can be sealed to for {left / 3600:.1f} hours more")
        print(f"{ip}: {said}")
        if isinstance(left, str) or left < MIN_SEAL_SECONDS:
            wrong[said] += 1
    return problems + [f"{count} of {len(answers)} addresses: {said}" for said, count in wrong.items()]


def main() -> int:
    for left in reversed(range(LOOKS)):
        problems = look()
        if not problems:
            print("clients can go on sealing batches")
            return 0
        if left:
            print(f"looking again in {PAUSE_SECONDS // 60} minutes:", *problems, sep="\n  - ")
            time.sleep(PAUSE_SECONDS)
    for problem in problems:
        print(f"::error::{problem}")
    print(WHAT_TO_DO)
    return 1


if __name__ == "__main__":
    sys.exit(main())
