#!/usr/bin/env python3
"""Take the batch access from gateway images that nothing needs any more.

Every release grants its own image the batch bucket and the batch envelope key
(tools/reconcile-gcp-batch-image-access.sh), and none takes these grants from an
older one. This is the operator's action that does (docs/design/batch-api.md,
"Deployment invariants"). An image keeps its two grants

- while a machine of the project is told to run it, also one that is stopped
  or in no inventory,
- while main's list of accepted images names it: during a release those are
  the images that it moves between,
- until three days after the release that came after its own, and
- when no release on main names it.

Without --apply it prints which images would lose them and changes nothing. With
it, each of the two access lists that has such a grant is written once, without
those grants and with the etag it was read with, so that a change made in between
is refused and not lost. Then the list is read again: the grants have to be gone,
and every other entry has to be there still.

It takes what a release gives and nothing else: the one role on the resource,
without a condition. An entry with a condition or of another role stays, and
whatever it lets an image do, the image can still do.

The releases and the list of accepted images come from a new copy of main on
GitHub, the machines from the whole project. Run it while no gateway release is in
progress and nobody starts a gateway outside of one, such as the US Central
standby, until it has ended. The machines are listed once more before the first
write: if one is told to run what none was told in the first listing, the run
ends. But a machine that comes during the writes is not seen, and a release that
adds its image in the same second can be the one whose write is refused. On a Mac
it needs Python 3.13.

One image gets its two grants back with

    tools/reconcile-gcp-batch-image-access.sh grant sha256:<digest> gs://quill-cloud-proxy-batch-artifacts
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import release_possession as gate

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/Lore-Hex/quill-cloud-proxy"
ACCEPTED = "trust-page/accepted-image-digests-gcp.txt"
KEEP_SECONDS = 3 * 24 * 3600
COMMAND_SECONDS = 120
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
RELEASE = re.compile(r"([0-9]+) \[bot\] enclave release [0-9a-f]+: digest (sha256:[0-9a-f]{64})")
IMAGE = ("principalSet://iam.googleapis.com/projects/44325983244/locations/global/"
         "workloadIdentityPools/trustedrouter-batch/attribute.image_digest/")


@dataclass(frozen=True)
class Resource:
    """One access list, the role in it that a release gives its image, and gcloud's words for it."""

    name: str
    role: str
    command: tuple[str, str]


RESOURCES = (
    Resource("gs://quill-cloud-proxy-batch-artifacts", "roles/storage.objectAdmin", ("storage", "buckets")),
    Resource("projects/quill-cloud-proxy/locations/us-central1/keyRings/trusted-router/cryptoKeys/batch-envelope",
             "roles/cloudkms.cryptoKeyEncrypterDecrypter", ("kms", "keys")),
)


class Refused(Exception):
    """The plan cannot be made. Nothing was changed."""


class Unexpected(Exception):
    """A list does not read as it was written."""


def run(*command: str, env: dict[str, str] | None = None) -> str:
    """The command's stdout. Its stderr goes to the operator."""
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True, cwd=ROOT, env=env,
                          timeout=COMMAND_SECONDS).stdout


def gcloud(resource: Resource, verb: str, *more: str) -> str:
    return run("gcloud", *resource.command, verb, resource.name, *more,
               f"--project={gate.release.PROJECT}", "--format=json", "--quiet")


def entry(binding: object) -> bool:
    """Whether a policy's entry names a role and lists its members."""
    match binding:
        case {"role": str(role), "members": [*members]}:
            return bool(role) and all(isinstance(member, str) for member in members)
    return False


def read(resource: Resource) -> dict:
    policy = json.loads(gcloud(resource, "get-iam-policy"))
    match policy:
        case {"etag": str(etag), "bindings": [*bindings]} if etag and all(map(entry, bindings)):
            return policy
    raise ValueError(f"the access list of {resource.name} has no etag, or an entry of another form")


def entries(policy: dict) -> set[tuple[str, str, str]]:
    """Everything that a policy gives: (role, its condition, member)."""
    return {(binding["role"], json.dumps(binding.get("condition"), sort_keys=True), member)
            for binding in policy["bindings"] for member in binding["members"]}


def given(resource: Resource, digests: set[str]) -> set[tuple[str, str, str]]:
    """The grants that releases have made to these images: the role, no condition."""
    return {(resource.role, "null", IMAGE + digest) for digest in digests}


def images(policy: dict, resource: Resource) -> set[str]:
    """The images that have such a grant."""
    have = entries(policy)
    named = {member.removeprefix(IMAGE) for _, _, member in have if member.startswith(IMAGE)}
    return {digest for digest in named if DIGEST.fullmatch(digest) and given(resource, {digest}) <= have}


def without(policy: dict, resource: Resource, gone: set[str]) -> dict:
    """The policy, etag and all, less the grants of these images."""
    left, members = copy.deepcopy(policy), {IMAGE + digest for digest in gone}
    for binding in left["bindings"]:
        if binding["role"] == resource.role and binding.get("condition") is None:
            binding["members"] = [member for member in binding["members"] if member not in members]
    return left


def followed(log: str) -> dict[str, int | None]:
    """When the release after an image's last one came, None after the newest. The log has the oldest first."""
    found = [match for line in log.splitlines() if (match := RELEASE.fullmatch(line))]
    after = [int(match[1]) for match in found[1:]] + [None]
    return {match[2]: then for match, then in zip(found, after)}


def told_to_run() -> set[str]:
    """What the machines of the project are told to run, as they are told it."""
    if not (references := set(gate.workload_machines().values())):
        raise Refused("no machine that runs a gateway image was found, so the listing cannot be right")
    return references


def images_of(references: set[str]) -> set[str]:
    """The images that these references name."""
    digests = {reference: gate.pinned_digest(reference) or gate.image_digest(reference) for reference in references}
    if untold := sorted(reference for reference, digest in digests.items() if digest is None):
        raise Refused(f"a machine is told to run {untold}, and which image that is cannot be told")
    return set(digests.values())


def git(*words: str) -> str:
    """Git without what this machine has set up for it."""
    env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    return run("git", *words, env={**env, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull})


def main_now() -> tuple[str, str]:
    """Main's log, the oldest commit first, and its list of accepted images. They come from a new
    copy: the checkout's main can be old, or that of a fork, or another one by the checkout's settings."""
    with tempfile.TemporaryDirectory() as folder:
        git("clone", "--quiet", "--bare", "--branch=main", "--single-branch", "--no-tags", "--filter=tree:0",
            REPOSITORY, folder)
        main = "refs/heads/main"  # and not a tag of that name, which clone would take if there were no branch
        return (git("-C", folder, "log", "--first-parent", "--reverse", "--format=%ct %s", main),
                git("-C", folder, "show", f"{main}:{ACCEPTED}"))


def kept(have: set[str], in_use: set[str], now: float) -> dict[str, str]:
    """Those of the images that keep their grants, and why."""
    log, listed = main_now()
    after, accepted = followed(log), set(listed.strip().split(","))
    if not all(DIGEST.fullmatch(digest) for digest in accepted):
        raise Refused(f"{ACCEPTED} on main is not a list of image digests")
    why = {}
    for digest in have:
        if digest in in_use:
            why[digest] = "a machine is told to run it"
        elif digest in accepted:
            why[digest] = "main's list of accepted images names it"
        elif digest not in after:
            why[digest] = "no release on main names it"
        elif (then := after[digest]) is None or now - then < KEEP_SECONDS:
            why[digest] = "no later release, or one of the last three days"
    return why


def take(resource: Resource, policy: dict, gone: set[str]) -> None:
    """Write the list once, and read it again. An entry that is new by then was given meanwhile, and is no fault."""
    with tempfile.NamedTemporaryFile("w", suffix=".json") as file:
        json.dump(without(policy, resource, gone), file)
        file.flush()
        gcloud(resource, "set-iam-policy", file.name)
    after = entries(read(resource))
    if still := given(resource, gone) & after:
        raise Unexpected(f"{len(still)} of the grants are in {resource.name} still")
    if lost := entries(policy) - given(resource, gone) - after:
        raise Unexpected(f"{resource.name} has lost entries that were to stay: {sorted(lost)}")


def plan(now: float) -> list[tuple[Resource, dict, set[str]]]:
    """Print which images keep their grants and which lose them. Return each list that loses some, and whose."""
    policies = {resource: read(resource) for resource in RESOURCES}
    have = {resource: images(policy, resource) for resource, policy in policies.items()}
    everything, references = set().union(*have.values()), told_to_run()
    why = kept(everything, images_of(references), now)
    for reason, count in sorted(Counter(why.values()).items()):
        print(f"{count} of {len(everything)} images keep their grants: {reason}")
    for digest in sorted(everything - why.keys()):
        print(f"{digest} would lose {len([r for r in RESOURCES if digest in have[r]])} unconditional grants")
    for resource in RESOURCES:
        print(f"{resource.name}: {len(have[resource] - why.keys())} of {len(have[resource])} "
              f"unconditional grants of {resource.role} would go")
        if have[resource] and not have[resource] & why.keys():
            raise Refused(f"no image would keep its grant on {resource.name}")
    if new := sorted(told_to_run() - references):
        raise Refused(f"since the plan was begun, a machine has been told to run {new}")
    return [(resource, policies[resource], gone) for resource in RESOURCES if (gone := have[resource] - why.keys())]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    parser.add_argument("--apply", action="store_true", help="take the grants away; without it only the plan is printed")
    args = parser.parse_args(argv)
    try:
        planned = plan(time.time())
    except (Refused, subprocess.SubprocessError, OSError, ValueError, KeyError) as problem:
        print(f"REFUSED, nothing was changed: {type(problem).__name__}: {problem}", file=sys.stderr)
        return 2
    if not args.apply:
        print("nothing was changed; --apply takes the grants away")
        return 0
    try:
        for resource, policy, gone in planned:
            take(resource, policy, gone)
            print(f"{resource.name}: {len(gone)} unconditional grants of {resource.role} are gone, "
                  "and every other entry is there", flush=True)
    except Exception as problem:  # whatever it is, a write has been asked for by now
        print(f"FAILED at {resource.name}: {type(problem).__name__}: {problem}\n"
              "Run it again without --apply to see how the lists read now.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
