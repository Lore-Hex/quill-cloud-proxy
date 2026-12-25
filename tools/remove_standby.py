#!/usr/bin/env python3
"""Shut the US Central standby down: first its gateways get time to hand their batch work over,
and other gateways have to hold the sealing keys.

The standby (docs/runbooks/us-central1-two-zone-standby.md) is in no inventory. No release
replaces it, and tools/relieve-mig-stockout.py is not made for it. But its gateways can work
on customers' batches, and they can hold the key of an epoch. So its VMs go in this order:

1. The group serves nobody: it is in no inventory and behind no backend of the balancer, its
   VMs have the network tag of the standby only, by which DNS does not find them, and no
   autoscaler can add one. And two gateways that stay hold each key that any gateway proves
   (tools/removal_check.py). If this does not hold, nothing is changed.
2. Any mark that a VM already has is taken away, whoever has set it, and each gateway of the
   standby that answers has to say that it is not draining. Batch workers count a mark for two
   hours from their first reading of it, and those that miss the change from an old mark to a
   new one go on counting from the old one.
3. Each VM gets the mark that a release writes before it replaces a gateway, and each gateway
   that answers has to say that it is draining. It says so once it has read the mark. Then
   HAND_OVER_SECONDS begin.
4. All of 1. is asked again, and a key that was seen in 1. to 3. still counts. A gateway of
   the standby that now says that it is not draining stops the run, whatever it says next. Not
   more than five minutes after the look that proves it, the VMs are deleted by name, by the
   one deletion of tools/relieve-mig-stockout.py, if each is one that this run has marked and
   still has the mark. Then the group has to be empty. The group itself, its template and its
   autoscaler stay.

What the time is for: batch workers that have read the mark leave to other gateways most of
what they have not begun, and work off what they have (docs/design/batch-api.md, "When a
release replaces a gateway"). HAND_OVER_SECONDS is longer than a gateway waits for the answer
of most providers (ten minutes, enclave-go/internal/llm/http_client.go). Nothing here asks
whether the workers are done. A request that is still in work at the deletion is broken off,
as a release would break it off. Nor does the signed answer say whether the workers heed the
mark: those of an image from before the hand-over take new requests until they are deleted.

A gateway that gives no signed answer goes only with --silent true, and only if it gives none
in the whole run: one that answers at one of the four times and not at another, or whose answers
show that it has started anew in between, stops the run. To let a silent one go is a person's
decision (docs/runbooks/enclave-deploy-debugging.md, section 11). Whether it has read the mark,
or has started anew since, cannot be told either. The answer of an image that the custody list
does not name does not verify.

Each proof after the first has to find the VMs that the first one has found, by their ids.
Another VM, or one less, stops the run. And each VM of the last listing has to be one of them.
A slot of the group that has no VM in that listing goes by its name with the others, also one
that has lost its VM during the run. If the first listing after the wait shows no VM, the last
proof and the look at whom the group serves are skipped, but the slots are still listed again
before they are deleted by name. A slot can get a VM in the seconds between the last listing and
the deletion. Such a VM goes without a mark and without a proof: it has not had the time to
start a gateway, so it has neither a key nor work.

Exit status: 0, the group has no VM; 2, nothing was changed; 1, it failed after it had begun
to change something, so run it again.

The workflow "Relieve enclave MIG zone stockout" runs this in its mode remove-standby. It waits
in the releases' queue, and it lets its runner in to port 443 of the standby. Its job ends
after 90 minutes, so the marks still count at the deletion.
"""

from __future__ import annotations

import argparse
import functools
import importlib.util
import os
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import removal_check

_spec = importlib.util.spec_from_file_location("relief", Path(__file__).with_name("relieve-mig-stockout.py"))
assert _spec and _spec.loader
relief = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(relief)

gate = removal_check.gate
# As in tools/stage_central_bc.py, which needs PyYAML.
GROUP, REGION, TAG = "tr-central-bc-standby", "us-central1", "tr-central-bc-qualification"
HAND_OVER_SECONDS = 15 * 60
STABLE_SECONDS = 15 * 60


class Unfit(Exception):
    """The standby cannot be shut down as it is."""


def log(message: str) -> None:
    print(f"[remove-standby] {message}", file=sys.stderr, flush=True)


class Standby(relief.Group):
    """The group. ``changed`` says whether this run has tried to change anything."""

    changed = False

    def __init__(self) -> None:
        super().__init__(GROUP, REGION)

    def members(self) -> tuple[list[gate.Member], list[str]]:
        """Its VMs, and the names of its slots that have none. Raises unless the group's list and the project's
        agree, and if DNS could name one of the VMs."""
        rows = {(row["zone"].rsplit("/", 1)[-1], row["name"], str(row["id"])): row for row in gate.cloud(
            ["instances", "list", f"--filter=name~^{GROUP}-", f"--limit={gate.MAX_INSTANCES}"])}
        members, vacant = [], []
        for slot in self.instances():
            if not slot["id"] and not slot["status"]:  # as in relief._delete
                vacant.append(slot["name"])
                continue
            row = rows.pop((slot["zone"], slot["name"], slot["id"]), None)
            if row is None:
                raise Unfit(f"{slot['name']} is in the group and not in the list of the project's VMs")
            if row["tags"]["items"] != [TAG]:
                raise Unfit(f"{slot['name']} has other network tags than {TAG}, so DNS could name it")
            addresses = [config["natIP"] for interface in row["networkInterfaces"]
                         for config in interface.get("accessConfigs", []) if config.get("natIP")]
            marks = [item.get("value", "") for item in row["metadata"].get("items", []) if item["key"] == gate.DRAIN]
            vm = gate.release.Instance(slot["name"], next(iter(addresses), None), slot["id"], slot["zone"])
            # Without a template the proof does not take it for a gateway that stays.
            members.append(gate.Member(vm, REGION, "", slot["action"], next(iter(marks), None)))
        if rows:
            raise Unfit(f"{sorted(name for _, name, _ in rows)} are named like the group's VMs and are not in it")
        return members, vacant

    def serving_nobody(self) -> list[gate.Member]:
        """Its VMs. Raises unless the group serves nobody and no autoscaler can add a VM."""
        if GROUP in gate.REGIONS.values():
            raise Unfit(f"{GROUP} is in the inventory, so it is a serving group and no standby")
        described = self.describe()
        if relief._autoscaled(described) and (
                (described.get("autoscaler") or {}).get("autoscalingPolicy", {}).get("mode") != "OFF"):
            raise Unfit("the group has an autoscaler that does not read as off, so it could add a VM")
        services = gate.cloud(["backend-services", "list"])
        if not services:
            raise Unfit("the balancer's backend services could not be read")
        if any(backend["group"].endswith(f"/instanceGroups/{GROUP}")
               for service in services for backend in service.get("backends", [])):
            raise Unfit("the group is behind the balancer")
        return self.members()[0]

    def and_the_inventory(self) -> gate.Fleet:
        """The gateways of the inventory and those of the standby."""
        fleet = removal_check.inventory()
        members, fleet.without_vm[GROUP] = self.members()
        fleet.members.update((member.key, member) for member in members)
        return fleet

    def mark(self, member: gate.Member, value: str | None) -> None:
        self.changed = True
        gate.metadata(member, value)

    def delete(self, names: list[str]) -> None:
        self.changed = True
        super().delete(names)


def shut_down(group: Standby, prove: Callable[..., Any], value: str) -> list[str]:
    """Return the names of what is gone. ``prove`` is that of tools/removal_check.py, ``value`` this run's mark."""
    names, size = sorted(slot["name"] for slot in group.instances()), int(group.describe()["targetSize"])
    if len(names) != size:
        raise Unfit(f"the size of the group reads {size} and it lists {names}, so something is changing it")
    if not names:
        return names
    group.serving_nobody()
    _, proven = prove(names)

    def the_same(vms: set[tuple[str, str, str]]) -> None:
        if vms != proven:
            raise Unfit("the group has other VMs now than in the first proof, so something is changing it")

    def ask(**wanted: Any) -> tuple[float, set[tuple[str, str, str]]]:
        looked, about = prove(names, **wanted)
        the_same(about)
        return looked, about

    members, _ = group.members()
    the_same({(member.vm.zone, member.vm.name, member.vm.instance_id) for member in members})
    for member in members:
        if member.drain is not None:
            group.mark(member, None)
            log(f"took away the mark that {member.vm.name} had")
    ask(draining=0, later=True)
    for member in members:
        group.mark(member, value)
    log(f"marked {[member.vm.name for member in members]}")
    ask(draining=1, later=True)
    log(f"they have {HAND_OVER_SECONDS // 60} minutes now")
    time.sleep(HAND_OVER_SECONDS)

    marked = {member.key for member in members}

    def once_more() -> None:
        if other := sorted(member.vm.name for member in group.serving_nobody()
                           if member.key not in marked or member.drain != value):
            raise Unfit(f"{other} are not the VMs that this run has marked, or have lost the mark")

    relief._delete(group, names, False, once_more, lambda *_: ask(draining=1))
    group.wait_until_stable(STABLE_SECONDS)
    if left := [slot["name"] for slot in group.instances()]:
        raise Unfit(f"the group still lists {left}")
    return names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    parser.add_argument("--run-id", required=True, type=int, help="the workflow run, which the mark names")
    parser.add_argument("--silent", choices=("true", "false"), default="false",
                        help="true: a VM that gives no signed answer goes all the same, "
                             "and a sealing key that only it still holds is lost with it")
    args = parser.parse_args(argv)
    os.environ["CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR"] = "false"  # a listing that lacks a place fails
    group = Standby()
    prove = functools.partial(removal_check.prove, silent=args.silent == "true", log=log,
                              read=group.and_the_inventory, run=removal_check.Run())
    try:
        names = shut_down(group, prove, f"release:{args.run_id}")
    except Exception as problem:
        what = f"{type(problem).__name__}: {problem}"
        if not group.changed:
            log(f"REFUSED, nothing was changed: {what}")
            return 2
        log(f"FAILED: {what}. Run this again for the VMs that the group still has, but not with --silent true while "
            "too few hold a key that this log names.")
        return 1
    log(f"{names} are gone, and the group is empty" if names else "the standby has no VM")
    return 0


if __name__ == "__main__":
    sys.exit(main())
