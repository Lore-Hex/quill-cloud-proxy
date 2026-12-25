#!/usr/bin/env python3
"""Before gateways are deleted by name: is every sealing key held by two that stay?

A sealed batch can be opened only with the key of its epoch, and only the
gateways hold those keys. A release replaces gateways under checks of its own
(tools/release_continuity.py). Outside a release tools/relieve-mig-stockout.py
deletes them, for tools/remove_standby.py too, and ``prove`` is called first. This
module changes nothing.

A look reads the inventory once and finds the names of the deletion in it. The
release's own code then asks every gateway of the inventory that it can reach for a
fresh signed proof of the keys it holds, and waits thirty seconds for the answers.
(The standby is in no inventory: its tool hands in a reading that has its VMs too.)
Two things have to hold in one of at most five looks:

* Every key that a gateway has proven in this look or an earlier one is held by two
  gateways that stay, except a key whose open window has ended. The two can be
  others for each key. A gateway counts as one that stays only while nothing is
  replacing or draining it.
* Every VM that is to go has given an answer that verifies, now or in an earlier
  look. Which keys one holds that gives none, or cannot be asked, cannot be told.
  Only a person can let it go all the same (``silent``). It then goes after five
  looks in which it gave no such answer and two gateways that stay did, and a key
  that only it still holds is lost with it.

When no VM is left to go, there is nothing to prove.

A look does not count when the inventory cannot be read, when no group in it lists a
name of the deletion, or when no custody list verifies on both trust hosts. There are
ten tries at most. One that breaks off while the answers come in ends the check: it
may have seen a proof.

Two holders are asked for, and not one, because what happens after the look is not
seen: one of them can be lost before the deletion, which the tool asks for within
five minutes of the look. A key that a gateway makes after its answer is offered to
clients thirty minutes later at the earliest (enclave-go/internal/custody/spread.go).
"""

from __future__ import annotations

import secrets
import time
from collections import Counter

try:
    from tools import release_continuity as continuity
except ModuleNotFoundError:
    import release_continuity as continuity

gate = continuity.gate
HOLDERS = 2
LOOKS, TRIES, PAUSE_SECONDS = 5, 10, 30


class NotProven(Exception):
    """Nothing may be deleted."""


class Run:
    """What tools/remove_standby.py hands from one proof of a run to the next."""

    def __init__(self):
        self.seen = {}  # the keys that were seen, and until when each counts
        self.boots = {}  # by which boot each VM that is to go answers. None: it went without an answer


def lacking(stay, seen):
    """The keys that too few of the gateways that stay hold, by their answers in this look."""
    found, now = [], time.time()
    for epoch, open_until in sorted(seen.items()):
        held = sum(epoch in answer["epochs"] for answer in stay)
        if held < HOLDERS and now < open_until:
            until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(open_until))
            found.append(f"epoch {epoch}: {held} of the gateways that stay hold its key, {HOLDERS} are needed until {until}")
    return found


def inventory():
    """The gateways of the inventory. A group that cannot be read costs its holders and no more."""
    return gate.inventory(strict=False)


def prove(names, *, silent, log, read=inventory, draining=None, later=False, run=None):
    """Return when the look that proves it began (time.monotonic) and the VMs that it
    found under these names, as (zone, name, id), or raise NotProven.

    The other arguments are for tools/remove_standby.py. ``read`` gives a look its gateways.
    ``draining`` (0 or 1) is what each VM that is to go has to say, whenever it answers, on
    whether it is draining. With ``later`` it may have said otherwise before. In all calls with
    the same ``run`` a key counts from the first look that has seen it, and each VM that is to
    go answers in every call and always from the same boot, or in none of them."""
    seen, boots = (run.seen, run.boots) if run else ({}, {})
    reader, said, shown = gate.ProofReader(), {}, Counter()
    looks, found = 0, ["no look could be made"]
    for attempt in range(TRIES):
        if attempt:
            time.sleep(PAUSE_SECONDS)
        looked = time.monotonic()
        try:
            fleet = read()
        except Exception as error:
            log(f"this look could not read the inventory and does not count: {type(error).__name__}: {error}")
            continue
        # The inventory calls the action of a VM UNKNOWN when no group that it could read lists it.
        going = {key: member.vm for key, member in fleet.members.items()
                 if member.vm.name in names and member.action != "UNKNOWN"}
        listed = {vm.name for vm in going.values()}.union(*fleet.without_vm.values())
        if unlisted := sorted(set(names) - listed):
            log(f"this look found no group that lists {unlisted} and does not count")
            continue
        if not going:
            return looked, set()
        try:
            rows, lists = reader.collect(fleet.members, secrets.token_hex(32), gate.ROUND_SECONDS, custody=True,
                                         include_boot_id=run is not None)
        except Exception as error:
            raise NotProven(f"the answers could not be collected: {type(error).__name__}: {error}") from error
        if lists is None:
            log("this look found no custody list that verifies on both trust hosts and does not count")
            continue
        looks += 1
        answers = {key: answer for key, answer in rows.items() if answer}
        for answer in answers.values():
            for epoch, open_until in answer["open_not_after"].items():
                seen[epoch] = max(open_until, seen.get(epoch, 0))
        stay = [answers[key] for key, member in fleet.members.items()
                if key in answers and answers[key]["draining"] == 0 and member.vm.name not in names
                and continuity._settled(member, fleet.targets)]
        found, anew = lacking(stay, seen), []
        for key, answer in answers.items():
            if later or said.get(key, draining) == draining:
                said[key] = answer["draining"]
            if run and key in going and boots.setdefault(key, answer["boot_id"]) != answer["boot_id"]:
                anew.append(f"{going[key].name} gave no signed answer earlier in this run, or has started anew since")
        if len(stay) >= HOLDERS:
            # Where hardly any gateway answers, the silence of one says nothing about it.
            shown.update(going.keys())
        for key, vm in sorted(going.items()):
            if key in said:
                if draining not in (None, said[key]):
                    found.append(f"{vm.name} has said that it is {'not ' if draining else ''}draining")
                continue
            if boots.get(key):
                found.append(f"{vm.name} gave a signed answer earlier in this run and gives none now")
            elif not silent:
                found.append(f"{vm.name} is to go and gives no signed answer, so which keys it holds cannot be told; "
                             "only the input `silent` lets it go")
            elif shown[key] < LOOKS:
                found.append(f"{vm.name} gave no signed answer in {shown[key]} looks in which {HOLDERS} gateways "
                             f"that stay did, {LOOKS} are needed")
        if anew:  # nothing that comes later can mend this, but the next run has to know of a key that too few hold
            raise NotProven("; ".join(anew + found))
        if not found:
            boots.update((key, None) for key in going.keys() - boots.keys())
            return looked, {(vm.zone, vm.name, vm.instance_id) for vm in going.values()}
        for problem in found:
            log(problem)
        if looks == LOOKS:
            break
    raise NotProven("; ".join(found))
