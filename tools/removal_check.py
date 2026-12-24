#!/usr/bin/env python3
"""Before gateways are deleted by name: is every sealing key held by two that stay?

A sealed batch can be opened only with the key of its epoch, and only the
gateways hold those keys. A release replaces gateways under checks of its own
(tools/release_continuity.py). Outside a release tools/relieve-mig-stockout.py
deletes them, and it calls ``prove`` first. This module changes nothing.

A look reads which VMs are to go and the inventory. The release's own code then asks
every gateway of the inventory that it can reach for a fresh signed proof of the
keys it holds, and waits thirty seconds for the answers. There are five looks at
most, with thirty seconds between them. Two things have to hold in one of them:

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

A look that could not read the VMs or the inventory, or that found no custody list
which verifies on both trust hosts, does not count. One that breaks off while the
answers come in ends the check: it may have seen a proof.

Two holders are asked for, and not one, because what happens after the look is not
seen: one of them can be lost before the deletion. The tool asks for the deletion
within five minutes of the look. The last look begins at most fifteen minutes after
the first. A key that a gateway makes after its answer is offered to clients thirty
minutes later at the earliest (enclave-go/internal/custody/spread.go).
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
LAST_LOOK_SECONDS = 15 * 60


class NotProven(Exception):
    """Nothing may be deleted."""


def lacking(stay, seen):
    """The keys that too few of the gateways that stay hold, by their answers in this look."""
    found, now = [], time.time()
    for epoch, open_until in sorted(seen.items()):
        held = sum(epoch in answer["epochs"] for answer in stay)
        if held < HOLDERS and now < open_until:
            until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(open_until))
            found.append(f"epoch {epoch}: {held} of the gateways that stay hold its key, {HOLDERS} are needed until {until}")
    return found


def prove(names, vms, *, silent, log):
    """Return when the look that proves it began (time.monotonic) and the VMs it was about, or raise NotProven.

    ``names`` are those of the deletion. ``vms()`` reads which VMs have them now, as (zone, name, id).
    """
    reader, seen, heard, shown = gate.ProofReader(), {}, set(), Counter()
    looks, found, began = 0, ["the inventory or the custody list could not be read"], time.monotonic()
    for attempt in range(TRIES):
        if attempt:
            time.sleep(PAUSE_SECONDS)
        looked = time.monotonic()
        if looked - began > LAST_LOOK_SECONDS:
            break
        try:
            going = vms()
            if not going:
                return looked, going
            fleet = gate.inventory(strict=False)
        except Exception as error:
            log(f"this look could not read the inventory and does not count: {type(error).__name__}: {error}")
            continue
        try:
            rows, lists = reader.collect(fleet.members, secrets.token_hex(32), gate.ROUND_SECONDS, custody=True)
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
        # A name of the deletion never stays, whatever VM has it by now.
        stay = [answers[key] for key, member in fleet.members.items()
                if key in answers and answers[key]["draining"] == 0 and member.vm.name not in names
                and continuity._settled(member, fleet.targets)]
        found = lacking(stay, seen)
        heard |= answers.keys()
        if len(stay) >= HOLDERS:
            # Where hardly any gateway answers, the silence of one says nothing about it.
            shown.update(fleet.members.keys())
        for zone, name, vm in sorted(going):
            key = f"{zone}/{vm}"
            if key in heard:
                continue
            if key not in fleet.members:
                found.append(f"{name} in {zone} is to go and is not in the inventory")
            elif not silent:
                found.append(f"{name} is to go and gives no signed answer, so which keys it holds cannot be told; "
                             "only the input `silent` lets it go")
            elif shown[key] < LOOKS:
                found.append(f"{name} gave no signed answer in {shown[key]} looks in which {HOLDERS} gateways "
                             f"that stay did, {LOOKS} are needed")
        if not found:
            return looked, going
        for problem in found:
            log(problem)
        if looks == LOOKS:
            break
    raise NotProven("; ".join(found))
