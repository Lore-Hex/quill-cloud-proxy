#!/usr/bin/env python3
"""Before a gateway is deleted by name: do two that stay hold every sealing key?

A sealed batch can be opened only with the key of its epoch, and only the
gateways hold those keys. A release replaces gateways under checks of its own
(tools/release_continuity.py). Outside a release tools/relieve-mig-stockout.py
deletes them, and it calls ``prove`` first. This module changes nothing.

A look reads the inventory and asks every gateway in it for a fresh signed proof
of the keys it holds, with the release's own code. A look that broke off, or that
found no custody list which verifies on both trust hosts, does not count. There
are five looks at most. Two things have to hold in one of them:

* Two gateways that stay hold every key that any gateway has proven in this look
  or an earlier one, except a key whose open window has ended. A gateway counts as
  one that stays only while nothing is replacing or draining it.
* Every gateway that is to go has given a signed answer, now or in an earlier
  look. Which keys one holds that gives none cannot be told. Only a person can
  let it go all the same (``silent``). It then goes after five looks in which it
  gave no answer, and a key that only it still holds is lost with it.

A key made after a gateway's answer is not looked for. A gateway offers a new key
to clients only thirty minutes after it was made
(enclave-go/internal/custody/spread.go). The last look begins at most fifteen
minutes after the first, and the tool deletes within five minutes of it.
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


def lacking(fleet, answers, leaving, seen):
    """What the gateways that stay lack in this look; empty when they lack nothing."""
    stay = [answer for key, answer in answers.items()
            if key not in leaving and answer["draining"] == 0
            and continuity._settled(fleet.members[key], fleet.targets)]
    found = []
    if len(stay) < HOLDERS:
        found.append(f"{len(stay)} of the gateways that stay gave a signed answer, {HOLDERS} are needed")
    now = time.time()
    for epoch, open_until in sorted(seen.items()):
        held = sum(epoch in answer["epochs"] for answer in stay)
        if held < HOLDERS and now < open_until:
            found.append(f"epoch {epoch}: {held} of the gateways that stay hold its key, {HOLDERS} are needed")
    return found


def prove(going, *, silent, log):
    """Return when the look began that proves it (time.monotonic), or raise NotProven.

    ``going`` has the (zone, name) of every gateway that is to go.
    """
    reader, seen, heard, unheard = gate.ProofReader(), {}, set(), Counter()
    looks, found, began = 0, ["the inventory or the custody list could not be read"], time.monotonic()
    for attempt in range(TRIES):
        if attempt:
            time.sleep(PAUSE_SECONDS)
        looked = time.monotonic()
        if looked - began > LAST_LOOK_SECONDS:
            break
        try:
            fleet = gate.inventory(strict=False)
            rows, lists = reader.collect(fleet.members, secrets.token_hex(32), gate.ROUND_SECONDS, custody=True)
        except gate.EpochConflict as conflict:  # about the fleet, not a read that failed
            raise NotProven(str(conflict)) from conflict
        except Exception as error:
            log(f"this look broke off and does not count: {type(error).__name__}: {error}")
            continue
        if lists is None:
            log("this look found no custody list that verifies on both trust hosts and does not count")
            continue
        looks += 1
        answers = {key: answer for key, answer in rows.items() if answer}
        for answer in answers.values():
            for epoch, open_until in answer["open_not_after"].items():
                seen[epoch] = max(open_until, seen.get(epoch, 0))
        leaving = {key: member.vm for key, member in fleet.members.items()
                   if (member.vm.zone, member.vm.name) in going}
        heard |= leaving.keys() & answers.keys()
        unheard.update(leaving.keys() - answers.keys())
        found = lacking(fleet, answers, leaving, seen)
        for zone, name in sorted(going - {(vm.zone, vm.name) for vm in leaving.values()}):
            found.append(f"{name} in {zone} is to go and is not in the inventory")
        for key in sorted(leaving.keys() - heard):
            if not silent:
                found.append(f"{leaving[key].name} is to go and gives no signed answer, so which keys it holds "
                             "cannot be told; only the input `silent` lets it go")
            elif unheard[key] < LOOKS:
                found.append(f"{leaving[key].name} gave no signed answer in {unheard[key]} looks, {LOOKS} are needed")
        if not found:
            return looked
        for problem in found:
            log(problem)
        if looks == LOOKS:
            break
    raise NotProven("; ".join(found))
