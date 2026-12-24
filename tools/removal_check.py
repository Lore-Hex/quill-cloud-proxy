#!/usr/bin/env python3
"""Before a gateway is removed by name: do those that stay hold every sealing key?

A sealed batch can be opened only with the key of its epoch, and only the
gateways hold those keys. A release replaces gateways under checks of its own
(tools/release_continuity.py). Outside a release a gateway is removed only by
name, and only straight after this check has passed
(docs/runbooks/enclave-deploy-debugging.md, section 11):

  removal_check.py --zone us-central1-c       every gateway in the zone goes
  removal_check.py quill-enclave-mig-us-ab12  the gateways named here go
  removal_check.py                            no gateway goes: what is to be
                                              removed is another machine

It reads the inventory and asks every gateway for a fresh signed proof of the
keys it holds, as the release's checks do. It passes when two gateways that
stay hold every key that any gateway has proven. A gateway counts as one that
stays only while nothing is replacing or draining it, also after a release that
failed. It changes nothing.

A gateway that is to go may be broken and give no answer that verifies. No
release can start while it is there, so it has to be removable, and what it
alone holds cannot be told. If it stays silent through all five looks, more is
asked of the others: every gateway that stays and answers has to hold every key
that any has proven. A gateway starts to offer a key to clients only when it
knows of a holder in every region it hears from. So a key that clients have used
is then among the proven ones, unless the silent gateway was cut off from all
others when it began to offer it.

A key that is made after the check is no concern of it. A gateway offers a new
key to clients only after holding it for thirty minutes, so no batch is sealed
to it when its maker goes.
"""

from __future__ import annotations

import argparse
import secrets
import sys
import time

try:
    from tools import release_continuity as continuity
except ModuleNotFoundError:
    import release_continuity as continuity

gate = continuity.gate
HOLDERS = 2
ROUNDS = 5
PAUSE_SECONDS = 30


def leaving(fleet, zone, names):
    """The inventory's keys of the gateways that are to go."""
    chosen = {key for key, member in fleet.members.items()
              if member.vm.zone == zone or member.vm.name in names}
    missing = names - {fleet.members[key].vm.name for key in chosen}
    if missing or (zone and not any(fleet.members[key].vm.zone == zone for key in chosen)):
        raise ValueError(f"no such gateway: {sorted(missing) or zone}")
    return chosen


def problems(fleet, answers, going):
    """What speaks against removing the gateways ``going``; empty when nothing does."""
    stay = [answer for key, answer in answers.items()
            if key not in going and answer["draining"] == 0
            and continuity._settled(fleet.members[key], fleet.targets)]
    found = []
    if len(stay) < HOLDERS:
        found.append(f"{len(stay)} of the gateways that stay gave a verified answer, {HOLDERS} are needed")
    needed = max(HOLDERS, len(stay)) if going - answers.keys() else HOLDERS
    for epoch in sorted({epoch for answer in answers.values() for epoch in answer["epochs"]}):
        held = sum(epoch in answer["epochs"] for answer in stay)
        if held < needed:
            found.append(f"epoch {epoch}: {held} of the gateways that stay hold its key, {needed} are needed")
    return found


def look(reader, zone, names, known):
    """One look: what speaks against the removal, and who is to go and has said nothing yet.

    ``known`` keeps the last answer of each gateway that is to go, so a key that
    it has proven once counts even if it says nothing in a later look.
    """
    fleet = gate.inventory(strict=False)
    going = leaving(fleet, zone, names)
    rows, _ = reader.collect(fleet.members, secrets.token_hex(32), gate.ROUND_SECONDS, custody=True)
    answers = {key: answer for key, answer in rows.items() if answer}
    known.update({key: answers[key] for key in going & answers.keys()})
    answers.update({key: known[key] for key in going & known.keys()})
    return problems(fleet, answers, going), sorted(fleet.members[key].vm.name for key in going - answers.keys())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("names", nargs="*", metavar="NAME", help="a gateway that is to go")
    parser.add_argument("--zone", help="every gateway in this zone is to go")
    args = parser.parse_args(argv)
    reader, known, whole = gate.ProofReader(), {}, True
    for left in reversed(range(ROUNDS)):
        try:
            found, silent = look(reader, args.zone, set(args.names), known)
        except Exception as error:  # a read that broke off proves nothing
            found, silent, whole = [f"the look broke off: {type(error).__name__}: {error}"], [], False
        for name in silent:
            print(f"{name} is to go and has given no verified answer", file=sys.stderr)
        for problem in found:
            print(problem, file=sys.stderr)
        if not found and not (silent and (left or not whole)):
            who = "every gateway that stays and answers holds" if silent else f"{HOLDERS} gateways that stay hold"
            print(f"{who} every sealing key that was proven")
            return 0
        if left:
            time.sleep(PAUSE_SECONDS)
    print("REFUSED: remove nothing", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
