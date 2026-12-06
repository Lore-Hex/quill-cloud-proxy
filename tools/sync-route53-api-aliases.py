#!/usr/bin/env python3
"""Mirror attested canonical API membership into independent Route53 zones.

Backup domains intentionally use direct A records rather than CNAMEs to a
TrustedRouter or QuillRouter hostname. If either canonical domain is unavailable,
existing clients can still resolve and connect to the attested enclave fleet.

The GCP reconciler remains the health authority: it publishes only instances
that pass live attestation. This script copies that already-gated IP set into
Route53 and freezes the last-good records if the source is missing or too small.

What it copies is bound to the drains it was published under. The reconcile
pass run before the copy, in the same job, hands over what it published in
each record and the drains it published under (gcp_gateway_balancer.
read_membership; every caller names a new file for each pass,
tools/enclave-rollout-drain-lib.sh). From a source record the copy takes only
what that pass published in it and the record still holds (source_copy), and
before each write it reads the drains again and stops if they are not the
ones the pass published under (check_drains): a drain set after the pass is
not undone by a copy of what the source held before it, policy names
included. A source the pass published nothing current in (no handover, one
older than ten minutes, or a record the pass did not reconcile, as the
canonical record below the floor) is not copied: its backup names keep what
they hold (NoMembership). Every other source is still copied: each source,
and each name, on its own.

The reconciler has a setting that can publish the gateway load balancer's
address under the canonical names (tools/reconcile-enclave-dns.py: `off`,
`mixed` or `only`). The backup names never take that address, in any
setting: they stay on attested instance addresses, so that a client of a
backup domain reaches the enclave fleet without Google's front end, which is
what they are for. The address is read by resource name at the start of
every run, whatever the setting (a canonical record can still hold it after
the way back to `off`), and left out of every copy. A source that holds it
beside instance addresses is copied without it, and must still hold
MIN_HEALTHY. A source that is the balancer's address alone (`only`) is
replaced by the attested membership the same pass handed over: the
instances that attested in that pass, less excluded and drained regions,
each listed by its own group as staying. With none handed over the source
is not copied (NoMembership). If the address cannot be read, the ordinary
source is refused, since any of its addresses could be the balancer's,
unless the pass ran with the setting `off`, as its handover says: such a
pass publishes only attested instances, so what it published holds no
address of the balancer's, and the copy, which takes nothing else, goes on
with no address printed. After an `off` pass the address is read once,
within REDACTION_READ_SECONDS; after any other, or none, with the retries.
Any other single address is still "too small". Every gcloud and aws
command is stopped after a time limit (run_json), so that none can hold up
the copy, the withdrawal after it, or the job.

The balancer's address is never printed: it is redacted where it appears,
and with it unreadable every address list is replaced by a count (shown).
What a run raises is raised again redacted (main): with every IPv4
address until the address is read, or if it cannot be.
And the balancer's address leaves every backup name that still holds it
even when nothing else is copied (follow_withdrawal): a name copied while
the copy still carried it, or one a refused or failed copy did not reach.
That change holds only if the name still holds what it was read as, so a
copy that wrote the name in between is never undone by it; the name is read
again instead.
Every caller that runs this after a reconcile pass runs `--withdrawal-only`
after one that failed, and after a full copy that failed
(tools/enclave-rollout-drain-lib.sh, reconcile_and_copy_backup_dns).

Exit status: 0 when every source was copied; NOTHING_HANDED_OVER_STATUS when the
only sources not copied are ones the pass published nothing current in, and
everything else (every other copy, the withdrawal, the certificate
delegations) succeeded; 1 or a raised failure for anything else, a handover
that is there and cannot be used included.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
import time
import traceback
from typing import Any, Callable, NamedTuple, NoReturn

import gcp_gateway_balancer as balancer
from cloud_dns_records import identity, listed_record, members, record_ips, unique

PROJECT = "quill-cloud-proxy"
SOURCE_ZONE = "trustedrouter-com"
SOURCE_RECORD = "api.trustedrouter.com."
CONFIDENTIAL_SOURCE_RECORD = "api.confidential.trustedrouter.com."
TRUSTED_SOURCE_RECORD = "api.trusted.trustedrouter.com."
POLICY_SOURCES = {CONFIDENTIAL_SOURCE_RECORD, TRUSTED_SOURCE_RECORD}
TTL = 60
MIN_HEALTHY = 2
# Every gcloud and aws command this runs is stopped after this long, and is
# then a command that failed (run_json): one that hangs never holds up the
# copy, the withdrawal after it, or the job, whose workflow sets no time limit
# of its own (.github/workflows/reconcile-enclave-dns.yml).
COMMAND_TIMEOUT_SECONDS = 60.0
# The read of the balancer's address after a reconcile pass that ran with the
# setting `off`: one attempt, stopped after this long (the reconciler's
# start-of-run read has the same bound). Past it, or if it fails, the copy
# goes on and prints no address (_read_balancer_view, source_copy).
REDACTION_READ_SECONDS = 10.0


class AliasRecord(NamedTuple):
    zone_id: str
    name: str
    source: str = SOURCE_RECORD


ALIASES = (
    AliasRecord("Z09662142UE0IQL51B13V", "api.confidential.allyrouter.com.", CONFIDENTIAL_SOURCE_RECORD),
    AliasRecord("Z00893363GIOMU7Z8647K", "api.confidential.uptimerouter.com.", CONFIDENTIAL_SOURCE_RECORD),
    AliasRecord("Z09662142UE0IQL51B13V", "api.allyrouter.com."),
    AliasRecord("Z00893363GIOMU7Z8647K", "api.uptimerouter.com."),
    AliasRecord("Z09662142UE0IQL51B13V", "api.trusted.allyrouter.com.", TRUSTED_SOURCE_RECORD),
    AliasRecord("Z00893363GIOMU7Z8647K", "api.trusted.uptimerouter.com.", TRUSTED_SOURCE_RECORD),
)


def run_json(command: list[str], *, timeout: float | None = None) -> Any:
    """One gcloud or aws command's JSON answer.

    Both answer every command this runs with JSON, never with nothing: an
    empty answer is a command that failed (RuntimeError), as one that is
    not JSON is. So is one still running after `timeout` seconds
    (COMMAND_TIMEOUT_SECONDS when not given), which is stopped: no command
    runs without a time limit. Reads try it again
    (_read_json_with_retries); a write is never sent twice.
    """
    limit = COMMAND_TIMEOUT_SECONDS if timeout is None else timeout
    try:
        result = subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=limit,
        )
    except subprocess.TimeoutExpired:
        # Not chained, for the reason below: TimeoutExpired names the whole
        # command too. A write that ran out of time may still land; the run
        # fails, and the withdrawal reads every name again.
        raise RuntimeError(f"{' '.join(command[:3])} did not finish within {limit:g} s") from None
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "no command output").strip()
        operation = " ".join(command[:3])
        # Not chained: the CalledProcessError names the whole command, and a
        # Route 53 change batch can carry the balancer's address, which the
        # traceback of a failure re-raised by main() would then print.
        raise RuntimeError(
            f"{operation} failed with exit {exc.returncode}: {detail}"
        ) from None
    operation = " ".join(command[:3])
    if not (result.stdout and result.stdout.strip()):
        raise RuntimeError(f"{operation} returned nothing")
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        # Not chained: the error's message quotes the answer.
        raise RuntimeError(f"{operation} returned invalid JSON") from None


def normalized_ipv4(
    values: list[object],
    *,
    minimum: int = MIN_HEALTHY,
) -> list[str]:
    addresses: set[str] = set()
    for value in values:
        try:
            address = ipaddress.ip_address(str(value).strip())
        except ValueError as exc:
            raise ValueError(f"invalid API address: {value!r}") from exc
        if address.version != 4 or address.is_private or address.is_loopback:
            raise ValueError(f"API address must be public IPv4: {address}")
        addresses.add(str(address))
    result = sorted(addresses, key=lambda value: int(ipaddress.ip_address(value)))
    if len(result) < minimum:
        raise ValueError(
            f"only {len(result)} healthy API addresses; refusing to replace last-good DNS"
        )
    return result


class BalancerView(NamedTuple):
    # The balancer's address, read in every setting; None when it could not
    # be read (or, before the first source is read, not yet read).
    address: str | None
    # False when it could not be read: no address is printed then, because
    # any one of them could be the balancer's.
    printable: bool
    # The reconcile pass before this copy ran with the setting `off`, as its
    # handover says (_handed_over_off): it published only attested instances,
    # so what is copied from what it published (source_copy) holds no address
    # of the balancer's, read or not.
    after_off: bool = False


class NoMembership(ValueError):
    """The reconcile pass before this copy published nothing current that a
    source's copy could take: no handover, a record it did not reconcile, or
    no attested membership for a source that is the balancer's address alone."""


# The status of a copy that copied every source but the ones the reconcile
# pass before it published nothing current in (NoMembership: no handover, a
# record it did not reconcile, or no attested membership for a source that
# is the balancer's address alone), after every other copy and the
# withdrawal succeeded: those names keep what they held, less the
# balancer's address. The secondary rolls go on after it, except at the
# step that drains the region they roll (enclave-rollout-drain-lib.sh,
# reconcile_and_copy_backup_dns_going_on). Not 4: that is the reconciler's
# status for a pass whose one failure is its gateway membership records
# (reconcile-enclave-dns.py, MEMBERSHIP_FAILED_STATUS), and the library
# returns a pass's status and a copy's from the same functions.
NOTHING_HANDED_OVER_STATUS = 5


class DrainsMoved(ValueError):
    """The drains are not, or cannot be shown to be, the ones a copy was made under."""


class Drains(NamedTuple):
    """The drains a copy was made under, and what it was made from."""

    regions: frozenset[str]
    # The source record whose copy the reconcile pass published under them;
    # None for the attested membership, computed under them.
    source: str | None = None


_UNPRINTABLE = BalancerView(None, False)
# Read once per run (balancer_view). Until it is, nothing is known of the
# balancer's address, and what is printed is printed as with it unreadable.
_VIEW: list[BalancerView] = []
# The balancer's address as --withdrawal-only read it (withdrawal_only); empty
# until then. main() redacts what that run raises with it.
_WITHDRAWAL_ADDRESS: list[str] = []


# How many times a read is tried (_read_json_with_retries).
READ_ATTEMPTS = 3


def _read_json_with_retries(command: list[str], attempts: int = READ_ATTEMPTS,
                            timeout: float | None = None) -> Any:
    """run_json, tried `attempts` times, each within `timeout` (run_json's)."""
    for attempt in range(1, attempts + 1):
        try:
            return run_json(command, timeout=timeout)
        except RuntimeError:
            if attempt == attempts:
                raise
            time.sleep(float(attempt))


def listed_source(record: str, record_type: str) -> dict | None:
    """The Cloud DNS record set `record` of `record_type`, read now; None
    only if gcloud lists none.

    Read by the one rule every tool here reads a record set by
    (cloud_dns_records.listed_record): an answer that is empty, not a list
    of record sets, names the record twice, or gives it no values raises
    ValueError, never "absent". What it held is not said.
    """
    rows = _read_json_with_retries(_source_command(record, record_type))
    try:
        return listed_record(rows, record, record_type)
    except ValueError as exc:
        raise ValueError(f"the {record_type} record {record} could not be read: {exc}") from None


def _source_command(record: str, record_type: str = "A") -> list[str]:
    return ["gcloud", "dns", "record-sets", "list", "--project", PROJECT,
            "--zone", SOURCE_ZONE, "--name", record, "--type", record_type, "--format=json"]


def current_drains() -> frozenset[str]:
    """The drained regions, from the drain record, read now."""
    row = listed_source(balancer.STATE_RECORD, "TXT")
    if row is None:
        return frozenset()
    values: list[str] = row["rrdatas"]
    if len(values) > 1:
        raise ValueError("the drain record holds more than one value")
    # Read by the rule every tool reads the drain record by.
    return frozenset(balancer.state_drains(values[0].strip().strip('"'))[1])


def _read_balancer_view() -> BalancerView:
    # In every setting: after the way back to `off`, a canonical record can
    # still hold the address (a pass below the floor leaves it), and a copy
    # that did not look for it would pass it on.
    after_off = _handed_over_off()
    try:
        if after_off:
            # One attempt, within REDACTION_READ_SECONDS: after an `off` pass
            # only what the copy prints needs the address (source_copy), and
            # the copy, the way back included, does not wait on it.
            return BalancerView(_balancer_address(attempts=1, timeout=REDACTION_READ_SECONDS), True, True)
        return BalancerView(_balancer_address(), True)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return BalancerView(None, False, after_off)


def _handed_over_off() -> bool:
    """Whether the reconcile pass before this copy handed over that it ran
    with the setting `off`. False when it handed nothing over, or something
    that cannot be used: the address is then read as after a pass with the
    setting on, and an ordinary source is refused without it."""
    try:
        return handover().mode == "off"
    except ValueError:
        return False


def _balancer_address(attempts: int = READ_ATTEMPTS, timeout: float | None = None) -> str:
    """The balancer's address, by resource name. Never print it."""
    described = _read_json_with_retries(
        ["gcloud", "compute", "addresses", "describe", balancer.ADDRESS,
         "--global", "--project", PROJECT, "--format=json"],
        attempts,
        timeout,
    )
    value = described.get("address") if isinstance(described, dict) else None
    if not isinstance(value, str):
        raise ValueError("the balancer's address resource names no address")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        # Not chained: the error quotes what it could not read.
        raise ValueError("the balancer's address resource names no IP address") from None
    if address.version != 4:
        raise ValueError("the balancer's address is not IPv4")
    return str(address)


def balancer_view() -> BalancerView:
    """Read once per run, by the first source read."""
    if not _VIEW:
        _VIEW.append(_read_balancer_view())
    return _VIEW[0]


def shown(ips: list[str], view: BalancerView | None = None) -> str:
    """An address list as it may be printed: a count before the view is read,
    as when the address cannot be read."""
    if view is None:
        view = _VIEW[0] if _VIEW else _UNPRINTABLE
    if not view.printable:
        return f"<{len(ips)} address(es)>"
    return balancer.redact(str(ips), view.address)


ADDRESS_UNREAD_FOR_COPY = (
    "the balancer's address could not be read, so any of its addresses could be "
    "the balancer's, which a backup name never holds"
)


def check_drains(drains: Drains) -> None:
    """Raise DrainsMoved unless the drains are still those a copy was made
    under. Read again before every write: a deploy or an operator can set or
    clear a drain at any time, and a drained region's instances must not be
    handed to a backup name from a copy made before the drain."""
    subject = "the attested membership" if drains.source is None else f"the copy of {drains.source}"
    try:
        current = current_drains()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        raise DrainsMoved(f"the drain record could not be read, so whether {subject} is still "
                          "current is not known") from None
    if current != drains.regions:
        if drains.source is None:
            raise DrainsMoved("the drains changed after the reconcile pass computed the attested "
                              "membership")
        raise DrainsMoved(f"the drains changed after the reconcile pass published {drains.source}")


def handover() -> balancer.Membership:
    """What the reconcile pass run before this copy, in the same job, handed
    over (gcp_gateway_balancer.read_membership): the drains it published
    under, what it published in each record, and the attested membership.
    Raises NoMembership when there is nothing current (no file: the pass
    failed before its records were published, its drains changed under it,
    or it did not run; or a file too old), and ValueError for a file that
    is there and cannot be used: that is a failure, never "nothing to copy"."""
    try:
        return balancer.read_membership()
    except balancer.MembershipAbsent as exc:
        raise NoMembership(_text(exc)) from None
    except ValueError as exc:
        raise ValueError(f"what the reconcile pass handed over cannot be used: {_text(exc)}") from None


def published_under(record: str) -> tuple[frozenset[str], Drains]:
    """(addresses, drains): what the reconcile pass before this copy
    published in `record`, and the drains it published them under. Raises
    NoMembership if it handed nothing current over or did not reconcile
    `record` (below the floor, the canonical record), ValueError if what it
    handed over cannot be used."""
    found = handover()
    published = found.published_in(SOURCE_ZONE, record)
    if published is None:
        raise NoMembership(f"the reconcile pass in this job did not publish {record} (below the "
                           "floor, or it failed before it got there)")
    return published, Drains(found.drained, record)


def attested_membership(address: str) -> tuple[list[str], Drains]:
    """(addresses, drains): what a source or a backup name that is the
    balancer's address alone gets instead. The attested membership the
    reconcile pass before this run handed over, the balancer's address left
    out, and the drains it was computed under (to be checked again before
    each write). Raises NoMembership when there is none that is current, and
    ValueError when what was handed over cannot be used or holds an address
    no copy writes, or fewer than MIN_HEALTHY (a pass never hands over
    fewer)."""
    found = handover()
    if found.addresses is None:
        raise NoMembership("the reconcile pass in this job handed over no attested membership (the "
                           "setting off, or too few instances confirmed as staying in their group)")
    kept = [value for value in found.addresses if _same_address(value) != address]
    try:
        return normalized_ipv4(kept, minimum=MIN_HEALTHY), Drains(found.drained)
    except ValueError as exc:
        raise ValueError(f"the attested membership does not stand in: {exc}") from None


def source_ips(record: str = SOURCE_RECORD) -> list[str]:
    return source_copy(record)[0]


def source_copy(record: str = SOURCE_RECORD) -> tuple[list[str], Drains]:
    """(addresses, drains): what the backup names copied from `record` get,
    and the drains to check again before each write (check_drains).

    Only what the reconcile pass before this copy published in `record`
    (published_under), and that the record still holds: an address another
    writer put there since (the scheduled reconciler, a hand edit) was
    published under drains that are not known here. The drains are the
    ones that pass published under, not drains read now: a drain set after
    the pass and before this copy then stops the copy (check_drains),
    instead of being taken for the drains the record was published under.
    The copy of a policy record is empty (its backup names are deleted) only
    after a pass that published nothing in it; one that published instances
    the record no longer holds any of is refused (ValueError).
    """
    view = balancer_view()
    row = listed_source(record, "A")
    if row is not None:
        # Copy the complete attested membership, not one GEO location.
        # Independent Route53 backups intentionally remain flat A records.
        values = record_ips(row)
    elif record not in POLICY_SOURCES:
        raise ValueError(f"canonical A record {record} was not found")
    else:
        values = []
    published, drains = published_under(record)
    bound = [value for value in values if _same_address(value) in published]
    if record in POLICY_SOURCES:
        # A policy name never holds the balancer's address; one that did
        # would still not pass it on.
        kept = [value for value in bound if _same_address(value) != view.address]
        if published and not kept:
            # The pass published instances here and the record holds none of
            # them now: another writer (the scheduled reconciler, a hand
            # edit) changed it after the pass, under drains not known here.
            # An empty copy would delete the backup names on that change
            # alone. Deleting them is what a pass that published nothing in
            # the record asks for, and only that.
            raise ValueError(f"{record} holds none of what the reconcile pass in this job published in it: "
                             "it changed after that pass, and the backup names copied from it keep what "
                             "they hold")
        return normalized_ipv4(kept, minimum=0), drains
    if view.address is None and not view.after_off:
        raise ValueError(f"{record} is not copied: {ADDRESS_UNREAD_FOR_COPY}")
    # With the address unread after an `off` pass, the copy goes on: `bound`
    # is what that pass published, attested instances only (BalancerView.
    # after_off), and no address is printed (shown).
    # A backup name never holds the balancer's address (module docstring).
    if values and all(_same_address(value) == view.address for value in values):
        print(f"{record} is the balancer's address alone; copying the attested membership "
              "the reconcile pass handed over instead")
        return attested_membership(view.address)
    kept = [value for value in bound if _same_address(value) != view.address]
    return normalized_ipv4(kept, minimum=MIN_HEALTHY), drains


def _same_address(value: object) -> str:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return str(value).strip()


def _text(exc: BaseException) -> str:
    """str(exc), or the name of its kind if its own __str__ fails: a failure
    is still reported, and the name or source after it still checked."""
    try:
        return str(exc)
    except Exception:  # noqa: BLE001 - any failure of a __str__ no one wrote here
        return type(exc).__name__


Union = Callable[[], tuple[list[str], Drains]]


def _once(make: Union) -> Union:
    """`make`, asked at most once: its answer, or its failure, every time."""
    kept: list[object] = []

    def answer() -> tuple[list[str], Drains]:
        if not kept:
            try:
                kept.append(make())
            except Exception as exc:  # noqa: BLE001 - kept and raised again each time
                kept.append(exc)
        if isinstance(kept[0], Exception):
            raise kept[0]
        addresses, drained = kept[0]  # type: ignore[misc]
        return list(addresses), drained

    return answer


def _no_union() -> tuple[list[str], Drains]:
    raise NoMembership("no attested membership was read")


def follow_withdrawal(
    source: str, address: str, *, apply: bool, union: Union = _no_union,
) -> bool:
    """Take the balancer's address out of every backup name copied from
    `source` that holds it, whatever `source` holds now: a backup name never
    holds it (module docstring).

    Nothing else is copied, and the source is not read. Each name keeps every
    other address it has, as the reconciler's floor keeps the canonical
    record's. The change holds only if the name still holds exactly what it
    was read as (apply_alias, decided_from): what is written is then the
    name as it stands at the write, less the balancer's address, so it
    never puts back an address that a copy in between took out (a drained
    region's) or drops one it put in. Refused because the name changed, it
    is read again and decided again, WITHDRAWAL_ATTEMPTS times in all. A
    name that is the balancer's address alone gets `union()` (the attested
    membership, attested_membership) if it is an ordinary name and there is
    one, and if the drains it was computed under are still the drains
    before each attempt to write it; otherwise it is left as it is, said,
    and counts as a failure. A policy name never gets addresses its own
    probe did not qualify.

    Each name on its own: one that cannot be read or changed, for any
    reason (a zone that refuses access, an address no copy writes, an
    answer that cannot be understood), is printed, redacted, and its
    siblings are still taken care of. False if any name failed.
    """
    failed = False
    for alias in ALIASES:
        if alias.source != source:
            continue
        try:
            if not _withdraw_from(alias, address, apply=apply, union=union):
                failed = True
        except Exception as exc:  # noqa: BLE001 - one name never stops its siblings
            failed = True
            print(f"{alias.name} could not be read or changed: {balancer.redact(_text(exc), address)}; "
                  "it may still hold the balancer's address", file=sys.stderr)
    return not failed


# How many times a withdrawal reads a name and decides its change, when
# Route 53 refuses the change because the name changed after it was read.
WITHDRAWAL_ATTEMPTS = 3


def _withdraw_from(alias: AliasRecord, address: str, *, apply: bool, union: Union) -> bool:
    """follow_withdrawal for one name: False if it was left holding the address."""
    for _attempt in range(WITHDRAWAL_ATTEMPTS):
        read = current_alias_record(alias)
        current = alias_ips(read)
        if address not in current:
            return True
        kept = [ip for ip in current if ip != address]
        drained: Drains | None = None
        if not kept:
            if alias.source in POLICY_SOURCES:
                print(f"{alias.name} is the balancer's address alone; left in place: a policy "
                      "name is never given addresses its own probe did not qualify", file=sys.stderr)
                return False
            try:
                kept, drained = union()
            except NoMembership as exc:
                print(f"{alias.name} is the balancer's address alone; left in place: "
                      f"{balancer.redact(_text(exc), address)}", file=sys.stderr)
                return False
        print(f"{alias.name} {balancer.redact(str(current), address)} -> "
              f"{balancer.redact(str(kept), address)}: a backup name never holds "
              "the balancer's address")
        if not apply:
            return True
        if drained is not None:
            try:
                check_drains(drained)
            except DrainsMoved as exc:
                print(f"{alias.name} is the balancer's address alone; left in place: "
                      f"{balancer.redact(_text(exc), address)}", file=sys.stderr)
                return False
        try:
            change_id = apply_alias(alias, kept, decided_from=read)
        except ChangedSinceRead as exc:
            print(f"{balancer.redact(_text(exc), address)}; reading it again", file=sys.stderr)
            continue
        print(f"{alias.name} update submitted: {change_id}")
        return True
    print(f"{alias.name} changed each time it was read ({WITHDRAWAL_ATTEMPTS} times); left as it is: "
          "it may still hold the balancer's address", file=sys.stderr)
    return False


def withdrawal_only(*, apply: bool) -> int:
    """--withdrawal-only: what runs after a reconcile pass, or a full copy,
    that failed.

    In every setting: a backup name may hold the balancer's address from a
    copy made while the setting was on, and the way back (`off`) does not
    change that by itself. Reads the balancer's address by resource name,
    each source and each backup name; writes only a withdrawal. What it
    raises, a cancellation say, main() raises redacted: with every IPv4
    address until the address is read, with the address after.
    """
    try:
        address = _balancer_address()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        print(ADDRESS_UNREAD, file=sys.stderr)
        return 1
    _WITHDRAWAL_ADDRESS.append(address)
    union = _once(lambda: attested_membership(address))
    return 0 if follow_withdrawal_everywhere(address, apply=apply, union=union) else 1


ADDRESS_UNREAD = "the balancer's address could not be read; the backup names were not checked for it"


def follow_withdrawal_everywhere(
    address: str, *, apply: bool, union: Union = _no_union,
) -> bool:
    """follow_withdrawal for every source, each on its own: one that fails,
    for any reason, does not keep the others' names from being checked.
    False if any source, or any one backup name, failed (each failure is
    printed, redacted). A cancellation (KeyboardInterrupt, SystemExit) still
    stops it."""
    failed = False
    for source in dict.fromkeys(alias.source for alias in ALIASES):
        try:
            if not follow_withdrawal(source, address, apply=apply, union=union):
                failed = True
        except Exception as exc:  # noqa: BLE001 - one source never stops the others
            failed = True
            print(f"the backup names copied from {source} were not checked for the "
                  f"balancer's address: {balancer.redact(_text(exc), address)}", file=sys.stderr)
    return not failed


def current_alias_record(alias: AliasRecord, record_type: str = "A") -> dict[str, Any] | None:
    """The record set `alias.name` of `record_type`; None only if Route 53 lists none.

    The listing starts at that name and type and holds at most one record
    set: the one asked for, the next one in the zone (then it is absent),
    or none. An answer that is empty, not an object whose ResourceRecordSets
    is a list of record sets (objects whose Name and Type are text that is
    not blank), that lists more than one, or that gives the one asked for no
    ResourceRecords (_record_values) raises, never "absent":
    an empty answer RuntimeError (run_json), the others ValueError. What it
    held is not said: it can be the balancer's address.
    """
    payload = _read_json_with_retries(
        [
            "aws",
            "route53",
            "list-resource-record-sets",
            "--hosted-zone-id",
            alias.zone_id,
            "--start-record-name",
            alias.name,
            "--start-record-type",
            record_type,
            "--max-items",
            "1",
            "--output",
            "json",
        ]
    )
    rows = payload.get("ResourceRecordSets") if isinstance(payload, dict) else None
    try:
        if not isinstance(rows, list) or len(rows) > 1:
            raise ValueError("not one record set at most")
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("a record set that is not an object")
            # A record set whose name or type says nothing is not another
            # record set (cloud_dns_records' value rule).
            identity(row.get("Name"))
            identity(row.get("Type"))
    except ValueError:
        raise ValueError(f"the Route 53 listing of {alias.name} could not be understood") from None
    if not rows or rows[0]["Name"] != alias.name or rows[0]["Type"] != record_type:
        return None
    _record_values(rows[0])
    return rows[0]


def _record_values(row: dict[str, Any]) -> list[str]:
    """The values of a Route 53 record set: its ResourceRecords, a non-empty
    list of objects, each with a Value that is text, not blank, none twice
    (cloud_dns_records' value rule). Anything else (an alias record among
    them) raises ValueError, without what it held."""
    try:
        resources = members(row.get("ResourceRecords"))
        if not all(isinstance(item, dict) for item in resources):
            raise ValueError("a value that is not an object")
        return unique(identity(item.get("Value")) for item in resources)
    except ValueError:
        raise ValueError("a backup name's record set has no list of values") from None


def alias_ips(row: dict[str, Any] | None) -> list[str]:
    """The addresses of a record set as current_alias_record reads it; []
    only for none (None)."""
    if row is None:
        return []
    return normalized_ipv4(_record_values(row), minimum=0)


def change_batch(alias: AliasRecord, ips: list[str]) -> dict[str, object]:
    return {
        "Comment": "Mirror attested TrustedRouter gateway membership",
        "Changes": [
            {
                "Action": "UPSERT",
                "ResourceRecordSet": {
                    "Name": alias.name,
                    "Type": "A",
                    "TTL": TTL,
                    "ResourceRecords": [{"Value": ip} for ip in ips],
                },
            }
        ],
    }


class ChangedSinceRead(RuntimeError):
    """A backup name no longer holds what a change to it was decided from:
    something else (a copy in another job, an operator) wrote it in between."""


# apply_alias without decided_from: the copy's own write.
_UNREAD: Any = object()


def conditional_batch(alias: AliasRecord, ips: list[str], decided_from: dict[str, Any] | None) -> dict[str, object]:
    """`ips` in place of `decided_from` (None: no record), as one change that
    Route 53 applies whole or not at all: it refuses to delete a record set
    that is not exactly the one named, and to create one that exists."""
    changes: list[dict[str, object]] = []
    if decided_from is not None:
        changes.append({"Action": "DELETE", "ResourceRecordSet": decided_from})
    changes.append({"Action": "CREATE", "ResourceRecordSet": {
        "Name": alias.name, "Type": "A", "TTL": TTL, "ResourceRecords": [{"Value": ip} for ip in ips]}})
    return {"Comment": "Mirror attested TrustedRouter gateway membership", "Changes": changes}


def _held(row: Any) -> Any:
    """A record set as current_alias_record read it, its values in an order
    of their own: two readings that list the same values in another order
    hold the same, as Route 53 matches a DELETE. Anything else in it is
    compared as it is."""
    if not isinstance(row, dict):
        return row
    return {**row, "ResourceRecords": sorted(row.get("ResourceRecords") or [],
                                             key=lambda item: json.dumps(item, sort_keys=True))}


def apply_alias(alias: AliasRecord, ips: list[str], *, decided_from: Any = _UNREAD) -> str:
    """Write `ips` to `alias`; an empty list deletes a policy name.

    With `decided_from`, the record set as current_alias_record read it when
    the change was decided (None: there was none), the change holds only if
    the name still holds exactly that, and ChangedSinceRead is raised if it
    does not. Without it, a copy's UPSERT of what the pass published (its
    drains read again right before it, check_drains); a deletion is always
    of the record set read right before it."""
    conditional = decided_from is not _UNREAD
    if ips:
        batch = conditional_batch(alias, ips, decided_from) if conditional else change_batch(alias, ips)
    else:
        if alias.source not in POLICY_SOURCES:
            raise ValueError("refusing to delete ordinary API alias")
        current = current_alias_record(alias)
        if conditional and _held(current) != _held(decided_from):
            raise ChangedSinceRead(f"{alias.name} changed after it was read; it is not deleted")
        if current is None:
            return "already absent"
        batch = {"Comment": "Remove unqualified confidential API membership",
                 "Changes": [{"Action": "DELETE", "ResourceRecordSet": current}]}
    try:
        payload = run_json(
            [
                "aws",
                "route53",
                "change-resource-record-sets",
                "--hosted-zone-id",
                alias.zone_id,
                "--change-batch",
                json.dumps(batch, separators=(",", ":")),
                "--output",
                "json",
            ]
        )
    except RuntimeError as exc:
        # The aws CLI names the error code: InvalidChangeBatch is what a
        # record set that is not the one named (or one that exists) gets.
        if conditional and "(InvalidChangeBatch)" in _text(exc):
            raise ChangedSinceRead(f"Route 53 refused the change to {alias.name}: it no longer holds "
                                   "what the change was decided from") from None
        raise
    change = payload.get("ChangeInfo") if isinstance(payload, dict) else None
    try:
        return identity(change.get("Id") if isinstance(change, dict) else None)
    except ValueError:
        raise RuntimeError(f"Route53 did not return a change ID for {alias.name}") from None


class _Parser(argparse.ArgumentParser):
    """argparse's parser, whose diagnostics have every IPv4 address redacted:
    a refused argument is quoted in them, and nothing is known of the
    balancer's address while the arguments are read."""

    def error(self, message: str) -> NoReturn:
        super().error(_redact(message, None))


def parse_args() -> argparse.Namespace:
    parser = _Parser()
    parser.add_argument(
        "--apply",
        action="store_true",
        help="apply Route53 updates; otherwise report drift only",
    )
    parser.add_argument(
        "--withdrawal-only",
        action="store_true",
        help="after a reconcile pass or a full copy that failed: copy nothing, "
        "only take the balancer's address out of every backup name that holds it "
        "(one that is the balancer's address alone gets the attested membership "
        "the reconcile pass handed over)",
    )
    return parser.parse_args()


def provision_confidential_challenge_delegations(*, apply: bool) -> None:
    for alias in ALIASES:
        if alias.source not in POLICY_SOURCES:
            continue
        tier = "trusted" if alias.source == TRUSTED_SOURCE_RECORD else "confidential"
        owner = alias.name.removeprefix(f"api.{tier}.").removesuffix(".com.")
        name = "_acme-challenge." + alias.name
        target = f"_acme-challenge.api-{tier}-{owner}.trustedrouter.com."
        current = current_alias_record(AliasRecord(alias.zone_id, name), "CNAME")
        if current and current.get("ResourceRecords") == [{"Value": target}]:
            continue
        if current and tier == "trusted":
            raise ValueError(f"refusing to overwrite unrelated challenge delegation: {name}")
        if apply:
            run_json([
                "aws", "route53", "change-resource-record-sets", "--hosted-zone-id", alias.zone_id,
                "--change-batch", json.dumps({"Comment": "Enclave DNS-01 certificate delegation",
                    "Changes": [{"Action": "CREATE" if tier == "trusted" else "UPSERT", "ResourceRecordSet": {
                        "Name": name, "Type": "CNAME", "TTL": TTL,
                        "ResourceRecords": [{"Value": target}],
                    }}]}), "--output", "json",
            ])
        print(f"certificate delegation {name} -> {target} ({'applied' if apply else 'dry run'})")


# Where a dotted IPv4 address starts, wherever it starts: one glued to other
# digits, or to another dotted address, is still found whole.
IPV4_LITERAL = re.compile(r"(?=((?:[0-9]{1,3}\.){3}[0-9]{1,3}))")


def _every_ipv4_redacted(text: str) -> str:
    """`text` with every character that some dotted IPv4 address in it covers
    replaced, overlapping ones as one."""
    spans: list[list[int]] = []
    for found in IPV4_LITERAL.finditer(text):
        start, end = found.span(1)
        if spans and start <= spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)
        else:
            spans.append([start, end])
    kept, last = [], 0
    for start, end in spans:
        kept += [text[last:start], "<address>"]
        last = end
    return "".join(kept) + text[last:]


def _redact(text: str, address: str | None) -> str:
    """`text` as it may be printed: with the balancer's address known, that
    address redacted, as it is written; with it unreadable (None), every
    dotted IPv4 address, since any of them could be the balancer's."""
    if address is None:
        return _every_ipv4_redacted(text)
    return balancer.redact(text, address)


def _printed(exc: BaseException) -> str:
    """What Python prints for `exc`: its frames, notes, group members and
    every exception chained to it."""
    return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))


def without_address(exc: BaseException, address: str | None) -> BaseException:
    """`exc` if nothing Python prints for it names `address` (any IPv4
    address, when it is None); otherwise one of its kind, with the same
    frames and the message redacted, to be raised `from None`.

    Made from its own arguments when only what is chained to it names the
    address, so that a SystemExit keeps its status. A RuntimeError of the
    redacted message, with nothing else to print, when the kind cannot be
    made from a message or still names it. Its message is the name of its
    kind if its own __str__ fails. With the address unreadable, an IPv4
    address anywhere in what is printed counts, a frame's line too.

    A failed command's message carries what the CLI printed (run_json), and
    that can name the balancer's address; the traceback of a failure that
    main() raises again prints every exception chained to it as well.
    """
    printed = _printed(exc)
    if _redact(printed, address) == printed:
        return exc
    text = _text(exc)
    message = _redact(text, address)
    try:
        replacement = type(exc)(message) if message != text else type(exc)(*exc.args)
    except Exception:  # noqa: BLE001 - a kind made from other arguments
        replacement = RuntimeError(message)
    printed = _printed(replacement)
    if _redact(printed, address) != printed:
        return RuntimeError(message)
    return replacement.with_traceback(exc.__traceback__)


# What main() raises in place of a failure it could not check for the
# balancer's address: this, and nothing of the failure.
UNCHECKED_FAILURE = ("the run failed, and its failure could not be checked for the balancer's address, "
                     "so nothing more of it is printed")


def value_free(exc: BaseException, failed: BaseException) -> BaseException:
    """What main() raises when checking `exc` (without_address) raised
    `failed`: a failure of `exc`'s broad kind that carries nothing of either.
    A cancellation, of the run or of the check, stays a KeyboardInterrupt; an
    exit keeps its status (1, with this said, for an exit with a message);
    anything else is a RuntimeError that says only this."""
    if isinstance(failed, KeyboardInterrupt) or isinstance(exc, KeyboardInterrupt):
        return KeyboardInterrupt()
    if isinstance(exc, SystemExit):
        return SystemExit(exc.code if exc.code is None or isinstance(exc.code, int) else UNCHECKED_FAILURE)
    return RuntimeError(UNCHECKED_FAILURE)


def _redaction() -> str | None:
    """The address what main() raises is redacted with: the one this run read,
    by --withdrawal-only or for the view (BalancerView.address, read in every
    setting). None, so that every IPv4 address is redacted, while none is
    known: before it is read, while it is read, and when it could not be."""
    if _WITHDRAWAL_ADDRESS:
        return _WITHDRAWAL_ADDRESS[0]
    if _VIEW:
        return _VIEW[0].address
    return None


def main() -> int:
    """Copy, or with --withdrawal-only withdraw, and raise whatever stops it
    redacted.

    Every run starts knowing nothing of the balancer's address: what an
    earlier call in this process read stands in for nothing. Whatever the run
    raises, from wherever it is raised, is raised again by without_address
    with what the run knows of the address (_redaction): a handler's own body
    included, since a cancellation while a failure is reported, or while an
    address is read, is raised with that failure chained to it, and the
    failure can quote the address. Its kind, and an exit's status, are kept.

    The check runs after the handler is left, with nothing being handled:
    what it raises, a cancellation while it formats the traceback say, has
    nothing chained to it. Even so, that is not raised: a failure of the
    stopped run's kind that carries nothing of either is (value_free).
    """
    _VIEW.clear()
    _WITHDRAWAL_ADDRESS.clear()
    try:
        return _run()
    except BaseException as exc:
        stopped = exc
    failed: BaseException | None = None
    try:
        raised = without_address(stopped, _redaction())
    except BaseException as exc:  # noqa: BLE001 - a cancellation of the check too
        failed = exc
    if failed is not None:
        raise value_free(stopped, failed) from None
    if raised is stopped:
        raise stopped
    raise raised from None


def _run() -> int:
    args = parse_args()
    # Exactly True, as argparse sets it: a caller that builds its own
    # arguments without the flag gets the copy it always got.
    if getattr(args, "withdrawal_only", False) is True:
        return withdrawal_only(apply=args.apply)
    delegation_failed = False

    def printable(exc: BaseException) -> str:
        # With what the run knows of the balancer's address (_redaction):
        # before the view is read (the delegations come first), or with
        # the address unreadable, every IPv4 address is redacted (_redact).
        return _redact(_text(exc), _redaction())

    try:
        provision_confidential_challenge_delegations(apply=args.apply)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        delegation_failed = True
        print(f"confidential certificate delegation failed: {printable(exc)}", file=sys.stderr)
    changed = False
    # Every source and every name on its own: one that is refused or fails
    # does not keep the others from being copied, the policy names above all,
    # whose copy is what takes an instance that lost its policy out of them.
    failures: list[Exception] = []
    unpublished: list[NoMembership] = []

    try:
        for source in dict.fromkeys(alias.source for alias in ALIASES):
            try:
                ips, drained = source_copy(source)
            except NoMembership as exc:
                unpublished.append(exc)
                print(f"{source} is not copied: {printable(exc)}; the backup names copied from it "
                      "keep what they hold", file=sys.stderr)
                continue
            except Exception as exc:  # noqa: BLE001 - one source never stops the others
                failures.append(exc)
                print(f"{source} is not copied: {printable(exc)}", file=sys.stderr)
                continue
            for alias in ALIASES:
                if alias.source != source:
                    continue
                try:
                    read = current_alias_record(alias)
                    current = alias_ips(read)
                    if current == ips:
                        print(f"{alias.name} already matches attested canonical set ({len(ips)} A)")
                        continue
                    changed = True
                    print(f"{alias.name} {shown(current)} -> {shown(ips)}")
                    if args.apply:
                        # Stop if a drain was set or cleared since the pass
                        # published what this copies: check_drains.
                        check_drains(drained)
                        # A deletion (a policy name nothing qualified for)
                        # deletes only what it was decided from; a name that
                        # changed in between fails, and is not deleted.
                        change_id = (apply_alias(alias, ips) if ips
                                     else apply_alias(alias, ips, decided_from=read))
                        print(f"{alias.name} update submitted: {change_id}")
                except Exception as exc:  # noqa: BLE001 - one name never stops its siblings
                    failures.append(exc)
                    print(f"{alias.name} was not updated: {printable(exc)}", file=sys.stderr)
    except BaseException as exc:
        # A cancellation (KeyboardInterrupt, SystemExit) part way: the names
        # not yet reached keep whatever they hold, so the withdrawal below
        # still runs first.
        failures.insert(0, exc)  # type: ignore[arg-type]
    if not failures and not unpublished:
        if changed and not args.apply:
            print("dry run only; pass --apply to update Route53")
        return 1 if delegation_failed else 0
    # Some source was not copied, or some name not updated: it may hold
    # whatever it held, the balancer's address included. In every setting the
    # address still follows every source out of every backup name. If the
    # address could not be read, nothing can be checked, and that is said. A
    # view that was never read means no source was, and nothing was copied.
    # The run fails either way (but for NOTHING_HANDED_OVER_STATUS), and
    # main() raises the first failure, or a cancellation during the
    # withdrawal, redacted.
    view = _VIEW[0] if _VIEW else None
    first: BaseException | None = failures[0] if failures else None
    if view is not None and view.address is not None:
        address = view.address
        union = _once(lambda: attested_membership(address))
        withdrawn = follow_withdrawal_everywhere(address, apply=args.apply, union=union)
        if first is None:
            # Only sources this job's pass published nothing current in (or
            # no membership for): every other source was copied, and every
            # backup name keeps what it holds, less the balancer's address.
            if withdrawn and not delegation_failed:
                print("nothing more is copied: every backup name copied from a source above keeps "
                      "what it holds, less the balancer's address", file=sys.stderr)
                return NOTHING_HANDED_OVER_STATUS
            return 1
    elif view is not None and not view.printable:
        print(ADDRESS_UNREAD, file=sys.stderr)
    if first is None:
        return 1
    raise first


if __name__ == "__main__":
    raise SystemExit(main())
