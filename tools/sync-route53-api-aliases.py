#!/usr/bin/env python3
"""Mirror attested canonical API membership into independent Route53 zones.

Backup domains intentionally use direct A records rather than CNAMEs to a
TrustedRouter or QuillRouter hostname. If either canonical domain is unavailable,
existing clients can still resolve and connect to the attested enclave fleet.

The GCP reconciler remains the health authority: it publishes only instances
that pass live attestation. This script copies that already-gated IP set into
Route53 and freezes the last-good records if the source is missing or too small.

The reconciler has a setting that can publish the gateway load balancer's
address under the canonical names (tools/reconcile-enclave-dns.py: `off`,
`mixed` or `only`; with `off` nothing here differs from before the balancer
existed). The backup names never take that address, in any setting: they stay
on attested instance addresses, so that a client of a backup domain reaches
the enclave fleet without Google's front end, which is what they are for.
With the setting on, the address is read by resource name at the start of the
run and left out of every copy: a source that holds it beside instance
addresses is copied without it (and must still hold MIN_HEALTHY), and a
source that is the balancer's address alone (`only`) is replaced by the union
of the per-region records of the serving regions not drained
(`api-<region>.quillrouter.com`, which keep instance addresses in every
setting), if that union holds at least UNION_MINIMUM addresses, and refused
otherwise. A setting that cannot be read is never taken for `off`: the
address is read and left out as with the setting on, and a source that is the
balancer's address alone is refused, since the drained regions are not known.
If the address cannot be read, the ordinary source is refused, since any of
its addresses could be the balancer's. Any other single address is still "too
small".

The balancer's address is never printed: with the setting on, or unreadable,
addresses are redacted or replaced by a count, and with it off a name that
loses an address and keeps others is printed as counts (printed_view). And
the balancer's address leaves every backup name that still holds it even
when nothing else is copied (follow_withdrawal): a name copied while the copy
still carried it, or one a refused or failed copy did not reach. Every caller
that runs this after a reconcile pass runs `--withdrawal-only` after one that
failed, and after a full copy that failed (tools/enclave-rollout-drain-lib.sh,
reconcile_and_copy_backup_dns).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import traceback
from pathlib import Path
from typing import Any, Callable, NamedTuple

import gcp_gateway_balancer as balancer
from cloud_dns_records import record_ips

PROJECT = "quill-cloud-proxy"
SOURCE_ZONE = "trustedrouter-com"
SOURCE_RECORD = "api.trustedrouter.com."
CONFIDENTIAL_SOURCE_RECORD = "api.confidential.trustedrouter.com."
TRUSTED_SOURCE_RECORD = "api.trusted.trustedrouter.com."
POLICY_SOURCES = {CONFIDENTIAL_SOURCE_RECORD, TRUSTED_SOURCE_RECORD}
TTL = 60
MIN_HEALTHY = 2
# The per-region names, which keep instance addresses in every balancer
# setting (tools/reconcile-enclave-dns.py, regional_host), and the regions
# that serve canonical traffic (the reconciler's own inventory).
REGIONAL_ZONE = "quillrouter-com"
REGIONAL_SUFFIX = "quillrouter.com"
SERVING_INVENTORY = Path(__file__).with_name("gcp-enclave-migs.txt")
# The fewest addresses the per-region records must hold between them to take
# the place of a source, or a backup name, that is the balancer's address
# alone. One would put every caller of a backup domain on one instance.
UNION_MINIMUM = 2
_REGION = re.compile(r"[a-z][a-z0-9-]{1,62}")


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


def run_json(command: list[str]) -> Any:
    try:
        result = subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "no command output").strip()
        operation = " ".join(command[:3])
        # Not chained: the CalledProcessError names the whole command, and a
        # Route 53 change batch can carry the balancer's address, which the
        # traceback of a failure re-raised by main() would then print.
        raise RuntimeError(
            f"{operation} failed with exit {exc.returncode}: {detail}"
        ) from None
    try:
        return json.loads(result.stdout or "{}")
    except json.JSONDecodeError as exc:
        operation = " ".join(command[:3])
        raise RuntimeError(f"{operation} returned invalid JSON") from exc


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
    # The balancer's address, when the reconciler's setting may publish it.
    address: str | None
    # False when it may be published and could not be read: no address is
    # printed then, because any one of them could be the balancer's.
    printable: bool
    # The drained regions, read with the setting; None when not read.
    drained: frozenset[str] | None = None


class UnionTooSmall(ValueError):
    """The per-region records hold too few addresses to stand in for the balancer's."""


_NO_BALANCER = BalancerView(None, True)
_UNPRINTABLE = BalancerView(None, False)
_VIEW: list[BalancerView] = []


def _read_json_with_retries(command: list[str], attempts: int = 3) -> Any:
    for attempt in range(1, attempts + 1):
        try:
            return run_json(command)
        except RuntimeError:
            if attempt == attempts:
                raise
            time.sleep(float(attempt))


def _read_state() -> tuple[str, frozenset[str]]:
    """The reconciler's setting and its drained regions, from the drain record."""
    rows = _read_json_with_retries(
        ["gcloud", "dns", "record-sets", "list", "--project", PROJECT,
         "--zone", SOURCE_ZONE, "--name", balancer.STATE_RECORD,
         "--type", "TXT", "--format=json"]
    )
    values = [
        str(value)
        for row in (rows if isinstance(rows, list) else [])
        if isinstance(row, dict) and row.get("name") == balancer.STATE_RECORD
        for value in row.get("rrdatas", [])
    ]
    if len(values) > 1:
        raise ValueError("the drain record holds more than one value")
    if not values:
        return "off", frozenset()
    mode, entries = balancer.split_state_payload(values[0].strip().strip('"'))
    return mode, frozenset(entry.partition("=")[0] for entry in entries)


def _read_balancer_view() -> BalancerView:
    mode: str | None
    drained: frozenset[str] | None
    try:
        mode, drained = _read_state()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        mode, drained = None, None
    if mode == "off":
        return _NO_BALANCER
    try:
        return BalancerView(_balancer_address(), True, drained)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return BalancerView(None, False, drained)


def _drained_or_none() -> frozenset[str] | None:
    try:
        return _read_state()[1]
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return None


def _balancer_address() -> str:
    """The balancer's address, by resource name. Never print it."""
    described = _read_json_with_retries(
        ["gcloud", "compute", "addresses", "describe", balancer.ADDRESS,
         "--global", "--project", PROJECT, "--format=json"]
    )
    value = described.get("address") if isinstance(described, dict) else None
    address = ipaddress.ip_address(str(value))
    if address.version != 4:
        raise ValueError("the balancer's address is not IPv4")
    return str(address)


def balancer_view() -> BalancerView:
    """Read once per run, by the first source read."""
    if not _VIEW:
        _VIEW.append(_read_balancer_view())
    return _VIEW[0]


def shown(ips: list[str], view: BalancerView | None = None) -> str:
    """An address list as it may be printed."""
    if view is None:
        view = _VIEW[0] if _VIEW else _NO_BALANCER
    if not view.printable:
        return f"<{len(ips)} address(es)>"
    return balancer.redact(str(ips), view.address)


def printed_view(current: list[str], ips: list[str]) -> BalancerView:
    """The view a copy prints `current -> ips` with.

    With the setting off the balancer is never read. A backup name can still
    hold its address from a copy made while the setting was on, and the
    first copy after the way back (`off`) takes it out of every such name,
    keeping the instances, in a log that may be public. Any one address of
    that line could be the balancer's, so with `off` a name that loses an
    address and keeps others is printed as counts, as when the address cannot
    be read; a routine scale-down is printed so too.

    Every other `off` line is printed as before, and two of them can still
    hold the address: a name its (policy) source empties, and a name that
    only gains addresses from a last-good canonical record an `off` pass
    below the floor left. tools/test_sync_route53_balancer.py
    (TodaysCopyTests) holds both lines, and their reads, to the script from
    before step 4.

    A third way: the view is read once per run, before the first source
    (balancer_view). If the setting goes from `off` to `mixed` during the
    run, a source read after a pass under `mixed` can hold the balancer's
    address. It is copied under the `off` view: a name that only gains
    addresses, the balancer's among them, is printed in clear, and an
    error that names it is raised again unredacted.
    """
    view = balancer_view()
    if view.address is None and view.printable and ips and not set(current) <= set(ips):
        return _UNPRINTABLE
    return view


def _source_command(record: str) -> list[str]:
    return [
        "gcloud",
        "dns",
        "record-sets",
        "list",
        "--project",
        PROJECT,
        "--zone",
        SOURCE_ZONE,
        "--name",
        record,
        "--type",
        "A",
        "--format=json",
    ]


ADDRESS_UNREAD_FOR_COPY = (
    "the balancer's address could not be read, so any of its addresses could be "
    "the balancer's, which a backup name never holds"
)


def serving_regions() -> frozenset[str]:
    """The regions that serve canonical traffic, less any the reconciler's
    QUILL_EXCLUDE_CANONICAL_REGIONS would keep out of it."""
    regions = {line.partition(":")[0] for line in SERVING_INVENTORY.read_text(encoding="utf-8").splitlines()
               if line.strip()}
    if not regions or not all(_REGION.fullmatch(region) for region in regions):
        raise ValueError(f"{SERVING_INVENTORY.name} lists no region, or one that cannot be read")
    excluded = {region.strip() for region in os.environ.get("QUILL_EXCLUDE_CANONICAL_REGIONS", "").split(",")}
    return frozenset(regions - excluded)


def regional_addresses(address: str | None, drained: frozenset[str] | None) -> list[str]:
    """What the per-region records of the serving regions not drained hold
    between them, the balancer's address left out: the stand-in for a record
    that is the balancer's address alone. Raises UnionTooSmall below
    UNION_MINIMUM, or when the drained regions are not known, and like any
    read that fails otherwise."""
    if drained is None:
        raise UnionTooSmall("the drain record could not be read, so the regions whose "
                            "per-region records could stand in are not known")
    regions = sorted(serving_regions() - drained)
    found: set[str] = set()
    for region in regions:
        name = f"api-{region}.{REGIONAL_SUFFIX}."
        rows = run_json(["gcloud", "dns", "record-sets", "list", "--project", PROJECT,
                         "--zone", REGIONAL_ZONE, "--name", name, "--type", "A", "--format=json"])
        if not isinstance(rows, list):
            raise ValueError("regional DNS query returned a non-list response")
        for row in rows:
            if isinstance(row, dict) and row.get("name") == name and row.get("type") == "A":
                found.update(_same_address(value) for value in record_ips(row))
    found.discard(address or "")
    try:
        return normalized_ipv4(sorted(found), minimum=UNION_MINIMUM)
    except ValueError as exc:
        raise UnionTooSmall(f"the per-region records of {regions} do not stand in: {exc}") from None


def source_ips(record: str = SOURCE_RECORD) -> list[str]:
    view = balancer_view()
    rows = run_json(_source_command(record))
    if not isinstance(rows, list):
        raise ValueError("canonical DNS query returned a non-list response")
    for row in rows:
        if (
            isinstance(row, dict)
            and row.get("name") == record
            and row.get("type") == "A"
        ):
            # Copy the complete attested membership, not one GEO location.
            # Independent Route53 backups intentionally remain flat A records.
            values = record_ips(row)
            if record in POLICY_SOURCES:
                # A policy name never holds the balancer's address; one that
                # did would still not pass it on.
                return normalized_ipv4(
                    [value for value in values if _same_address(value) != view.address], minimum=0)
            if view.address is None:
                if not view.printable:
                    raise ValueError(f"{record} is not copied: {ADDRESS_UNREAD_FOR_COPY}")
                return normalized_ipv4(values, minimum=MIN_HEALTHY)
            # A backup name never holds the balancer's address (module docstring).
            kept = [value for value in values if _same_address(value) != view.address]
            if values and not kept:
                print(f"{record} is the balancer's address alone; copying the per-region records "
                      "of the serving regions not drained instead")
                return regional_addresses(view.address, view.drained)
            return normalized_ipv4(kept, minimum=MIN_HEALTHY)
    if record in POLICY_SOURCES:
        return []
    raise ValueError(f"canonical A record {record} was not found")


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


def _once(make: Callable[[], list[str]]) -> Callable[[], list[str]]:
    """`make`, asked at most once: its answer, or its failure, every time."""
    kept: list[object] = []

    def answer() -> list[str]:
        if not kept:
            try:
                kept.append(make())
            except Exception as exc:  # noqa: BLE001 - kept and raised again each time
                kept.append(exc)
        if isinstance(kept[0], Exception):
            raise kept[0]
        return list(kept[0])  # type: ignore[arg-type]

    return answer


def _no_union() -> list[str]:
    raise UnionTooSmall("no per-region records were read")


def follow_withdrawal(
    source: str, address: str, *, apply: bool, union: Callable[[], list[str]] = _no_union,
) -> bool:
    """Take the balancer's address out of every backup name copied from
    `source` that holds it, whatever `source` holds now: a backup name never
    holds it (module docstring).

    Nothing else is copied, and the source is not read. Each name keeps every
    other address it has, as the reconciler's floor keeps the canonical
    record's. A name that is the balancer's address alone gets `union()`
    (the per-region records of the serving regions not drained) if it is an
    ordinary name and the union holds UNION_MINIMUM addresses; otherwise it
    is left as it is, said, and counts as a failure. A policy name never
    gets addresses its own probe did not qualify.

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
            current = current_alias_ips(alias)
            if address not in current:
                continue
            kept = [ip for ip in current if ip != address]
            if not kept:
                if source in POLICY_SOURCES:
                    failed = True
                    print(f"{alias.name} is the balancer's address alone; left in place: a policy "
                          "name is never given addresses its own probe did not qualify", file=sys.stderr)
                    continue
                try:
                    kept = union()
                except UnionTooSmall as exc:
                    failed = True
                    print(f"{alias.name} is the balancer's address alone; left in place: "
                          f"{balancer.redact(_text(exc), address)}", file=sys.stderr)
                    continue
            print(f"{alias.name} {balancer.redact(str(current), address)} -> "
                  f"{balancer.redact(str(kept), address)}: a backup name never holds "
                  "the balancer's address")
            if apply:
                change_id = apply_alias(alias, kept)
                print(f"{alias.name} update submitted: {change_id}")
        except Exception as exc:  # noqa: BLE001 - one name never stops its siblings
            failed = True
            print(f"{alias.name} could not be read or changed: {balancer.redact(_text(exc), address)}; "
                  "it may still hold the balancer's address", file=sys.stderr)
    return not failed


def withdrawal_only(*, apply: bool) -> int:
    """--withdrawal-only: what runs after a reconcile pass, or a full copy,
    that failed.

    In every setting: a backup name may hold the balancer's address from a
    copy made while the setting was on, and the way back (`off`) does not
    change that by itself. Reads the balancer's address by resource name,
    each source and each backup name; writes only a withdrawal. A
    cancellation is raised as main() raises one during its withdrawal:
    redacted, if what Python prints for it names the address (a failure it
    interrupted the report of, say).
    """
    try:
        address = _balancer_address()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        print(ADDRESS_UNREAD, file=sys.stderr)
        return 1
    union = _once(lambda: regional_addresses(address, _drained_or_none()))
    try:
        withdrawn = follow_withdrawal_everywhere(address, apply=apply, union=union)
    except BaseException as during:
        raise_without_address(during, address)
        raise
    return 0 if withdrawn else 1


ADDRESS_UNREAD = "the balancer's address could not be read; the backup names were not checked for it"


def follow_withdrawal_everywhere(
    address: str, *, apply: bool, union: Callable[[], list[str]] = _no_union,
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
    payload = run_json(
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
    rows = payload.get("ResourceRecordSets", []) if isinstance(payload, dict) else []
    if not rows or not isinstance(rows[0], dict):
        return None
    row = rows[0]
    if row.get("Name") != alias.name or row.get("Type") != record_type:
        return None
    return row


def current_alias_ips(alias: AliasRecord) -> list[str]:
    row = current_alias_record(alias)
    if row is None:
        return []
    resources = row.get("ResourceRecords", [])
    if not isinstance(resources, list):
        return []
    values = [item.get("Value") for item in resources if isinstance(item, dict)]
    return normalized_ipv4(values, minimum=0) if values else []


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


def apply_alias(alias: AliasRecord, ips: list[str]) -> str:
    if ips:
        batch = change_batch(alias, ips)
    else:
        if alias.source not in POLICY_SOURCES:
            raise ValueError("refusing to delete ordinary API alias")
        current = current_alias_record(alias)
        if current is None:
            return "already absent"
        batch = {"Comment": "Remove unqualified confidential API membership",
                 "Changes": [{"Action": "DELETE", "ResourceRecordSet": current}]}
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
    change = payload.get("ChangeInfo", {}) if isinstance(payload, dict) else {}
    change_id = change.get("Id") if isinstance(change, dict) else None
    if not isinstance(change_id, str) or not change_id:
        raise RuntimeError(f"Route53 did not return a change ID for {alias.name}")
    return change_id


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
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
        "(one that is the balancer's address alone gets the per-region records)",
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


def raise_without_address(exc: BaseException, address: str | None) -> None:
    """Raise `exc` again as without_address makes it, if that is not `exc`:
    from None, since chained to it the original would be printed too."""
    redacted = without_address(exc, address)
    if redacted is not exc:
        raise redacted from None


def main() -> int:
    args = parse_args()
    # Exactly True, as argparse sets it: a caller that builds its own
    # arguments without the flag gets the copy it always got.
    if getattr(args, "withdrawal_only", False) is True:
        return withdrawal_only(apply=args.apply)
    delegation_failed = False
    try:
        provision_confidential_challenge_delegations(apply=args.apply)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        delegation_failed = True
        print(f"confidential certificate delegation failed: {exc}", file=sys.stderr)
    sources: dict[str, list[str]] = {}
    changed = False
    try:
        for alias in ALIASES:
            if alias.source not in sources:
                sources[alias.source] = source_ips(alias.source)
            ips = sources[alias.source]
            current = current_alias_ips(alias)
            if current == ips:
                print(f"{alias.name} already matches attested canonical set ({len(ips)} A)")
                continue
            changed = True
            view = printed_view(current, ips)
            print(f"{alias.name} {shown(current, view)} -> {shown(ips, view)}")
            if args.apply:
                change_id = apply_alias(alias, ips)
                print(f"{alias.name} update submitted: {change_id}")
    except BaseException as exc:
        # Stopped part way, by a refused source or by anything else (a read
        # or a write that failed, a cancelled run), and nothing more is
        # copied: the names not yet reached would keep whatever they hold,
        # the balancer's address included. With the setting on, the address
        # still follows every source out of every name before the failure
        # stands, and the failure is raised again with the address redacted
        # if what Python prints for it names it. A cancellation during the
        # withdrawal is raised so too: it is raised while this failure is
        # handled, so it would print it. If the address could not be read,
        # nothing can be checked, that is said, and every IPv4 address in
        # the failure is redacted. The run fails either way. With `off` the
        # balancer was never read, as before. A view that was never read
        # means no source was, and nothing was copied.
        view = _VIEW[0] if _VIEW else _NO_BALANCER
        if view.address is not None:
            union = _once(lambda: regional_addresses(view.address, view.drained))
            try:
                follow_withdrawal_everywhere(view.address, apply=args.apply, union=union)
            except BaseException as during:
                raise_without_address(during, view.address)
                raise
            raise_without_address(exc, view.address)
        elif not view.printable:
            print(ADDRESS_UNREAD, file=sys.stderr)
            raise_without_address(exc, None)
        raise
    if changed and not args.apply:
        print("dry run only; pass --apply to update Route53")
    return 1 if delegation_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
