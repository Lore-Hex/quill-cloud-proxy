#!/usr/bin/env python3
"""Mirror attested canonical API membership into independent Route53 zones.

Backup domains intentionally use direct A records rather than CNAMEs to a
TrustedRouter or QuillRouter hostname. If either canonical domain is unavailable,
existing clients can still resolve and connect to the attested enclave fleet.

The GCP reconciler remains the health authority: it publishes only instances
that pass live attestation. This script copies that already-gated IP set into
Route53 and freezes the last-good records if the source is missing or too small.

The reconciler has a setting that can publish the gateway load balancer's
address under the canonical names (tools/reconcile-enclave-dns.py; `off` by
default, in which case nothing here differs from before the balancer existed
but one read: its address, only so that nothing printed names it, since a
source or a backup name can still hold it after the way back).
A copy follows its source, so three things are handled here. One address is
enough only when it is the balancer's, read by resource name at that moment:
any other single address is still "too small". The balancer's address is
never printed, in any setting: it is redacted, or, unreadable, every address
is replaced by a count, and with the setting off a name that loses an
address and keeps others is printed as counts as well (printed_view). And
the balancer's address follows its source OUT of a backup name even when
nothing else is copied (follow_withdrawal): below the reconciler's floor
the pass takes it out of the canonical record and fails, and a copy refuses a source that small, or
does not run at all; a copy that stops part way for any other reason must not
leave it behind either. Every caller that runs this after a reconcile pass
runs `--withdrawal-only` after one that failed, and after a full copy that
failed (tools/enclave-rollout-drain-lib.sh, reconcile_and_copy_backup_dns).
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
from typing import Any, NamedTuple, NoReturn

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
# The `off` read of the balancer's address, which only redaction needs: one
# attempt, killed after this long (the reconciler's start-of-run read has the
# same bound). Past it, no address is printed instead.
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
    try:
        result = subprocess.run(
            command,
            check=True,
            capture_output=True,
            text=True,
            timeout=timeout,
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
    # False when it could not be read: no address is printed then, because
    # any one of them could be the balancer's.
    printable: bool
    # With the setting off: the balancer's address all the same, read only
    # so that it is redacted wherever it is printed. A source or a backup
    # name can still hold it after the way back. Never trusted: with `off`
    # one address is still too few, and nothing follows it out.
    redact_only: str | None = None


_UNPRINTABLE = BalancerView(None, False)
# Read once per run (balancer_view). Until it is, nothing is known of the
# balancer's address, and what is printed is printed as with it unreadable.
_VIEW: list[BalancerView] = []
# The balancer's address as --withdrawal-only read it (withdrawal_only); empty
# until then. main() redacts what that run raises with it.
_WITHDRAWAL_ADDRESS: list[str] = []


def _read_json_with_retries(command: list[str], attempts: int = 3, timeout: float | None = None) -> Any:
    for attempt in range(1, attempts + 1):
        try:
            return run_json(command, timeout=timeout)
        except RuntimeError:
            if attempt == attempts:
                raise
            time.sleep(float(attempt))


def _read_balancer_view() -> BalancerView:
    mode: str | None
    try:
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
        mode = balancer.split_state_payload(values[0].strip().strip('"'))[0] if values else "off"
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        mode = None
    if mode == "off":
        # One attempt, within REDACTION_READ_SECONDS: the copy does not wait on
        # what only its output needs. A read that runs out of time
        # (subprocess.TimeoutExpired) is one that failed.
        try:
            return BalancerView(None, True, _balancer_address(attempts=1, timeout=REDACTION_READ_SECONDS))
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            return _UNPRINTABLE
    try:
        return BalancerView(_balancer_address(), True)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return BalancerView(None, False)


def _balancer_address(attempts: int = 3, timeout: float | None = None) -> str:
    """The balancer's address, by resource name. Never print it."""
    described = _read_json_with_retries(
        ["gcloud", "compute", "addresses", "describe", balancer.ADDRESS,
         "--global", "--project", PROJECT, "--format=json"],
        attempts,
        timeout,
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
    """An address list as it may be printed: a count before the view is read,
    as when the address cannot be read."""
    if view is None:
        view = _VIEW[0] if _VIEW else _UNPRINTABLE
    if not view.printable:
        return f"<{len(ips)} address(es)>"
    return balancer.redact(str(ips), view.address or view.redact_only)


def printed_view(current: list[str], ips: list[str]) -> BalancerView:
    """The view a copy prints `current -> ips` with.

    With the setting off the balancer's address is read only to be redacted
    (BalancerView.redact_only). A backup name can still hold it from a copy
    made while the setting was on, and the first copy after the way back
    (`off`) takes it out of every such name, keeping the instances, in a log
    that may be public. With `off` a name that loses an address and keeps
    others is printed as counts, as when the address cannot be read; a
    routine scale-down is printed so too.

    Every other `off` line is printed as before, with the address redacted
    where it appears: a name its (policy) source empties, a name that only
    gains addresses from a last-good canonical record an `off` pass below
    the floor left, and one copied after the setting went from `off` to
    `mixed` during the run (the view is read once per run, before the first
    source: balancer_view). An error that names it is raised again redacted
    (main). With the address unreadable under `off`, every line is printed
    as counts. tools/test_sync_route53_balancer.py (TodaysCopyTests) holds
    the `off` lines, and their reads but that one, to the script from before
    step 4.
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
            minimum = 0 if record in POLICY_SOURCES else MIN_HEALTHY
            # The balancer alone is enough: the reconciler publishes it only
            # with MIN_HEALTHY attested instances behind it. Any other single
            # address is one instance, and still refused.
            if view.address is not None and {str(value).strip() for value in values} == {view.address}:
                minimum = 1
            return normalized_ipv4(values, minimum=minimum)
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


def follow_withdrawal(source: str, address: str, *, apply: bool) -> bool:
    """Take the balancer's address out of the backup names copied from `source`,
    unless `source` holds it now.

    Nothing else is copied. Each name keeps every other address it has, as
    the reconciler's floor keeps the canonical record's; a name that is the
    balancer's address alone is left as it is (nothing attested can take its
    place; `only` writes that, and a backup name then copies it until the
    follow-up change keeps backup names on instance addresses). A source that
    is absent holds nothing, except the ordinary one, which then cannot be
    judged and raises like any read that fails.

    Each name on its own: one that cannot be read or changed, for any
    reason (a zone that refuses access, an address no copy writes, an
    answer that cannot be understood), is printed, redacted, and its
    siblings are still taken care of. False if any name failed.
    """
    rows = run_json(_source_command(source))
    if not isinstance(rows, list):
        raise ValueError("canonical DNS query returned a non-list response")
    published: list[str] | None = None
    for row in rows:
        if isinstance(row, dict) and row.get("name") == source and row.get("type") == "A":
            published = [_same_address(value) for value in record_ips(row)]
    if published is None:
        if source not in POLICY_SOURCES:
            raise ValueError(f"canonical A record {source} was not found")
        published = []
    if address in published:
        return True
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
                print(f"{alias.name} is the balancer's address alone; left in place, "
                      "nothing attested can replace it")
                continue
            print(f"{alias.name} {balancer.redact(str(current), address)} -> "
                  f"{balancer.redact(str(kept), address)}: its source no longer holds "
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
    return 0 if follow_withdrawal_everywhere(address, apply=apply) else 1


ADDRESS_UNREAD = "the balancer's address could not be read; the backup names were not checked for it"


def follow_withdrawal_everywhere(address: str, *, apply: bool) -> bool:
    """follow_withdrawal for every source, each on its own: one that cannot be
    read or written, for any reason, does not keep the others' names from
    being checked. False if any source, or any one backup name, failed (each
    failure is printed, redacted). A cancellation (KeyboardInterrupt,
    SystemExit) still stops it."""
    failed = False
    for source in dict.fromkeys(alias.source for alias in ALIASES):
        try:
            if not follow_withdrawal(source, address, apply=apply):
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
        "only take the "
        "balancer's address out of a backup name whose source no longer holds it",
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
    by --withdrawal-only or for the view (BalancerView.address, or
    BalancerView.redact_only with the setting off). None, so that every IPv4
    address is redacted, while none is known: before it is read, while it is
    read, and when it could not be."""
    if _WITHDRAWAL_ADDRESS:
        return _WITHDRAWAL_ADDRESS[0]
    if _VIEW:
        return _VIEW[0].address or _VIEW[0].redact_only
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
    # Before the balancer's view is read (by the first source read): a failure
    # printed here has every IPv4 address redacted, as with the address
    # unreadable.
    try:
        provision_confidential_challenge_delegations(apply=args.apply)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        delegation_failed = True
        print(f"confidential certificate delegation failed: {_redact(_text(exc), None)}", file=sys.stderr)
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
    except BaseException:
        # Stopped part way, by a refused source or by anything else (a read
        # or a write that failed, a cancelled run), and nothing more is
        # copied: the names not yet reached would keep whatever they hold,
        # the balancer's address included. With the setting on, the address
        # still follows every source out of every name before the failure
        # stands. If the address could not be read, nothing can be checked,
        # and that is said. With `off` nothing follows the address out, as
        # before. A view that was never read means no source was, and
        # nothing was copied. The run fails either way, and main() raises
        # the failure, or a cancellation during the withdrawal, redacted.
        view = _VIEW[0] if _VIEW else None
        if view is not None and view.address is not None:
            follow_withdrawal_everywhere(view.address, apply=args.apply)
        elif view is not None and not view.printable:
            print(ADDRESS_UNREAD, file=sys.stderr)
        raise
    if changed and not args.apply:
        print("dry run only; pass --apply to update Route53")
    return 1 if delegation_failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
