#!/usr/bin/env python3
# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""The sealed batches stage 2b load harness (docs/design/sealed-batches-load-test.md,
piece 4). Every command reads one manifest; nothing else names a target, a
credential or an address. See batchload/__init__.py for the parts.

  check       validate the manifest and print its hash and schedule totals
  stub        run the stand-in provider until interrupted
  submit      run the paced schedule, then poll until the work ends
  drain       poll outstanding jobs only
  case        make the job of a forced case (stop, rewrite, finishing),
              optionally arming its stub barrier first (--arm)
  fetch       read a finished job again, optionally via one address
  resolve     reconcile ambiguous creates from the run's own records
  admin       the stub's administration: status, barriers, allowlist, expiry,
              and a local copy of its ledger
  controller  run the independent stop controller
  helper      the bounded rewrite helper: rewrite, observe
  report      write the accounting and minute series
  cleanup     the recorded cleanup phase
"""
from __future__ import annotations

import argparse
import json
import signal
import sys
import threading

if sys.version_info < (3, 10):
    sys.exit("batch_load.py needs Python 3.10 or later")

from batchload import VERSION  # noqa: E402
from batchload.clients import AnswerError  # noqa: E402
from batchload.controller import Controller  # noqa: E402
from batchload.ownerfiles import CredentialError  # noqa: E402
from batchload.driver import Driver, Refused  # noqa: E402
from batchload.helper import Helper, HelperRefused  # noqa: E402
from batchload.httpclient import CallError  # noqa: E402
from batchload.journal import JournalError  # noqa: E402
from batchload.manifest import CASES, KINDS, Manifest, ManifestError  # noqa: E402
from batchload.stub import LedgerError, serve  # noqa: E402


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="batch_load.py", description=__doc__.split("\n\n")[0])
    parser.add_argument("--manifest", required=True, help="path of the run manifest")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "stub", "submit", "drain", "resolve", "controller", "report", "cleanup"):
        commands.add_parser(name)
    case = commands.add_parser("case")
    case.add_argument("--case", choices=CASES, required=True)
    case.add_argument("--kind", choices=KINDS, action="append", required=True)
    case.add_argument("--arm", metavar="NAME", help="arm a stub barrier of this name for the job first")
    case.add_argument("--pass-first", type=int, help="with --arm: items let through before holding")
    case.add_argument("--max-hold", type=int, help="with --arm: seconds the barrier may hold")
    case.add_argument("--max-held", type=int, help="with --arm: requests it may hold at once")
    fetch = commands.add_parser("fetch")
    fetch.add_argument("--job", required=True)
    fetch.add_argument("--via", help="an instance address; the TLS name stays the target's")
    admin = commands.add_parser("admin").add_subparsers(dest="operation", required=True)
    admin.add_parser("status")
    admin.add_parser("sync-ledger")
    arm = admin.add_parser("arm")
    arm.add_argument("--name", required=True)
    arm.add_argument("--job", required=True)
    arm.add_argument("--pass-first", type=int, required=True)
    arm.add_argument("--max-hold", type=int, required=True)
    arm.add_argument("--max-held", type=int, required=True)
    release = admin.add_parser("release")
    release.add_argument("--name", required=True)
    expire = admin.add_parser("expire")
    expire.add_argument("--reason", required=True)
    allowlist = admin.add_parser("allowlist")
    allowlist.add_argument("--file", required=True, help="a JSON list of the run's gateway egress CIDRs")
    helper = commands.add_parser("helper")
    helper.add_argument("operation", choices=("rewrite", "observe"))
    helper.add_argument("--job", required=True)
    helper.add_argument("--reads", type=int, default=1)
    helper.add_argument("--interval", type=float, default=5.0)
    return parser


def _check(manifest: Manifest) -> int:
    totals = {kind: {"jobs": 0, "items": 0} for kind in KINDS}
    for slot in manifest.slots:
        totals[slot.kind]["jobs"] += 1
        totals[slot.kind]["items"] += slot.items
    print(json.dumps({"version": VERSION, "manifest_sha256": manifest.sha256, "run": manifest.run,
                      "minutes": manifest.schedule_minutes(), "scheduled": totals}, indent=1))
    return 0


def _admin(manifest: Manifest, args) -> int:
    driver = Driver(manifest)
    if args.operation == "status":
        print(json.dumps(driver.admin.status(), indent=1, sort_keys=True))
    elif args.operation == "sync-ledger":
        driver.sync_ledger()
        print(f"ledger copy at {driver.paths['ledger']}")
    elif args.operation == "arm":
        driver.admin.arm(args.name, args.job, args.pass_first, args.max_hold, args.max_held)
    elif args.operation == "release":
        driver.admin.release(args.name)
    elif args.operation == "expire":
        driver.admin.expire(args.reason)
    elif args.operation == "allowlist":
        with open(args.file, "rb") as source:
            cidrs = json.loads(source.read(1 << 20))
        if type(cidrs) is not list or any(type(cidr) is not str for cidr in cidrs):
            raise Refused("the allowlist file must be a JSON list of CIDR strings")
        driver.admin.allowlist(cidrs)
    return 0


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    try:
        manifest = Manifest.load(args.manifest)
        if args.command == "check":
            return _check(manifest)
        if args.command == "stub":
            done = threading.Event()
            signal.signal(signal.SIGTERM, lambda *_: done.set())
            signal.signal(signal.SIGINT, lambda *_: done.set())
            serve(manifest, lambda ports: print(f"stub listening: provider {ports[0]}, admin {ports[1]}",
                                                flush=True), done)
            return 0
        if args.command == "controller":
            return Controller(manifest).run()
        if args.command == "helper":
            helper = Helper(manifest)
            if args.operation == "rewrite":
                return helper.rewrite(args.job)
            return helper.observe(args.job, args.reads, args.interval)
        if args.command == "admin":
            return _admin(manifest, args)
        driver = Driver(manifest)
        if args.command == "submit":
            return driver.submit()
        if args.command == "drain":
            return driver.drain()
        if args.command == "resolve":
            return driver.resolve()
        if args.command == "case":
            arm = None
            if args.arm is not None:
                if None in (args.pass_first, args.max_hold, args.max_held):
                    raise Refused("--arm needs --pass-first, --max-hold and --max-held")
                arm = {"name": args.arm, "pass_first": args.pass_first, "max_hold": args.max_hold,
                       "max_held": args.max_held}
            return driver.case(args.case, args.kind, arm)
        if args.command == "fetch":
            return driver.fetch(args.job, args.via)
        if args.command == "report":
            report = driver.report()
            print(json.dumps(report["accounting"], indent=1, sort_keys=True))
            return 0 if report["accounting"]["complete"] else 4
        if args.command == "cleanup":
            return driver.cleanup()
    except (ManifestError, CredentialError, JournalError, LedgerError, Refused, HelperRefused) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 2
    except (CallError, AnswerError, OSError) as error:
        print(f"failed: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
