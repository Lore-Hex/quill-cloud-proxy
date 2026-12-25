#!/usr/bin/env python3
from __future__ import annotations

import ast
import concurrent.futures
import contextlib
import hashlib
import http.client
import importlib.util
import io
import itertools
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import traceback
import unittest
import urllib.error
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Callable
from unittest import mock

from cloud_dns_records import listed_record, listed_record_ips, record_ips
import dns_geo_health
from malformed_answers import (NOT_AN_OBJECT, NOTHING, SENTINEL, cloud_dns_absent, cloud_dns_geo,
                               cloud_dns_listings, drain_payloads, leaks, value_shapes)


# The real ones, for the tests that run a real (stub) process on purpose.
REAL_RUN = subprocess.run
REAL_POPEN = subprocess.Popen


def _offline(command) -> None:
    if isinstance(command, str) or Path(command[0]).name not in {"bash", "python3", "python", Path(sys.executable).name}:
        raise AssertionError(f"unmocked external command: {command}")


class OfflinePopen(REAL_POPEN):
    """What subprocess.run starts too: the verifier is started this way."""

    def __init__(self, args, *rest, **kwargs) -> None:
        _offline(args)
        super().__init__(args, *rest, **kwargs)


def http_error(test: unittest.TestCase, url: str, code: int, message: str,
               headers: http.client.HTTPMessage | None = None, body: io.BytesIO | None = None) -> urllib.error.HTTPError:
    """An HTTPError that ends with its test. One left open says so on stderr
    when it is collected, which may be while a later test reads what its own
    code printed there."""
    error = urllib.error.HTTPError(url, code, message, headers or http.client.HTTPMessage(), body)
    test.addCleanup(error.close)
    return error


def setUpModule() -> None:
    # An HTTPError nobody closed says so when it is collected, which is during
    # whichever later test, and some of those compare all of stderr.
    warnings.filterwarnings("ignore", "Implicitly cleaning up <HTTPError", ResourceWarning)
    # Any missed mock must fail here, never reach credentials or the network.
    def offline_run(command, *args, **kwargs):
        _offline(command)
        return REAL_RUN(command, *args, **kwargs)

    for patch in (mock.patch.object(reconciler, "CANONICAL_GEO", False),
                  # The new independent DNS phase is exercised in test_trusted_api_dns.
                  mock.patch.object(reconciler, "provision_trusted_delegations"),
                  mock.patch.object(reconciler, "reconcile_trusted"),
                  mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", False),
                  mock.patch.object(subprocess, "run", side_effect=offline_run),
                  mock.patch.object(subprocess, "Popen", OfflinePopen),
                  mock.patch.object(reconciler, "_run_verifier", _verifier_through_run),
                  # Every run reads it first, in every setting (read_balancer_address).
                  mock.patch.object(reconciler.balancer, "address", return_value=BALANCER_ADDRESS)):
        patch.start()
        unittest.addModuleCleanup(patch.stop)
    for patch in (mock.patch.object(socket.socket, "connect", side_effect=AssertionError("unmocked network")),
                  mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("unmocked network"))):
        # A worker thread that outlives its test's mocks fails no test of its
        # own with that: the module does, at its end.
        unittest.addModuleCleanup(patch.start().assert_not_called)
        unittest.addModuleCleanup(patch.stop)


@contextlib.contextmanager
def worker_joined(name: str):
    """Wait, on the way out, for the worker threads called `name` that the
    reconciler left behind. Enter it inside the mocks such a worker uses, so
    that none is taken away under it: it would go on with the real thing."""
    try:
        yield
    finally:
        for thread in threading.enumerate():
            if thread.name == name:
                thread.join(10)
                assert not thread.is_alive(), f"{name} is still running"


def _verifier_through_run(argv: list[str], *, timeout: float) -> subprocess.CompletedProcess:
    # What _run_verifier promises, through subprocess.run, so a test fakes the
    # verifier as it fakes any command. Its process group, the one thing this
    # leaves out, is checked on the real one in VerifierProcessGroupTests.
    return reconciler.subprocess.run(argv, capture_output=True, text=True, timeout=timeout)


def ctrl_c_raises(test: unittest.TestCase) -> None:
    """For the rest of `test`, SIGINT raises KeyboardInterrupt, as a Ctrl-C does
    in a terminal (a process started in the background inherits it ignored),
    and raises it at once: Python handles a signal caught just as the main
    thread begins to wait only once that wait is next woken, so the main
    thread is woken ten times a second, by a signal nothing here uses."""
    test.addCleanup(signal.signal, signal.SIGINT, signal.signal(signal.SIGINT, signal.default_int_handler))
    test.addCleanup(signal.signal, signal.SIGURG, signal.signal(signal.SIGURG, lambda *_: None))
    stop = threading.Event()

    def wake() -> None:
        while not stop.wait(0.1):
            signal.pthread_kill(threading.main_thread().ident, signal.SIGURG)

    waker = threading.Thread(target=wake, name="waker", daemon=True)
    test.addCleanup(waker.join)
    test.addCleanup(stop.set)
    waker.start()


# The start of a process that a test sends real Ctrl-Cs: the reconciler, loaded
# from sys.argv[1] as `r`, with SIGINT as ctrl_c_raises has it.
DRIVER_START = textwrap.dedent("""
    import importlib.util, os, signal, sys, threading, time
    sys.path.insert(0, os.path.dirname(sys.argv[1]))
    spec = importlib.util.spec_from_file_location("reconcile_enclave_dns", sys.argv[1])
    r = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(r)
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGURG, lambda *_: None)

    def wake():
        while True:
            time.sleep(0.1)
            signal.pthread_kill(threading.main_thread().ident, signal.SIGURG)

    threading.Thread(target=wake, name="waker", daemon=True).start()
""")


def ctrl_c_when(test: unittest.TestCase, *ready: Callable[[], bool],
                then: Callable[[], object] | None = None) -> list[float]:
    """Send this process a Ctrl-C (SIGINT) each time the next of `ready`
    holds, from a thread of its own, then call `then`; return the times it
    sent them (time.monotonic), as it sends them.

    What it is waiting to send is cancelled, and its thread joined, when
    `test` ends; SIGINT is ignored from then until the handler found now is
    put back, so one sent as `test` ends lands in no other test.
    """
    sent: list[float] = []
    stop = threading.Event()

    def send() -> None:
        for holds in ready:
            while not holds():
                if stop.wait(0.005):
                    return
            sent.append(time.monotonic())
            os.kill(os.getpid(), signal.SIGINT)
        if then is not None:
            then()

    sender = threading.Thread(target=send, name="ctrl-c", daemon=True)
    test.addCleanup(signal.signal, signal.SIGINT, signal.getsignal(signal.SIGINT))
    test.addCleanup(sender.join)
    test.addCleanup(stop.set)
    test.addCleanup(signal.signal, signal.SIGINT, signal.SIG_IGN)
    sender.start()
    return sent


@contextlib.contextmanager
def joins_begun() -> Iterator[list[float]]:
    """The times (time.monotonic) at which a pool's join begins: its shutdown
    that waits for what is running, as its `with` block's end is."""
    begun: list[float] = []
    real = concurrent.futures.ThreadPoolExecutor.shutdown

    def shutdown(pool, wait: bool = True, *, cancel_futures: bool = False) -> None:
        if wait:
            begun.append(time.monotonic())
        real(pool, wait, cancel_futures=cancel_futures)

    with mock.patch.object(concurrent.futures.ThreadPoolExecutor, "shutdown", shutdown):
        yield begun


@contextlib.contextmanager
def held_until_shut_down(name: str) -> Iterator[None]:
    """The one worker of reconciler._background(`name`) begins nothing it is
    given until that pool's shutdown has cancelled whatever it cancels: what
    the run's end finds not begun, however the threads are scheduled."""
    held = threading.Event()
    pools: list[concurrent.futures.ThreadPoolExecutor] = []
    real_background, real_shutdown = reconciler._background, concurrent.futures.ThreadPoolExecutor.shutdown

    def background(given: str, *args, **kwargs) -> concurrent.futures.ThreadPoolExecutor:
        pool = real_background(given, *args, **kwargs)
        if given == name:
            pools.append(pool)
            pool.submit(held.wait, 30)
        return pool

    def shutdown(pool, wait: bool = True, *, cancel_futures: bool = False) -> None:
        if pool in pools:
            real_shutdown(pool, False, cancel_futures=cancel_futures)
            held.set()
        real_shutdown(pool, wait, cancel_futures=cancel_futures and pool not in pools)

    with mock.patch.object(reconciler, "_background", background), \
            mock.patch.object(concurrent.futures.ThreadPoolExecutor, "shutdown", shutdown):
        try:
            yield
        finally:
            held.set()


def balancer_address_unread() -> contextlib.ExitStack:
    """What read_balancer_address sets, as a run finds it (not read yet, so
    unknown), and put back after: what an earlier test left never stands in
    for this run's read."""
    stack = contextlib.ExitStack()
    for name, unread in (("_BALANCER_ADDRESS", None), ("_BALANCER_ADDRESS_UNREAD", True)):
        if hasattr(reconciler, name):
            stack.enter_context(mock.patch.object(reconciler, name, unread))
    return stack


def tearDownModule() -> None:
    # pytest invokes unittest module hooks but does not run its cleanup stack.
    unittest.doModuleCleanups()


SCRIPT = Path(__file__).with_name("reconcile-enclave-dns.py")
# A mutation run's watch (check_balancer_mutations.run_gate), carried into
# every environment a test makes from nothing, so that what it starts runs
# under the watch too, and writes no bytecode where none is to be written
# (check_fresh_environments). Empty outside a run that asks for neither.
WATCH = {key: os.environ[key] for key in ("PYTHONPATH", "BALANCER_MUTANT_WATCH", "PYTHONDONTWRITEBYTECODE")
         if key in os.environ and ("BALANCER_MUTANT_WATCH" in os.environ or key == "PYTHONDONTWRITEBYTECODE")}
SPEC = importlib.util.spec_from_file_location("reconcile_enclave_dns", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
reconciler = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(reconciler)
REAL_RUN_VERIFIER = reconciler._run_verifier


HEALTH_URL = dns_geo_health.health_check_url(reconciler.PROJECT, "canonical-dns-tcp")
HEALTH_CHECK = {"name": "canonical-dns-tcp", "kind": "compute#healthCheck",
               "selfLink": HEALTH_URL, "type": "TCP", "checkIntervalSec": 30,
               "timeoutSec": 5, "healthyThreshold": 2, "unhealthyThreshold": 2,
               "sourceRegions": ["us-east1", "europe-west1", "asia-east1"],
               "tcpHealthCheck": {"port": 443}}


class GcloudReadTests(unittest.TestCase):
    def test_transient_failure_is_retried_and_then_parsed(self) -> None:
        failed = mock.Mock(returncode=1, stdout="", stderr="UNAVAILABLE")
        succeeded = mock.Mock(returncode=0, stdout='[{"name": "ok"}]', stderr="")
        with (
            mock.patch.object(
                reconciler.subprocess,
                "run",
                side_effect=[failed, succeeded],
            ) as run,
            mock.patch.object(reconciler.time, "sleep") as sleep,
        ):
            result = reconciler.gcloud_json(["dns", "record-sets", "list"])

        self.assertEqual(result, [{"name": "ok"}])
        self.assertEqual(run.call_count, 2)
        self.assertEqual(
            run.call_args.kwargs["timeout"],
            reconciler.GCLOUD_TIMEOUT_SECONDS,
        )
        sleep.assert_called_once_with(0.5)

    def test_persistent_failure_names_its_exit_status_never_what_gcloud_said(self) -> None:
        # What gcloud prints for a failed read of a record can quote what
        # the record holds, the balancer's address included: neither its
        # stderr nor its stdout is logged or raised.
        failed = mock.Mock(returncode=1, stdout=f"{SENTINEL}\n", stderr=f"backend unavailable {SENTINEL}")
        printed = io.StringIO()
        with (
            mock.patch.object(
                reconciler.subprocess,
                "run",
                return_value=failed,
            ),
            mock.patch.object(reconciler.time, "sleep"),
            contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed),
            self.assertRaisesRegex(RuntimeError, "failed after 3 attempts: exit status 1$") as raised,
        ):
            reconciler.gcloud_json(["dns", "record-sets", "list"])
        self.assertFalse(leaks(str(raised.exception) + printed.getvalue()))
        self.assertNotIn("backend unavailable", str(raised.exception) + printed.getvalue())

    def test_an_empty_answer_is_retried_and_never_read_as_an_empty_list(self) -> None:
        # gcloud lists nothing as []; an empty answer says nothing at all.
        empty = mock.Mock(returncode=0, stdout="", stderr="")
        listed = mock.Mock(returncode=0, stdout="[]\n", stderr="")
        with (
            mock.patch.object(reconciler.subprocess, "run", side_effect=[empty, listed]) as run,
            mock.patch.object(reconciler.time, "sleep"),
        ):
            self.assertEqual(reconciler.gcloud_json(["dns", "record-sets", "list"]), [])
        self.assertEqual(run.call_count, 2)
        for stdout in ("", " \n"):
            with (
                self.subTest(stdout=stdout),
                mock.patch.object(reconciler.subprocess, "run",
                                  return_value=mock.Mock(returncode=0, stdout=stdout, stderr="")) as run,
                mock.patch.object(reconciler.time, "sleep"),
                self.assertRaisesRegex(RuntimeError, "the answer was empty"),
            ):
                reconciler.gcloud_json(["dns", "record-sets", "list"])
            self.assertEqual(run.call_count, reconciler.GCLOUD_ATTEMPTS)

    def test_a_listing_that_is_not_a_list_of_record_sets_cannot_be_read(self) -> None:
        # Not "no such record": not "no drains" for the drain record, not "no
        # balancer" for a canonical one. What it held is not said.
        record_set = {"name": "r.", "type": "A", "rrdatas": ["198.51.100.7"]}
        for rows in ({}, None, {"error": "198.51.100.7"}, [1], ["198.51.100.7"], "text", record_set):
            with self.subTest(rows=rows), mock.patch.object(reconciler, "gcloud_json", return_value=rows):
                with self.assertRaisesRegex(RuntimeError, "the A record r. could not be read") as raised:
                    reconciler.current_dns_record("z", "r.", "A")
                self.assertNotIn("198.51.100.7", str(raised.exception))
                with self.assertRaisesRegex(RuntimeError, "the TXT record r. could not be read"):
                    reconciler.current_dns_txt("z", "r.")
        with mock.patch.object(reconciler, "gcloud_json", return_value=[]):
            self.assertIsNone(reconciler.current_dns_record("z", "r.", "A"))
            self.assertEqual(reconciler.current_dns_txt("z", "r."), [])

    def timed_reads(self, attempts: int, answer, *, deadline: float | None):
        """gcloud_json with `attempts` attempts, each answered by
        answer(attempt, timeout) on a clock that each attempt and backoff
        moves on, inside a phase whose deadline is `deadline` (from 1000)."""
        now = [1000.0]
        timeouts: list[float] = []

        def run(argv, timeout=None, **kwargs):
            timeouts.append(timeout)
            return answer(len(timeouts), timeout, now, argv)

        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(reconciler, "GCLOUD_ATTEMPTS", attempts))
        stack.enter_context(mock.patch.object(reconciler, "GCLOUD_TIMEOUT_SECONDS", 10.0))
        stack.enter_context(mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: now[0]))
        stack.enter_context(mock.patch.object(reconciler.subprocess, "run", side_effect=run))
        stack.enter_context(mock.patch.object(reconciler.time, "sleep",
                                              side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        stack.enter_context(reconciler._calls_until(deadline, phase="the regional names"))
        return stack, timeouts

    def test_an_attempt_cut_at_the_phase_deadline_is_out_of_time_whichever_attempt_it_was(self) -> None:
        # Those before it failed at once; it runs to the deadline, which
        # cuts its 10 s timeout short. The last attempt too: out of time,
        # which the phase catches, not a failed read.
        def answer(attempt, timeout, now, argv):
            if attempt < attempts:
                return subprocess.CompletedProcess(argv, 1, "", "UNAVAILABLE")
            now[0] += timeout
            raise subprocess.TimeoutExpired(argv, timeout)

        # attempts: (the deadline, the last attempt's timeout after the
        # backoffs of 0.5 and 1 s)
        for attempts, (deadline, cut) in {1: (1003.0, 3.0), 2: (1003.0, 2.5), 3: (1004.5, 3.0)}.items():
            with self.subTest(attempts=attempts):
                stack, timeouts = self.timed_reads(attempts, answer, deadline=deadline)
                with stack, self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                                   "^the regional names reached its deadline$"):
                    reconciler.gcloud_json(["dns", "record-sets", "list"])
                self.assertEqual(len(timeouts), attempts)
                self.assertEqual(timeouts[-1], cut)

    def test_an_attempt_that_runs_to_its_own_timeout_before_the_deadline_is_tried_again(self) -> None:
        # With time left, or no phase deadline at all, an attempt that runs
        # to its own timeout is tried again, and the last such one is a
        # failed read, not out of time.
        def answer(attempt, timeout, now, argv):
            now[0] += timeout
            raise subprocess.TimeoutExpired(argv, timeout)

        for deadline in (1100.0, None):
            with self.subTest(deadline=deadline):
                stack, timeouts = self.timed_reads(3, answer, deadline=deadline)
                with stack, self.assertRaisesRegex(RuntimeError, "failed after 3 attempts: TimeoutExpired") as caught:
                    reconciler.gcloud_json(["dns", "record-sets", "list"])
                self.assertNotIsInstance(caught.exception, reconciler.DeadlineExceeded)
                self.assertEqual(timeouts, [10.0, 10.0, 10.0])

    def test_a_backoff_that_would_end_at_the_deadline_is_not_slept(self) -> None:
        # The first attempt fails at once; its 0.5 s backoff would end just
        # at the deadline, so the read is out of time now, with no sleep.
        def answer(attempt, timeout, now, argv):
            return subprocess.CompletedProcess(argv, 1, "", "UNAVAILABLE")

        stack, timeouts = self.timed_reads(3, answer, deadline=1000.5)
        with stack:
            with mock.patch.object(reconciler.time, "sleep") as sleep, \
                    self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the regional names reached its deadline$"):
                reconciler.gcloud_json(["dns", "record-sets", "list"])
        sleep.assert_not_called()
        self.assertEqual(len(timeouts), 1)

    def test_a_cold_name_whose_change_ran_out_of_time_is_not_read_again(self) -> None:
        # The CNAME's replacement ran out of the phase's time: raised as it
        # is, with no second read of the CNAME, and so no plain write after
        # it if the CNAME has gone meanwhile.
        cnames = iter([{"name": "api-us-east4.quillrouter.com.", "type": "CNAME", "rrdatas": ["cold.example."]},
                       None])
        with mock.patch.object(reconciler, "current_dns_record", side_effect=lambda *args: next(cnames)) as read, \
                mock.patch.object(reconciler, "replace_cname_with_ips",
                                  side_effect=reconciler.DeadlineExceeded("the regional names reached its deadline")), \
                mock.patch.object(reconciler, "current_dns_ips") as ips, \
                mock.patch.object(reconciler.subprocess, "run") as run, \
                mock.patch.object(reconciler, "_check_pinned_drains"), \
                self.assertRaisesRegex(reconciler.DeadlineExceeded, "the regional names reached its deadline"):
            reconciler.set_dns_ips("quillrouter-com", "api-us-east4.quillrouter.com.", ["203.0.113.2"])
        self.assertEqual(read.call_count, 1)
        ips.assert_not_called()
        run.assert_not_called()

    def test_a_phase_deadline_bounds_its_own_thread_alone(self) -> None:
        # What runs beside a phase on another thread (the delegations, the
        # balancer check, a region's read under bounds of its own) is not
        # bounded by it, nor is the phase by what that thread sets.
        seen: dict[str, object] = {}

        def beside() -> None:
            seen["unbounded"] = reconciler._bounded(30.0)
            with reconciler._calls_until(1010.0, phase="the regional names"):
                seen["own"] = reconciler._bounded(30.0)
                seen["phase"] = reconciler._CALL.phase
                ready.set()
                done.wait(5)

        ready, done = threading.Event(), threading.Event()
        with mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                reconciler._calls_until(999.0):
            worker = threading.Thread(target=beside)
            worker.start()
            self.assertTrue(ready.wait(5))
            # The other thread is inside its own bounds now.
            with self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the membership phase reached its deadline$"):
                reconciler._bounded(30.0)
            done.set()
            worker.join(5)
        self.assertEqual(seen, {"unbounded": 30.0, "own": 10.0, "phase": "the regional names"})
        self.assertIsNone(reconciler._CALL.deadline)


class ConfidentialDNSPolicyTests(unittest.TestCase):
    def test_hostnames_are_serial_per_gateway_but_gateways_are_parallel(self) -> None:
        fleet = [{"ip": "34.1.1.1"}, {"ip": "34.2.2.2"}, {"ip": "34.1.1.1"}]
        lock = threading.Lock()
        active: set[str] = set()
        seen: set[tuple[str, str]] = set()
        overlap: list[str] = []
        first_hosts = threading.Barrier(len({item["ip"] for item in fleet}), timeout=5)

        def attest(ip, digest, *, api_host, confidential_host):
            self.assertEqual(digest, "sha256:release")
            self.assertEqual(api_host, confidential_host)
            with lock:
                seen.add((ip, api_host))
                if ip in active:
                    overlap.append(ip)
                    return False
                active.add(ip)
            try:
                # A global serial loop deadlocks here; independent gateways
                # must reach their first verification together.
                if api_host == reconciler.CONFIDENTIAL_HOSTS[0]:
                    first_hosts.wait()
                return True
            finally:
                with lock:
                    active.remove(ip)

        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", side_effect=attest),
            mock.patch.object(reconciler, "reconcile_dns_record") as publish,
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
        ):
            reconciler.reconcile_confidential(fleet, "sha256:release", apply=True)

        self.assertEqual(overlap, [])
        self.assertEqual(seen, {(item["ip"], host) for item in fleet
                                for host in reconciler.CONFIDENTIAL_HOSTS})
        self.assertEqual(publish.call_count, 2)
        for call in publish.call_args_list:
            self.assertEqual(call.args[2], sorted({item["ip"] for item in fleet}))

    def test_only_policy_qualified_instances_published(self) -> None:
        fleet = [{"ip": "34.1.1.1"}, {"ip": "34.2.2.2"}]
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", side_effect=lambda ip, *_args, **_kwargs: ip == "34.2.2.2") as attest,
            mock.patch.object(reconciler, "reconcile_dns_record") as publish,
        ):
            reconciler.reconcile_confidential(fleet, "sha256:release", apply=True)
        self.assertEqual(publish.call_count, 2)
        for call in publish.call_args_list:
            self.assertEqual(call.args[2], ["34.2.2.2"])
        for call in attest.call_args_list:
            self.assertEqual(call.kwargs["confidential_host"], call.kwargs["api_host"])
            self.assertIn(call.kwargs["api_host"], reconciler.CONFIDENTIAL_HOSTS)
        self.assertEqual(attest.call_count, 8)

    def test_candidate_without_one_mirror_certificate_is_not_published(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", side_effect=lambda *_args, **kw: kw["api_host"] != "api.confidential.allyrouter.com"),
            mock.patch.object(reconciler, "reconcile_dns_record") as publish,
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
        ):
            reconciler.reconcile_confidential([{"ip": "34.1.1.1"}], "sha256:release", apply=True)
        publish.assert_not_called()

    def test_challenge_delegation_does_not_publish_inference_addresses(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler.subprocess, "run") as run,
        ):
            reconciler.provision_confidential_challenge_delegation(apply=True)
        command = run.call_args.args[0]
        self.assertIn("CNAME", command)
        self.assertIn("_acme-challenge.api.confidential.quillrouter.com.", command)
        self.assertIn("_acme-challenge.api-confidential-quillrouter.trustedrouter.com.", command)

    def test_confidential_dns_failures_do_not_skip_ordinary_updates(self) -> None:
        fleet = [{"ip": "100.64.1.1", "name": "one", "region": "us-central1"},
                 {"ip": "100.64.1.2", "name": "two", "region": "us-east4"}]
        for operation in ("provision_confidential_challenge_delegation", "reconcile_confidential"):
            with (
                self.subTest(operation=operation),
                mock.patch.object(sys, "argv", [str(SCRIPT), "--apply"]),
                mock.patch.object(reconciler, "provision_confidential_challenge_delegation"),
                mock.patch.object(reconciler, "reconcile_confidential"),
                mock.patch.object(reconciler, operation, side_effect=subprocess.TimeoutExpired("gcloud", 10)),
                mock.patch.object(reconciler, "trust_digests", return_value=["sha256:release"]),
                mock.patch.object(reconciler, "discover_instances", return_value=fleet),
                mock.patch.object(reconciler, "attest_fleet_with_release_fallback", return_value=([(item, True) for item in fleet], ["sha256:release"])),
                mock.patch.object(reconciler, "persistent_drains", return_value={}),
                mock.patch.object(reconciler, "EXCLUDE_CANONICAL_REGIONS", set()),
                mock.patch.object(reconciler, "current_dns_record", return_value=None),
                mock.patch.object(reconciler, "reconcile_dns_record") as publish,
                mock.patch.object(reconciler, "membership_leaving", return_value=frozenset()),
                mock.patch.object(reconciler, "replace_dns_record"),
                mock.patch.object(reconciler, "refresh_membership_marker"),
                mock.patch.object(reconciler, "PUBLISH_REGIONAL", False),
                # The derived probes still start ahead; nothing here reads them.
                mock.patch.object(reconciler, "attest", return_value=True),
                # Read again before the derived names: both still running.
                mock.patch.object(reconciler, "_running_enclave_rows", return_value=[
                    {"name": item["name"], "networkInterfaces": [{"accessConfigs": [{"natIP": item["ip"]}]}]}
                    for item in fleet]),
                balancer_address_unread(),
            ):
                try:
                    self.assertEqual(reconciler._main_unlocked(), 1)
                finally:
                    # What _main_once does on the way out: nothing this pass started runs on.
                    reconciler._end_run(reconciler._PROBES)
                publish.assert_any_call(reconciler.DNS_ZONE, reconciler.RECORD,
                                        ["100.64.1.1", "100.64.1.2"], apply=True, label="canonical", current_ips=[],
                                        floor_fallback=False)

    def test_zero_qualified_instances_removes_unsafe_records(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "current_dns_ips", return_value=["34.1.1.1"]),
            mock.patch.object(reconciler.subprocess, "run") as run,
        ):
            reconciler.reconcile_confidential([], "sha256:release", apply=False)
            run.assert_not_called()
            reconciler.reconcile_confidential([], "sha256:release", apply=True)
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertIn("delete", call.args[0])
            self.assertTrue(call.kwargs["check"])

    def test_missing_confidential_dns_is_not_a_silent_success(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", return_value=False),
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
            mock.patch.object(reconciler.subprocess, "run") as run,
            mock.patch.object(reconciler, "log") as log,
        ):
            reconciler.reconcile_confidential([{"ip": "34.1.1.1"}], "sha256:release", apply=True)
            run.assert_not_called()
            log.assert_any_call("reconcile: ERROR: no policy-qualified confidential gateway; confidential DNS remains fail-closed")

    def test_verifier_gets_policy_probe_flag(self) -> None:
        with mock.patch.object(reconciler.subprocess, "run", return_value=mock.Mock(returncode=0)) as run:
            self.assertTrue(reconciler.attest("34.1.1.1", "sha256:release", confidential_host="api.confidential.trustedrouter.com"))
        self.assertIn("--require-confidential-host", run.call_args.args[0])


class GcpEnclaveInventoryTests(unittest.TestCase):
    def test_discovery_excludes_regions_absent_from_rollout_inventory(self) -> None:
        rows = [
            {
                "name": "active",
                "zone": "projects/p/zones/us-central1-a",
                "networkInterfaces": [{"accessConfigs": [{"natIP": "203.0.113.1"}]}],
            },
            {
                "name": "retired",
                "zone": "projects/p/zones/southamerica-east1-a",
                "networkInterfaces": [{"accessConfigs": [{"natIP": "203.0.113.2"}]}],
            },
        ]
        with mock.patch.object(reconciler, "gcloud_json", return_value=rows):
            fleet = reconciler.discover_instances()

        self.assertEqual([instance["name"] for instance in fleet], ["active"])
        self.assertNotIn("southamerica-east1", reconciler.GCP_ENCLAVE_REGIONS)

    def pending_regions(self, contents: str | None) -> frozenset[str]:
        serving = frozenset({"us-central1", "europe-west4", "us-east4"})
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "gcp-enclave-migs-pending.txt"
            if contents is not None:
                path.write_text(contents, encoding="utf-8")
            with mock.patch.object(reconciler, "GCP_ENCLAVE_PENDING_INVENTORY", path):
                return reconciler.gcp_enclave_pending_regions(serving)

    def test_pending_inventory_is_parsed_like_the_main_one(self) -> None:
        self.assertEqual(
            self.pending_regions("us-west1:quill-enclave-mig-uswest1\n"),
            frozenset({"us-west1"}),
        )
        # After promotion the file stays in place, empty.
        self.assertEqual(self.pending_regions(""), frozenset())
        for contents, message in (
            ("us-west1\n", "invalid GCP enclave inventory entry"),
            ("# bootstrapping\n", "invalid GCP enclave inventory entry"),
            ("us-west1:a\nus-west1:b\n", "must contain unique regions"),
        ):
            with self.subTest(contents=contents):
                with self.assertRaisesRegex(ValueError, message):
                    self.pending_regions(contents)

    def test_region_cannot_be_both_serving_and_pending(self) -> None:
        with self.assertRaisesRegex(
            ValueError, r"both serving and pending: \['us-east4'\]"
        ):
            self.pending_regions(
                "us-west1:quill-enclave-mig-uswest1\n"
                "us-east4:quill-enclave-mig-useast4\n"
            )

    def test_absent_pending_inventory_means_no_pending_regions(self) -> None:
        # An image or checkout from before the file existed.
        self.assertEqual(self.pending_regions(None), frozenset())
        with mock.patch.object(reconciler, "GCP_ENCLAVE_PENDING_REGIONS", frozenset()):
            self.assertEqual(
                reconciler.known_enclave_regions(), reconciler.GCP_ENCLAVE_REGIONS
            )
            self.assertEqual(
                reconciler.canonical_excluded_regions(),
                reconciler.EXCLUDE_CANONICAL_REGIONS,
            )

    def test_repository_inventories_load(self) -> None:
        self.assertTrue(reconciler.GCP_ENCLAVE_REGIONS)
        self.assertFalse(
            reconciler.GCP_ENCLAVE_REGIONS & reconciler.GCP_ENCLAVE_PENDING_REGIONS
        )


def _instance(name: str, zone: str, ip: str) -> dict:
    return {
        "name": name,
        "zone": f"projects/p/zones/{zone}",
        "networkInterfaces": [{"accessConfigs": [{"natIP": ip}]}],
    }


# Captured from the reconciler as it was before pending regions existed
# (origin/main at cf22daf), driven by PendingRegionTests.reconcile() below.
WITHOUT_PENDING_LOG = """\
reconcile: ignoring west in non-inventory region us-west1
reconcile: ignoring retired in non-inventory region southamerica-east1
reconcile: 2 running enclave instances; accepting digest(s) sha256:release…
  [ok ] us-central1    203.0.113.1     central
  [ok ] us-east4       203.0.113.2     east
reconcile: 2 healthy across 2 regions ['us-central1', 'us-east4']
reconcile: canonical api.trustedrouter.com. [] -> ['203.0.113.1', '203.0.113.2']
reconcile: APPLIED canonical api.trustedrouter.com.
reconcile: compatibility mirror api.quillrouter.com. [] -> ['203.0.113.1', '203.0.113.2']
reconcile: APPLIED compatibility mirror api.quillrouter.com.
  [regional ok ] us-central1    203.0.113.1     api-us-central1.quillrouter.com
  [regional ok ] us-east4       203.0.113.2     api-us-east4.quillrouter.com
  regional api-us-central1.quillrouter.com. [] -> ['203.0.113.1']
  regional api-us-central1.quillrouter.com. APPLIED
  regional api-us-east4.quillrouter.com. [] -> ['203.0.113.2']
  regional api-us-east4.quillrouter.com. APPLIED
"""

CENTRAL, EAST, WEST, RETIRED = (
    "203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4",
)
# A documentation address (RFC 5737) for the balancer's, held by no record here.
BALANCER_ELSEWHERE = "198.51.100.200"
# What a run reads as the balancer's address unless a test says otherwise
# (setUpModule). A documentation address (RFC 5737) that no other constant
# or record in this file uses.
BALANCER_ADDRESS = "198.51.100.77"
# The freshness markers' clock in a pass (membership_now): any fixed time.
NOW = 1_800_000_000
FLEET_ROWS = [
    _instance("central", "us-central1-a", CENTRAL),
    _instance("east", "us-east4-b", EAST),
    _instance("west", "us-west1-a", WEST),
    _instance("retired", "southamerica-east1-a", RETIRED),
]
SERVING = frozenset({"us-central1", "europe-west4", "us-east4"})
PENDING = frozenset({"us-west1"})
# The two membership records, by their exact names (reconcile_membership).
MEMBERSHIP_NAMES = frozenset({"_gateway-vms.api.trustedrouter.com.", "_gateway-vms.api.quillrouter.com."})


def marker(at: int, ips: tuple[str, ...] = (CENTRAL, EAST)) -> str:
    """A freshness marker as Cloud DNS lists it, computed here from the format
    the runbook and quill-router's collector document, not by the reconciler."""
    joined = "\n".join(sorted(set(ips)))
    return f'"v2 at={at} set={hashlib.sha256(joined.encode()).hexdigest()[:16]}"'
WEST_RECORD = "api-us-west1.quillrouter.com."
# Whether a pass is an execution of the scheduled job (run_reconcile's `job`)
# when its test does not say. Tests of what must hold in both orders are run
# again with it set (test_reconcile_balancer.InTheJob).
PASS_IN_THE_JOB = False


def run_reconcile(
    *,
    pending: frozenset[str],
    geo: bool = False,
    initial_dns: dict[str, dict] | None = None,
    minimum: int = 2,
    health_check=HEALTH_CHECK,
    health_url=HEALTH_URL,
    apply: bool = True,
    zone_config=None,
    serving: frozenset[str] = SERVING,
    env_excluded: frozenset[str] = frozenset(),
    drains: dict[str, str] | None = None,
    drain_reads: list[dict[str, str]] | None = None,
    drain_during_attestation: tuple[str, dict[str, str]] | None = None,
    drain_during_dns_read: tuple[str, dict[str, str], int] | None = None,
    drain_during_command: tuple[tuple[str, ...], dict[str, str]] | None = None,
    fail_command: tuple[str, ...] | None = None,
    cold_cnames: tuple[str, ...] = (),
    allow_promotion: frozenset[str] = frozenset(),
    unhealthy: tuple[str, ...] = (),
    real_confidential: bool = False,
    lease: bool = False,
    attested: list[tuple[str, str, tuple, dict]] | None = None,
    refuses_policy: tuple[str, ...] = (),
    handed_over: str | None = None,
    membership: bool = True,
    off_leaving: frozenset[str] | None = frozenset(),
    real_membership_leaving: bool = False,
    initial_txt: dict[str, list[str]] | None = None,
    now: int | None = None,
    extra_args: tuple[str, ...] = (),
    membership_change_errors: list[BaseException] | None = None,
    delegation=None,
    publish_regional: bool = True,
    failing: dict[tuple[str, ...], str] | None = None,
    job: bool | None = None,
    real_release: bool = False,
    during_attestation: Callable[[str, str], None] | None = None,
) -> SimpleNamespace:
    """Drive the real main() over FLEET_ROWS with --apply. Only gcloud reads,
    attestation and the gcloud subprocesses that change DNS are faked: the
    write helpers (set_dns_ips, replace_cname_with_ips) run for real and every
    `gcloud dns record-sets` change they issue is recorded in `writes`.

    `drains` is what every read of the persistent drain record returns.
    `drain_reads` instead scripts the reads in order (the last value repeats).
    `drain_during_attestation` = (host substring, drains): from the first
    attestation of a host containing that substring on, every drain read
    returns those drains. `drain_during_dns_read` = (record, drains, nth) does
    the same from that record's nth read of its current A rrdatas on. On the
    ordinary A-record path — what the canonical and mirror tests drive — a
    record is read twice before it changes: once to see whether anything
    differs, once inside set_dns_ips. The second is the LAST read before the
    guard and the write, so nth=2 injects as late as anything can there. A
    cold CNAME's promotion is not that path: it leaves through the
    transaction after ONE A read, so inject into that one with
    `drain_during_command` instead.
    `drain_during_command` = (gcloud argv prefix after "record-sets", drains)
    does it when that change command is issued, e.g. ("transaction", "add"):
    a drain landing inside a DNS transaction, after it was prepared and
    before it is executed. All three are the race: a deploy setting a drain
    while this pass is busy elsewhere. `fail_command` is the same kind of
    prefix and makes that gcloud call exit non-zero, which is what sends
    set_dns_ips into its opposite-verb retry. Each prefix in `failing` makes
    every such call exit non-zero too, printing that prefix's value.
    `real_confidential` runs the real confidential phase instead of recording
    what it was given. `lease` enables the single-flight lease with the GCS
    calls faked; `finished` then records how the lease was released.
    `attested`, if given, receives every attestation the pass asks for, as
    (ip, digest, positional arguments, keyword arguments). An address in
    `refuses_policy` attests but fails every policy probe (an attestation
    with `confidential_host`), as a release that lost enforcement would.
    The membership the pass hands the Route 53 copy goes to a file of the
    test's own (QUILL_MEMBERSHIP_FILE), never a workflow's RUNNER_TEMP, and
    is returned as `handover` (its JSON, or None if there is no file);
    `handed_over` is what that file holds before the pass (one left by an
    earlier pass).
    `membership=False` replaces the membership step with one that writes
    nothing: what a pass did before the membership records existed.
    `off_leaving` is what membership_leaving, the groups' read for the
    membership records with `off` (or after the pass's own read failed),
    returns (None: the groups could not be read); with the setting on, the
    balancer tests' fake answers the pass's own read.
    `real_membership_leaving` runs the real membership_leaving instead, so
    that its balancer.instances_leaving call is what a test sees. `initial_txt` holds the TXT records (the freshness markers) by
    name; TXT writes go to `txt_writes` and `txt`, never to `writes`. `now` is
    the marker clock (membership_now), NOW by default. An atomic change whose
    additions and deletions all name the two membership records goes to
    `membership_changes`; any other, one that also touches another name
    included, goes to `changes`. A change deletes what it deletes from `dns`
    before it adds, as changes.create does. `order` is every record written,
    as (name, type), in the order written. `extra_args` follow the --apply
    or --dry-run on the command line. `membership_change_errors` are raised,
    one per attempt and in order, by the membership changes, which then do
    not land. `delegation` stands in for the confidential certificate
    delegation (by default one that has nothing to do). `publish_regional`
    False leaves the regional names out (QUILL_PUBLISH_REGIONAL). Every read
    and change is bounded by the reconciler's deadline while one is set, as
    the real ones are (_bounded). `job` makes the run an execution of the
    scheduled Cloud Run job, the only one that writes the membership first and
    has deadlines for the whole pass; without it the run is a workflow's or an
    operator's (by default, PASS_IN_THE_JOB).
    `real_release` runs the real release of the lease, and `code` is then what
    it raised if its deadline cut it short. `during_attestation` is called in
    every attestation with its address and its host, and may raise."""
    job = PASS_IN_THE_JOB if job is None else job
    scripted = list(drain_reads) if drain_reads is not None else [dict(drains or {})]
    reads: list[dict[str, str]] = []
    flipped: list[dict[str, str]] = []
    a_reads: dict[str, int] = {}
    dns = dict(initial_dns or {})
    txt = {name: list(values) for name, values in (initial_txt or {}).items()}
    txt_writes: dict[str, list[str]] = {}
    changes: list[tuple[str, dict]] = []
    membership_changes: list[tuple[str, dict]] = []
    order: list[tuple[str, str]] = []

    bounded = getattr(reconciler, "_bounded", lambda timeout: timeout)
    change_errors = list(membership_change_errors or [])

    def gcloud_json(args: list[str]) -> list[dict]:
        bounded(10)
        if args[:3] == ["compute", "instances", "list"]:
            return FLEET_ROWS
        if args[:3] == ["dns", "managed-zones", "describe"]:
            return zone_config if zone_config is not None else {"visibility": "public", "dnssecConfig": {"state": "off"}}
        if args[:3] == ["compute", "health-checks", "describe"]:
            if isinstance(health_check, Exception):
                raise health_check
            return health_check
        if args[:3] != ["dns", "record-sets", "list"]:
            raise AssertionError(f"unexpected gcloud read: {args}")
        record = args[args.index("--name") + 1]
        record_type = args[args.index("--type") + 1]
        if record_type == "A":
            a_reads[record] = a_reads.get(record, 0) + 1
        if drain_during_dns_read is not None and record_type == "A":
            if record == drain_during_dns_read[0]:
                if a_reads[record] >= drain_during_dns_read[2]:
                    flipped.append(dict(drain_during_dns_read[1]))
        if record_type == "CNAME" and record in cold_cnames:
            return [{"name": record, "type": "CNAME", "ttl": 300,
                     "rrdatas": ["api.quillrouter.com."]}]
        if record_type == "A" and record in dns:
            return [dns[record]]
        if record_type == "TXT" and record in txt:
            return [{"name": record, "type": "TXT", "ttl": 60, "rrdatas": list(txt[record])}]
        return []

    def persistent_drains() -> dict[str, str]:
        bounded(10)
        if flipped:
            value = dict(flipped[-1])
        else:
            value = dict(scripted[min(len(reads), len(scripted) - 1)])
        reads.append(value)
        return value

    def attest(ip: str, digest: str, *args: object, **kwargs: object) -> bool:
        if attested is not None:
            attested.append((ip, digest, args, dict(kwargs)))
        host = kwargs.get("api_host") or (args[0] if args else reconciler.API_HOST)
        if drain_during_attestation is not None and drain_during_attestation[0] in str(host):
            flipped.append(dict(drain_during_attestation[1]))
        if during_attestation is not None:
            during_attestation(ip, str(host))
        if kwargs.get("confidential_host") and ip in refuses_policy:
            return False
        return ip not in unhealthy

    writes: dict[str, list[str]] = {}
    commands: list[list[str]] = []
    pending_transaction: dict[str, list[str]] = {}

    def submit_dns_change(zone: str, change: dict) -> None:
        # Classified by every name it touches, deletions included: a change
        # that deletes a canonical record beside a membership record's
        # addition is not a membership change.
        names = {record["name"] for record in [*change["additions"], *change["deletions"]]}
        membership_only = bool(names) and names <= MEMBERSHIP_NAMES
        bounded(10)
        if membership_only and change_errors:
            raise change_errors.pop(0)
        (membership_changes if membership_only else changes).append((zone, change))
        order.extend((record["name"], record["type"]) for record in change["additions"])
        # Model changes.create: validate all deletions before publishing the
        # replacement in ONE step. The record is never observably absent.
        for old in change["deletions"]:
            if old["type"] != "A" or old != dns.get(old["name"]):
                raise AssertionError("atomic deletion must match old record")
        added = {new["name"] for new in change["additions"]}
        for old in change["deletions"]:
            del dns[old["name"]]
            if old["name"] not in added:
                writes[old["name"]] = []
        for new in change["additions"]:
            assert record_ips(new), "cannot publish empty membership"
            dns[new["name"]] = new
            writes[new["name"]] = sorted(record_ips(new))

    def run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        # The only subprocesses a pass may start are DNS changes, and only the
        # four verbs below. Anything else — another read smuggled in here,
        # another tool — fails the test rather than passing silently.
        commands.append(list(argv))
        if argv[:3] != ["gcloud", "dns", "record-sets"]:
            raise AssertionError(f"the reconcile harness must not run {argv}")
        verb = argv[3]
        if verb not in {"update", "create", "delete", "transaction"} or (
            verb == "transaction" and argv[4] not in {"start", "remove", "add", "execute"}
        ):
            raise AssertionError(f"unexpected DNS command in a pass: {argv}")
        if drain_during_command is not None:
            prefix = drain_during_command[0]
            if tuple(argv[3:3 + len(prefix)]) == prefix:
                flipped.append(dict(drain_during_command[1]))
        if fail_command is not None and tuple(argv[3:3 + len(fail_command)]) == fail_command:
            # What sends set_dns_ips into its retry: the record's existence
            # flipped under it, so the verb it chose was the wrong one.
            return subprocess.CompletedProcess(argv, 1, "", "record already exists")
        for prefix, output in (failing or {}).items():
            if tuple(argv[3:3 + len(prefix)]) == prefix:
                return subprocess.CompletedProcess(argv, 1, "", output)
        # Record the membership each call publishes; a delete publishes the
        # empty set, and a transaction publishes nothing until `execute`.
        if verb in {"update", "create"}:
            order.append((argv[4], argv[argv.index("--type") + 1]))
        if verb in {"update", "create"} and argv[argv.index("--type") + 1] == "TXT":
            txt[argv[4]] = txt_writes[argv[4]] = argv[argv.index("--rrdatas") + 1].split(",")
        elif verb in {"update", "create"}:
            writes[argv[4]] = argv[argv.index("--rrdatas") + 1].split(",")
        elif verb == "delete":
            writes[argv[4]] = []
        elif argv[4] == "add":
            pending_transaction[argv[argv.index("--name") + 1]] = list(argv[5:argv.index("--name")])
        elif argv[4] == "execute":
            writes.update(pending_transaction)
            pending_transaction.clear()
        return subprocess.CompletedProcess(argv, 0, "", "")

    constants = {
        "GCP_ENCLAVE_REGIONS": serving,
        "CANONICAL_GEO": geo,
        "GEO_HEALTH_CHECK": health_url,
        "GCP_ENCLAVE_PENDING_REGIONS": pending,
        # Empty is what an unset QUILL_EXCLUDE_CANONICAL_REGIONS parses to.
        "EXCLUDE_CANONICAL_REGIONS": set(env_excluded),
        "ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS": set(allow_promotion),
        "API_HOST": "api.trustedrouter.com",
        "DNS_ZONE": "trustedrouter-com",
        "RECORD": "api.trustedrouter.com.",
        "CANONICAL_MIRRORS": [("quillrouter-com", "api.quillrouter.com.")],
        "PUBLISH_REGIONAL": publish_regional,
        "REGIONAL_ZONE": "quillrouter-com",
        "REGIONAL_SUFFIX": "quillrouter.com",
        "MIN_HEALTHY": minimum,
        "MIN_HEALTHY_REGIONAL": 1,
        # Without a lease bucket main() runs the pass and returns its code.
        "RECONCILE_LOCK_BUCKET": "lock-bucket" if lease else "",
    }
    finished: list[tuple[str, bool]] = []
    fakes = {
        "gcloud_json": gcloud_json,
        "submit_dns_change": submit_dns_change,
        "trust_digests": lambda: ["sha256:release"],
        "attest": attest,
        # Consulted when an instance fails attestation; the real one runs gcloud.
        "recent_release_digests": lambda: [],
        "persistent_drains": persistent_drains,
        "provision_confidential_challenge_delegation": delegation or (lambda **kwargs: None),
    }
    with contextlib.ExitStack() as stack:
        handover = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "membership.json"
        if handed_over is not None:
            handover.write_text(handed_over, encoding="utf-8")
        stack.enter_context(mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": str(handover)}))
        stack.enter_context(mock.patch.object(
            sys, "argv", [str(SCRIPT), "--apply" if apply else "--dry-run", *extra_args]))
        stack.enter_context(mock.patch.object(reconciler.subprocess, "run", side_effect=run))
        stack.enter_context(mock.patch.dict(os.environ))
        os.environ.pop("CLOUD_RUN_EXECUTION", None)
        if job:
            os.environ["CLOUD_RUN_EXECUTION"] = "execution-one"
        for name, value in constants.items():
            stack.enter_context(mock.patch.object(reconciler, name, value))
        for name, fake in fakes.items():
            stack.enter_context(mock.patch.object(reconciler, name, side_effect=fake))
        # What the run reads first (read_balancer_address).
        stack.enter_context(balancer_address_unread())
        if not membership:
            stack.enter_context(mock.patch.object(reconciler, "reconcile_membership", return_value=True))
        # Absent from the reconciler from before the membership records.
        if hasattr(reconciler, "membership_leaving"):
            if not real_membership_leaving:
                stack.enter_context(mock.patch.object(
                    reconciler, "membership_leaving", side_effect=lambda members, **kwargs: off_leaving))
            stack.enter_context(mock.patch.object(
                reconciler, "membership_now", return_value=NOW if now is None else now))
        confidential = (
            None if real_confidential
            else stack.enter_context(mock.patch.object(reconciler, "reconcile_confidential"))
        )
        if lease:
            stack.enter_context(mock.patch.object(
                reconciler, "acquire_reconcile_lease",
                return_value=reconciler.ReconcileLease("execution-one", 7, 100.0),
            ))
            if not real_release:
                stack.enter_context(mock.patch.object(
                    reconciler, "finish_reconcile_lease",
                    side_effect=lambda lease, *, succeeded: finished.append((lease.owner, succeeded)),
                ))
        log = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        try:
            code: object = reconciler.main()
        except SystemExit as exc:
            code = exc.code
        except KeyboardInterrupt:
            code = KeyboardInterrupt
        except (reconciler.DeadlineExceeded if real_release else ()) as exc:
            code = exc
        handed = json.loads(handover.read_text(encoding="utf-8")) if handover.exists() else None
    return SimpleNamespace(
        handover=handed,
        code=code,
        writes=writes,
        commands=commands,
        changes=changes,
        membership_changes=membership_changes,
        order=order,
        dns=dns,
        txt=txt,
        txt_writes=txt_writes,
        a_reads=a_reads,
        log=log.getvalue(),
        drain_reads=reads,
        finished=finished,
        confidential=[] if confidential is None else [
            instance["ip"] for call in confidential.call_args_list
            for instance in call.args[0]
        ],
    )


class PendingRegionTests(unittest.TestCase):
    """A region being bootstrapped: a regional record like any region's, and
    never canonical traffic. Drives the real _main_unlocked(); only gcloud
    reads, attestation and DNS writes are faked."""

    CENTRAL, EAST, WEST, RETIRED = CENTRAL, EAST, WEST, RETIRED
    SERVING = SERVING
    PENDING = PENDING
    WEST_RECORD = WEST_RECORD

    def reconcile(self, **kwargs: object) -> SimpleNamespace:
        return run_reconcile(**kwargs)  # type: ignore[arg-type]

    def test_pending_vm_gets_its_regional_record_and_never_canonical(self) -> None:
        # env_excluded is empty: nothing but the pending inventory keeps it out.
        result = self.reconcile(pending=self.PENDING)

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes["api.trustedrouter.com."], [self.CENTRAL, self.EAST])
        self.assertEqual(result.writes["api.quillrouter.com."], [self.CENTRAL, self.EAST])
        self.assertEqual(result.confidential, [self.CENTRAL, self.EAST])
        self.assertEqual(result.writes[self.WEST_RECORD], [self.WEST])
        self.assertEqual(
            result.log.count(
                "reconcile: pending regions get regional DNS only, never canonical: us-west1\n"
            ),
            1,
        )
        self.assertIn("reconcile: excluding from canonical us-west1\n", result.log)
        # A region in neither inventory is still ignored everywhere.
        self.assertIn(
            "reconcile: ignoring retired in non-inventory region southamerica-east1\n",
            result.log,
        )
        self.assertNotIn(self.RETIRED, [ip for ips in result.writes.values() for ip in ips])
        self.assertNotIn("api-southamerica-east1.quillrouter.com.", result.writes)

    def test_the_same_vm_is_canonical_once_its_region_is_serving(self) -> None:
        # Positive control: nothing else about this VM keeps it out of canonical.
        result = self.reconcile(pending=frozenset(), serving=self.SERVING | self.PENDING)

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(
            result.writes["api.trustedrouter.com."], [self.CENTRAL, self.EAST, self.WEST]
        )
        self.assertEqual(result.confidential, [self.CENTRAL, self.EAST, self.WEST])
        self.assertNotIn("pending regions", result.log)

    def test_pending_vm_cannot_hold_up_the_canonical_floor(self) -> None:
        result = self.reconcile(pending=self.PENDING, unhealthy=(self.EAST,))

        self.assertIn("only 1 healthy (< MIN_HEALTHY=2)", str(result.code))
        self.assertEqual(result.writes, {})
        # Positive control: as a serving region its VM would count.
        counted = self.reconcile(
            pending=frozenset(), serving=self.SERVING | self.PENDING, unhealthy=(self.EAST,)
        )
        self.assertEqual(counted.code, 0, counted.log)
        self.assertEqual(counted.writes["api.trustedrouter.com."], [self.CENTRAL, self.WEST])

    def test_pending_region_obeys_the_cold_cname_hold_and_its_override(self) -> None:
        held = self.reconcile(
            pending=self.PENDING,
            drains={"us-west1": "rollout:33807667585"},
            cold_cnames=(self.WEST_RECORD,),
        )
        self.assertEqual(held.code, 0, held.log)
        self.assertNotIn(self.WEST_RECORD, held.writes)
        self.assertIn(
            f"regional {self.WEST_RECORD}: rollout drain holds cold CNAME", held.log
        )

        promoted = self.reconcile(
            pending=self.PENDING,
            drains={"us-west1": "rollout:33807667585"},
            cold_cnames=(self.WEST_RECORD,),
            allow_promotion=frozenset({"us-west1"}),
        )
        self.assertEqual(promoted.writes[self.WEST_RECORD], [self.WEST])
        for result in (held, promoted):
            self.assertEqual(
                result.writes["api.trustedrouter.com."], [self.CENTRAL, self.EAST]
            )

    def test_regional_sni_is_probed_for_a_pending_region_and_no_unknown_one(self) -> None:
        healthy = [
            {"name": "west", "region": "us-west1", "ip": self.WEST},
            {"name": "retired", "region": "southamerica-east1", "ip": self.RETIRED},
        ]
        with (
            mock.patch.object(reconciler, "GCP_ENCLAVE_REGIONS", self.SERVING),
            mock.patch.object(reconciler, "GCP_ENCLAVE_PENDING_REGIONS", self.PENDING),
            mock.patch.object(reconciler, "REGIONAL_SUFFIX", "quillrouter.com"),
            mock.patch.object(reconciler, "attest", return_value=True) as attest,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            by_region = reconciler.attest_regional_instances(healthy, "sha256:release")

        self.assertEqual(by_region, {"us-west1": [self.WEST]})
        attest.assert_called_once_with(
            self.WEST, "sha256:release", "api-us-west1.quillrouter.com"
        )

    def test_without_a_pending_inventory_nothing_changes(self) -> None:
        # The complete log and every DNS write of the reconciler as it was
        # before pending regions existed, for this fleet. us-west1 is then just
        # another region in neither inventory.
        result = self.reconcile(pending=frozenset(), membership=False)

        self.assertEqual(result.code, 0)
        self.assertEqual(result.writes, {
            "api.trustedrouter.com.": [self.CENTRAL, self.EAST],
            "api.quillrouter.com.": [self.CENTRAL, self.EAST],
            "api-us-central1.quillrouter.com.": [self.CENTRAL],
            "api-us-east4.quillrouter.com.": [self.EAST],
        })
        self.assertEqual(result.log, WITHOUT_PENDING_LOG)


class DrainSnapshotTests(unittest.TestCase):
    """The drain set is read once per pass, and a deploy or the stockout-relief
    workflow can set or clear a drain at any later moment of that pass. Those
    workflows hold the deploy concurrency group, which keeps them apart from
    each other and from the scheduled GitHub reconcile; the Cloud Run job runs
    outside it, and `--set-drain-region` never takes the reconcile lease, so
    nothing keeps a workflow's drain apart from a Cloud Run pass. Every
    mutating gcloud call therefore re-reads the drains immediately before it
    runs, every attempt of it. These drive the real main() with the drain
    flipped from inside an attestation round, from inside the read of the
    record about to be changed, or from inside a failed first attempt."""

    CANONICAL = ("api.trustedrouter.com.", "api.quillrouter.com.")
    CONFIDENTIAL = ("api.confidential.trustedrouter.com.", "api.confidential.quillrouter.com.")
    # Written just before the canonical record (reconcile_membership); in the
    # scheduled job first, before the confidential names.
    MEMBERSHIP = ("_gateway-vms.api.trustedrouter.com.", "_gateway-vms.api.quillrouter.com.")
    DRAIN = {"us-east4": "rollout:12345678901"}

    def test_a_drain_set_during_the_confidential_round_stops_the_pass_before_any_write(self) -> None:
        # The snapshot sees nothing drained. While this pass attests the
        # confidential hosts, the deploy drains us-east4. The first change of
        # the pass is a confidential record; its re-read sees the drain.
        result = run_reconcile(
            pending=frozenset(),
            drain_during_attestation=("api.confidential.", self.DRAIN),
            real_confidential=True,
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {})
        self.assertEqual(result.commands, [])
        self.assertEqual(len(result.drain_reads), 2)
        self.assertIn(
            "reconcile: REFUSED: persistent drains changed during this pass: "
            "<none> -> us-east4 (rollout:12345678901).",
            result.log,
        )
        self.assertIn("the next pass reads the new set", result.log)

    def test_in_the_job_the_same_drain_stops_the_pass_at_the_confidential_write(self) -> None:
        # In the scheduled job the membership records came first, and were
        # written while the snapshot still held (each re-read matched). The
        # deploy then drains us-east4, as the pass reads the first
        # confidential record; its re-read sees the drain, and nothing more is
        # written. (Not from a confidential probe: those start before the
        # membership is written.)
        result = run_reconcile(
            pending=frozenset(),
            drain_during_dns_read=(self.CONFIDENTIAL[0], self.DRAIN, 1),
            real_confidential=True,
            job=True,
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {record: [CENTRAL, EAST] for record in self.MEMBERSHIP})
        # The commands are the two markers; the records are atomic changes.
        self.assertEqual([(argv[3], argv[4]) for argv in result.commands],
                         [("create", record) for record in self.MEMBERSHIP])
        # The snapshot, a re-read before each membership record and marker,
        # and the confidential record's, which refused.
        self.assertEqual(len(result.drain_reads), 1 + 4 + 1)
        self.assertEqual(result.drain_reads[-1], self.DRAIN)
        self.assertEqual(result.drain_reads[:-1], [{}] * 5)
        self.assertIn(
            "reconcile: REFUSED: persistent drains changed during this pass: "
            "<none> -> us-east4 (rollout:12345678901).",
            result.log,
        )
        self.assertIn("the next pass reads the new set", result.log)

    def test_the_same_pass_writes_everything_when_the_drains_hold_still(self) -> None:
        # Positive control: identical fleet, readings that never change.
        result = run_reconcile(pending=frozenset(), real_confidential=True)

        self.assertEqual(result.code, 0, result.log)
        for record in self.CANONICAL + self.CONFIDENTIAL + self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
        self.assertEqual(result.writes["api-us-east4.quillrouter.com."], [EAST])
        # One snapshot, then one re-read per change: eight records and the
        # two membership markers were written.
        self.assertEqual(len(result.drain_reads), 1 + 8 + 2)
        self.assertNotIn("REFUSED", result.log)

    def test_a_drain_that_lands_during_the_read_before_the_canonical_write(self) -> None:
        # The confidential records were written while the snapshot was still
        # true. Then the deploy drains us-east4 during the SECOND read of the
        # canonical record's current rrdatas: the one inside set_dns_ips,
        # which is the last read before the guard and the write. A check any
        # earlier than that would miss this one.
        result = run_reconcile(
            pending=frozenset(),
            drain_during_dns_read=("api.trustedrouter.com.", self.DRAIN, 2),
            real_confidential=True,
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(sorted(result.writes), sorted(self.CONFIDENTIAL + self.MEMBERSHIP))
        self.assertIn("reconcile: REFUSED: persistent drains changed", result.log)

    def test_a_drain_that_lands_during_the_read_before_the_mirror_write(self) -> None:
        # Between the canonical write and its mirror's write there is another
        # read; a drain landing there must stop the mirror rather than publish
        # a set the pass already knows is stale. The two names then disagree
        # until a later pass reconciles both, which need not be the next one:
        # a pass that finds fewer than MIN_HEALTHY undrained instances exits
        # before writing either record.
        result = run_reconcile(
            pending=frozenset(),
            drain_during_dns_read=("api.quillrouter.com.", self.DRAIN, 2),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(sorted(result.writes), sorted(("api.trustedrouter.com.", *self.MEMBERSHIP)))
        self.assertIn("reconcile: REFUSED", result.log)

    def test_a_drain_that_lands_during_a_failed_first_attempt_stops_the_retry(self) -> None:
        # set_dns_ips picks update or create from a read, and if the record's
        # existence flipped under it that call fails and it tries the other
        # verb. The retry is a second change, seconds later, and the reason it
        # happens — someone else just changed this record — is exactly when a
        # drain may have been set too. Here the canonical create fails and the
        # drain lands with it: the retry must not publish.
        result = run_reconcile(
            pending=frozenset(),
            fail_command=("create", "api.trustedrouter.com."),
            drain_during_command=(("create", "api.trustedrouter.com."), self.DRAIN),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(sorted(result.writes), sorted(self.MEMBERSHIP))
        self.assertEqual(
            [argv[3] for argv in result.commands if argv[4] == "api.trustedrouter.com."],
            ["create"],
            "the retry never ran",
        )
        self.assertIn("reconcile: REFUSED", result.log)
        # Positive control: the same failed first attempt, no drain — the
        # retry runs with the other verb and publishes.
        retried = run_reconcile(
            pending=frozenset(), fail_command=("create", "api.trustedrouter.com.")
        )
        self.assertEqual(retried.code, 0, retried.log)
        self.assertEqual(retried.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(
            [argv[3] for argv in retried.commands if argv[4] == "api.trustedrouter.com."],
            ["create", "update"],
        )

    def test_a_drain_set_during_the_regional_round_stops_every_regional_write(self) -> None:
        # The snapshot sees nothing drained; the deploy drains us-west1 while
        # this pass is attesting the regional hosts. The first regional
        # change (us-central1, in sorted order) re-reads, sees it, and stops:
        # no regional record is touched, including the cold CNAME the drain
        # is meant to hold.
        result = run_reconcile(
            pending=PENDING,
            cold_cnames=(WEST_RECORD,),
            drain_during_attestation=("api-us-west1.", {"us-west1": "rollout:12345678901"}),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(sorted(result.writes), sorted(self.CANONICAL + self.MEMBERSHIP))
        self.assertIn("reconcile: REFUSED", result.log)
        # Positive control: with the drains still clear the CNAME is promoted.
        promoted = run_reconcile(pending=PENDING, cold_cnames=(WEST_RECORD,))
        self.assertEqual(promoted.code, 0, promoted.log)
        self.assertEqual(promoted.writes[WEST_RECORD], [WEST])
        self.assertTrue(any(argv[3:5] == ["transaction", "execute"] for argv in promoted.commands))

    def test_a_drain_that_lands_inside_the_promotion_transaction_is_caught_before_execute(self) -> None:
        # A first-time region's cold CNAME becomes an A record in one DNS
        # transaction: start, remove, add, execute. Nothing changes in the
        # zone before execute, so that is where the last re-read belongs. Here
        # the deploy drains us-west1 after the transaction was prepared.
        result = run_reconcile(
            pending=PENDING,
            cold_cnames=(WEST_RECORD,),
            drain_during_command=(("transaction", "add"), {"us-west1": "rollout:12345678901"}),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(
            sorted(result.writes),
            sorted(self.CANONICAL + self.MEMBERSHIP
                   + ("api-us-central1.quillrouter.com.", "api-us-east4.quillrouter.com.")),
        )
        self.assertNotIn(WEST_RECORD, result.writes)
        self.assertTrue(any(argv[3:5] == ["transaction", "add"] for argv in result.commands))
        self.assertFalse(any(argv[3:5] == ["transaction", "execute"] for argv in result.commands))
        self.assertIn("reconcile: REFUSED", result.log)

    def test_a_drain_cleared_during_the_pass_is_refused_the_same_way(self) -> None:
        # The other direction: the finalizer clears a drain mid-pass. Writing
        # would only keep the region out for one more pass, but the rule has
        # no direction: readings that differ mean the pass does not know what
        # it computed from, so it writes nothing.
        result = run_reconcile(
            pending=frozenset(),
            drains=self.DRAIN,
            drain_during_attestation=("api.confidential.", {}),
            real_confidential=True,
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {})
        self.assertIn("us-east4 (rollout:12345678901) -> <none>", result.log)

    def test_a_removal_of_the_confidential_record_re_reads_too(self) -> None:
        # No instance qualifies for the confidential hosts, and the record
        # exists: the pass deletes it. That delete is a change like any other.
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "attest", return_value=False),
            mock.patch.object(reconciler, "current_dns_ips", return_value=["34.1.1.1"]),
            mock.patch.object(reconciler, "persistent_drains", return_value=self.DRAIN),
            mock.patch.object(reconciler.subprocess, "run") as run,
            reconciler.pinned_drains({}),
            self.assertRaises(reconciler.DrainsChangedError),
        ):
            reconciler.reconcile_confidential([{"ip": "34.1.1.1"}], "sha256:release", apply=True)
        run.assert_not_called()

    def test_an_origin_change_alone_counts_as_a_change(self) -> None:
        with self.assertRaises(reconciler.DrainsChangedError) as raised, mock.patch.object(
            reconciler, "persistent_drains", return_value={"us-east4": "operator"}
        ):
            reconciler.require_drains_unchanged({"us-east4": "rollout:1"})
        self.assertIn("us-east4 (rollout:1) -> us-east4 (operator)", str(raised.exception))
        # Not a RuntimeError: the confidential phase's except clause treats
        # those as a failed confidential update and carries on, which is
        # exactly what must not happen here.
        self.assertNotIsInstance(raised.exception, RuntimeError)
        with mock.patch.object(reconciler, "persistent_drains", return_value={"us-east4": "rollout:1"}):
            reconciler.require_drains_unchanged({"us-east4": "rollout:1"})

    def test_outside_a_pass_the_write_helpers_do_not_read_drains(self) -> None:
        # The drain flags and direct callers write with nothing pinned.
        with (
            mock.patch.object(reconciler, "persistent_drains") as drains,
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
            mock.patch.object(reconciler.subprocess, "run", return_value=mock.Mock(returncode=0)),
        ):
            reconciler.set_dns_ips("zone", "api.example.", ["203.0.113.9"])
        drains.assert_not_called()

    def test_a_refusal_releases_the_lease_as_a_failure(self) -> None:
        # Through main() with the lease enabled: the refusal must end the
        # lease in its failure cooldown, not the success interval, so the
        # next execution may retry sooner.
        result = run_reconcile(
            pending=frozenset(),
            drain_during_attestation=("api.confidential.", self.DRAIN),
            real_confidential=True,
            lease=True,
        )
        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {})
        self.assertEqual(result.finished, [("execution-one", False)])
        # Positive control: a pass that writes releases it as a success.
        clean = run_reconcile(pending=frozenset(), real_confidential=True, lease=True)
        self.assertEqual(clean.code, 0, clean.log)
        self.assertEqual(clean.finished, [("execution-one", True)])


class MembershipRecordTests(unittest.TestCase):
    """The attested membership, as an A record beside the canonical name and
    its mirror (reconcile_membership): the set the canonical name gets with
    the balancer `off`, less any instance leaving its group, written
    before it (PassOrderTests), and left as it was below the floor; beside it,
    a freshness marker. quill-router's receipt-key collector reads both."""

    MEMBERSHIP = ("_gateway-vms.api.trustedrouter.com.", "_gateway-vms.api.quillrouter.com.")
    MARKER = marker(NOW)
    # quill-router infra/dns_reconciler_alerts.tf: textPayload=~"^\[FAIL\] ".
    ALERT = re.compile(r"^\[FAIL\] ", re.MULTILINE)

    def membership_commands(self, result: SimpleNamespace) -> list[list[str]]:
        """The gcloud commands that wrote a membership name: its markers."""
        return [argv for argv in result.commands if argv[4].startswith("_gateway-vms.")]

    def flat(self, name: str, ips: list[str], ttl: int = 60) -> dict:
        return {"name": name, "type": "A", "ttl": ttl, "rrdatas": ips}

    def matching(self, at: int | None = NOW - 60) -> dict:
        """initial_dns and initial_txt of a membership that is already right."""
        return {
            "initial_dns": {name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [CENTRAL, EAST]}
                            for name in self.MEMBERSHIP},
            "initial_txt": {} if at is None else {name: [marker(at)] for name in self.MEMBERSHIP},
        }

    def members(self, *names: str) -> list[dict]:
        rows = {"central": (CENTRAL, "us-central1"), "east": (EAST, "us-east4")}
        return [{"name": name, "ip": rows[name][0], "region": rows[name][1]} for name in names]

    def test_the_names_are_derived_from_each_canonical_record(self) -> None:
        self.assertEqual(reconciler.membership_record("api.trustedrouter.com."), self.MEMBERSHIP[0])
        self.assertEqual(reconciler.membership_record("api.quillrouter.com"), self.MEMBERSHIP[1])

    def test_each_name_gets_the_canonical_set_then_its_marker_before_the_canonical_record(self) -> None:
        result = run_reconcile(pending=frozenset())

        self.assertEqual(result.code, 0, result.log)
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
            self.assertEqual(result.txt_writes[record], [self.MARKER], record)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        for record in self.MEMBERSHIP:
            # The record, then its marker, then the canonical name.
            self.assertLess(result.order.index((record, "A")), result.order.index((record, "TXT")))
            self.assertLess(result.order.index((record, "TXT")),
                            result.order.index(("api.trustedrouter.com.", "A")))
        # Each record is one atomic change in the zone of its canonical
        # record: a flat A record with the canonical record's TTL.
        self.assertEqual(result.membership_changes, [
            ("trustedrouter-com", {"additions": [self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST])], "deletions": []}),
            ("quillrouter-com", {"additions": [self.flat(self.MEMBERSHIP[1], [CENTRAL, EAST])], "deletions": []}),
        ])
        self.assertEqual(reconciler.TTL, 60)
        # And each marker a TXT write in that zone, with that TTL.
        zones = {argv[4]: argv[argv.index("--zone") + 1] for argv in self.membership_commands(result)}
        self.assertEqual(zones, {self.MEMBERSHIP[0]: "trustedrouter-com",
                                 self.MEMBERSHIP[1]: "quillrouter-com"})
        self.assertEqual(len(self.membership_commands(result)), 2)
        for argv in self.membership_commands(result):
            self.assertEqual(argv[argv.index("--type") + 1], "TXT")
            self.assertEqual(argv[argv.index("--ttl") + 1], str(reconciler.TTL))
        self.assertIn(
            f"reconcile: membership {self.MEMBERSHIP[0]} [] -> ['{CENTRAL}', '{EAST}']", result.log
        )
        self.assertIn(f"reconcile: APPLIED membership marker {self.MEMBERSHIP[0]} at={NOW}", result.log)
        self.assertIsNone(self.ALERT.search(result.log))

    def test_regions_without_canonical_traffic_are_not_members(self) -> None:
        cases = {
            "pending": {"pending": PENDING},
            "drained": {"pending": frozenset(), "drains": {"us-east4": "rollout:7"}, "minimum": 1},
            "excluded": {"pending": frozenset(), "env_excluded": frozenset({"us-east4"}), "minimum": 1},
        }
        expected = {"pending": [CENTRAL, EAST], "drained": [CENTRAL], "excluded": [CENTRAL]}
        for name, kwargs in cases.items():
            with self.subTest(case=name):
                result = run_reconcile(**kwargs)  # type: ignore[arg-type]
                self.assertEqual(result.code, 0, result.log)
                for record in self.MEMBERSHIP:
                    self.assertEqual(result.writes[record], expected[name])
                self.assertEqual(result.writes[self.MEMBERSHIP[0]], result.writes["api.trustedrouter.com."])

    def test_with_off_an_instance_leaving_its_group_is_no_member_and_the_canonical_name_is_unchanged(self) -> None:
        # With `off` the groups are read for the membership alone: the
        # canonical name keeps the instance, as it always did.
        result = run_reconcile(pending=frozenset(), serving=SERVING | PENDING,
                               off_leaving=frozenset({"east"}))

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST, WEST])
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, WEST])
        self.assertIn("reconcile: membership leaves out ['east']", result.log)

    UNREAD = "which instances their groups are deleting or abandoning could not be read"
    NO_ONE = "no instance is left to publish"

    def test_unreadable_groups_or_no_one_left_write_no_membership_and_fail_the_pass(self) -> None:
        alert = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS
        for leaving, why in ((None, self.UNREAD), (frozenset({"central", "east"}), self.NO_ONE)):
            # No marker, or one the alert age old: the reader refuses the
            # record within five minutes, so the pass fails now.
            for at in (None, NOW - alert, NOW - 3600):
                with self.subTest(leaving=leaving, at=at):
                    initial_txt = {} if at is None else {name: [marker(at)] for name in self.MEMBERSHIP}
                    result = run_reconcile(pending=frozenset(), off_leaving=leaving, initial_txt=initial_txt)

                    self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
                    self.assertEqual(self.membership_commands(result), [])
                    self.assertEqual(result.membership_changes, [])
                    self.assertEqual(result.txt_writes, {})
                    self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
                    self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
                    for record in self.MEMBERSHIP:
                        self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: {why}", result.log)
                    self.assertNotIn("WARNING: membership", result.log)
                    self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)

    def test_unreadable_groups_with_a_young_marker_are_a_warning(self) -> None:
        # A read that failed: the next pass reads the groups again, and the
        # reader still trusts the last-good record for at least seven
        # minutes: no failure, no line for the alert, and still nothing written.
        alert = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS
        for age in (0, alert - 1):
            with self.subTest(age=age):
                result = run_reconcile(pending=frozenset(), off_leaving=None, **self.matching(at=NOW - age))

                self.assertEqual(result.code, 0, result.log)
                self.assertIsNone(self.ALERT.search(result.log), result.log)
                self.assertNotIn("reconcile: ERROR: membership", result.log)
                self.assertEqual(self.membership_commands(result), [])
                self.assertEqual(result.membership_changes, [])
                for record in self.MEMBERSHIP:
                    self.assertIn(f"reconcile: WARNING: membership {record} not reconciled ({self.UNREAD}); "
                                  f"its marker is {age} s old, and the next pass tries again", result.log)
        # No instance left is no read that failed: it fails the pass at once,
        # however young the marker.
        result = run_reconcile(pending=frozenset(), off_leaving=frozenset({"central", "east"}),
                               **self.matching(at=NOW))
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertNotIn("WARNING: membership", result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: {self.NO_ONE}", result.log)
        self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)
        # One name young, the other old: the old one fails the pass alone.
        state = self.matching(at=NOW - 60)
        state["initial_txt"][self.MEMBERSHIP[1]] = [marker(NOW - alert)]
        result = run_reconcile(pending=frozenset(), off_leaving=None, **state)
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertIn(f"reconcile: WARNING: membership {self.MEMBERSHIP[0]} not reconciled", result.log)
        self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[1]} not reconciled", result.log)

    def test_a_dry_run_that_cannot_reconcile_the_membership_fails_whatever_the_marker(self) -> None:
        result = run_reconcile(pending=frozenset(), apply=False, off_leaving=None, **self.matching())

        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[0]} not reconciled: {self.UNREAD}",
                      result.log)

    def test_below_the_floor_the_membership_keeps_its_last_good_value(self) -> None:
        result = run_reconcile(pending=frozenset(), unhealthy=(EAST,))

        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertEqual(self.membership_commands(result), [])
        self.assertEqual(result.membership_changes, [])
        self.assertEqual(result.writes, {})
        self.assertEqual(result.txt_writes, {})

    def test_a_membership_that_already_matches_with_a_recent_marker_is_not_rewritten(self) -> None:
        result = run_reconcile(pending=frozenset(), **self.matching())

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(self.membership_commands(result), [])
        self.assertEqual(result.membership_changes, [])
        self.assertIn(f"reconcile: membership {self.MEMBERSHIP[0]} already correct (2 A)", result.log)

    def test_a_membership_with_the_right_addresses_but_another_ttl_or_shape_is_replaced(self) -> None:
        # Only the membership is compared whole: the canonical names' flat
        # writer still compares addresses alone, so the canonical record
        # with the same TTL is left as it is.
        geo = {"name": self.MEMBERSHIP[0], "type": "A", "ttl": 60, "routingPolicy": {"geo": {
            "enableFencing": False,
            "items": [{"location": "us-central1", "rrdatas": [CENTRAL]},
                      {"location": "us-east4", "rrdatas": [EAST]}]}}}
        cases = {
            "TTL 3600": (self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST], ttl=3600), "(replacing TTL 3600)"),
            "a routing policy": (geo, "(replacing a routing policy)"),
        }
        for name, (current, said) in cases.items():
            with self.subTest(case=name):
                state = self.matching(at=NOW - reconciler.MEMBERSHIP_MARKER_REFRESH_SECONDS)
                state["initial_dns"][self.MEMBERSHIP[0]] = current
                state["initial_dns"]["api.trustedrouter.com."] = self.flat(
                    "api.trustedrouter.com.", [CENTRAL, EAST], ttl=3600)
                result = run_reconcile(pending=frozenset(), **state)

                self.assertEqual(result.code, 0, result.log)
                self.assertEqual(result.membership_changes, [("trustedrouter-com", {
                    "additions": [self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST])], "deletions": [current]})])
                self.assertEqual(result.dns[self.MEMBERSHIP[0]], self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST]))
                self.assertIn(f"reconcile: membership {self.MEMBERSHIP[0]} ['{CENTRAL}', '{EAST}'] -> "
                              f"['{CENTRAL}', '{EAST}'] {said}", result.log)
                # Repaired before its marker is refreshed.
                self.assertLess(result.order.index((self.MEMBERSHIP[0], "A")),
                                result.order.index((self.MEMBERSHIP[0], "TXT")))
                self.assertNotIn("api.trustedrouter.com.", result.writes)
                self.assertIn("reconcile: canonical api.trustedrouter.com. already correct (2 A)", result.log)

    def test_a_cname_at_a_membership_name_is_replaced_in_one_change(self) -> None:
        cname = {"name": self.MEMBERSHIP[0], "type": "CNAME", "ttl": 300, "rrdatas": ["api.trustedrouter.com."]}

        def lookup(zone: str, record: str, record_type: str) -> dict | None:
            return dict(cname) if (record, record_type) == (self.MEMBERSHIP[0], "CNAME") else None

        changes: list[tuple[str, dict]] = []
        with (
            mock.patch.object(reconciler, "current_dns_record", side_effect=lookup),
            mock.patch.object(reconciler, "submit_dns_change",
                              side_effect=lambda zone, change: changes.append((zone, change))),
            mock.patch.object(reconciler, "_check_pinned_drains"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0],
                                                   [CENTRAL, EAST], apply=True)
        self.assertEqual(changes, [("trustedrouter-com", {
            "additions": [self.flat(self.MEMBERSHIP[0], [CENTRAL, EAST])], "deletions": [cname]})])

    def test_the_marker_is_rewritten_at_most_every_five_minutes_and_whenever_its_set_changes(self) -> None:
        refresh = reconciler.MEMBERSHIP_MARKER_REFRESH_SECONDS
        skew = reconciler.MEMBERSHIP_MARKER_SKEW_SECONDS
        self.assertEqual((refresh, skew), (300, 30))
        digest = marker(NOW)[len(f'"v2 at={NOW} set='):-1]
        cases = {
            "just written": ([marker(NOW)], False),
            "one second short": ([marker(NOW - refresh + 1)], False),
            "due": ([marker(NOW - refresh)], True),
            "hours old": ([marker(NOW - 7200)], True),
            "missing": (None, True),
            "ahead of this clock within the skew": ([marker(NOW + skew)], False),
            "further ahead": ([marker(NOW + skew + 1)], True),
            "for another set": ([marker(NOW, (CENTRAL,))], True),
            "for a set with one more address": ([marker(NOW, (CENTRAL, EAST, WEST))], True),
            # Two of one value is not a list of values (cloud_dns_records'
            # value rule): two values are two markers.
            "two values": ([marker(NOW), marker(NOW - 1)], True),
            "the version before the digest": ([f'"v1 at={NOW}"'], True),
            "no digest": ([f'"v2 at={NOW}"'], True),
            "a short digest": ([f'"v2 at={NOW} set={digest[:15]}"'], True),
            "an upper-case digest": ([f'"v2 at={NOW} set={digest.upper()}"'], True),
            "not a time": ([f'"v2 at=soon set={digest}"'], True),
            "padded": ([f'"v2  at={NOW} set={digest}"'], True),
            "two pairs of quotes": ([f'""v2 at={NOW} set={digest}""'], True),
            "unquoted": ([f"v2 at={NOW} set={digest}"], False),
        }
        for name, (current, rewritten) in cases.items():
            with self.subTest(case=name):
                state = self.matching(at=None)
                if current is not None:
                    state["initial_txt"] = {record: list(current) for record in self.MEMBERSHIP}
                result = run_reconcile(pending=frozenset(), **state)

                self.assertEqual(result.code, 0, result.log)
                # The A records were right: only markers may be written.
                self.assertEqual(result.membership_changes, [])
                if rewritten:
                    self.assertEqual(result.txt_writes, {record: [self.MARKER] for record in self.MEMBERSHIP})
                    verbs = [argv[3] for argv in self.membership_commands(result)]
                    self.assertEqual(verbs, ["create", "create"] if current is None else ["update", "update"])
                else:
                    self.assertEqual(result.txt_writes, {})

    def test_a_marker_records_its_pass_and_its_set_and_reads_back(self) -> None:
        digest = "1cf425381635d6d6"
        # The digest of the set, independently of this file's marker() too.
        self.assertEqual(reconciler.membership_set_digest([CENTRAL, EAST]), digest)
        self.assertEqual(self.MARKER, f'"v2 at={NOW} set={digest}"')
        self.assertEqual(reconciler.membership_marker_value(NOW, [EAST, CENTRAL, EAST]), self.MARKER)
        self.assertEqual(reconciler.membership_marker([self.MARKER]), (NOW, digest))
        self.assertEqual(reconciler.membership_marker([f"v2 at={NOW} set={digest}"]), (NOW, digest))
        self.assertEqual(reconciler.membership_marker([f' "v2 at={NOW} set={digest}" ']), (NOW, digest))
        for rrdatas in ([], [self.MARKER, self.MARKER], [f'"v1 at={NOW}"'], ['"v2 at= set="'],
                        [f'"v2 at={NOW} set={digest}" x'], [f'"v2 at={NOW}000 set={digest}"'],
                        [f'""v2 at={NOW} set={digest}""'], [f'"v2 at={NOW} set={digest}'],
                        [f'"v2 at={NOW} set={digest}0"'], [f'"V2 AT={NOW} SET={digest}"']):
            with self.subTest(rrdatas=rrdatas):
                self.assertIsNone(reconciler.membership_marker(rrdatas))
        with mock.patch.object(reconciler.time, "time", return_value=NOW + 0.9):
            self.assertEqual(reconciler.membership_now(), NOW)

    def test_the_set_digest_is_of_the_unique_addresses_sorted_as_strings(self) -> None:
        # The vectors quill-router's collector is tested against: each
        # address as its dotted quad, without duplicates, sorted as strings
        # (so .10 before .9), joined by newlines, with none at the end.
        vectors = {
            ("203.0.113.1", "203.0.113.2"): "1cf425381635d6d6",
            ("203.0.113.2", "203.0.113.1", "203.0.113.2"): "1cf425381635d6d6",
            ("203.0.113.1",): "a1ceb3dc7b127ea2",
            ("203.0.113.9", "203.0.113.10"): "90693cea8a0f4ff3",
        }
        for ips, digest in vectors.items():
            with self.subTest(ips=ips):
                self.assertEqual(reconciler.membership_set_digest(list(ips)), digest)
                self.assertEqual(hashlib.sha256("\n".join(sorted(set(ips))).encode()).hexdigest()[:16], digest)

    def write_marker(self, outcomes: list[object], exists: list[bool], *, initially: bool = True):
        """set_membership_marker against gcloud answers in order (an exit
        status, or an exception to raise) and TXT reads in order (whether the
        record exists). Returns the verbs issued, the sleeps, and what was raised."""
        issued: list[str] = []
        slept: list[float] = []
        answers = iter(outcomes)
        reads = iter(exists)

        def gcloud(argv, **kwargs):
            issued.append(argv[3])
            self.assertEqual(kwargs.get("timeout"), reconciler.GCLOUD_TIMEOUT_SECONDS)
            outcome = next(answers)
            if isinstance(outcome, BaseException):
                raise outcome
            return subprocess.CompletedProcess(argv, outcome, "", "" if outcome == 0 else "transient")

        raised: BaseException | None = None
        with (
            mock.patch.object(reconciler.subprocess, "run", side_effect=gcloud),
            mock.patch.object(reconciler, "current_dns_txt",
                              side_effect=lambda zone, record: [self.MARKER] if next(reads) else []),
            mock.patch.object(reconciler.time, "sleep", side_effect=slept.append),
            mock.patch.object(reconciler, "_check_pinned_drains"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            try:
                reconciler.set_membership_marker("trustedrouter-com", self.MEMBERSHIP[0],
                                                 self.MARKER, exists=initially)
            except RuntimeError as exc:
                raised = exc
        return issued, slept, raised

    def test_a_marker_write_retries_a_transient_failure_with_the_same_verb(self) -> None:
        self.assertEqual((reconciler.MEMBERSHIP_MARKER_WRITE_ATTEMPTS, reconciler.MEMBERSHIP_MARKER_RETRY_SECONDS),
                         (3, 2.0))
        # Failed once, the record still there: the same verb, after a backoff.
        self.assertEqual(self.write_marker([1, 0], [True]), (["update", "update"], [2.0], None))
        self.assertEqual(self.write_marker([1, 0], [False], initially=False), (["create", "create"], [2.0], None))
        # A write that timed out may have landed: the read says which verb is next.
        timeout = subprocess.TimeoutExpired("gcloud", 30)
        self.assertEqual(self.write_marker([timeout, 0], [True], initially=False),
                         (["create", "update"], [2.0], None))
        # Three attempts at most, the backoff doubling, then the failure is raised.
        issued, slept, raised = self.write_marker([1, 1, 1], [True, True])
        self.assertEqual((issued, slept), (["update", "update", "update"], [2.0, 4.0]))
        self.assertRegex(str(raised), r"set_membership_marker\(_gateway-vms\.api\.trustedrouter\.com\.\) "
                                      r"failed after 3 attempts: transient")

    def test_a_marker_write_changes_verb_only_when_the_record_appeared_or_disappeared(self) -> None:
        # Another writer deleted the record after it was read: create.
        self.assertEqual(self.write_marker([1, 0], [False]), (["update", "create"], [2.0], None))
        # Another writer created it: update.
        self.assertEqual(self.write_marker([1, 0], [True], initially=False), (["create", "update"], [2.0], None))
        # It flips back and forth: each retry follows the latest read.
        self.assertEqual(self.write_marker([1, 1, 0], [False, True]), (["update", "create", "update"], [2.0, 4.0], None))
        # Success on the first attempt reads nothing again and waits for nothing.
        self.assertEqual(self.write_marker([0], []), (["update"], [], None))

    def test_a_marker_write_rechecks_the_drains_every_attempt(self) -> None:
        issued: list[list[str]] = []

        def gcloud(argv, **kwargs):
            issued.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "transient")

        changed = {"us-east4": "rollout:7"}
        for reads, attempts in (([{}, changed], 1), ([{}, {}, changed], 2), ([changed], 0)):
            with self.subTest(reads=reads):
                issued.clear()
                answers = iter(reads)
                with (
                    mock.patch.object(reconciler, "persistent_drains", side_effect=lambda: next(answers)),
                    mock.patch.object(reconciler.subprocess, "run", side_effect=gcloud),
                    mock.patch.object(reconciler, "current_dns_txt", return_value=[self.MARKER]),
                    mock.patch.object(reconciler.time, "sleep"),
                    reconciler.pinned_drains({}, mode="off"),
                    contextlib.redirect_stderr(io.StringIO()),
                    self.assertRaises(reconciler.DrainsChangedError),
                ):
                    reconciler.set_membership_marker("trustedrouter-com", self.MEMBERSHIP[0],
                                                     self.MARKER, exists=True)
                # The attempts before the drain changed were issued; none after.
                self.assertEqual(len(issued), attempts)
        self.assertEqual(issued, [])
        issued.clear()
        with (
            mock.patch.object(reconciler, "persistent_drains", return_value={}),
            mock.patch.object(reconciler.subprocess, "run", side_effect=gcloud),
            mock.patch.object(reconciler, "current_dns_txt", return_value=[]),
            mock.patch.object(reconciler.time, "sleep"),
            reconciler.pinned_drains({}, mode="off"),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(RuntimeError, "set_membership_marker"),
        ):
            reconciler.set_membership_marker("trustedrouter-com", self.MEMBERSHIP[0], self.MARKER, exists=False)
        self.assertEqual([argv[3] for argv in issued], ["create", "create", "create"])
        self.assertEqual(issued[0][issued[0].index("--rrdatas") + 1], self.MARKER)

    def test_a_refresh_that_fails_while_the_marker_is_young_and_for_the_set_is_a_warning(self) -> None:
        # The next pass tries again, and the reader still has at least seven
        # minutes: no failure, no line for the alert.
        alert = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS
        self.assertEqual(alert, 480)
        for age in (reconciler.MEMBERSHIP_MARKER_REFRESH_SECONDS, alert - 1):
            with (
                self.subTest(age=age),
                mock.patch.object(reconciler, "set_membership_marker",
                                  side_effect=reconciler.MembershipMarkerNotWritten(
                                      "set_membership_marker failed after 3 attempts")),
            ):
                result = run_reconcile(pending=frozenset(), **self.matching(at=NOW - age))

                self.assertEqual(result.code, 0, result.log)
                self.assertIsNone(self.ALERT.search(result.log), result.log)
                self.assertNotIn("reconcile: ERROR: membership", result.log)
                for record in self.MEMBERSHIP:
                    self.assertIn(f"reconcile: WARNING: membership {record} not reconciled "
                                  f"(set_membership_marker failed after 3 attempts); its marker "
                                  f"is {age} s old, and the next pass tries again", result.log)
                self.assertEqual(result.txt, {record: [marker(NOW - age)] for record in self.MEMBERSHIP})

    def test_a_refresh_that_fails_with_no_usable_marker_fails_the_pass(self) -> None:
        alert = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS
        skew = reconciler.MEMBERSHIP_MARKER_SKEW_SECONDS
        cases = {
            "at the alert age": [marker(NOW - alert)],
            "missing": None,
            "too far ahead of this clock": [marker(NOW + skew + 1)],
            "not a marker": ['"v2 at=soon"'],
            "the version before the digest": [f'"v1 at={NOW - 60}"'],
            # Young, but for another set than the one verified: its reader
            # refuses the record now.
            "for another set": [marker(NOW - 60, (CENTRAL,))],
        }
        for name, current in cases.items():
            with (
                self.subTest(case=name),
                mock.patch.object(reconciler, "set_membership_marker",
                                  side_effect=reconciler.MembershipMarkerNotWritten(
                                      "set_membership_marker failed after 3 attempts")),
            ):
                state = self.matching(at=None)
                if current is not None:
                    state["initial_txt"] = {record: list(current) for record in self.MEMBERSHIP}
                result = run_reconcile(pending=frozenset(), **state)

                self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
                self.assertIsNotNone(self.ALERT.search(result.log))
                self.assertNotIn("WARNING: membership", result.log)
        # A marker that cannot be read at all: its age is not known.
        with mock.patch.object(reconciler, "current_dns_txt", side_effect=RuntimeError("gcloud dns record-sets failed")):
            result = run_reconcile(pending=frozenset(), **self.matching())
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[0]} not reconciled: "
                      "gcloud dns record-sets failed", result.log)

    def test_a_failed_marker_write_fails_the_membership_and_the_pass(self) -> None:
        # A publication that fails leaves the marker to age: the pass says so
        # in the line the alert reads, and its reader refuses the record once
        # the marker is old enough.
        with mock.patch.object(reconciler, "set_membership_marker",
                               side_effect=reconciler.MembershipMarkerNotWritten("set_membership_marker failed")):
            result = run_reconcile(pending=frozenset(), **self.matching(at=NOW - 3600))

        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: "
                          "set_membership_marker failed", result.log)
        self.assertEqual(result.txt, {record: [marker(NOW - 3600)] for record in self.MEMBERSHIP})
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertIsNotNone(self.ALERT.search(result.log))

    def test_a_dry_run_writes_no_membership_and_no_marker_and_says_what_it_would(self) -> None:
        result = run_reconcile(pending=frozenset(), apply=False)

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes, {})
        self.assertEqual(result.txt_writes, {})
        self.assertEqual(self.membership_commands(result), [])
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: DRY-RUN membership {record}", result.log)
            self.assertIn(f"reconcile: DRY-RUN membership marker {record} -> {self.MARKER} "
                          "(pass --apply to change DNS)", result.log)
        # A marker that is current is read and said to be.
        result = run_reconcile(pending=frozenset(), apply=False, **self.matching(at=NOW - 60))
        self.assertEqual((result.code, result.txt_writes), (0, {}), result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: membership marker {record} is current (60 s old)", result.log)

    def test_a_dry_run_that_cannot_read_a_marker_fails(self) -> None:
        # Read, not written: an error reading it is an error, as any other
        # membership failure on a dry run is.
        with mock.patch.object(reconciler, "current_dns_txt", side_effect=RuntimeError("gcloud dns failed")):
            result = run_reconcile(pending=frozenset(), apply=False, **self.matching())
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: gcloud dns failed", result.log)
        self.assertEqual(result.txt_writes, {})

    def test_geo_routing_gets_a_flat_membership(self) -> None:
        result = run_reconcile(pending=frozenset(), geo=True)

        self.assertEqual(result.code, 0, result.log)
        self.assertTrue(result.changes, "the canonical record went out as a GEO policy")
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, EAST])
            self.assertEqual(result.txt_writes[record], [self.MARKER])

    def test_a_failed_write_is_reported_and_the_other_name_is_still_tried(self) -> None:
        tried: list[str] = []
        refreshed: list[str] = []
        failure: list[Exception] = []

        def reconcile_membership_record(zone, record, ips, *, apply):
            tried.append(record)
            if record == self.MEMBERSHIP[0]:
                raise failure[0]

        ages: dict[str, int | None] = {}
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
            mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
            mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
            mock.patch.object(reconciler, "reconcile_membership_record", side_effect=reconcile_membership_record),
            mock.patch.object(reconciler, "refresh_membership_marker",
                              side_effect=lambda zone, record, ips, *, apply: refreshed.append(record)),
            mock.patch.object(reconciler, "membership_leaving", return_value=None),
            mock.patch.object(reconciler, "membership_marker_age",
                              side_effect=lambda zone, record, ips=None: ages.get(record)),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            members = self.members("central", "east")
            young = reconciler.MEMBERSHIP_MARKER_ALERT_SECONDS - 1
            # A write that failed after its retries fails the pass, however
            # young the record's marker.
            for age in (None, young, 0):
                with self.subTest(age=age):
                    refreshed.clear()
                    ages[self.MEMBERSHIP[0]] = age
                    failure[:] = [reconciler.MembershipRecordNotWritten(
                        "membership _gateway-vms.api.trustedrouter.com. not written after 3 attempts: "
                        "HTTP Error 503: Service Unavailable")]
                    self.assertFalse(reconciler.reconcile_membership(members, frozenset(), apply=True))
                    # The record that failed gets no new marker; the other does.
                    self.assertEqual(refreshed, [self.MEMBERSHIP[1]])
                    self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[0]} not reconciled: "
                                  "membership _gateway-vms.api.trustedrouter.com. not written after 3 attempts",
                                  log.getvalue())
                    self.assertNotIn("WARNING", log.getvalue())
            # The read before any write failed: that may wait while the
            # record's marker is young, and fails the pass once it is not.
            failure[:] = [RuntimeError("gcloud dns record-sets list failed after 3 attempts")]
            ages[self.MEMBERSHIP[0]] = young
            self.assertTrue(reconciler.reconcile_membership(members, frozenset(), apply=True))
            self.assertIn(f"reconcile: WARNING: membership {self.MEMBERSHIP[0]} not reconciled "
                          "(gcloud dns record-sets list failed after 3 attempts); its marker is "
                          f"{young} s old", log.getvalue())
            # ...but not on a strict pass.
            self.assertFalse(reconciler.reconcile_membership(members, frozenset(), apply=True, strict=True))
            ages[self.MEMBERSHIP[0]] = young + 1
            self.assertFalse(reconciler.reconcile_membership(members, frozenset(), apply=True))
            ages.clear()
            tried_before = list(tried)
            self.assertFalse(reconciler.reconcile_membership([], frozenset(), apply=True))
            self.assertFalse(reconciler.reconcile_membership(members, None, apply=True))
            self.assertFalse(reconciler.reconcile_membership(members, frozenset({"central", "east"}), apply=True))
            self.assertEqual(tried, tried_before, "nothing to publish, nothing tried")
        self.assertEqual(tried, list(self.MEMBERSHIP) * 6)

    def test_only_a_production_api_host_has_membership_records(self) -> None:
        with (
            mock.patch.object(reconciler, "API_HOST", "api.example.com"),
            mock.patch.object(reconciler, "RECORD", "api.example.com."),
            mock.patch.object(reconciler, "CANONICAL_MIRRORS", []),
            mock.patch.object(reconciler, "membership_leaving",
                              side_effect=AssertionError("no group read for another host")),
            mock.patch.object(reconciler, "reconcile_membership_record",
                              side_effect=AssertionError("no membership for another host")),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            self.assertTrue(reconciler.reconcile_membership(self.members("central"), None, apply=True))
        self.assertEqual(log.getvalue(), "reconcile: membership not published: api.example.com is not "
                                         "a production API host\n")
        for host in ("api.trustedrouter.com", "api.quillrouter.com"):
            with (
                self.subTest(host=host),
                mock.patch.object(reconciler, "API_HOST", host),
                mock.patch.object(reconciler, "membership_leaving", return_value=frozenset()),
                mock.patch.object(reconciler, "reconcile_membership_record") as record,
                mock.patch.object(reconciler, "refresh_membership_marker"),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertTrue(reconciler.reconcile_membership(self.members("central"), None, apply=True))
                self.assertTrue(record.called)

    def test_a_marker_age_is_none_unless_a_reader_would_trust_it(self) -> None:
        record = self.MEMBERSHIP[0]
        skew = reconciler.MEMBERSHIP_MARKER_SKEW_SECONDS
        cases = {
            "fresh": ([marker(NOW)], 0),
            "old": ([marker(NOW - 3600)], 3600),
            "missing": ([], None),
            "ahead of this clock within the skew": ([marker(NOW + skew)], 0),
            "further ahead": ([marker(NOW + skew + 1)], None),
            "not a marker": (['"v2 at=soon"'], None),
            "the version before the digest": ([f'"v1 at={NOW}"'], None),
            "two values": ([marker(NOW), marker(NOW - 1)], None),
            "one value twice": ([marker(NOW), marker(NOW)], None),
        }
        for name, (values, age) in cases.items():
            with (
                self.subTest(case=name),
                mock.patch.object(reconciler, "current_dns_txt", return_value=values),
                mock.patch.object(reconciler, "membership_now", return_value=NOW),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(reconciler.membership_marker_age("trustedrouter-com", record), age)
                # Given the set the pass verified, it must be that set's.
                self.assertEqual(reconciler.membership_marker_age("trustedrouter-com", record, [EAST, CENTRAL]), age)
                self.assertIsNone(reconciler.membership_marker_age("trustedrouter-com", record, [CENTRAL]))
        with (
            mock.patch.object(reconciler, "current_dns_txt", side_effect=RuntimeError("gcloud failed")),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            self.assertIsNone(reconciler.membership_marker_age("trustedrouter-com", record))
        self.assertIn(f"reconcile: membership marker {record} could not be read (gcloud failed)", log.getvalue())

    @staticmethod
    def failed_membership(*_args, failed: list[str], **_kwargs) -> bool:
        failed.append("_gateway-vms.api.trustedrouter.com.")
        return False

    def test_a_failed_membership_fails_the_pass_after_the_canonical_record(self) -> None:
        with mock.patch.object(reconciler, "reconcile_membership", side_effect=self.failed_membership):
            result = run_reconcile(pending=frozenset(), lease=True)

        # Its own status, so that a caller still copies the canonical names
        # to the backup domains (tools/enclave-rollout-drain-lib.sh).
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
        # The line the reconciler's alert reads, once, after every write.
        alerts = self.ALERT.findall(result.log)
        self.assertEqual(len(alerts), 1, result.log)
        self.assertGreater(result.log.index("[FAIL] the gateway membership records"),
                           result.log.index("APPLIED canonical api.trustedrouter.com."))
        self.assertEqual(result.finished, [("execution-one", True)])

    def test_a_membership_failure_beside_another_failure_is_that_failure(self) -> None:
        with (
            mock.patch.object(reconciler, "reconcile_membership", side_effect=self.failed_membership),
            mock.patch.object(reconciler, "provision_nyte_challenge_delegation",
                              side_effect=RuntimeError("delegation failed")),
        ):
            result = run_reconcile(pending=frozenset())

        self.assertEqual(result.code, 1)
        self.assertIsNotNone(self.ALERT.search(result.log))

    def test_the_backup_copy_knows_the_membership_status(self) -> None:
        lib = (SCRIPT.parent / "enclave-rollout-drain-lib.sh").read_text(encoding="utf-8")
        found = re.search(r"^RECONCILE_MEMBERSHIP_FAILED_STATUS=([0-9]+)$", lib, re.MULTILINE)
        self.assertIsNotNone(found)
        assert found is not None
        self.assertEqual(int(found.group(1)), reconciler.MEMBERSHIP_FAILED_STATUS)
        self.assertNotIn(reconciler.MEMBERSHIP_FAILED_STATUS, (0, 1, 2, reconciler.BALANCER_EMERGENCY_STATUS))

    def test_a_drain_that_lands_before_the_membership_write_stops_it(self) -> None:
        result = run_reconcile(
            pending=frozenset(),
            drain_during_dns_read=(self.MEMBERSHIP[0], {"us-east4": "rollout:7"}, 2),
        )

        self.assertEqual(result.code, 1)
        self.assertEqual(result.writes, {})
        self.assertEqual(result.txt_writes, {})
        self.assertIn("reconcile: REFUSED: persistent drains changed", result.log)

    def test_with_the_membership_left_out_a_pass_is_what_it_was(self) -> None:
        # Everything but the membership records is unchanged by them.
        def without(result: SimpleNamespace) -> dict:
            return {
                "code": result.code,
                "writes": {k: v for k, v in result.writes.items() if not k.startswith("_gateway-vms.")},
                # A DNS transaction's file lives in a fresh temporary directory each run.
                "commands": [["<transaction file>" if word.endswith("/transaction.yaml") else word
                              for word in argv]
                             for argv in result.commands if not argv[4].startswith("_gateway-vms.")],
                "log": [line for line in result.log.splitlines() if "_gateway-vms." not in line],
            }

        for kwargs in ({"pending": frozenset()}, {"pending": PENDING, "cold_cnames": (WEST_RECORD,)},
                       {"pending": frozenset(), "drains": {"us-east4": "operator"}, "minimum": 1}):
            with self.subTest(kwargs=kwargs):
                self.assertEqual(without(run_reconcile(**kwargs)),  # type: ignore[arg-type]
                                 without(run_reconcile(**kwargs, membership=False)))  # type: ignore[arg-type]


    # What one membership A record's write can raise, and whether another
    # attempt is worth it (_transient_write_failure).
    def http_error(self, code: int) -> urllib.error.HTTPError:
        return http_error(self, "https://dns.googleapis.com/", code, f"status {code}")

    def transient_failures(self) -> dict[str, BaseException]:
        return {
            "503": self.http_error(503),
            "500": self.http_error(500),
            "429": self.http_error(429),
            "409": self.http_error(409),
            "412": self.http_error(412),
            "a refused connection": urllib.error.URLError(ConnectionRefusedError("refused")),
            "a timeout": TimeoutError("timed out"),
            "a reset connection": http.client.RemoteDisconnected("closed"),
            "a truncated answer": http.client.IncompleteRead(b"{", 10),
            "a bad status line": http.client.BadStatusLine("HTTP/9"),
            "the token": subprocess.CalledProcessError(1, ["gcloud", "auth", "print-access-token"]),
            "the token timing out": subprocess.TimeoutExpired(["gcloud", "auth"], 10),
            "no change ID": RuntimeError("Cloud DNS returned no change ID; re-read before retrying"),
            "a read before the write": RuntimeError("gcloud dns record-sets list failed after 3 attempts"),
            "an answer that is not JSON": json.JSONDecodeError("Expecting value", "", 0),
        }

    def write_record(self, outcomes: list[BaseException | None]):
        """reconcile_membership_record over a record that differs, against
        replace_dns_record outcomes in order (None: it landed). Returns the
        attempts, the sleeps, what was raised, and the log."""
        attempts: list[int] = []
        slept: list[float] = []
        answers = iter(outcomes)

        def replace(zone, desired, **kwargs):
            # Each attempt is one change request: the conflict retry is
            # this loop's, not also replace_dns_record's own.
            assert kwargs == {"conflict_rereads": 0}, kwargs
            attempts.append(1)
            outcome = next(answers)
            if outcome is not None:
                raise outcome

        raised: BaseException | None = None
        with (
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "replace_dns_record", side_effect=replace),
            mock.patch.object(reconciler.time, "sleep", side_effect=slept.append),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            try:
                reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0],
                                                       [CENTRAL, EAST], apply=True)
            except Exception as exc:  # noqa: BLE001 - the test inspects it
                raised = exc
        return len(attempts), slept, raised, log.getvalue()

    def test_a_record_write_that_fails_transiently_is_tried_again(self) -> None:
        self.assertEqual((reconciler.MEMBERSHIP_RECORD_WRITE_ATTEMPTS, reconciler.MEMBERSHIP_RECORD_RETRY_SECONDS),
                         (3, 2.0))
        for name, failure in self.transient_failures().items():
            with self.subTest(failure=name):
                count, slept, raised, log = self.write_record([failure, None])
                self.assertEqual((count, slept, raised), (2, [2.0], None), log)
                self.assertIn(f"reconcile: membership {self.MEMBERSHIP[0]} not written attempt=1/3 error=", log)
                self.assertIn(f"reconcile: APPLIED membership {self.MEMBERSHIP[0]}", log)
                # Three attempts at most, the backoff doubling, then it is raised.
                count, slept, raised, log = self.write_record([failure, failure, failure])
                self.assertEqual((count, slept), (3, [2.0, 4.0]), log)
                self.assertIsInstance(raised, reconciler.MembershipRecordNotWritten)
                self.assertIs(raised.__cause__, failure)  # type: ignore[union-attr]
                self.assertIn("not written after 3 attempts", str(raised))
                self.assertNotIn("APPLIED", log)

    def test_a_record_write_that_fails_otherwise_is_not_tried_again(self) -> None:
        for name, failure in {"400": self.http_error(400), "403": self.http_error(403),
                              "404": self.http_error(404),
                              "an empty record": ValueError("refusing to publish an empty canonical record")}.items():
            with self.subTest(failure=name):
                count, slept, raised, _ = self.write_record([failure, None])
                self.assertEqual((count, slept), (1, []))
                self.assertIsInstance(raised, reconciler.MembershipRecordNotWritten)
                self.assertIs(raised.__cause__, failure)  # type: ignore[union-attr]
        # A drain or setting that changed is never retried, nor taken for a
        # membership failure: it stops the pass.
        count, _, raised, _ = self.write_record([reconciler.DrainsChangedError("persistent drains changed"), None])
        self.assertEqual(count, 1)
        self.assertIsInstance(raised, reconciler.DrainsChangedError)

    def test_each_attempt_reads_the_record_again_and_rechecks_the_drains(self) -> None:
        # The real replace_dns_record: each attempt reads the record (and,
        # with no A record, the CNAME a change would have to delete), checks
        # the drains, and only then submits.
        events: list[str] = []
        outcomes = iter([self.http_error(503), self.http_error(503), None])

        def lookup(zone, record, record_type):
            events.append(f"read {record_type}")
            return None

        def submit(zone, change):
            events.append("submit")
            outcome = next(outcomes)
            if outcome is not None:
                raise outcome

        with (
            mock.patch.object(reconciler, "current_dns_record", side_effect=lookup),
            mock.patch.object(reconciler, "submit_dns_change", side_effect=submit),
            mock.patch.object(reconciler, "_check_pinned_drains", side_effect=lambda: events.append("drains")),
            mock.patch.object(reconciler.time, "sleep"),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0], [CENTRAL, EAST],
                                                   apply=True)
        self.assertEqual(events, ["read A"] + ["read A", "read CNAME", "drains", "submit"] * 3)
        # A drain that changes before a retry stops it there.
        drains = iter([None, reconciler.DrainsChangedError("persistent drains changed")])

        def check() -> None:
            outcome = next(drains)
            if outcome is not None:
                raise outcome

        with (
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "submit_dns_change", side_effect=self.http_error(503)) as submitted,
            mock.patch.object(reconciler, "_check_pinned_drains", side_effect=check),
            mock.patch.object(reconciler.time, "sleep"),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(reconciler.DrainsChangedError),
        ):
            reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0], [CENTRAL, EAST],
                                                   apply=True)
        self.assertEqual(submitted.call_count, 1)

    def test_a_truncated_answer_from_the_real_change_request_is_caught_and_retried(self) -> None:
        # http.client.IncompleteRead is neither an OSError nor a RuntimeError:
        # it reaches reconcile_membership through submit_dns_change's own
        # json.load, and must be a membership failure, never the pass's.
        class Truncated:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, *args):
                raise http.client.IncompleteRead(b'{"id"', 20)

        token = subprocess.CompletedProcess(["gcloud"], 0, "token\n", "")
        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
            mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
            mock.patch.object(reconciler, "CANONICAL_MIRRORS", []),
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "membership_marker_age", return_value=0),
            mock.patch.object(reconciler, "_check_pinned_drains"),
            mock.patch.object(reconciler.subprocess, "run", return_value=token),
            mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=lambda *a, **k: Truncated()) as sent,
            mock.patch.object(reconciler.time, "sleep"),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            self.assertFalse(reconciler.reconcile_membership(self.members("central", "east"), frozenset(),
                                                             apply=True))
        self.assertEqual(sent.call_count, 3)
        self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[0]} not reconciled: membership "
                      f"{self.MEMBERSHIP[0]} not written after 3 attempts: IncompleteRead", log.getvalue())

    def test_a_record_write_that_still_fails_fails_the_pass_at_once(self) -> None:
        # However young the marker: the record holds the wrong set now, and
        # its marker names the set it held. The canonical names are written
        # as usual, and the pass ends with the line the alert reads.
        for name in ("a server error", "a truncated answer"):
            failure = self.http_error(503) if name == "a server error" else http.client.IncompleteRead(b"", 1)
            with self.subTest(failure=name), mock.patch.object(reconciler.time, "sleep") as slept:
                state = self.matching(at=NOW)
                state["initial_dns"] = {}
                result = run_reconcile(pending=frozenset(), membership_change_errors=[failure] * 6, **state)

                self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
                self.assertEqual(result.membership_changes, [])
                self.assertEqual(result.txt_writes, {})
                self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
                self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
                self.assertNotIn("WARNING: membership", result.log)
                for record in self.MEMBERSHIP:
                    self.assertEqual(result.log.count(f"reconcile: membership {record} not written attempt="), 3)
                    self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: membership {record} "
                                  "not written after 3 attempts", result.log)
                self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)
                self.assertEqual([call.args[0] for call in slept.call_args_list], [2.0, 4.0] * 2)
        # One transient failure is healed by the retry: no warning, no error.
        with mock.patch.object(reconciler.time, "sleep"):
            result = run_reconcile(pending=frozenset(), membership_change_errors=[self.http_error(503)])
        self.assertEqual(result.code, 0, result.log)
        for record in self.MEMBERSHIP:
            self.assertEqual(result.writes[record], [CENTRAL, EAST])
            self.assertEqual(result.txt_writes[record], [self.MARKER])
        self.assertIsNone(self.ALERT.search(result.log))

    def test_a_strict_pass_fails_on_any_membership_failure_whatever_the_marker(self) -> None:
        # What the mode workflow runs entering `only` (--fail-on-membership,
        # tools/enclave-rollout-drain-lib.sh): the same young marker that
        # makes a failed read a warning fails the strict pass.
        for case, kwargs in {
            "the groups unread": {"off_leaving": None},
            "the marker not written": {},
        }.items():
            with self.subTest(case=case), mock.patch.object(
                    reconciler, "set_membership_marker",
                    side_effect=reconciler.MembershipMarkerNotWritten("set_membership_marker failed")):
                state = self.matching(at=NOW - reconciler.MEMBERSHIP_MARKER_REFRESH_SECONDS)
                lenient = run_reconcile(pending=frozenset(), **kwargs, **state)  # type: ignore[arg-type]
                strict = run_reconcile(pending=frozenset(), extra_args=("--strict-membership",),
                                       **kwargs, **state)  # type: ignore[arg-type]

                self.assertEqual(lenient.code, 0, lenient.log)
                self.assertIn("WARNING: membership", lenient.log)
                self.assertEqual(strict.code, reconciler.MEMBERSHIP_FAILED_STATUS, strict.log)
                self.assertNotIn("WARNING: membership", strict.log)
                self.assertEqual(len(self.ALERT.findall(strict.log)), 1, strict.log)
                self.assertEqual(strict.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        # A strict pass that reconciles the membership succeeds.
        self.assertEqual(run_reconcile(pending=frozenset(), extra_args=("--strict-membership",)).code, 0)

    def test_the_phase_deadline_is_45_seconds_and_leaves_a_minute_of_the_job(self) -> None:
        self.assertEqual((reconciler.MEMBERSHIP_PHASE_SECONDS, reconciler.MEMBERSHIP_RESERVED_SECONDS,
                          reconciler.RECONCILE_JOB_SECONDS), (45.0, 60.0, 180.0))
        for now, started, deadline in ((1000.0, 1000.0, 1045.0), (1100.0, 1000.0, 1120.0),
                                       (1200.0, 1000.0, 1120.0)):
            with self.subTest(now=now), mock.patch.object(reconciler.balancer, "_monotonic", return_value=now):
                self.assertEqual(reconciler.membership_deadline(started), deadline)
        # main() counts from when it began, the lease included, and passes
        # the deadline and the strictness on.
        seen: list[dict] = []
        real = reconciler.reconcile_membership
        times = [1000.0]

        def clock() -> float:
            # When main() began, then every later reading.
            value, times[0] = times[0], 1100.0
            return value

        with (
            mock.patch.object(reconciler.balancer, "_monotonic", side_effect=clock),
            mock.patch.object(reconciler, "reconcile_membership",
                              side_effect=lambda *args, **kwargs: (seen.append(kwargs), real(*args, **kwargs))[1]),
        ):
            result = run_reconcile(pending=frozenset(), extra_args=("--strict-membership",), **self.matching())
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(seen, [{"apply": True, "strict": True, "deadline": 1120.0, "failed": []}])
        self.assertIsNone(reconciler._RUN_STARTED)

    def test_a_phase_past_its_deadline_fails_and_the_canonical_names_are_written(self) -> None:
        # A pass that reached the membership late: every read it would make
        # is past the deadline. Nothing is written, whatever the marker's
        # age, the pass fails, and every other name is reconciled as usual.
        with mock.patch.object(reconciler, "membership_deadline",
                               side_effect=lambda started: reconciler.balancer._monotonic() - 1):
            result = run_reconcile(pending=frozenset(), **self.matching(at=NOW))

        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertEqual(self.membership_commands(result), [])
        self.assertEqual(result.membership_changes, [])
        self.assertNotIn("WARNING: membership", result.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: the membership phase "
                          "reached its deadline", result.log)
            self.assertEqual(result.a_reads.get(record), None)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
        self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)

    def test_every_call_of_the_phase_is_bounded_by_its_deadline(self) -> None:
        # Cloud DNS hangs: every gcloud call runs to its timeout. Unbounded,
        # the phase would take minutes (each read is three attempts of ten
        # seconds, and each failure reads the marker too); bounded, it ends
        # by its deadline, with both records failed.
        clock = [1000.0]

        def hang(command, **kwargs):
            clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        def sleep(seconds: float) -> None:
            clock[0] += seconds

        def phase(deadline: float | None) -> tuple[bool, float, str]:
            clock[0] = 1000.0
            with (
                mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
                mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
                mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
                mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
                mock.patch.object(reconciler, "membership_leaving", return_value=frozenset()),
                mock.patch.object(reconciler, "_check_pinned_drains"),
                mock.patch.object(reconciler.subprocess, "run", side_effect=hang),
                mock.patch.object(reconciler.time, "sleep", side_effect=sleep),
                mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]),
                contextlib.redirect_stderr(io.StringIO()) as log,
            ):
                reconciled = reconciler.reconcile_membership(self.members("central", "east"), None,
                                                             apply=True, deadline=deadline)
            return reconciled, clock[0] - 1000.0, log.getvalue()

        reconciled, elapsed, log = phase(None)
        self.assertFalse(reconciled)
        self.assertGreater(elapsed, 120.0, "the simulation must outlast the deadline unbounded")
        reconciled, elapsed, log = phase(1045.0)
        self.assertFalse(reconciled)
        self.assertLessEqual(elapsed, 45.0)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled", log)
        self.assertIn("the membership phase reached its deadline", log)
        self.assertIsNone(reconciler._CALL.deadline, "the deadline ends with the phase")

    def test_every_write_of_the_phase_is_bounded_by_its_deadline(self) -> None:
        # The reads answer at once; one kind of write hangs to its timeout:
        # the marker's gcloud write, the change's access token, or the change
        # request itself. Unbounded, three attempts and two backoffs per name
        # outlast the phase; bounded, it ends by its deadline.
        clock = [1000.0]
        right = {"name": "", "type": "A", "ttl": 60, "rrdatas": [CENTRAL, EAST]}

        def advance(seconds: float) -> None:
            clock[0] += seconds

        def run(hanging: str):
            def gcloud(command, **kwargs):
                if hanging == "the marker" or (hanging == "the token" and "print-access-token" in command):
                    advance(kwargs["timeout"])
                    raise subprocess.TimeoutExpired(command, kwargs["timeout"])
                return subprocess.CompletedProcess(command, 0, "token\n", "")
            return gcloud

        def urlopen(request, timeout):
            advance(timeout)
            raise TimeoutError("timed out")

        def phase(hanging: str, deadline: float | None) -> tuple[bool, float, str]:
            clock[0] = 1000.0
            record = (lambda zone, name, record_type: dict(right, name=name) if record_type == "A" else None) \
                if hanging == "the marker" else (lambda zone, name, record_type: None)
            with (
                mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
                mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
                mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
                mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
                mock.patch.object(reconciler, "current_dns_record", side_effect=record),
                mock.patch.object(reconciler, "current_dns_txt", return_value=[marker(NOW - 3600)]),
                mock.patch.object(reconciler, "membership_now", return_value=NOW),
                mock.patch.object(reconciler, "_check_pinned_drains"),
                mock.patch.object(reconciler.subprocess, "run", side_effect=run(hanging)),
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=urlopen),
                mock.patch.object(reconciler.time, "sleep", side_effect=advance),
                mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]),
                contextlib.redirect_stderr(io.StringIO()) as log,
            ):
                reconciled = reconciler.reconcile_membership(self.members("central", "east"), frozenset(),
                                                             apply=True, deadline=deadline)
            return reconciled, clock[0] - 1000.0, log.getvalue()

        for hanging in ("the marker", "the token", "the change request"):
            with self.subTest(hanging=hanging):
                reconciled, elapsed, log = phase(hanging, None)
                self.assertFalse(reconciled)
                self.assertEqual(elapsed, 72.0, log)
                reconciled, elapsed, log = phase(hanging, 1045.0)
                self.assertFalse(reconciled)
                self.assertEqual(elapsed, 45.0, log)
                for record in self.MEMBERSHIP:
                    self.assertIn(f"reconcile: ERROR: membership {record} not reconciled", log)
                self.assertIn(f"reconcile: ERROR: membership {self.MEMBERSHIP[1]} not reconciled: the membership "
                              "phase reached its deadline", log)

    def test_the_groups_read_is_bounded_by_the_phase_deadline(self) -> None:
        asked: list[object] = []
        with (
            mock.patch.object(reconciler, "gcp_enclave_groups", return_value={"us-central1": "group"}),
            mock.patch.object(reconciler.balancer, "instances_leaving",
                              side_effect=lambda read, *, deadline=None: (asked.append(deadline), set())[1]),
        ):
            self.assertEqual(reconciler.membership_leaving(self.members("central"), deadline=1045.0), frozenset())
        self.assertEqual(asked, [1045.0])

    def test_a_groups_read_the_deadline_cuts_short_fails_the_pass_whatever_the_marker(self) -> None:
        # The real groups' read (balancer.gcloud_json) fails each attempt.
        # Where the deadline cuts it short, before an attempt or before a
        # backoff that would pass it, that is the deadline, not a read that
        # failed: an error, however young the markers, even with a second
        # left in which to read them. A read that fails with time to spare
        # is still one that may wait.
        clock = [1000.0]

        def advance(seconds: float) -> None:
            clock[0] += seconds

        def group(command: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
            advance(0.5)
            return subprocess.CompletedProcess(command, 1, "", "the group could not be listed")

        def marker_read(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            # The markers: young, and for the set this pass would publish.
            name = command[command.index("--name") + 1]
            rows = [{"name": name, "type": "TXT", "ttl": 60, "rrdatas": [marker(NOW - 60)]}]
            return subprocess.CompletedProcess(command, 0, json.dumps(rows), "")

        def phase(deadline: float) -> tuple[bool, str]:
            clock[0] = 1000.0
            with (
                mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
                mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
                mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
                mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
                mock.patch.object(reconciler, "gcp_enclave_groups",
                                  return_value={"us-central1": "group-central", "us-east4": "group-east"}),
                mock.patch.object(reconciler.balancer, "_run", side_effect=group),
                mock.patch.object(reconciler.balancer, "_sleep", side_effect=advance),
                mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]),
                mock.patch.object(reconciler.subprocess, "run", side_effect=marker_read),
                mock.patch.object(reconciler.time, "sleep", side_effect=advance),
                mock.patch.object(reconciler, "membership_now", return_value=NOW),
                contextlib.redirect_stderr(io.StringIO()) as log,
            ):
                reconciled = reconciler.reconcile_membership(self.members("central", "east"), None,
                                                             apply=True, deadline=deadline)
            return reconciled, log.getvalue()

        for case, deadline in {
            # One attempt, then a backoff of a second would reach the
            # deadline: a second is left, and the markers can be read in it.
            "before a backoff, a second left": 1001.5,
            "before the first attempt": 999.0,
        }.items():
            with self.subTest(case=case):
                reconciled, log = phase(deadline)
                self.assertFalse(reconciled, log)
                for record in self.MEMBERSHIP:
                    self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: the membership "
                                  "phase reached its deadline", log)
                self.assertNotIn("WARNING: membership", log)
                self.assertNotIn(self.UNREAD, log)
                self.assertLessEqual(clock[0], deadline if deadline > 1000.0 else 1000.0)
        # Three attempts that fail, with time to spare: a read that failed.
        reconciled, log = phase(1100.0)
        self.assertTrue(reconciled, log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: WARNING: membership {record} not reconciled ({self.UNREAD}); "
                          "its marker is 60 s old", log)
        self.assertNotIn("reached its deadline", log)

    def test_an_unreadable_record_whose_marker_names_another_set_fails_the_pass(self) -> None:
        # The record's own read fails after the pass knows the set it would
        # publish. A young marker for that set: the record holds it, and the
        # next pass tries again. A young marker for another set (here an
        # instance joined since it was written): the record holds a set this
        # pass would not publish, and its reader trusts it. That pages now.
        real = reconciler.current_dns_record

        def unreadable(zone: str, record: str, record_type: str) -> dict | None:
            if record.startswith("_gateway-vms.") and record_type == "A":
                raise RuntimeError("gcloud dns record-sets list failed after 3 attempts")
            return real(zone, record, record_type)

        why = "gcloud dns record-sets list failed after 3 attempts"
        with mock.patch.object(reconciler, "current_dns_record", side_effect=unreadable):
            same = run_reconcile(pending=frozenset(),
                                 initial_txt={name: [marker(NOW - 60)] for name in self.MEMBERSHIP})
            other = run_reconcile(pending=frozenset(),
                                  initial_txt={name: [marker(NOW - 60, (CENTRAL,))] for name in self.MEMBERSHIP})

        self.assertEqual(same.code, 0, same.log)
        self.assertIsNone(self.ALERT.search(same.log), same.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: WARNING: membership {record} not reconciled ({why}); "
                          "its marker is 60 s old, and the next pass tries again", same.log)
        self.assertEqual(other.code, reconciler.MEMBERSHIP_FAILED_STATUS, other.log)
        self.assertNotIn("WARNING: membership", other.log)
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: membership marker {record} names another set than "
                          f"['{CENTRAL}', '{EAST}']", other.log)
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: {why}", other.log)
        self.assertEqual(len(self.ALERT.findall(other.log)), 1, other.log)
        for result in (same, other):
            self.assertEqual((result.membership_changes, result.txt_writes), ([], {}))
            self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
            self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])

    def test_a_conflict_on_a_membership_write_is_one_change_request_an_attempt(self) -> None:
        # Three attempts in all, as the runbook says, each one change
        # request: replace_dns_record's own immediate re-read on a conflict
        # would make it six.
        for code in (409, 412):
            submitted: list[dict] = []
            slept: list[float] = []

            def submit(zone: str, change: dict) -> None:
                submitted.append(change)
                raise self.http_error(code)

            with (
                self.subTest(code=code),
                mock.patch.object(reconciler, "current_dns_record", return_value=None),
                mock.patch.object(reconciler, "submit_dns_change", side_effect=submit),
                mock.patch.object(reconciler, "_check_pinned_drains"),
                mock.patch.object(reconciler.time, "sleep", side_effect=slept.append),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(reconciler.MembershipRecordNotWritten),
            ):
                reconciler.reconcile_membership_record("trustedrouter-com", self.MEMBERSHIP[0], [CENTRAL, EAST],
                                                       apply=True)
            self.assertEqual(len(submitted), reconciler.MEMBERSHIP_RECORD_WRITE_ATTEMPTS)
            self.assertEqual(slept, [2.0, 4.0])
        # The canonical writer keeps its one immediate re-read.
        with (
            mock.patch.object(reconciler, "current_dns_record", return_value=None),
            mock.patch.object(reconciler, "submit_dns_change", side_effect=self.http_error(409)) as canonical,
            mock.patch.object(reconciler, "_check_pinned_drains"),
            self.assertRaises(urllib.error.HTTPError),
        ):
            reconciler.replace_dns_record("trustedrouter-com", self.flat("api.trustedrouter.com.", [CENTRAL]))
        self.assertEqual(canonical.call_count, 2)

    # A change request's answer, from a real http.client.HTTPResponse over a
    # socket whose bytes arrive one piece per receive, each after wait().
    @staticmethod
    def answer(pieces: list[bytes], wait) -> http.client.HTTPResponse:
        class Receives(io.RawIOBase):
            def readable(self) -> bool:
                return True

            def readinto(self, buffer) -> int:  # type: ignore[override]
                if not pieces:
                    return 0
                piece = pieces.pop(0)
                wait()
                buffer[:len(piece)] = piece
                return len(piece)

        class Socket:
            def makefile(self, *args: object, **kwargs: object) -> io.BufferedReader:
                return io.BufferedReader(Receives())

        response = http.client.HTTPResponse(Socket())  # type: ignore[arg-type]
        response.begin()
        return response

    def change_request(self, urlopen) -> contextlib.ExitStack:
        """What submit_dns_change needs besides the request: a token, the drains, and `urlopen`."""
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(
            reconciler.subprocess, "run", return_value=subprocess.CompletedProcess(["gcloud"], 0, "token\n", "")))
        stack.enter_context(mock.patch.object(reconciler, "_check_pinned_drains"))
        stack.enter_context(mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=urlopen))
        return stack

    @staticmethod
    def join_the_change_request_worker() -> None:
        # The worker left behind ends at its next check of the deadline; wait
        # for it, so that it never reads a clock another test patches.
        for thread in threading.enumerate():
            if thread.name == "dns-change-request":
                thread.join(10)

    def test_a_change_request_whose_deadline_passes_as_it_is_made_sends_nothing(self) -> None:
        # The deadline passes between the read of the clock that gives the
        # request its timeout and the one that gives the wait for it: out of
        # time, and no request is sent.
        sent: list[float] = []
        request = reconciler.urllib.request.Request("https://dns.googleapis.com/change", data=b"{}", method="POST")
        try:
            with self.change_request(lambda request, timeout: sent.append(timeout)), \
                    mock.patch.object(reconciler.balancer, "_monotonic", side_effect=[999.9, 1000.1]), \
                    reconciler._calls_until(1000.0, phase="the regional names"), \
                    self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the regional names reached its deadline "
                                                                        "before the change request answered$"):
                reconciler._dns_change_by_the_deadline(request, 1000.0)
        finally:
            self.join_the_change_request_worker()
        self.assertEqual(sent, [])

    def test_a_change_request_whose_answer_trickles_in_ends_at_the_deadline(self) -> None:
        # Each receive comes well inside urlopen's per-operation timeout, so
        # only a deadline over the whole request ends it: the headers that
        # trickle in, or the body. Real time: the answer takes three seconds,
        # and the phase has half of one left.
        body = b'{"id": "1"' + b" " * 18 + b"}"
        header = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"
        trickles = {
            "the headers": [header[i:i + 2] for i in range(0, len(header), 2)] + [body],
            "the body": [header] + [body[i:i + 1] for i in range(len(body))],
        }
        for case, pieces in trickles.items():
            sent: list[float] = []

            def urlopen(request, timeout, pieces=pieces):
                sent.append(timeout)
                return self.answer(list(pieces), lambda: threading.Event().wait(0.1))

            with self.subTest(trickling=case), self.change_request(urlopen):
                started = time.monotonic()
                try:
                    with (
                        reconciler._calls_until(reconciler.balancer._monotonic() + 0.5),
                        self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                               "the membership phase reached its deadline"),
                    ):
                        reconciler.submit_dns_change("trustedrouter-com", {"additions": [], "deletions": []})
                    elapsed = time.monotonic() - started
                finally:
                    self.join_the_change_request_worker()
                self.assertLess(elapsed, 1.5)
                self.assertEqual(len(sent), 1)
                self.assertLessEqual(sent[0], 0.5)
        self.assertIsNone(reconciler._CALL.deadline)

    def test_a_change_request_answer_past_the_deadline_fails_the_membership_by_it(self) -> None:
        # The same answer on the phase's clock: each receive takes nine
        # seconds, the phase starts at 80 s with its deadline at 120 s.
        # Read to its end, the answer would come back at 251 s, past the
        # job's 180 s timeout, before the canonical names were written.
        # Bounded, the worker stops at its first receive past the deadline,
        # the record is not written, and the pass fails on it.
        clock = [80.0]
        body = b'{"id":"123456789"}'
        header = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"

        def receive() -> None:
            clock[0] += 9.0

        sent: list[float] = []

        def urlopen(request, timeout):
            sent.append(timeout)
            return self.answer([header] + [body[i:i + 1] for i in range(len(body))], receive)

        def lookup(zone: str, record: str, record_type: str) -> None:
            reconciler._bounded(10)
            return None

        with (
            mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"),
            mock.patch.object(reconciler, "DNS_ZONE", "trustedrouter-com"),
            mock.patch.object(reconciler, "RECORD", "api.trustedrouter.com."),
            mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("quillrouter-com", "api.quillrouter.com.")]),
            mock.patch.object(reconciler, "current_dns_record", side_effect=lookup),
            mock.patch.object(reconciler, "current_dns_txt", return_value=[]),
            mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(reconciler.time, "sleep", side_effect=lambda seconds: receive()),
            self.change_request(urlopen),
            contextlib.redirect_stderr(io.StringIO()) as log,
        ):
            try:
                reconciled = reconciler.reconcile_membership(self.members("central", "east"), frozenset(),
                                                             apply=True, deadline=120.0)
            finally:
                self.join_the_change_request_worker()

        self.assertFalse(reconciled)
        self.assertLessEqual(clock[0], 120.0 + 9.0, "read past the deadline")
        self.assertNotIn("APPLIED membership", log.getvalue())
        self.assertNotIn("WARNING: membership", log.getvalue())
        for record in self.MEMBERSHIP:
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: the membership phase "
                          "reached its deadline", log.getvalue())
        # One request, given what was left of the phase: ten seconds a receive.
        self.assertEqual(sent, [10.0])

    def test_a_change_request_under_the_deadline_reads_its_whole_answer(self) -> None:
        # The bounded request reads the answer as read() did: whole, by its
        # Content-Length or its chunks, and one cut short is an IncompleteRead.
        whole = b'{"id": "7", "status": "pending"}'
        length = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(whole)).encode() + b"\r\n\r\n"
        chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        answers = {
            "by its length": [length, whole[:9], whole[9:]],
            "in chunks": [chunked, b"9\r\n" + whole[:9] + b"\r\n",
                          f"{len(whole) - 9:x}\r\n".encode() + whole[9:] + b"\r\n", b"0\r\n\r\n"],
            "without a change ID": [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", b"{}"],
            "cut short of its length": [b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n", whole[:9]],
            "cut short of its chunks": [chunked, b"20\r\n" + whole[:9]],
        }
        for case, pieces in answers.items():
            with (
                self.subTest(answer=case),
                self.change_request(lambda request, timeout, pieces=pieces: self.answer(list(pieces), lambda: None)),
                reconciler._calls_until(reconciler.balancer._monotonic() + 30.0),
            ):
                def change() -> None:
                    reconciler.submit_dns_change("trustedrouter-com", {"additions": [], "deletions": []})

                if case.startswith("cut short"):
                    with self.assertRaises(http.client.IncompleteRead):
                        change()
                elif case == "without a change ID":
                    with self.assertRaisesRegex(RuntimeError, "no change ID"):
                        change()
                else:
                    change()


class StrictMembershipEndToEndTests(unittest.TestCase):
    """The mode workflow's step entering `only`, run by bash as the runner
    runs it, through the shared library, to the real reconciler: only `uv`
    and the backup copy are stand-ins, and `uv` runs the real main() under
    this file's harness with the arguments it was given. The membership's
    groups cannot be read and its marker is young: a warning for any pass,
    a failure for the strict one."""

    STEP = "Reconcile DNS under the new setting"
    UV = ('#!/bin/bash\necho "uv $*" >> "${COMMAND_LOG}"\n'
          'case "$*" in\n'
          '  "run --script tools/reconcile-enclave-dns.py --apply"*) shift 4; exec "${REAL_PYTHON}" "${DRIVER}" "$@" ;;\n'
          'esac\nexit 0\n')
    PYTHON = '#!/bin/bash\necho "python3 $*" >> "${COMMAND_LOG}"\nexit 0\n'
    DRIVER = """
import os, sys
sys.path.insert(0, os.environ["TOOLS"])
import test_reconcile_enclave_dns as harness
harness.setUpModule()
try:
    names = sorted(harness.MEMBERSHIP_NAMES)
    result = harness.run_reconcile(
        pending=frozenset(), off_leaving=None, extra_args=tuple(sys.argv[1:]),
        initial_dns={name: {"name": name, "type": "A", "ttl": 60, "rrdatas": [harness.CENTRAL, harness.EAST]}
                     for name in names},
        initial_txt={name: [harness.marker(harness.NOW - 60)] for name in names})
finally:
    harness.tearDownModule()
sys.stderr.write(result.log)
sys.exit(result.code if isinstance(result.code, int) else 1)
"""

    def step(self) -> str:
        lines = (SCRIPT.parent.parent / ".github/workflows/set-gateway-balancer-mode.yml").read_text().splitlines()
        start = lines.index(f"      - name: {self.STEP}")
        begin = next(i for i in range(start + 1, len(lines)) if lines[i] == "        run: |") + 1
        body: list[str] = []
        for line in lines[begin:]:
            if line.strip() and not line.startswith("          "):
                break
            body.append(line[10:])
        return "\n".join(body).rstrip() + "\n"

    def run_step(self, mode: str) -> tuple[int, list[str], str]:
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for name, body in (("uv", self.UV), ("python3", self.PYTHON)):
                (folder / name).write_text(body)
                (folder / name).chmod(0o755)
            (folder / "driver.py").write_text(self.DRIVER)
            (folder / "step.sh").write_text(self.step())
            log = folder / "commands.log"
            done = subprocess.run(
                ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", str(folder / "step.sh")],
                cwd=SCRIPT.parent.parent, capture_output=True, text=True, timeout=120,
                env={**WATCH, "PATH": f"{folder}:/usr/bin:/bin", "COMMAND_LOG": str(log), "MODE": mode,
                     "REAL_PYTHON": sys.executable, "DRIVER": str(folder / "driver.py"),
                     "TOOLS": str(SCRIPT.parent)})
            commands = log.read_text().splitlines() if log.exists() else []
        return done.returncode, commands, done.stdout + done.stderr

    def test_entering_only_fails_on_a_young_marker_and_every_other_setting_goes_on(self) -> None:
        reconcile = "uv run --script tools/reconcile-enclave-dns.py --apply"
        copy = "python3 tools/sync-route53-api-aliases.py --apply"
        code, commands, output = self.run_step("only")
        self.assertEqual((code, commands), (4, [f"{reconcile} --strict-membership", copy]), output)
        self.assertIn("reconcile: ERROR: membership _gateway-vms.api.trustedrouter.com. not reconciled", output)
        self.assertRegex(output, re.compile(r"^\[FAIL\] the gateway membership records", re.MULTILINE))
        for mode in ("mixed", "off"):
            with self.subTest(mode=mode):
                code, commands, output = self.run_step(mode)
                self.assertEqual((code, commands), (0, [reconcile, copy]), output)
                self.assertIn("reconcile: WARNING: membership _gateway-vms.api.trustedrouter.com. not "
                              "reconciled", output)
                self.assertNotIn("[FAIL]", output)


# The real one, before setUpModule stands it in.
REAL_RECONCILE_TRUSTED = reconciler.reconcile_trusted


class PassOrderTests(unittest.TestCase):
    """Where the membership records fall in a pass, and the deadlines of the
    phases after them. In the scheduled job with flat records the membership
    comes before the NYTE, confidential and Trusted names; in every other
    pass after them, just before the canonical name (with GEO routing, after
    its checks); below the floor not at all. In the job the derived names have
    until derived_deadline, and the canonical, mirror and regional names until
    canonical_deadline: a name either deadline cuts short keeps its last-good
    record, and the pass still ends, with its [FAIL] line and its lease
    released, before the job's timeout. A pass that a workflow or a recovery
    runs has neither deadline: one that fails, or outlasts its step, can stop
    a rollout halfway."""

    DERIVED = (*(f"{host}." for host in reconciler.NYTE_API_HOSTS),
               *(f"{host}." for host in reconciler.CONFIDENTIAL_HOSTS[:2]),
               *(f"{host}." for _zone, host in reconciler.TRUSTED_GCP_ZONES))
    NYTE = tuple(f"{host}." for host in reconciler.NYTE_API_HOSTS)
    CONFIDENTIAL = tuple(f"{host}." for host in reconciler.CONFIDENTIAL_HOSTS[:2])
    TRUSTED = tuple(f"{host}." for _zone, host in reconciler.TRUSTED_GCP_ZONES)
    CANONICAL = ("api.trustedrouter.com.", "api.quillrouter.com.")
    # quill-router infra/dns_reconciler_alerts.tf: textPayload=~"^\[FAIL\] ".
    ALERT = re.compile(r"^\[FAIL\] .*$", re.MULTILINE)
    # When the run begins on the fake clock (main() sets _RUN_STARTED from it).
    START = 1000.0

    def positions(self, result: SimpleNamespace, names) -> list[int]:
        """Where each write of a record in `names` falls among the pass's writes."""
        found = [index for index, (name, _type) in enumerate(result.order) if name in names]
        self.assertTrue(found, f"none of {sorted(names)} written: {result.order}")
        return found

    def last_good(self, ips: list[str]) -> dict[str, dict]:
        """Every derived name and the mirror, holding `ips` before the pass."""
        return {name: {"name": name, "type": "A", "ttl": reconciler.TTL, "rrdatas": list(ips)}
                for name in (*self.CONFIDENTIAL, *self.TRUSTED, "api.quillrouter.com.")}

    def test_only_the_job_with_flat_records_writes_the_membership_before_the_derived_names(self) -> None:
        for geo, job in itertools.product((False, True), (True, False)):
            with self.subTest(geo=geo, job=job), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED):
                result = run_reconcile(pending=frozenset(), geo=geo, real_confidential=True, job=job)
                self.assertEqual(result.code, 0, result.log)
                membership = self.positions(result, MEMBERSHIP_NAMES)
                # Both records and both markers: the whole phase.
                self.assertEqual(sorted(result.order[index] for index in membership),
                                 sorted((name, kind) for name in MEMBERSHIP_NAMES for kind in ("A", "TXT")))
                derived = self.positions(result, self.DERIVED)
                self.assertEqual({result.order[index][0] for index in derived}, set(self.DERIVED))
                canonical = self.positions(result, self.CANONICAL)
                if job and not geo:
                    self.assertLess(max(membership), min(derived))
                else:
                    self.assertLess(max(derived), min(membership))
                self.assertLess(max(membership), min(canonical))

    def test_with_geo_the_membership_follows_the_health_check_and_the_zone_checks(self) -> None:
        calls: list[str] = []
        real = {name: getattr(reconciler, name)
                for name in ("verify_health_check", "verify_geo_zones", "reconcile_membership")}

        def recorded(name: str):
            def call(*args, **kwargs):
                calls.append(name)
                return real[name](*args, **kwargs)
            return call

        with contextlib.ExitStack() as stack:
            for name in real:
                stack.enter_context(mock.patch.object(reconciler, name, side_effect=recorded(name)))
            result = run_reconcile(pending=frozenset(), geo=True)
            self.assertEqual(result.code, 0, result.log)
            self.assertEqual(calls, ["verify_health_check", "verify_geo_zones", "reconcile_membership"])
            # A zone that fails its check stops the pass before the membership.
            calls.clear()
            with self.assertRaises(ValueError):
                run_reconcile(pending=frozenset(), geo=True, zone_config={"visibility": "private"})
            self.assertEqual(calls, ["verify_health_check", "verify_geo_zones"])

    def test_with_geo_a_health_check_the_deadline_cuts_short_is_not_an_invalid_one(self) -> None:
        # The read's backoff would pass the canonical phase's deadline, so it
        # is cut half a second before it: time enough to make the canonical
        # records flat, were the cut taken for a check that is invalid.
        cut = ("[FAIL] the canonical phase reached its deadline (the ERROR line above): the canonical, "
               "mirror and regional names it had not reconciled keep their last-good records")
        for fails, flat in ((lambda: reconciler._sleep_bounded(1.0), False),
                            (lambda: (_ for _ in ()).throw(RuntimeError("no such check")), True)):
            clock = [self.START]

            def check(*_args, **_kwargs) -> None:
                clock[0] = self.START + 154.5
                fails()

            with self.subTest(flat=flat), \
                    mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                    mock.patch.object(reconciler, "verify_health_check", side_effect=check):
                result = run_reconcile(pending=frozenset(), geo=True, lease=True, job=True, initial_dns={
                    record: {"name": record, "type": "A", "ttl": reconciler.TTL, "rrdatas": [CENTRAL]}
                    for record in self.CANONICAL})
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(result.finished, [("execution-one", True)])
                self.assertEqual("GEO health check invalid" in result.log, flat)
                for record in self.CANONICAL:
                    # Positive control: an invalid check does make them flat.
                    self.assertEqual(record in result.writes, flat, result.writes)
                    if not flat:
                        self.assertEqual(result.dns[record]["rrdatas"], [CENTRAL], record)
                self.assertEqual(cut in self.ALERT.findall(result.log), not flat, result.log)

    def test_below_the_floor_the_membership_and_canonical_names_keep_their_values(self) -> None:
        for job in (True, False):
            with self.subTest(job=job), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED):
                result = run_reconcile(pending=frozenset(), real_confidential=True, minimum=3, job=job)
                self.assertIn("refusing to shrink DNS", str(result.code))
                self.assertFalse(set(result.writes) & MEMBERSHIP_NAMES)
                self.assertNotIn("api.trustedrouter.com.", result.writes)
                # Every derived name is still written below the floor, as before.
                for record in self.DERIVED:
                    self.assertEqual(result.writes[record], [CENTRAL, EAST], record)

    def test_each_phase_has_its_own_deadline_and_none_outlives_it(self) -> None:
        # In the job, from the run's start: the membership 45 s from its own
        # start (the 120 s cap is later), the derived names 140 s, the
        # canonical phase 155 s; nothing after the pass. In any other pass,
        # the membership's alone. The regional probes run beside the phases,
        # on their own thread: in the job until the canonical phase ends.
        clock = [self.START]
        seen: list[tuple[str, float | None, str]] = []
        regional: list[tuple[str, float | None]] = []
        real_probes = reconciler.probe_regional_instances

        def probes(*args, **kwargs):
            regional.append((reconciler._CALL.phase, reconciler._CALL.deadline))
            return real_probes(*args, **kwargs)

        def recorded(name: str):
            real = getattr(reconciler, name)

            def call(*args, **kwargs):
                seen.append((name, reconciler._CALL.deadline, reconciler._CALL.phase))
                return real(*args, **kwargs)
            return call

        steps = ("reconcile_membership_record", "reconcile_nyte", "reconcile_confidential",
                 "reconcile_canonical_record", "reconcile_regional")
        for geo, job in itertools.product((False, True), (True, False)):
            first = job and not geo
            membership = ("the membership phase", self.START + 45.0)
            derived = ("the derived phase", self.START + 140.0 if job else None)
            canonical = ("the canonical phase", self.START + 155.0 if job else None)
            with self.subTest(geo=geo, job=job), contextlib.ExitStack() as stack:
                seen.clear()
                regional.clear()
                stack.enter_context(mock.patch.object(reconciler.balancer, "_monotonic",
                                                      side_effect=lambda: clock[0]))
                stack.enter_context(mock.patch.object(reconciler, "probe_regional_instances", side_effect=probes))
                stack.enter_context(mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True))
                stack.enter_context(mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED))
                for name in steps:
                    stack.enter_context(mock.patch.object(reconciler, name, side_effect=recorded(name)))
                result = run_reconcile(pending=frozenset(), geo=geo, real_confidential=True, job=job)
                self.assertEqual(result.code, 0, result.log)
                self.assertIsNone(reconciler._CALL.deadline)
                self.assertEqual(regional, [canonical])
                expected = [
                    *([("reconcile_membership_record", *reversed(membership))] * 2 if first else []),
                    ("reconcile_nyte", *reversed(derived)),
                    # The confidential names, then the Trusted names through it.
                    ("reconcile_confidential", *reversed(derived)),
                    ("reconcile_confidential", *reversed(derived)),
                    *([] if first else [("reconcile_membership_record", *reversed(membership))] * 2),
                    ("reconcile_canonical_record", *reversed(canonical)),
                    ("reconcile_canonical_record", *reversed(canonical)),
                    ("reconcile_regional", *reversed(canonical)),
                ]
                self.assertEqual(seen, expected)

    def test_a_slow_derived_phase_leaves_the_membership_its_time(self) -> None:
        # 2026-12-06: the derived names' probes and writes took 80 s, and the
        # membership phase, then after them, began 121 s into the job's pass,
        # past the latest its deadline allows (membership_deadline: 120 s
        # after the run began). It had no time, and the pass failed. Now it
        # comes first there, with its whole 45 s, and the slow names after it
        # are written before their own deadline, 140 s in.
        clock = [self.START]
        seen: list[tuple[float, float]] = []
        real_membership, real_confidential = reconciler.reconcile_membership, reconciler.reconcile_confidential

        def membership(*args, **kwargs):
            seen.append((clock[0], kwargs["deadline"]))
            return real_membership(*args, **kwargs)

        def slow(*args, **kwargs):
            clock[0] += 130.0
            return real_confidential(*args, **kwargs)

        with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(reconciler, "reconcile_membership", side_effect=membership), \
                mock.patch.object(reconciler, "reconcile_confidential", side_effect=slow):
            result = run_reconcile(pending=frozenset(), real_confidential=True, job=True)

        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(seen, [(self.START, self.START + 45.0)])
        self.assertEqual(clock, [self.START + 130.0])
        self.assertNotIn("reached its deadline", result.log)
        self.assertIsNone(self.ALERT.search(result.log))
        for record in MEMBERSHIP_NAMES:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        # The membership's deadline bounds its own calls alone: the slow
        # names after it, and the canonical names, are written past it.
        for record in (*self.CONFIDENTIAL, *self.CANONICAL):
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertLess(max(self.positions(result, MEMBERSHIP_NAMES)),
                        min(self.positions(result, self.CONFIDENTIAL)))

    def test_a_membership_phase_cut_at_its_deadline_leaves_the_derived_names_their_time(self) -> None:
        # The other way round: Cloud DNS holds the membership's first read
        # until the phase's deadline. The derived names' deadline is later,
        # so they and the canonical names are still written after it; the
        # pass fails on the membership alone, with one [FAIL] line.
        clock = [self.START]
        real_current = reconciler.current_dns_record

        def current(zone: str, record: str, record_type: str) -> dict | None:
            if record in MEMBERSHIP_NAMES:
                clock[0] = max(clock[0], self.START + 45.0)
            return real_current(zone, record, record_type)

        with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(reconciler, "current_dns_record", side_effect=current):
            result = run_reconcile(pending=frozenset(), real_confidential=True, job=True)

        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertFalse(set(result.writes) & MEMBERSHIP_NAMES)
        for record in sorted(MEMBERSHIP_NAMES):
            self.assertIn(f"reconcile: ERROR: membership {record} not reconciled: the membership phase "
                          "reached its deadline", result.log)
        for record in (*self.CONFIDENTIAL, *self.CANONICAL):
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)

    def test_a_cut_membership_and_a_slow_derived_phase_still_end_the_pass_in_time(self) -> None:
        # The case the derived deadline is for. Cloud DNS holds the
        # membership's first read for its whole 45 s, and then the derived
        # names are slow: NYTE's take 50 s, the confidential names' 50 s
        # more, which is past the derived deadline (140 s in). Unbounded,
        # the pass would run on into the job's timeout, which kills the task
        # with no [FAIL] line and the lease still held. Here the confidential
        # and Trusted names keep their last-good records (nothing deleted),
        # the canonical names and the mirror are written, the pass fails with
        # its [FAIL] lines, the lease is released, and all of it ends well
        # before 165 s in, when the release must be over (cleanup_deadline).
        clock = [self.START]
        real_current = reconciler.current_dns_record
        real_nyte, real_confidential = reconciler.reconcile_nyte, reconciler.reconcile_confidential

        def current(zone: str, record: str, record_type: str) -> dict | None:
            if record in MEMBERSHIP_NAMES:
                clock[0] = max(clock[0], self.START + 45.0)
            return real_current(zone, record, record_type)

        def nyte(*args, **kwargs):
            clock[0] += 50.0
            return real_nyte(*args, **kwargs)

        def confidential(*args, **kwargs):
            if not kwargs.get("trusted_only"):
                clock[0] += 50.0
            return real_confidential(*args, **kwargs)

        with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED), \
                mock.patch.object(reconciler, "current_dns_record", side_effect=current), \
                mock.patch.object(reconciler, "reconcile_nyte", side_effect=nyte), \
                mock.patch.object(reconciler, "reconcile_confidential", side_effect=confidential):
            result = run_reconcile(pending=frozenset(), real_confidential=True, lease=True, job=True,
                                   initial_dns=self.last_good([CENTRAL]))

        self.assertEqual(result.code, 1, result.log)
        self.assertEqual(clock, [self.START + 145.0])
        self.assertLess(clock[0], self.START + 165.0)
        self.assertEqual(result.finished, [("execution-one", True)])
        # The membership was cut; NYTE was written before the deadline.
        self.assertFalse(set(result.writes) & MEMBERSHIP_NAMES)
        for record in self.NYTE:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        # Past it, nothing is written or deleted: last-good stays.
        for record in (*self.CONFIDENTIAL, *self.TRUSTED):
            self.assertNotIn(record, result.writes)
            self.assertEqual(result.dns[record]["rrdatas"], [CENTRAL], record)
        self.assertFalse([argv for argv in result.commands if "delete" in argv], result.commands)
        for step in ("confidential", "Trusted"):
            self.assertIn(f"reconcile: {step} membership update failed: the derived phase reached "
                          "its deadline", result.log)
        # The canonical phase has until 155 s in: the canonical name, the
        # mirror and the regional name are written.
        for record in self.CANONICAL:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
        self.assertEqual(self.ALERT.findall(result.log), [
            "[FAIL] the gateway membership records were not all reconciled (the ERROR lines above "
            "say why); the canonical names do not depend on them and were reconciled as usual",
            "[FAIL] the derived names (NYTE, confidential, Trusted) were not all reconciled: the "
            "derived phase reached its deadline (the lines above say where); a name it cut short "
            "keeps its last-good record",
        ])

    def test_outside_the_job_a_pass_has_the_order_the_time_and_the_exit_it_always_had(self) -> None:
        # A pass that a workflow or a recovery runs, in a step that times out
        # after three or five minutes: what the job's reorder and deadlines
        # must leave alone. Each case is what the derived names take on the
        # fake clock and whether Cloud DNS then holds the membership until its
        # deadline (the canonical name and its mirror take 20 s each); then
        # the membership's deadline, the exit status, and when the pass ends.
        # A membership failure alone is the status the rollout library
        # forgives (tools/enclave-rollout-drain-lib.sh).
        real = {name: getattr(reconciler, name)
                for name in ("reconcile_nyte", "reconcile_confidential", "reconcile_membership",
                             "reconcile_canonical_record", "reconcile_regional", "current_dns_record")}
        failed = reconciler.MEMBERSHIP_FAILED_STATUS
        for derived, stalled, deadline, code, end in (
            # The derived names leave the membership no time. Written first, it
            # would be held its 45 s, and the pass would end 205 s in.
            (120.0, True, 120.0, failed, 160.0),
            (120.0, False, 120.0, failed, 160.0),
            # They leave it 20 s.
            (100.0, True, 120.0, failed, 160.0),
            (100.0, False, 120.0, 0, 140.0),
            # They leave it its whole 45 s.
            (30.0, True, 75.0, failed, 115.0),
            (30.0, False, 75.0, 0, 70.0),
            # Nothing but the membership is ever cut.
            (400.0, True, 120.0, failed, 440.0),
        ):
            clock = [self.START]
            steps: list[str] = []
            deadlines: list[float] = []

            def step(name: str, seconds: float = 0.0):
                def call(*args, **kwargs):
                    steps.append(name)
                    if name == "reconcile_membership":
                        deadlines.append(kwargs["deadline"] - self.START)
                    clock[0] += seconds
                    return real[name](*args, **kwargs)
                return call

            def current(zone: str, record: str, record_type: str) -> dict | None:
                if stalled and record in MEMBERSHIP_NAMES:
                    clock[0] = max(clock[0], self.START + deadline)
                return real["current_dns_record"](zone, record, record_type)

            patches = {
                "reconcile_nyte": step("reconcile_nyte", derived),
                "reconcile_confidential": step("reconcile_confidential"),
                "reconcile_membership": step("reconcile_membership"),
                "reconcile_canonical_record": step("reconcile_canonical_record", 20.0),
                "reconcile_regional": step("reconcile_regional"),
                "current_dns_record": current,
            }
            with self.subTest(derived=derived, stalled=stalled), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]))
                stack.enter_context(mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True))
                stack.enter_context(mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED))
                for name, fake in patches.items():
                    stack.enter_context(mock.patch.object(reconciler, name, side_effect=fake))
                result = run_reconcile(pending=frozenset(), real_confidential=True)
                # The confidential names, then the Trusted names through it.
                self.assertEqual(steps, ["reconcile_nyte", "reconcile_confidential", "reconcile_confidential",
                                         "reconcile_membership", "reconcile_canonical_record",
                                         "reconcile_canonical_record", "reconcile_regional"])
                self.assertEqual(deadlines, [deadline])
                self.assertEqual(result.code, code, result.log)
                self.assertEqual(clock, [self.START + end])
                for record in (*self.DERIVED, *self.CANONICAL):
                    self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
                self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
                self.assertEqual(MEMBERSHIP_NAMES <= set(result.writes), code == 0)
                self.assertEqual(self.ALERT.findall(result.log), [
                    "[FAIL] the gateway membership records were not all reconciled (the ERROR lines above "
                    "say why); the canonical names do not depend on them and were reconciled as usual",
                ] if code else [])

    def test_only_an_execution_of_the_job_counts_from_its_start(self) -> None:
        for value, started in ((None, None), ("", None), ("enclave-dns-reconciler-abcde", 900.0)):
            with self.subTest(value=value), mock.patch.dict(os.environ), \
                    mock.patch.object(reconciler, "_RUN_STARTED", 900.0):
                os.environ.pop("CLOUD_RUN_EXECUTION", None)
                # The lease's bucket, which an operator may set too, is not it.
                os.environ["QUILL_RECONCILE_LOCK_BUCKET"] = "lock-bucket"
                if value is not None:
                    os.environ["CLOUD_RUN_EXECUTION"] = value
                self.assertEqual(reconciler.job_started(), started)
        # Cloud Run sets it. Nothing of ours does: a workflow's pass with it
        # would have the job's order and deadlines, and fail where it used to
        # be slow.
        root = SCRIPT.parent.parent
        for path in (*(root / ".github").rglob("*.yml"), *(root / "tools").rglob("*.sh"),
                     *(root / "tools").glob("Dockerfile*")):
            self.assertNotIn("CLOUD_RUN_EXECUTION", path.read_text(), path)

    def test_a_pass_that_stops_after_a_cut_still_prints_its_fail_lines(self) -> None:
        # The derived names are cut, and then the pass stops on something
        # else: a drain that changed before the canonical write, the floor, or
        # another exit. What had failed is still said, at the start of a line,
        # and the lease is released as failed.
        derived = ("[FAIL] the derived names (NYTE, confidential, Trusted) were not all reconciled: the "
                   "derived phase reached its deadline (the lines above say where); a name it cut short "
                   "keeps its last-good record")
        membership = ("[FAIL] the gateway membership records were not all reconciled (the ERROR lines above "
                      "say why); the canonical names do not depend on them")
        real_current, real_confidential = reconciler.current_dns_record, reconciler.reconcile_confidential
        changed = {"drain_during_dns_read": ("api.trustedrouter.com.", {"us-east4": "rollout:12345678901"}, 2)}
        for stop, kwargs, stalled, lines in (
            ("drain", changed, False, [derived]),
            ("drain", changed, True, [membership, derived]),
            ("floor", {"minimum": 3}, False, [derived]),
            ("exit", {}, False, [derived]),
        ):
            clock = [self.START]

            def current(zone: str, record: str, record_type: str) -> dict | None:
                if stalled and record in MEMBERSHIP_NAMES:
                    clock[0] = max(clock[0], self.START + 45.0)
                return real_current(zone, record, record_type)

            def confidential(*args, **kwargs):
                clock[0] = self.START + 141.0
                return real_confidential(*args, **kwargs)

            def canonical(*_args, **_kwargs):
                raise SystemExit("another exit")

            with self.subTest(stop=stop, stalled=stalled), contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]))
                stack.enter_context(mock.patch.object(reconciler, "current_dns_record", side_effect=current))
                stack.enter_context(mock.patch.object(reconciler, "reconcile_confidential", side_effect=confidential))
                if stop == "exit":
                    stack.enter_context(mock.patch.object(reconciler, "reconcile_canonical_record",
                                                          side_effect=canonical))
                result = run_reconcile(pending=frozenset(), real_confidential=True, lease=True, job=True, **kwargs)
                self.assertEqual(self.ALERT.findall(result.log), lines, result.log)
                self.assertEqual(result.finished, [("execution-one", False)])
                self.assertNotIn("api.trustedrouter.com.", result.writes)
                if stop == "drain":
                    self.assertEqual(result.code, 1, result.log)
                    self.assertIn("reconcile: REFUSED", result.log)
                elif stop == "floor":
                    self.assertIn("[FAIL] only 2 healthy", str(result.code))
                else:
                    self.assertEqual(result.code, "another exit")

    def test_a_membership_phase_that_stops_the_pass_still_prints_what_had_failed(self) -> None:
        # The first record fails: its write is refused, or its marker cannot
        # be written. Then the second finds that a drain changed, which stops
        # the pass from inside the phase.
        first, second = "_gateway-vms.api.trustedrouter.com.", "_gateway-vms.api.quillrouter.com."
        failures = {
            "its write": {"membership_change_errors": [
                http_error(self, "https://dns.example", 403, "Forbidden")]},
            "its marker": {"failing": {("create", first): "403 Forbidden"}},
            # Positive control: nothing had failed, so there is nothing to say.
            "nothing": {},
        }
        for (failure, kwargs), job in itertools.product(failures.items(), (True, False)):
            with self.subTest(failure=failure, job=job), mock.patch.object(reconciler.time, "sleep"):
                result = run_reconcile(pending=frozenset(), lease=True, job=job,
                                       drain_during_dns_read=(second, {"us-east4": "rollout:12345678901"}, 1),
                                       **kwargs)
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(result.finished, [("execution-one", False)])
                self.assertIn("reconcile: REFUSED: persistent drains changed", result.log)
                self.assertNotIn("api.trustedrouter.com.", result.writes)
                self.assertEqual(f"reconcile: ERROR: membership {first} not reconciled" in result.log,
                                 bool(kwargs), result.log)
                self.assertEqual(self.ALERT.findall(result.log), [
                    "[FAIL] the gateway membership records were not all reconciled (the ERROR lines above "
                    "say why); the canonical names do not depend on them",
                ] if kwargs else [])

    def test_a_canonical_phase_cut_at_its_deadline_keeps_the_last_good_records(self) -> None:
        # The canonical name is written; Cloud DNS then holds the pass until
        # the canonical phase's deadline, 155 s in. The mirror and the
        # regional names keep their last-good records, and the pass fails
        # with a [FAIL] line and releases its lease. With the membership cut
        # too, its line
        # no longer says the canonical names were reconciled as usual.
        canonical_line = ("[FAIL] the canonical phase reached its deadline (the ERROR line above): the "
                          "canonical, mirror and regional names it had not reconciled keep their "
                          "last-good records")
        membership_line = ("[FAIL] the gateway membership records were not all reconciled (the ERROR lines "
                           "above say why); the canonical names do not depend on them")
        for membership_cut, lines in ((False, [canonical_line]), (True, [membership_line, canonical_line])):
            clock = [self.START]
            real_canonical, real_current = reconciler.reconcile_canonical_record, reconciler.current_dns_record

            def canonical(zone: str, record: str, *args, **kwargs) -> None:
                if record == "api.quillrouter.com.":
                    clock[0] = max(clock[0], self.START + 155.0)
                return real_canonical(zone, record, *args, **kwargs)

            def current(zone: str, record: str, record_type: str) -> dict | None:
                if membership_cut and record in MEMBERSHIP_NAMES:
                    clock[0] = max(clock[0], self.START + 45.0)
                return real_current(zone, record, record_type)

            with self.subTest(membership_cut=membership_cut), \
                    mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                    mock.patch.object(reconciler, "reconcile_canonical_record", side_effect=canonical), \
                    mock.patch.object(reconciler, "current_dns_record", side_effect=current):
                result = run_reconcile(pending=frozenset(), real_confidential=True, lease=True, job=True,
                                       initial_dns=self.last_good([CENTRAL]))
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(clock, [self.START + 155.0])
                self.assertEqual(result.finished, [("execution-one", True)])
                self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
                self.assertNotIn("api.quillrouter.com.", result.writes)
                self.assertEqual(result.dns["api.quillrouter.com."]["rrdatas"], [CENTRAL])
                self.assertFalse([name for name in result.writes if name.startswith("api-")], result.writes)
                self.assertIn("reconcile: ERROR: the canonical phase reached its deadline; the canonical, "
                              "mirror and regional names it had not reconciled keep their last-good records",
                              result.log)
                self.assertEqual(self.ALERT.findall(result.log), lines)


class PhaseDeadlineCallTests(unittest.TestCase):
    """Every probe, DNS write and delete, and the last attempt of a read,
    inside a phase gets at most what is left of its deadline, and one that
    the deadline cuts short raises DeadlineExceeded, naming the phase: it is
    never taken for an answer. A probe cut short is not an instance that
    failed it, so it never empties or deletes a derived name."""

    DIGEST = "sha256:" + "1" * 64
    START = 1000.0
    DEADLINE = 1004.0
    LAST_GOOD = ["203.0.113.9"]

    def phase(self, deadline: float | None = DEADLINE, phase: str = "the derived phase") -> contextlib.ExitStack:
        """A fake clock at START, and a phase until `deadline` (None: no phase)."""
        self.clock = [self.START]
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: self.clock[0]))
        stack.enter_context(reconciler._calls_until(deadline, phase=phase))
        return stack

    def test_a_probe_the_deadline_cuts_short_raises_and_says_nothing_of_the_instance(self) -> None:
        timeouts: list[float] = []

        def run(command, **kwargs):
            timeouts.append(kwargs["timeout"])
            self.clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        with self.phase(), mock.patch.object(reconciler.subprocess, "run", side_effect=run):
            with self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the derived phase reached its deadline$"):
                reconciler.attest("203.0.113.10", self.DIGEST)
            # Past the deadline no probe starts at all.
            with self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the derived phase reached its deadline$"):
                reconciler.attest("203.0.113.10", self.DIGEST)
        self.assertEqual(timeouts, [self.DEADLINE - self.START])

    def test_a_probe_that_times_out_on_its_own_in_a_phase_still_fails_only_that_instance(self) -> None:
        with self.phase(self.START + 100.0), mock.patch.object(
                reconciler.subprocess, "run",
                side_effect=subprocess.TimeoutExpired("uv", reconciler.ATTESTATION_TIMEOUT_SECONDS)) as run:
            self.assertFalse(reconciler.attest("203.0.113.10", self.DIGEST))
        self.assertEqual(run.call_args.kwargs["timeout"], reconciler.ATTESTATION_TIMEOUT_SECONDS)

    def cut_probes(self, deadline: float | None) -> tuple[list[list[str]], list[tuple]]:
        """Run the NYTE, confidential and Trusted steps over two instances
        whose every probe runs until `deadline` and is cut there (with no
        deadline: until its own timeout), each name holding LAST_GOOD.
        Returns the deletes issued and the names published, and what each
        step raised."""
        deletes: list[list[str]] = []
        outcomes: list[tuple] = []

        def run(command, **kwargs):
            if command[:4] == ["gcloud", "dns", "record-sets", "delete"]:
                deletes.append(list(command))
                return subprocess.CompletedProcess(command, 0, "", "")
            if command[:1] != ["uv"]:
                raise AssertionError(f"unexpected command {command}")
            if deadline is not None:
                self.clock[0] = max(self.clock[0], deadline)
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        fleet = [{"ip": "203.0.113.10"}, {"ip": "203.0.113.11"}]
        steps = {
            "NYTE": lambda: reconciler.reconcile_nyte(fleet, self.DIGEST, apply=True),
            "confidential": lambda: reconciler.reconcile_confidential(fleet, self.DIGEST, apply=True),
            "Trusted": lambda: REAL_RECONCILE_TRUSTED(fleet, [self.DIGEST], apply=True),
        }
        for step, call in steps.items():
            with self.phase(deadline), \
                    mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler, "current_dns_ips", return_value=list(self.LAST_GOOD)), \
                    mock.patch.object(reconciler, "reconcile_dns_record") as publish:
                try:
                    call()
                except reconciler.DeadlineExceeded as exc:
                    outcomes.append((step, str(exc), publish.call_count))
                else:
                    outcomes.append((step, None, publish.call_count))
        return deletes, outcomes

    def test_a_derived_name_whose_probes_the_deadline_cuts_short_keeps_its_last_good_record(self) -> None:
        # Two things keep it: the probe cut short raises rather than failing
        # its instance (attest), and every write or delete after it is
        # refused by the same deadline (_run_by_the_deadline). Each has its
        # own test; this one is the property they give together.
        deletes, outcomes = self.cut_probes(self.DEADLINE)
        self.assertEqual(deletes, [])
        self.assertEqual(outcomes, [(step, "the derived phase reached its deadline", 0)
                                    for step in ("NYTE", "confidential", "Trusted")])
        # The positive control: probes that time out on their own fail their
        # instances, and a name with none left is deleted, as it always was.
        # So the check above would see a delete.
        deletes, outcomes = self.cut_probes(None)
        self.assertEqual(outcomes, [(step, None, 0) for step in ("NYTE", "confidential", "Trusted")])
        self.assertEqual(sorted(argv[4] for argv in deletes), sorted(
            [*(f"{host}." for host in reconciler.NYTE_API_HOSTS),
             *(f"{host}." for host in reconciler.CONFIDENTIAL_HOSTS[:2]),
             *(f"{host}." for _zone, host in reconciler.TRUSTED_GCP_ZONES)]))

    def test_a_delete_in_a_phase_gets_what_is_left_of_it(self) -> None:
        timeouts: list[tuple[str, object]] = []

        def run(command, **kwargs):
            timeouts.append((command[4], kwargs.get("timeout")))
            return subprocess.CompletedProcess(command, 0, "", "")

        fleet = [{"ip": "203.0.113.10"}]
        for deadline, expected in ((self.DEADLINE, self.DEADLINE - self.START),
                                   (self.START + 100.0, reconciler.GCLOUD_TIMEOUT_SECONDS)):
            timeouts.clear()
            with self.subTest(deadline=deadline), self.phase(deadline), \
                    mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                    mock.patch.object(reconciler, "attest", return_value=False), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler, "current_dns_ips", return_value=list(self.LAST_GOOD)):
                reconciler.reconcile_nyte(fleet, self.DIGEST, apply=True)
                reconciler.reconcile_confidential(fleet, self.DIGEST, apply=True)
                self.assertEqual(timeouts, [(f"{host}.", expected) for host in reconciler.NYTE_API_HOSTS]
                                 + [(f"{host}.", expected) for host in reconciler.CONFIDENTIAL_HOSTS[:2]])

    def test_a_dns_write_in_a_phase_gets_what_is_left_of_it_and_none_outside_one(self) -> None:
        seen: list[tuple[str, object]] = []

        def run(command, **kwargs):
            seen.append((command[3], kwargs.get("timeout")))
            if "timeout" in kwargs:
                self.clock[0] += kwargs["timeout"]
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])
            return subprocess.CompletedProcess(command, 0, "", "")

        record = "api-us-east4.quillrouter.com."
        with mock.patch.object(reconciler, "current_dns_record", return_value=None), \
                mock.patch.object(reconciler, "current_dns_ips", return_value=list(self.LAST_GOOD)), \
                mock.patch.object(reconciler.subprocess, "run", side_effect=run):
            with self.phase(phase="the canonical phase"):
                with self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                            "^the canonical phase reached its deadline$"):
                    reconciler.set_dns_ips("quillrouter-com", record, ["203.0.113.1"])
            self.assertEqual(seen, [("update", self.DEADLINE - self.START)])
            # Outside a phase the write has no timeout, as it never had.
            seen.clear()
            with self.phase(None):
                reconciler.set_dns_ips("quillrouter-com", record, ["203.0.113.1"])
            self.assertEqual(seen, [("update", None)])

    def test_a_cold_cname_promotion_the_deadline_cuts_short_is_not_taken_for_a_lost_race(self) -> None:
        # A promotion that failed is read again, in case a concurrent pass
        # finished it; one the deadline cut short is not.
        cname = {"name": "api-us-east4.quillrouter.com.", "type": "CNAME", "ttl": 300,
                 "rrdatas": ["api.quillrouter.com."]}
        seen: list[tuple[str, object]] = []

        def run(command, **kwargs):
            seen.append((command[4], kwargs.get("timeout")))
            self.clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        with self.phase(phase="the canonical phase"), \
                mock.patch.object(reconciler, "current_dns_record", side_effect=[cname, None]) as read, \
                mock.patch.object(reconciler.subprocess, "run", side_effect=run):
            with self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                        "^the canonical phase reached its deadline$"):
                reconciler.set_dns_ips("quillrouter-com", cname["name"], ["203.0.113.1"])
        self.assertEqual(read.call_count, 1)
        self.assertEqual(seen, [("start", self.DEADLINE - self.START)])

    def test_a_change_request_whose_socket_timeout_is_the_deadline_raises_deadline_exceeded(self) -> None:
        # With less of the phase left than the request's own timeout, the
        # worker's socket times out as the wait for it does, and may be first:
        # wrapped by urlopen before the answer's headers, bare after them.
        # Either is the deadline. With more left it is the request's own
        # timeout, and another transport failure is always itself.
        def refused():
            return urllib.error.URLError(ConnectionRefusedError("refused"))

        shapes = {
            "before the headers": lambda: urllib.error.URLError(TimeoutError("timed out")),
            "after them": lambda: TimeoutError("timed out"),
        }
        for (shape, make), (left, cut) in itertools.product(
                [*shapes.items(), ("refused", refused)], ((4.0, True), (30.0, False))):
            with self.subTest(shape=shape, left=left), self.phase(self.START + left, "the canonical phase"), \
                    mock.patch.object(reconciler, "_check_pinned_drains"), \
                    mock.patch.object(reconciler.subprocess, "run", return_value=subprocess.CompletedProcess(
                        ["gcloud"], 0, "token\n", "")), \
                    mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=make()) as urlopen, \
                    worker_joined("dns-change-request"):
                with self.assertRaises(Exception) as raised:
                    reconciler.submit_dns_change("trustedrouter-com", {"additions": [], "deletions": []})
                self.assertEqual(urlopen.call_args.kwargs["timeout"],
                                 min(left, reconciler.GCLOUD_TIMEOUT_SECONDS))
                if cut and shape != "refused":
                    self.assertIs(type(raised.exception), reconciler.DeadlineExceeded)
                    self.assertEqual(str(raised.exception), "the canonical phase reached its deadline "
                                                            "before the change request answered")
                else:
                    self.assertIs(type(raised.exception), type(make()))

    def test_a_marker_write_whose_last_attempt_the_deadline_cuts_short_raises_deadline_exceeded(self) -> None:
        # Two attempts fail, six seconds of backoff; the third gets the nine
        # seconds left of the phase, less than its own timeout, and hangs.
        for deadline, expected in ((self.START + 15.0, reconciler.DeadlineExceeded),
                                   (None, reconciler.MembershipMarkerNotWritten)):
            timeouts: list[float] = []

            def run(command, **kwargs):
                timeouts.append(kwargs["timeout"])
                if len(timeouts) < 3:
                    return subprocess.CompletedProcess(command, 1, "", "transient")
                raise subprocess.TimeoutExpired(command, kwargs["timeout"])

            def sleep(seconds: float) -> None:
                self.clock[0] += seconds

            with self.subTest(deadline=deadline), self.phase(deadline, "the membership phase"), \
                    mock.patch.object(reconciler, "_check_pinned_drains"), \
                    mock.patch.object(reconciler, "current_dns_txt", return_value=["marker"]), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler.time, "sleep", side_effect=sleep), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(RuntimeError) as raised:
                    reconciler.set_membership_marker("trustedrouter-com", "_gateway-vms.api.trustedrouter.com.",
                                                     "marker", exists=True)
                self.assertIs(type(raised.exception), expected)
                self.assertEqual(timeouts, [10.0, 10.0, 10.0 if deadline is None else 9.0])

    def test_the_change_token_in_a_phase_gets_what_is_left_of_it(self) -> None:
        def run(command, **kwargs):
            self.clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        with self.phase(phase="the canonical phase"), \
                mock.patch.object(reconciler.subprocess, "run", side_effect=run) as fake:
            with self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                        "^the canonical phase reached its deadline$"):
                reconciler.submit_dns_change("trustedrouter-com", {"additions": [], "deletions": []})
        self.assertEqual(fake.call_args.kwargs["timeout"], self.DEADLINE - self.START)

    def test_a_read_whose_last_attempt_the_deadline_cuts_short_raises_deadline_exceeded(self) -> None:
        # Two attempts fail at once, the third runs into the deadline. That
        # is the deadline's doing, as a backoff it cut short would be, not
        # a read that failed; without a deadline it is the read's failure.
        failed = subprocess.CompletedProcess(["gcloud"], 1, "", "UNAVAILABLE")

        def run(command, **kwargs):
            if len(timeouts) < 2:
                timeouts.append(kwargs["timeout"])
                return failed
            timeouts.append(kwargs["timeout"])
            self.clock[0] += kwargs["timeout"]
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

        def sleep(seconds: float) -> None:
            self.clock[0] += seconds

        for deadline, raised, message in (
                (self.START + 3.0, reconciler.DeadlineExceeded, "^the canonical phase reached its deadline$"),
                (None, RuntimeError, "failed after 3 attempts: TimeoutExpired")):
            timeouts: list[float] = []
            with self.subTest(deadline=deadline), self.phase(deadline, phase="the canonical phase"), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler.time, "sleep", side_effect=sleep), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(raised, message) as caught:
                    reconciler.gcloud_json(["dns", "record-sets", "list"])
                self.assertEqual(type(caught.exception), raised)
                self.assertEqual(len(timeouts), 3)


class ReconcileLeaseTests(unittest.TestCase):
    def test_first_execution_acquires_atomic_object(self) -> None:
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(
                reconciler,
                "_read_reconcile_lock",
                return_value=None,
            ),
            mock.patch.object(
                reconciler,
                "_write_reconcile_lock",
                return_value=7,
            ) as write,
            mock.patch.dict(
                reconciler.os.environ,
                {"CLOUD_RUN_EXECUTION": "execution-one"},
            ),
        ):
            lease = reconciler.acquire_reconcile_lease(now=100.0)

        self.assertEqual(
            lease,
            reconciler.ReconcileLease(
                owner="execution-one",
                generation=7,
                acquired_at=100.0,
            ),
        )
        payload = write.call_args.args[1]
        self.assertEqual(payload["owner"], "execution-one")
        self.assertEqual(payload["state"], "running")
        self.assertEqual(payload["expires_at"], 340.0)
        self.assertEqual(write.call_args.kwargs["if_generation_match"], 0)

    def test_active_owner_makes_concurrent_execution_exit_cleanly(self) -> None:
        active = {
            "owner": "execution-one",
            "state": "running",
            "expires_at": 200.0,
        }
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(
                reconciler,
                "_read_reconcile_lock",
                return_value=(active, 4),
            ),
            mock.patch.object(reconciler, "_delete_reconcile_lock") as delete,
            mock.patch.object(reconciler, "_write_reconcile_lock") as write,
        ):
            lease = reconciler.acquire_reconcile_lease(now=100.0)

        self.assertIsNone(lease)
        delete.assert_not_called()
        write.assert_not_called()

    def test_expired_owner_is_replaced_with_generation_preconditions(self) -> None:
        expired = {
            "owner": "dead-execution",
            "state": "running",
            "expires_at": 99.0,
        }
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(
                reconciler,
                "_read_reconcile_lock",
                return_value=(expired, 4),
            ),
            mock.patch.object(
                reconciler,
                "_delete_reconcile_lock",
                return_value=True,
            ) as delete,
            mock.patch.object(
                reconciler,
                "_write_reconcile_lock",
                return_value=8,
            ),
            mock.patch.dict(
                reconciler.os.environ,
                {"CLOUD_RUN_EXECUTION": "execution-two"},
            ),
        ):
            lease = reconciler.acquire_reconcile_lease(now=100.0)

        self.assertIsNotNone(lease)
        self.assertEqual(lease.owner, "execution-two")
        self.assertEqual(lease.generation, 8)
        delete.assert_called_once_with("token", 4)

    def test_successful_completion_preserves_minimum_start_interval(self) -> None:
        lease = reconciler.ReconcileLease(
            owner="execution-one",
            generation=7,
            acquired_at=100.0,
        )
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(reconciler.time, "time", return_value=120.0),
            mock.patch.object(
                reconciler,
                "_write_reconcile_lock",
                return_value=8,
            ) as write,
        ):
            reconciler.finish_reconcile_lease(lease, succeeded=True)

        payload = write.call_args.args[1]
        self.assertEqual(payload["state"], "cooldown")
        self.assertEqual(payload["expires_at"], 190.0)
        self.assertEqual(write.call_args.kwargs["if_generation_match"], 7)

    def test_lost_ownership_cannot_release_another_execution(self) -> None:
        lease = reconciler.ReconcileLease(
            owner="execution-one",
            generation=7,
            acquired_at=100.0,
        )
        with (
            mock.patch.object(reconciler, "RECONCILE_LOCK_BUCKET", "lock-bucket"),
            mock.patch.object(
                reconciler,
                "_storage_access_token",
                return_value="token",
            ),
            mock.patch.object(reconciler.time, "time", return_value=120.0),
            mock.patch.object(
                reconciler,
                "_write_reconcile_lock",
                return_value=None,
            ),
            self.assertRaisesRegex(RuntimeError, "ownership changed"),
        ):
            reconciler.finish_reconcile_lease(lease, succeeded=True)


class LeaseReleaseTests(unittest.TestCase):
    """The scheduled job's release of its lease, run for real from main():
    finish_reconcile_lease, its token and its write, with only the sockets
    faked. Their timeouts bound each socket operation, so an answer that
    trickles in would hold the release past the job's timeout; the deadline
    over both (cleanup_deadline) ends it. The [FAIL] lines come first."""

    START = 1000.0
    ALERT = re.compile(r"^\[FAIL\] .*$", re.MULTILINE)

    def pass_released(self, *, at: float, slow: str | None = None, late: bool = False, refused: bool = False,
                      job: bool = True):
        """A pass whose derived names are cut, and whose lease release begins
        `at` seconds in. The answer to the `slow` request ("token" or "write")
        trickles in, a byte every tenth of a second, for over twenty seconds;
        once the pass is over it breaks off, or, if `late`, arrives whole, and
        the worker left behind is waited for. `refused` stops the pass on a
        changed drain, so that the lease is released as failed. Returns the
        pass, the requests made as (which, the thread's name), and how long
        the whole pass took."""
        clock = [self.START]
        stop = threading.Event()
        requests: list[tuple[str, str]] = []
        real_confidential, real_regional = reconciler.reconcile_confidential, reconciler.reconcile_regional

        def confidential(*args, **kwargs):
            clock[0] = self.START + 141.0
            return real_confidential(*args, **kwargs)

        def regional(*args, **kwargs):
            real_regional(*args, **kwargs)
            clock[0] = self.START + at
            if refused:
                raise reconciler.DrainsChangedError("the drains changed")

        def trickle() -> None:
            if stop.wait(0.1) and not late:
                raise ConnectionResetError("the test is over")

        def urlopen(request, timeout):
            which = "token" if request.full_url == reconciler._METADATA_TOKEN_URL else "write"
            requests.append((which, threading.current_thread().name))
            body = json.dumps({"access_token": "synthetic"} if which == "token" else
                              {"generation": "8", "name": "lock"}).encode() + b" " * 200
            header = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\n\r\n"
            return MembershipRecordTests.answer(
                [header, *(body[i:i + 1] for i in range(len(body)))],
                trickle if which == slow else (lambda: None))

        # The mocks outlive the worker.
        with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(reconciler, "reconcile_confidential", side_effect=confidential), \
                mock.patch.object(reconciler, "reconcile_regional", side_effect=regional), \
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=urlopen), \
                worker_joined("lease-release"):
            started = time.monotonic()
            try:
                result = run_reconcile(pending=frozenset(), real_confidential=True, lease=True,
                                       real_release=True, job=job)
                took = time.monotonic() - started
            finally:
                # Past every deadline, as it is when the job would be over.
                clock[0] = self.START + reconciler.RECONCILE_JOB_SECONDS
                stop.set()
        return result, requests, took

    def test_the_release_ends_fifteen_seconds_before_the_jobs_timeout(self) -> None:
        for now, deadline in ((1100.0, 1165.0), (1163.0, 1165.0), (1164.0, 1166.0), (1170.0, 1172.0)):
            with self.subTest(now=now), mock.patch.object(reconciler.balancer, "_monotonic", return_value=now):
                # Too late for that, it still gets two seconds.
                self.assertEqual(reconciler.cleanup_deadline(self.START), deadline)

    def test_a_release_that_trickles_in_is_cut_at_its_deadline_after_the_fail_lines(self) -> None:
        # 0.4 s of real time is left when the release begins.
        for slow, asked in (("token", ["token"]), ("write", ["token", "write"])):
            with self.subTest(slow=slow), mock.patch.object(reconciler, "CLEANUP_MINIMUM_SECONDS", 0.1):
                result, requests, took = self.pass_released(at=164.6, slow=slow)
                self.assertIsInstance(result.code, reconciler.DeadlineExceeded, result.log)
                self.assertEqual(str(result.code), "the lease's release reached its deadline")
                self.assertEqual([which for which, _thread in requests], asked)
                self.assertLess(took, 10.0)
                # What had failed was said before the release was tried.
                self.assertEqual(len(self.ALERT.findall(result.log)), 1, result.log)
                self.assertIn("[FAIL] the derived names", result.log)
                self.assertNotIn("single-flight released", result.log)

    def test_a_release_abandoned_while_it_fetched_its_token_writes_nothing(self) -> None:
        # The token arrives once nobody waits for the release any more.
        with mock.patch.object(reconciler, "CLEANUP_MINIMUM_SECONDS", 0.1):
            result, requests, _took = self.pass_released(at=164.6, slow="token", late=True)
        self.assertIsInstance(result.code, reconciler.DeadlineExceeded, result.log)
        self.assertEqual(requests, [("token", "lease-release")])

    def test_a_prompt_release_is_made_and_follows_the_fail_lines(self) -> None:
        # Positive control, and a release that begins past its deadline (170 s
        # in) is still tried: a lease left held makes the next runs skip.
        for at in (150.0, 170.0):
            with self.subTest(at=at):
                result, requests, _took = self.pass_released(at=at)
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(requests, [("token", "lease-release"), ("write", "lease-release")])
                self.assertLess(result.log.index("[FAIL] the derived names"),
                                result.log.index("reconcile: single-flight released into cooldown"))

    def test_the_release_of_a_failed_pass_is_cut_at_the_same_deadline(self) -> None:
        with mock.patch.object(reconciler, "CLEANUP_MINIMUM_SECONDS", 0.1):
            result, _requests, took = self.pass_released(at=164.6, slow="write", refused=True)
        self.assertEqual(result.code, 1, result.log)
        self.assertLess(took, 10.0)
        self.assertIn("reconcile: failed to close failed lease: the lease's release reached its deadline",
                      result.log)
        self.assertLess(result.log.index("[FAIL] the derived names"), result.log.index("failed to close"))

    def test_outside_the_job_the_release_is_what_it_always_was(self) -> None:
        # A run with a lease and no job timeout: on the run's own thread. (Its
        # slow derived names leave the membership after them no time.)
        result, requests, _took = self.pass_released(at=164.6, job=False)
        self.assertEqual(result.code, reconciler.MEMBERSHIP_FAILED_STATUS, result.log)
        self.assertEqual(requests, [("token", "MainThread"), ("write", "MainThread")])
        self.assertIn("reconcile: single-flight released into cooldown", result.log)


class AttestationProbeTests(unittest.TestCase):
    def test_dns_membership_uses_one_fresh_nonce_sample(self) -> None:
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(
            reconciler.subprocess,
            "run",
            return_value=completed,
        ) as run:
            self.assertTrue(
                reconciler.attest("203.0.113.10", "sha256:" + "1" * 64)
            )

        command = run.call_args.args[0]
        samples_index = command.index("--samples")
        self.assertEqual(
            command[samples_index + 1],
            str(reconciler.ATTESTATION_SAMPLES),
        )
        self.assertEqual(reconciler.ATTESTATION_SAMPLES, 1)
        self.assertEqual(
            run.call_args.kwargs["timeout"],
            reconciler.ATTESTATION_TIMEOUT_SECONDS,
        )

    def test_attestation_timeout_fails_closed_for_only_that_instance(self) -> None:
        with mock.patch.object(
            reconciler.subprocess,
            "run",
            side_effect=reconciler.subprocess.TimeoutExpired("uv", 30),
        ):
            self.assertFalse(
                reconciler.attest("203.0.113.10", "sha256:" + "1" * 64)
            )


class PersistentDrainTests(unittest.TestCase):
    def setUp(self) -> None:
        # With the setting `off` a drain flag first asks whether a canonical
        # record still holds the balancer's address (balancer_engaged); in
        # these tests none does, so the drain is the record alone, as it
        # always was. tools/test_reconcile_balancer.py tests the rest.
        patch = mock.patch.object(reconciler, "records_holding_the_balancer", return_value=[])
        patch.start()
        self.addCleanup(patch.stop)

    def test_drain_payload_round_trips_deterministically(self) -> None:
        encoded = reconciler.encode_drain_rrdatas(
            {
                "us-east4": "operator",
                "europe-west4": "rollout:33807667585",
                "us-central1": "rollout:33807667585",
            }
        )

        self.assertEqual(
            encoded,
            [
                '"v2;europe-west4=rollout:33807667585;'
                'us-central1=rollout:33807667585;us-east4=operator"'
            ],
        )
        self.assertEqual(
            reconciler.parse_drain_rrdatas(encoded),
            {
                "us-east4": "operator",
                "europe-west4": "rollout:33807667585",
                "us-central1": "rollout:33807667585",
            },
        )

    def test_recorded_legacy_payload_is_read_as_operator_drains(self) -> None:
        fixture = (
            Path(__file__).with_name("testdata") / "drain-rrdatas-v1.txt"
        ).read_text(encoding="utf-8").strip()

        self.assertEqual(
            reconciler.parse_drain_rrdatas([fixture]),
            {"southamerica-east1": "operator", "us-east4": "operator"},
        )

    def test_recorded_mixed_operator_and_rollout_payload(self) -> None:
        fixture = (
            Path(__file__).with_name("testdata") / "drain-rrdatas-v2.txt"
        ).read_text(encoding="utf-8").strip()

        drains = reconciler.parse_drain_rrdatas([fixture])

        self.assertEqual(drains["europe-west4"], "operator")
        self.assertEqual(drains["us-central1"], "rollout:33807667585")
        self.assertEqual(drains["southamerica-east1"], "rollout:33800000001")
        self.assertEqual(drains["us-east4"], "operator")

    def test_empty_versioned_payload_means_no_drains(self) -> None:
        self.assertEqual(reconciler.parse_drain_rrdatas(['"v1"']), {})
        self.assertEqual(reconciler.parse_drain_rrdatas(['"v2"']), {})

    def test_malformed_drain_payload_fails_closed(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "unsupported payload"):
            reconciler.parse_drain_rrdatas(['"us-central1"'])
        with self.assertRaisesRegex(RuntimeError, "invalid region"):
            reconciler.parse_drain_rrdatas(['"v1;US_CENTRAL1"'])
        with self.assertRaisesRegex(RuntimeError, "invalid drain origin"):
            reconciler.parse_drain_rrdatas(['"v2;us-central1=human"'])
        with self.assertRaisesRegex(RuntimeError, "invalid drain entry"):
            reconciler.parse_drain_rrdatas(
                ['"v2;us-central1=operator;us-central1=rollout:33807667585"']
            )
        with self.assertRaisesRegex(RuntimeError, "exactly one TXT"):
            reconciler.parse_drain_rrdatas(['"v1;us-central1"', '"v1;us-east4"'])

    def test_set_drain_preserves_other_regions(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "persistent_drains",
                return_value={"europe-west4": "operator"},
            ),
            mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt,
        ):
            regions = reconciler.update_persistent_drain(
                "us-central1",
                enabled=True,
            )

        self.assertEqual(
            regions,
            {"europe-west4": "operator", "us-central1": "operator"},
        )
        set_dns_txt.assert_called_once_with(
            reconciler.DNS_ZONE,
            reconciler.DRAIN_RECORD,
            ['"v2;europe-west4=operator;us-central1=operator"'],
        )

    def test_rollout_set_does_not_overwrite_operator_origin(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "persistent_drains",
                return_value={"us-central1": "operator"},
            ),
            mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt,
        ):
            drains = reconciler.update_persistent_drain(
                "us-central1",
                enabled=True,
                origin="rollout:33807667585",
            )

        self.assertEqual(drains, {"us-central1": "operator"})
        set_dns_txt.assert_called_once_with(
            reconciler.DNS_ZONE,
            reconciler.DRAIN_RECORD,
            ['"v2;us-central1=operator"'],
        )

    def test_clear_drain_keeps_marker_with_empty_version(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "persistent_drains",
                return_value={"us-central1": "rollout:33807667585"},
            ),
            mock.patch.object(reconciler, "set_dns_txt") as set_dns_txt,
        ):
            regions = reconciler.update_persistent_drain(
                "us-central1",
                enabled=False,
            )

        self.assertEqual(regions, {})
        set_dns_txt.assert_called_once_with(
            reconciler.DNS_ZONE,
            reconciler.DRAIN_RECORD,
            ['"v2"'],
        )

    def test_list_prints_origins_and_regions_only_preserves_legacy_output(
        self,
    ) -> None:
        drains = {
            "us-central1": "rollout:33807667585",
            "europe-west4": "operator",
        }
        with (
            mock.patch.object(reconciler, "persistent_drains", return_value=drains),
            mock.patch.object(
                sys,
                "argv",
                [str(SCRIPT), "--list-drain-regions"],
            ),
            contextlib.redirect_stdout(io.StringIO()) as output,
            balancer_address_unread(),
        ):
            self.assertEqual(reconciler._main_unlocked(), 0)
        self.assertEqual(
            output.getvalue(),
            "europe-west4\toperator\nus-central1\trollout:33807667585\n",
        )

        with (
            mock.patch.object(reconciler, "persistent_drains", return_value=drains),
            mock.patch.object(
                sys,
                "argv",
                [str(SCRIPT), "--list-drain-regions", "--regions-only"],
            ),
            contextlib.redirect_stdout(io.StringIO()) as output,
            balancer_address_unread(),
        ):
            self.assertEqual(reconciler._main_unlocked(), 0)
        self.assertEqual(output.getvalue(), "europe-west4\nus-central1\n")

    def test_rollout_cli_records_the_github_run_id(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "update_persistent_drain",
                return_value={"us-central1": "rollout:33807667585"},
            ) as update,
            mock.patch.object(
                sys,
                "argv",
                [
                    str(SCRIPT),
                    "--set-drain-region",
                    "us-central1",
                    "--drain-origin",
                    "rollout",
                    "--github-run-id",
                    "33807667585",
                ],
            ),
            balancer_address_unread(),
        ):
            self.assertEqual(reconciler._main_unlocked(), 0)

        update.assert_called_once_with(
            "us-central1",
            enabled=True,
            origin="rollout:33807667585",
        )


class TrustDigestTests(unittest.TestCase):
    def test_reads_single_digest(self) -> None:
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"sha256:" + b"1" * 64
        with mock.patch.object(reconciler.urllib.request, "urlopen", return_value=response):
            self.assertEqual(reconciler.trust_digests(), ["sha256:" + "1" * 64])

    def test_reads_deduplicated_rollout_digest_set(self) -> None:
        old = "sha256:" + "1" * 64
        new = "sha256:" + "2" * 64
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = f"{old},{new},{old}\n".encode()
        with mock.patch.object(reconciler.urllib.request, "urlopen", return_value=response):
            self.assertEqual(reconciler.trust_digests(), [old, new])

    def test_rejects_malformed_rollout_digest_set(self) -> None:
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b"sha256:not-a-digest"
        with (
            mock.patch.object(reconciler.urllib.request, "urlopen", return_value=response),
            self.assertRaisesRegex(SystemExit, "trust digest set looks wrong"),
        ):
            reconciler.trust_digests()

    @staticmethod
    def _response(body: bytes) -> mock.MagicMock:
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = body
        return response

    def _http_error(
        self,
        code: int = 503,
        *header_pairs: tuple[str, str],
        with_body: bool = True,
    ) -> tuple[urllib.error.HTTPError, io.BytesIO | None]:
        headers = http.client.HTTPMessage()
        for name, value in header_pairs:
            headers[name] = value
        fp = io.BytesIO(b"unavailable") if with_body else None
        return http_error(self, reconciler.TRUST_DIGEST_URL, code, "error", headers, fp), fp

    def test_active_phase_stops_retry_before_sleep(self) -> None:
        err, fp = self._http_error()
        with (
            reconciler._calls_until(101.0, phase="trust lookup"),
            mock.patch.object(reconciler.balancer, "_monotonic", return_value=100.0),
            mock.patch.object(reconciler.time, "sleep") as sleep,
            mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=err) as request,
            self.assertRaisesRegex(reconciler.DeadlineExceeded, "trust lookup"),
        ):
            reconciler.trust_digests()
        assert fp is not None
        self.assertTrue(fp.closed)
        request.assert_called_once_with(reconciler.TRUST_DIGEST_URL, timeout=1.0)
        sleep.assert_not_called()

    def test_retries_503_with_backoff_bounds_and_cleanup(self) -> None:
        digest = "sha256:" + "3" * 64
        err1, fp1 = self._http_error(503)
        err2, fp2 = self._http_error(503)
        assert fp1 is not None and fp2 is not None
        ok = self._response(digest.encode())
        now = [100.0]
        calls: list[tuple[str, float]] = []
        sleeps: list[tuple[float, bool, bool]] = []
        outcomes = iter([(0.5, err1), (1.0, err2), (0.0, ok)])

        def fake_urlopen(url: str, timeout: float = 0) -> object:
            calls.append((url, timeout))
            elapsed, outcome = next(outcomes)
            now[0] += elapsed
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        def fake_sleep(seconds: float) -> None:
            sleeps.append((seconds, fp1.closed, fp2.closed))
            now[0] += seconds

        with (
            mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
            mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
            mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=fake_urlopen),
        ):
            self.assertEqual(reconciler.trust_digests(), [digest])

        self.assertEqual(
            calls,
            [
                (reconciler.TRUST_DIGEST_URL, 10),
                (reconciler.TRUST_DIGEST_URL, 8.5),
                (reconciler.TRUST_DIGEST_URL, 5.5),
            ],
        )
        self.assertEqual(sleeps, [(1, True, False), (2, True, True)])

    def test_stops_after_three_503_attempts(self) -> None:
        err1, fp1 = self._http_error(503)
        err2, fp2 = self._http_error(503)
        err3, fp3 = self._http_error(503)
        assert fp1 is not None and fp2 is not None and fp3 is not None
        now = [100.0]
        sleeps: list[float] = []

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            now[0] += seconds

        with (
            mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
            mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
            mock.patch.object(
                reconciler.urllib.request,
                "urlopen",
                side_effect=[err1, err2, err3],
            ) as mock_open,
            self.assertRaises(urllib.error.HTTPError) as ctx,
        ):
            reconciler.trust_digests()

        self.assertIs(ctx.exception, err3)
        self.assertEqual(mock_open.call_count, 3)
        self.assertEqual(sleeps, [1, 2])
        self.assertTrue(fp1.closed)
        self.assertTrue(fp2.closed)
        self.assertFalse(fp3.closed)

    def test_stops_on_budget_exhaustion_without_retry_or_sleep(self) -> None:
        with self.subTest("exhausted_before_first_sleep"):
            err1, fp1 = self._http_error(503)
            assert fp1 is not None
            now = [100.0]

            def fake_open(*_args: object, **_kwargs: object) -> object:
                now[0] += 9.0
                raise err1

            with (
                mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
                mock.patch.object(reconciler, "_sleep_bounded") as mock_sleep,
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=fake_open) as mock_open,
                self.assertRaises(urllib.error.HTTPError) as ctx,
            ):
                reconciler.trust_digests()

            self.assertIs(ctx.exception, err1)
            self.assertEqual(mock_open.call_count, 1)
            mock_sleep.assert_not_called()
            self.assertFalse(fp1.closed)

        with self.subTest("insufficient_budget_before_second_sleep"):
            err1, fp1 = self._http_error(503)
            err2, fp2 = self._http_error(503)
            assert fp1 is not None and fp2 is not None
            now = [100.0]
            sleeps: list[float] = []
            outcomes = iter([(0.0, err1), (7.5, err2)])

            def fake_open(*_args: object, **_kwargs: object) -> object:
                elapsed, err = next(outcomes)
                now[0] += elapsed
                raise err

            def fake_sleep(seconds: float) -> None:
                sleeps.append(seconds)
                now[0] += seconds

            with (
                mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
                mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=fake_open) as mock_open,
                self.assertRaises(urllib.error.HTTPError) as ctx,
            ):
                reconciler.trust_digests()

            self.assertIs(ctx.exception, err2)
            self.assertEqual(mock_open.call_count, 2)
            self.assertEqual(sleeps, [1])
            self.assertTrue(fp1.closed)
            self.assertFalse(fp2.closed)

        with self.subTest("exhausted_after_sleep"):
            err1, fp1 = self._http_error(503)
            assert fp1 is not None
            now = [100.0]
            sleeps: list[float] = []

            def fake_open(*_args: object, **_kwargs: object) -> object:
                now[0] += 8.5
                raise err1

            def fake_sleep(seconds: float) -> None:
                sleeps.append(seconds)
                now[0] += 1.5

            with (
                mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
                mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=fake_open) as mock_open,
                self.assertRaises(urllib.error.HTTPError) as ctx,
            ):
                reconciler.trust_digests()

            self.assertIs(ctx.exception, err1)
            self.assertEqual(mock_open.call_count, 1)
            self.assertEqual(sleeps, [1])
            self.assertTrue(fp1.closed)

    def test_refuses_non_503_and_other_open_errors(self) -> None:
        for code in (404, 429, 500, 502, 504):
            with self.subTest(http_code=code):
                err, fp = self._http_error(code)
                assert fp is not None
                with (
                    mock.patch.object(reconciler, "_sleep_bounded") as mock_sleep,
                    mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=err) as mock_open,
                    self.assertRaises(urllib.error.HTTPError) as ctx,
                ):
                    reconciler.trust_digests()
                self.assertIs(ctx.exception, err)
                self.assertEqual(mock_open.call_count, 1)
                mock_sleep.assert_not_called()
                self.assertFalse(fp.closed)

        for error in (
            urllib.error.URLError("dns failure"),
            TimeoutError("timed out"),
            OSError("connection reset"),
        ):
            with self.subTest(error=type(error).__name__):
                with (
                    mock.patch.object(reconciler, "_sleep_bounded") as mock_sleep,
                    mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=error) as mock_open,
                    self.assertRaises(type(error)) as ctx,
                ):
                    reconciler.trust_digests()
                self.assertIs(ctx.exception, error)
                self.assertEqual(mock_open.call_count, 1)
                mock_sleep.assert_not_called()

    def test_rejects_malformed_digest_after_503_retry(self) -> None:
        err, _ = self._http_error(503, with_body=False)
        bad_response = self._response(b"sha256:not-a-digest")
        now = [100.0]
        sleeps: list[float] = []

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            now[0] += seconds

        with (
            mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
            mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
            mock.patch.object(
                reconciler.urllib.request,
                "urlopen",
                side_effect=[err, bad_response],
            ) as mock_open,
            self.assertRaisesRegex(SystemExit, "trust digest set looks wrong"),
        ):
            reconciler.trust_digests()

        self.assertEqual(mock_open.call_count, 2)
        self.assertEqual(sleeps, [1])

    def test_retry_after_header_allowed_values(self) -> None:
        digest = "sha256:" + "4" * 64
        err1, fp1 = self._http_error(503, ("Retry-After", "0"))
        err2, fp2 = self._http_error(503, ("retry-after", " 2 "))
        assert fp1 is not None and fp2 is not None
        now = [100.0]
        sleeps: list[float] = []

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            now[0] += seconds

        with (
            mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
            mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
            mock.patch.object(
                reconciler.urllib.request,
                "urlopen",
                side_effect=[err1, err2, self._response(digest.encode())],
            ) as mock_open,
        ):
            self.assertEqual(reconciler.trust_digests(), [digest])

        self.assertEqual(mock_open.call_count, 3)
        self.assertEqual(sleeps, [1, 2])
        self.assertTrue(fp1.closed)
        self.assertTrue(fp2.closed)

        err3, fp3 = self._http_error(503, ("Retry-After", "1"))
        assert fp3 is not None
        sleeps.clear()
        with (
            mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
            mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
            mock.patch.object(
                reconciler.urllib.request,
                "urlopen",
                side_effect=[err3, self._response(digest.encode())],
            ) as mock_open,
        ):
            self.assertEqual(reconciler.trust_digests(), [digest])

        self.assertEqual(mock_open.call_count, 2)
        self.assertEqual(sleeps, [1])
        self.assertTrue(fp3.closed)

    def test_retry_after_header_rejected_values(self) -> None:
        cases = (
            ("larger_than_first_wait", [("Retry-After", "2")]),
            ("negative", [("Retry-After", "-1")]),
            ("plus_sign", [("Retry-After", "+1")]),
            ("float", [("Retry-After", "1.0")]),
            ("empty", [("Retry-After", "")]),
            ("comma_list", [("Retry-After", "1, 1")]),
            ("http_date", [("Retry-After", "Wed, 21 Oct 2015 07:28:00 GMT")]),
            ("repeated", [("Retry-After", "0"), ("Retry-After", "0")]),
        )
        for label, headers in cases:
            with self.subTest(case=label):
                err, fp = self._http_error(503, *headers)
                assert fp is not None
                with (
                    mock.patch.object(reconciler, "_sleep_bounded") as mock_sleep,
                    mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=err) as mock_open,
                    self.assertRaises(urllib.error.HTTPError) as ctx,
                ):
                    reconciler.trust_digests()
                self.assertIs(ctx.exception, err)
                self.assertEqual(mock_open.call_count, 1)
                mock_sleep.assert_not_called()
                self.assertFalse(fp.closed)

        with self.subTest(case="larger_than_second_wait"):
            err1, fp1 = self._http_error(503)
            err2, fp2 = self._http_error(503, ("Retry-After", "3"))
            assert fp1 is not None and fp2 is not None
            now = [100.0]
            sleeps: list[float] = []

            def fake_sleep(seconds: float) -> None:
                sleeps.append(seconds)
                now[0] += seconds

            with (
                mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
                mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
                mock.patch.object(
                    reconciler.urllib.request,
                    "urlopen",
                    side_effect=[err1, err2],
                ) as mock_open,
                self.assertRaises(urllib.error.HTTPError) as ctx,
            ):
                reconciler.trust_digests()

            self.assertIs(ctx.exception, err2)
            self.assertEqual(mock_open.call_count, 2)
            self.assertEqual(sleeps, [1])
            self.assertTrue(fp1.closed)
            self.assertFalse(fp2.closed)

    def test_body_errors_propagate_immediately_without_retry(self) -> None:
        http_503, _ = self._http_error(503)
        cases: tuple[tuple[str, object, type[BaseException]], ...] = (
            ("read_os_error", OSError("truncated"), OSError),
            ("read_503_not_retried", http_503, urllib.error.HTTPError),
            ("invalid_utf8", b"\xff", UnicodeDecodeError),
        )
        for label, behavior, expected_exc in cases:
            with self.subTest(case=label):
                response = mock.MagicMock()
                if isinstance(behavior, BaseException):
                    response.__enter__.return_value.read.side_effect = behavior
                else:
                    response.__enter__.return_value.read.return_value = behavior
                with (
                    mock.patch.object(reconciler, "_sleep_bounded") as mock_sleep,
                    mock.patch.object(reconciler.urllib.request, "urlopen", return_value=response) as mock_open,
                    self.assertRaises(expected_exc),
                ):
                    reconciler.trust_digests()
                self.assertEqual(mock_open.call_count, 1)
                mock_sleep.assert_not_called()
                response.__exit__.assert_called_once()

        with self.subTest(case="body_error_after_retry"):
            err1, fp1 = self._http_error(503)
            assert fp1 is not None
            response = mock.MagicMock()
            response.__enter__.return_value.read.side_effect = OSError("eof")
            now = [100.0]
            sleeps: list[float] = []

            def fake_sleep(seconds: float) -> None:
                sleeps.append(seconds)
                now[0] += seconds

            with (
                mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
                mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
                mock.patch.object(
                    reconciler.urllib.request,
                    "urlopen",
                    side_effect=[err1, response],
                ) as mock_open,
                self.assertRaises(OSError),
            ):
                reconciler.trust_digests()

            self.assertEqual(mock_open.call_count, 2)
            self.assertEqual(sleeps, [1])
            self.assertTrue(fp1.closed)
            response.__exit__.assert_called_once()

    def test_honors_outer_deadline_and_propagates_deadline_errors(self) -> None:
        digest = "sha256:" + "5" * 64

        with self.subTest("outer_deadline_tighter_than_local_budget"):
            err1, fp1 = self._http_error(503)
            assert fp1 is not None
            now = [100.0]
            outer_deadline = 104.0
            bounded_args: list[float] = []
            timeouts: list[float] = []
            outcomes = iter([(0.5, err1), (0.0, self._response(digest.encode()))])

            def fake_bounded(seconds: float) -> float:
                bounded_args.append(seconds)
                return min(seconds, outer_deadline - now[0])

            def fake_open(_url: str, timeout: float = 0) -> object:
                timeouts.append(timeout)
                elapsed, outcome = next(outcomes)
                now[0] += elapsed
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome

            def fake_sleep(seconds: float) -> None:
                now[0] += seconds

            with (
                mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
                mock.patch.object(reconciler, "_bounded", side_effect=fake_bounded),
                mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=fake_open),
            ):
                self.assertEqual(reconciler.trust_digests(), [digest])

            self.assertEqual(bounded_args, [10, 10])
            self.assertEqual(timeouts, [4.0, 2.5])
            self.assertTrue(fp1.closed)

        with self.subTest("local_budget_tighter_than_outer_deadline"):
            err1, _ = self._http_error(503)
            now = [100.0]
            outer_deadline = 115.0
            timeouts = []
            outcomes = iter([(3.0, err1), (0.0, self._response(digest.encode()))])

            def fake_bounded(seconds: float) -> float:
                return min(seconds, outer_deadline - now[0])

            def fake_open(_url: str, timeout: float = 0) -> object:
                timeouts.append(timeout)
                elapsed, outcome = next(outcomes)
                now[0] += elapsed
                if isinstance(outcome, BaseException):
                    raise outcome
                return outcome

            def fake_sleep(seconds: float) -> None:
                now[0] += seconds

            with (
                mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
                mock.patch.object(reconciler, "_bounded", side_effect=fake_bounded),
                mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=fake_open),
            ):
                self.assertEqual(reconciler.trust_digests(), [digest])

            self.assertEqual(timeouts, [10, 6.0])

        with self.subTest("bounded_deadline_error_propagates"):
            with (
                mock.patch.object(reconciler, "_bounded", side_effect=TimeoutError("outer deadline")),
                mock.patch.object(reconciler, "_sleep_bounded") as mock_sleep,
                mock.patch.object(reconciler.urllib.request, "urlopen") as mock_open,
                self.assertRaisesRegex(TimeoutError, "outer deadline"),
            ):
                reconciler.trust_digests()

            mock_open.assert_not_called()
            mock_sleep.assert_not_called()

        with self.subTest("sleep_deadline_error_propagates_after_cleanup"):
            err1, fp1 = self._http_error(503)
            assert fp1 is not None
            closed_before_sleep: list[bool] = []

            def failing_sleep(_seconds: float) -> None:
                closed_before_sleep.append(fp1.closed)
                raise TimeoutError("sleep deadline")

            with (
                mock.patch.object(reconciler.time, "monotonic", return_value=100.0),
                mock.patch.object(reconciler, "_sleep_bounded", side_effect=failing_sleep),
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=err1) as mock_open,
                self.assertRaisesRegex(TimeoutError, "sleep deadline"),
            ):
                reconciler.trust_digests()

            self.assertEqual(mock_open.call_count, 1)
            self.assertEqual(closed_before_sleep, [True])

        with self.subTest("retry_bounded_deadline_error_propagates"):
            err1, fp1 = self._http_error(503)
            assert fp1 is not None
            now = [100.0]

            def fake_sleep(seconds: float) -> None:
                now[0] += seconds

            with (
                mock.patch.object(reconciler.time, "monotonic", side_effect=lambda: now[0]),
                mock.patch.object(
                    reconciler,
                    "_bounded",
                    side_effect=[10, TimeoutError("retry deadline")],
                ),
                mock.patch.object(reconciler, "_sleep_bounded", side_effect=fake_sleep),
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=err1) as mock_open,
                self.assertRaisesRegex(TimeoutError, "retry deadline"),
            ):
                reconciler.trust_digests()

            self.assertEqual(mock_open.call_count, 1)
            self.assertTrue(fp1.closed)


class ReleaseDigestFallbackTests(unittest.TestCase):
    def test_recent_release_lookup_retries_transient_failure(self) -> None:
        digest = "sha256:" + "a" * 64
        failed = subprocess.CompletedProcess([], 1, stdout="", stderr="unavailable")
        succeeded = subprocess.CompletedProcess([], 0, stdout=digest + "\n", stderr="")
        with (
            mock.patch.object(
                reconciler.subprocess,
                "run",
                side_effect=[failed, succeeded],
            ) as run,
            mock.patch.object(reconciler.time, "sleep") as sleep,
        ):
            self.assertEqual(reconciler.recent_release_digests(), [digest])

        self.assertEqual(run.call_count, 2)
        command = run.call_args_list[0].args[0]
        self.assertEqual(command[1:5], ["artifacts", "docker", "images", "list"])
        self.assertIn("--include-tags", command)
        sleep.assert_called_once_with(0.5)

    def test_recent_release_lookup_doubles_its_wait_and_gives_up_after_three(self) -> None:
        failed = subprocess.CompletedProcess([], 1, stdout="", stderr="unavailable")
        with (
            mock.patch.object(reconciler.subprocess, "run", return_value=failed) as run,
            mock.patch.object(reconciler.time, "sleep") as sleep,
        ):
            self.assertEqual(reconciler.recent_release_digests(), [])

        self.assertEqual(run.call_count, 3)
        self.assertEqual(sleep.call_args_list, [mock.call(0.5), mock.call(1.0)])

    def test_stable_fleet_never_reads_artifact_registry(self) -> None:
        fleet = [
            {"name": "one", "zone": "us-central1-a", "region": "us-central1", "ip": "1"},
            {"name": "two", "zone": "us-east4-a", "region": "us-east4", "ip": "2"},
        ]
        trusted = ["sha256:" + "1" * 64]
        with (
            mock.patch.object(reconciler, "attest", return_value=True) as attest,
            mock.patch.object(reconciler, "recent_release_digests") as recent,
        ):
            results, allowed = reconciler.attest_fleet_with_release_fallback(fleet, trusted)

        self.assertTrue(all(ok for _instance, ok in results))
        self.assertEqual(allowed, trusted)
        self.assertEqual(attest.call_count, 2)
        recent.assert_not_called()

    def test_only_failed_instances_retry_with_recent_release_digest(self) -> None:
        fleet = [
            {"name": "old", "zone": "us-central1-a", "region": "us-central1", "ip": "1"},
            {"name": "new", "zone": "us-east4-a", "region": "us-east4", "ip": "2"},
        ]
        trusted = "sha256:" + "1" * 64
        recent = "sha256:" + "2" * 64

        def verify(ip: str, digests: str, _api_host: str = reconciler.API_HOST) -> bool:
            if ip == "1":
                return True
            return recent in digests

        with (
            mock.patch.object(reconciler, "attest", side_effect=verify) as attest,
            mock.patch.object(
                reconciler,
                "recent_release_digests",
                return_value=[recent],
            ) as lookup,
        ):
            results, allowed = reconciler.attest_fleet_with_release_fallback(fleet, [trusted])

        self.assertTrue(all(ok for _instance, ok in results))
        self.assertEqual(allowed, [trusted, recent])
        self.assertEqual(attest.call_count, 3)
        self.assertEqual(attest.call_args_list[-1].args[:2], ("2", f"{trusted},{recent}"))
        lookup.assert_called_once_with()


class CanonicalMirrorTests(unittest.TestCase):
    def test_defaults_are_symmetric_for_both_public_api_names(self) -> None:
        self.assertEqual(
            reconciler.default_canonical_mirrors("api.trustedrouter.com"),
            "quillrouter-com:api.quillrouter.com.",
        )
        self.assertEqual(
            reconciler.default_canonical_mirrors("api.quillrouter.com"),
            "trustedrouter-com:api.trustedrouter.com.",
        )
        self.assertEqual(
            reconciler.default_canonical_mirrors("api-us-east4.quillrouter.com"),
            "",
        )

    def test_parses_canonical_mirrors(self) -> None:
        self.assertEqual(
            reconciler.parse_canonical_mirrors(
                "quillrouter-com:api.quillrouter.com,backup-zone:api.backup.test."
            ),
            [
                ("quillrouter-com", "api.quillrouter.com."),
                ("backup-zone", "api.backup.test."),
            ],
        )

    def test_rejects_malformed_canonical_mirror(self) -> None:
        with self.assertRaisesRegex(ValueError, "zone:record"):
            reconciler.parse_canonical_mirrors("api.quillrouter.com")

    def test_apply_reconciles_mirror_to_exact_canonical_set(self) -> None:
        healthy = ["203.0.113.10", "203.0.113.11"]
        with (
            mock.patch.object(
                reconciler,
                "current_dns_ips",
                return_value=["198.51.100.7"],
            ),
            mock.patch.object(reconciler, "set_dns_ips") as set_dns_ips,
        ):
            reconciler.reconcile_dns_record(
                "quillrouter-com",
                "api.quillrouter.com.",
                healthy,
                apply=True,
                label="compatibility mirror",
            )

        set_dns_ips.assert_called_once_with(
            "quillrouter-com",
            "api.quillrouter.com.",
            healthy,
        )

    def test_dry_run_never_mutates_mirror(self) -> None:
        with (
            mock.patch.object(
                reconciler,
                "current_dns_ips",
                return_value=["198.51.100.7"],
            ),
            mock.patch.object(reconciler, "set_dns_ips") as set_dns_ips,
        ):
            reconciler.reconcile_dns_record(
                "quillrouter-com",
                "api.quillrouter.com.",
                ["203.0.113.10"],
                apply=False,
                label="compatibility mirror",
            )

        set_dns_ips.assert_not_called()


class RegionalDnsPromotionTests(unittest.TestCase):
    def test_cname_to_a_uses_one_cloud_dns_transaction(self) -> None:
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        cname = {
            "name": "api-us-east4.quillrouter.com.",
            "type": "CNAME",
            "ttl": 300,
            "rrdatas": ["api.quillrouter.com."],
        }

        with mock.patch.object(
            reconciler.subprocess,
            "run",
            return_value=completed,
        ) as run:
            reconciler.replace_cname_with_ips(
                "quillrouter-com",
                "api-us-east4.quillrouter.com.",
                cname,
                ["203.0.113.10", "203.0.113.11"],
            )

        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(
            [command[4] for command in commands],
            ["start", "remove", "add", "execute"],
        )
        self.assertIn("CNAME", commands[1])
        self.assertIn("api.quillrouter.com.", commands[1])
        self.assertIn("A", commands[2])
        self.assertIn("203.0.113.10", commands[2])
        self.assertIn("203.0.113.11", commands[2])
        transaction_files = {
            command[command.index("--transaction-file") + 1]
            for command in commands
        }
        self.assertEqual(len(transaction_files), 1)

    def test_set_dns_ips_promotes_existing_cname_without_separate_delete(self) -> None:
        cname = {
            "type": "CNAME",
            "ttl": 300,
            "rrdatas": ["api.quillrouter.com."],
        }
        with (
            mock.patch.object(
                reconciler,
                "current_dns_record",
                return_value=cname,
            ),
            mock.patch.object(reconciler, "replace_cname_with_ips") as replace,
            mock.patch.object(reconciler, "current_dns_ips") as current_ips,
        ):
            reconciler.set_dns_ips(
                "quillrouter-com",
                "api-us-east4.quillrouter.com.",
                ["203.0.113.10"],
            )

        replace.assert_called_once()
        current_ips.assert_not_called()

    def test_rollout_drain_holds_cold_cname_before_direct_canary(self) -> None:
        cname = {
            "type": "CNAME",
            "ttl": 300,
            "rrdatas": ["api.quillrouter.com."],
        }
        with (
            mock.patch.object(
                reconciler,
                "current_dns_record",
                return_value=cname,
            ),
            mock.patch.object(reconciler, "current_dns_ips") as current_ips,
            mock.patch.object(reconciler, "set_dns_ips") as set_ips,
        ):
            reconciler.reconcile_regional(
                {"us-east4": ["203.0.113.10"]},
                True,
                drained_regions={"us-east4"},
            )

        current_ips.assert_not_called()
        set_ips.assert_not_called()

    def test_direct_canary_override_allows_drained_cname_promotion(self) -> None:
        cname = {
            "type": "CNAME",
            "ttl": 300,
            "rrdatas": ["api.quillrouter.com."],
        }
        with (
            mock.patch.object(
                reconciler,
                "ALLOW_DRAINED_REGIONAL_PROMOTION_REGIONS",
                {"us-east4"},
            ),
            mock.patch.object(
                reconciler,
                "current_dns_record",
                return_value=cname,
            ),
            mock.patch.object(reconciler, "current_dns_ips", return_value=[]),
            mock.patch.object(reconciler, "set_dns_ips") as set_ips,
        ):
            reconciler.reconcile_regional(
                {"us-east4": ["203.0.113.10"]},
                True,
                drained_regions={"us-east4"},
            )

        set_ips.assert_called_once_with(
            reconciler.REGIONAL_ZONE,
            "api-us-east4.quillrouter.com.",
            ["203.0.113.10"],
        )

    def test_retired_region_is_never_reconciled(self) -> None:
        with (
            mock.patch.object(reconciler, "current_dns_record") as current_record,
            mock.patch.object(reconciler, "current_dns_ips") as current_ips,
            mock.patch.object(reconciler, "set_dns_ips") as set_ips,
        ):
            reconciler.reconcile_regional(
                {"southamerica-east1": ["35.247.235.153", "34.95.210.115"]},
                True,
            )

        current_record.assert_not_called()
        current_ips.assert_not_called()
        set_ips.assert_not_called()


class GeoCanonicalTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(reconciler, "GEO_HEALTH_CHECK", HEALTH_URL)
        patch.start()
        self.addCleanup(patch.stop)

    CANONICAL = "api.trustedrouter.com."
    MIRROR = "api.quillrouter.com."

    @staticmethod
    def flat(name, ips=None):
        return {"name": name, "type": "A", "ttl": 60,
                "rrdatas": [CENTRAL, EAST] if ips is None else ips}

    @staticmethod
    def geo_record(name, items=None):
        return {"name": name, "type": "A", "ttl": 60, "routingPolicy": {"healthCheck": HEALTH_URL, "geo": {
            "enableFencing": False,
            "items": items if items is not None else [
                {"location": "us-central1", "healthCheckedTargets": {"externalEndpoints": [CENTRAL]}},
                {"location": "us-east4", "healthCheckedTargets": {"externalEndpoints": [EAST]}},
            ],
        }}}

    def test_geo_shape_and_both_mirrors(self):
        result = run_reconcile(pending=PENDING, geo=True)
        self.assertEqual(result.code, 0)
        self.assertEqual(result.changes, [
            ("trustedrouter-com", {"additions": [self.geo_record(self.CANONICAL)], "deletions": []}),
            ("quillrouter-com", {"additions": [self.geo_record(self.MIRROR)], "deletions": []}),
        ])
        # The same region gets one item, with sorted/deduplicated healthy IPs.
        record = reconciler.canonical_geo_record(self.CANONICAL, [
            {"region": "us-central1", "ip": EAST},
            {"region": "us-central1", "ip": CENTRAL},
            {"region": "us-central1", "ip": CENTRAL},
        ])
        self.assertEqual(record["routingPolicy"]["geo"]["items"], [
            {"location": "us-central1", "healthCheckedTargets": {"externalEndpoints": [CENTRAL, EAST]}},
        ])

    def test_dead_region_is_omitted_and_regional_records_stay_flat(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        result = run_reconcile(pending=frozenset(), serving=SERVING | PENDING,
                               geo=True, unhealthy=(EAST,), initial_dns=old)
        expected = self.geo_record(self.CANONICAL, [
            {"location": "us-central1", "healthCheckedTargets": {"externalEndpoints": [CENTRAL]}},
            {"location": "us-west1", "healthCheckedTargets": {"externalEndpoints": [WEST]}},
        ])
        self.assertEqual(result.dns[self.CANONICAL], expected)
        self.assertEqual(result.changes[0][1]["deletions"], [old[self.CANONICAL]])
        self.assertEqual(result.writes[WEST_RECORD], [WEST])
        self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])
        self.assertNotIn("api-us-east4.quillrouter.com.", result.writes)
        self.assertTrue(all(command[3] == "create" and "--rrdatas" in command
                            for command in result.commands))
        self.assertEqual({change["additions"][0]["name"] for _, change in result.changes},
                         {self.CANONICAL, self.MIRROR})

    def test_empty_policy_refused_even_with_zero_minimum(self):
        old = self.geo_record(self.CANONICAL)
        result = run_reconcile(pending=PENDING, geo=True, minimum=0,
                               unhealthy=(CENTRAL, EAST, WEST), initial_dns={self.CANONICAL: old})
        self.assertIn("refusing to shrink DNS", str(result.code))
        self.assertEqual(result.changes, [])
        self.assertEqual(result.dns[self.CANONICAL], old)
        with self.assertRaisesRegex(ValueError, "empty GEO"):
            reconciler.canonical_geo_record(self.CANONICAL, [])
        with self.assertRaisesRegex(ValueError, "empty canonical"):
            reconciler.replace_dns_record("zone", self.geo_record(self.CANONICAL, []))

    def test_one_survivor_removes_dead_region_below_minimum(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        for failed, location, survivor in ((EAST, "us-central1", CENTRAL),
                                           (CENTRAL, "us-east4", EAST)):
            with self.subTest(failed=failed):
                result = run_reconcile(pending=PENDING, geo=True, unhealthy=(failed,), initial_dns=old)
                self.assertEqual(result.code, 0)
                self.assertEqual(len(result.changes), 2)
                for name in old:
                    self.assertEqual(result.dns[name], self.geo_record(name, [
                        {"location": location, "healthCheckedTargets": {"externalEndpoints": [survivor]}}]))
                again = run_reconcile(pending=PENDING, geo=True, unhealthy=(failed,), initial_dns=result.dns)
                self.assertEqual(again.code, 0)
                self.assertEqual(again.changes, [])

    def test_off_reads_each_unchanged_canonical_once_and_needs_no_check(self):
        old = {name: self.flat(name) for name in (self.CANONICAL, self.MIRROR)}
        result = run_reconcile(pending=PENDING, initial_dns=old, health_url="", health_check=None)
        self.assertEqual(result.code, 0)
        self.assertEqual(result.changes, [])
        for name in old:
            self.assertEqual(result.a_reads[name], 1)
        # Below the floor `off` checks each record against the balancer's
        # address (canonical_below_the_floor); these hold only instances.
        with mock.patch.object(reconciler.balancer, "address", return_value=BALANCER_ELSEWHERE):
            result = run_reconcile(pending=PENDING, unhealthy=(EAST,), initial_dns=old)
        self.assertIn("MIN_HEALTHY=2", str(result.code))
        self.assertEqual(result.changes, [])

    def test_health_check_validation_refuses_missing_or_misconfigured_before_geo_write(self):
        bad = [None, {}, dict(HEALTH_CHECK, type="HTTPS"), dict(HEALTH_CHECK, region="us-east1"),
               dict(HEALTH_CHECK, selfLink=HEALTH_URL.replace("global", "regions/us-east1")),
               dict(HEALTH_CHECK, sourceRegions=["us-east1"]),
               dict(HEALTH_CHECK, sourceRegions=["us-east1"] * 3),
               dict(HEALTH_CHECK, checkIntervalSec=5), dict(HEALTH_CHECK, timeoutSec=60),
               dict(HEALTH_CHECK, healthyThreshold=10), dict(HEALTH_CHECK, unhealthyThreshold=10),
               dict(HEALTH_CHECK, kind="compute#httpHealthCheck"),
               dict(HEALTH_CHECK, httpHealthCheck={"port": 443})]
        bad += [dict(HEALTH_CHECK, tcpHealthCheck=dict(port=443, **extra)) for extra in (
            {"portName": "https"}, {"portSpecification": "USE_SERVING_PORT"},
            {"proxyHeader": "PROXY_V1"}, {"request": "hello"}, {"response": "hello"})]
        bad.append(dict(HEALTH_CHECK, tcpHealthCheck={"port": 80}))
        for check in bad:
            with self.subTest(check=check):
                result = run_reconcile(pending=PENDING, geo=True, health_check=check)
                self.assertEqual(result.code, 1)
                self.assertEqual(result.changes, [])
                self.assertNotIn(self.CANONICAL, result.writes)
                self.assertNotIn(self.MIRROR, result.writes)
                self.assertIn("ERROR: GEO health check invalid:", result.log)
        for url in ("", "https://example.com/check", HEALTH_URL.replace("global", "regions/us-east1"),
                    HEALTH_URL.replace(reconciler.PROJECT, "different-project")):
            with self.subTest(url=url), mock.patch.object(reconciler, "gcloud_json") as read:
                with self.assertRaises(ValueError):
                    dns_geo_health.verify_health_check(url, reconciler.PROJECT, read)
                read.assert_not_called()
        with mock.patch.object(reconciler, "verify_health_check", side_effect=RuntimeError("read denied")):
            result = run_reconcile(pending=PENDING, geo=True)
            self.assertEqual(result.code, 1)
            self.assertEqual(result.changes, [])
            self.assertIn("read denied", result.log)

    def test_invalid_attached_check_removes_dead_east_and_keeps_reconciling_flat(self):
        initial = run_reconcile(pending=PENDING, geo=True)
        self.assertEqual(initial.code, 0)
        for name in (self.CANONICAL, self.MIRROR):
            self.assertEqual(initial.dns[name], self.geo_record(name))
        bad = dict(HEALTH_CHECK, tcpHealthCheck={"port": 80})
        previous = initial.dns
        # Default MIN_HEALTHY=2: invalidate the attached check, then lose east
        # before the next pass. Only central attests. Later lose
        # central instead: degraded flat records must keep following attestation.
        for unhealthy, ips in (((EAST, WEST), [CENTRAL]),
                               ((CENTRAL, WEST), [EAST])):
            result = run_reconcile(pending=PENDING, geo=True,
                                   health_check=bad, unhealthy=unhealthy, initial_dns=previous)
            self.assertEqual(result.code, 1)
            self.assertIn("ERROR: GEO health check invalid:", result.log)
            self.assertIn("TCP connect-only on fixed port 443", result.log)
            self.assertEqual(result.changes, [
                (zone, {"deletions": [previous[name]], "additions": [self.flat(name, ips)]})
                for zone, name in (("trustedrouter-com", self.CANONICAL),
                                   ("quillrouter-com", self.MIRROR))])
            for name in (self.CANONICAL, self.MIRROR):
                self.assertEqual(result.dns[name], self.flat(name, ips))
                self.assertFalse(any(name in command for command in result.commands))
            previous = result.dns
        again = run_reconcile(pending=PENDING, geo=True, health_check=bad,
                              unhealthy=(CENTRAL, WEST), initial_dns=previous)
        self.assertEqual(again.code, 1)
        self.assertEqual(again.changes, [])
        self.assertIn("ERROR: GEO health check invalid:", again.log)

    def assert_degraded_east_filtered(self, **filters):
        initial = run_reconcile(pending=PENDING, geo=True)
        self.assertEqual(initial.code, 0)
        for name in (self.CANONICAL, self.MIRROR):
            self.assertEqual(initial.dns[name], self.geo_record(name))
        options = dict(pending=PENDING, geo=True,
                       health_check=dict(HEALTH_CHECK, tcpHealthCheck={"port": 80}))
        options.update(filters)
        # East still attests: only the named filter can remove it. The default
        # floor must not freeze the old GEO or later degraded flat membership.
        result = run_reconcile(**options, initial_dns=initial.dns)
        self.assertEqual(result.code, 1)
        self.assertIn("ERROR: GEO health check invalid:", result.log)
        self.assertEqual(result.changes, [
            (zone, {"deletions": [initial.dns[name]],
                    "additions": [self.flat(name, [CENTRAL])]})
            for zone, name in (("trustedrouter-com", self.CANONICAL),
                               ("quillrouter-com", self.MIRROR))])
        for name in (self.CANONICAL, self.MIRROR):
            self.assertEqual(result.dns[name], self.flat(name, [CENTRAL]))
        again = run_reconcile(**options, initial_dns=result.dns)
        self.assertEqual(again.code, 1)
        self.assertEqual(again.changes, [])
        self.assertEqual(again.dns, result.dns)

    def test_invalid_attached_check_removes_drained_east_below_minimum(self):
        self.assert_degraded_east_filtered(drains={"us-east4": "operator"})

    def test_invalid_attached_check_removes_excluded_east_below_minimum(self):
        self.assert_degraded_east_filtered(env_excluded=frozenset({"us-east4"}))

    def test_invalid_attached_check_removes_pending_east_below_minimum(self):
        self.assert_degraded_east_filtered(pending=PENDING | {"us-east4"})

    def test_fixed_health_check_resumes_geo_from_degraded_flat(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        degraded = run_reconcile(pending=PENDING, geo=True, minimum=1, initial_dns=old,
                                 unhealthy=(EAST,), health_check=None)
        self.assertEqual(degraded.code, 1)
        for name in old:
            self.assertEqual(degraded.dns[name], self.flat(name, [CENTRAL]))
        fixed = run_reconcile(pending=PENDING, geo=True, minimum=1,
                              unhealthy=(EAST,), initial_dns=degraded.dns)
        self.assertEqual(fixed.code, 0)
        self.assertNotIn("ERROR", fixed.log)
        self.assertEqual(len(fixed.changes), 2)
        for _, change in fixed.changes:
            name = change["additions"][0]["name"]
            self.assertEqual(change, {"deletions": [self.flat(name, [CENTRAL])],
                                      "additions": [self.geo_record(name, [
                {"location": "us-central1", "healthCheckedTargets": {"externalEndpoints": [CENTRAL]}}])]})

    def test_deleted_or_misconfigured_attached_check_degrades_both_names(self):
        for check, reason in (
            (None, "missing"), (RuntimeError("health check not found (404)"), "not found (404)"),
            (subprocess.TimeoutExpired("health-check describe", 30), "timed out"),
            (dict(HEALTH_CHECK, type="HTTPS"), "reviewed global TCP configuration"),
            (dict(HEALTH_CHECK, sourceRegions=["us-east1"]), "three reviewed source regions"),
        ):
            with self.subTest(check=check):
                old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
                for record in old.values():
                    record["ttl"] = 300
                result = run_reconcile(pending=PENDING, geo=True, minimum=1,
                                       initial_dns=old, unhealthy=(EAST,), health_check=check)
                self.assertEqual(result.code, 1)
                self.assertIn(reason, result.log)
                self.assertEqual(result.changes, [
                    (zone, {"deletions": [old[name]], "additions": [self.flat(name, [CENTRAL])]})
                    for zone, name in (("trustedrouter-com", self.CANONICAL),
                                       ("quillrouter-com", self.MIRROR))])

    def test_degraded_flat_uses_flat_filters_and_refuses_zero(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        for filters in ({"pending": PENDING},
                        {"pending": frozenset(), "serving": SERVING | PENDING, "env_excluded": PENDING},
                        {"pending": frozenset(), "serving": SERVING | PENDING,
                         "drains": {"us-west1": "operator"}}):
            with self.subTest(filters=filters):
                flat = run_reconcile(**filters)
                degraded = run_reconcile(**filters, geo=True, initial_dns=old, health_check=None)
                self.assertEqual(degraded.code, 1)
                self.assertEqual(len(degraded.changes), 2)
                for name in old:
                    self.assertEqual(flat.writes[name], [CENTRAL, EAST])
                    self.assertEqual(degraded.dns[name], self.flat(name, flat.writes[name]))
        unhealthy = (CENTRAL, EAST, WEST)
        for minimum in (2, 0):
            with self.subTest(minimum=minimum):
                flat = run_reconcile(pending=PENDING, minimum=minimum, unhealthy=unhealthy)
                degraded = run_reconcile(pending=PENDING, geo=True, minimum=minimum,
                                         unhealthy=unhealthy, initial_dns=old, health_check=None)
                self.assertEqual(degraded.code, flat.code)
                self.assertIn("refusing to shrink DNS", str(degraded.code))
                self.assertEqual(degraded.changes, [])
                for name in old:
                    self.assertEqual(degraded.dns[name], old[name])

    def test_degraded_flat_honors_dry_run_and_concurrent_drains(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        preview = run_reconcile(pending=PENDING, geo=True, initial_dns=old,
                                health_check=None, apply=False)
        self.assertEqual(preview.code, 1)
        self.assertEqual(preview.changes, [])
        self.assertEqual(preview.commands, [])
        self.assertIn("DRY-RUN canonical", preview.log)
        result = run_reconcile(pending=PENDING, geo=True, initial_dns=old, health_check=None,
                               lease=True, drain_during_dns_read=(self.CANONICAL, {"us-east4": "operator"}, 2))
        self.assertEqual(result.changes, [])
        self.assertEqual(result.code, 1)
        self.assertEqual(result.finished, [("execution-one", False)])

    def test_invalid_check_does_not_block_existing_when_other_name_is_absent(self):
        # Either ordering: an absent primary must not prevent mirror recovery.
        for name in (self.CANONICAL, self.MIRROR):
            with self.subTest(name=name):
                result = run_reconcile(pending=PENDING, geo=True, minimum=1, health_check=None,
                                       unhealthy=(EAST,), initial_dns={name: self.geo_record(name)})
                self.assertEqual(result.code, 1)
                self.assertEqual(len(result.changes), 1)
                # The membership records beside them are MembershipRecordTests'.
                canonical = {key: value for key, value in result.dns.items()
                             if not key.startswith("_gateway-vms.")}
                self.assertEqual(canonical, {name: self.flat(name, [CENTRAL])})
                self.assertIn("REFUSED new canonical", result.log)

    def test_off_with_invalid_check_keeps_byte_identical_logs_and_commands(self):
        baseline = run_reconcile(pending=frozenset(), membership=False)
        for check in (None, dict(HEALTH_CHECK, tcpHealthCheck={"port": 80})):
            with self.subTest(check=check), mock.patch.object(
                    reconciler, "verify_health_check", side_effect=AssertionError("OFF read health check")):
                result = run_reconcile(pending=frozenset(), geo=False, health_check=check, membership=False)
                self.assertEqual(result.code, 0)
                self.assertEqual(result.log.encode(), WITHOUT_PENDING_LOG.encode())
                self.assertEqual(json.dumps(result.commands).encode(), json.dumps(baseline.commands).encode())
                self.assertEqual(result.writes, baseline.writes)
                self.assertEqual(result.changes, [])

    def test_off_floor_keeps_byte_identical_failure_and_logs(self):
        # Snapshot from 839b558 with the default floor and only central eligible.
        expected_log = """\
reconcile: ignoring retired in non-inventory region southamerica-east1
reconcile: 3 running enclave instances; accepting digest(s) sha256:release…
  [ok ] us-central1    203.0.113.1     central
  [FAIL] us-east4       203.0.113.2     east
  [ok ] us-west1       203.0.113.3     west
reconcile: 1 healthy across 2 regions ['us-central1', 'us-west1']
reconcile: pending regions get regional DNS only, never canonical: us-west1
reconcile: excluding from canonical us-west1
"""
        old = {name: self.flat(name) for name in (self.CANONICAL, self.MIRROR)}
        # Below the floor `off` checks each record against the balancer's
        # address (canonical_below_the_floor), a read of its own; these hold
        # only instances, so nothing else differs.
        for check in (HEALTH_CHECK, None, dict(HEALTH_CHECK, tcpHealthCheck={"port": 80})):
            with self.subTest(check=check), mock.patch.object(
                    reconciler, "verify_health_check", side_effect=AssertionError("OFF read health check")), \
                    mock.patch.object(reconciler.balancer, "address", return_value=BALANCER_ELSEWHERE):
                result = run_reconcile(pending=PENDING, unhealthy=(EAST,),
                                       initial_dns=old, health_check=check)
                self.assertEqual(str(result.code).encode(), (
                    "[FAIL] only 1 healthy (< MIN_HEALTHY=2); refusing to shrink DNS — "
                    "leaving last-good record in place").encode())
                self.assertEqual(result.log.encode(), expected_log.encode())
                self.assertEqual(json.dumps(result.commands).encode(), b"[]")
                self.assertEqual(result.changes, [])
                self.assertEqual(result.writes, {})
                self.assertEqual(result.dns, old)

    def test_geo_zone_constraints_are_checked_for_both_names(self):
        for config in ({}, {"visibility": "private", "dnssecConfig": {"state": "off"}},
                       {"visibility": "public"}):
            with self.subTest(config=config), self.assertRaises(ValueError):
                run_reconcile(pending=PENDING, geo=True, zone_config=config)
        fleet = [{"region": "us-central1", "ip": CENTRAL}, {"region": "us-central1", "ip": EAST}]
        public = {"visibility": "public", "dnssecConfig": {"state": "off"}}
        signed = {"visibility": "public", "dnssecConfig": {"state": "on"}}
        with (mock.patch.object(reconciler, "DNS_ZONE", "first"),
              mock.patch.object(reconciler, "CANONICAL_MIRRORS", [("second", self.MIRROR)]),
              mock.patch.object(reconciler, "gcloud_json", side_effect=[public, signed]) as read):
            with self.assertRaisesRegex(ValueError, "at most one"):
                reconciler.verify_geo_zones(fleet)
            self.assertEqual(read.call_count, 2)
        result = run_reconcile(pending=PENDING, geo=True, zone_config=signed)
        self.assertEqual(result.code, 0)
        self.assertEqual(len(result.changes), 2)

    def test_operator_creation_is_explicit_and_verified(self):
        for create in (False, True):
            argv = ["dns_geo_health.py", "--project", reconciler.PROJECT]
            if create:
                argv.append("--create")
            response = SimpleNamespace(stdout=json.dumps(HEALTH_CHECK))
            with (mock.patch.object(sys, "argv", argv),
                  mock.patch.object(subprocess, "run", return_value=response) as run,
                  contextlib.redirect_stdout(io.StringIO()) as output):
                dns_geo_health.main()
            self.assertEqual(output.getvalue().strip(), HEALTH_URL)
            self.assertEqual(run.call_count, 2 if create else 1)
            self.assertEqual(run.call_args.args[0][1:5],
                             ["compute", "health-checks", "describe", "canonical-dns-tcp"])
            if create:
                command = run.call_args_list[0].args[0]
                for flag in ("--global", "--port=443", "--check-interval=30s", "--timeout=5s",
                             "--source-regions=us-east1,europe-west1,asia-east1"):
                    self.assertIn(flag, command)

    def test_flat_to_geo_is_one_change_even_when_membership_matches(self):
        old = {name: self.flat(name) for name in (self.CANONICAL, self.MIRROR)}
        result = run_reconcile(pending=PENDING, geo=True, initial_dns=old)
        self.assertEqual(len(result.changes), 2)
        for _, change in result.changes:
            name = change["additions"][0]["name"]
            self.assertEqual(change, {"deletions": [old[name]],
                                      "additions": [self.geo_record(name)]})
        self.assertFalse(any(command[3] == "delete" for command in result.commands))

    def test_geo_to_flat_is_one_change_even_when_membership_matches(self):
        old = {name: self.geo_record(name) for name in (self.CANONICAL, self.MIRROR)}
        result = run_reconcile(pending=PENDING, geo=False, initial_dns=old)
        self.assertEqual(len(result.changes), 2)
        for _, change in result.changes:
            name = change["additions"][0]["name"]
            self.assertEqual(change, {"deletions": [old[name]], "additions": [self.flat(name)]})
            self.assertEqual(result.dns[name], self.flat(name))
        self.assertFalse(any(command[3] == "delete" for command in result.commands))

    def test_geo_drains_pending_and_exclusions_apply_before_grouping(self):
        for kwargs in ({"pending": PENDING},
                       {"pending": frozenset(), "env_excluded": PENDING},
                       {"pending": frozenset(), "drains": {"us-west1": "operator"}}):
            with self.subTest(kwargs=kwargs):
                serving = SERVING if kwargs["pending"] else SERVING | PENDING
                result = run_reconcile(geo=True, serving=serving, **kwargs)
                self.assertEqual(result.dns[self.CANONICAL], self.geo_record(self.CANONICAL))
                self.assertEqual(result.dns[self.MIRROR], self.geo_record(self.MIRROR))
                self.assertEqual(result.writes[WEST_RECORD], [WEST])
                self.assertNotIn(WEST, result.confidential)

    def test_default_off_keeps_original_flat_output(self):
        # Import with no setting so this tests the actual environment default.
        with mock.patch.dict(os.environ, {}, clear=True):
            spec = importlib.util.spec_from_file_location("geo_default", SCRIPT)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        self.assertFalse(module.CANONICAL_GEO)
        result = run_reconcile(pending=frozenset(), geo=module.CANONICAL_GEO, membership=False)
        self.assertEqual(result.log, WITHOUT_PENDING_LOG)
        self.assertEqual(result.changes, [])

    def test_geo_idempotence_ttl_and_location_membership_are_compared(self):
        old = self.geo_record(self.CANONICAL)
        old["kind"] = "dns#resourceRecordSet"
        old["rrdatas"] = []
        old["routingPolicy"]["geo"].pop("enableFencing")
        old["routingPolicy"]["geo"]["items"].reverse()
        with (mock.patch.object(reconciler, "CANONICAL_GEO", True),
              mock.patch.object(reconciler, "current_dns_record", return_value=old),
              mock.patch.object(reconciler, "replace_dns_record") as replace):
            fleet = [{"region": "us-central1", "ip": CENTRAL}, {"region": "us-east4", "ip": EAST}]
            reconciler.reconcile_canonical_record("zone", self.CANONICAL, [CENTRAL, EAST],
                                                  fleet, apply=True, label="canonical")
            replace.assert_not_called()
            # Same flat IP union but assigned to different locations must update.
            fleet[0]["region"], fleet[1]["region"] = "us-east4", "us-central1"
            reconciler.reconcile_canonical_record("zone", self.CANONICAL, [CENTRAL, EAST],
                                                  fleet, apply=True, label="canonical")
            self.assertEqual(replace.call_count, 1)
            fleet = [{"region": "us-central1", "ip": CENTRAL}, {"region": "us-east4", "ip": EAST}]
            old["ttl"] = 300
            reconciler.reconcile_canonical_record("zone", self.CANONICAL, [CENTRAL, EAST],
                                                  fleet, apply=True, label="canonical")
            self.assertEqual(replace.call_args.args[1]["ttl"], 60)
            self.assertEqual(replace.call_count, 2)

    def test_dry_run_never_submits_geo_or_shape_switch(self):
        for enabled, old in ((True, self.flat(self.CANONICAL)),
                             (False, self.geo_record(self.CANONICAL))):
            with (self.subTest(enabled=enabled),
                  mock.patch.object(reconciler, "CANONICAL_GEO", enabled),
                  mock.patch.object(reconciler, "current_dns_record", return_value=old),
                  mock.patch.object(reconciler, "replace_dns_record") as replace):
                reconciler.reconcile_canonical_record("zone", self.CANONICAL, [CENTRAL, EAST],
                    [{"region": "us-central1", "ip": CENTRAL}, {"region": "us-east4", "ip": EAST}],
                    apply=False, label="canonical")
                replace.assert_not_called()

    def test_changed_drain_prevents_atomic_write_and_releases_failed_lease(self):
        result = run_reconcile(pending=PENDING, geo=True, lease=True,
                              drain_during_dns_read=(self.CANONICAL, {"us-east4": "operator"}, 2))
        self.assertEqual(result.code, 1)
        self.assertEqual(result.changes, [])
        self.assertEqual(result.finished, [("execution-one", False)])

    def test_atomic_api_request_contains_exact_deletion_and_no_standalone_delete(self):
        old = self.geo_record(self.CANONICAL)
        old["ttl"] = 300
        desired = self.flat(self.CANONICAL)
        requests = []
        def post(request, **kwargs):
            requests.append(request)
            return contextlib.closing(io.BytesIO(b'{"id":"123","status":"pending"}'))
        with (mock.patch.object(reconciler, "current_dns_record", return_value=old),
              mock.patch.object(reconciler.subprocess, "run", return_value=SimpleNamespace(stdout="token\n")) as run,
              mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=post),
              mock.patch.object(reconciler, "_check_pinned_drains") as guard):
            reconciler.replace_dns_record("trustedrouter-com", desired)
        self.assertEqual(len(requests), 1)
        request = requests[0]
        self.assertEqual(request.method, "POST")
        self.assertEqual(request.full_url, "https://dns.googleapis.com/dns/v1/projects/"
                         + reconciler.PROJECT + "/managedZones/trustedrouter-com/changes")
        self.assertEqual(json.loads(request.data), {"deletions": [old], "additions": [desired]})
        self.assertEqual(request.get_header("Authorization"), "Bearer token")
        self.assertEqual(run.call_args.args[0][:3], ["gcloud", "auth", "print-access-token"])
        self.assertEqual(run.call_count, 1)
        self.assertEqual(guard.call_count, 2)

    def test_drain_set_during_token_fetch_blocks_post(self):
        def token(*args, **kwargs):
            drains["us-east4"] = "operator"
            return SimpleNamespace(stdout="token")
        drains = {}
        with (mock.patch.object(reconciler, "persistent_drains", side_effect=lambda: dict(drains)),
              mock.patch.object(reconciler.subprocess, "run", side_effect=token),
              mock.patch.object(reconciler.urllib.request, "urlopen") as post,
              reconciler.pinned_drains({}),
              self.assertRaises(reconciler.DrainsChangedError)):
            reconciler.submit_dns_change("zone", {"additions": [self.flat(self.CANONICAL)], "deletions": []})
        post.assert_not_called()

    def test_conflict_retries_with_fresh_exact_record_and_is_bounded(self):
        old = self.flat(self.CANONICAL)
        drifted = self.flat(self.CANONICAL, [CENTRAL, WEST])
        drifted["ttl"] = 300
        desired = self.geo_record(self.CANONICAL)
        conflict = http_error(self, "url", 412, "preconditionFailed")
        with (mock.patch.object(reconciler, "current_dns_record", side_effect=[old, drifted]),
              mock.patch.object(reconciler, "submit_dns_change", side_effect=[conflict, None]) as submit):
            reconciler.replace_dns_record("zone", desired)
        self.assertEqual([call.args[1]["deletions"] for call in submit.call_args_list], [[old], [drifted]])
        with (mock.patch.object(reconciler, "current_dns_record", return_value=old),
              mock.patch.object(reconciler, "submit_dns_change", side_effect=conflict) as submit,
              self.assertRaises(reconciler.urllib.error.HTTPError)):
            reconciler.replace_dns_record("zone", desired)
        self.assertEqual(submit.call_count, 2)

    def test_ambiguous_failure_never_deletes_or_blindly_retries(self):
        old = self.flat(self.CANONICAL)
        desired = self.geo_record(self.CANONICAL)
        with (mock.patch.object(reconciler, "current_dns_record", return_value=old),
              mock.patch.object(reconciler, "submit_dns_change", side_effect=TimeoutError("ambiguous")) as submit,
              self.assertRaises(TimeoutError)):
            reconciler.replace_dns_record("zone", desired)
        self.assertEqual(submit.call_count, 1)
        self.assertEqual(submit.call_args.args[1], {"deletions": [old], "additions": [desired]})
        with (mock.patch.object(reconciler, "current_dns_record", return_value=desired),
              mock.patch.object(reconciler, "submit_dns_change") as submit):
            reconciler.replace_dns_record("zone", desired)
        submit.assert_not_called()

    def test_geo_keeps_release_digest_fallback(self):
        # The rejected signed-set probe is rescued by the existing release
        # fallback; its result must contribute to GEO like any attested VM.
        original = reconciler.attest_fleet_with_release_fallback
        def fallback(fleet, trusted):
            def attest(ip, digest, *args, **kwargs):
                return ip != EAST or "sha256:recent" in digest
            with (mock.patch.object(reconciler, "attest", side_effect=attest),
                  mock.patch.object(reconciler, "recent_release_digests", return_value=["sha256:recent"])):
                return original(fleet, trusted)
        with mock.patch.object(reconciler, "attest_fleet_with_release_fallback", side_effect=fallback):
            result = run_reconcile(pending=PENDING, geo=True)
        self.assertEqual(result.code, 0)
        self.assertEqual(result.dns[self.CANONICAL], self.geo_record(self.CANONICAL))


class GeoReaderTests(unittest.TestCase):
    @staticmethod
    def load_script(name):
        spec = importlib.util.spec_from_file_location(name.replace("-", "_"), SCRIPT.with_name(name + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @staticmethod
    def legacy_geo(name):
        row = GeoCanonicalTests.geo_record(name)
        row["routingPolicy"].pop("healthCheck")
        for item in row["routingPolicy"]["geo"]["items"]:
            item["rrdatas"] = item.pop("healthCheckedTargets")["externalEndpoints"]
        return row

    def test_reconciler_reads_flat_and_geo_for_either_name(self):
        for name in (GeoCanonicalTests.CANONICAL, GeoCanonicalTests.MIRROR):
            for row in (GeoCanonicalTests.flat(name), GeoCanonicalTests.geo_record(name), self.legacy_geo(name)):
                with (self.subTest(name=name, row=row),
                      mock.patch.object(reconciler, "gcloud_json", return_value=[row])):
                    self.assertEqual(reconciler.current_dns_ips("zone", name), [CENTRAL, EAST])

    def test_route53_copies_complete_flat_and_geo_membership(self):
        sync = self.load_script("sync-route53-api-aliases")
        for shape in (GeoCanonicalTests.flat, GeoCanonicalTests.geo_record, self.legacy_geo):
            row = shape(sync.SOURCE_RECORD)
            # Route53 additionally refuses what `ipaddress` calls private, the
            # documentation ranges included: the shared address space of RFC
            # 6598 is reserved, and not.
            row = json.loads(json.dumps(row).replace(CENTRAL, "100.64.2.1").replace(EAST, "100.64.2.2"))
            # The gateway balancer's address is read in every setting and left
            # out of the copy; here it is in no record. The copy copies what
            # the pass before it published, as that pass handed it over.
            sync._VIEW.clear()
            with tempfile.TemporaryDirectory() as directory, \
                    mock.patch.dict(os.environ, {"QUILL_MEMBERSHIP_FILE": f"{directory}/handover.json"}), \
                    mock.patch.object(sync, "run_json", side_effect=lambda command, timeout=None: (
                        {"address": "100.64.0.9"} if "addresses" in command else [row])):
                sync.balancer.write_membership(None, [], mode="off", published={
                    (sync.SOURCE_ZONE, sync.SOURCE_RECORD): ["100.64.2.1", "100.64.2.2"]})
                self.assertEqual(sync.source_ips(), ["100.64.2.1", "100.64.2.2"])

    def test_unknown_or_malformed_policies_fail_closed(self):
        invalid_targets = [{"externalEndpoints": "34.1.1.1"}, {"internalLoadBalancers": []},
                           {"externalEndpoints": ["34.1.1.1"], "internalLoadBalancers": []},
                           {"externalEndpoints": [None]}]
        for targets in invalid_targets:
            row = GeoCanonicalTests.geo_record(GeoCanonicalTests.CANONICAL)
            row["routingPolicy"]["geo"]["items"][0]["healthCheckedTargets"] = targets
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                record_ips(row)
        for row in ({}, {"routingPolicy": {"wrr": {"items": []}}},
                    {"routingPolicy": {"geo": {"items": "broken"}}},
                    {"routingPolicy": {"geo": {"items": [{"location": "us-central1"}]}}},
                    {"rrdatas": "34.1.1.1"}):
            with self.subTest(row=row), self.assertRaises(ValueError):
                record_ips(row)
        for rows in ([], [GeoCanonicalTests.flat(GeoCanonicalTests.CANONICAL, [])],
                     [GeoCanonicalTests.geo_record(GeoCanonicalTests.CANONICAL, [])]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                listed_record_ips(rows, GeoCanonicalTests.CANONICAL)

    def run_drain(self, row):
        # Run the actual shell gate with local shell functions replacing cloud
        # reads/sleep. No cloud executable or network is reachable from this test.
        script = '''
function gcloud() {
  if [ "$1" = compute ]; then printf '%s\\n' "$TEST_REGION_IP";
  else printf '%s\\n' "$TEST_RECORD"; fi
}
function sleep() { :; }
export -f gcloud sleep
source tools/wait-canonical-drained.sh us-east4
'''
        env = dict(os.environ, TEST_REGION_IP=EAST, TEST_RECORD=json.dumps(row),
                   QUILL_DRAIN_TTL_SECONDS="0", QUILL_DRAIN_MAX_ROUNDS="1", QUILL_DRAIN_SLEEP_SECONDS="0",
                   QUILL_API_HOST=GeoCanonicalTests.CANONICAL.rstrip("."))
        return subprocess.run(["bash", "-c", script], env=env, cwd=SCRIPT.parent.parent,
                              capture_output=True, text=True)

    def test_shell_drain_gate_cannot_mistake_geo_for_empty(self):
        for shape in (GeoCanonicalTests.flat, GeoCanonicalTests.geo_record, self.legacy_geo):
            row = shape(GeoCanonicalTests.CANONICAL)
            result = self.run_drain([row])
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("did not drain", result.stderr)
            if "routingPolicy" in row:
                row["routingPolicy"]["geo"]["items"].pop()
            else:
                row["rrdatas"].remove(EAST)
            result = self.run_drain([row])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("absent from authoritative", result.stdout)

    def test_shell_drain_gate_timeout_prints_the_regions_addresses_and_a_count(self):
        # The canonical record can hold the balancer's address (`mixed`, or
        # after the way back), in a log that may be public: on a timeout only
        # the region's addresses still in it are printed, and how many it holds.
        row = GeoCanonicalTests.flat(GeoCanonicalTests.CANONICAL)
        row["rrdatas"] = sorted([CENTRAL, EAST, BALANCER_ADDRESS])
        result = self.run_drain([row])
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("did not drain", result.stderr)
        for other in (BALANCER_ADDRESS, CENTRAL):
            self.assertNotIn(other, result.stdout + result.stderr)
        self.assertIn(f"region IPs still in {GeoCanonicalTests.CANONICAL}:\n{EAST}\n", result.stderr)
        self.assertIn(f"{GeoCanonicalTests.CANONICAL} holds 3 address(es)", result.stderr)

    def test_shell_drain_gate_fails_on_missing_record(self):
        result = self.run_drain([])
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("absent from authoritative", result.stdout)

    def test_azure_deploy_refuses_canonical_or_mirror_dns_ownership(self):
        for host in ("api.trustedrouter.com", "api.quillrouter.com."):
            # Execute only the configuration prefix before any cloud operation.
            prefix = SCRIPT.with_name("deploy-azure-aci.sh").read_text().split("# Additional SNI names")[0]
            # A real script gives BASH_SOURCE[0] a value under strict Bash too.
            with tempfile.TemporaryDirectory() as tmp:
                script = Path(tmp) / "azure-config.sh"
                script.write_text(prefix)
                result = subprocess.run(["bash", str(script)], env=dict(os.environ, API_HOST=host),
                                        capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("fleet-managed", result.stderr)

    def test_workflow_writers_share_setting_and_image_contains_parser(self):
        root = SCRIPT.parent.parent
        for name in ("reconcile-enclave-dns.yml", "deploy-enclave-gcp.yml",
                     "relieve-mig-stockout.yml", "deploy-enclave-dns-reconciler.yml"):
            source = (root / ".github/workflows" / name).read_text()
            self.assertIn("QUILL_GEO_HEALTH_CHECK: ${{ vars.QUILL_GEO_HEALTH_CHECK }}", source)
            self.assertIn("QUILL_CANONICAL_GEO: ${{ vars.QUILL_CANONICAL_GEO || '0' }}", source)
        deploy = (root / ".github/workflows/deploy-enclave-dns-reconciler.yml").read_text()
        self.assertIn("QUILL_CANONICAL_GEO=${QUILL_CANONICAL_GEO}", deploy)
        self.assertIn('"tools/cloud_dns_records.py"', deploy)
        docker = SCRIPT.with_name("Dockerfile.reconciler").read_text()
        self.assertTrue(any(line.startswith("COPY ") and "cloud_dns_records.py" in line
                            for line in docker.splitlines()))
        self.assertIn("dns_geo_health.py", docker)
        self.assertIn("QUILL_GEO_HEALTH_CHECK=${QUILL_GEO_HEALTH_CHECK}", deploy)


class NyteDNSPolicyTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True))
        self.enterContext(mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"))

    def test_delegation_leaves_website_certificate_and_records_alone(self):
        with mock.patch.object(reconciler, "current_dns_record", return_value=None), \
             mock.patch.object(reconciler.subprocess, "run") as run:
            reconciler.provision_nyte_challenge_delegation(apply=True)
        self.assertEqual(run.call_count, 2)
        for host, call in zip(reconciler.NYTE_API_HOSTS, run.call_args_list, strict=True):
            command = call.args[0]
            self.assertIn(f"_acme-challenge.{host}.", command)
            self.assertNotIn("_acme-challenge.nytokenexchange.com.", command)
            self.assertIn("CNAME", command)
            self.assertIn(reconciler.NYTE_API_ZONE, command)

    def test_conflicting_delegation_is_not_overwritten(self):
        with mock.patch.object(reconciler, "current_dns_record", return_value={"rrdatas": ["elsewhere."]}), \
             mock.patch.object(reconciler.subprocess, "run") as run, \
             self.assertRaisesRegex(RuntimeError, "refusing to overwrite"):
            reconciler.provision_nyte_challenge_delegation(apply=True)
        run.assert_not_called()

    def test_each_host_requires_its_own_proof(self):
        def attest(ip, digest, *, api_host, confidential_host=None):
            self.assertEqual(digest, "sha256:release")
            if api_host == reconciler.NYTE_API_HOSTS[1]:
                self.assertEqual(confidential_host, api_host)
                return ip == "34.2.2.2"
            self.assertIsNone(confidential_host)
            return True
        with mock.patch.object(reconciler, "attest", side_effect=attest), \
             mock.patch.object(reconciler, "reconcile_dns_record") as publish:
            reconciler.reconcile_nyte([{"ip": "34.1.1.1"}, {"ip": "34.2.2.2"}], "sha256:release", apply=True)
        self.assertEqual(publish.call_count, 2)
        self.assertEqual(publish.call_args_list[0].args, (reconciler.NYTE_API_ZONE, "api.nytokenexchange.com.", ["34.1.1.1", "34.2.2.2"]))
        self.assertEqual(publish.call_args_list[1].args, (reconciler.NYTE_API_ZONE, "api.confidential.nytokenexchange.com.", ["34.2.2.2"]))

    def test_old_release_does_not_publish_new_hosts(self):
        with mock.patch.object(reconciler, "attest", return_value=False), \
             mock.patch.object(reconciler, "current_dns_ips", return_value=[]), \
             mock.patch.object(reconciler, "reconcile_dns_record") as publish, \
             mock.patch.object(reconciler.subprocess, "run") as run:
            reconciler.reconcile_nyte([{"ip": "34.1.1.1"}], "sha256:old", apply=True)
        publish.assert_not_called()
        run.assert_not_called()

    def test_unqualified_records_are_removed_and_drains_rechecked(self):
        with mock.patch.object(reconciler, "current_dns_ips", return_value=["34.1.1.1"]), \
             mock.patch.object(reconciler, "_check_pinned_drains") as drains, \
             mock.patch.object(reconciler.subprocess, "run") as run:
            reconciler.reconcile_nyte([], "sha256:release", apply=True)
        self.assertEqual(drains.call_count, 2)
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertIn("delete", call.args[0])
            self.assertNotIn("nytokenexchange.com.", call.args[0])


# setUpModule replaces it for the tests above; the derived-probe tests run it.
REAL_RECONCILE_TRUSTED = reconciler.reconcile_trusted


def located(*pairs: tuple[str, str]) -> list[dict]:
    return [{"ip": ip, "region": region} for ip, region in pairs]


class ProbeLimiterTests(unittest.TestCase):
    """When an attestation probe may start (ProbeLimiter). Each rule only ever
    makes a probe start later; what it checks is the verifier's."""

    def held(self, limiter, ips: list[str], hold: float) -> list[tuple[str, float, float]]:
        """One slot per entry of `ips`, all asked at once, each held `hold`
        seconds; (ip, start, end) for each, measured inside the slot."""
        spans: list[tuple[str, float, float]] = []
        lock = threading.Lock()

        def probe(ip: str) -> None:
            with limiter.slot(ip):
                start = time.monotonic()
                time.sleep(hold)
                end = time.monotonic()
            with lock:
                spans.append((ip, start, end))

        threads = [threading.Thread(target=probe, args=(ip,)) for ip in ips]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(len(spans), len(ips))
        return spans

    @staticmethod
    def most_at_once(spans: list[tuple[str, float, float]]) -> int:
        # An end at the same instant as a start is counted first.
        edges = sorted([(start, 1) for _ip, start, _end in spans] + [(end, -1) for _ip, _start, end in spans])
        running = most = 0
        for _when, step in edges:
            running += step
            most = max(most, running)
        return most

    def test_an_address_has_one_probe_at_a_time_and_addresses_run_side_by_side(self) -> None:
        limiter = reconciler.ProbeLimiter(per_minute=60_000, in_flight=8)
        limiter.register(located(("203.0.113.1", "us-east4"), ("203.0.113.2", "us-central1")))
        # The last is the balancer's address, which no instance has.
        ips = ["203.0.113.1", "203.0.113.2", "198.51.100.7"]
        spans = self.held(limiter, ips * 4, hold=0.03)
        for ip in ips:
            self.assertEqual(self.most_at_once([span for span in spans if span[0] == ip]), 1, ip)
        self.assertEqual(self.most_at_once(spans), 3)

    def test_no_more_than_in_flight_probes_run_at_once(self) -> None:
        limiter = reconciler.ProbeLimiter(per_minute=60_000, in_flight=3)
        ips = [f"203.0.113.{n}" for n in range(1, 9)]
        limiter.register(located(*((ip, f"region-{n}") for n, ip in enumerate(ips))))
        self.assertEqual(self.most_at_once(self.held(limiter, ips, hold=0.05)), 3)

    def test_starts_in_a_region_are_spaced_and_other_regions_do_not_wait(self) -> None:
        spacing = 0.15
        limiter = reconciler.ProbeLimiter(per_minute=60 / spacing, in_flight=8)
        east = ["203.0.113.1", "203.0.113.2", "203.0.113.3"]
        central = ["203.0.113.4", "203.0.113.5", "203.0.113.6"]
        limiter.register(located(*((ip, "us-east4") for ip in east), *((ip, "us-central1") for ip in central)))
        began = time.monotonic()
        # Each probe holds its slot past every start, as a verifier does: a
        # region's next start must not wait for an earlier probe to end.
        spans = self.held(limiter, east + central, hold=4 * spacing)
        for region in (east, central):
            starts = sorted(start for ip, start, _end in spans if ip in region)
            # The first start in a region waits for nothing.
            self.assertLess(starts[0] - began, spacing / 2)
            for earlier, later in zip(starts, starts[1:]):
                self.assertGreater(later - earlier, spacing - 0.03)
        # Both regions at once: their six starts take two spacings, not five.
        self.assertLess(max(start for _ip, start, _end in spans) - began, 3 * spacing)

    def test_a_region_starts_a_waiting_probe_before_one_asked_after_it(self) -> None:
        limiter = reconciler.ProbeLimiter(per_minute=60_000, in_flight=1)
        limiter.register(located(("203.0.113.1", "us-east4"), ("203.0.113.2", "us-east4"),
                                 ("203.0.113.3", "us-east4")))
        order: list[str] = []
        release = threading.Event()
        holding = threading.Event()

        def chain() -> None:
            # An instance's probes one after another, as a step asks them:
            # the next is asked the moment the last ends.
            with limiter.slot("203.0.113.1"):
                holding.set()
                release.wait(10)
            with limiter.slot("203.0.113.3"):
                order.append("203.0.113.3")

        def probe() -> None:
            with limiter.slot("203.0.113.2"):
                order.append("203.0.113.2")

        first = threading.Thread(target=chain)
        first.start()
        self.assertTrue(holding.wait(5))
        waiting = threading.Thread(target=probe)
        waiting.start()
        waiting.join(0.1)
        self.assertTrue(waiting.is_alive())
        release.set()
        first.join(5)
        waiting.join(5)
        self.assertEqual(order, ["203.0.113.2", "203.0.113.3"])

    def test_the_balancers_address_waits_only_for_its_own_probe(self) -> None:
        limiter = reconciler.ProbeLimiter(per_minute=60_000, in_flight=1)
        limiter.register(located(("203.0.113.1", "us-east4"), ("203.0.113.2", "us-central1")))
        release = threading.Event()
        holding = threading.Event()

        def hold() -> None:
            with limiter.slot("203.0.113.1"):
                holding.set()
                release.wait(10)

        done: list[str] = []

        def probe(ip: str) -> None:
            with limiter.slot(ip):
                done.append(ip)

        holder = threading.Thread(target=hold)
        holder.start()
        self.assertTrue(holding.wait(5))
        instance = threading.Thread(target=probe, args=("203.0.113.2",))
        through = threading.Thread(target=probe, args=("198.51.100.7",))
        instance.start()
        through.start()
        through.join(5)
        instance.join(0.2)
        try:
            # Every instance slot is taken, and the balancer's probe ran anyway.
            self.assertEqual(done, ["198.51.100.7"])
            self.assertTrue(instance.is_alive())
        finally:
            release.set()
            holder.join(5)
            instance.join(5)
        self.assertEqual(done, ["198.51.100.7", "203.0.113.2"])

    def test_a_closed_limiter_starts_no_verifier_and_answers_unhealthy(self) -> None:
        limiter = reconciler.ProbeLimiter(per_minute=60, in_flight=4)
        limiter.close()
        with mock.patch.object(reconciler, "_PROBES", limiter), \
                mock.patch.object(reconciler.subprocess, "run") as run:
            self.assertFalse(reconciler.attest("203.0.113.10", "sha256:release"))
        run.assert_not_called()

    def test_a_probe_still_waiting_when_its_run_ends_returns_unhealthy_unrun(self) -> None:
        limiter = reconciler.ProbeLimiter(per_minute=60_000, in_flight=1)
        limiter.register(located(("203.0.113.1", "us-east4"), ("203.0.113.2", "us-central1")))
        release = threading.Event()
        holding = threading.Event()

        def hold() -> None:
            with limiter.slot("203.0.113.1"):
                holding.set()
                release.wait(10)

        answers: list[bool] = []
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(reconciler, "_PROBES", limiter), \
                mock.patch.object(reconciler.subprocess, "run", return_value=completed) as run:
            holder = threading.Thread(target=hold)
            holder.start()
            try:
                self.assertTrue(holding.wait(5))
                waiting = threading.Thread(
                    target=lambda: answers.append(reconciler.attest("203.0.113.2", "sha256:release")))
                waiting.start()
                waiting.join(0.2)
                self.assertTrue(waiting.is_alive())
                limiter.close()
                waiting.join(5)
            finally:
                # A failed assertion above must not leave the holder waiting.
                limiter.close()
                release.set()
                holder.join(5)
        self.assertEqual(answers, [False])
        run.assert_not_called()

    def test_a_probe_halted_while_it_waits_leaves_once_woken_and_starts_no_verifier(self) -> None:
        limiter = reconciler.ProbeLimiter(per_minute=60_000, in_flight=1)
        limiter.register(located(("203.0.113.1", "us-east4"), ("203.0.113.2", "us-east4")))
        release, holding, halt = threading.Event(), threading.Event(), threading.Event()
        outcomes: dict[str, object] = {}
        ran: list[str] = []

        def hold() -> None:
            with limiter.slot("203.0.113.1"):
                holding.set()
                release.wait(10)

        def run(argv, **kwargs):
            ran.append(argv[argv.index("--connect-ip") + 1])
            return mock.Mock(returncode=0, stdout="", stderr="")

        def probe(name: str, ip: str, halted=None) -> None:
            try:
                outcomes[name] = reconciler.attest(ip, "sha256:release", halted=halted)
            except reconciler.ProbesHalted:
                outcomes[name] = "halted"

        with mock.patch.object(reconciler, "_PROBES", limiter), \
                mock.patch.object(reconciler.subprocess, "run", side_effect=run):
            holder = threading.Thread(target=hold)
            holder.start()
            try:
                self.assertTrue(holding.wait(5))
                # One waiting for its own address, then one of its region
                # waiting for the one start in flight.
                halted = threading.Thread(target=probe, args=("halted", "203.0.113.1", halt.is_set))
                halted.start()
                halted.join(0.1)
                behind = threading.Thread(target=probe, args=("behind", "203.0.113.2"))
                behind.start()
                behind.join(0.1)
                self.assertTrue(halted.is_alive())
                halt.set()
                # It asks again when woken, as drop() and stop() wake it.
                limiter.wake()
                halted.join(5)
                self.assertFalse(halted.is_alive())
                self.assertEqual(outcomes, {"halted": "halted"})
                self.assertTrue(behind.is_alive())
            finally:
                release.set()
                holder.join(5)
            behind.join(5)
        self.assertEqual(outcomes, {"halted": "halted", "behind": True})
        self.assertEqual(ran, ["203.0.113.2"])
        # Its place in the queue, its address and its start are all given back.
        self.assertEqual((limiter._waiting, limiter._busy, limiter._running), ({}, set(), 0))

    def test_a_probe_that_finds_itself_halted_when_its_wait_ends_lets_the_next_in_its_region_go(self) -> None:
        # No wake() here: the first probe in line learns it is halted when its
        # wait on the region's pace ends. The probe behind it waits for no
        # time of its own, only for its turn, so only the halted one leaving
        # can tell it that its turn has come.
        spacing = 1.0
        limiter = reconciler.ProbeLimiter(per_minute=60 / spacing, in_flight=8)
        limiter.register(located(("203.0.113.1", "us-east4"), ("203.0.113.2", "us-east4"),
                                 ("203.0.113.3", "us-east4")))
        halt = threading.Event()
        outcomes: dict[str, str] = {}

        def probe(ip: str, halted=None) -> None:
            try:
                with limiter.slot(ip, halted=halted):
                    outcomes[ip] = "started"
            except reconciler.ProbesHalted:
                outcomes[ip] = "halted"
            except reconciler.ProbesClosed:
                outcomes[ip] = "closed"

        def until(count: int) -> None:
            deadline = time.monotonic() + 5
            while len(limiter._waiting) < count:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.005)

        first = threading.Thread(target=probe, args=("203.0.113.1", halt.is_set))
        behind = threading.Thread(target=probe, args=("203.0.113.2",))
        try:
            # The region's start, now: the next may start `spacing` later.
            with limiter.slot("203.0.113.3"):
                first.start()
                until(1)
                behind.start()
                until(2)
                halt.set()
                first.join(5)
                behind.join(5)
                self.assertEqual(outcomes, {"203.0.113.1": "halted", "203.0.113.2": "started"})
        finally:
            # A failed assertion above must not leave the probe behind waiting.
            limiter.close()
            first.join(5)
            behind.join(5)

    def test_a_probe_of_several_attestations_holds_its_region_back_for_each(self) -> None:
        spacing = 0.1
        limiter = reconciler.ProbeLimiter(per_minute=60 / spacing, in_flight=8)
        limiter.register(located(("203.0.113.1", "us-east4"), ("203.0.113.2", "us-east4"),
                                 ("203.0.113.3", "us-central1")))
        began = time.monotonic()
        with limiter.slot("203.0.113.1", 3):
            pass
        with limiter.slot("203.0.113.3"):
            other = time.monotonic() - began
        with limiter.slot("203.0.113.2"):
            same = time.monotonic() - began
        self.assertLess(other, spacing / 2)
        self.assertGreater(same, 3 * spacing - 0.03)
        with self.assertRaises(ValueError), limiter.slot("203.0.113.1", 0):
            pass

    def test_attest_charges_its_region_for_every_attestation_the_verifier_asks_for(self) -> None:
        asked: list[int] = []

        class Recording:
            @contextlib.contextmanager
            def slot(self, ip: str, cost: int = 1, deadline: float | None = None, halted=None):
                asked.append(cost)
                yield

        completed = mock.Mock(returncode=0, stdout="", stderr="")
        # One a sample; with the exporter binding, the verifier's same-socket
        # follow-up is a second.
        for samples, exporter, expected in ((1, False, 1), (2, False, 2), (1, True, 2), (3, True, 6)):
            with self.subTest(samples=samples, exporter=exporter), \
                    mock.patch.object(reconciler, "ATTESTATION_SAMPLES", samples), \
                    mock.patch.object(reconciler, "_PROBES", Recording()), \
                    mock.patch.object(reconciler.subprocess, "run", return_value=completed) as run:
                asked.clear()
                self.assertTrue(reconciler.attest("203.0.113.1", "sha256:release", require_exporter=exporter))
                self.assertEqual(asked, [expected])
                command = run.call_args.args[0]
                self.assertEqual(command[command.index("--samples") + 1], str(samples))
                self.assertEqual("--no-require-exporter-binding" in command, not exporter)

    def test_limits_must_be_positive_and_finite(self) -> None:
        for per_minute, in_flight in ((float("nan"), 4), (float("inf"), 4), (0.0, 4), (-1.0, 4), (60.0, 0)):
            with self.subTest(per_minute=per_minute, in_flight=in_flight), self.assertRaises(ValueError):
                reconciler.ProbeLimiter(per_minute=per_minute, in_flight=in_flight)

    def test_discovered_instances_are_held_to_their_regions_limits(self) -> None:
        rows = [_instance("east-a", "us-east4-b", "203.0.113.1"), _instance("east-b", "us-east4-c", "203.0.113.2"),
                _instance("central", "us-central1-a", "203.0.113.3")]

        def discovered(limiter):
            with mock.patch.object(reconciler, "_PROBES", limiter), \
                    mock.patch.object(reconciler, "gcloud_json", return_value=rows), \
                    mock.patch.object(reconciler, "GCP_ENCLAVE_REGIONS", frozenset({"us-east4", "us-central1"})), \
                    mock.patch.object(reconciler, "GCP_ENCLAVE_PENDING_REGIONS", frozenset()):
                self.assertEqual(len(reconciler.discover_instances()), 3)
            return limiter

        with self.subTest(rule="in flight"):
            limiter = discovered(reconciler.ProbeLimiter(per_minute=60_000, in_flight=1))
            release = threading.Event()
            holding = threading.Event()
            done: list[str] = []

            def hold() -> None:
                with limiter.slot("203.0.113.1"):
                    holding.set()
                    release.wait(10)

            def probe(ip: str) -> None:
                with limiter.slot(ip):
                    done.append(ip)

            holder = threading.Thread(target=hold)
            holder.start()
            self.assertTrue(holding.wait(5))
            instance = threading.Thread(target=probe, args=("203.0.113.3",))
            through = threading.Thread(target=probe, args=("198.51.100.7",))
            instance.start()
            through.start()
            through.join(5)
            instance.join(0.2)
            try:
                # A discovered instance waits for the one slot; the balancer's
                # address, which discovery never names, does not.
                self.assertEqual(done, ["198.51.100.7"])
                self.assertTrue(instance.is_alive())
            finally:
                release.set()
                holder.join(5)
                instance.join(5)
        with self.subTest(rule="spacing"):
            spacing = 0.3
            limiter = discovered(reconciler.ProbeLimiter(per_minute=60 / spacing, in_flight=8))
            began = time.monotonic()
            with limiter.slot("203.0.113.1"):
                pass
            with limiter.slot("203.0.113.3"):
                other = time.monotonic() - began
            with limiter.slot("203.0.113.2"):
                same = time.monotonic() - began
            self.assertLess(other, spacing / 2)
            self.assertGreater(same, spacing - 0.03)

    def test_each_run_has_its_own_limiter_and_leaves_nothing_behind(self) -> None:
        for fails in (False, True):
            with self.subTest(fails=fails):
                seen: dict[str, object] = {}
                began = threading.Event()

                def first() -> None:
                    began.set()
                    time.sleep(0.1)
                    seen["first"] = "finished"

                def once() -> int:
                    seen["limiter"] = reconciler._PROBES
                    worker = reconciler._background("test")
                    worker.submit(first)
                    worker.submit(lambda: seen.setdefault("second", "ran"))
                    self.assertTrue(began.wait(5))
                    if fails:
                        raise SystemExit("[FAIL] the pass stopped early")
                    return 0

                before = reconciler._PROBES
                with mock.patch.object(reconciler, "_main_once", side_effect=once):
                    if fails:
                        with self.assertRaises(SystemExit):
                            reconciler.main()
                    else:
                        self.assertEqual(reconciler.main(), 0)
                run_limiter = seen["limiter"]
                self.assertIsNot(run_limiter, before)
                # What had begun was waited for; what had not never ran.
                self.assertEqual(seen.get("first"), "finished")
                self.assertNotIn("second", seen)
                self.assertEqual(reconciler._RUN_EXECUTORS, [])
                with self.assertRaises(reconciler.ProbesClosed), run_limiter.slot("203.0.113.1"):
                    pass
                self.assertIsNot(reconciler._PROBES, run_limiter)
                with reconciler._PROBES.slot("203.0.113.1"):
                    pass


class DerivedProbeTests(unittest.TestCase):
    """The NYTE, confidential and trusted probes, started before their steps
    (start_derived_probes): the very probes each step ran itself, so the
    same records, for the instances still running and staying once each
    step's probes have answered (DerivedProbes.read)."""

    HEALTHY = [
        {"ip": "203.0.113.1", "region": "us-east4", "name": "east"},
        {"ip": "203.0.113.2", "region": "us-central1", "name": "central"},
        {"ip": "203.0.113.3", "region": "europe-west4", "name": "west"},
    ]
    DIGEST = "sha256:release"
    SIGNED = ["sha256:signed", "sha256:release"]

    def tearDown(self) -> None:
        reconciler._end_run(reconciler._PROBES)

    @contextlib.contextmanager
    def tiers(self, *, refuses: tuple[str, ...] = ("203.0.113.2",), staying=None):
        """Every derived step real, with attestation and DNS recorded. An
        address in `refuses` fails every policy probe. `staying(instances)`
        answers each read of which instances are still running and staying
        (instances_staying; by default, all of them), and `reads` has the
        names each read was asked about. `calls` leaves out what only a
        probe started ahead is handed (attest's `halted`), which `ahead` has,
        with the deadline each probe is bounded by (_CALL): (whether it had
        `halted`, that deadline)."""
        seen = SimpleNamespace(calls=[], records=[], reads=[], events=[], ahead=[])
        lock = threading.Lock()

        def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
            halted = kwargs.pop("halted", None)
            with lock:
                seen.calls.append((ip, digest, api_host, tuple(sorted(kwargs.items()))))
                seen.ahead.append((callable(halted), reconciler._CALL.deadline))
            return not (kwargs.get("confidential_host") and ip in refuses)

        def instances_staying(instances, mode, unread):
            with lock:
                seen.reads.append(sorted(inst["name"] for inst in instances))
            if staying is None:
                return frozenset(inst["name"] for inst in instances)
            return staying(instances)

        def record(*args, **kwargs):
            with lock:
                seen.records.append((args, kwargs))
                seen.events.append(("write", args[1]))

        with mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"), \
                mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED), \
                mock.patch.object(reconciler, "attest", side_effect=attest), \
                mock.patch.object(reconciler, "instances_staying", side_effect=instances_staying), \
                mock.patch.object(reconciler, "current_dns_ips", return_value=[]), \
                mock.patch.object(reconciler, "reconcile_dns_record", side_effect=record), \
                contextlib.redirect_stderr(io.StringIO()) as log:
            seen.log = log
            yield seen

    def steps(self, derived: dict | None, healthy: list[dict] | None = None) -> None:
        def probed(tier: str) -> dict:
            return {} if derived is None else {"probed": derived[tier]}
        healthy = self.HEALTHY if healthy is None else healthy
        reconciler.reconcile_nyte(healthy, self.DIGEST, apply=True, **probed("nyte"))
        reconciler.reconcile_confidential(healthy, self.DIGEST, apply=True, **probed("confidential"))
        reconciler.reconcile_trusted(healthy, self.SIGNED, apply=True, **probed("trusted"))

    @staticmethod
    def answered(derived: dict) -> None:
        """Wait until every probe started ahead has answered or raised."""
        for probed in derived.values():
            concurrent.futures.wait(probed.probes._answers[probed.tier].values(), timeout=10)

    @staticmethod
    def far() -> float:
        return reconciler.balancer._monotonic() + 60

    def started(self, deadline: float | None = None) -> dict:
        derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED, deadline=deadline)
        self.answered(derived)
        return derived

    @staticmethod
    def written(seen) -> dict:
        return {args[1]: args[2] for args, _kwargs in seen.records}

    def test_started_ahead_they_are_the_probes_each_step_ran_and_it_writes_the_same(self) -> None:
        with self.tiers() as seen:
            self.steps(None)
        inline, inline_records = sorted(seen.calls), list(seen.records)
        self.assertEqual(seen.reads, [])
        # Probed where the step is, a probe is neither stopped nor cut short.
        self.assertEqual(set(seen.ahead), {(False, None)})
        with self.tiers() as seen:
            derived = self.started()
            ahead = sorted(seen.calls)
            self.steps(derived)
            # The steps read what was started and probed nothing themselves.
            self.assertEqual(sorted(seen.calls), ahead)
        self.assertEqual(set(derived), {"nyte", "confidential", "trusted"})
        self.assertEqual(ahead, inline)
        # Started ahead, each can be stopped until it starts; this pass gave
        # them no deadline (test_each_probe_started_ahead_is_handed_the_deadline
        # gives one).
        self.assertEqual(set(seen.ahead), {(True, None)})
        per_instance = len(reconciler.NYTE_API_HOSTS) + len(reconciler.CONFIDENTIAL_HOSTS) + len(reconciler.TRUSTED_HOSTS)
        self.assertEqual(len(inline), len(self.HEALTHY) * per_instance)
        self.assertEqual(seen.records, inline_records)
        # One read of who is staying for each step, of every instance.
        self.assertEqual(seen.reads, [["central", "east", "west"]] * 3)
        # The instance that failed its policy probes is in no policy name.
        policy = {f"{host}." for host in (*reconciler.CONFIDENTIAL_HOSTS, *reconciler.TRUSTED_HOSTS,
                                          reconciler.NYTE_API_HOSTS[1])}
        written = self.written(seen)
        self.assertTrue(policy & set(written))
        for name in policy & set(written):
            self.assertEqual(written[name], ["203.0.113.1", "203.0.113.3"], name)
        self.assertEqual(written[f"{reconciler.NYTE_API_HOSTS[0]}."], ["203.0.113.1", "203.0.113.2", "203.0.113.3"])

    def test_each_step_reads_who_is_staying_once_its_probes_answered_and_before_it_writes(self) -> None:
        # The steps are reached at once, while the probes are still running
        # (each takes a while), as in a pass that has nothing to write
        # before them.
        order = {"nyte": 0, "confidential": 1, "trusted": 2}
        derived: dict = {}
        snapshots: list[dict[str, bool]] = []

        def slow(ip, digest, api_host=reconciler.API_HOST, **kwargs):
            time.sleep(0.01)
            return True

        def staying(instances):
            snapshots.append({name: all(answer.done() for answer in probed.probes._answers[name].values())
                              for name, probed in derived.items()})
            seen.events.append(("read", len(snapshots) - 1))
            return frozenset(inst["name"] for inst in instances)

        with self.tiers(staying=staying) as seen, mock.patch.object(reconciler, "attest", side_effect=slow):
            derived.update(reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED))
            self.steps(derived)
        self.assertEqual(len(snapshots), 3)
        for name, index in order.items():
            # Every answer of the step's tier was in when it read.
            self.assertTrue(snapshots[index][name], (name, snapshots))
        # Each step's read comes before its writes, and after the step
        # before it wrote.
        tier_of = {f"{host}.": "nyte" for host in reconciler.NYTE_API_HOSTS}
        tier_of.update({f"{host}.": "confidential" for host in reconciler.CONFIDENTIAL_HOSTS})
        tier_of.update({f"{host}.": "trusted" for host in reconciler.TRUSTED_HOSTS})
        current = None
        for kind, value in seen.events:
            if kind == "read":
                current = value
            else:
                self.assertEqual(order[tier_of[value]], current, seen.events)
        self.assertEqual([value for kind, value in seen.events if kind == "read"], [0, 1, 2])

    def test_probes_started_for_other_instances_digests_or_names_are_not_read(self) -> None:
        unread = mock.Mock(spec=reconciler.DerivedProbes)
        unread.read.side_effect = AssertionError("read the probes started for something else")
        ips = tuple(instance["ip"] for instance in self.HEALTHY)
        hosts = reconciler.CONFIDENTIAL_HOSTS
        for probed in (reconciler.Probed(ips[:2], self.DIGEST, hosts, unread, "confidential"),
                       reconciler.Probed(ips, "sha256:other", hosts, unread, "confidential"),
                       reconciler.Probed(ips, self.DIGEST, reconciler.TRUSTED_HOSTS, unread, "confidential")):
            with self.subTest(probed=probed[:3]):
                with self.tiers() as seen:
                    reconciler.reconcile_confidential(self.HEALTHY, self.DIGEST, apply=True, probed=probed)
                self.assertEqual(sorted({(ip, host) for ip, _digest, host, _kwargs in seen.calls}),
                                 sorted((ip, host) for ip in ips for host in hosts))
                self.assertEqual(len(seen.calls), len(ips) * len(hosts))
                self.assertIn("probes started ahead were for other instances", seen.log.getvalue())
        unread.read.assert_not_called()

    def test_each_instance_probes_the_tiers_in_the_order_they_are_written_one_at_a_time(self) -> None:
        with self.tiers() as seen:
            self.started()
        tier = {**{host: 0 for host in reconciler.NYTE_API_HOSTS},
                **{host: 1 for host in reconciler.CONFIDENTIAL_HOSTS},
                **{host: 2 for host in reconciler.TRUSTED_HOSTS}}
        for instance in self.HEALTHY:
            hosts = [host for ip, _digest, host, _kwargs in seen.calls if ip == instance["ip"]]
            # In the order each step asks them, the steps in the order written.
            self.assertEqual(hosts, [*reconciler.NYTE_API_HOSTS, *reconciler.CONFIDENTIAL_HOSTS,
                                     *reconciler.TRUSTED_HOSTS])
            order = [tier[host] for host in hosts]
            self.assertEqual(order, sorted(order))

    def test_an_instance_has_one_derived_probe_at_a_time_and_instances_run_side_by_side(self) -> None:
        lock = threading.Lock()
        active: dict[str, int] = {}
        most = {"instance": 0, "all": 0}

        def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
            with lock:
                active[ip] = active.get(ip, 0) + 1
                most["instance"] = max(most["instance"], active[ip])
                most["all"] = max(most["all"], sum(active.values()))
            time.sleep(0.005)
            with lock:
                active[ip] -= 1
            return True

        with self.tiers():
            with mock.patch.object(reconciler, "attest", side_effect=attest):
                self.started()
        self.assertEqual(most["instance"], 1)
        self.assertGreater(most["all"], 1)

    def test_an_instance_is_not_held_back_by_slower_instances_between_tiers(self) -> None:
        # An uneven fleet: eight instances in one region, whose probes are
        # slow, and two in another. The two finish every tier before the
        # eight have finished their first: no tier waits for every
        # instance before the next begins.
        many = [{"ip": f"203.0.113.{10 + i}", "region": "us-east4", "name": f"east-{i}"} for i in range(8)]
        few = [{"ip": f"203.0.113.{30 + i}", "region": "us-central1", "name": f"central-{i}"} for i in range(2)]
        healthy = many + few
        release = threading.Event()
        slow = {inst["ip"] for inst in many}

        def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
            if ip in slow:
                release.wait(10)
            return True

        with self.tiers() as seen, mock.patch.object(reconciler, "attest", side_effect=attest):
            derived = reconciler.start_derived_probes(healthy, self.DIGEST, self.SIGNED)
            probes = derived["nyte"].probes
            try:
                quick = [probes._answers[name][inst["ip"]] for name in derived for inst in few]
                done, _out = concurrent.futures.wait(quick, timeout=10)
                self.assertEqual(len(done), len(quick))
                self.assertFalse(any(probes._answers["nyte"][inst["ip"]].done() for inst in many))
            finally:
                release.set()
            self.answered(derived)
            self.steps(derived, healthy)
        self.assertEqual(self.written(seen)[f"{reconciler.NYTE_API_HOSTS[0]}."],
                         sorted(inst["ip"] for inst in healthy))

    def test_a_probe_that_raises_is_raised_by_its_step_and_the_other_tiers_stand(self) -> None:
        def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
            if ip == "203.0.113.2" and api_host == reconciler.CONFIDENTIAL_HOSTS[1]:
                raise RuntimeError("verifier broke")
            return True

        with self.tiers() as seen, mock.patch.object(reconciler, "attest", side_effect=attest):
            derived = self.started()
            reconciler.reconcile_nyte(self.HEALTHY, self.DIGEST, apply=True, probed=derived["nyte"])
            with self.assertRaisesRegex(RuntimeError, "verifier broke"):
                reconciler.reconcile_confidential(self.HEALTHY, self.DIGEST, apply=True,
                                                  probed=derived["confidential"])
            reconciler.reconcile_trusted(self.HEALTHY, self.SIGNED, apply=True, probed=derived["trusted"])
        written = self.written(seen)
        stood = [f"{host}." for host in (*reconciler.NYTE_API_HOSTS, *reconciler.TRUSTED_HOSTS)
                 if f"{host}." in written]
        self.assertTrue(set(stood) & {f"{host}." for host in reconciler.TRUSTED_HOSTS})
        for name in stood:
            self.assertEqual(written[name], ["203.0.113.1", "203.0.113.2", "203.0.113.3"], name)
        self.assertFalse(set(written) & {f"{host}." for host in reconciler.CONFIDENTIAL_HOSTS})

    def test_what_a_dropped_instance_raised_is_not_its_tiers_failure(self) -> None:
        # Central's confidential probe raised; by the confidential step's read
        # it has stopped, so the step neither waits for it nor raises.
        def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
            if ip == "203.0.113.2" and api_host == reconciler.CONFIDENTIAL_HOSTS[1]:
                raise RuntimeError("verifier broke")
            return True

        def staying(instances):
            names = {inst["name"] for inst in instances}
            return frozenset(names if len(seen.reads) == 1 else names - {"central"})

        with self.tiers(staying=staying) as seen, mock.patch.object(reconciler, "attest", side_effect=attest):
            derived = self.started()
            raised = derived["confidential"].probes._answers["confidential"]["203.0.113.2"].exception()
            self.assertIsInstance(raised, RuntimeError)
            self.steps(derived)
        written = self.written(seen)
        self.assertEqual(written[f"{reconciler.NYTE_API_HOSTS[0]}."], ["203.0.113.1", "203.0.113.2", "203.0.113.3"])
        policy = [f"{host}." for host in (*reconciler.CONFIDENTIAL_HOSTS, *reconciler.TRUSTED_HOSTS)
                  if f"{host}." in written]
        self.assertTrue(set(policy) & {f"{host}." for host in reconciler.CONFIDENTIAL_HOSTS})
        self.assertTrue(set(policy) & {f"{host}." for host in reconciler.TRUSTED_HOSTS})
        for name in policy:
            self.assertEqual(written[name], ["203.0.113.1", "203.0.113.3"], name)
        self.assertIn("reconcile: leaving ['central'] out of the confidential names and every name after them",
                      seen.log.getvalue())
        self.assertEqual(seen.reads, [["central", "east", "west"], ["central", "east", "west"], ["east", "west"]])
        self.assertEqual(derived["trusted"].probes.dropped(), frozenset({"203.0.113.2"}))

    def test_an_instance_that_stopped_answering_and_left_is_waited_for_no_longer(self) -> None:
        # West's first probe never answers (a blackholed address). While it
        # is out the step reads again who is staying, finds west gone, and
        # writes without it; no later step waits for it, and once its probe
        # returns it starts no other.
        release = threading.Event()

        def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
            seen.calls.append((ip, api_host))
            if ip == "203.0.113.3":
                release.wait(10)
            return True

        def staying(instances):
            return frozenset(inst["name"] for inst in instances if inst["name"] != "west")

        with self.tiers(staying=staying) as seen, \
                mock.patch.object(reconciler, "attest", side_effect=attest), \
                mock.patch.object(reconciler, "DERIVED_RECHECK_SECONDS", 0.05):
            derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED,
                                                      deadline=reconciler.balancer._monotonic() + 30)
            began = time.monotonic()
            try:
                self.steps(derived)
                took = time.monotonic() - began
            finally:
                release.set()
            reconciler._end_run(reconciler._PROBES)
        self.assertLess(took, 5)
        written = self.written(seen)
        # Every probe passes here: each name has the two instances that stayed.
        for host in (*reconciler.NYTE_API_HOSTS, *reconciler.CONFIDENTIAL_HOSTS, *reconciler.TRUSTED_HOSTS):
            if f"{host}." in written:
                self.assertEqual(written[f"{host}."], ["203.0.113.1", "203.0.113.2"], host)
        self.assertIn(f"{reconciler.TRUSTED_HOSTS[0]}.", written)
        self.assertEqual([host for ip, host in seen.calls if ip == "203.0.113.3"], [reconciler.NYTE_API_HOSTS[0]])
        self.assertIn("reconcile: leaving ['west'] out of the NYTE names and every name after them",
                      seen.log.getvalue())
        # The read while it was out, the one before the write, and none for
        # it after: each later step reads only the others.
        self.assertEqual(seen.reads[0], ["central", "east", "west"])
        self.assertEqual(seen.reads[-2:], [["central", "east"], ["central", "east"]])

    def test_only_the_steps_a_pass_reaches_are_started(self) -> None:
        for nyte, host, signed, expected in (
                (False, "api.trustedrouter.com", self.SIGNED, {"confidential", "trusted"}),
                (True, "api.trustedrouter.com", [], {"nyte", "confidential"}),
                (True, "api.example.test", self.SIGNED, set())):
            with self.subTest(nyte=nyte, host=host, signed=signed), \
                    mock.patch.object(reconciler, "API_HOST", host), \
                    mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", nyte), \
                    mock.patch.object(reconciler, "attest", return_value=True):
                derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, signed)
                self.assertEqual(set(derived), expected)
                self.answered(derived)
                for probed in derived.values():
                    self.assertTrue(all(answer.done() for answer in probed.probes._answers[probed.tier].values()))

    def test_each_probe_started_ahead_is_handed_the_deadline(self) -> None:
        with self.tiers() as seen:
            derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED,
                                                      deadline=reconciler.balancer._monotonic() + 60)
            self.answered(derived)
            deadline = derived["nyte"].probes.deadline
        self.assertTrue(seen.ahead)
        self.assertEqual(set(seen.ahead), {(True, deadline)})

    def test_a_step_handed_fewer_instances_reads_only_theirs(self) -> None:
        fewer = [instance for instance in self.HEALTHY if instance["ip"] != "203.0.113.3"]
        with self.tiers() as seen:
            derived = self.started()
            ahead = len(seen.calls)
            self.steps(derived, fewer)
            self.assertEqual(len(seen.calls), ahead)
        written = self.written(seen)
        self.assertEqual(written[f"{reconciler.NYTE_API_HOSTS[0]}."], ["203.0.113.1", "203.0.113.2"])
        for host in (*reconciler.CONFIDENTIAL_HOSTS, *reconciler.TRUSTED_HOSTS, reconciler.NYTE_API_HOSTS[1]):
            if f"{host}." in written:
                self.assertEqual(written[f"{host}."], ["203.0.113.1"], host)
        self.assertEqual(seen.reads, [["central", "east"]] * 3)

    def test_stopped_probes_start_nothing_more_and_nothing_waits_on_them(self) -> None:
        release = threading.Event()
        calls: list[tuple[str, str]] = []
        lock = threading.Lock()

        def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
            with lock:
                calls.append((ip, api_host))
            release.wait(10)
            return True

        with self.tiers() as seen, mock.patch.object(reconciler, "attest", side_effect=attest):
            derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED, deadline=self.far())
            try:
                deadline = time.monotonic() + 5
                while len(calls) < len(self.HEALTHY):
                    self.assertLess(time.monotonic(), deadline)
                    time.sleep(0.005)
                reconciler.stop_derived_probes(derived)
            finally:
                release.set()
            for probed in derived.values():
                self.assertTrue(all(answer.cancelled() for answer in probed.probes._answers[probed.tier].values()))
            # A step of the job that reads them now writes nothing, and reads
            # nothing again: they were not all answered.
            with self.assertRaisesRegex(reconciler.StayingUnknown, "the probes started ahead were stopped"):
                reconciler.reconcile_nyte(self.HEALTHY, self.DIGEST, apply=True, probed=derived["nyte"])
            self.assertEqual(seen.reads, [])
            self.assertEqual(seen.records, [])
            reconciler._end_run(reconciler._PROBES)
        # Each instance finished the probe it had begun, its first NYTE name,
        # and started no other: each probe asks first.
        self.assertEqual(sorted(calls), sorted((instance["ip"], reconciler.NYTE_API_HOSTS[0])
                                               for instance in self.HEALTHY))

    def test_each_instance_probe_asks_before_each_attestation_whether_to_stop(self) -> None:
        for name, run, hosts in (
                ("nyte", lambda halted: reconciler._nyte_instance("203.0.113.1", self.DIGEST, halted),
                 reconciler.NYTE_API_HOSTS),
                ("policy", lambda halted: reconciler._policy_instance(
                    "203.0.113.1", self.DIGEST, reconciler.CONFIDENTIAL_HOSTS, halted),
                 reconciler.CONFIDENTIAL_HOSTS)):
            for after in range(len(hosts)):
                with self.subTest(probes=name, after=after):
                    calls: list[str] = []
                    with mock.patch.object(reconciler, "attest",
                                           side_effect=lambda ip, digest, api_host, **kwargs: (
                                               calls.append(api_host), True)[1]):
                        with self.assertRaises(reconciler.ProbesHalted):
                            run(lambda: len(calls) >= after)
                    self.assertEqual(calls, list(hosts[:after]))
            with self.subTest(probes=name, halted="never"), \
                    mock.patch.object(reconciler, "attest", return_value=True) as attest:
                self.assertEqual(len(run(lambda: False)), len(hosts))
                self.assertEqual(attest.call_count, len(hosts))

    def test_an_answer_that_lands_after_its_instance_was_dropped_or_stopped_is_dropped(self) -> None:
        # The race between drop() or stop() and a probe ending: whichever
        # comes first, the answer is cancelled and stays so, the chain ends
        # quietly, and the next tier is not probed.
        for how in ("drop", "stop"):
            for outcome in ("answers", "raises"):
                with self.subTest(how=how, outcome=outcome):
                    later: list[str] = []

                    def first(ip, halted):
                        if how == "drop":
                            probes.drop({ip})
                        else:
                            probes.stop()
                        if outcome == "raises":
                            raise RuntimeError("verifier broke")
                        return [(ip, True)]

                    def second(ip, halted):
                        reconciler._halt(halted)
                        later.append(ip)
                        return [(ip, True)]

                    probes = reconciler.DerivedProbes(self.HEALTHY[:1], [("first", first), ("second", second)],
                                                      mode="off", deadline=None)
                    probes._chain("203.0.113.1")
                    for name in ("first", "second"):
                        self.assertTrue(probes._answers[name]["203.0.113.1"].cancelled(), name)
                    self.assertEqual(later, [])

    def test_the_derived_steps_have_the_jobs_deadline_and_outside_the_job_none(self) -> None:
        self.assertEqual(reconciler.derived_deadline(1000.0), 1140.0)
        self.assertIsNone(reconciler.derived_deadline(None))
        # While answers are out, a step reads who is staying every 15 s.
        self.assertEqual(reconciler.DERIVED_RECHECK_SECONDS, 15.0)
        # main() hands the deadline, counted from when it began, to the probes
        # it starts ahead, and each of them is bounded by it.
        handed: list[object] = []
        bounds: dict[str, set] = {"NYTE": set(), "policy": set()}
        real = {"start": reconciler.start_derived_probes, "NYTE": reconciler._nyte_instance,
                "policy": reconciler._policy_instance}

        def start(*args, **kwargs):
            handed.append(kwargs["deadline"])
            return real["start"](*args, **kwargs)

        def probe(tier):
            def probe_instance(*args):
                bounds[tier].add((reconciler._CALL.deadline, reconciler._CALL.phase))
                return real[tier](*args)
            return probe_instance

        with mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                mock.patch.object(reconciler, "start_derived_probes", side_effect=start), \
                mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "_nyte_instance", probe("NYTE")), \
                mock.patch.object(reconciler, "_policy_instance", probe("policy")):
            for job, deadline in ((True, 1140.0), (False, None)):
                result = run_reconcile(pending=frozenset(), job=job)
                self.assertEqual(result.code, 0, result.log)
                for tier, seen in bounds.items():
                    self.assertEqual(seen, {(deadline, "the derived phase")}, tier)
                    seen.clear()
        self.assertEqual(handed, [1140.0, None])

    def test_with_no_tier_to_probe_nothing_is_started(self) -> None:
        # Another API host has none of these names.
        with mock.patch.object(reconciler, "API_HOST", "api.example.test"), \
                mock.patch.object(reconciler, "_background", side_effect=AssertionError("started threads")):
            self.assertEqual(reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED), {})

    def test_a_step_whose_instances_were_all_dropped_reads_nothing_again(self) -> None:
        with self.tiers() as seen:
            derived = self.started()
            derived["nyte"].probes.drop({inst["ip"] for inst in self.HEALTHY})
            self.assertEqual(derived["confidential"].probes.read("confidential", self.HEALTHY), [])
        self.assertEqual(seen.reads, [])

    def test_in_the_job_a_failed_read_of_who_is_staying_ends_every_later_step_without_another(self) -> None:
        def staying(instances):
            raise reconciler.StayingUnknown("could not read again which instances are still running and staying")

        with self.tiers(staying=staying) as seen:
            derived = self.started(deadline=self.far())
            for step, args in ((reconciler.reconcile_nyte, (self.DIGEST,)),
                               (reconciler.reconcile_confidential, (self.DIGEST,)),
                               (reconciler.reconcile_trusted, (self.SIGNED,))):
                tier = {reconciler.reconcile_nyte: "nyte", reconciler.reconcile_confidential: "confidential",
                        reconciler.reconcile_trusted: "trusted"}[step]
                with self.assertRaisesRegex(reconciler.StayingUnknown, "could not read again"):
                    step(self.HEALTHY, *args, apply=True, probed=derived[tier])
        self.assertEqual(seen.records, [])
        self.assertEqual(len(seen.reads), 1)

    def test_a_failed_read_of_who_is_staying_is_kept_and_asked_for_under_the_lock(self) -> None:
        # The steps keep it, and the regional probes' thread asks for it too
        # (check_used).
        seen: list[tuple[str, bool]] = []

        class Watched(reconciler.DerivedProbes):
            kept: Exception | None = None

            @property
            def _unknown(self) -> Exception | None:
                seen.append(("asked for", self._lock.locked()))
                return self.kept

            @_unknown.setter
            def _unknown(self, error: Exception | None) -> None:
                if error is not None:
                    seen.append(("kept", self._lock.locked()))
                self.kept = error

        with mock.patch.object(reconciler, "instances_staying", side_effect=reconciler.StayingUnknown("unknown")):
            probes = Watched(self.HEALTHY, [("nyte", lambda ip, halted: [ip])], mode="off", deadline=None)
            probes.start()
            # No other thread has the lock from here on.
            self.assertTrue(probes.wait_ended(reconciler.balancer._monotonic() + 10))
            probes.check_used()
            self.assertRaises(reconciler.StayingUnknown, probes.read, "nyte", self.HEALTHY)
            self.assertRaises(reconciler.StayingUnknown, probes.check_used)
            self.assertRaises(reconciler.StayingUnknown, probes.read, "nyte", self.HEALTHY)
        self.assertEqual(set(seen), {("asked for", True), ("kept", True)})
        self.assertEqual([what for what, _held in seen].count("kept"), 1)

    def test_outside_the_job_a_failed_read_of_who_is_staying_has_each_step_probe_for_itself(self) -> None:
        # The NYTE step's read fails: no answer of the probes started ahead,
        # which all passed, is used. Each step probes every instance where it
        # writes, as it did before any were started ahead, and writes what it
        # finds then: east answers no more. No step after reads again.
        failed = threading.Event()

        def staying(instances):
            failed.set()
            raise reconciler.StayingUnknown("could not read again which instances are still running and staying")

        with self.tiers(refuses=(), staying=staying) as seen:
            answer = reconciler.attest

            def attest(ip, *args, **kwargs):
                return answer(ip, *args, **kwargs) and not (failed.is_set() and ip == "203.0.113.1")

            with mock.patch.object(reconciler, "attest", side_effect=attest):
                derived = self.started()
                ahead = sorted(seen.calls)
                self.steps(derived)
        self.assertEqual(len(seen.reads), 1)
        self.assertEqual(sorted(seen.calls), sorted(ahead * 2))
        # Those of each step's own are not stopped, nor cut short.
        self.assertEqual(sorted(seen.ahead), [(False, None)] * len(ahead) + [(True, None)] * len(ahead))
        self.assertEqual(len(seen.records), len(reconciler.NYTE_API_HOSTS) + 2 + len(reconciler.TRUSTED_GCP_ZONES))
        for name, ips in self.written(seen).items():
            self.assertEqual(ips, ["203.0.113.2", "203.0.113.3"], name)
        for tier in derived:
            self.assertIn("reconcile: could not read again which instances are still running and staying; not "
                          f"using the {tier} probes started ahead, probing now\n", seen.log.getvalue())

    def test_outside_the_job_a_failed_read_stops_the_probes_started_ahead(self) -> None:
        # They would hold the addresses, and spend the attestations, that the
        # steps' own probes need.
        halted: list[str] = []
        release = threading.Event()
        # Every chain is at its first confidential probe when the read fails.
        there = threading.Barrier(len(self.HEALTHY) + 1, timeout=10)

        def staying(instances):
            there.wait()
            raise reconciler.StayingUnknown("could not read again which instances are still running and staying")

        with self.tiers(staying=staying) as seen:
            answer = reconciler.attest

            def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
                if api_host in reconciler.CONFIDENTIAL_HOSTS and "halted" in kwargs:
                    there.wait()
                    release.wait(10)
                    if kwargs["halted"]():
                        halted.append(ip)
                        raise reconciler.ProbesHalted(ip)
                return answer(ip, digest, api_host, **kwargs)

            with mock.patch.object(reconciler, "attest", side_effect=attest), \
                    mock.patch.object(reconciler, "DERIVED_RECHECK_SECONDS", 5.0):
                derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED)
                try:
                    reconciler.reconcile_nyte(self.HEALTHY, self.DIGEST, apply=True, probed=derived["nyte"])
                finally:
                    release.set()
                self.assertTrue(derived["nyte"].probes.wait_ended(reconciler.balancer._monotonic() + 5))
        self.assertEqual(sorted(halted), [inst["ip"] for inst in self.HEALTHY])
        self.assertEqual({call[2] for call in seen.calls}, set(reconciler.NYTE_API_HOSTS))

    def test_outside_the_job_whoever_a_read_found_gone_stays_out_after_one_that_fails(self) -> None:
        # The NYTE step's read answers: east is gone. The confidential step's
        # fails, and takes nobody out: each step after probes the other two,
        # and not east, though it still answers.
        reads = iter(range(2))

        def staying(instances):
            if next(reads):
                raise reconciler.StayingUnknown("could not read again which instances are still running and staying")
            return frozenset({"central", "west"})

        with self.tiers(refuses=(), staying=staying) as seen:
            derived = self.started()
            del seen.calls[:]
            self.steps(derived)
        self.assertEqual(seen.reads, [["central", "east", "west"], ["central", "west"]])
        self.assertEqual({(call[0], call[2]) for call in seen.calls},
                         {(ip, host) for ip in ("203.0.113.2", "203.0.113.3")
                          for host in (*reconciler.CONFIDENTIAL_HOSTS, *reconciler.TRUSTED_HOSTS)})
        for name, ips in self.written(seen).items():
            self.assertEqual(ips, ["203.0.113.2", "203.0.113.3"], name)

    def test_in_the_job_after_a_failed_read_a_later_step_waits_for_none_of_its_answers(self) -> None:
        # They would be dropped unread: the step ends at once.
        release = threading.Event()

        def staying(instances):
            raise reconciler.StayingUnknown("could not read again which instances are still running and staying")

        with self.tiers(staying=staying):
            answer = reconciler.attest

            def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
                if api_host in reconciler.CONFIDENTIAL_HOSTS:
                    release.wait(10)
                return answer(ip, digest, api_host, **kwargs)

            with mock.patch.object(reconciler, "attest", side_effect=attest), \
                    mock.patch.object(reconciler, "DERIVED_RECHECK_SECONDS", 5.0):
                derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED,
                                                          deadline=self.far())
                try:
                    concurrent.futures.wait(derived["nyte"].probes._answers["nyte"].values(), timeout=10)
                    with self.assertRaisesRegex(reconciler.StayingUnknown, "could not read again"):
                        reconciler.reconcile_nyte(self.HEALTHY, self.DIGEST, apply=True, probed=derived["nyte"])
                    began = time.monotonic()
                    with self.assertRaisesRegex(reconciler.StayingUnknown, "could not read again"):
                        reconciler.reconcile_confidential(self.HEALTHY, self.DIGEST, apply=True,
                                                          probed=derived["confidential"])
                    took = time.monotonic() - began
                finally:
                    release.set()
        self.assertLess(took, 1.0)

    def test_answers_not_in_by_the_deadline_end_the_step_by_it_and_nothing_is_written(self) -> None:
        release = threading.Event()

        def attest(ip, digest, api_host=reconciler.API_HOST, **kwargs):
            if ip == "203.0.113.3":
                release.wait(10)
            return True

        with self.tiers() as seen, mock.patch.object(reconciler, "attest", side_effect=attest), \
                mock.patch.object(reconciler, "DERIVED_RECHECK_SECONDS", 0.05):
            derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED,
                                                      deadline=reconciler.balancer._monotonic() + 0.4)
            began = time.monotonic()
            try:
                for step, tier in ((reconciler.reconcile_nyte, "nyte"),
                                   (reconciler.reconcile_confidential, "confidential")):
                    with self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                                "^the derived phase reached its deadline before the "
                                                f"{tier} probes were all answered$"):
                        step(self.HEALTHY, self.DIGEST, apply=True, probed=derived[tier])
                took = time.monotonic() - began
            finally:
                release.set()
        self.assertGreater(took, 0.3)
        self.assertLess(took, 3)
        self.assertEqual(seen.records, [])
        # It read again while west was out; west is still staying.
        self.assertTrue(seen.reads)
        self.assertTrue(all(read == ["central", "east", "west"] for read in seen.reads))


class VerifierProcessGroupTests(unittest.TestCase):
    """attest() runs the verifier through `uv run`, which starts it as a
    child of its own and cannot pass on a SIGKILL. A probe that its
    deadline or its own timeout cuts short leaves nothing of the verifier
    running once attest() has given back its start and its address."""

    # Like `uv run`: the verifier is this one's child, which it waits for.
    # Run once without a file to write to, it only starts and exits.
    WRAPPER = ("#!/bin/sh\n[ -n \"$VERIFIER_PID_FILE\" ] || exit 0\n"
               "sleep 60 &\necho $! > \"$VERIFIER_PID_FILE\"\nwait\n")
    # The probe's deadline, or its own timeout: well after the stub has
    # started and written down its verifier, on a busy machine too.
    CUT = 2.0

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.bin = Path(folder.name)
        uv = self.bin / "uv"
        uv.write_text(self.WRAPPER)
        uv.chmod(0o755)
        self.pid_file = self.bin / "verifier.pid"
        self.limiter = reconciler.ProbeLimiter(per_minute=60_000, in_flight=4)
        self.limiter.register(located(("203.0.113.1", "us-east4")))
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.dict(os.environ, {
            **os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ.get('PATH', '')}",
            "VERIFIER_PID_FILE": str(self.pid_file)}))
        stack.enter_context(mock.patch.object(reconciler, "_PROBES", self.limiter))
        # A real process, the stub `uv` above, on purpose, through the real
        # _run_verifier.
        stack.enter_context(mock.patch.object(subprocess, "run", REAL_RUN))
        stack.enter_context(mock.patch.object(subprocess, "Popen", REAL_POPEN))
        stack.enter_context(mock.patch.object(reconciler, "_run_verifier", REAL_RUN_VERIFIER))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.addCleanup(stack.close)
        self.addCleanup(self.limiter.close)
        ctrl_c_raises(self)
        # The first start of a new executable can be slow (the system checks
        # it); pay for it here, not inside the probe's time.
        REAL_RUN([str(uv)], env={**os.environ, "VERIFIER_PID_FILE": ""}, check=True, timeout=60)

    def verifier(self) -> int:
        deadline = time.monotonic() + 20
        while not (self.pid_file.exists() and self.pid_file.read_text().strip()):
            self.assertLess(time.monotonic(), deadline, "the verifier never started")
            time.sleep(0.01)
        pid = int(self.pid_file.read_text())
        # A failed assertion must not leave it running.
        self.addCleanup(self.stop, pid)
        return pid

    @staticmethod
    def stop(pid: int) -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, 9)

    @staticmethod
    def gone(pid: int) -> bool:
        # Killed, it is reaped by whoever it passed to when its parent died;
        # before the limit (VERIFIER_LIMIT_GRACE_SECONDS) could have ended it.
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return True
            time.sleep(0.01)
        return False

    def assert_ended(self, process: subprocess.Popen) -> None:
        """`uv` reaped, its output closed, and the probe's start and address given back."""
        self.assertIsNotNone(process.returncode, "uv was left unreaped")
        self.assertTrue(process.stdout.closed and process.stderr.closed, "its output was left open")
        self.assertEqual((self.limiter._running, self.limiter._busy), (0, set()))

    def test_a_probe_its_deadline_cuts_short_leaves_no_verifier_running(self) -> None:
        with reconciler._calls_until(reconciler.balancer._monotonic() + self.CUT), \
                self.assertRaises(reconciler.DeadlineExceeded):
            reconciler.attest("203.0.113.1", "sha256:release")
        self.assertEqual((self.limiter._running, self.limiter._busy), (0, set()))
        self.assertTrue(self.gone(self.verifier()), "the verifier outlived its probe")

    def test_a_probe_that_runs_to_its_own_timeout_leaves_no_verifier_running(self) -> None:
        with mock.patch.object(reconciler, "ATTESTATION_TIMEOUT_SECONDS", self.CUT):
            self.assertFalse(reconciler.attest("203.0.113.1", "sha256:release"))
        self.assertEqual(self.limiter.ran_to_timeout(), frozenset({"203.0.113.1"}))
        self.assertEqual((self.limiter._running, self.limiter._busy), (0, set()))
        self.assertTrue(self.gone(self.verifier()), "the verifier outlived its probe")

    def test_a_verifier_that_answers_is_read_as_before(self) -> None:
        for code, healthy in ((0, True), (1, False)):
            with self.subTest(code=code):
                (self.bin / "uv").write_text(f"#!/bin/sh\necho checked\nexit {code}\n")
                self.assertIs(reconciler.attest("203.0.113.1", "sha256:release"), healthy)

    def test_a_verifier_that_cannot_start_is_unhealthy(self) -> None:
        verifier = self.bin / "verifier"
        verifier.write_text("#!/bin/sh\nexit 0\n")
        verifier.chmod(0o644)
        with mock.patch.object(reconciler, "verifier_command", return_value=[str(verifier)]), \
                contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertIs(reconciler.attest("203.0.113.1", "sha256:release"), False)
        self.assertEqual((self.limiter._running, self.limiter._busy), (0, set()))
        # Logged as it was before its group had a leader that starts it.
        self.assertIn("[probe-error]", log.getvalue())
        self.assertIn(f"PermissionError: [Errno 13] Permission denied: '{verifier}'", log.getvalue())

    INSTANCE = located(("203.0.113.1", "us-east4"))[0]
    # Like `uv run`, a verifier that answers once the test lets it (the file
    # named by VERIFIER_RELEASE exists), and never by itself.
    HELD = ("#!/bin/sh\n(while [ ! -e \"$VERIFIER_RELEASE\" ]; do sleep 0.05; done) &\n"
            "echo $! > \"$VERIFIER_PID_FILE\"\nwait\necho checked\n")
    # The probe's timeout, and the verifier's limit after it, in the tests of
    # what a Ctrl-C or a refused kill leaves: each far enough after what comes
    # before it (the verifier's start, the timeout) for a busy machine.
    TIMEOUT, GRACE = 4.0, 3.0

    @staticmethod
    def ctrl_c(count: int) -> None:
        for _ in range(count):
            os.kill(os.getpid(), signal.SIGINT)
            # Its handler has run by the end of this.
            time.sleep(0.05)

    def started(self) -> bool:
        """The verifier runs, and has written down its pid."""
        return self.pid_file.exists() and self.pid_file.read_text().strip() != ""

    def running(self, pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        return True

    def ended_before(self, pid: int, limit: float) -> bool:
        """`pid` has ended, and before `limit` (time.monotonic): read in this
        order, so a check that runs late cannot call a limit's kill early."""
        return not self.running(pid) and time.monotonic() < limit

    def end_driver(self, driver: subprocess.Popen) -> None:
        if driver.poll() is None:
            driver.kill()
        driver.wait()
        for pipe in (driver.stdout, driver.stderr):
            if pipe is not None:
                pipe.close()

    def check_limits(self, left: list[tuple[str, int, float, float]]) -> None:
        """Each verifier a Ctrl-C left to its limit still runs until then, and
        is gone once it has passed. `left`: its name, its pid, and the
        earliest and the latest its limit can be (time.monotonic)."""
        for name, verifier, earliest, latest in left:
            with self.subTest(name=name, check="limit"):
                time.sleep(max(0.0, earliest - 0.5 - time.monotonic()))
                self.assertFalse(self.ended_before(verifier, earliest), "the verifier was ended before its limit")
                self.assertTrue(self.gone_by(verifier, latest + 10.0), "the verifier outlived its limit")

    def gone_by(self, pid: int, deadline: float) -> bool:
        """True once `pid` has ended and been reaped, by `deadline` (time.monotonic) at most."""
        while time.monotonic() < deadline:
            if not self.running(pid):
                return True
            time.sleep(0.01)
        return not self.running(pid)

    def left(self, process: subprocess.Popen) -> None:
        """For a probe whose kill a Ctrl-C cut short: the group's leader is
        reaped, and its output closed, by the end of the test."""
        def reap() -> None:
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=20)
            for pipe in (process.stdout, process.stderr):
                if pipe is not None:
                    pipe.close()
        self.addCleanup(reap)

    def test_a_ctrl_c_while_a_probe_waits_is_raised_at_once_and_ends_the_verifier_first(self) -> None:
        # The verifier would run for a minute, and its probe waits 30 s for
        # it: a Ctrl-C, sent once the verifier runs and the probe waits, is
        # raised there, once its group is killed, its leader reaped and its
        # output closed.
        made: list[subprocess.Popen] = []
        waiting = threading.Event()

        class Made(REAL_POPEN):
            def __init__(self, *args, **kwargs) -> None:
                super().__init__(*args, **kwargs)
                made.append(self)

            def communicate(self, *args, **kwargs):
                waiting.set()
                return super().communicate(*args, **kwargs)

        sent = ctrl_c_when(self, lambda: waiting.is_set() and self.started())
        with mock.patch.object(subprocess, "Popen", Made), self.assertRaises(KeyboardInterrupt):
            reconciler.attest("203.0.113.1", "sha256:release")
        self.assertLess(time.monotonic() - sent[0], 15.0, "the Ctrl-C was not raised where it landed")
        self.assert_ended(made[0])
        self.assertTrue(self.gone(self.verifier()), "the verifier outlived its probe")

    def test_a_ctrl_c_that_cuts_the_kill_short_leaves_the_verifier_to_its_limit(self) -> None:
        # A Ctrl-C raised where it lands can leave nothing in the reconciler
        # to kill the verifier: one that lands in Popen(), after the group
        # has started and before Popen() returns it, or a second one that
        # lands as the kill begins, before it is sent. The group's leader
        # kills it then, at the probe's timeout and the grace after it, from
        # its start, and nothing waits for it meanwhile. One that lands in
        # the drain comes after the kill.
        # The bound as stated: no verifier runs past 35 s from its start.
        self.assertEqual(reconciler.ATTESTATION_TIMEOUT_SECONDS + reconciler.VERIFIER_LIMIT_GRACE_SECONDS, 35.0)
        test = self
        left: list[tuple[str, int, float, float]] = []
        for where in ("in Popen()", "before the kill", "in the kill", "in the drain"):
            with self.subTest(where=where):
                made: list[subprocess.Popen] = []
                started: list[float] = []
                waiting = threading.Event()

                class Interrupted(REAL_POPEN):
                    def __init__(self, *args, **kwargs) -> None:
                        started.append(time.monotonic())
                        super().__init__(*args, **kwargs)
                        self.calls = 0
                        made.append(self)
                        if where == "in Popen()":
                            test.verifier()
                            raise KeyboardInterrupt

                    def communicate(self, *args, **kwargs):
                        self.calls += 1
                        waiting.set()
                        if where == "in the drain" and self.calls == 2:
                            test.ctrl_c(1)
                        return super().communicate(*args, **kwargs)

                real_end = reconciler._end_verifier

                def end(process: subprocess.Popen) -> None:
                    if where == "before the kill":
                        test.ctrl_c(1)
                    real_end(process)

                self.pid_file.unlink(missing_ok=True)
                if where != "in Popen()":
                    ctrl_c_when(self, lambda waiting=waiting: waiting.is_set() and self.started())
                # A second Ctrl-C that lands as the kill is made, before it.
                kill = mock.patch.object(os, "killpg", side_effect=lambda *_: test.ctrl_c(1)) \
                    if where == "in the kill" else contextlib.nullcontext()
                with mock.patch.object(subprocess, "Popen", Interrupted), \
                        mock.patch.object(reconciler, "_end_verifier", end), kill, \
                        mock.patch.object(reconciler, "ATTESTATION_TIMEOUT_SECONDS", self.TIMEOUT), \
                        mock.patch.object(reconciler, "VERIFIER_LIMIT_GRACE_SECONDS", self.GRACE), \
                        self.assertRaises(KeyboardInterrupt):
                    reconciler.attest("203.0.113.1", "sha256:release")
                raised = time.monotonic()
                self.left(made[0])
                verifier = self.verifier()
                # Raised where it landed, not once the probe, or the
                # verifier's limit, was over.
                self.assertLess(raised, started[0] + self.TIMEOUT, "the Ctrl-C was not raised where it landed")
                self.assertEqual((self.limiter._running, self.limiter._busy), (0, set()))
                if where == "in the drain":
                    self.assertTrue(self.gone(verifier), "the verifier outlived its kill")
                    continue
                limit = self.TIMEOUT + self.GRACE
                self.assertFalse(self.ended_before(verifier, started[0] + limit),
                                 "something but its limit ended the verifier")
                # Its leader's limit counts from its own start, after Popen()
                # began and before the verifier was seen.
                left.append((where, verifier, started[0] + limit, time.monotonic() + limit))
        self.check_limits(left)

    def test_a_kill_that_is_refused_waits_for_nothing(self) -> None:
        # The kill is refused while the verifier runs: the probe's timeout is
        # still its own, at once, and the verifier ends at its limit.
        self.pid_file.unlink(missing_ok=True)
        with mock.patch.object(os, "killpg", side_effect=PermissionError), \
                mock.patch.object(reconciler, "ATTESTATION_TIMEOUT_SECONDS", self.TIMEOUT), \
                mock.patch.object(reconciler, "VERIFIER_LIMIT_GRACE_SECONDS", self.GRACE):
            began = time.monotonic()
            self.assertFalse(reconciler.attest("203.0.113.1", "sha256:release"))
            answered = time.monotonic()
        self.assertEqual(self.limiter.ran_to_timeout(), frozenset({"203.0.113.1"}))
        # Waited for, the verifier would hold it until that limit, or later.
        self.assertLess(answered, began + self.TIMEOUT + self.GRACE,
                        "the probe waited for the verifier it could not kill")
        verifier = self.verifier()
        self.assertFalse(self.ended_before(verifier, began + self.TIMEOUT + self.GRACE),
                         "something but its limit ended the verifier")
        self.check_limits([("refused", verifier, began + self.TIMEOUT + self.GRACE,
                            time.monotonic() + self.TIMEOUT + self.GRACE)])

    # A reconciler that runs one probe and waits; a Ctrl-C from a terminal
    # reaches every process of its foreground group: this one and what it
    # started in that group, never the verifier's (a session of its own).
    DRIVER = DRIVER_START + textwrap.dedent("""
        r.ATTESTATION_TIMEOUT_SECONDS, r.VERIFIER_LIMIT_GRACE_SECONDS = float(sys.argv[2]), float(sys.argv[3])
        if sys.argv[4]:
            real_end = r._end_verifier
            def end(process):
                # A kill that takes a while: a second Ctrl-C lands in it.
                open(sys.argv[4], "w").close()
                time.sleep(30)
                real_end(process)
            r._end_verifier = end
        r._run_verifier(["uv"], timeout=r.ATTESTATION_TIMEOUT_SECONDS)
    """)

    def test_a_terminal_ctrl_c_and_a_lost_reconciler_leave_no_verifier_past_its_limit(self) -> None:
        # The signals a terminal sends, to the whole foreground group. Once:
        # the reconciler ends at once, its verifier first. Twice, the second
        # in the kill: the reconciler ends at once, and the verifier at its
        # limit. The reconciler killed (SIGKILL): the verifier at its limit.
        left: list[tuple[str, int, float, float]] = []
        for how in ("Ctrl-C", "Ctrl-C twice", "SIGKILL"):
            with self.subTest(how=how):
                self.pid_file.unlink(missing_ok=True)
                killing = self.bin / "killing"
                killing.unlink(missing_ok=True)
                # Once, its probe's timeout is far off: only the Ctrl-C ends it soon.
                timeout = 30.0 if how == "Ctrl-C" else self.TIMEOUT
                began = time.monotonic()
                driver = REAL_POPEN(
                    [sys.executable, "-c", self.DRIVER, str(SCRIPT), str(timeout), str(self.GRACE),
                     str(killing) if how == "Ctrl-C twice" else ""],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                    text=True, start_new_session=True)
                self.addCleanup(self.end_driver, driver)
                verifier = self.verifier()
                seen = time.monotonic()
                signalled = time.monotonic()
                if how == "SIGKILL":
                    os.kill(driver.pid, signal.SIGKILL)
                else:
                    os.killpg(driver.pid, signal.SIGINT)
                    if how == "Ctrl-C twice":
                        deadline = time.monotonic() + 20
                        while not killing.exists():
                            self.assertLess(time.monotonic(), deadline, "the kill never began")
                            time.sleep(0.01)
                        os.killpg(driver.pid, signal.SIGINT)
                        signalled = time.monotonic()
                _, error = driver.communicate(timeout=60)
                ended = time.monotonic()
                if how == "SIGKILL":
                    self.assertEqual(driver.returncode, -signal.SIGKILL)
                else:
                    # Python ends a process that a KeyboardInterrupt ends with SIGINT.
                    self.assertEqual(driver.returncode, -signal.SIGINT, error)
                    self.assertIn("KeyboardInterrupt", error)
                    self.assertLess(ended - signalled, 15.0, "the Ctrl-C was not raised where it landed")
                if how == "Ctrl-C":
                    self.assertTrue(self.gone(verifier), "the verifier outlived its probe")
                    continue
                limit = timeout + self.GRACE
                self.assertFalse(self.ended_before(verifier, began + limit),
                                 "something but its limit ended the verifier")
                # Its leader's limit counts from its own start: after the
                # driver's, before the verifier was seen.
                left.append((how, verifier, began + limit, seen + limit))
        self.check_limits(left)

    def test_in_the_first_round_a_ctrl_c_leaves_no_verifier_running(self) -> None:
        # The round's probes run on its pool's threads, which a Ctrl-C never
        # interrupts: one Ctrl-C is raised once the pool has ended, its probe
        # answered; a second, in the pool's join, is raised at once, and the
        # probe's thread still ends the probe (its own kill, its timeout).
        release = self.bin / "release"
        (self.bin / "uv").write_text(self.HELD)
        for count in (1, 2):
            with self.subTest(count=count), joins_begun() as joins, \
                    mock.patch.dict(os.environ, {"VERIFIER_RELEASE": str(release)}):
                self.pid_file.unlink(missing_ok=True)
                release.unlink(missing_ok=True)
                # The first once the verifier runs, so the round waits for
                # it; with one, the verifier is then let go, and answers. The
                # second once the round's pool is joined.
                ready = [self.started] + ([lambda joins=joins: bool(joins)] if count == 2 else [])
                ctrl_c_when(self, *ready, then=release.touch if count == 1 else None)
                with self.assertRaises(KeyboardInterrupt):
                    reconciler._attest_instances([self.INSTANCE], "sha256:release")
                verifier = self.verifier()
                if count == 2:
                    # It never ends by itself, and its probe's timeout is far off.
                    self.assertTrue(self.running(verifier), "the second Ctrl-C waited for the probe")
                    release.touch()
                self.assertTrue(self.gone_by(verifier, time.monotonic() + 10), "the verifier outlived its round")
                deadline = time.monotonic() + 10
                while (self.limiter._running, self.limiter._busy) != (0, set()):
                    self.assertLess(time.monotonic(), deadline, "the probe never gave back its start")
                    time.sleep(0.01)

    def test_a_verifier_reaped_before_a_ctrl_c_is_sent_no_signal(self) -> None:
        # communicate() waits a moment for the process after a Ctrl-C, and
        # reaps it if it ends meanwhile: its pid, the group's id, may then be
        # another process's, and nothing may be sent to it.
        made: list[subprocess.Popen] = []

        class ReapedThenInterrupted(REAL_POPEN):
            def __init__(self, *args, **kwargs) -> None:
                super().__init__(*args, **kwargs)
                made.append(self)

            def communicate(self, *args, **kwargs):
                answer = super().communicate(*args, **kwargs)
                if len(made) == 1 and not hasattr(self, "interrupted"):
                    self.interrupted = True
                    raise KeyboardInterrupt
                return answer

        (self.bin / "uv").write_text("#!/bin/sh\necho checked\n")
        with mock.patch.object(subprocess, "Popen", ReapedThenInterrupted), \
                mock.patch.object(os, "killpg") as killpg, self.assertRaises(KeyboardInterrupt):
            reconciler.attest("203.0.113.1", "sha256:release")
        killpg.assert_not_called()
        self.assert_ended(made[0])

    def test_output_that_is_not_utf8_is_read_not_raised(self) -> None:
        # Decoding follows the reap: a decoding error would come once the
        # group's id may be another's, and attest() would not catch it.
        uv = self.bin / "uv"
        uv.write_text("#!/bin/sh\nprintf 'checked \\377\\342\\202'\nprintf '\\342' >&2\n")
        with mock.patch.object(os, "killpg") as killpg:
            self.assertIs(reconciler.attest("203.0.113.1", "sha256:release"), True)
            result = REAL_RUN_VERIFIER([str(uv)], timeout=10)
        killpg.assert_not_called()
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (0, "checked \ufffd\ufffd", "\ufffd"))

    def test_a_character_the_timeout_cut_in_half_is_still_a_timeout(self) -> None:
        (self.bin / "uv").write_text(self.WRAPPER.replace(
            "wait\n", "printf 'checked \\342\\202'\nprintf '\\342' >&2\nwait\n"))
        with mock.patch.object(reconciler, "ATTESTATION_TIMEOUT_SECONDS", self.CUT):
            self.assertFalse(reconciler.attest("203.0.113.1", "sha256:release"))
        self.assertEqual(self.limiter.ran_to_timeout(), frozenset({"203.0.113.1"}))
        self.assertEqual((self.limiter._running, self.limiter._busy), (0, set()))
        self.assertTrue(self.gone(self.verifier()), "the verifier outlived its probe")

    def test_a_drain_that_fails_or_is_interrupted_still_closes_the_output_and_reaps(self) -> None:
        for how in ("OSError", "Ctrl-C"):
            with self.subTest(how=how):
                made: list[subprocess.Popen] = []

                class DrainFails(REAL_POPEN):
                    def __init__(self, *args, **kwargs) -> None:
                        super().__init__(*args, **kwargs)
                        self.calls = 0
                        made.append(self)

                    def communicate(self, *args, **kwargs):
                        self.calls += 1
                        if self.calls == 2:
                            # The drain, once the group is killed.
                            if how == "OSError":
                                raise OSError("the output could not be read")
                            os.kill(os.getpid(), signal.SIGINT)
                        return super().communicate(*args, **kwargs)

                self.pid_file.unlink(missing_ok=True)
                with mock.patch.object(subprocess, "Popen", DrainFails), \
                        mock.patch.object(reconciler, "ATTESTATION_TIMEOUT_SECONDS", self.CUT):
                    if how == "OSError":
                        # Still the probe's own timeout.
                        self.assertFalse(reconciler.attest("203.0.113.1", "sha256:release"))
                        self.assertEqual(self.limiter.ran_to_timeout(), frozenset({"203.0.113.1"}))
                    else:
                        with self.assertRaises(KeyboardInterrupt):
                            reconciler.attest("203.0.113.1", "sha256:release")
                self.assert_ended(made[0])
                self.assertTrue(self.gone(self.verifier()), "the verifier outlived its probe")

    def test_a_ctrl_c_interrupts_the_main_thread_alone(self) -> None:
        # Python runs a signal's handler on the main thread alone, so a
        # verifier run on a pool thread (every instance probe's) is never
        # interrupted: after a Ctrl-C its probe ends as it would have, at
        # its answer or its timeout.
        uv = self.bin / "uv"
        uv.write_text("#!/bin/sh\nsleep 0.5\necho checked\n")
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            running = pool.submit(REAL_RUN_VERIFIER, [str(uv)], timeout=10)
            time.sleep(0.1)
            with self.assertRaises(KeyboardInterrupt):
                os.kill(os.getpid(), signal.SIGINT)
                time.sleep(5)
            result = running.result(timeout=10)
        self.assertEqual((result.returncode, result.stdout), (0, "checked\n"))

    def test_the_verifier_reads_none_of_the_reconcilers_input(self) -> None:
        # Run from a terminal, a verifier reading its input would take what
        # the operator types. Here the reconciler's input has a line waiting.
        uv = self.bin / "uv"
        uv.write_text('#!/bin/sh\nread line\necho "read:$line"\n')
        read, write = os.pipe()
        os.write(write, b"typed\n")
        os.close(write)
        saved = os.dup(0)
        try:
            os.dup2(read, 0)
            result = REAL_RUN_VERIFIER([str(uv)], timeout=10)
        finally:
            os.dup2(saved, 0)
            os.close(saved)
            os.close(read)
        self.assertEqual(result.stdout, "read:\n")


class ProbesAheadThroughTheLimiterTests(unittest.TestCase):
    """The probes started ahead, through the real limiter and the real
    attest(), with only the verifier faked: a probe that is waiting for its
    start when its instance is dropped or every probe is stopped starts no
    verifier, and nothing queued behind it waits for it; a probe the
    deadline cuts short is no answer."""

    HEALTHY = DerivedProbeTests.HEALTHY
    DIGEST = DerivedProbeTests.DIGEST
    SIGNED = DerivedProbeTests.SIGNED

    def setUp(self) -> None:
        self.limiter = reconciler.ProbeLimiter(per_minute=60_000, in_flight=32)
        self.limiter.register(self.HEALTHY)
        self.ran: list[tuple[str, str]] = []
        self.lock = threading.Lock()
        stack = contextlib.ExitStack()
        stack.enter_context(mock.patch.object(reconciler, "_PROBES", self.limiter))
        stack.enter_context(mock.patch.object(reconciler, "API_HOST", "api.trustedrouter.com"))
        stack.enter_context(mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True))
        stack.enter_context(mock.patch.object(reconciler, "known_enclave_regions",
                                              return_value={inst["region"] for inst in self.HEALTHY}))
        stack.enter_context(mock.patch.object(reconciler, "REGIONAL_SUFFIX", "quillrouter.com"))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.addCleanup(stack.close)
        self.addCleanup(self.limiter.close)

    def verifier(self, hang: str | None = None):
        """The verifier: each run recorded as (address, server name); the
        address `hang` runs to its timeout."""
        def run(argv, timeout=None, **kwargs):
            ip, host = argv[argv.index("--connect-ip") + 1], argv[argv.index("--api-host") + 1]
            with self.lock:
                self.ran.append((ip, host))
            if ip == hang:
                time.sleep(timeout)
                raise subprocess.TimeoutExpired(argv, timeout)
            return mock.Mock(returncode=0, stdout="", stderr="")
        return mock.patch.object(reconciler.subprocess, "run", side_effect=run)

    def holding(self, ips: list[str]):
        """Hold each of `ips` in the limiter, as a probe of another round
        would, until the returned event is set."""
        release, held = threading.Event(), threading.Barrier(len(ips) + 1, timeout=5)

        def hold(ip: str) -> None:
            with self.limiter.slot(ip):
                held.wait()
                release.wait(10)

        threads = [threading.Thread(target=hold, args=(ip,)) for ip in ips]
        for thread in threads:
            thread.start()
        held.wait()
        self.addCleanup(lambda: (release.set(), [thread.join(5) for thread in threads]))
        return release

    def waiting(self) -> set[str]:
        with self.limiter._condition:
            return set(self.limiter._waiting.values())

    def until(self, condition, what: str) -> None:
        deadline = time.monotonic() + 5
        while not condition():
            self.assertLess(time.monotonic(), deadline, what)
            time.sleep(0.005)

    def test_probes_waiting_for_a_start_leave_when_stopped_or_dropped_and_start_no_verifier(self) -> None:
        everyone = {inst["ip"] for inst in self.HEALTHY}
        for how in ("stop", "drop"):
            with self.subTest(how=how):
                self.ran.clear()
                release = self.holding(sorted(everyone))
                with self.verifier():
                    derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED)
                    probes = derived["nyte"].probes
                    # Each instance's first probe waits for its address.
                    self.until(lambda: self.waiting() == everyone, "every first probe is waiting")
                    gone = everyone if how == "stop" else {"203.0.113.1"}
                    if how == "stop":
                        reconciler.stop_derived_probes(derived)
                    else:
                        probes.drop(gone)
                    # They leave the queue while the addresses are still held:
                    # nothing waits for them.
                    self.until(lambda: not self.waiting() & gone, "the stopped probes leave the queue")
                    self.assertEqual(self.ran, [])
                    if how == "stop":
                        self.assertTrue(probes.wait_ended(reconciler.balancer._monotonic() + 5))
                    release.set()
                    # The regional probes, asked once those addresses are free,
                    # start at once; the others' chains go on.
                    regional = reconciler.probe_regional_instances(self.HEALTHY, self.DIGEST)
                    self.assertTrue(probes.wait_ended(reconciler.balancer._monotonic() + 5))
                self.assertEqual(sorted(ok for _inst, _host, ok in regional), [True] * len(self.HEALTHY))
                derived_hosts = {*reconciler.NYTE_API_HOSTS, *reconciler.CONFIDENTIAL_HOSTS,
                                 *reconciler.TRUSTED_HOSTS}
                for ip in gone:
                    self.assertEqual([host for address, host in self.ran
                                      if address == ip and host in derived_hosts], [], ip)
                for ip in everyone - gone:
                    self.assertTrue([host for address, host in self.ran
                                     if address == ip and host in derived_hosts], ip)
                reconciler._end_run(self.limiter)
                self.limiter = reconciler._PROBES = reconciler.ProbeLimiter(per_minute=60_000, in_flight=32)
                self.limiter.register(self.HEALTHY)

    def test_a_probe_the_deadline_cuts_short_is_no_answer_and_its_step_writes_nothing(self) -> None:
        with self.verifier(hang="203.0.113.3"), \
                mock.patch.object(reconciler, "instances_staying",
                                  side_effect=lambda instances, mode, unread: frozenset(
                                      inst["name"] for inst in instances)), \
                mock.patch.object(reconciler, "current_dns_ips", return_value=[]), \
                mock.patch.object(reconciler, "reconcile_dns_record") as written:
            derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED,
                                                      deadline=reconciler.balancer._monotonic() + 0.5)
            began = time.monotonic()
            with self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the derived phase reached its deadline "
                                                                     "before the nyte probes were all answered$"):
                reconciler.reconcile_nyte(self.HEALTHY, self.DIGEST, apply=True, probed=derived["nyte"])
            took = time.monotonic() - began
            self.assertTrue(derived["nyte"].probes.wait_ended(reconciler.balancer._monotonic() + 5))
        self.assertLess(took, 3)
        written.assert_not_called()
        # Its one probe was cut at the deadline: no other started for it, and
        # it is not one that ran to the verifier's own timeout.
        self.assertEqual([host for ip, host in self.ran if ip == "203.0.113.3"], [reconciler.NYTE_API_HOSTS[0]])
        self.assertEqual(self.limiter.ran_to_timeout(), frozenset())

    def test_the_regional_probes_wait_for_the_derived_ones_and_skip_who_they_dropped(self) -> None:
        release = self.holding(["203.0.113.1", "203.0.113.2", "203.0.113.3"])
        with self.verifier():
            derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED)
            probes = derived["nyte"].probes
            self.until(lambda: len(self.waiting()) == 3, "every first probe is waiting")
            probes.drop({"203.0.113.1"})
            started = concurrent.futures.ThreadPoolExecutor(1)
            self.addCleanup(started.shutdown)
            future = started.submit(reconciler._call_until, reconciler.balancer._monotonic() + 5,
                                    "the canonical phase", reconciler.probe_regional_after,
                                    self.HEALTHY, self.DIGEST, probes)
            time.sleep(0.1)
            # Nothing regional starts while a derived chain is still to run.
            self.assertFalse(future.done())
            # A deadline already passed is waited for not at all.
            began = time.monotonic()
            self.assertFalse(probes.wait_ended(reconciler.balancer._monotonic() - 1))
            self.assertLess(time.monotonic() - began, 0.5)
            release.set()
            results = future.result(5)
            # Or the order below would end with the regional probes whenever they ran.
            self.assertTrue(probes.wait_ended(reconciler.balancer._monotonic() + 5))
        regional_hosts = {f"api-{inst['region']}.quillrouter.com" for inst in self.HEALTHY}
        order = [(ip, host in regional_hosts) for ip, host in self.ran]
        # Every derived probe ran before the first regional one.
        first_regional = [regional for _ip, regional in order].index(True)
        self.assertTrue(all(regional for _ip, regional in order[first_regional:]))
        self.assertEqual(sorted(inst["ip"] for inst, _host, ok in results if ok), ["203.0.113.2", "203.0.113.3"])
        self.assertNotIn(("203.0.113.1", True), order)

    def test_without_probes_started_ahead_the_regional_probes_start_at_once(self) -> None:
        with self.verifier():
            results = reconciler.probe_regional_after(self.HEALTHY, self.DIGEST, None)
        self.assertEqual(len([ok for _inst, _host, ok in results if ok]), len(self.HEALTHY))

    def test_outside_the_job_after_a_failed_derived_read_no_regional_probe_starts_ahead(self) -> None:
        # They would not be used, and the derived steps' own probes, which run
        # meanwhile, would wait for them. In the job they are.
        for deadline in (None, reconciler.balancer._monotonic() + 60):
            with self.subTest(deadline=deadline), self.verifier(), \
                    mock.patch.object(reconciler, "instances_staying",
                                      side_effect=reconciler.StayingUnknown("the list could not be read")):
                probes = reconciler.DerivedProbes(self.HEALTHY, [("nyte", lambda ip, halted: [(ip, True)])],
                                                  mode="off", deadline=deadline)
                probes.start()
                with self.assertRaises(reconciler.StayingUnknown):
                    probes.read("nyte", self.HEALTHY)
                probes.stop()
                del self.ran[:]
                with (self.assertRaisesRegex(reconciler.StayingUnknown, "^the list could not be read$")
                      if deadline is None else contextlib.nullcontext()):
                    reconciler.probe_regional_after(self.HEALTHY, self.DIGEST, probes)
                self.assertEqual(len(self.ran), 0 if deadline is None else len(self.HEALTHY))

    def test_the_regional_probes_wait_for_the_derived_ones_until_their_deadline_at_most(self) -> None:
        release = self.holding([inst["ip"] for inst in self.HEALTHY])
        with self.verifier():
            derived = reconciler.start_derived_probes(self.HEALTHY, self.DIGEST, self.SIGNED)
            began = time.monotonic()
            with self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the canonical phase reached its deadline$"):
                reconciler._call_until(reconciler.balancer._monotonic() + 0.3, "the canonical phase",
                                       reconciler.probe_regional_after, self.HEALTHY, self.DIGEST,
                                       derived["nyte"].probes)
            took = time.monotonic() - began
            release.set()
            self.assertTrue(derived["nyte"].probes.wait_ended(reconciler.balancer._monotonic() + 5))
        self.assertGreater(took, 0.25)
        self.assertLess(took, 3)

    def test_the_release_fallback_skips_an_instance_whose_probe_ran_to_its_timeout(self) -> None:
        fleet = [{"name": "hung", "zone": "us-east4-a", "region": "us-east4", "ip": "203.0.113.1"},
                 {"name": "old", "zone": "us-central1-a", "region": "us-central1", "ip": "203.0.113.2"}]
        recent = "sha256:" + "2" * 64

        def run(argv, timeout=None, **kwargs):
            ip, digest = argv[argv.index("--connect-ip") + 1], argv[argv.index("--expect-digest") + 1]
            with self.lock:
                self.ran.append((ip, digest))
            if ip == "203.0.113.1":
                raise subprocess.TimeoutExpired(argv, timeout)
            return mock.Mock(returncode=0 if recent in digest else 1, stdout="", stderr="")

        with mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                mock.patch.object(reconciler, "recent_release_digests", return_value=[recent]), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            results, allowed = reconciler.attest_fleet_with_release_fallback(fleet, [self.DIGEST])
        self.assertEqual([(inst["name"], ok) for inst, ok in results], [("hung", False), ("old", True)])
        self.assertEqual(allowed, [self.DIGEST, recent])
        # The one that failed is attested again against the recent release;
        # the one whose probe ran to its timeout is not.
        self.assertEqual(sorted(self.ran), sorted([("203.0.113.1", self.DIGEST), ("203.0.113.2", self.DIGEST),
                                                   ("203.0.113.2", f"{self.DIGEST},{recent}")]))
        self.assertIn("reconcile: not attesting ['hung'] again against recent releases: their probe ran "
                      "to its timeout", err.getvalue())


class DelegationOverlapTests(unittest.TestCase):
    def test_certificate_delegations_run_beside_the_attestation_round_and_end_before_any_write(self) -> None:
        attested: list[tuple[str, str, tuple, dict]] = []
        seen: dict[str, bool] = {}
        done = threading.Event()

        def delegation(**kwargs: object) -> None:
            deadline = time.monotonic() + 5
            while not attested and time.monotonic() < deadline:
                time.sleep(0.005)
            seen["during the attestation round"] = bool(attested)
            # Long enough that a pass that did not wait for it would be
            # writing by the time it ends.
            time.sleep(0.2)
            done.set()

        real = reconciler.pinned_drains

        @contextlib.contextmanager
        def pinned(*args: object, **kwargs: object):
            # Every write of a pass is made inside this block.
            seen["ended before the first write"] = done.is_set()
            with real(*args, **kwargs):
                yield

        with mock.patch.object(reconciler, "pinned_drains", pinned):
            result = run_reconcile(pending=frozenset(), attested=attested, delegation=delegation)
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(seen, {"during the attestation round": True, "ended before the first write": True})
        self.assertTrue(result.writes)

    def test_in_the_job_the_delegations_end_by_the_derived_names_deadline_and_outside_it_have_none(self) -> None:
        seen: list[tuple[float | None, str]] = []
        for job in (True, False):
            with mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0):
                result = run_reconcile(pending=frozenset(), job=job, delegation=lambda **kwargs: seen.append(
                    (reconciler._CALL.deadline, reconciler._CALL.phase)))
            self.assertEqual(result.code, 0, result.log)
        self.assertEqual(seen, [(1140.0, "the derived phase"), (None, "the derived phase")])

    def test_past_their_deadline_no_delegation_is_created(self) -> None:
        # The read that finds the delegation missing answers as the deadline
        # comes: nothing is created after it, when the lease may have been
        # released. A create the deadline cuts short is ended there. Either
        # way the delegations have failed, and say so, as they do for a create
        # that fails by itself, or that runs to its own timeout with no
        # deadline set.
        confidential = reconciler.provision_confidential_challenge_delegation

        def listed(*, apply):
            reconciler.provision_challenge_delegations([("zone", "api.confidential.example.com")], apply=apply)

        out_of_time = "the derived phase reached its deadline"
        for (deadline, read_takes, refused, gets, why), provision in itertools.product((
                (1004.0, 4.0, False, None, out_of_time),
                (1004.0, 0.0, False, 4.0, out_of_time),
                (1004.0, 0.0, True, 4.0, "returned non-zero exit status 1"),
                (None, 0.0, False, reconciler.GCLOUD_TIMEOUT_SECONDS, "timed out after")), (confidential, listed)):
            clock = [1000.0]
            ran: list[dict] = []

            def read(*args, **kwargs):
                clock[0] += read_takes

            def run(command, **kwargs):
                ran.append(kwargs)
                if not refused:
                    raise subprocess.TimeoutExpired(command, kwargs["timeout"])
                # As subprocess.run answers: raised only if it is asked to be.
                answer = subprocess.CompletedProcess(command, 1, "", "")
                if kwargs.get("check"):
                    answer.check_returncode()
                return answer

            with self.subTest(deadline=deadline, read=read_takes, refused=refused, provision=provision), \
                    mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                    mock.patch.object(reconciler, "current_dns_record", side_effect=read), \
                    mock.patch.object(reconciler, "provision_nyte_challenge_delegation"), \
                    mock.patch.object(reconciler, "provision_trusted_delegations"), \
                    mock.patch.object(reconciler, "provision_confidential_challenge_delegation", provision), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertIs(reconciler._call_until(deadline, "the derived phase", reconciler.provision_delegations,
                                                     apply=True), True)
                self.assertEqual(ran, [] if gets is None else [
                    {"check": True, "capture_output": True, "text": True, "timeout": gets}])
                self.assertRegex(err.getvalue(),
                                 f"reconcile: confidential certificate delegation failed: .*{re.escape(why)}")


class PhaseThreadTests(unittest.TestCase):
    """A phase's deadline is its thread's (_CALL). What a phase spreads over a
    pool of threads is bounded by it there too; what runs beside the phases
    has its own; a thread that nothing gave one has none."""

    FLEET = [{"name": "east", "ip": "203.0.113.1", "region": "us-east4"},
             {"name": "central", "ip": "203.0.113.2", "region": "us-central1"}]

    def bounds(self) -> tuple[float | None, str, bool]:
        return (reconciler._CALL.deadline, reconciler._CALL.phase,
                threading.current_thread() is threading.main_thread())

    def test_a_deadline_is_the_threads_that_set_it_and_is_handed_on(self) -> None:
        with concurrent.futures.ThreadPoolExecutor(1) as other:
            with reconciler._calls_until(1050.0, "the derived phase"):
                self.assertEqual(self.bounds(), (1050.0, "the derived phase", True))
                self.assertEqual(other.submit(self.bounds).result(), (None, "the membership phase", False))
                here = reconciler._bounded_as_here(self.bounds)
            # As it was where it was made, not where, or when, it is run.
            self.assertEqual(other.submit(here).result(), (1050.0, "the derived phase", False))
            self.assertEqual(other.submit(self.bounds).result(), (None, "the membership phase", False))
        self.assertEqual(self.bounds(), (None, "the membership phase", True))

    def test_a_call_until_a_deadline_is_the_call_and_the_deadline_goes_with_it(self) -> None:
        def call(*args, **kwargs):
            return args, kwargs, reconciler._CALL.deadline, reconciler._CALL.phase

        self.assertEqual(reconciler._call_until(1050.0, "a phase", call, 1, deadline=2, phase=3, call=4),
                         ((1,), {"deadline": 2, "phase": 3, "call": 4}, 1050.0, "a phase"))
        with self.assertRaises(ZeroDivisionError):
            reconciler._call_until(1050.0, "a phase", lambda: 1 / 0)
        self.assertEqual(self.bounds(), (None, "the membership phase", True))

    def test_an_answer_is_waited_for_until_the_phases_deadline_and_no_longer(self) -> None:
        pending: concurrent.futures.Future = concurrent.futures.Future()
        answered: concurrent.futures.Future = concurrent.futures.Future()
        answered.set_result("answer")
        refused: concurrent.futures.Future = concurrent.futures.Future()
        refused.set_exception(ValueError("refused"))
        for left in (0.2, 0.0, -5.0):
            began = time.monotonic()
            with self.subTest(left=left), \
                    reconciler._calls_until(reconciler.balancer._monotonic() + left, "the derived phase"):
                with self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the derived phase reached its deadline$"):
                    reconciler._answer_of(pending)
                self.assertGreaterEqual(time.monotonic() - began, left * 0.9)
                self.assertLess(time.monotonic() - began, 5)
                # One that is in by then is read, however late.
                self.assertEqual(reconciler._answer_of(answered), "answer")
                with self.assertRaisesRegex(ValueError, "^refused$"):
                    reconciler._answer_of(refused)
        # With no deadline it is waited for as long as it takes.
        timer = threading.Timer(0.2, pending.set_result, args=("late",))
        timer.start()
        self.addCleanup(timer.join)
        self.assertEqual(reconciler._answer_of(pending), "late")

    def test_every_probe_a_phase_spreads_over_threads_is_bounded_by_it(self) -> None:
        seen: list[tuple[float | None, str, bool]] = []
        steps = {
            "first round": lambda: reconciler._attest_instances(self.FLEET, "sha256:release"),
            "NYTE": lambda: reconciler.nyte_probes(self.FLEET, "sha256:release"),
            "confidential": lambda: reconciler.policy_probes(self.FLEET, "sha256:release",
                                                             reconciler.CONFIDENTIAL_HOSTS),
            "regional": lambda: reconciler.attest_regional_instances(self.FLEET, "sha256:release"),
        }
        for step, call in steps.items():
            for deadline in (1050.0, None):
                seen.clear()
                with self.subTest(step=step, deadline=deadline), \
                        mock.patch.object(reconciler, "known_enclave_regions",
                                          return_value={inst["region"] for inst in self.FLEET}), \
                        mock.patch.object(reconciler, "attest", side_effect=lambda *args, **kwargs: (
                            seen.append(self.bounds()), True)[1]), \
                        contextlib.redirect_stderr(io.StringIO()), \
                        reconciler._calls_until(deadline, "a phase"):
                    call()
                    self.assertGreaterEqual(len(seen), len(self.FLEET))
                    self.assertEqual(set(seen), {(deadline, "a phase", False)})

    def test_every_regional_record_is_read_by_the_phases_deadline(self) -> None:
        seen: list[tuple[float | None, str, bool]] = []
        with mock.patch.object(reconciler, "known_enclave_regions",
                               return_value={inst["region"] for inst in self.FLEET}), \
                mock.patch.object(reconciler, "REGIONAL_SUFFIX", "quillrouter.com"), \
                mock.patch.object(reconciler, "current_dns_ips", side_effect=lambda *args: (
                    seen.append(self.bounds()), ["203.0.113.1"])[1]), \
                contextlib.redirect_stderr(io.StringIO()), \
                reconciler._calls_until(1050.0, "the canonical phase"):
            reconciler.reconcile_regional({inst["region"]: ["203.0.113.1"] for inst in self.FLEET}, True)
        self.assertEqual(seen, [(1050.0, "the canonical phase", False)] * len(self.FLEET))


class StayingTests(unittest.TestCase):
    """Once each derived name's probes, started ahead, have answered, and
    just before its step writes, a pass reads again which instances are
    still running and staying (instances_staying) and leaves out of that
    name, and every one after it, the instances that are not."""

    INSTANCES = [{"name": "central", "region": "us-central1", "ip": CENTRAL},
                 {"name": "east", "region": "us-east4", "ip": EAST}]
    NYTE_RECORDS = tuple(f"{host}." for host in reconciler.NYTE_API_HOSTS)
    CONFIDENTIAL_RECORDS = tuple(f"{host}." for host in reconciler.CONFIDENTIAL_HOSTS[:2])
    TRUSTED_RECORDS = tuple(f"{name}." for _zone, name in reconciler.TRUSTED_GCP_ZONES)
    DERIVED_RECORDS = (*CONFIDENTIAL_RECORDS, *TRUSTED_RECORDS, *NYTE_RECORDS)
    EAST_REGIONAL = "api-us-east4.quillrouter.com"

    @staticmethod
    def rows(*names: str) -> list[dict]:
        return [row for row in FLEET_ROWS if row["name"] in names]

    @staticmethod
    def far() -> float:
        return reconciler.balancer._monotonic() + 60

    def staying(self, mode: str, *, rows, group=None, deadline: float | None = None, unread: set[str] | None = None):
        """instances_staying, the running instances listed by rows() and each group's by group(region)."""
        with mock.patch.object(reconciler, "_running_enclave_rows", side_effect=rows), \
                mock.patch.object(reconciler.balancer, "group_members",
                                  side_effect=group or AssertionError(f"{mode} read a group")), \
                reconciler._calls_until(deadline, "the derived phase"), \
                contextlib.redirect_stderr(io.StringIO()) as log:
            self.log = log
            return reconciler.instances_staying(self.INSTANCES, mode, unread)

    def test_with_the_setting_off_the_running_instances_are_listed_and_no_group_is_read(self) -> None:
        self.assertEqual(self.staying("off", rows=lambda: self.rows("central", "west")), frozenset({"central"}))

    def test_an_instance_listed_at_another_address_was_replaced_and_is_not_staying(self) -> None:
        moved = [_instance("east", "us-east4-b", "192.0.2.250"), *self.rows("central")]
        self.assertEqual(self.staying("off", rows=lambda: moved), frozenset({"central"}))

    def test_with_no_instance_to_ask_about_nothing_is_read_again(self) -> None:
        # The regional round asks about the instances that passed their
        # regional probe. With none, it reads nothing again: no time spent,
        # and no failed read to fail the pass for.
        for mode in ("off", "mixed", "only"):
            with self.subTest(mode=mode), \
                    mock.patch.object(reconciler, "instances_staying",
                                      side_effect=AssertionError("read again")) as staying:
                self.assertEqual(reconciler.staying_addresses([], mode), frozenset())
            staying.assert_not_called()

    def test_with_the_setting_on_an_instance_its_group_is_deleting_is_not_staying(self) -> None:
        asked: list[tuple[str, str, object]] = []
        lock = threading.Lock()

        def group(region, name, *, deadline=None):
            with lock:
                asked.append((region, name, deadline))
            return {"us-central1": {"central": "NONE"}, "us-east4": {"east": "DELETING"}}[region]

        deadline = self.far()
        groups = reconciler.gcp_enclave_groups()
        for mode in ("mixed", "only"):
            with self.subTest(mode=mode):
                asked.clear()
                staying = self.staying(mode, rows=lambda: self.rows("central", "east"), group=group, deadline=deadline)
                self.assertEqual(staying, frozenset({"central"}))
                # Each region's group on its own, under the same deadline.
                self.assertEqual(sorted(asked), [("us-central1", groups["us-central1"], deadline),
                                                 ("us-east4", groups["us-east4"], deadline)])

    def test_the_running_instances_and_every_group_are_read_beside_each_other(self) -> None:
        # Each read waits here for the others: read one at a time, they would
        # never all arrive.
        together = threading.Barrier(1 + len(self.INSTANCES), timeout=5)

        def rows():
            together.wait()
            return self.rows("central", "east")

        def group(region, _name, *, deadline=None):
            together.wait()
            return {}

        self.assertEqual(self.staying("only", rows=rows, group=group), frozenset({"central", "east"}))

    def test_a_group_that_cannot_be_read_leaves_nothing_of_its_own_region_out(self) -> None:
        # By the rule of the pass's first read of the groups: every other
        # region is still judged by its own group, and it is logged.
        group_of = reconciler.gcp_enclave_groups()
        lists = {"us-central1": {"central": "DELETING"}, "us-east4": {"east": "DELETING"}}
        for job, error, (unread, staying) in itertools.product(
                (True, False), (reconciler.balancer.Unreadable("unreadable"), ValueError("unreadable")),
                (({"us-east4"}, {"east"}), ({"us-central1", "us-east4"}, {"central", "east"}))):
            asked: list[str] = []

            def group(region, _name, *, deadline=None):
                asked.append(region)
                if region in unread:
                    raise error
                return lists[region]

            def again(remembered: set[str] | None) -> frozenset[str]:
                asked.clear()
                return self.staying("only", rows=lambda: self.rows("central", "east"), group=group,
                                    deadline=self.far() if job else None, unread=remembered)

            with self.subTest(job=job, error=error, unread=unread):
                remembered: set[str] = set()
                self.assertEqual(again(remembered), staying)
                self.assertEqual(sorted(asked), ["us-central1", "us-east4"])
                self.assertEqual(self.log.getvalue().splitlines(), [
                    f"reconcile: the instances of {group_of[region]} could not be read (unreadable); "
                    f"no more of {region} is left out as leaving this pass"
                    for region in sorted(unread)])
                # The pass remembers it, and does not read it again, or say so again.
                self.assertEqual(remembered, unread)
                self.assertEqual(again(remembered), staying)
                self.assertEqual(sorted(asked), sorted({"us-central1", "us-east4"} - unread))
                self.assertEqual(self.log.getvalue(), "")
                self.assertEqual(remembered, unread)
                # A read that is told of none asks every group.
                self.assertEqual(again(None), staying)
                self.assertEqual(sorted(asked), ["us-central1", "us-east4"])
        # Which are running is still the list's to say.
        self.assertEqual(self.staying("only", rows=lambda: self.rows("central"), group=lambda *args, **kwargs: {},
                                      unread={"us-east4"}), frozenset({"central"}))

    def test_a_read_that_fails_or_runs_out_of_time_is_not_an_answer(self) -> None:
        def broken():
            raise RuntimeError("gcloud compute instances list failed after 3 attempts")

        def readable(region, _name, *, deadline=None):
            return {}

        def unreadable(region, _name, *, deadline=None):
            raise reconciler.balancer.Unreadable("a group could not be read")

        def late(region, name, *, deadline=None):
            # One group alone: the other is read.
            if region == "us-east4":
                raise reconciler.balancer.DeadlineReached("a group read reached its deadline")
            return readable(region, name)

        def list_late():
            raise reconciler._deadline_reached()

        could_not = r"^could not read again which instances are still running and staying \("
        for job, (name, mode, rows, group) in itertools.product((True, False), (
                ("list fails", "off", broken, None),
                ("list is not a list", "off", lambda: {"items": []}, None),
                ("list names none of them", "off", lambda: self.rows("west", "retired"), None),
                ("list is empty", "mixed", lambda: [], readable),
                ("list and groups fail", "mixed", broken, unreadable))):
            with self.subTest(case=name, job=job), self.assertRaisesRegex(reconciler.StayingUnknown, could_not):
                self.staying(mode, rows=rows, group=group, deadline=self.far() if job else None)
        # One its deadline cuts short: in the job the phase's, which ends the
        # phase; in any other pass its own, which ends the read alone. A group
        # cut short is not one that cannot be read.
        for name, mode, rows, group in (
                ("list runs out of time", "off", list_late, None),
                ("group read runs out of time", "mixed", lambda: self.rows("central", "east"), late)):
            with self.subTest(case=name):
                unread: set[str] = set()
                with self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                            "^the derived phase reached its deadline while it read again which "
                                            "instances are still running and staying$"):
                    self.staying(mode, rows=rows, group=group, deadline=self.far(), unread=unread)
                with self.assertRaisesRegex(reconciler.StayingUnknown,
                                            "^could not read again which instances are still running and staying "
                                            "in 10 s$"):
                    self.staying(mode, rows=rows, group=group, unread=unread)
                self.assertEqual(unread, set())

    def test_a_deadline_that_either_read_reached_comes_before_whatever_the_other_did(self) -> None:
        # Both reads are taken, whichever ends first: one that failed, or was
        # refused, does not hide that the other ran out of time.
        could_not = "could not read again which instances are still running and staying "
        lists = {
            "answers": (lambda: self.rows("central", "east"), None),
            "fails": (RuntimeError("the list failed"), "the list failed"),
            "is not a list": (lambda: {"items": []}, "the instance listing could not be understood"),
            "names none of them": (lambda: [], "the running instances' list names none of them"),
            "deadline": (reconciler.DeadlineExceeded("the list was cut short"), None),
        }
        groups = {
            "answers": (lambda: {}, None),
            "cannot be read": (reconciler.balancer.Unreadable("unreadable"), None),
            "cannot be understood": (ValueError("not understood"), None),
            "fails": (RuntimeError("the groups failed"), "the groups failed"),
            "deadline": (reconciler.balancer.DeadlineReached("the group was cut short"), None),
        }
        for listed, grouped, first, job in itertools.product(lists, groups, ("list", "group"), (True, False)):
            ended, unread = threading.Event(), set()

            def read(which: str, answer):
                if which == first:
                    ended.set()
                else:
                    self.assertTrue(ended.wait(5))
                if isinstance(answer, Exception):
                    raise answer
                return answer()

            def group(region, _name, *, deadline=None):
                # One group alone: the other is read.
                return read("group", groups[grouped][0]) if region == "us-east4" else {}

            with self.subTest(list=listed, group=grouped, first=first, job=job):
                outcome: object
                try:
                    outcome = self.staying("only", rows=lambda: read("list", lists[listed][0]), group=group,
                                           deadline=self.far() if job else None, unread=unread)
                except (reconciler.DeadlineExceeded, reconciler.StayingUnknown) as exc:
                    outcome = (type(exc), str(exc))
                failed = [text for text in (lists[listed][1], groups[grouped][1]) if text is not None]
                if "deadline" in (listed, grouped):
                    expected: object = (
                        (reconciler.DeadlineExceeded, "the derived phase reached its deadline while it read again "
                         "which instances are still running and staying")
                        if job else (reconciler.StayingUnknown, f"{could_not}in 10 s"))
                elif failed:
                    # Both, when both failed.
                    expected = (reconciler.StayingUnknown, f"{could_not}({'; '.join(failed)})")
                else:
                    expected = frozenset({"central", "east"})
                self.assertEqual(outcome, expected)
                # What the group's own read found is remembered, whatever the list did.
                self.assertEqual(unread, {"us-east4"} if grouped.startswith("cannot") else set())

    def test_outside_the_job_the_read_has_ten_seconds_in_all(self) -> None:
        # The list's first attempt fails after 4 s, and the second, half a
        # second later, hangs: it is cut 10 s after the read began, with no
        # third. The groups are read by the same deadline. In the job the
        # phase's deadline alone bounds both.
        for job in (False, True):
            clock, attempts, asked = [1000.0], [], []
            ends = 1200.0 if job else 1010.0

            def run(argv, timeout=None, **kwargs):
                attempts.append((clock[0], timeout))
                clock[0] += 4.0 if len(attempts) == 1 else timeout
                if len(attempts) == 1:
                    return subprocess.CompletedProcess(argv, 1, "", "unavailable")
                raise subprocess.TimeoutExpired(argv, timeout)

            def group(_region, _name, *, deadline=None):
                asked.append(deadline)
                return {}

            with self.subTest(job=job), \
                    mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                    mock.patch.object(reconciler.balancer, "group_members", side_effect=group), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler, "GCLOUD_RETRY_SECONDS", 0.5), \
                    mock.patch.object(reconciler.time, "sleep", side_effect=lambda seconds: clock.__setitem__(
                        0, clock[0] + seconds)), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    reconciler._calls_until(1200.0 if job else None, "the derived phase"):
                with self.assertRaisesRegex(reconciler.StayingUnknown, "after 3 attempts" if job else "in 10 s"):
                    reconciler.instances_staying(self.INSTANCES, "only")
                self.assertEqual(reconciler._CALL.deadline, 1200.0 if job else None)
            self.assertEqual(attempts, [(1000.0, 10.0), (1004.5, 10.0), (1015.5, 10.0)] if job
                             else [(1000.0, 10.0), (1004.5, 5.5)])
            self.assertEqual(set(asked), {ends})

    def test_a_groups_own_retries_end_by_the_reads_deadline(self) -> None:
        # One group, read for real (group_members, balancer.gcloud_json: three
        # attempts of 15 s at most, 1 s and 2 s apart): each attempt fails
        # after `fails` seconds, or hangs. What fails three times in time is
        # a group that cannot be read; one the deadline cuts short, or leaves
        # no time for its next attempt, is no group that cannot be read.
        hangs = float("inf")
        unread, cut, unknown = "unread", reconciler.DeadlineExceeded, reconciler.StayingUnknown
        for phase, fails, outcome, took in (
            # Outside the job: 10 s.
            (None, 0.5, unread, 4.5), (None, 2.0, unread, 9.0), (None, 2.4, unknown, 10.0), (None, 4.0, unknown, 9.0),
            (None, hangs, unknown, 10.0),
            # In it, what is left of the phase.
            (60.0, hangs, unread, 48.0), (48.0, hangs, unread, 48.0), (47.0, hangs, cut, 47.0),
            (40.0, 4.0, unread, 15.0), (14.0, 4.0, cut, 14.0), (3.0, hangs, cut, 3.0), (0.0, hangs, cut, 0.0),
        ):
            clock = [1000.0]

            def spend(seconds: float) -> None:
                clock[0] += seconds

            def run(command, timeout):
                spend(min(fails, timeout))
                if fails > timeout:
                    raise subprocess.TimeoutExpired(command, timeout)
                return subprocess.CompletedProcess(command, 1, "", "")

            remembered: set[str] = set()
            with self.subTest(phase=phase, fails=fails), \
                    mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: clock[0]), \
                    mock.patch.object(reconciler.balancer, "_sleep", side_effect=spend), \
                    mock.patch.object(reconciler.balancer, "_run", side_effect=run), \
                    mock.patch.object(reconciler, "_running_enclave_rows", return_value=self.rows("central")), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    reconciler._calls_until(None if phase is None else 1000.0 + phase, "the derived phase"):
                def again() -> frozenset[str]:
                    return reconciler.instances_staying(self.INSTANCES[:1], "only", remembered)

                if outcome == unread:
                    self.assertEqual(again(), frozenset({"central"}))
                else:
                    self.assertRaises(outcome, again)
                self.assertEqual(remembered, {"us-central1"} if outcome == unread else set())
                self.assertEqual(clock[0] - 1000.0, took)

    def test_in_the_job_each_read_is_bounded_by_the_phase_that_makes_it(self) -> None:
        bounds: list[tuple[str, float | None]] = []
        real = reconciler.instances_staying

        def staying(*args):
            bounds.append((reconciler._CALL.phase, reconciler._CALL.deadline))
            return real(*args)

        for job in (True, False):
            with self.subTest(job=job), mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                    mock.patch.object(reconciler, "instances_staying", side_effect=staying):
                bounds.clear()
                result, _attested = self.derived_pass(lambda: FLEET_ROWS, job=job)
                self.assertEqual(result.code, 0, result.log)
                self.assertEqual(bounds, [("the derived phase", 1140.0 if job else None)] * 3
                                 + [("the canonical phase", 1155.0 if job else None)])

    def derived_pass(self, again, attested: list | None = None, *, listings: int = 5,
                     **kwargs) -> tuple[SimpleNamespace, list]:
        """A pass with every derived step real (setting off). The instance
        list answers FLEET_ROWS at discovery and `again()` after: once for
        each derived step (NYTE, confidential, trusted) and once before the
        regional writes, `listings` in all."""
        listed: list[int] = []
        attested = [] if attested is None else attested

        def rows():
            listed.append(len(listed))
            return FLEET_ROWS if len(listed) == 1 else again()

        with mock.patch.object(reconciler, "_running_enclave_rows", side_effect=rows), \
                mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED):
            result = run_reconcile(pending=frozenset(), real_confidential=True, attested=attested, **kwargs)
        self.assertEqual(len(listed), listings)
        return result, attested

    def regional_probes_of(self, attested: list, ip: str) -> list:
        return [call for call in attested if call[0] == ip and call[2] == (self.EAST_REGIONAL,)]

    def test_an_instance_that_stops_is_left_out_from_the_step_that_reads_it_gone(self) -> None:
        # East stops after the first round: before the NYTE step's read, after
        # it, or after the confidential step's. Each name written before
        # that read has it, as before; that step's names and every one after
        # do not, as their own probes would have failed it, the canonical
        # names included; and the regional round does not probe it. The
        # membership records have it in the job alone, which writes them
        # before those reads.
        tiers = ((self.NYTE_RECORDS, "NYTE"), (self.CONFIDENTIAL_RECORDS, "confidential"),
                 (self.TRUSTED_RECORDS, "trusted"))
        for (gone_at, (_records, label)), job in itertools.product(enumerate(tiers), (True, False)):
            with self.subTest(gone_at=label, job=job):
                # One read for each step, then the regional writes' read.
                reads = iter(range(len(tiers) + 1))

                def again() -> list[dict]:
                    return FLEET_ROWS if next(reads) < gone_at else self.rows("central", "west", "retired")

                # A floor of one: what is left of a fleet of two is published.
                result, attested = self.derived_pass(again, minimum=1, job=job)
                self.assertEqual(result.code, 0, result.log)
                for index, (records, _label) in enumerate(tiers):
                    for record in records:
                        self.assertEqual(result.writes[record], [CENTRAL] if index >= gone_at else [CENTRAL, EAST],
                                         record)
                self.assertIn(f"reconcile: leaving ['east'] out of the {label} names and every name after them",
                              result.log)
                # Its regional probe, if it ran before the read that dropped
                # it, is not read: no regional name has it.
                self.assertLessEqual(len(self.regional_probes_of(attested, EAST)), 1)
                self.assertNotIn(EAST_REGIONAL, result.writes)
                self.assertIn("reconcile: leaving ['east'] out of the regional names", result.log)
                # The canonical names, written after those reads, leave it out too.
                self.assertIn("reconcile: leaving ['east'] out of the canonical names", result.log)
                self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL])
                self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL])
                for record in MEMBERSHIP_NAMES:
                    self.assertEqual(result.writes[record], [CENTRAL, EAST] if job else [CENTRAL], record)

    def test_an_instance_that_stops_after_the_canonical_names_leaves_the_regional_ones(self) -> None:
        # East is still running at each derived step's read, so every derived
        # name and the canonical names have it; it has stopped by the read
        # right before the regional writes, so no regional name gets it: its
        # region, which has no other instance, keeps what it holds.
        reads = iter(range(4))
        result, attested = self.derived_pass(
            lambda: FLEET_ROWS if next(reads) < 3 else self.rows("central", "west", "retired"))
        self.assertEqual(result.code, 0, result.log)
        for record in self.DERIVED_RECORDS:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(len(self.regional_probes_of(attested, EAST)), 1)
        self.assertIn(f"  regional {EAST_REGIONAL}: leaving out ['{EAST}']: since their probes, they stopped "
                      "running or began leaving their group", result.log)
        self.assertNotIn(EAST_REGIONAL, result.writes)
        self.assertEqual(result.writes[CENTRAL_REGIONAL], [CENTRAL])

    def test_an_instance_found_gone_counts_against_the_canonical_floor(self) -> None:
        # East stops before the NYTE step's read, in a fleet of two with the
        # floor at two: the derived names leave it out, and the canonical
        # names, counting only who is left, keep their last-good value and
        # fail the pass, the line the alert reads, as the next pass's first
        # round would. Nothing after the floor is written.
        result, _attested = self.derived_pass(lambda: self.rows("central", "west", "retired"), listings=4)
        self.assertEqual(result.code, "[FAIL] only 1 healthy (< MIN_HEALTHY=2); refusing to shrink DNS \u2014 "
                                      "leaving last-good record in place", result.log)
        for record in self.DERIVED_RECORDS:
            self.assertEqual(result.writes[record], [CENTRAL], record)
        self.assertIn("reconcile: leaving ['east'] out of the canonical names", result.log)
        for record in ("api.trustedrouter.com.", "api.quillrouter.com.", EAST_REGIONAL, CENTRAL_REGIONAL):
            self.assertNotIn(record, result.writes)

    def test_still_running_every_derived_name_has_it(self) -> None:
        result, attested = self.derived_pass(lambda: FLEET_ROWS)
        self.assertEqual(result.code, 0, result.log)
        for record in self.DERIVED_RECORDS:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertNotIn("names and every name after them", result.log)
        self.assertNotIn("out of the regional names", result.log)
        self.assertNotIn("out of the canonical names", result.log)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(len(self.regional_probes_of(attested, EAST)), 1)

    def test_in_the_job_when_the_list_cannot_be_read_again_the_derived_names_keep_what_they_hold(self) -> None:
        # The read fails once, at the NYTE step: no derived name is written,
        # each keeps what it holds, no later step spends its time reading
        # again, and no instance is probed for them now. The pass fails, and
        # the canonical names after them are written from the first round,
        # as they always were. The regional writes read again for
        # themselves, which fails too, so no regional name is written.
        held = {record: {"name": record, "type": "A", "ttl": 60, "rrdatas": [WEST]}
                for record in self.DERIVED_RECORDS}

        def broken():
            raise RuntimeError("gcloud compute instances list failed after 3 attempts")

        result, attested = self.derived_pass(broken, listings=3, initial_dns=held, job=True)
        self.assertEqual(result.code, 1, result.log)
        for record in self.DERIVED_RECORDS:
            self.assertNotIn(record, result.writes)
            self.assertEqual(result.dns[record], held[record])
        for step in ("NYTE", "confidential", "Trusted"):
            self.assertIn(f"reconcile: {step} membership update failed: could not read again which instances "
                          "are still running and staying", result.log)
        self.assertNotIn("probing now", result.log)
        per_instance = len(reconciler.NYTE_API_HOSTS) + len(reconciler.CONFIDENTIAL_HOSTS) + len(reconciler.TRUSTED_HOSTS)
        self.assertLessEqual(len([call for call in attested if call[0] == EAST and "api_host" in call[3]]),
                             per_instance)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
        for record in ("api-us-central1.quillrouter.com.", self.EAST_REGIONAL + "."):
            self.assertNotIn(record, result.writes)
        self.assertIn("reconcile: ERROR: could not read again which instances are still running and staying (gcloud "
                      "compute instances list failed after 3 attempts); the regional names keep their last-good "
                      "records", result.log)
        # A failed read is no deadline: nothing the alert reads.
        self.assertIsNone(re.search(r"^\[FAIL\]", result.log, re.MULTILINE), result.log)
        for record in MEMBERSHIP_NAMES:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)

    def test_a_list_read_again_that_cannot_be_understood_takes_nobody_out(self) -> None:
        # The list answers, and what it says of east, the one before it as it
        # was, cannot be understood. The pass's first list would be refused
        # for it; this one is a read that failed, and no word that east is
        # gone: no name loses it, and the fleet of two stays at its floor.
        east = FLEET_ROWS[1]
        rest = [row for row in FLEET_ROWS if row is not east]
        for label, row in (
                ("its name is blank", dict(east, name=" ")),
                ("its zone is missing", {key: value for key, value in east.items() if key != "zone"}),
                ("its address is empty", dict(east, networkInterfaces=[{"accessConfigs": [{"natIP": ""}]}])),
                ("it has no interface", dict(east, networkInterfaces=[])),
                ("it is listed at two addresses", [east, dict(east, networkInterfaces=[
                    {"accessConfigs": [{"natIP": "192.0.2.250"}]}])])):
            rows = [*rest, *(row if isinstance(row, list) else [row])]
            with self.subTest(label), mock.patch.object(reconciler, "_running_enclave_rows", return_value=rows), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaisesRegex(RuntimeError, "^the instance listing could not be understood$"):
                reconciler.discover_instances()
            for job in (True, False):
                with self.subTest(label, job=job):
                    result, _attested = self.derived_pass(lambda rows=rows: rows, listings=3 if job else 2, job=job)
                    self.assertEqual(result.code, 1 if job else 0, result.log)
                    self.assertIn("could not read again which instances are still running and staying "
                                  "(the instance listing could not be understood)", result.log)
                    for record in self.DERIVED_RECORDS:
                        self.assertEqual(result.writes.get(record), None if job else [CENTRAL, EAST], record)
                    for record in ("api.trustedrouter.com.", "api.quillrouter.com.", *MEMBERSHIP_NAMES):
                        self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
                    self.assertEqual(result.writes.get(self.EAST_REGIONAL + "."), None if job else [EAST])
                    self.assertNotIn("reconcile: leaving [", result.log)

    def test_outside_the_job_when_the_list_cannot_be_read_again_every_name_is_written_as_before(self) -> None:
        # A rollout or a recovery may be waiting for this pass, so it goes on
        # as every pass did before probes were started ahead: each name is
        # probed where it is written, from the instances the pass began with,
        # and the pass ends with the status it had. The read fails as the NYTE
        # step reaches it, and is not made again: not by a later step, and
        # not before the regional writes. The failed read takes nobody out:
        # the fleet of two stays at its floor of two.
        gone: set[str] = set()

        def broken():
            raise RuntimeError("gcloud compute instances list failed after 3 attempts")

        def broken_as_east_stops_answering():
            gone.add(EAST)
            return broken()

        for again, left in ((broken, [CENTRAL, EAST]), (broken_as_east_stops_answering, [CENTRAL])):
            for status, membership in ((0, {}), (reconciler.MEMBERSHIP_FAILED_STATUS, {"off_leaving": None})):
                with self.subTest(left=left, status=status):
                    gone.clear()
                    result, attested = self.derived_pass(again, listings=2, unhealthy=gone, **membership)
                    self.assertEqual(result.code, status, result.log)
                    for record in self.DERIVED_RECORDS:
                        # What its probes say where it is written.
                        self.assertEqual(result.writes[record], left, record)
                    for record in ("api.trustedrouter.com.", "api.quillrouter.com."):
                        # As the first round left them, as before.
                        self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
                    self.assertEqual(result.writes[CENTRAL_REGIONAL], [CENTRAL])
                    self.assertEqual(result.writes.get(EAST_REGIONAL), [EAST] if EAST in left else None)
                    for tier in ("nyte", "confidential", "trusted", "regional"):
                        self.assertIn("reconcile: could not read again which instances are still running and "
                                      "staying (gcloud compute instances list failed after 3 attempts); not using "
                                      f"the {tier} probes started ahead, probing now", result.log)
                    self.assertNotIn("membership update failed", result.log)
                    self.assertNotIn("last-good records", result.log)
                    self.assertNotIn("names and every name after them", result.log)
                    # Every derived probe of each step's own, once.
                    own = [call for call in attested if call[0] == CENTRAL and "api_host" in call[3]
                           and "halted" not in call[3]]
                    self.assertEqual(sorted(call[3]["api_host"] for call in own), sorted(
                        (*reconciler.NYTE_API_HOSTS, *reconciler.CONFIDENTIAL_HOSTS, *reconciler.TRUSTED_HOSTS)))

    def test_outside_the_job_regional_names_whose_read_fails_are_probed_where_they_are_written(self) -> None:
        # The derived steps' reads answer; the one before the regional writes
        # fails. East's regional probe, started ahead, passed; probed again
        # right before the writes it does not.
        gone: set[str] = set()
        for stops in (False, True):
            reads = iter(range(4))

            def again() -> list[dict]:
                if next(reads) < 3:
                    return FLEET_ROWS
                if stops:
                    gone.add(EAST)
                raise RuntimeError("gcloud compute instances list failed after 3 attempts")

            with self.subTest(stops=stops):
                gone.clear()
                result, attested = self.derived_pass(again, unhealthy=gone)
                self.assertEqual(result.code, 0, result.log)
                self.assertEqual(len(self.regional_probes_of(attested, EAST)), 2)
                self.assertEqual(result.writes[CENTRAL_REGIONAL], [CENTRAL])
                self.assertEqual(result.writes.get(EAST_REGIONAL), None if stops else [EAST])
                for record in self.DERIVED_RECORDS:
                    self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
                self.assertIn("not using the regional probes started ahead, probing now", result.log)

    def test_outside_the_job_a_read_that_failed_for_the_last_derived_name_is_not_made_for_the_regional_ones(self) -> None:
        # By the trusted step's read every derived probe has ended, so the
        # regional probes have begun ahead. The read fails: they are not used
        # either, and who is staying is not read a fifth time.
        begun = threading.Event()
        real_probes = reconciler.probe_regional_instances
        reads = iter(range(3))

        def probes(*args):
            begun.set()
            return real_probes(*args)

        def again() -> list[dict]:
            if next(reads) < 2:
                return FLEET_ROWS
            self.assertTrue(begun.wait(5))
            raise RuntimeError("gcloud compute instances list failed after 3 attempts")

        with mock.patch.object(reconciler, "probe_regional_instances", side_effect=probes):
            result, attested = self.derived_pass(again, listings=4)
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(len(self.regional_probes_of(attested, EAST)), 2)
        self.assertEqual(result.writes[EAST_REGIONAL], [EAST])
        for record in self.DERIVED_RECORDS:
            self.assertEqual(result.writes[record], [CENTRAL, EAST], record)
        self.assertNotIn("the nyte probes started ahead, probing now", result.log)
        for tier in ("trusted", "regional"):
            self.assertIn(f"not using the {tier} probes started ahead, probing now", result.log)

    def test_outside_the_job_regional_names_probed_again_are_written_by_the_same_rules(self) -> None:
        # A drained region's cold name is still held, and a dry run still
        # writes nothing.
        def broken():
            raise RuntimeError("gcloud compute instances list failed after 3 attempts")

        held, _attested = self.derived_pass(broken, listings=2, minimum=1, cold_cnames=(EAST_REGIONAL,),
                                            drains={"us-east4": "rollout:7"})
        self.assertEqual(held.code, 0, held.log)
        self.assertEqual(held.writes[CENTRAL_REGIONAL], [CENTRAL])
        self.assertNotIn(EAST_REGIONAL, held.writes)
        self.assertIn(f"regional {EAST_REGIONAL}: rollout drain holds cold CNAME", held.log)
        dry, _attested = self.derived_pass(broken, listings=2, apply=False)
        self.assertEqual((dry.code, dry.writes), (0, {}), dry.log)
        self.assertIn("not using the regional probes started ahead, probing now", dry.log)

    def test_outside_the_job_whoever_a_read_found_gone_stays_out_when_a_later_one_fails(self) -> None:
        # East is gone at the NYTE step's read; every read after fails. No
        # name written from then on has it, and it does not count toward the
        # floor, though it answers every probe.
        for minimum in (1, 2):
            reads = iter(range(3))

            def again() -> list[dict]:
                if next(reads):
                    raise RuntimeError("gcloud compute instances list failed after 3 attempts")
                return self.rows("central", "west", "retired")

            with self.subTest(minimum=minimum):
                result, attested = self.derived_pass(again, listings=3, minimum=minimum)
                for record in self.DERIVED_RECORDS:
                    self.assertEqual(result.writes[record], [CENTRAL], record)
                if minimum == 2:
                    self.assertIn("[FAIL] only 1 healthy (< MIN_HEALTHY=2)", str(result.code))
                    self.assertNotIn("api.trustedrouter.com.", result.writes)
                    continue
                self.assertEqual(result.code, 0, result.log)
                for record in ("api.trustedrouter.com.", "api.quillrouter.com.", CENTRAL_REGIONAL):
                    self.assertEqual(result.writes[record], [CENTRAL], record)
                self.assertNotIn(EAST_REGIONAL, result.writes)
                # Nor is it probed for the regional names again.
                self.assertLessEqual(len(self.regional_probes_of(attested, EAST)), 1)


class PassOverlapTests(unittest.TestCase):
    """What runs beside the writes of a pass: the probes started ahead and the
    regional probes."""

    def test_the_probes_started_ahead_are_stopped_once_the_derived_names_are_written(self) -> None:
        # Before the canonical name: nothing started for the derived names
        # probes on while the names after them are written.
        started: list[dict] = []
        seen: list[bool] = []
        real_start, real_canonical = reconciler.start_derived_probes, reconciler.reconcile_canonical_record

        def start(*args, **kwargs):
            started.append(real_start(*args, **kwargs))
            return started[-1]

        def canonical(*args, **kwargs):
            seen.append(all(probed.probes._stopped for probed in started[0].values()))
            return real_canonical(*args, **kwargs)

        with mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True), \
                mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED), \
                mock.patch.object(reconciler, "start_derived_probes", side_effect=start), \
                mock.patch.object(reconciler, "reconcile_canonical_record", side_effect=canonical):
            result = run_reconcile(pending=frozenset(), real_confidential=True)
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(set(started[0]), {"nyte", "confidential", "trusted"})
        self.assertTrue(seen)
        self.assertTrue(all(seen))

    def test_the_regional_probes_run_as_the_canonical_names_are_written_and_are_logged_after(self) -> None:
        regional = threading.Event()
        seen: dict[str, bool] = {}
        real_probe = reconciler.probe_regional_instances
        real_canonical = reconciler.reconcile_canonical_record

        def probe(*args, **kwargs):
            regional.set()
            return real_probe(*args, **kwargs)

        def canonical(*args, **kwargs):
            # The regional probes are started before the canonical name is
            # written, and not waited for.
            seen.setdefault("regional probes running", regional.wait(5))
            return real_canonical(*args, **kwargs)

        with mock.patch.object(reconciler, "probe_regional_instances", side_effect=probe), \
                mock.patch.object(reconciler, "reconcile_canonical_record", side_effect=canonical):
            result = run_reconcile(pending=frozenset())
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(seen, {"regional probes running": True})
        lines = result.log.splitlines()
        regional_lines = [index for index, line in enumerate(lines) if "[regional ok ]" in line]
        canonical_lines = [index for index, line in enumerate(lines)
                           if "api.trustedrouter.com." in line or "api.quillrouter.com." in line]
        self.assertTrue(regional_lines)
        self.assertTrue(canonical_lines)
        self.assertLess(max(canonical_lines), min(regional_lines))
        self.assertEqual(result.writes["api-us-central1.quillrouter.com."], [CENTRAL])


EAST_REGIONAL = "api-us-east4.quillrouter.com."
CENTRAL_REGIONAL = "api-us-central1.quillrouter.com."


class RegionalDeadlineTests(unittest.TestCase):
    """The regional names' round ends by the canonical phase's deadline, in
    the scheduled job. A region that it did not reach keeps what it holds, and
    the pass exits 1. Any other pass has no such deadline."""

    # quill-router infra/dns_reconciler_alerts.tf: textPayload=~"^\[FAIL\] ".
    ALERT = re.compile(r"^\[FAIL\] .*$", re.MULTILINE)
    CUT = ("[FAIL] the canonical phase reached its deadline (the ERROR line above): the canonical, mirror "
           "and regional names it had not reconciled keep their last-good records")

    def setUp(self) -> None:
        # These call the round's parts directly, as a run does once it has
        # read the balancer's address (read_balancer_address): known, and none
        # of these instances, so their addresses are printed.
        known = mock.patch.multiple(reconciler, _BALANCER_ADDRESS=BALANCER_ADDRESS,
                                    _BALANCER_ADDRESS_UNREAD=False)
        known.start()
        self.addCleanup(known.stop)

    def held(self, ip: str):
        """A thread holding `ip`'s probe slot until the returned event is set."""
        release, holding = threading.Event(), threading.Event()

        def hold() -> None:
            with reconciler._PROBES.slot(ip):
                holding.set()
                release.wait(10)

        holder = threading.Thread(target=hold)
        holder.start()
        self.assertTrue(holding.wait(5))

        def stop() -> None:
            release.set()
            holder.join(5)

        self.addCleanup(stop)
        return release

    def limiter(self, spacing: float = 0.001) -> reconciler.ProbeLimiter:
        limiter = reconciler.ProbeLimiter(per_minute=60 / spacing, in_flight=8)
        limiter.register(located(("203.0.113.1", "us-east4"), ("203.0.113.2", "us-east4"),
                                 ("203.0.113.3", "us-east4")))
        patch = mock.patch.object(reconciler, "_PROBES", limiter)
        patch.start()
        self.addCleanup(patch.stop)
        # A probe a failed assertion left waiting must not outlive the test.
        self.addCleanup(limiter.close)
        return limiter

    def test_only_the_cloud_run_job_gives_the_regional_probes_a_deadline(self) -> None:
        self.assertEqual(reconciler.canonical_deadline(1000.0), 1155.0)
        self.assertIsNone(reconciler.canonical_deadline(None))
        handed: list[tuple[str, float | None]] = []
        real_probes = reconciler.probe_regional_after

        def probes(*args):
            handed.append((reconciler._CALL.phase, reconciler._CALL.deadline))
            return real_probes(*args)

        with mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                mock.patch.object(reconciler, "probe_regional_after", side_effect=probes):
            for job in (True, False):
                result = run_reconcile(pending=frozenset(), job=job)
                self.assertEqual(result.code, 0, result.log)
        self.assertEqual(handed, [("the canonical phase", 1155.0), ("the canonical phase", None)])

    def test_a_probe_waiting_for_its_address_stops_at_its_deadline(self) -> None:
        limiter = self.limiter()
        self.held("203.0.113.1")
        began = time.monotonic()
        with self.assertRaises(reconciler.DeadlineExceeded):
            with limiter.slot("203.0.113.1", deadline=reconciler.balancer._monotonic() + 0.3):
                self.fail("a busy address gave a second probe its slot")
        waited = time.monotonic() - began
        self.assertGreater(waited, 0.25)
        self.assertLess(waited, 3)
        self.assertEqual(limiter._waiting, {})

    def test_a_probe_waiting_on_its_regions_pace_stops_at_its_deadline(self) -> None:
        limiter = self.limiter(spacing=5.0)
        with limiter.slot("203.0.113.1"):
            pass
        began = time.monotonic()
        with self.assertRaises(reconciler.DeadlineExceeded):
            with limiter.slot("203.0.113.2", deadline=reconciler.balancer._monotonic() + 0.3):
                self.fail("the region's pace was not kept")
        self.assertLess(time.monotonic() - began, 3)

    def test_a_deadline_does_not_hold_a_probe_back_and_a_past_one_starts_nothing(self) -> None:
        limiter = self.limiter()
        began = time.monotonic()
        with limiter.slot("203.0.113.1", deadline=reconciler.balancer._monotonic() + 60):
            pass
        self.assertLess(time.monotonic() - began, 1)
        with self.assertRaises(reconciler.DeadlineExceeded):
            with limiter.slot("203.0.113.2", deadline=reconciler.balancer._monotonic()):
                self.fail("a probe started after its deadline")
        # Nor at it, with its start free.
        with mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                self.assertRaises(reconciler.DeadlineExceeded):
            with limiter.slot("203.0.113.3", deadline=1000.0):
                self.fail("a probe started at its deadline")

    def test_a_probe_behind_one_that_runs_out_of_time_goes_on(self) -> None:
        # The first in the region's line waits on its pace and gives up at its
        # deadline; the next, with none, waits behind it until then, and then
        # starts at its pace instead of waiting for a wake-up that never comes.
        limiter = self.limiter(spacing=0.6)
        with limiter.slot("203.0.113.1"):
            pass
        outcomes: list[str] = []

        def first() -> None:
            try:
                with limiter.slot("203.0.113.2", deadline=reconciler.balancer._monotonic() + 0.2):
                    outcomes.append("first started")
            except reconciler.DeadlineExceeded:
                outcomes.append("first out of time")

        def second() -> None:
            try:
                with limiter.slot("203.0.113.3"):
                    outcomes.append("second started")
            except reconciler.ProbesClosed:
                outcomes.append("second never started")

        ahead = threading.Thread(target=first)
        ahead.start()
        waited = time.monotonic() + 5
        while not limiter._waiting and time.monotonic() < waited:
            time.sleep(0.005)
        behind = threading.Thread(target=second)
        behind.start()
        ahead.join(5)
        behind.join(3)
        limiter.close()
        behind.join(5)
        self.assertEqual(outcomes, ["first out of time", "second started"])

    def test_attest_ends_by_its_deadline(self) -> None:
        self.limiter()
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        full = reconciler.ATTESTATION_TIMEOUT_SECONDS
        with mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                mock.patch.object(reconciler, "_run_verifier", return_value=completed) as run:
            for deadline, timeout in ((1000.5, 0.5), (1010.0, 10.0), (1000.0 + full, full), (5000.0, full),
                                      (None, full)):
                with self.subTest(deadline=deadline), reconciler._calls_until(deadline):
                    self.assertTrue(reconciler.attest("203.0.113.1", "sha256:release"))
                    self.assertEqual(run.call_args.kwargs, {"timeout": timeout})

    def test_attest_cut_short_by_its_deadline_is_no_answer_and_its_own_timeout_a_failure(self) -> None:
        self.limiter()
        full = reconciler.ATTESTATION_TIMEOUT_SECONDS
        with mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                mock.patch.object(reconciler, "_run_verifier",
                                  side_effect=subprocess.TimeoutExpired(["verify"], 1.0)), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            with reconciler._calls_until(1010.0), self.assertRaises(reconciler.DeadlineExceeded):
                reconciler.attest("203.0.113.1", "sha256:release")
            self.assertEqual(err.getvalue(), "")
            for deadline in (1000.0 + full, 5000.0, None):
                with self.subTest(deadline=deadline), reconciler._calls_until(deadline):
                    self.assertFalse(reconciler.attest("203.0.113.1", "sha256:release"))
        self.assertIn("[probe-error] 203.0.113.1: TimeoutExpired", err.getvalue())

    def test_attest_starts_no_verifier_once_its_deadline_has_passed(self) -> None:
        handed: list[float | None] = []

        class Free:
            @contextlib.contextmanager
            def slot(self, ip: str, cost: int = 1, deadline: float | None = None, halted=None):
                handed.append(deadline)
                yield

        with mock.patch.object(reconciler, "_PROBES", Free()), \
                mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                mock.patch.object(reconciler, "_run_verifier") as run:
            for deadline in (1000.0, 999.0):
                with self.subTest(deadline=deadline), reconciler._calls_until(deadline), \
                        self.assertRaises(reconciler.DeadlineExceeded):
                    reconciler.attest("203.0.113.1", "sha256:release")
        run.assert_not_called()
        self.assertEqual(handed, [1000.0, 999.0])

    def regional(self):
        stack = contextlib.ExitStack()
        for name, value in (("GCP_ENCLAVE_REGIONS", SERVING), ("GCP_ENCLAVE_PENDING_REGIONS", PENDING),
                            ("REGIONAL_SUFFIX", "quillrouter.com")):
            stack.enter_context(mock.patch.object(reconciler, name, value))
        self.addCleanup(stack.close)

    def test_the_regional_probes_hand_their_deadline_on_and_a_cut_one_is_raised(self) -> None:
        self.regional()
        asked: list[tuple[str, str, float | None, str]] = []

        def attest(ip: str, digest: str, host: str) -> bool:
            asked.append((ip, host, reconciler._CALL.deadline, reconciler._CALL.phase))
            if ip == EAST:
                raise reconciler._deadline_reached()
            return True

        healthy = [{"name": "central", "region": "us-central1", "ip": CENTRAL},
                   {"name": "east", "region": "us-east4", "ip": EAST}]
        # A cut probe says nothing of its instance.
        for probe in (reconciler.probe_regional_instances, reconciler.attest_regional_instances):
            asked.clear()
            with self.subTest(probe=probe.__name__), mock.patch.object(reconciler, "attest", side_effect=attest), \
                    reconciler._calls_until(1234.0, "the canonical phase"), \
                    self.assertRaisesRegex(reconciler.DeadlineExceeded, "^the canonical phase reached its deadline$"):
                probe(healthy, "sha256:release")
            self.assertEqual(sorted(asked), [
                (CENTRAL, CENTRAL_REGIONAL[:-1], 1234.0, "the canonical phase"),
                (EAST, EAST_REGIONAL[:-1], 1234.0, "the canonical phase")])

    def test_each_region_is_written_from_who_stays_within_its_floor_and_is_never_blanked(self) -> None:
        self.regional()
        other, spare = "203.0.113.44", "203.0.113.45"
        # floor, the region's addresses that passed, what its record holds,
        # who the read before the writes finds staying, what is written.
        cases = {
            # One of the two that passed has stopped since: the record of two
            # is written with the other, down to the floor.
            "one gone, shrunk to the floor": (1, [EAST, other], [EAST, spare], {other}, [other]),
            # The only one that passed has stopped since: the record keeps
            # what it holds, with no floor too; it is never blanked.
            "all gone": (1, [EAST], [EAST], set(), None),
            "all gone, no floor": (0, [EAST], [EAST], set(), None),
            # Nothing to change: not written again.
            "already correct": (1, [EAST], [EAST], {EAST}, None),
            # Below a floor of two a record is never shrunk, but may be
            # replaced by one of the same size.
            "below the floor, shrinking": (2, [EAST], [EAST, spare], {EAST}, None),
            "below the floor, same size": (2, [other], [EAST], {other}, [other]),
        }
        for case, (floor, passed, held, staying, written) in cases.items():
            with self.subTest(case=case), \
                    mock.patch.object(reconciler, "MIN_HEALTHY_REGIONAL", floor), \
                    mock.patch.object(reconciler, "current_dns_record", return_value=None), \
                    mock.patch.object(reconciler, "current_dns_ips", return_value=held), \
                    mock.patch.object(reconciler, "set_dns_ips") as set_ips, \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                reconciler.reconcile_regional({"us-east4": passed}, True,
                                              staying=lambda live=frozenset(staying): live)
                if written is None:
                    set_ips.assert_not_called()
                else:
                    set_ips.assert_called_once_with(reconciler.REGIONAL_ZONE, EAST_REGIONAL, written)
                if case.startswith("one gone") or case.startswith("all gone"):
                    self.assertIn(f"  regional {EAST_REGIONAL}: leaving out ['{EAST}']", err.getvalue())
                if case == "already correct":
                    self.assertIn(f"  regional {EAST_REGIONAL} already correct (1 A)", err.getvalue())

    def test_a_region_whose_turn_comes_after_the_phases_deadline_keeps_its_name(self) -> None:
        self.regional()
        for took, written, cut in ((7.0, [CENTRAL_REGIONAL], True),
                                   (6.9, [CENTRAL_REGIONAL, EAST_REGIONAL], False)):
            now = [1143.0]
            changed: list[str] = []

            def run(argv, timeout=None, **kwargs):
                if argv[3] != "list":
                    changed.append(argv[4])
                    if len(changed) == 1:
                        now[0] += took
                return subprocess.CompletedProcess(argv, 0, "[]", "")

            with self.subTest(took=took), \
                    mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: now[0]), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                    mock.patch.object(reconciler, "_check_pinned_drains"), \
                    contextlib.redirect_stderr(io.StringIO()), \
                    reconciler._calls_until(1150.0, "the canonical phase"):
                with (self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                             "^the canonical phase reached its deadline$")
                      if cut else contextlib.nullcontext()):
                    reconciler.reconcile_regional({"us-central1": [CENTRAL], "us-east4": [EAST]}, True)
                self.assertEqual(changed, written)
        # Without a deadline (outside the job) no clock is read.
        with mock.patch.object(reconciler.balancer, "_monotonic") as clock, \
                mock.patch.object(reconciler, "current_dns_record", return_value=None), \
                mock.patch.object(reconciler, "current_dns_ips", return_value=[]), \
                mock.patch.object(reconciler, "set_dns_ips") as set_ips, \
                contextlib.redirect_stderr(io.StringIO()):
            reconciler.reconcile_regional({"us-east4": [EAST]}, True)
        clock.assert_not_called()
        set_ips.assert_called_once_with(reconciler.REGIONAL_ZONE, EAST_REGIONAL, [EAST])

    def test_the_phases_deadline_bounds_each_read_and_change_and_is_checked_right_before_the_change(self) -> None:
        # A write that starts just before the phase's deadline (1150), whose
        # reads or change run long: each gcloud call gets at most what is
        # left, and one cut there, or a change whose turn comes once the
        # deadline has passed, is raised and leaves the region as it was.
        self.regional()
        for case in ("read cut", "change cut", "end passed before the change"):
            with self.subTest(case=case):
                now = [1146.0 if case == "read cut" else 1143.0]
                calls: list[tuple[str, float | None]] = []
                captured: list[tuple[object, object]] = []

                def run(argv, timeout=None, **kwargs):
                    verb = argv[3]
                    calls.append((verb, timeout))
                    if verb != "list":
                        captured.append((kwargs.get("capture_output"), kwargs.get("text")))
                    if verb == "list":
                        if case == "read cut":
                            now[0] = 1150.5
                            raise subprocess.TimeoutExpired(argv, timeout)
                        if case == "end passed before the change" and len(calls) > 2:
                            # The change's own read of the record answers late.
                            now[0] = 1150.2
                        return subprocess.CompletedProcess(argv, 0, "[]", "")
                    now[0] = 1150.1
                    raise subprocess.TimeoutExpired(argv, timeout)

                with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: now[0]), \
                        mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                        mock.patch.object(reconciler, "_check_pinned_drains"), \
                        mock.patch.object(reconciler.time, "sleep"), \
                        contextlib.redirect_stderr(io.StringIO()) as err, \
                        reconciler._calls_until(1150.0, "the canonical phase"), \
                        self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                               "^the canonical phase reached its deadline$"):
                    reconciler.reconcile_regional({"us-east4": [EAST]}, True)
                changes = [timeout for verb, timeout in calls if verb != "list"]
                reads = [timeout for verb, timeout in calls if verb == "list"]
                self.assertTrue(reads)
                self.assertTrue(all(timeout is not None and timeout <= 1150.0 - 1143.0 for timeout in reads),
                                calls)
                if case == "read cut":
                    self.assertEqual(reads, [4.0])
                    self.assertEqual(changes, [])
                else:
                    # The change is given what is left, and none starts after the end.
                    self.assertEqual(changes, [7.0] if case == "change cut" else [])
                    # Its output is still captured as text, for the error it raises.
                    self.assertEqual(captured, [(True, True)] if case == "change cut" else [])
                self.assertNotIn("APPLIED", err.getvalue())

    def test_a_read_cut_at_the_phases_deadline_on_its_last_attempt_leaves_the_region_as_it_was(self) -> None:
        # Its only attempt runs to the deadline (1150): the region is left as
        # it was, whether the read was of the record as it is (the first) or
        # the write's own read of it (the second), and no change starts.
        self.regional()
        for cut in (1, 2):
            with self.subTest(cut=cut):
                now = [1143.0]
                calls: list[tuple[str, float | None]] = []

                def run(argv, timeout=None, **kwargs):
                    calls.append((argv[3], timeout))
                    if len(calls) == cut:
                        now[0] += timeout
                        raise subprocess.TimeoutExpired(argv, timeout)
                    return subprocess.CompletedProcess(argv, 0, "[]", "")

                with mock.patch.object(reconciler, "GCLOUD_ATTEMPTS", 1), \
                        mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: now[0]), \
                        mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                        mock.patch.object(reconciler, "_check_pinned_drains"), \
                        mock.patch.object(reconciler.time, "sleep"), \
                        contextlib.redirect_stderr(io.StringIO()) as err, \
                        reconciler._calls_until(1150.0, "the canonical phase"), \
                        self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                               "^the canonical phase reached its deadline$"):
                    reconciler.reconcile_regional({"us-east4": [EAST]}, True)
                self.assertEqual(calls, [("list", 7.0)] * cut)
                self.assertEqual(now, [1150.0])
                self.assertNotIn("APPLIED", err.getvalue())

    def test_a_deadline_that_any_read_before_the_writes_reached_comes_before_whatever_another_raised(self) -> None:
        # The records and who is staying are read beside each other, and any
        # of them can end first: one that failed does not hide that another
        # reached the phase's deadline. What is raised decides nothing else:
        # each region whose record was read is written, unless who is staying
        # was not.
        self.regional()
        cut = reconciler.DeadlineExceeded("the canonical phase reached its deadline")
        broken = RuntimeError("a record could not be read")
        unknown = reconciler.StayingUnknown("who is staying could not be read")
        for central, east, staying, first in itertools.product(
                (None, broken, cut), (None, broken, cut), (None, unknown, cut), ("records", "staying")):
            begun = {CENTRAL_REGIONAL: threading.Event(), EAST_REGIONAL: threading.Event()}
            read = {CENTRAL_REGIONAL: threading.Event(), EAST_REGIONAL: threading.Event()}
            asked = threading.Event()

            def ends(error: Exception | None, before: list[threading.Event], mine: threading.Event) -> None:
                for event in before:
                    self.assertTrue(event.wait(5))
                mine.set()
                if error is not None:
                    raise error

            def held(_zone: str, record: str) -> list[str]:
                begun[record].set()
                ends(central if record == CENTRAL_REGIONAL else east, [asked] if first == "staying" else [],
                     read[record])
                return []

            def who() -> frozenset[str]:
                # Both records' reads are under way: one not begun when this
                # raises never is.
                ends(staying, list((read if first == "records" else begun).values()), asked)
                self.assertEqual(written, [], "a region was written before who is staying was known")
                return frozenset({CENTRAL, EAST})

            errors = [staying, central, east]
            expected = cut if cut in errors else next((error for error in errors if error is not None), None)
            written: list[tuple[str, list[str]]] = []
            with self.subTest(central=central, east=east, staying=staying, first=first), \
                    mock.patch.object(reconciler, "current_dns_ips", side_effect=held), \
                    mock.patch.object(reconciler, "set_dns_ips",
                                      side_effect=lambda _zone, record, ips: written.append((record, ips))), \
                    contextlib.redirect_stderr(io.StringIO()):
                raised = None
                try:
                    reconciler.reconcile_regional({"us-central1": [CENTRAL], "us-east4": [EAST]}, True, staying=who)
                except (reconciler.DeadlineExceeded, reconciler.StayingUnknown, RuntimeError) as exc:
                    raised = exc
                self.assertIs(raised, expected)
                self.assertEqual(written, [] if staying is not None else [
                    (record, [ip]) for record, ip, error in (
                        (CENTRAL_REGIONAL, CENTRAL, central), (EAST_REGIONAL, EAST, east)) if error is None])

    # Three regions, in their order, each with two VMs that passed their
    # probes: one that stays, and one that is gone from there since.
    EUROPE_REGIONAL = "api-europe-west4.quillrouter.com."
    STAYS = {EUROPE_REGIONAL: "203.0.113.41", CENTRAL_REGIONAL: CENTRAL, EAST_REGIONAL: EAST}
    GONE = {EUROPE_REGIONAL: "203.0.113.44", CENTRAL_REGIONAL: "203.0.113.45", EAST_REGIONAL: "203.0.113.46"}
    PASSED = {"europe-west4": ["203.0.113.41", "203.0.113.44"], "us-central1": [CENTRAL, "203.0.113.45"],
              "us-east4": [EAST, "203.0.113.46"]}

    def gcloud(self, record: str, read: Callable[[list[str], float], subprocess.CompletedProcess],
               changed: list[tuple[str, str, float | None]]) -> Callable[..., subprocess.CompletedProcess]:
        """gcloud, with both VMs in each region's record; `read` answers for
        `record`. Each change, and the time it was given, goes to `changed`."""
        def run(argv: list[str], timeout: float | None = None, **_kwargs: object) -> subprocess.CompletedProcess:
            if argv[3] != "list":
                changed.append((argv[4], argv[argv.index("--rrdatas") + 1], timeout))
                return subprocess.CompletedProcess(argv, 0, "", "")
            name, kind = argv[argv.index("--name") + 1], argv[argv.index("--type") + 1]
            if name == record:
                return read(argv, timeout)
            return subprocess.CompletedProcess(argv, 0, json.dumps([] if kind != "A" else [
                {"name": name, "type": "A", "ttl": 60, "rrdatas": [self.STAYS[name], self.GONE[name]]}]), "")

        return run

    def test_a_gone_vm_leaves_every_region_whose_record_was_read_whatever_became_of_the_others_read(self) -> None:
        # One region's record cannot be read, first or last in the order: its
        # read fails, or (before the phase's deadline, with half a second
        # left) its retry's wait would pass it. Each of the other regions
        # still loses its VM that stopped, or began leaving its group, since
        # its probe; nothing is written from the record that was not read.
        self.regional()
        for unread, cut in itertools.product(self.STAYS, (True, False)):
            changed: list[tuple[str, str, float | None]] = []

            def read(argv: list[str], _timeout: float) -> subprocess.CompletedProcess:
                return subprocess.CompletedProcess(argv, 1, "", "")

            with self.subTest(unread=unread, cut=cut), \
                    mock.patch.object(reconciler.balancer, "_monotonic", return_value=1149.5), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=self.gcloud(unread, read, changed)), \
                    mock.patch.object(reconciler, "_check_pinned_drains"), \
                    mock.patch.object(reconciler.time, "sleep"), \
                    contextlib.redirect_stderr(io.StringIO()) as err, \
                    reconciler._calls_until(1150.0 if cut else None, "the canonical phase"):
                with self.assertRaisesRegex(
                        RuntimeError, "^the canonical phase reached its deadline$" if cut
                        else "^gcloud dns record-sets list failed after 3 attempts: ") as raised:
                    reconciler.reconcile_regional(self.PASSED, True, staying=lambda: frozenset(self.STAYS.values()))
                self.assertIs(isinstance(raised.exception, reconciler.DeadlineExceeded), cut)
                self.assertEqual(changed, [(record, ip, 0.5 if cut else None)
                                           for record, ip in self.STAYS.items() if record != unread])
                self.assertEqual(re.findall(r"(?m)^  regional (\S+) APPLIED$", err.getvalue()),
                                 [record for record in self.STAYS if record != unread])
                self.assertIn(f"  regional {unread}: left as it is, unread: {raised.exception}\n", err.getvalue())

    def test_a_regional_read_that_runs_to_the_deadline_holds_up_no_region_before_it(self) -> None:
        # By the clock: one record's read is still running when the phase's
        # deadline comes. The regions before it lose their VM that is gone
        # without waiting for it; those after it, as if each were read and
        # written in its turn, have no time left.
        self.regional()
        records = list(self.STAYS)
        for hung in reversed(records):
            changed: list[tuple[str, str, float | None]] = []

            def read(argv: list[str], timeout: float) -> subprocess.CompletedProcess:
                time.sleep(timeout)
                raise subprocess.TimeoutExpired(argv, timeout)

            deadline = reconciler.balancer._monotonic() + 2.0
            with self.subTest(hung=hung), \
                    mock.patch.object(reconciler.subprocess, "run", side_effect=self.gcloud(hung, read, changed)), \
                    mock.patch.object(reconciler, "_check_pinned_drains"), \
                    contextlib.redirect_stderr(io.StringIO()) as err, \
                    reconciler._calls_until(deadline, "the canonical phase"):
                with self.assertRaisesRegex(reconciler.DeadlineExceeded,
                                            "^the canonical phase reached its deadline$"):
                    reconciler.reconcile_regional(self.PASSED, True, staying=lambda: frozenset(self.STAYS.values()))
                over = reconciler.balancer._monotonic() - deadline
                self.assertGreaterEqual(over, 0)
                self.assertLess(over, 5)
                self.assertEqual([(record, ip) for record, ip, _timeout in changed],
                                 [(record, self.STAYS[record]) for record in records[:records.index(hung)]])
                self.assertIn(f"  regional {hung}: left as it is, unread: the canonical phase reached its deadline\n",
                              err.getvalue())

    def test_the_regions_after_a_slow_read_that_fails_are_written_in_the_time_it_leaves(self) -> None:
        # The first record's read runs to its own timeout three times, 30 s in
        # all: the two regions after it are written with the 70 s then left.
        self.regional()
        hung, *after = self.STAYS
        now = [1100.0]
        changed: list[tuple[str, str, float | None]] = []

        def read(argv: list[str], timeout: float) -> subprocess.CompletedProcess:
            now[0] += timeout
            raise subprocess.TimeoutExpired(argv, timeout)

        with mock.patch.object(reconciler.balancer, "_monotonic", side_effect=lambda: now[0]), \
                mock.patch.object(reconciler.subprocess, "run", side_effect=self.gcloud(hung, read, changed)), \
                mock.patch.object(reconciler, "_check_pinned_drains"), \
                mock.patch.object(reconciler.time, "sleep"), \
                contextlib.redirect_stderr(io.StringIO()), \
                reconciler._calls_until(1200.0, "the canonical phase"), \
                self.assertRaisesRegex(RuntimeError, "^gcloud dns record-sets list failed after 3 attempts: "):
            reconciler.reconcile_regional(self.PASSED, True, staying=lambda: frozenset(self.STAYS.values()))
        self.assertEqual(changed, [(record, self.STAYS[record], 70.0) for record in after])

    def test_a_regional_round_that_stops_early_begins_no_more_reads(self) -> None:
        # With one thread for the reads, the first region's has answered, the
        # second's is under way and the third's has not begun when the round
        # stops: it never begins.
        self.regional()
        first, second, _third = self.STAYS
        real_pool = concurrent.futures.ThreadPoolExecutor
        real_shutdown = real_pool.shutdown
        stops = {
            "the drains changed": reconciler.DrainsChangedError("the drains changed"),
            "a write failed": RuntimeError("a record could not be written"),
            "who is staying is unknown": reconciler.StayingUnknown("who is staying could not be read"),
            "who is staying is cut short": reconciler.DeadlineExceeded("the canonical phase reached its deadline"),
        }
        for case, error in stops.items():
            under_way, left = threading.Event(), threading.Event()
            asked: list[str] = []

            def held(_zone: str, record: str) -> list[str]:
                asked.append(record)
                if record == second:
                    under_way.set()
                    self.assertTrue(left.wait(10))
                return []

            def stop(*_args: object) -> frozenset[str]:
                self.assertTrue(under_way.wait(10))
                raise error

            def shutdown(pool, wait: bool = True, *, cancel_futures: bool = False) -> None:
                real_shutdown(pool, False, cancel_futures=cancel_futures)
                left.set()
                real_shutdown(pool, wait)

            writing = case in ("the drains changed", "a write failed")
            with self.subTest(case=case), \
                    mock.patch.object(concurrent.futures, "ThreadPoolExecutor",
                                      side_effect=lambda max_workers, **kwargs: real_pool(1, **kwargs)), \
                    mock.patch.object(real_pool, "shutdown", shutdown), \
                    mock.patch.object(reconciler, "current_dns_ips", side_effect=held), \
                    mock.patch.object(reconciler, "set_dns_ips", side_effect=stop) as write, \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(type(error)) as raised:
                    reconciler.reconcile_regional(
                        self.PASSED, True, staying=(lambda: frozenset(self.STAYS.values())) if writing else stop)
                self.assertIs(raised.exception, error)
                self.assertEqual(asked, [first, second])
                self.assertEqual(write.call_count, 1 if writing else 0)

    def test_a_regional_round_that_stops_early_waits_for_a_hung_read_until_the_deadline_at_most(self) -> None:
        # By the clock: the drains changed before the first write, with the
        # last region's read under way, and hung.
        self.regional()
        first, *_, last = self.STAYS
        changed: list[tuple[str, str, float | None]] = []
        begun = threading.Event()

        def read(argv: list[str], timeout: float) -> subprocess.CompletedProcess:
            begun.set()
            time.sleep(timeout)
            raise subprocess.TimeoutExpired(argv, timeout)

        moved = reconciler.DrainsChangedError("the drains changed")

        def check() -> None:
            self.assertTrue(begun.wait(10))
            raise moved

        deadline = reconciler.balancer._monotonic() + 2.0
        with mock.patch.object(reconciler.subprocess, "run", side_effect=self.gcloud(last, read, changed)), \
                mock.patch.object(reconciler, "_check_pinned_drains", side_effect=check), \
                contextlib.redirect_stderr(io.StringIO()) as err, \
                reconciler._calls_until(deadline, "the canonical phase"), \
                self.assertRaises(reconciler.DrainsChangedError) as raised:
            reconciler.reconcile_regional(self.PASSED, True, staying=lambda: frozenset(self.STAYS.values()))
        over = reconciler.balancer._monotonic() - deadline
        self.assertIs(raised.exception, moved)
        self.assertGreaterEqual(over, 0)
        self.assertLess(over, 5)
        self.assertEqual([thread for thread in threading.enumerate() if thread.name.startswith("regional_")], [])
        self.assertEqual(changed, [])
        self.assertEqual(re.findall(r"(?m)^  regional (\S+) \[", err.getvalue()), [first])

    def test_a_regional_write_that_fails_stops_those_after_it_and_a_deadline_is_what_is_raised(self) -> None:
        self.regional()
        europe, west = "api-europe-west4.quillrouter.com.", WEST_RECORD
        regions = {europe: "europe-west4", CENTRAL_REGIONAL: "us-central1", EAST_REGIONAL: "us-east4",
                   west: "us-west1"}
        cut = reconciler.DeadlineExceeded("the canonical phase reached its deadline")
        read, write = RuntimeError("a record could not be read"), RuntimeError("a record could not be written")
        moved = reconciler.DrainsChangedError("the drains changed")
        # What each record's read and write raise, whose writes are tried, and what is raised.
        for case, (reads, writes, tried, raised) in {
            "nothing fails": ({}, {}, [europe, CENTRAL_REGIONAL, EAST_REGIONAL, west], None),
            "a write fails": ({}, {CENTRAL_REGIONAL: write}, [europe, CENTRAL_REGIONAL], write),
            "a write is cut short": ({}, {CENTRAL_REGIONAL: cut}, [europe, CENTRAL_REGIONAL], cut),
            "a read, then a write": ({europe: read}, {EAST_REGIONAL: write}, [CENTRAL_REGIONAL, EAST_REGIONAL], read),
            "a read, then a write cut short": ({europe: read}, {CENTRAL_REGIONAL: cut}, [CENTRAL_REGIONAL], cut),
            "a read cut short, then a write": ({europe: cut}, {CENTRAL_REGIONAL: write}, [CENTRAL_REGIONAL], cut),
            "a write, and the read of one after it": ({EAST_REGIONAL: read}, {europe: write}, [europe], read),
            "a write, and one after it cut short": ({EAST_REGIONAL: cut}, {europe: write}, [europe], cut),
            "two reads": ({europe: read, west: cut}, {}, [CENTRAL_REGIONAL, EAST_REGIONAL], cut),
            # Not a write that failed: the pass stops there, as it says.
            "the drains changed": ({EAST_REGIONAL: cut}, {europe: moved}, [europe], moved),
        }.items():
            asked: list[str] = []
            begun = {record: threading.Event() for record in regions}

            def held(_zone: str, record: str) -> list[str]:
                begun[record].set()
                if record in reads:
                    raise reads[record]
                return []

            def change(_zone: str, record: str, _ips: list[str]) -> None:
                asked.append(record)
                if record in writes:
                    # Every read is under way: one not begun by now never is.
                    for event in begun.values():
                        self.assertTrue(event.wait(5))
                    raise writes[record]

            with self.subTest(case=case), \
                    mock.patch.object(reconciler, "current_dns_ips", side_effect=held), \
                    mock.patch.object(reconciler, "set_dns_ips", side_effect=change), \
                    contextlib.redirect_stderr(io.StringIO()) as err:
                ended: BaseException | None = None
                try:
                    reconciler.reconcile_regional({region: [EAST] for region in regions.values()}, True)
                except (RuntimeError, reconciler.DrainsChangedError) as exc:
                    ended = exc
                self.assertIs(ended, raised)
                self.assertEqual(asked, tried)
                failed = [(record, writes[record]) for record in tried if record in writes and raised is not moved]
                self.assertEqual(re.findall(r"(?m)^  regional (\S+): its write failed, and stops those after it: (.*)$",
                                            err.getvalue()),
                                 [(record, str(error)) for record, error in failed])
                self.assertEqual(re.findall(r"(?m)^  regional (\S+) APPLIED$", err.getvalue()),
                                 [record for record in tried if record not in writes])

    def test_in_the_job_a_stale_address_leaves_its_region_while_anothers_read_reaches_the_deadline(self) -> None:
        real, stale = reconciler.current_dns_ips, "203.0.113.45"
        holds = {record: {"name": record, "type": "A", "ttl": 60, "rrdatas": [ip, stale]}
                 for record, ip in ((CENTRAL_REGIONAL, CENTRAL), (EAST_REGIONAL, EAST))}
        for unread, other, ip in ((CENTRAL_REGIONAL, EAST_REGIONAL, EAST), (EAST_REGIONAL, CENTRAL_REGIONAL, CENTRAL)):
            def held(zone: str, record: str) -> list[str]:
                if record == unread:
                    raise reconciler._deadline_reached()
                return real(zone, record)

            with self.subTest(unread=unread), mock.patch.object(reconciler, "current_dns_ips", side_effect=held):
                result = run_reconcile(pending=frozenset(), job=True, initial_dns=dict(holds))
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(self.ALERT.findall(result.log), [self.CUT])
                self.assertEqual({record: result.writes.get(record) for record in holds}, {other: [ip], unread: None})
                self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])

    def test_in_the_job_a_regional_record_cut_short_beside_a_failed_read_is_the_phases_deadline(self) -> None:
        real = reconciler.current_dns_ips
        for cut in (True, False):
            begun = threading.Event()

            def held(zone: str, record: str) -> list[str]:
                if record == EAST_REGIONAL:
                    begun.set()
                    if cut:
                        raise reconciler._deadline_reached()
                return real(zone, record)

            def who(*_args: object) -> frozenset[str]:
                # That record's read is under way: not begun by now, it never is.
                self.assertTrue(begun.wait(10))
                raise reconciler.StayingUnknown("the list could not be read")

            with self.subTest(cut=cut), \
                    mock.patch.object(reconciler, "staying_addresses", side_effect=who), \
                    mock.patch.object(reconciler, "current_dns_ips", side_effect=held):
                result = run_reconcile(pending=frozenset(), job=True)
                self.assertEqual(result.code, 1, result.log)
                self.assertEqual(self.ALERT.findall(result.log), [self.CUT] if cut else [])
                self.assertIn("reconcile: ERROR: the canonical phase reached its deadline; " if cut
                              else "reconcile: ERROR: the list could not be read; ", result.log)
                for record in (CENTRAL_REGIONAL, EAST_REGIONAL):
                    self.assertNotIn(record, result.writes)
                self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])

    def test_with_no_region_to_write_who_is_staying_is_not_read(self) -> None:
        self.regional()
        for by_region in ({"us-east4": []}, {"a-retired-region": [EAST]}, {}):
            staying = mock.Mock(return_value=frozenset({EAST}))
            with self.subTest(by_region=by_region), \
                    mock.patch.object(reconciler, "current_dns_record") as record, \
                    mock.patch.object(reconciler, "current_dns_ips") as ips, \
                    mock.patch.object(reconciler, "set_dns_ips") as write, \
                    contextlib.redirect_stderr(io.StringIO()):
                reconciler.reconcile_regional(by_region, True, staying=staying)
            staying.assert_not_called()
            record.assert_not_called()
            ips.assert_not_called()
            write.assert_not_called()

    def test_in_the_job_a_regional_probe_cut_short_keeps_every_regional_name_and_fails_the_pass(self) -> None:
        real_probes = reconciler.probe_regional_instances

        def probes(healthy, digest):
            real_probes(healthy, digest)
            raise reconciler._deadline_reached()

        with mock.patch.object(reconciler, "probe_regional_instances", side_effect=probes):
            result = run_reconcile(pending=frozenset(), job=True)
        self.assertEqual(result.code, 1, result.log)
        for record in (CENTRAL_REGIONAL, EAST_REGIONAL):
            self.assertNotIn(record, result.writes)
        # The canonical name and its mirror, as in every pass.
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertEqual(result.writes["api.quillrouter.com."], [CENTRAL, EAST])
        self.assertIn("reconcile: ERROR: the canonical phase reached its deadline; ", result.log)
        self.assertEqual(self.ALERT.findall(result.log), [self.CUT])

    def test_a_pass_that_publishes_no_regional_name_runs_out_of_no_time(self) -> None:
        result = run_reconcile(pending=frozenset(), publish_regional=False)
        self.assertEqual(result.code, 0, result.log)
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])
        self.assertFalse([name for name in result.writes if name.startswith("api-")])

    def test_regional_names_kept_beside_a_failed_membership_exit_1(self) -> None:
        # A failed membership alone is its own status; with anything else
        # failed too, the job's pass exits 1. A phase that ran out of time has
        # its line; names kept because who is staying could not be read have
        # none. Outside the job those names are written all the same.
        unknown = reconciler.StayingUnknown("the running instances could not be listed")
        for job, outcomes, status, lines in (
                (True, [None], reconciler.MEMBERSHIP_FAILED_STATUS, 1),
                (True, [reconciler.DeadlineExceeded("the canonical phase reached its deadline")], 1, 2),
                (True, [unknown], 1, 1),
                (False, [unknown, None], reconciler.MEMBERSHIP_FAILED_STATUS, 1)):
            with self.subTest(job=job, outcomes=outcomes), \
                    mock.patch.object(reconciler, "reconcile_membership",
                                      side_effect=MembershipRecordTests.failed_membership), \
                    mock.patch.object(reconciler, "reconcile_regional", side_effect=outcomes):
                result = run_reconcile(pending=frozenset(), job=job)
                self.assertEqual(result.code, status, result.log)
                alerts = self.ALERT.findall(result.log)
                self.assertEqual(len(alerts), lines, result.log)
                self.assertEqual(self.CUT in alerts, lines == 2)
                self.assertEqual("reconcile: ERROR: the running instances could not be listed; the regional "
                                 "names keep their last-good records" in result.log,
                                 job and outcomes == [unknown])

    def test_in_the_job_a_regional_name_kept_for_want_of_who_is_staying_fails_the_pass_and_pages_nobody(self) -> None:
        with mock.patch.object(reconciler, "reconcile_regional",
                               side_effect=reconciler.StayingUnknown("the list could not be read")) as regional:
            result = run_reconcile(pending=frozenset(), job=True)
        self.assertEqual(regional.call_count, 1)
        self.assertEqual(result.code, 1, result.log)
        self.assertIn("reconcile: ERROR: the list could not be read; the regional names keep "
                      "their last-good records", result.log)
        self.assertEqual(self.ALERT.findall(result.log), [])
        self.assertEqual(result.writes["api.trustedrouter.com."], [CENTRAL, EAST])


BENCH = Path(__file__).with_name("bench_reconcile_pass.py")
BENCH_SPEC = importlib.util.spec_from_file_location("bench_reconcile_pass", BENCH)
assert BENCH_SPEC is not None and BENCH_SPEC.loader is not None
bench = importlib.util.module_from_spec(BENCH_SPEC)
BENCH_SPEC.loader.exec_module(bench)


class HungInstanceTests(unittest.TestCase):
    """One instance stays up and every attestation of it hangs, after the first
    round: the bench's hung-vm pass (tools/bench_reconcile_pass.py), the real
    main() on the production job's measured costs at their 90th percentile,
    with one instance of each region replaced. The six passes run side by
    side, each in its own process."""

    SIZES = (2, 8)
    MODES = ("off", "mixed", "only")
    # Real seconds a bench second: a pass takes about fifteen.
    SCALE = "0.1"

    def test_a_hung_instance_cannot_hold_the_pass_past_the_jobs_timeout(self) -> None:
        runs = {}
        for mode in self.MODES:
            for per_region in self.SIZES:
                runs[mode, per_region] = subprocess.Popen(
                    [sys.executable, str(BENCH), "--cpus", "4", "--per-region", str(per_region),
                     "--spread", "p90", "--mode", mode, "--fault", "hung-vm", "--passes", "changing",
                     "--scale", self.SCALE, "--json"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            outputs = {key: run.communicate(timeout=600) for key, run in runs.items()}
        finally:
            for run in runs.values():
                if run.poll() is None:
                    run.kill()
                    run.wait()
        for (mode, per_region), (out, err) in outputs.items():
            with self.subTest(mode=mode, instances=4 * per_region):
                self.assertTrue(out.strip(), err)
                self.assert_hung_pass(json.loads(out.splitlines()[-1]), mode, per_region)

    def test_what_a_hung_instance_leaves_stale_the_passes_after_it_write(self) -> None:
        # At 32 instances: the pass in which the fleet changes and the
        # instance hangs runs out of time for some names and exits 1, with
        # the [FAIL] lines of the phases that were cut. Two more passes follow
        # with the instance hung from their start. What the first left stale
        # the next ones write (the second may run out of time for the last of
        # it), and the third exits 0 with every name right. Each ends in time
        # for its lease's release, and no name is ever written wrong.
        runs = {mode: subprocess.Popen(
                    [sys.executable, str(BENCH), "--cpus", "4", "--per-region", "8", "--spread", "p90",
                     "--mode", mode, "--fault", "hung-vm", "--passes", "changing", "again", "again",
                     "--scale", self.SCALE, "--json"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for mode in self.MODES}
        try:
            outputs = {mode: run.communicate(timeout=900) for mode, run in runs.items()}
        finally:
            for run in runs.values():
                if run.poll() is None:
                    run.kill()
                    run.wait()
        fleet = bench.instances(8, replaced=True)
        address = {row["name"]: row["networkInterfaces"][0]["accessConfigs"][0]["natIP"] for row in fleet}
        regional: dict[str, set[str]] = {}
        for row in fleet:
            regional.setdefault(f"api-{row['zone'].split('/')[-1][:-2]}.quillrouter.com.", set()).add(
                address[row["name"]])
        for mode, (out, err) in outputs.items():
            with self.subTest(mode=mode):
                passes = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
                self.assertEqual([result["pass"] for result in passes], ["changing", "again", "again"], err)
                for result in passes:
                    self.assert_in_time(result)
                self.assertEqual(passes[0]["code"], 1)
                self.assertEqual(self.cut(passes[0]), {"derived", "canonical"})
                self.assertLessEqual(self.cut(passes[1]), {"canonical"})
                last = passes[-1]
                self.assertEqual((last["code"], last["fail_lines"]), (0, []))
                hung = last["faulty"]
                for name, ips in last["records_after"].items():
                    self.assertNotIn(hung, ips, name)
                for name, ips in regional.items():
                    self.assertEqual(last["records_after"][name], sorted(ips - {hung}), name)
                # The balancer still sends to the hung instance (its readiness
                # answer stays healthy) and it does not attest, so from the
                # first pass that finds it failing the balancer's check
                # refuses, in every setting: the canonical name and its
                # mirror hold the fleet less it.
                for name in ("api.trustedrouter.com.", "api.quillrouter.com."):
                    self.assertEqual(last["records_after"][name], sorted(set(address.values()) - {hung}), name)

    @staticmethod
    def cut(result: dict) -> set[str]:
        """The phases whose deadline a pass's [FAIL] lines say cut them short."""
        derived, canonical = bench.PHASE_CUT_LINES
        return {name for name, line in (("derived", derived), ("canonical", canonical))
                if any(printed.startswith(line) for printed in result["fail_lines"])}

    def assert_in_time(self, result: dict) -> None:
        """The pass ended by the deadline of its lease's release, its
        membership by its own, with the lease released, no [FAIL] line but
        those of the two phases, and no name written with an address it did
        not verify."""
        self.assertLessEqual(result["end"], bench.PASS_ENDS_BY)
        self.assertLessEqual(result["membership_end"], bench.MEMBERSHIP_ENDS_BY)
        self.assertEqual(result["lease_state"], "cooldown")
        self.assertEqual(len(result["fail_lines"]), len(self.cut(result)), result["fail_lines"])
        self.assertEqual((result["unexpected"], result["unverified"]), ([], []))
        self.assertTrue(result["ok"])

    def assert_hung_pass(self, result: dict, mode: str, per_region: int) -> None:
        fleet = bench.instances(per_region, replaced=True)
        address = {row["name"]: row["networkInterfaces"][0]["accessConfigs"][0]["natIP"] for row in fleet}
        everyone = sorted(address.values())
        by_region: dict[str, list[str]] = {}
        for row in fleet:
            by_region.setdefault(row["zone"].split("/")[-1][:-2], []).append(address[row["name"]])
        before, after, hung = result["records_before"], result["records_after"], result["faulty"]
        # The pass ends in time, and fails: the hung instance's policy probes
        # are not all answered by the derived names' deadline, nor its
        # regional probe by the canonical phase's.
        self.assertEqual(result["code"], 1)
        self.assert_in_time(result)
        self.assertEqual(self.cut(result), {"derived", "canonical"})
        # The membership records, as in a pass without the hung instance: it
        # attested in the first round.
        for name in sorted(MEMBERSHIP_NAMES):
            self.assertEqual(after[name], everyone, name)
        # So are the canonical name, its mirror and every other region's name,
        # each as far as the canonical phase got in what time was left it; one
        # it did not reach keeps what it held. The hung instance's region
        # always does.
        canonical = {"off": everyone, "mixed": sorted([*everyone, bench.BALANCER_ADDRESS]),
                     "only": [bench.BALANCER_ADDRESS]}[mode]
        regional = {f"api-{region}.quillrouter.com.": sorted(ips) for region, ips in by_region.items()}
        east = "api-us-east4.quillrouter.com."
        self.assertEqual(after[east], before[east])
        for name, ips in {"api.trustedrouter.com.": canonical, "api.quillrouter.com.": canonical,
                          **regional}.items():
            self.assertIn(after[name], (before[name], ips), name)
        # The policy names wait on the hung instance until their deadline and
        # keep what they hold; a derived name written without it holds none
        # but the fleet's.
        derived = set(after) - set(regional) - MEMBERSHIP_NAMES - {"api.trustedrouter.com.", "api.quillrouter.com."}
        self.assertTrue(derived)
        for name in sorted(derived):
            if ".confidential." in name and "nytokenexchange" not in name or ".trusted." in name:
                self.assertEqual(after[name], before[name], name)
            elif after[name] != before.get(name):
                self.assertNotIn(hung, after[name], name)
                self.assertLessEqual(set(after[name]), {*everyone, bench.BALANCER_ADDRESS}, name)


class BenchClockTests(unittest.TestCase):
    """The bench (tools/bench_reconcile_pass.py) runs the reconciler on a clock
    sped up by its scale. A retry's wait and the deadline it is checked
    against must be in one unit there, or a retry near a deadline goes
    otherwise than in the job: at 0.2, a 0.5 s backoff with a second left
    was refused."""

    def outcomes(self, call, left: float) -> dict[float, tuple[str, float]]:
        """What `call(copy, deadline)` comes to at each scale, a gcloud read
        always failing, its deadline `left` bench seconds away, and how
        long it took in bench seconds."""
        failed = subprocess.CompletedProcess([], 1, "", "refused")
        seen = {}
        for scale in (1.0, 0.2):
            copy = bench.load(SCRIPT)
            with bench.bench_clock(copy, scale, 1.0), contextlib.redirect_stderr(io.StringIO()), \
                    mock.patch.object(subprocess, "run", return_value=failed):
                began = time.monotonic()
                try:
                    call(copy, copy.balancer._monotonic() + left * scale)
                    outcome = "answered"
                except Exception as exc:  # noqa: BLE001 - its kind is the outcome
                    outcome = type(exc).__name__
                seen[scale] = (outcome, (time.monotonic() - began) / scale)
        return seen

    def test_a_retry_near_its_deadline_goes_as_it_would_in_the_job(self) -> None:
        def reconciler_read(copy, deadline) -> None:
            copy.GCLOUD_ATTEMPTS = 2
            with copy._calls_until(deadline):
                copy.gcloud_json(["compute", "instances", "list"])

        def balancer_read(copy, deadline) -> None:
            copy.balancer.gcloud_json(["compute", "backend-services", "describe"], attempts=2,
                                      deadline=deadline)

        # The first backoff is 0.5 s (the reconciler's) and 1 s (the
        # balancer module's): with more left it is waited out, in full, and
        # the read fails after its second attempt; with less it is refused.
        for call, left, outcome, waited in ((reconciler_read, 1.0, "RuntimeError", 0.5),
                                            (reconciler_read, 0.4, "DeadlineExceeded", 0.0),
                                            (balancer_read, 1.5, "Unreadable", 1.0),
                                            (balancer_read, 0.8, "DeadlineReached", 0.0)):
            with self.subTest(call=call.__name__, left=left):
                seen = self.outcomes(call, left)
                self.assertEqual({scale: kind for scale, (kind, _took) in seen.items()},
                                 {1.0: outcome, 0.2: outcome})
                for scale, (_kind, took) in seen.items():
                    self.assertGreaterEqual(took, waited * 0.95, scale)

    def test_scaled_trust_list_uses_one_budget_across_opens(self) -> None:
        copy = bench.load(SCRIPT)
        clock = [100.0]
        digest = "sha256:" + "1" * 64
        failures = [http_error(self, copy.TRUST_DIGEST_URL, 503, "unavailable") for _ in range(2)]
        waits = []

        def advance(seconds):
            waits.append(seconds)
            clock[0] += seconds

        with (
            bench.bench_clock(copy, 0.25, 1.0),
            mock.patch.object(copy.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(copy.time, "sleep", side_effect=advance),
            mock.patch.object(copy.urllib.request, "urlopen",
                              side_effect=[*failures, io.BytesIO(digest.encode())]) as request,
        ):
            self.assertEqual(copy.trust_digests(), [digest])
        self.assertEqual(waits, [0.25, 0.5])
        self.assertEqual(request.call_args_list,
                         [mock.call(copy.TRUST_DIGEST_URL, timeout=t) for t in (2.5, 2.25, 1.75)])

    def test_every_wait_and_deadline_of_the_reconciler_is_a_setting_the_bench_scales(self) -> None:
        # A wait of literal seconds runs unscaled on the bench, against
        # deadlines that are scaled; a deadline of literal seconds is later
        # on the bench than in the job.
        settings, balancer_settings, scale_sleeps = bench.clock_settings(bench.load(SCRIPT), 1.0, 1.0)
        self.assertFalse(scale_sleeps)
        clocks = {"_monotonic()", "balancer._monotonic()", "time.monotonic()"}
        for path, scaled, own in ((SCRIPT, set(settings), "_sleep_bounded"),
                                  (SCRIPT.with_name("gcp_gateway_balancer.py"), set(balancer_settings), "_sleep")):
            counted = []
            for function in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if not isinstance(function, ast.FunctionDef) or function.name == own:
                    continue
                for node in ast.walk(function):
                    if isinstance(node, ast.Call) and ast.unparse(node.func) in {"time.sleep", "_sleep_bounded",
                                                                                 "_sleep"}:
                        duration = node.args[0]
                    elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) \
                            and ast.unparse(node.left) in clocks:
                        duration = node.right
                    else:
                        continue
                    counted.append(ast.unparse(node))
                    names = {name.id for name in ast.walk(duration) if isinstance(name, ast.Name)
                             and name.id.isupper()}
                    with self.subTest(path=path.name, counted=ast.unparse(node)):
                        if isinstance(duration, ast.Name) and not names:
                            continue  # a parameter: its callers are counted
                        self.assertTrue(names and names <= scaled, names)
            self.assertTrue(counted, path.name)

    def test_each_phase_ends_on_the_bench_when_it_does_in_the_job(self) -> None:
        for scale in (1.0, 0.2):
            copy = bench.load(SCRIPT)
            with bench.bench_clock(copy, scale, 1.0), \
                    mock.patch.object(copy.balancer, "_monotonic", return_value=1000.0):
                for name in ("derived_deadline", "canonical_deadline", "cleanup_deadline", "membership_deadline"):
                    with self.subTest(deadline=name, scale=scale):
                        # The clock stands at 1000: 100 bench seconds into the
                        # run, in time for every phase.
                        in_the_job = getattr(reconciler, name)(900.0) - 900.0
                        started = 1000.0 - 100.0 * scale
                        self.assertAlmostEqual(getattr(copy, name)(started) - started, in_the_job * scale)


class BenchVerdictTests(unittest.TestCase):
    def test_a_pass_is_ok_only_if_it_meets_everything_the_job_holds_it_to(self) -> None:
        derived, canonical = (line + " (and the rest)" for line in bench.PHASE_CUT_LINES)
        # As the reconciler prints them, its string literals joined.
        source = re.sub(r'"\s*\n\s*"', "", SCRIPT.read_text())
        for line in bench.PHASE_CUT_LINES:
            self.assertIn(line, source)
        good = {"fault": "none", "code": 0, "fail_lines": [], "unexpected": [], "unverified": [],
                "derived_kept": None, "lease_calls": 2, "lease_state": "cooldown",
                "membership_end": 120.0, "end": 165.0}
        fault = {**good, "fault": "hung-vm"}
        for result, ok in (
                (good, True), ({**good, "code": None}, True), ({**good, "code": 1}, False),
                ({**good, "fail_lines": [canonical]}, False), ({**good, "unexpected": ["a call"]}, False),
                ({**good, "unverified": ["a name"]}, False), ({**good, "derived_kept": False}, False),
                ({**good, "lease_calls": 1}, False),
                ({**good, "lease_state": "held"}, False), ({**good, "membership_end": None}, False),
                ({**good, "membership_end": 120.1}, False), ({**good, "end": 165.1}, False),
                # With a fault a pass may exit 1, with the two phases' lines alone.
                (fault, True), ({**fault, "code": 1}, True),
                ({**fault, "code": 1, "fail_lines": [derived, canonical]}, True),
                ({**fault, "code": 1, "fail_lines": ["[FAIL] only 1 healthy"]}, False),
                ({**fault, "code": 1, "fail_lines": [derived, "[FAIL] only 1 healthy"]}, False),
                ({**fault, "code": 4, "fail_lines": [derived]}, False), ({**fault, "code": 4}, False),
                ({**fault, "end": 165.1}, False)):
            with self.subTest(**{key: value for key, value in result.items() if value != good[key]}):
                self.assertIs(bool(bench.passed(result)), ok)


class RunEndTests(unittest.TestCase):
    def test_no_http_error_outlives_its_test(self) -> None:
        # Else it warns in the middle of a test below that compares all of stderr.
        source = Path(__file__).read_text(encoding="utf-8")
        self.assertEqual(source.count("HTTPError" + "("), 1, "make it with http_error()")

    def test_a_check_not_begun_is_made_before_the_lease_is_released_unless_a_ctrl_c_ended_the_run(self) -> None:
        # What a run's end finds not begun (held_until_shut_down) is cancelled,
        # but for the balancer's check (finish=True), however the pass ended.
        # A Ctrl-C cancels both.
        for ended, finish in itertools.product(
                (0, SystemExit("[FAIL] the pass stopped early"), reconciler.DrainsChangedError("the drains changed"),
                 RuntimeError("the pass failed"), KeyboardInterrupt()), (True, False)):
            events: list[object] = []

            def unlocked() -> int:
                reconciler._background("check", **({"finish": True} if finish else {})).submit(events.append, "checked")
                if isinstance(ended, BaseException):
                    raise ended
                return ended

            with self.subTest(ended=ended, finish=finish), held_until_shut_down("check"), \
                    mock.patch.object(sys, "argv", [str(SCRIPT), "--apply"]), \
                    mock.patch.object(reconciler, "acquire_reconcile_lease",
                                      return_value=reconciler.ReconcileLease("execution-one", 7, 100.0)), \
                    mock.patch.object(reconciler, "finish_reconcile_lease",
                                      side_effect=lambda _lease, *, succeeded: events.append(("released", succeeded))), \
                    mock.patch.object(reconciler, "_main_unlocked", side_effect=unlocked):
                with contextlib.suppress(SystemExit, RuntimeError, KeyboardInterrupt):
                    reconciler.main()
                self.assertEqual(events, [
                    *(["checked"] if finish and not isinstance(ended, KeyboardInterrupt) else []),
                    ("released", ended == 0)])

    def test_a_run_ends_its_background_work_before_it_releases_the_lease(self) -> None:
        for fails in (False, True):
            with self.subTest(fails=fails):
                events: list[object] = []
                at_release: dict[str, object] = {}

                def background() -> None:
                    time.sleep(0.1)
                    events.append("background finished")

                def unlocked() -> int:
                    at_release["limiter"] = reconciler._PROBES
                    reconciler._background("test").submit(background)
                    if fails:
                        raise SystemExit("[FAIL] the pass stopped early")
                    return 0

                def finish(lease, *, succeeded: bool) -> None:
                    events.append(("lease finished", succeeded))
                    at_release["executors"] = list(reconciler._RUN_EXECUTORS)
                    limiter = at_release["limiter"]
                    try:
                        with limiter.slot("203.0.113.1"):  # type: ignore[attr-defined]
                            at_release["closed"] = False
                    except reconciler.ProbesClosed:
                        at_release["closed"] = True

                with mock.patch.object(sys, "argv", [str(SCRIPT), "--apply"]), \
                        mock.patch.object(reconciler, "acquire_reconcile_lease",
                                          return_value=reconciler.ReconcileLease("execution-one", 7, 100.0)), \
                        mock.patch.object(reconciler, "finish_reconcile_lease", side_effect=finish), \
                        mock.patch.object(reconciler, "_main_unlocked", side_effect=unlocked):
                    if fails:
                        with self.assertRaises(SystemExit):
                            reconciler.main()
                    else:
                        self.assertEqual(reconciler.main(), 0)
                self.assertEqual(events, ["background finished", ("lease finished", not fails)])
                self.assertEqual(at_release["executors"], [])
                self.assertIs(at_release["closed"], True)
                self.assertEqual(reconciler._RUN_EXECUTORS, [])

    def test_a_run_ends_as_its_pass_did_with_its_background_work_ended_whatever_its_release_does(self) -> None:
        # However the pass ended and however its release goes: what it left
        # running has ended, and what it left waiting never begins, before
        # the lease is released, once, as what the pass did; and the run ends
        # as the pass did. A release that fails, or is cut short, is how a
        # pass that returned 0, 1 or 4 ends; after the B7 emergency (3) it is
        # only said, as it is after a pass that raised.
        class Failed(RuntimeError):
            pass

        emergency = reconciler.BALANCER_EMERGENCY_STATUS
        self.assertEqual((emergency, reconciler.MEMBERSHIP_FAILED_STATUS), (3, 4))
        passes: tuple[object, ...] = (
            0, 1, emergency, reconciler.MEMBERSHIP_FAILED_STATUS, SystemExit("[FAIL] below the floor"),
            SystemExit(emergency), reconciler.DrainsChangedError("the drains changed"), Failed("the pass failed"))
        releases = (None, Failed("the release failed"),
                    reconciler.DeadlineExceeded("the lease's release reached its deadline"))
        for ended, release in itertools.product(passes, releases):
            events: list[object] = []

            def background(limiter: reconciler.ProbeLimiter, began: threading.Event) -> None:
                began.set()
                # Ends once the run's end has begun, and not before.
                for _ in range(1000):
                    if limiter.closed:
                        break
                    time.sleep(0.01)
                events.append("the background work ended")

            def unlocked() -> int:
                began, executor = threading.Event(), reconciler._background("test")
                executor.submit(background, reconciler._PROBES, began)
                executor.submit(events.append, "the queued work ran")
                self.assertTrue(began.wait(10))
                events.append("the pass ended")
                if isinstance(ended, BaseException):
                    raise ended
                return ended  # type: ignore[return-value]

            def finish(_lease: object, *, succeeded: bool) -> None:
                events.append(("the release", succeeded))
                self.assertEqual(reconciler._RUN_EXECUTORS, [])
                if release is not None:
                    raise release

            with self.subTest(ended=ended, release=release), \
                    mock.patch.object(sys, "argv", [str(SCRIPT), "--apply"]), \
                    mock.patch.object(reconciler, "acquire_reconcile_lease",
                                      return_value=reconciler.ReconcileLease("execution-one", 7, 100.0)), \
                    mock.patch.object(reconciler, "finish_reconcile_lease", side_effect=finish), \
                    mock.patch.object(reconciler, "_main_unlocked", side_effect=unlocked), \
                    contextlib.redirect_stderr(io.StringIO()) as log:
                try:
                    run: object = reconciler.main()
                except (SystemExit, RuntimeError) as exc:
                    run = exc
                returned = not isinstance(ended, BaseException)
                self.assertEqual(events, ["the pass ended", "the background work ended", ("the release", returned)])
                said = ""
                if isinstance(ended, reconciler.DrainsChangedError):
                    expected: object = 1
                elif returned and ended != emergency and release is not None:
                    expected = release
                else:
                    expected = ended
                if release is not None and expected is not release:
                    said = f"reconcile: failed to {'release the' if returned else 'close failed'} lease: {release}\n"
                if isinstance(expected, BaseException):
                    self.assertIs(type(run), type(expected))
                    self.assertEqual(str(run), str(expected))
                else:
                    self.assertEqual(run, expected)
                self.assertEqual(log.getvalue(), said)

    def test_a_ctrl_c_while_the_run_ends_ends_the_wait_for_good(self) -> None:
        # The run's end waits for what has begun in the background. A Ctrl-C
        # there (the first, or one after a Ctrl-C in the pass) ends that wait
        # for good: what has not begun never does, the lease is released as
        # failed, main()'s own end waits for nothing again, and what is still
        # running starts no probe.
        ctrl_c_raises(self)
        for in_pass, finish in itertools.product((False, True), (False, True)):
            with self.subTest(in_pass=in_pass, finish=finish), joins_begun() as joins, \
                    mock.patch.object(reconciler, "_PROBES", reconciler._PROBES):
                events: list[object] = []
                running = threading.Barrier(3)
                release = threading.Event()
                ended = threading.Barrier(3)

                def background() -> None:
                    running.wait(30)
                    release.wait(10)
                    ended.wait(10)

                def unlocked() -> int:
                    # Joined newest first: the older one's queued work is
                    # reached by no join the Ctrl-C does not cut.
                    older, newer = reconciler._background("older", finish=finish), reconciler._background("newer")
                    older.submit(background)
                    older.submit(events.append, "queued work ran")
                    newer.submit(background)
                    running.wait(30)
                    if in_pass:
                        os.kill(os.getpid(), signal.SIGINT)
                        time.sleep(30)
                    return 0

                def released(lease, *, succeeded: bool) -> None:
                    events.append(("lease finished", succeeded))

                # Sent once the run's end waits for the newer work.
                ctrl_c_when(self, lambda joins=joins: bool(joins))
                with mock.patch.object(sys, "argv", [str(SCRIPT), "--apply"]), \
                        mock.patch.object(reconciler, "acquire_reconcile_lease",
                                          return_value=reconciler.ReconcileLease("execution-one", 7, 100.0)), \
                        mock.patch.object(reconciler, "finish_reconcile_lease", side_effect=released), \
                        mock.patch.object(reconciler, "_main_unlocked", side_effect=unlocked):
                    with self.assertRaises(KeyboardInterrupt):
                        reconciler.main()
                self.assertEqual(events, [("lease finished", False)])
                self.assertEqual(len(joins), 1, "the run's end waited again after a Ctrl-C")
                self.assertEqual(reconciler._RUN_EXECUTORS, [])
                self.assertTrue(reconciler._PROBES.closed, "what still runs could start a probe")
                release.set()
                ended.wait(10)
                # What the older executor ran has ended; what it had queued never ran.
                deadline = time.monotonic() + 10
                while any(thread.name.startswith(("older", "newer")) and thread.is_alive()
                          for thread in threading.enumerate()):
                    self.assertLess(time.monotonic(), deadline, "the background work never ended")
                    time.sleep(0.01)
                self.assertEqual(events, [("lease finished", False)])

    # A run whose pass starts work in the background that outlasts it, then
    # waits, to be ended by the Ctrl-Cs a terminal sends.
    DRIVER = DRIVER_START + textwrap.dedent("""
        import concurrent.futures

        def say(line):
            os.write(1, (line + "\\n").encode())

        real = concurrent.futures.ThreadPoolExecutor.shutdown

        def shutdown(pool, wait=True, *, cancel_futures=False):
            if wait:
                say("joining")
            real(pool, wait, cancel_futures=cancel_futures)

        concurrent.futures.ThreadPoolExecutor.shutdown = shutdown
        # Said as the process begins its exit, right before Python joins the
        # threads its pools still run (how concurrent.futures has it do so).
        threading._register_atexit(say, "exiting")
        begun = threading.Event()

        def work():
            begun.set()
            time.sleep(600)

        def unlocked():
            r._background("work").submit(work)
            begun.wait()
            say("ready")
            time.sleep(600)
            return 0

        r._main_unlocked = unlocked
        r.acquire_reconcile_lease = lambda: r.ReconcileLease("execution-one", 7, 100.0)
        r.finish_reconcile_lease = lambda lease, *, succeeded: say(f"lease {succeeded}")
        sys.argv = [sys.argv[1], "--apply"]
        sys.exit(r.main())
    """)

    def test_a_second_ctrl_c_ends_a_run_and_a_third_its_process(self) -> None:
        # The process, its exit included, where Python joins the pool threads
        # still running (as it joins every pool's): real Ctrl-Cs to its
        # process group. The first ends the pass, and the run's end waits for
        # the background work; the second ends that wait, releases the lease
        # as failed, and ends the run without waiting again; the third, as the
        # process joins that work at its exit, ends the process.
        with tempfile.TemporaryDirectory() as folder:
            out, err = Path(folder) / "out", Path(folder) / "err"
            with out.open("w") as stdout, err.open("w") as stderr:
                driver = REAL_POPEN([sys.executable, "-c", self.DRIVER, str(SCRIPT)],
                                    stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, start_new_session=True)
            self.addCleanup(driver.wait)
            self.addCleanup(lambda: driver.poll() is None and driver.kill())

            def until(line: str) -> None:
                """The run has said `line`."""
                deadline = time.monotonic() + 30
                while line not in out.read_text().splitlines():
                    self.assertIsNone(driver.poll(), f"it ended before {line!r}: {err.read_text()[-2000:]}")
                    self.assertLess(time.monotonic(), deadline, f"no {line!r} after {out.read_text().splitlines()}")
                    time.sleep(0.01)

            until("ready")
            os.killpg(driver.pid, signal.SIGINT)
            until("joining")
            os.killpg(driver.pid, signal.SIGINT)
            # The work runs for ten minutes: waited for again, no exit comes.
            until("exiting")
            self.assertEqual(out.read_text().splitlines(), ["ready", "joining", "lease False", "exiting"],
                             "the run's end waited again after a second Ctrl-C")
            os.killpg(driver.pid, signal.SIGINT)
            driver.wait(timeout=30)
            # Python ends a process that a KeyboardInterrupt ends with SIGINT.
            self.assertEqual(driver.returncode, -signal.SIGINT)


class CtrlCTests(unittest.TestCase):
    """An operator's Ctrl-C is raised where it lands, in a pass and in every
    other command, as before this change: the pass stops there and its lease
    is released as failed. A step it stops in the middle is left half
    written until the next pass, as a SIGKILL leaves one; every pass writes
    every record from what it finds."""

    STEPS = ("delegations", "membership", "nyte", "confidential", "trusted", "canonical", "mirror", "regional")

    def setUp(self) -> None:
        ctrl_c_raises(self)

    @classmethod
    def step(cls, name: str) -> str:
        """The step of the pass that writes the record `name`."""
        if name.startswith("_acme-challenge."):
            return "delegations"
        if name in MEMBERSHIP_NAMES:
            return "membership"
        bare = name.rstrip(".")
        for step, hosts in (("nyte", reconciler.NYTE_API_HOSTS), ("confidential", reconciler.CONFIDENTIAL_HOSTS),
                            ("trusted", reconciler.TRUSTED_HOSTS)):
            if bare in hosts:
                return step
        if name == "api.trustedrouter.com.":
            return "canonical"
        if name == "api.quillrouter.com.":
            return "mirror"
        if name.startswith("api-") and name.endswith(".quillrouter.com."):
            return "regional"
        raise AssertionError(f"a record of no step: {name}")

    def run_pass(self, hooks: dict[str, object] | None = None, *, geo: bool = False) -> SimpleNamespace:
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(reconciler, "NYTE_API_ALIASES_ENABLED", True))
            stack.enter_context(mock.patch.object(reconciler, "reconcile_trusted", REAL_RECONCILE_TRUSTED))
            for name, hook in (hooks or {}).items():
                stack.enter_context(mock.patch.object(reconciler, name, side_effect=hook))
            # With GEO routing, the regional names left out, as in the review's case.
            return run_reconcile(pending=frozenset(), real_confidential=True, lease=True, geo=geo,
                                 publish_regional=not geo)

    def through(self, baseline: SimpleNamespace, last: str) -> list[tuple[str, str]]:
        """What `baseline` writes, up to step `last`'s last record."""
        ends = [index for index, (name, _type) in enumerate(baseline.order) if self.step(name) == last]
        return baseline.order[:ends[-1] + 1]

    def test_a_ctrl_c_at_the_end_of_any_step_stops_the_pass_there_and_fails_the_lease(self) -> None:
        # Where each step ends, and which of them has written last by then.
        # The derived names' probes start between the first round and the
        # first step that writes, and write nothing themselves. The canonical
        # name is written, then its mirror, by two calls of the same step.
        # With GEO routing the membership comes after its checks, right
        # before the canonical names.
        ends = {
            "the first round": ("attest_fleet_with_release_fallback", "delegations"),
            "the derived probes' start": ("start_derived_probes", "delegations"),
            "membership": ("reconcile_membership", "membership"),
            "nyte": ("reconcile_nyte", "nyte"),
            "confidential": ("reconcile_confidential", "confidential"),
            "trusted": ("reconcile_trusted", "trusted"),
            "canonical": ("reconcile_canonical_record", "canonical"),
            "regional": ("reconcile_regional", "regional"),
        }
        for geo in (False, True):
            baseline = self.run_pass(geo=geo)
            self.assertEqual(baseline.code, 0, baseline.log)
            self.assertEqual(baseline.finished, [("execution-one", True)])
            steps = {self.step(name) for name, _type in baseline.order}
            self.assertEqual(steps, set(self.STEPS) - ({"regional"} if geo else set()))
            for at, (function, last) in ends.items():
                if last not in steps:
                    continue
                real = REAL_RECONCILE_TRUSTED if function == "reconcile_trusted" else getattr(reconciler, function)
                with self.subTest(geo=geo, at=at):
                    def ended(*args, real=real, **kwargs):
                        answer = real(*args, **kwargs)
                        VerifierProcessGroupTests.ctrl_c(1)
                        return answer

                    result = self.run_pass({function: ended}, geo=geo)
                    self.assertIs(result.code, KeyboardInterrupt, result.log)
                    self.assertEqual(result.order, self.through(baseline, last))
                    self.assertEqual(result.finished, [("execution-one", False)])

    def test_a_ctrl_c_in_the_middle_of_a_write_stops_the_pass_right_after_it(self) -> None:
        # Right after the canonical name's write, inside the step that writes
        # it: nothing after it is written, the mirror included, and the pass
        # is released as failed. The next pass writes the mirror, as a pass
        # does whatever it finds (above, from nothing).
        baseline = self.run_pass()
        canonical = baseline.order.index(("api.trustedrouter.com.", "A"))
        self.assertEqual(baseline.order[canonical + 1], ("api.quillrouter.com.", "A"))
        real = reconciler.set_dns_ips

        def write(zone: str, record: str, ips: list[str]) -> None:
            real(zone, record, ips)
            if record == "api.trustedrouter.com.":
                VerifierProcessGroupTests.ctrl_c(1)

        stopped = self.run_pass({"set_dns_ips": write})
        self.assertIs(stopped.code, KeyboardInterrupt, stopped.log)
        self.assertEqual(stopped.order, baseline.order[:canonical + 1])
        self.assertEqual(stopped.finished, [("execution-one", False)])

    def test_no_command_sets_a_handler_of_its_own(self) -> None:
        # So a Ctrl-C raises KeyboardInterrupt wherever main() is, in the pass
        # (with its lease) and in every drain and balancer command (without).
        for arguments in (("--apply",), ("--start-drain-region", "us-east4"),
                          ("--set-drain-region", "us-east4"), ("--clear-drain-region", "us-east4"),
                          ("--list-drain-regions",), ("--balancer-mode",), ("--balancer-status",),
                          ("--set-balancer-mode", "off")):
            with self.subTest(arguments=arguments):
                seen: list[object] = []

                def unlocked() -> int:
                    seen.append(signal.getsignal(signal.SIGINT))
                    return 0

                with mock.patch.object(sys, "argv", [str(SCRIPT), *arguments]), \
                        mock.patch.object(reconciler, "acquire_reconcile_lease",
                                          return_value=reconciler.ReconcileLease("execution-one", 7, 100.0)), \
                        mock.patch.object(reconciler, "finish_reconcile_lease"), \
                        mock.patch.object(reconciler, "_main_unlocked", side_effect=unlocked):
                    self.assertEqual(reconciler.main(), 0)
                self.assertEqual(seen, [signal.default_int_handler])

    def test_a_ctrl_c_in_a_drains_wait_is_raised_there_and_records_no_drain(self) -> None:
        # `--set-drain-region` takes the region out of the balancer, waits for
        # it to settle, and only then records the drain: a Ctrl-C in the wait
        # ends the command there, with the region out (less capacity) and
        # not recorded as drained.
        recorded: list[tuple] = []
        out = threading.Event()

        def set_capacity(*args, **kwargs) -> str:
            out.set()
            return "changed"

        with mock.patch.object(reconciler, "persistent_drains", return_value={}), \
                mock.patch.object(reconciler, "observed_balancer_mode", return_value="mixed"), \
                mock.patch.object(reconciler.balancer, "set_capacity", side_effect=set_capacity), \
                mock.patch.object(reconciler, "read_balancer_address"), \
                mock.patch.object(reconciler, "BALANCER_DRAIN_SETTLE_SECONDS", 60.0), \
                mock.patch.object(reconciler, "set_dns_txt", side_effect=lambda *args: recorded.append(args)), \
                mock.patch.object(sys, "argv", [str(SCRIPT), "--set-drain-region", "us-east4"]), \
                contextlib.redirect_stderr(io.StringIO()):
            # Sent once the region is out: the wait follows.
            sent = ctrl_c_when(self, out.is_set)
            with self.assertRaises(KeyboardInterrupt):
                reconciler.main()
            self.assertLess(time.monotonic() - sent[0], 15.0, "the Ctrl-C was not raised where it landed")
        self.assertEqual(recorded, [])


def gcloud_answers(answer_for: Callable[[list[str]], str]) -> Callable[..., subprocess.CompletedProcess]:
    """subprocess.run for every read of this tool: gcloud succeeds, and
    prints `answer_for(command)`."""
    def run(command, *args, **kwargs):
        return subprocess.CompletedProcess(command, 0, stdout=answer_for(command), stderr="")
    return run


def naming(record: str, answer: str, otherwise: str = "[]") -> Callable[[list[str]], str]:
    """gcloud's answer: `answer` to a listing of `record`, `otherwise` to anything else."""
    return lambda command: answer if command[command.index("--name") + 1] == record else otherwise


class StrictReaderTests(unittest.TestCase):
    """Every reader of this tool, fed every answer that says nothing
    (malformed_answers) through its real command runner (gcloud_json, and
    the balancer module's for what it reads through it): each raises the
    error a failed read raises, or its guard fails closed, and nothing it
    raises or prints says what the answer held. Only a well-formed empty
    listing is an absent record, and a well-formed record still reads."""

    A, TXT, CNAME = "203.0.113.5", '"v2"', "target.example."

    def setUp(self) -> None:
        for patch in (mock.patch.object(reconciler.time, "sleep"),
                      mock.patch.object(reconciler.balancer, "_sleep"),
                      mock.patch.object(reconciler, "_BALANCER_ADDRESS", None)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_a_read_that_fails_by_itself_near_a_deadline_is_not_one_the_deadline_cut(self) -> None:
        # Every attempt gets less than its own timeout, and none is cut: the
        # command does not start.
        with mock.patch.object(reconciler.balancer, "_monotonic", return_value=1000.0), \
                mock.patch.object(reconciler.subprocess, "run", side_effect=FileNotFoundError("gcloud")) as run, \
                contextlib.redirect_stderr(io.StringIO()), \
                reconciler._calls_until(1009.0, phase="the canonical phase"), \
                self.assertRaises(RuntimeError) as raised:
            reconciler.gcloud_json(["dns", "record-sets", "list"])
        self.assertEqual([call.kwargs["timeout"] for call in run.call_args_list], [9.0] * 3)
        self.assertIs(type(raised.exception), RuntimeError)
        self.assertIn("failed after 3 attempts", str(raised.exception))

    def read(self, answer_for: Callable[[list[str]], str], call: Callable[[], object]) -> tuple[object, str]:
        """call(), with gcloud answering `answer_for(command)`: what it
        returned or raised, and what it printed."""
        printed = io.StringIO()
        run = gcloud_answers(answer_for)
        with mock.patch.object(reconciler.subprocess, "run", side_effect=run), \
                mock.patch.object(reconciler.balancer, "_run", side_effect=lambda command, timeout: run(command)), \
                contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            try:
                outcome: object = call()
            except Exception as exc:  # noqa: BLE001 - the outcome under test
                outcome = exc
        return outcome, printed.getvalue()

    def assert_unreadable(self, outcome: object, printed: str, kinds: tuple[type, ...] = (RuntimeError,)) -> None:
        self.assertIsInstance(outcome, kinds)
        assert isinstance(outcome, BaseException)
        shown = "".join(traceback.format_exception(type(outcome), outcome, outcome.__traceback__))
        self.assertFalse(leaks(shown + printed), shown + printed)

    def test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent(self) -> None:
        for record_type, good in (("A", self.A), ("TXT", self.TXT), ("CNAME", self.CNAME)):
            for label, answer in cloud_dns_listings("r.", record_type, good):
                with self.subTest(record_type=record_type, answer=label):
                    outcome, printed = self.read(lambda command: answer,
                                                 lambda: reconciler.current_dns_record("z", "r.", record_type))
                    self.assert_unreadable(outcome, printed)
                    self.assertRegex(str(outcome), f"the {record_type} record r. could not be read|failed after")
            # Positive controls: absent only from a well-formed listing, and
            # a well-formed record read as it is.
            for label, answer in cloud_dns_absent("r.", record_type, good):
                with self.subTest(record_type=record_type, absent=label):
                    self.assertIsNone(self.read(lambda command: answer,
                                                lambda: reconciler.current_dns_record("z", "r.", record_type))[0])
            well_formed = json.dumps([{"name": "r.", "type": record_type, "ttl": 60, "rrdatas": [good]}])
            self.assertEqual(self.read(lambda command: well_formed,
                                       lambda: reconciler.current_dns_record("z", "r.", record_type))[0],
                             {"name": "r.", "type": record_type, "ttl": 60, "rrdatas": [good]})
        # The TXT and A readers on top of it.
        for label, answer in cloud_dns_listings("r.", "TXT", self.TXT):
            with self.subTest(reader="current_dns_txt", answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, lambda: reconciler.current_dns_txt("z", "r.")))
        for label, answer in cloud_dns_listings("r.", "A", self.A):
            with self.subTest(reader="current_dns_ips", answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, lambda: reconciler.current_dns_ips("z", "r.")))
        self.assertEqual(self.read(lambda command: "[]", lambda: reconciler.current_dns_txt("z", "r."))[0], [])
        self.assertEqual(self.read(lambda command: "[]", lambda: reconciler.current_dns_ips("z", "r."))[0], [])
        self.assertEqual(self.read(lambda command: json.dumps([{"name": "r.", "type": "TXT", "rrdatas": ["a", "b"]}]),
                                   lambda: reconciler.current_dns_txt("z", "r."))[0], ["a", "b"])

    def test_an_empty_answer_is_a_read_that_failed_and_is_tried_again(self) -> None:
        """gcloud_json, this tool's runner, on its own: an answer that is
        empty, blank or not JSON is a read that failed. It is tried again,
        then refused, never read as [] and never said."""
        answers = iter(["", " \n", "[]"])
        self.assertEqual(self.read(lambda command: next(answers),
                                   lambda: reconciler.gcloud_json(["dns", "record-sets", "list"]))[0], [])
        for label, answer in NOTHING:
            with self.subTest(answer=label):
                calls: list[list[str]] = []
                outcome, printed = self.read(lambda command: calls.append(command) or answer,
                                             lambda: reconciler.gcloud_json(["dns", "record-sets", "list"]))
                self.assert_unreadable(outcome, printed)
                self.assertEqual(len(calls), reconciler.GCLOUD_ATTEMPTS)

    def test_the_value_rule_refuses_every_value_that_says_nothing(self) -> None:
        """The four checks every reader reads a value by (cloud_dns_records),
        each on its own: what it stops raises ValueError, never another
        error and never with the value, whatever its type."""
        from cloud_dns_records import identity, members, one_of, unique

        refused = {
            "identity": [(value,) for value in ("", " ", " \t\n", None, 5, [SENTINEL], {SENTINEL: 1}, b"x")],
            "members": [(value,) for value in ([], None, "", SENTINEL, {SENTINEL: 1}, (SENTINEL,), 5)],
            "unique": [([SENTINEL, SENTINEL],), (["a", "b", "a"],), ([("a", "b"), ("a", "b")],)],
            "one_of": [(value, ("HEALTHY", "UNHEALTHY")) for value in (
                "", " ", "healthy", "NOT_A_KNOWN_VALUE", None, 5, ["HEALTHY"], {"HEALTHY": 1}, ("HEALTHY",))],
        }
        checks = {"identity": identity, "members": members, "unique": unique, "one_of": one_of}
        for name, cases in refused.items():
            for args in cases:
                with self.subTest(check=name, args=repr(args)[:40]), self.assertRaises(ValueError) as raised:
                    checks[name](*args)
                self.assertFalse(leaks(str(raised.exception)))
        # The value shapes of a state (malformed_answers.value_shapes): empty,
        # blank, and one it does not know.
        for label, shaped in value_shapes({"state": "HEALTHY"},
                                          enums={"state": frozenset({"HEALTHY", "UNHEALTHY"})}):
            with self.subTest(one_of=label), self.assertRaises(ValueError) as raised:
                one_of(shaped["state"], ("HEALTHY", "UNHEALTHY"))
            self.assertFalse(leaks(str(raised.exception)))
        # Positive controls: what each lets through, as it was given.
        self.assertEqual(identity(" a "), " a ")
        self.assertEqual(members([0]), [0])
        self.assertEqual(unique(iter(["a", "b"])), ["a", "b"])
        self.assertEqual(one_of("HEALTHY", ("HEALTHY", "UNHEALTHY")), "HEALTHY")

    def test_the_shared_rule_and_the_drain_gates_cli_refuse_what_says_nothing(self) -> None:
        # cloud_dns_records.listed_record, which every tool here reads a
        # record set by, and listed_record_ips (wait-canonical-drained.sh).
        for label, answer in cloud_dns_listings("r.", "A", self.A):
            try:
                rows = json.loads(answer)
            except ValueError:
                continue  # not JSON: each tool's runner refuses it first
            with self.subTest(answer=label):
                with self.assertRaises(ValueError) as raised:
                    listed_record(rows, "r.", "A")
                self.assertFalse(leaks(str(raised.exception)))
                with self.assertRaises(ValueError) as raised:
                    listed_record_ips(rows, "r.")
                self.assertFalse(leaks(str(raised.exception)))
        # record_ips, which the readers built on the rule call on a record
        # set they hold, refuses values that are not a list of addresses.
        for values in (SENTINEL, None, 5, [5], [""], {"0": SENTINEL}):
            with self.subTest(record_ips=repr(values)), self.assertRaises(ValueError) as raised:
                record_ips({"name": "r.", "type": "A", "rrdatas": values})
            self.assertFalse(leaks(str(raised.exception)))
        self.assertIsNone(listed_record([], "r.", "A"))
        self.assertEqual(listed_record_ips([{"name": "r.", "type": "A", "rrdatas": [self.A]}], "r."), [self.A])
        # A GEO record is read whole: its rrdatas and its endpoints.
        self.assertEqual(listed_record_ips(json.loads(cloud_dns_geo("r.", self.A)), "r."), [self.A])
        self.assertEqual(self.read(lambda command: cloud_dns_geo("r.", self.A),
                                   lambda: reconciler.current_dns_ips("z", "r."))[0], [self.A, self.A])

    def test_a_drain_record_that_says_nothing_is_not_the_setting_off_without_drains(self) -> None:
        record = reconciler.DRAIN_RECORD
        for label, answer in (*cloud_dns_listings(record, "TXT", self.TXT), *drain_payloads(record)):
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(naming(record, answer), reconciler.persistent_drains))
        self.assertEqual(self.read(naming(record, "[]"), reconciler.persistent_drains)[0], {})
        self.assertEqual(reconciler.observed_balancer_mode(), "off")
        published = json.dumps([{"name": record, "type": "TXT", "rrdatas": ['"v3;balancer=mixed;us-east4=operator"']}])
        self.assertEqual(self.read(naming(record, published), reconciler.persistent_drains)[0],
                         {"us-east4": "operator"})
        self.assertEqual(reconciler.observed_balancer_mode(), "mixed")

    def test_with_the_setting_off_a_canonical_record_that_says_nothing_keeps_drains_following_the_balancer(self) -> None:
        address = "198.51.100.7"
        drain_record = json.dumps([{"name": reconciler.DRAIN_RECORD, "type": "TXT", "rrdatas": ['"v2"']}])

        def answers(canonical: str) -> Callable[[list[str]], str]:
            def answer(command: list[str]) -> str:
                name = command[command.index("--name") + 1]
                return {reconciler.RECORD: canonical, reconciler.DRAIN_RECORD: drain_record}.get(name, "[]")
            return answer

        with mock.patch.object(reconciler.balancer, "address", return_value=address):
            for label, answer in cloud_dns_listings(reconciler.RECORD, "A", self.A):
                with self.subTest(answer=label):
                    engaged, printed = self.read(answers(answer), lambda: reconciler.balancer_engaged("off"))
                    self.assertIs(engaged, True)
                    self.assertIn("could not be read", printed)
                    self.assertFalse(leaks(printed), printed)
                    # The guard: the region is out of the balancer (capacity
                    # 0) before its drain is recorded.
                    steps = mock.Mock()
                    with mock.patch.object(reconciler, "drain_balancer_backend", steps.drain), \
                            mock.patch.object(reconciler, "set_dns_txt", steps.record):
                        outcome, printed = self.read(answers(answer), lambda: reconciler.update_persistent_drain(
                            "us-east4", enabled=True))
                    self.assertEqual(outcome, {"us-east4": "operator"})
                    self.assertEqual([call[0] for call in steps.mock_calls], ["drain", "record"])
                    self.assertFalse(leaks(printed), printed)
            # A drain record that says nothing records no drain, and takes
            # nothing out of the balancer.
            for label, answer in cloud_dns_listings(reconciler.DRAIN_RECORD, "TXT", self.TXT):
                with self.subTest(drain_record=label):
                    steps = mock.Mock()
                    with mock.patch.object(reconciler, "drain_balancer_backend", steps.drain), \
                            mock.patch.object(reconciler, "set_dns_txt", steps.record):
                        outcome, printed = self.read(naming(reconciler.DRAIN_RECORD, answer),
                                                     lambda: reconciler.update_persistent_drain("us-east4", enabled=True))
                    self.assert_unreadable(outcome, printed)
                    self.assertEqual(steps.mock_calls, [])
            # Positive controls: read without the address, `off` is what it
            # always was; read holding it, drains follow the balancer.
            self.assertIs(self.read(answers("[]"), lambda: reconciler.balancer_engaged("off"))[0], False)
            holding = json.dumps([{"name": reconciler.RECORD, "type": "A", "rrdatas": [self.A, address]}])
            self.assertIs(self.read(answers(holding), lambda: reconciler.balancer_engaged("off"))[0], True)

    def test_a_membership_marker_that_says_nothing_is_one_no_reader_trusts(self) -> None:
        for label, answer in cloud_dns_listings("m.", "TXT", self.TXT):
            with self.subTest(answer=label):
                age, printed = self.read(lambda command: answer, lambda: reconciler.membership_marker_age("z", "m."))
                self.assertIsNone(age)
                self.assertIn("could not be read", printed)
                self.assertFalse(leaks(printed), printed)
        now = reconciler.membership_now()
        marker = json.dumps([{"name": "m.", "type": "TXT", "rrdatas": [
            reconciler.membership_marker_value(now - 5, [self.A])]}])
        age = self.read(lambda command: marker, lambda: reconciler.membership_marker_age("z", "m.", [self.A]))[0]
        self.assertIsInstance(age, int)
        self.assertIsNone(self.read(lambda command: "[]", lambda: reconciler.membership_marker_age("z", "m."))[0])
        # membership_marker itself (round 8), on the values of a TXT record
        # current_dns_txt has read: one value away from a marker, or a value
        # that is not one, is no marker.
        value = reconciler.membership_marker_value(now - 5, [self.A])
        payloads: list[tuple[str, object]] = list(value_shapes([value]))
        payloads += [(label, [text]) for label, text in (
            ("no quotes and no marker", SENTINEL), ("quotes around nothing", '""'), ("one quote", '"'),
            ("another version", value.replace('"v2 ', '"v1 ')), ("no time", value.replace("at=", "at= ")),
            ("a time that is not a number", f'"v2 at=x{now} set={"0" * 16}"'),
            ("a set that is not a digest", f'"v2 at={now} set={SENTINEL}"'),
            ("two pairs of quotes", f'"{value}"'), ("the marker and more", value[:-1] + ' extra"'))]
        payloads += [("two markers", [value, reconciler.membership_marker_value(now, [self.A])])]
        for label, rrdatas in payloads:
            with self.subTest(marker=label):
                self.assertIsNone(reconciler.membership_marker(rrdatas))
        # Positive controls: quoted as Cloud DNS lists it, and unquoted.
        self.assertEqual(reconciler.membership_marker([value]),
                         (now - 5, reconciler.membership_set_digest([self.A])))
        self.assertEqual(reconciler.membership_marker([value.strip('"')])[0], now - 5)

    ZONE = "https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a"

    @classmethod
    def instance(cls, **fields: object) -> dict[str, object]:
        """A running instance as gcloud lists it."""
        return {"name": "i", "zone": cls.ZONE,
                "networkInterfaces": [{"accessConfigs": [{"natIP": SENTINEL}]}], **fields}

    @classmethod
    def unreadable_listings(cls, *beside: dict[str, object]) -> list[tuple[str, str]]:
        """Answers to the instance listing that say nothing; one with an
        instance that cannot be understood lists it after `beside`."""
        instance, zone = cls.instance, cls.ZONE

        def nic(**fields: object) -> dict[str, object]:
            return instance(networkInterfaces=[fields])

        shapes = [*NOTHING, ("null", "null"), ("an object", "{}"), ("a number", "5")]
        shapes += [(label, json.dumps([*beside, row])) for label, row in (
            ("[null]", None),
            ("[1]", 1),
            ("[{}]", {}),
            ("a list of strings", SENTINEL),
            ("an instance without a name", {key: value for key, value in instance().items() if key != "name"}),
            ("an instance without a zone", {key: value for key, value in instance().items() if key != "zone"}),
            ("an instance without interfaces",
             {key: value for key, value in instance().items() if key != "networkInterfaces"}),
            ("a name that is not text", instance(name=5)),
            ("a zone that is not text", instance(zone=[zone])),
            ("interfaces that are not a list", instance(networkInterfaces={"accessConfigs": []})),
            ("an interface that is not an object", instance(networkInterfaces=[SENTINEL])),
            ("access configs that are not a list", nic(accessConfigs={"natIP": SENTINEL})),
            ("an access config that is not an object", nic(accessConfigs=[SENTINEL])),
            ("an address that is not text", nic(accessConfigs=[{"natIP": [SENTINEL]}])),
        )]
        return shapes

    def test_an_instance_listing_that_says_nothing_is_not_an_empty_fleet(self) -> None:
        instance, zone = self.instance, self.ZONE

        def nic(**fields: object) -> dict[str, object]:
            return instance(networkInterfaces=[fields])

        for label, answer in self.unreadable_listings():
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, reconciler.discover_instances))
        # Positive controls: no instance, an interface with no external
        # address (no accessConfigs), one whose address is not assigned (no
        # natIP), and one with an address.
        for answer, fleet in (
                ("[]", []),
                (json.dumps([nic()]), []),
                (json.dumps([nic(accessConfigs=[{"name": "external"}])]), []),
                (json.dumps([nic(accessConfigs=[{"natIP": self.A}])]),
                 [{"name": "i", "zone": "us-central1-a", "region": "us-central1", "ip": self.A}])):
            with self.subTest(well_formed=answer):
                self.assertEqual(self.read(lambda command: answer, reconciler.discover_instances)[0], fleet)
        # The value rule: every listing one value away from a well-formed
        # one (a blank name, zone or address, interfaces or access configs
        # listed but none, an instance listed twice in either order) is
        # unreadable, never an instance left out. Every interface is read,
        # the one after the first address too (the round 7 nit).
        good = [instance(name="i-1"), instance(name="i-2", networkInterfaces=[
            {"accessConfigs": [{"natIP": self.A}]}, {"accessConfigs": [{"natIP": "203.0.113.6"}]}])]
        self.assertEqual([vm["ip"] for vm in self.read(lambda command: json.dumps(good),
                                                       reconciler.discover_instances)[0]], [SENTINEL, self.A])
        for label, answer in value_shapes(good, keys={"": ("name",), "[].networkInterfaces": (),
                                                      "[].networkInterfaces[].accessConfigs": ()},
                                          may_be_empty=frozenset({""})):
            with self.subTest(value_rule=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(answer), reconciler.discover_instances))
        # Compute Engine names an instance once in its zone (both reviewers,
        # round 8): the same name in a zone the inventory leaves out is
        # another instance, ignored as any there is; in two zones the fleet
        # serves, or twice in one zone anywhere, it cannot be told apart.
        elsewhere = zone.replace("us-central1-a", "asia-south2-a")
        served = zone.replace("us-central1-a", "us-east4-a")
        twins = [instance(name="i-1", networkInterfaces=[{"accessConfigs": [{"natIP": self.A}]}]),
                 instance(name="i-1", zone=elsewhere)]
        self.assertEqual(self.read(lambda command: json.dumps(twins), reconciler.discover_instances)[0],
                         [{"name": "i-1", "zone": "us-central1-a", "region": "us-central1", "ip": self.A}])
        for label, rows in (("in two zones the fleet serves", [twins[0], dict(twins[1], zone=served)]),
                            ("twice in one zone the inventory leaves out", [twins[0], twins[1], twins[1]])):
            with self.subTest(twins=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(rows), reconciler.discover_instances))

    def test_an_instance_listing_that_says_nothing_finds_no_instance_gone(self) -> None:
        # The listing read again before a name is written (instances_staying)
        # is read by the rule the pass's first one is: one it would refuse is
        # a read that failed, never an instance that is gone. Here each still
        # lists one of the pass's instances as it was.
        first, second = (self.instance(name=name, networkInterfaces=[{"accessConfigs": [{"natIP": ip}]}])
                         for name, ip in (("i-1", self.A), ("i-2", "203.0.113.6")))
        fleet = self.read(lambda command: json.dumps([first, second]), reconciler.discover_instances)[0]
        both = frozenset({"i-1", "i-2"})

        def again(answer: str) -> tuple[object, str]:
            return self.read(lambda command: answer, lambda: reconciler.instances_staying(fleet, "off"))

        def assert_unknown(outcome: object, printed: str) -> None:
            self.assert_unreadable(outcome, printed, kinds=(reconciler.StayingUnknown,))
            # One that failed, not one that ran out of time.
            self.assertRegex(str(outcome), r"\Acould not read again which instances are still running and staying \(")

        for label, answer in self.unreadable_listings(first):
            with self.subTest(answer=label):
                assert_unknown(*again(answer))
        # Positive controls: both still there; one gone, or at no address, or
        # at another; and an instance this pass does not know, beside them.
        lost = [dict(second, networkInterfaces=interfaces) for interfaces in (
            [{}], [{"accessConfigs": [{"name": "external"}]}], [{"accessConfigs": [{"natIP": "203.0.113.7"}]}])]
        for rows, staying in (([first, second], both), ([first], {"i-1"}), ([first, self.instance(name="i-3")], {"i-1"}),
                              ([first, second, self.instance(name="i-3")], both),
                              *(([first, row], {"i-1"}) for row in lost)):
            with self.subTest(well_formed=rows):
                self.assertEqual(again(json.dumps(rows))[0], staying)
        # The value rule: every listing one value away from a well-formed one.
        for label, answer in value_shapes([first, second], keys={"": ("name",), "[].networkInterfaces": (),
                                                                 "[].networkInterfaces[].accessConfigs": ()},
                                          may_be_empty=frozenset({""})):
            with self.subTest(value_rule=label):
                assert_unknown(*again(json.dumps(answer)))
        # One name in two zones the fleet serves, or twice in one zone
        # anywhere, cannot be told apart.
        elsewhere = dict(second, zone=self.ZONE.replace("us-central1-a", "asia-south2-a"))
        self.assertEqual(again(json.dumps([first, second, elsewhere]))[0], both)
        for label, rows in (
                ("in two zones the fleet serves", [first, second, dict(
                    second, zone=self.ZONE.replace("us-central1-a", "us-east4-a"))]),
                ("twice in one zone the inventory leaves out", [first, second, elsewhere, elsewhere])):
            with self.subTest(twins=label):
                assert_unknown(*again(json.dumps(rows)))
        # No instance at all is a listing the first reader takes; read again,
        # it is no answer either, since the pass has just found some.
        self.assertEqual(self.read(lambda command: "[]", reconciler.discover_instances)[0], [])
        assert_unknown(*again("[]"))

    def test_a_group_listing_that_says_nothing_judges_none_of_its_own_region_and_every_other(self) -> None:
        # With the setting on, the groups are read again beside that listing,
        # by the reader every other read of a group is made with. An answer
        # it refuses is a group that cannot be read: nothing of its region is
        # left out, and another region's instance that its own group is
        # deleting still is.
        fleet = [{"name": "i-1", "region": "us-central1", "ip": self.A},
                 {"name": "i-2", "region": "us-east4", "ip": "203.0.113.6"}]
        running = json.dumps([self.instance(
            name=inst["name"], zone=f"projects/p/zones/{inst['region']}-a",
            networkInterfaces=[{"accessConfigs": [{"natIP": inst["ip"]}]}]) for inst in fleet])

        def managed(name: str, action: str, **fields: object) -> dict[str, object]:
            return {"instance": f"https://www.googleapis.com/compute/v1/projects/p/zones/z/instances/{name}",
                    "currentAction": action, **fields}

        def again(answer: str) -> tuple[object, str]:
            # us-east4's group answers `answer`, us-central1's that i-1 is leaving.
            def answers(command: list[str]) -> str:
                if "instance-groups" not in command:
                    return running
                return answer if command[command.index("--region") + 1] == "us-east4" \
                    else json.dumps([managed("i-1", "DELETING")])

            return self.read(answers, lambda: reconciler.instances_staying(fleet, "mixed"))

        good = [managed("i-2", "DELETING"), managed("i-4", "NONE")]
        for rows, staying in ((good, set()), ([managed("i-2", "NONE")], {"i-2"}), ([], {"i-2"})):
            with self.subTest(well_formed=rows):
                outcome, printed = again(json.dumps(rows))
                self.assertEqual(outcome, staying)
                self.assertEqual(printed, "")
        shapes = [*NOTHING, ("null", "null"), ("an object", "{}"), ("[null]", "[null]"), ("[1]", "[1]"),
                  ("[{}]", "[{}]"), ("no action", json.dumps([dict(good[0], currentAction=None)])),
                  ("an action that is a list", json.dumps([dict(good[0], currentAction=["NONE"])])),
                  ("an instance that is not text", json.dumps([dict(good[0], instance=5)]))]
        shapes += [(label, json.dumps(answer)) for label, answer in value_shapes(
            good, keys={"": ("instance",)}, enums={"[].currentAction": reconciler.balancer.KNOWN_ACTIONS},
            may_be_empty=frozenset({""}))]
        for label, answer in shapes:
            with self.subTest(answer=label):
                outcome, printed = again(answer)
                self.assertEqual(outcome, {"i-2"})
                self.assertRegex(printed, r"\Areconcile: the instances of quill-enclave-mig-useast4 could not be read "
                                          r"\([^\n]*\); no more of us-east4 is left out as leaving this pass\n\Z")
                self.assertFalse(leaks(printed), printed)

    def test_a_managed_zone_that_says_nothing_refuses_geo(self) -> None:
        shapes = [*NOT_AN_OBJECT, ("an object without visibility", "{}")]
        shapes += [(label, json.dumps({"visibility": "public", **fields})) for label, fields in (
            ("no DNSSEC configuration", {}),
            ("a DNSSEC configuration that is not an object", {"dnssecConfig": SENTINEL}),
            ("a DNSSEC state that is not text", {"dnssecConfig": {"state": 5}}),
        )]
        for label, answer in shapes:
            with self.subTest(answer=label):
                self.assert_unreadable(*self.read(lambda command: answer, lambda: reconciler.verify_geo_zones([])),
                                       kinds=(RuntimeError, ValueError))
        public = json.dumps({"visibility": "public", "dnssecConfig": {"state": "off"}})
        self.assertIsNone(self.read(lambda command: public, lambda: reconciler.verify_geo_zones([]))[0])
        # The value rule: a visibility or a DNSSEC state that is blank, or
        # one the API does not name, refuses GEO.
        for label, answer in value_shapes(json.loads(public), enums={
                "visibility": frozenset({"public", "private"}), "dnssecConfig.state": frozenset({"on", "off", "transfer"})}):
            with self.subTest(value_rule=label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(answer),
                                                  lambda: reconciler.verify_geo_zones([])),
                                       kinds=(RuntimeError, ValueError))

    def test_a_template_or_an_image_that_says_nothing_is_a_refusal(self) -> None:
        digest = "sha256:" + "c" * 64
        backend = reconciler.balancer.Backend("us-east4", "quill-enclave-mig-useast4", 0.0)

        def template(**fields: object) -> dict[str, object]:
            return {"name": "quill-enclave-tpl-useast4-001", "properties": {"metadata": {"items": [
                {"key": "tee-image-reference", "value": f"registry.example/enclave@{digest}"}]}}, **fields}

        def answers(listing: str, image: str = "{}") -> Callable[[list[str]], str]:
            return lambda command: image if "images" in command else listing

        shapes = [(label, answers(answer)) for label, answer in (
            *NOTHING, ("null", "null"), ("an object", "{}"), ("a number", "5"), ("[null]", "[null]"),
            ("[1]", "[1]"), ("[{}]", "[{}]"),
            ("properties that are not an object", json.dumps([template(properties=SENTINEL)])),
            ("metadata that is not an object", json.dumps([template(properties={"metadata": SENTINEL})])),
            ("items that are not a list", json.dumps([template(properties={"metadata": {"items": SENTINEL}})])),
            ("items missing", json.dumps([template(properties={"metadata": {}})])),
            ("an image reference that is a number", json.dumps([template(properties={"metadata": {"items": [
                {"key": "tee-image-reference", "value": 5}]}})])),
            ("an image reference that is a list", json.dumps([template(properties={"metadata": {"items": [
                {"key": "tee-image-reference", "value": [SENTINEL]}]}})])),
            ("an item that is not an object", json.dumps([template(properties={"metadata": {"items": [
                SENTINEL, {"key": "tee-image-reference", "value": f"registry.example/enclave@{digest}"}]}})])),
        )]
        by_tag = json.dumps([template(properties={"metadata": {"items": [
            {"key": "tee-image-reference", "value": "registry.example/enclave:tag"}]}})])
        shapes += [(f"an image that says nothing: {label}", answers(by_tag, answer)) for label, answer in (
            *NOT_AN_OBJECT,
            ("a summary that is not an object", json.dumps({"image_summary": SENTINEL})),
            ("a digest that is not text", json.dumps({"image_summary": {"digest": 5}})),
        )]
        with mock.patch.object(reconciler.balancer, "capable_digests", return_value={digest}):
            for label, answer_for in shapes:
                with self.subTest(answer=label):
                    outcome, printed = self.read(answer_for, lambda: reconciler.rollback_template_refusals([backend]))
                    if isinstance(outcome, BaseException):
                        self.assert_unreadable(outcome, printed, kinds=(reconciler.balancer.Unreadable,))
                    else:
                        self.assertTrue(outcome)
                        self.assertFalse(leaks(str(outcome) + printed))
            # Positive controls: a pinned capable image, and one by tag
            # whose digest is capable.
            self.assertEqual(self.read(answers(json.dumps([template()])),
                                       lambda: reconciler.rollback_template_refusals([backend]))[0], [])
            image = json.dumps({"image_summary": {"digest": digest}})
            self.assertEqual(self.read(answers(by_tag, image),
                                       lambda: reconciler.rollback_template_refusals([backend]))[0], [])
            # The value rule: a listing one value away from a well-formed
            # one (a blank name, key or image, no template or no item, a
            # template or a key listed twice in either order) is a refusal
            # that names no template it could not read (the round 7 should-fix).
            # The image describe answers as if any reference it were asked
            # about were capable, so that only the reader's own check refuses
            # a blank one (never asking gcloud about it).
            # Another item, whose value (which the reader does not read) the
            # API may leave out: only its key is the reader's.
            items = [{"key": "enable-oslogin"},
                     {"key": "tee-image-reference", "value": f"registry.example/enclave@{digest}"}]
            good = [template(name="quill-enclave-tpl-useast4-002", properties={"metadata": {"items": items}}),
                    template(properties={"metadata": {"items": items}})]
            self.assertEqual(self.read(answers(json.dumps(good), image),
                                       lambda: reconciler.rollback_template_refusals([backend]))[0], [])
            for label, answer in value_shapes(good, keys={"": ("name",), "[].properties.metadata.items": ("key",)}):
                with self.subTest(value_rule=label):
                    outcome, printed = self.read(answers(json.dumps(answer), image),
                                                 lambda: reconciler.rollback_template_refusals([backend]))
                    self.assertTrue(outcome and not isinstance(outcome, BaseException), outcome)
                    self.assertFalse(leaks(str(outcome) + printed))
            # A name that is not one of the region's templates is not said.
            named = [template(name=SENTINEL), template()]
            outcome, printed = self.read(answers(json.dumps(named)),
                                         lambda: reconciler.rollback_template_refusals([backend]))
            self.assertEqual(outcome, ["us-east4: the instance template listing could not be understood"])

    def test_a_cname_that_says_nothing_is_neither_replaced_nor_overwritten(self) -> None:
        writes: list[list[str]] = []

        def answers(cname: str) -> Callable[[list[str]], str]:
            def answer(command: list[str]) -> str:
                if "list" not in command:
                    writes.append(command)
                    return ""
                return cname if command[command.index("--type") + 1] == "CNAME" else "[]"
            return answer

        record = "_acme-challenge.api.confidential.quillrouter.com."
        target = "_acme-challenge.api-confidential-quillrouter.trustedrouter.com."
        calls = {
            "set_dns_ips": ("r.", lambda: reconciler.set_dns_ips("z", "r.", [self.A, "203.0.113.6"])),
            "the confidential delegation": (
                record, lambda: reconciler.provision_confidential_challenge_delegation(apply=True)),
            "a NYTE delegation": ("_acme-challenge.api.example.com.", lambda: reconciler.provision_challenge_delegations(
                [("z", "api.example.com")], apply=True)),
        }
        with mock.patch.object(reconciler, "_check_pinned_drains"):
            for reader, (name, call) in calls.items():
                for label, answer in cloud_dns_listings(name, "CNAME", self.CNAME):
                    with self.subTest(reader=reader, answer=label):
                        self.assert_unreadable(*self.read(answers(answer), call))
                        self.assertEqual(writes, [])
            # Positive control: the delegation already in place is left as it is.
            in_place = json.dumps([{"name": record, "type": "CNAME", "ttl": 60, "rrdatas": [target]}])
            self.assertIsNone(self.read(answers(in_place),
                                        lambda: reconciler.provision_confidential_challenge_delegation(apply=True))[0])
            self.assertEqual(writes, [])
            # And a NYTE name that holds no delegation yet is read as such,
            # and given its own.
            self.assertIsNone(self.read(answers("[]"), calls["a NYTE delegation"][1])[0])
            self.assertEqual([command[:5] for command in writes], [["gcloud", "dns", "record-sets", "create",
                                                                   "_acme-challenge.api.example.com."]])
            writes.clear()
            # replace_cname_with_ips itself (round 8): a CNAME one value away
            # from a good one, or whose TTL is not a number of seconds, starts
            # no transaction, and what it raises does not say what it held.
            good = {"name": "r.", "type": "CNAME", "ttl": 60, "rrdatas": [self.CNAME]}
            shapes: list[tuple[str, object]] = list(value_shapes(good, unread=frozenset({"name", "type"})))
            shapes += [(f"a TTL {label}", dict(good, ttl=ttl)) for label, ttl in (
                ("that is true", True), ("that is false", False), ("that is text", "60"), ("below zero", -1),
                ("that is a fraction", 1.5), ("null", None), ("that is a list", [60]),
                ("that is the sentinel", SENTINEL))]
            shapes += [("no rrdatas", {key: value for key, value in good.items() if key != "rrdatas"}),
                       ("rrdatas null", dict(good, rrdatas=None)), ("rrdatas that are text", dict(good, rrdatas=SENTINEL)),
                       ("rrdatas that hold a number", dict(good, rrdatas=[self.CNAME, 5]))]
            for label, cname in shapes:
                with self.subTest(replace=label):
                    self.assert_unreadable(*self.read(answers("[]"), lambda: reconciler.replace_cname_with_ips(
                        "z", "r.", cname, [self.A])))
                    self.assertEqual(writes, [])
            # Positive controls: a TTL of 0 is removed as 0, and one the
            # record does not list as TTL.
            without_ttl = {key: value for key, value in good.items() if key != "ttl"}
            for cname, listed in ((dict(good, ttl=0), "0"), (without_ttl, str(reconciler.TTL))):
                writes.clear()
                outcome, printed = self.read(answers("[]"), lambda: reconciler.replace_cname_with_ips(
                    "z", "r.", cname, [self.A]))
                self.assertIsNone(outcome, printed)
                remove = next(command for command in writes if "remove" in command)
                self.assertEqual(remove[remove.index("--ttl") + 1], listed)
                self.assertIn(self.CNAME, remove)

    def test_the_round_7_reviewers_repros(self) -> None:
        """Each as the reviewers ran it, through the real readers: once read
        as off with no drains, as a canonical record without the balancer,
        or with what the record held in the error."""
        payload = '"v3;balancer=only;us-east4=operator"'
        for label, rows in (("an empty drain name", [{"name": "", "type": "TXT", "rrdatas": [payload]}]),
                            ("an empty drain type", [{"name": reconciler.DRAIN_RECORD, "type": "",
                                                      "rrdatas": [payload]}])):
            with self.subTest(label):
                self.assert_unreadable(*self.read(lambda command: json.dumps(rows), reconciler.persistent_drains))
        # An empty GEO policy under off: drains still follow the balancer.
        geo = json.dumps([{"name": reconciler.RECORD, "type": "A", "routingPolicy": {"geo": {"items": []}}}])
        with mock.patch.object(reconciler.balancer, "address", return_value="198.51.100.7"):
            engaged, printed = self.read(lambda command: geo, lambda: reconciler.balancer_engaged("off"))
        self.assertIs(engaged, True, printed)
        # Drain entries that are not drains, read before the balancer's
        # address is known: nothing raised or printed says what they hold.
        for payload in (f"v2;{SENTINEL}", f"v2;{SENTINEL}=operator", f"v2;us-east4={SENTINEL}", f"v1;{SENTINEL}"):
            raw = json.dumps([{"name": reconciler.DRAIN_RECORD, "type": "TXT", "rrdatas": [json.dumps(payload)]}])
            with self.subTest(payload=payload.replace(SENTINEL, "<sentinel>")):
                self.assert_unreadable(*self.read(lambda command: raw,
                                                  lambda: reconciler._without_the_address(reconciler.persistent_drains)))

    def test_the_round_8_reviewers_repros(self) -> None:
        """A GEO item whose address field says nothing, beside the other
        form holding an address that is not the balancer's: under off,
        drains still follow the balancer (a drain is not recorded without
        taking the region out of it)."""
        vm = "203.0.113.5"
        for label, item in (
                ("targets null beside rrdatas", {"rrdatas": [vm], "healthCheckedTargets": None}),
                ("endpoints empty beside rrdatas", {"rrdatas": [vm], "healthCheckedTargets": {"externalEndpoints": []}}),
                ("rrdatas empty beside endpoints", {"rrdatas": [], "healthCheckedTargets": {"externalEndpoints": [vm]}})):
            geo = json.dumps([{"name": reconciler.RECORD, "type": "A", "routingPolicy": {"geo": {"items": [
                {"location": "us-east4", **item}]}}}])
            with self.subTest(label), mock.patch.object(reconciler.balancer, "address", return_value="198.51.100.7"):
                engaged, printed = self.read(lambda command: geo, lambda: reconciler.balancer_engaged("off"))
                self.assertIs(engaged, True, printed)
        # Both forms well formed, neither holding the balancer: off is off.
        geo = json.dumps([{"name": reconciler.RECORD, "type": "A", "routingPolicy": {"geo": {"items": [
            {"location": "us-east4", "rrdatas": [vm], "healthCheckedTargets": {"externalEndpoints": ["203.0.113.6"]}}]}}}])
        with mock.patch.object(reconciler.balancer, "address", return_value="198.51.100.7"):
            engaged, printed = self.read(lambda command: geo if "--name" not in command or reconciler.RECORD in command
                                         else "[]", lambda: reconciler.balancer_engaged("off"))
        self.assertIs(engaged, False, printed)

    def test_a_change_answer_that_says_nothing_is_no_change(self) -> None:
        def sent(body: str) -> Callable[..., object]:
            return lambda request, timeout: contextlib.nullcontext(io.BytesIO(body.encode()))

        # A change request's answer that is not JSON at all fails as the
        # transport does; one that is JSON must name the change.
        shapes = [(label, answer) for label, answer in NOT_AN_OBJECT if answer not in dict(NOTHING).values()]
        shapes += [("no change ID", "{}"), ("an ID that is not text", json.dumps({"id": 5}))]
        # The value rule: an ID that is blank names no change.
        shapes += [(label, json.dumps(answer)) for label, answer in value_shapes({"id": "7"})]
        token = subprocess.CompletedProcess(["gcloud"], 0, "token\n", "")
        for label, answer in shapes:
            with self.subTest(answer=label), \
                    mock.patch.object(reconciler.subprocess, "run", return_value=token), \
                    mock.patch.object(reconciler, "_check_pinned_drains"), \
                    mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=sent(answer)), \
                    self.assertRaisesRegex(RuntimeError, "no change ID") as raised:
                reconciler.submit_dns_change("z", {"additions": [], "deletions": []})
            self.assertFalse(leaks(str(raised.exception)))
        with mock.patch.object(reconciler.subprocess, "run", return_value=token), \
                mock.patch.object(reconciler, "_check_pinned_drains"), \
                mock.patch.object(reconciler.urllib.request, "urlopen", side_effect=sent('{"id": "7"}')):
            self.assertIsNone(reconciler.submit_dns_change("z", {"additions": [], "deletions": []}))


if __name__ == "__main__":
    unittest.main()
