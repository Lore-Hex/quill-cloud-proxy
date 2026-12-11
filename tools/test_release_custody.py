"""Offline release wiring, reference verification, deadline and failure tests."""
import contextlib
import io
import json
from types import SimpleNamespace
from urllib.error import HTTPError
from pathlib import Path
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import patch

import yaml

from tools import release_custody as release
from tools import sealing_key_check as check
from tools import test_sealing_key_check as fixtures

ROOT = Path(__file__).resolve().parents[1]
A, B = fixtures.DIGEST_A, fixtures.DIGEST_B
VM = release.Instance("quill-enclave-mig-us-test", "192.0.2.1", "1234567890123456789", "us-central1-a", "RUNNING")


def listing(digests=(A, B), issued=fixtures.NOW - 600):
    raw = fixtures._make_custody_list_bytes(digests=list(digests), issued_at=issued)
    return release.VerifiedList(raw, issued, check.parse_custody_list(raw))


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.real_fetch = release.fetch
        self.output = io.StringIO()
        self.enterContext(contextlib.redirect_stdout(self.output))
        # Any unplanned external call is a test failure, never a live request.
        self.enterContext(patch.object(release, "build_opener", side_effect=AssertionError("unplanned API read")))
        self.enterContext(patch.object(release, "fetch", side_effect=AssertionError("unplanned read")))
        self.enterContext(patch.object(check, "fetch_sealing_key", side_effect=AssertionError("unplanned read")))
        self.enterContext(patch.object(subprocess, "run", side_effect=AssertionError("unplanned command")))

    def test_required_wait_decisions(self):
        both = {h: listing() for h in release.TRUST_HOSTS}
        self.assertEqual(release.decision(both, B, {A}, []), [])
        second = release.TRUST_HOSTS[1]
        for label, replacement, expected in (
            ("stale", listing(issued=fixtures.NOW - 700), "agreement between trust hosts"),
            ("donor_missing", listing((B,)), "image digests"),
            ("incoming_missing", listing((A,)), "image digests"),
            ("unverified", release.ListFailure("verification_failed"), "verified current custody list"),
            ("unanswered", release.ListFailure("host_unavailable"), "verified current custody list"),
        ):
            with self.subTest(case=label):
                problems = release.decision({**both, second: replacement}, B, {A}, [])
                self.assertIn(expected, [p["missing"] for p in problems])
                if "missing" in label:
                    problem = next(p for p in problems if p["missing"] == "image digests")
                    self.assertEqual(problem["host"], second)
                    self.assertEqual(problem["incoming"], [B] if label == "incoming_missing" else [])
                    self.assertEqual(problem["donors"], [A] if label == "donor_missing" else [])
        self.assertEqual(release.decision(both, B, set(), [VM.name])[0]["instances"], [VM.name])

    def test_load_list_requires_signature_and_current_time(self):
        valid = listing()
        self.enterContext(patch.object(release, "fetch", return_value=b"public fixture"))
        self.enterContext(patch.object(release.time, "time", return_value=fixtures.NOW))
        with patch.object(check, "verify_custody_list_files", return_value=(valid.raw, valid.integrated_time)) as verify:
            self.assertEqual(release.load_list(release.TRUST_HOSTS[0]), valid)
            self.assertEqual(verify.call_count, 1)
        with patch.object(check, "verify_custody_list_files", side_effect=check.CheckError("signature_invalid")):
            with self.assertRaises(check.CheckError):
                release.load_list(release.TRUST_HOSTS[0])
        for raw, integrated in (
            (fixtures._make_custody_list_bytes(issued_at=fixtures.NOW - 900, expires_at=fixtures.NOW), fixtures.NOW),
            (fixtures._make_custody_list_bytes(issued_at=fixtures.NOW + 301), fixtures.NOW + 301),
            (valid.raw, valid.parsed.issued_at - 301),
        ):
            with patch.object(check, "verify_custody_list_files", return_value=(raw, integrated)):
                with self.assertRaises(ValueError):
                    release.load_list(release.TRUST_HOSTS[0])

    def test_host_without_answer_is_not_a_verified_list(self):
        with patch.object(release, "fetch", side_effect=TimeoutError):
            result = release.parallel({h: lambda h=h: release.list_attempt(h) for h in release.TRUST_HOSTS}, .1)
        self.assertTrue(all(v == release.ListFailure("host_unavailable") for v in result.values()))
        self.assertEqual(len(release.decision(result, B, {A}, [])), 2)

    def test_monitor_checks_real_signed_document_and_keeps_missing_donor(self):
        current = listing()
        document = fixtures._make_document_bytes(
            custody_list_bytes=current.raw,
            pending=[fixtures._make_held_summary_dict(fixtures.EPOCH_2, fixtures.NOW + 1000)],
            open_only=[fixtures._make_held_summary_dict(fixtures.EPOCH_OPEN_ONLY, fixtures.NOW + 1000)])
        envelope = fixtures._make_envelope_bytes(document_bytes=document)
        keys = check.StaticKeySource({fixtures._KEY_PRIMARY.kid: fixtures._KEY_PRIMARY.public})
        self.enterContext(patch.object(check.time, "time", return_value=fixtures.NOW))
        self.enterContext(patch.object(check, "fetch_sealing_key", return_value=check.FetchResponse(200, envelope)))
        with patch.object(check, "monitor_instances", wraps=check.monitor_instances) as monitor:
            row = release.observe(VM, [current], keys)
            self.assertEqual(monitor.call_count, 1)
        self.assertEqual(row["state"], 200)
        self.assertEqual(row["image_digest"], A)
        self.assertEqual(row["verification"], "ok")
        self.assertEqual(row["advertised"], [fixtures.EPOCH_1])
        self.assertEqual(row["pending"], [fixtures.EPOCH_2])
        self.assertEqual(row["open_only"], [fixtures.EPOCH_OPEN_ONLY])
        self.assertEqual(row["list_issued_at"], current.parsed.issued_at)
        row = release.observe(VM, [listing((B,), fixtures.NOW - 500)], keys)
        self.assertEqual(row["image_digest"], A)
        self.assertEqual(row["verification"], "attested_document_only")
        other = release.Instance(VM.name, VM.ip, "999", VM.zone)
        self.assertIsNone(release.observe(other, [current], keys)["image_digest"])
        altered = json.loads(envelope)
        altered["document"] = fixtures._b64_encode(document + b" ")
        with patch.object(check, "fetch_sealing_key", return_value=check.FetchResponse(200, json.dumps(altered).encode())):
            self.assertIsNone(release.observe(VM, [current], keys)["image_digest"])

    def test_503_and_invalid_documents_never_print_body_or_error_text(self):
        private_text = "DO_NOT_PRINT_THIS_VALUE"
        replies = [check.FetchResponse(503, private_text.encode(), {
            "X-TR-Sealing-Key-State": "no_manager", "X-TR-Sealing-Key-Error": "token_source",
            "Other": private_text}), check.FetchResponse(200, private_text.encode()), check.FetchResponse(404)]
        for reply in replies:
            with patch.object(check, "fetch_sealing_key", return_value=reply):
                row = release.observe(VM, [listing()], check.StaticKeySource({}))
            self.assertNotIn(private_text, json.dumps(row))
            self.assertIsNone(row["image_digest"])
            if reply.status == 503:
                self.assertEqual(row["sealing_key_state"], "no_manager")
                self.assertEqual(row["start_error"], "token_source")
        with patch.object(check, "fetch_sealing_key", return_value=check.FetchResponse(503, headers={
                "X-TR-Sealing-Key-State": "some_arbitrary_text", "X-TR-Sealing-Key-Error": "some_arbitrary_text"})):
            row = release.observe(VM, [], check.StaticKeySource({}))
        self.assertEqual(row["sealing_key_state"], "unknown")
        self.assertEqual(row["start_error"], "unknown")

    def test_inventory_selects_all_gateway_instances_and_records_missing_ip(self):
        raw = [{"name": VM.name, "id": VM.instance_id, "zone": "zones/" + VM.zone, "status": "RUNNING",
                "networkInterfaces": [{"accessConfigs": [{"natIP": VM.ip}]}]},
               {"name": "quill-enclave-mig-eu-test", "id": "987", "zone": "zones/europe-west4-a", "status": "STAGING"}]
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(raw))) as run:
            instances = release.discover()
        self.assertEqual(instances[0], VM)
        self.assertIsNone(instances[1].ip)
        self.assertEqual(instances[1].inventory_status, "STAGING")
        self.assertIn("--filter=name~^quill-enclave-mig-", run.call_args.args[0])
        self.assertEqual(run.call_args.kwargs["timeout"], 20)

    def test_snapshot_keeps_one_failed_instance_and_other_success(self):
        other = release.Instance("quill-enclave-mig-eu-test", "192.0.2.2", "987", "europe-west4-a")
        self.enterContext(patch.object(release, "discover", return_value=[VM, other]))
        self.enterContext(patch.object(release, "load_list", return_value=listing()))
        def observe(instance, *args):
            if instance == other:
                raise RuntimeError("DO_NOT_PRINT_THIS_VALUE")
            return dict(instance=instance.name, image_digest=A)
        with patch.object(release, "observe", side_effect=observe):
            donors, unknown = release.snapshot(.2)
        self.assertEqual(donors, {A})
        self.assertEqual(unknown, [other.name])
        self.assertIn(other.name, self.output.getvalue())
        self.assertNotIn("DO_NOT_PRINT_THIS_VALUE", self.output.getvalue())
        rows = [json.loads(line) for line in self.output.getvalue().splitlines() if line.startswith('{')]
        self.assertEqual([r["inventory_status"] for r in rows if r["custody"] == "instance"], ["RUNNING", "unknown"])
        annotations = [line for line in self.output.getvalue().splitlines() if line.startswith('::warning::')]
        self.assertEqual(len(annotations), 1)
        self.assertIn(other.name, annotations[0])
        self.assertIn("observation_failed_or_timed_out", annotations[0])

    def test_report_and_report_only_wait_contain_all_errors(self):
        for error in (OSError("DO_NOT_PRINT_THIS_VALUE"), ValueError(), SystemExit(7), KeyboardInterrupt()):
            with self.subTest(error=type(error)), patch.object(release, "snapshot", side_effect=error):
                self.assertEqual(release.main(["report"]), 0)
            with patch.object(release, "wait_for_list", side_effect=error):
                self.assertEqual(release.main(["wait", "--incoming", B]), 0)
                self.assertEqual(release.main(["wait", "--incoming", B, "--blocking", "true"]), 1)
        self.assertNotIn("DO_NOT_PRINT_THIS_VALUE", self.output.getvalue())
        with contextlib.redirect_stderr(self.output):
            self.assertEqual(release.main(["unknown_command"]), 0)
        with patch.object(release, "wait_for_list", return_value=False):
            self.assertEqual(release.main(["wait", "--incoming", B]), 0)
            self.assertEqual(release.main(["wait", "--incoming", B, "--blocking", "true"]), 1)
        with patch.object(release, "wait_for_list", return_value=True):
            self.assertEqual(release.main(["wait", "--incoming", B, "--blocking", "true"]), 0)

    def test_real_deadline_returns_while_a_reader_is_still_waiting(self):
        event = threading.Event()
        try:
            start = time.monotonic()
            self.assertEqual(release.parallel({"slow": lambda: event.wait(5)}, .03), {"slow": None})
            self.assertLess(time.monotonic() - start, .5)
            with patch.object(release, "snapshot", return_value=({A}, [])), patch.object(release, "load_list", side_effect=lambda h: event.wait(5)):
                start = time.monotonic()
                self.assertFalse(release.wait_for_list(B, .05))
                self.assertLess(time.monotonic() - start, .5)
        finally:
            event.set()
        self.assertIn('"bound_seconds": 0.05', self.output.getvalue())
        self.assertIn(A, self.output.getvalue())
        self.assertIn(B, self.output.getvalue())

    def test_wait_retries_unknown_donors_and_keeps_every_observed_digest(self):
        with patch.object(release, "snapshot", side_effect=[({A}, [VM.name]), ({B}, [])]) as snapshot, patch.object(release, "load_list", return_value=listing()):
            self.assertTrue(release.wait_for_list(B, 60))
        self.assertEqual(snapshot.call_count, 2)
        ready = json.loads(self.output.getvalue().splitlines()[-1])
        self.assertEqual(ready["donors"], sorted([A, B]))

    def test_wait_can_observe_publication_on_retry(self):
        tick = [0.0]
        def sleep(seconds):
            tick[0] += seconds
        def load(host):
            return listing((A,)) if tick[0] == 0 else listing()
        with patch.object(release.time, "monotonic", side_effect=lambda: tick[0]), patch.object(release.time, "sleep", side_effect=sleep), patch.object(release, "snapshot", return_value=({A}, [])), patch.object(release, "load_list", side_effect=load):
            self.assertTrue(release.wait_for_list(B, 60))
        self.assertEqual(tick[0], release.POLL_SECONDS)


    def test_warning_command_encoding(self):
        release.warning("host%name\rcondition\nnext")
        self.assertEqual(self.output.getvalue(), "::warning::Custody: host%25name%0Dcondition%0Anext\n")

    def test_not_ready_list_annotations_name_each_missing_item(self):
        problems = release.decision({h: listing((A,)) for h in release.TRUST_HOSTS}, B, {A}, [VM.name])
        tick = [0.0]
        with patch.object(release.time, "monotonic", side_effect=lambda: tick[0]), patch.object(release.time, "sleep", side_effect=lambda seconds: tick.__setitem__(0, tick[0] + seconds)), patch.object(release, "snapshot", return_value=({A}, [VM.name])), patch.object(release, "load_list", return_value=listing((A,))):
            self.assertFalse(release.wait_for_list(B, 1))
        warnings = [line for line in self.output.getvalue().splitlines() if line.startswith("::warning::")]
        self.assertEqual(len(warnings), len(problems))
        self.assertIn(VM.name, warnings[0])
        for host, line in zip(release.TRUST_HOSTS, warnings[1:]):
            self.assertIn(host, line)
            self.assertIn(B, line)

    def test_snapshot_unknown_instance_and_inventory_annotations(self):
        with patch.object(release, "discover", return_value=[VM]), patch.object(release, "load_list", return_value=listing()), patch.object(check, "fetch_sealing_key", return_value=check.FetchResponse(503)):
            release.snapshot(.2, boundary="after_us_west")
        warnings = [line for line in self.output.getvalue().splitlines() if line.startswith("::warning::")]
        self.assertEqual(len(warnings), 1)
        self.assertIn(VM.name, warnings[0])
        for line in self.output.getvalue().splitlines():
            self.assertIn("after_us_west", line)
        self.output.seek(0)
        self.output.truncate()
        with patch.object(release, "discover", side_effect=ValueError), patch.object(release, "load_list", side_effect=TimeoutError):
            release.snapshot(.2)
        warnings = [line for line in self.output.getvalue().splitlines() if line.startswith("::warning::")]
        self.assertEqual(len(warnings), 3)
        self.assertIn("complete gateway inventory", warnings[-1])

    def test_trust_http_status_and_size_are_host_unavailable(self):
        # Exercise the real fetch despite the default offline fixture.
        fetch = self.real_fetch
        for status, body in ((503, b""), (200, b"x" * (check.MAX_CUSTODY_LIST_BYTES + 1))):
            response = SimpleNamespace(status=status, read=lambda limit, body=body: body[:limit])
            opener = SimpleNamespace(open=lambda *a, **kw: contextlib.nullcontext(response))
            with patch.object(release, "build_opener", return_value=opener), patch.object(release, "fetch", side_effect=fetch):
                self.assertEqual(release.list_attempt(release.TRUST_HOSTS[0]), release.ListFailure("host_unavailable"))
        with patch.object(release, "fetch", side_effect=HTTPError("fixture", 503, "private", {}, None)):
            self.assertEqual(release.list_attempt(release.TRUST_HOSTS[0]), release.ListFailure("host_unavailable"))

    def run_follow(self, replies, *, snapshot_cost=0):
        tick = [0.0]
        seen = []
        pending = iter(replies)
        def api(*args):
            value = next(pending)
            if isinstance(value, Exception):
                raise value
            return {"jobs": [value] if value else [], "total_count": 1 if value else 0}
        def snapshot(seconds, *, boundary):
            seen.append(boundary)
            tick[0] += min(seconds, snapshot_cost)
            return set(), []
        with patch.object(release.time, "monotonic", side_effect=lambda: tick[0]), patch.object(release.time, "sleep", side_effect=lambda seconds: tick.__setitem__(0, tick[0] + seconds)), patch.object(release, "snapshot", side_effect=snapshot), patch.object(release, "actions_page", side_effect=api) as api_mock:
            self.assertEqual(release.follow("fixture/gateway", "123", "fixture-credential"), 0)
        self.assertNotIn("fixture-credential", self.output.getvalue())
        self.assertNotIn("PRIVATE_RESPONSE", self.output.getvalue())
        return seen, tick[0], api_mock.call_count

    @staticmethod
    def job(status="in_progress", conclusion=None, step_statuses=("pending", "pending", "pending")):
        return {"name": "rollout", "status": status, "conclusion": conclusion,
                "private": "PRIVATE_RESPONSE", "steps": [
                    {"name": name, "status": state, "private": "PRIVATE_RESPONSE"}
                    for name, state in zip(release.ROLLOUT_STEPS, step_statuses)]}

    def test_follow_boundaries_once_and_in_order(self):
        central = self.job(step_statuses=("completed", "in_progress", "pending"))
        wave = self.job(step_statuses=("completed", "completed", "in_progress"))
        west = self.job(step_statuses=("completed", "completed", "completed"))
        final = self.job("completed", "success", ("completed",) * 3)
        seen, seconds, calls = self.run_follow([{}, central, central, wave, wave, west, west, final])
        self.assertEqual(seen, ["start", "after_us_central1", "after_europe_us_east", "after_us_west", "rollout_finished"])
        self.assertEqual(seconds, 7 * 30)
        self.assertEqual(calls, 8)
        rows = [json.loads(line) for line in self.output.getvalue().splitlines() if line.startswith("{")]
        self.assertEqual(rows[-1]["conclusion"], "success")

    def test_follow_observes_any_step_after_refresh_start(self):
        job = self.job()
        job["steps"].insert(1, {"name": "later public step", "status": "in_progress"})
        seen, _, _ = self.run_follow([job, self.job("completed", "failure")])
        self.assertEqual(seen, ["start", "after_us_central1", "rollout_finished"])

    def test_follow_completed_job_first_poll_keeps_boundary_order(self):
        seen, _, calls = self.run_follow([self.job("completed", "success", ("completed",) * 3)])
        self.assertEqual(seen, ["start", "after_us_central1", "after_europe_us_east", "after_us_west", "rollout_finished"])
        self.assertEqual(calls, 1)

    def test_follow_request_failure_warns_then_continues(self):
        seen, seconds, calls = self.run_follow([OSError("PRIVATE_RESPONSE"), self.job("completed", "success")])
        self.assertEqual(seen, ["start", "after_us_central1", "rollout_finished"])
        self.assertEqual(seconds, 30)
        self.assertEqual(calls, 2)
        self.assertIn("::warning::", self.output.getvalue())
        self.assertIn("Actions rollout job read", self.output.getvalue())

    def test_follow_skipped_regions_are_not_boundaries(self):
        # After a failed us-central1 the job skips the wave and US West steps;
        # GitHub reports them completed with the conclusion "skipped".
        job = self.job("completed", "failure", ("completed",) * 3)
        for step in job["steps"]:
            step["conclusion"] = "skipped"
        seen, _, calls = self.run_follow([job])
        self.assertEqual(seen, ["start", "after_us_central1", "rollout_finished"])
        self.assertEqual(calls, 1)

    def test_follow_region_boundary_carries_its_step_conclusion(self):
        job = self.job("completed", "failure", ("completed",) * 3)
        job["steps"][0]["conclusion"] = "success"
        job["steps"][1]["conclusion"] = "failure"
        job["steps"][2]["conclusion"] = "skipped"
        seen, _, _ = self.run_follow([job])
        self.assertEqual(seen, ["start", "after_us_central1", "after_europe_us_east", "rollout_finished"])
        rows = [json.loads(line) for line in self.output.getvalue().splitlines() if line.startswith("{")]
        wave = [row for row in rows if row.get("custody") == "boundary" and row.get("boundary") == "after_europe_us_east"]
        self.assertEqual([row["step_conclusion"] for row in wave], ["failure"])

    def test_follow_early_finish_has_conclusion_without_unseen_waves(self):
        for conclusion in ("failure", "cancelled", "skipped"):
            with self.subTest(conclusion=conclusion):
                seen, _, calls = self.run_follow([dict(name="rollout", status="completed", conclusion=conclusion, steps=[])])
                self.assertEqual(seen, ["start", "after_us_central1", "rollout_finished"])
                self.assertEqual(calls, 1)
                self.assertIn('"conclusion": "' + conclusion + '"', self.output.getvalue())

    def test_follow_compiled_maximum_includes_snapshots_and_sleep(self):
        self.assertEqual(release.FOLLOW_SECONDS, 345 * 60)
        seen, seconds, calls = self.run_follow([self.job()] * 1000, snapshot_cost=30)
        self.assertEqual(seconds, release.FOLLOW_SECONDS)
        self.assertEqual(seen, ["start"])
        self.assertEqual(calls, (release.FOLLOW_SECONDS - 30) // 30)
        self.assertIn("rollout completion within report deadline", self.output.getvalue())

    def test_actions_request_is_bounded_and_paginated(self):
        seen = []
        def open_request(request, *, timeout):
            seen.append(request)
            self.assertEqual(timeout, 8)
            self.assertEqual(request.get_header("Authorization"), "Bearer fixture-credential")
            raw = json.dumps({"jobs": [], "total_count": 0}).encode()
            def read(limit):
                self.assertEqual(limit, release.API_BYTES + 1)
                return raw
            return contextlib.nullcontext(SimpleNamespace(status=200, read=read))
        with patch.object(release, "build_opener", return_value=SimpleNamespace(open=open_request)):
            self.assertEqual(release.actions_page("fixture/gateway", "123", "fixture-credential", 1), {"jobs": [], "total_count": 0})
        self.assertEqual(seen[0].full_url, "https://api.github.com/repos/fixture/gateway/actions/runs/123/jobs?filter=latest&per_page=100&page=1")
        with patch.object(release, "actions_page", side_effect=[{"jobs": [], "total_count": 101}, {"jobs": [self.job()], "total_count": 101}]) as api:
            self.assertEqual(release.rollout_job("fixture/gateway", "123", "fixture-credential")["name"], "rollout")
        self.assertEqual([call.args[-1] for call in api.call_args_list], [1, 2])
        for status, raw in ((500, b"PRIVATE_RESPONSE"), (200, b"x" * (release.API_BYTES + 1))):
            response = SimpleNamespace(status=status, read=lambda limit, raw=raw: raw)
            with patch.object(release, "build_opener", return_value=SimpleNamespace(open=lambda *a, **kw: contextlib.nullcontext(response))):
                with self.assertRaises(release.HostUnavailable):
                    release.actions_page("fixture/gateway", "123", "fixture-credential", 1)
        self.assertNotIn("fixture-credential", self.output.getvalue())
        self.assertNotIn("PRIVATE_RESPONSE", self.output.getvalue())

    def test_follow_bounds_api_call_and_contains_runtime_errors(self):
        tick = [0.0]
        def stalled(calls, seconds):
            self.assertLessEqual(seconds, release.API_SECONDS)
            tick[0] += seconds
            return {"job": None}
        with patch.object(release.time, "monotonic", side_effect=lambda: tick[0]), patch.object(release.time, "sleep", side_effect=lambda seconds: tick.__setitem__(0, tick[0] + seconds)), patch.object(release, "snapshot"), patch.object(release, "parallel", side_effect=stalled):
            self.assertEqual(release.follow("fixture/gateway", "123", "fixture-credential"), 0)
        self.assertEqual(tick[0], release.FOLLOW_SECONDS)
        for error in (OSError("PRIVATE_RESPONSE"), SystemExit(7), KeyboardInterrupt()):
            with patch.object(release, "follow", side_effect=error), patch.object(release.sys, "stdin", io.StringIO("fixture-credential")):
                self.assertEqual(release.main(["follow", "--repository", "fixture/gateway", "--run-id", "123", "--token-stdin", "--blocking", "true"]), 0)
        self.assertNotIn("PRIVATE_RESPONSE", self.output.getvalue())
        with patch.object(release, "actions_page") as api:
            self.assertEqual(release.main(["follow"]), 0)
            api.assert_not_called()


class WorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = yaml.safe_load((ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text())

    def test_switch_is_literal_off_and_wait_precedes_every_replacement(self):
        jobs = self.workflow["jobs"]
        admission = jobs["admit-cloud"]
        self.assertEqual(admission["env"]["CUSTODY_LIST_BLOCKING"], "false")
        self.assertIn("admit-cloud", jobs["rollout"]["needs"])
        steps = admission["steps"]
        wait = next(s for s in steps if "tools/release_custody.py wait" in s.get("run", ""))
        reservation = next(i for i, s in enumerate(steps) if s.get("id") == "admit")
        custody = [i for i, s in enumerate(steps) if "custody" in json.dumps(s).lower()]
        checks = [i for i, s in enumerate(steps) if "before reserving or draining GCP" in s.get("name", "")]
        self.assertEqual(len(checks), 2)
        self.assertEqual(len(custody), 2)
        self.assertTrue(all(max(checks) < i < reservation for i in custody))
        self.assertEqual(reservation, len(steps) - 1)
        self.assertEqual(self.workflow["concurrency"]["group"], "deploy-enclave-gcp")
        self.assertIs(self.workflow["concurrency"]["cancel-in-progress"], False)
        self.assertEqual(wait["continue-on-error"], "${{ env.CUSTODY_LIST_BLOCKING != 'true' }}")
        self.assertIn('--blocking "$CUSTODY_LIST_BLOCKING"', wait["run"])
        self.assertIn('[ "$CUSTODY_LIST_BLOCKING" != true ]', wait["run"])
        self.assertIn("timeout -s 9 310s", wait["run"])
        self.assertEqual(wait["timeout-minutes"], 6)
        self.assertEqual(release.WAIT_SECONDS, 300)
        self.assertEqual(release.REPORT_SECONDS, 30)

    def test_shell_covers_missing_runtime_and_nonzero_statuses(self):
        jobs = self.workflow["jobs"]
        wait = next(s for s in jobs["admit-cloud"]["steps"] if "tools/release_custody.py wait" in s.get("run", ""))
        report = next(s for s in jobs["custody-report"]["steps"] if s.get("name") == "Follow rollout custody boundaries")
        for status in (1, 124, 127, 137):
            for blocking in ("false", "true"):
                prefix = f'timeout() {{ return {status}; }}\nINCOMING_DIGEST={B}\nCUSTODY_LIST_BLOCKING={blocking}\n'
                result = subprocess.run(["bash", "-e", "-c", prefix + wait["run"]], capture_output=True)
                self.assertEqual(result.returncode, int(blocking == "true"))
                self.assertIn(b"warning", result.stdout)
            result = subprocess.run(["bash", "-e", "-c", f'timeout() {{ return {status}; }}\n' + report["run"]], capture_output=True)
            self.assertEqual(result.returncode, 0)
            self.assertIn(b"warning", result.stdout)

    def test_reports_are_contained_and_cover_each_parallel_region(self):
        jobs = self.workflow["jobs"]
        rollout, report = jobs["rollout"], jobs["custody-report"]
        self.assertNotIn("custody", json.dumps(rollout).lower())
        self.assertNotIn("custody", (ROOT / "tools/roll-secondary-region.sh").read_text().lower())
        self.assertEqual(report["needs"], rollout["needs"])
        self.assertEqual(report["if"], rollout["if"])
        self.assertIs(report["continue-on-error"], True)
        self.assertEqual(report["permissions"], {"actions": "read", "contents": "read", "id-token": "write"})
        self.assertNotIn("secrets.", json.dumps(report))
        self.assertNotIn("secrets.", json.dumps(self.workflow.get("env", {})))
        for job in jobs.values():
            self.assertNotIn("custody-report", job.get("needs", []))
            self.assertNotIn("needs.custody-report", json.dumps(job))
        self.assertLessEqual(report["timeout-minutes"], 360)
        pauses = [s for s in report["steps"] if s.get("run", "").startswith("sleep ")]
        self.assertTrue(all("timeout-minutes" in s for s in report["steps"] if s not in pauses))
        budget = sum(s.get("timeout-minutes", 0) for s in report["steps"]) * 60
        budget += sum(int(s["run"].split()[1]) for s in pauses)
        self.assertLessEqual(budget, report["timeout-minutes"] * 60)
        step = report["steps"][-1]
        self.assertLess(release.FOLLOW_SECONDS, step["timeout-minutes"] * 60)
        self.assertEqual(step["env"], {"GH_TOKEN": "${{ github.token }}",
                                     "RELEASE_REPOSITORY": "${{ github.repository }}",
                                     "RELEASE_RUN_ID": "${{ github.run_id }}"})
        self.assertIn('--repository "$RELEASE_REPOSITORY" --run-id "$RELEASE_RUN_ID" --token-stdin', step["run"])
        self.assertIn("printf '%s' \"$GH_TOKEN\" | timeout -s 9 20710s", step["run"])
        self.assertIn("||", step["run"])
        for job in ("admit-cloud", "custody-report"):
            installer = next(s for s in jobs[job]["steps"] if s.get("name", "").startswith("Install custody list verifier"))
            self.assertIs(installer["continue-on-error"], True)
            self.assertEqual(installer["timeout-minutes"], 1)
            # The retry of a failed install has no continue-on-error, so a second
            # failure fails the job, before the reservation in admit-cloud.
            retry = [s for s in jobs[job]["steps"] if s.get("if") == "steps.cosign-install.outcome == 'failure'" and "uses" in s]
            self.assertEqual(len(retry), 1)
            self.assertNotIn("continue-on-error", retry[0])
            self.assertEqual(retry[0]["uses"], installer["uses"])
        wave = (ROOT / "tools/roll-secondary-wave.sh").read_text()
        self.assertIn('tools/roll-secondary-region.sh "${args[@]}"', wave)

    def test_follow_step_names_exist_in_order(self):
        names = [s.get("name") for s in self.workflow["jobs"]["rollout"]["steps"]]
        indices = [names.index(name) for name in release.ROLLOUT_STEPS]
        self.assertEqual(indices, sorted(indices))
        for name in release.ROLLOUT_STEPS:
            self.assertEqual(names.count(name), 1)
        # follow finds the job by its Actions name, which is its key while it
        # has no display name of its own.
        self.assertNotIn("name", self.workflow["jobs"]["rollout"])

    def test_pr_ci_runs_release_suite_beside_custody_tests(self):
        ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        steps = ci["jobs"]["trust-page-validation"]["steps"]
        step = next(s for s in steps if s.get("name") == "Test custody list publisher")
        self.assertIn("python3 -m unittest tools.test_release_custody", step["run"])
        self.assertIn("python3 tools/test_custody_list_workflows.py", step["run"])
        setup = "\n".join(s.get("run", "") for s in steps[:steps.index(step)])
        self.assertIn("PyYAML==6.0.3", setup)
        self.assertIn("attestation-requirements.txt", setup)
        self.assertIn("trust-validation/bin", setup)


if __name__ == "__main__":
    unittest.main()
