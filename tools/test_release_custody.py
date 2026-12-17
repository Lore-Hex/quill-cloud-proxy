"""Offline release wiring, reference verification, deadline and failure tests."""
import contextlib
import hashlib
import io
import json
import tempfile
import re
import shlex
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

    def test_load_list_signer_passes_commit_and_default_passes_none(self):
        valid = listing()
        commit = "0123456789abcdef" * 2 + "01234567"
        self.enterContext(patch.object(release.time, "time", return_value=fixtures.NOW))

        def fake_fetch(url, limit):
            return b"bundle-fixture" if ".bundle?" in url else b"list-fixture"

        self.enterContext(patch.object(release, "fetch", side_effect=fake_fetch))
        with patch.object(check, "custody_list_signer_commit", return_value=commit) as extract, \
                patch.object(check, "verify_custody_list_files", return_value=(valid.raw, valid.integrated_time)) as verify:
            default_got = release.load_list(release.TRUST_HOSTS[0])
            self.assertEqual(default_got, valid)
            self.assertIsNone(default_got.signer_commit)
            self.assertEqual(verify.call_args.kwargs, {})
            extract.assert_not_called()

            signer_got = release.load_list(release.TRUST_HOSTS[0], signer=True)
            self.assertEqual(signer_got, release.VerifiedList(valid.raw, valid.integrated_time, valid.parsed, commit))
            self.assertEqual(signer_got.signer_commit, commit)
            extract.assert_called_once_with(b"bundle-fixture")
            self.assertEqual(verify.call_args.kwargs, {"signer_commit": commit})

            attempt_got = release.list_attempt(release.TRUST_HOSTS[0], signer=True)
            self.assertEqual(attempt_got, signer_got)

        with patch.object(check, "custody_list_signer_commit", side_effect=check.CheckError("custody_list_signature_invalid")):
            self.assertEqual(
                release.list_attempt(release.TRUST_HOSTS[0], signer=True),
                release.ListFailure("verification_failed"),
            )

    def test_policy_sha256_at_refuses_bad_commit_and_hashes_the_file_at_that_commit(self):
        commit = "0123456789abcdef" * 2 + "01234567"
        for bad in ("", commit[:-1], commit + "a", commit.upper(), "g" * 40, commit + "\n", None):
            with self.subTest(bad=bad), patch.object(release.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    release.policy_sha256_at(bad)
                run.assert_not_called()

        policy_bytes = b'{"schema":"tr.stage-d-accepted/1","image_digests":[]}\n'
        argv = [
            "gh", "api", "-H", "Accept: application/vnd.github.raw+json",
            "repos/Lore-Hex/quill-cloud-proxy/contents/"
            f"trust-page/gcp/stage-d-accepted.json?ref={commit}",
        ]

        def answer(code, stdout):
            return release.subprocess.CompletedProcess(argv, code, stdout, b"")

        with patch.object(release.subprocess, "run", return_value=answer(0, policy_bytes)) as run:
            self.assertEqual(release.read_policy(commit), policy_bytes)
            self.assertEqual(release.policy_sha256_at(commit), hashlib.sha256(policy_bytes).hexdigest())
        self.assertEqual(run.call_count, 2)
        for call in run.call_args_list:
            self.assertEqual(call.args, (argv,))
            self.assertEqual(call.kwargs, {"capture_output": True, "timeout": 8, "check": False})

        # A refused read, an empty answer and an answer over the limit are no policy.
        for label, result in (
            ("refused", answer(1, policy_bytes)),
            ("empty", answer(0, b"")),
            ("too_large", answer(0, b"x" * (release.MAX_POLICY_BYTES + 1))),
        ):
            with self.subTest(case=label), patch.object(release.subprocess, "run", return_value=result):
                with self.assertRaises(release.HostUnavailable):
                    release.policy_sha256_at(commit)
        with patch.object(release.subprocess, "run", return_value=answer(0, b"x" * release.MAX_POLICY_BYTES)):
            self.assertEqual(len(release.read_policy(commit)), release.MAX_POLICY_BYTES)
        with patch.object(release.subprocess, "run",
                          side_effect=release.subprocess.TimeoutExpired(argv, 8)):
            with self.assertRaises(release.subprocess.TimeoutExpired):
                release.policy_sha256_at(commit)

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

    def test_saved_snapshot_keeps_only_public_comparison_evidence(self):
        current = listing()
        newer = listing(issued=fixtures.NOW - 500)
        source = json.loads(fixtures._make_document_bytes(
            custody_list_bytes=current.raw,
            pending=[fixtures._make_held_summary_dict(fixtures.EPOCH_2, fixtures.NOW + 1000)],
            open_only=[fixtures._make_held_summary_dict(fixtures.EPOCH_OPEN_ONLY, fixtures.NOW + 2000)]))
        private = "do_not_save_this_value"
        source["extra"] = private
        source["custody_list"]["extra"] = private
        source["epochs"][0]["extra"] = private
        source["epochs"][0]["rule"] = private
        envelope = fixtures._make_envelope_bytes(document_bytes=json.dumps(source).encode())
        keys = check.StaticKeySource({fixtures._KEY_PRIMARY.kid: fixtures._KEY_PRIMARY.public})
        self.enterContext(patch.object(check.time, "time", return_value=fixtures.NOW))
        self.enterContext(patch.object(release, "SharedKeys", return_value=keys))
        self.enterContext(patch.object(release, "discover", return_value=[VM]))
        self.enterContext(patch.object(release, "load_list", return_value=newer))
        self.enterContext(patch.object(check, "fetch_sealing_key", return_value=check.FetchResponse(200, envelope)))
        with tempfile.TemporaryDirectory() as directory:
            release.snapshot(evidence=release.Evidence(directory), boundary="after_us_central1",
                             outcomes={"step_conclusion": "failure", "extra": private})
            files = list(Path(directory).iterdir())
            self.assertEqual(len(files), 1)
            raw = files[0].read_text()
            record = json.loads(raw)
        self.assertNotIn(private, raw)
        self.assertNotIn(json.loads(envelope)["att"], raw)
        self.assertNotIn("public_key", raw)
        self.assertEqual(set(record), {"boundary", "observed_at", "outcomes", "instances", "truncated"})
        self.assertEqual(record["boundary"], "after_us_central1")
        self.assertEqual(record["observed_at"], fixtures.NOW)
        self.assertEqual(record["outcomes"], {"step_conclusion": "failure"})
        self.assertFalse(record["truncated"])
        item = record["instances"][0]
        self.assertEqual(set(item), {"observation", "document", "monitors"})
        doc = item["document"]
        self.assertEqual(set(doc), {"v", "as_of", "custody_list", "epochs", "pending", "open_only"})
        self.assertEqual(doc["custody_list"], {k: source["custody_list"][k] for k in ("issued_at", "sha256")})
        epoch_fields = {"epoch_id", "created_at", "seal_not_after", "open_not_after",
                        "genesis_digest", "genesis_list_issued_at", "preferred"}
        self.assertEqual(set(doc["epochs"][0]), epoch_fields)
        self.assertEqual(doc["epochs"][0], {k: source["epochs"][0][k] for k in epoch_fields})
        for field, epoch_id in (("pending", fixtures.EPOCH_2), ("open_only", fixtures.EPOCH_OPEN_ONLY)):
            self.assertEqual(doc[field], [{"epoch_id": epoch_id, "open_not_after": source[field][0]["open_not_after"]}])
        monitor = item["monitors"][0]
        self.assertEqual(monitor["custody_list_sha256"], newer.parsed.sha256_hex)
        self.assertNotEqual(doc["custody_list"]["sha256"], monitor["custody_list_sha256"])
        self.assertEqual(monitor["instances"][0]["epochs"], [fixtures.EPOCH_1])
        self.assertEqual(monitor["instances"][0]["pending"], [fixtures.EPOCH_2])
        self.assertEqual(monitor["instances"][0]["open_only"], [fixtures.EPOCH_OPEN_ONLY])
        self.assertEqual(monitor["instances"][0]["outcome"], "ok")
        self.assertNotIn("document", self.output.getvalue())

    def test_final_report_saves_one_sanitized_snapshot_for_each_rollout_result(self):
        source = json.loads(fixtures._make_document_bytes(custody_list_bytes=listing().raw))
        source["extra"] = "do_not_save_this_value"
        envelope = fixtures._make_envelope_bytes(document_bytes=json.dumps(source).encode())
        keys = check.StaticKeySource({fixtures._KEY_PRIMARY.kid: fixtures._KEY_PRIMARY.public})
        self.enterContext(patch.object(check.time, "time", return_value=fixtures.NOW))
        self.enterContext(patch.object(release, "SharedKeys", return_value=keys))
        self.enterContext(patch.object(release, "discover", return_value=[VM]))
        self.enterContext(patch.object(release, "load_list", return_value=listing()))
        self.enterContext(patch.object(check, "fetch_sealing_key", return_value=check.FetchResponse(200, envelope)))
        for result in ("success", "failure", "cancelled", "skipped"):
            with self.subTest(result=result), tempfile.TemporaryDirectory() as directory:
                with patch.object(release, "snapshot", wraps=release.snapshot) as snapshot:
                    self.assertEqual(release.main(["final-report", "--rollout-result", result,
                                                   "--evidence-dir", directory]), 0)
                self.assertEqual(snapshot.call_count, 1)
                self.assertEqual(snapshot.call_args.kwargs["boundary"], "rollout_finished")
                files = list(Path(directory).iterdir())
                self.assertEqual([f.name for f in files], ["snapshot-01.json"])
                raw = files[0].read_text()
                record = json.loads(raw)
                self.assertEqual(record["boundary"], "rollout_finished")
                self.assertEqual(record["outcomes"], {"conclusion": result})
                self.assertEqual(record["observed_at"], fixtures.NOW)
                self.assertEqual(record["instances"][0]["document"], release.public_document(
                    check.parse_sealing_key_document(json.dumps(source).encode())))
                self.assertTrue(record["instances"][0]["monitors"])
                for excluded in (source["extra"], json.loads(envelope)["att"], "public_key"):
                    self.assertNotIn(excluded, raw)

    def test_final_report_requires_explicit_valid_result_and_contains_errors(self):
        with patch.object(release, "snapshot") as snapshot:
            self.assertEqual(release.main(["final-report", "--rollout-result", "success"]), 0)
            snapshot.assert_called_once_with(boundary="rollout_finished", evidence=None,
                                             outcomes={"conclusion": "success"})
        for arguments in ([], ["--rollout-result", "unknown"], ["--rollout-result", "do_not_print"]):
            with self.subTest(arguments=arguments), patch.object(release, "snapshot") as snapshot:
                self.assertEqual(release.main(["final-report", *arguments]), 0)
                snapshot.assert_not_called()
        for error in (OSError("do_not_print"), SystemExit(7), KeyboardInterrupt()):
            with patch.object(release, "snapshot", side_effect=error):
                self.assertEqual(release.main(["final-report", "--rollout-result", "failure"]), 0)
        self.assertNotIn("do_not_print", self.output.getvalue())
        self.assertIn("::warning::", self.output.getvalue())

    def test_evidence_excludes_failed_bodies_headers_and_exception_text(self):
        private = "do_not_save_this_value"
        self.enterContext(patch.object(release, "discover", return_value=[VM]))
        self.enterContext(patch.object(release, "load_list", return_value=listing()))
        with tempfile.TemporaryDirectory() as directory:
            evidence = release.Evidence(directory)
            for response in (check.FetchResponse(503, private.encode(), {
                    "X-TR-Sealing-Key-State": private, "X-TR-Sealing-Key-Error": private}),
                    check.FetchResponse(200, private.encode())):
                with patch.object(check, "fetch_sealing_key", return_value=response):
                    release.snapshot(evidence=evidence)
            with patch.object(check, "fetch_sealing_key", side_effect=OSError(private)):
                release.snapshot(evidence=evidence)
            records = [json.loads(p.read_text()) for p in sorted(Path(directory).iterdir())]
        raw = json.dumps(records)
        self.assertNotIn(private, raw + self.output.getvalue())
        self.assertEqual(len(records), 3)
        self.assertTrue(all(r["instances"][0]["document"] is None for r in records))
        self.assertEqual(records[0]["instances"][0]["monitors"][0]["instances"][0]["custody_state"], "unknown")

    def test_evidence_has_file_instance_and_byte_bounds_and_contains_write_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = release.Evidence(directory)
            with patch.object(release, "MAX_EVIDENCE_BYTES", 500), patch.object(release, "MAX_EVIDENCE_INSTANCES", 2):
                for _ in range(release.MAX_SNAPSHOTS + 1):
                    evidence.save("report", fixtures.NOW, [{"observation": "x" * 200}] * 3, {})
            files = list(Path(directory).iterdir())
            self.assertEqual(len(files), release.MAX_SNAPSHOTS)
            self.assertTrue(all(p.stat().st_size <= 500 for p in files))
            self.assertTrue(all(json.loads(p.read_text())["truncated"] for p in files))
            with patch.object(Path, "mkdir", side_effect=OSError("DO_NOT_SAVE_THIS_VALUE")):
                release.Evidence(directory).save("report", fixtures.NOW, [], {})
        with tempfile.TemporaryDirectory() as directory, patch.object(release, "MAX_EVIDENCE_INSTANCES", 2):
            release.Evidence(directory).save("report", fixtures.NOW, [{"observation": {}}] * 3, {})
            record = json.loads(next(Path(directory).iterdir()).read_text())
            self.assertEqual(len(record["instances"]), 2)
            self.assertTrue(record["truncated"])
        self.assertIn("saved public evidence", self.output.getvalue())
        self.assertNotIn("DO_NOT_SAVE_THIS_VALUE", self.output.getvalue())

    def test_cli_passes_explicit_evidence_destination(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(release, "snapshot") as snapshot:
            self.assertEqual(release.main(["report", "--evidence-dir", directory]), 0)
            self.assertEqual(snapshot.call_args.kwargs["evidence"].directory, Path(directory))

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

    def run_follow(self, replies, *, snapshot_cost=0, api_cost=0, clock=None):
        tick = clock if clock is not None else [0.0]
        seen = []
        pending = iter(replies)
        def api(*args):
            value = next(pending)
            if callable(value):
                value = value()
            if isinstance(value, Exception):
                raise value
            return {"jobs": [value] if value else [], "total_count": 1 if value else 0}
        def read(calls, seconds):
            self.assertLessEqual(seconds, release.API_SECONDS)
            try:
                value = calls["job"]()
            except Exception:
                value = None
            tick[0] += min(seconds, api_cost)
            return {"job": value}
        def snapshot(seconds, *, boundary, **kwargs):
            seen.append(boundary)
            tick[0] += min(seconds, snapshot_cost)
            return set(), []
        with patch.object(release.time, "monotonic", side_effect=lambda: tick[0]), patch.object(release.time, "sleep", side_effect=lambda seconds: tick.__setitem__(0, tick[0] + seconds)), patch.object(release, "snapshot", side_effect=snapshot), patch.object(release, "parallel", side_effect=read), patch.object(release, "actions_page", side_effect=api) as api_mock:
            self.assertEqual(release.follow("fixture/gateway", "123", "fixture-credential"), 0)
        self.assertNotIn("fixture-credential", self.output.getvalue())
        self.assertNotIn("PRIVATE_RESPONSE", self.output.getvalue())
        return seen, tick[0], api_mock.call_count

    @staticmethod
    def job(status="in_progress", conclusion=None, step_statuses=("pending", "pending", "pending")):
        return {"name": "rollout", "status": status, "conclusion": conclusion,
                "private": "PRIVATE_RESPONSE", "steps": [
                    {"name": release.CENTRAL_STEP, "status": "completed", "conclusion": "success"}] + [
                    {"name": name, "status": state, "private": "PRIVATE_RESPONSE"}
                    for name, state in zip(release.ROLLOUT_STEPS, step_statuses)]}

    def test_follow_reports_only_public_possession_failures_and_continues(self):
        private = "PRIVATE_RESPONSE"
        failures = [(ValueError("unmapped gateway"), "ValueError", "unmapped gateway"),
                    (KeyError("version"), "KeyError", "missing field version"),
                    (KeyError(private), "KeyError", "missing field"),
                    (ValueError(private), "ValueError", "invalid value"),
                    (subprocess.CalledProcessError(1, [private]), "CalledProcessError", "cloud command failed"),
                    (subprocess.TimeoutExpired([private], 1), "TimeoutExpired", "cloud read timed out"),
                    (type(private, (Exception,), {})(private), "Exception", "observation failed")]
        observer = SimpleNamespace(tick=lambda _: None)
        with patch.object(observer, "tick", side_effect=[e for e, _, _ in failures] + [None]) as tick, \
                patch.object(release, "rollout_job", side_effect=[self.job()] * len(failures) + [
                    self.job("completed", "success")]), patch.object(release.time, "sleep"), \
                patch.object(release, "snapshot"):
            self.assertEqual(release.follow("fixture/gateway", "123", "fixture-credential", possession=observer), 0)
        self.assertEqual(tick.call_count, len(failures) + 1)
        output = self.output.getvalue()
        self.assertNotIn(private, output)
        self.assertNotIn("fixture-credential", output)
        events = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
        self.assertEqual([e for e in events if e["custody"] == "warning"],
                         [dict(custody="warning", missing="possession gate observation", error=kind, message=message)
                          for _, kind, message in failures])

    def test_follow_boundaries_once_and_in_order(self):
        central = self.job(step_statuses=("completed", "in_progress", "pending"))
        wave = self.job(step_statuses=("completed", "completed", "in_progress"))
        west = self.job(step_statuses=("completed", "completed", "completed"))
        final = self.job("completed", "success", ("completed",) * 3)
        seen, seconds, calls = self.run_follow([{}, central, central, wave, wave, west, west, final])
        self.assertEqual(seen, ["start", "after_us_central1", "after_europe_us_east", "after_us_west"])
        self.assertEqual(seconds, 7 * 30)
        self.assertEqual(calls, 8)
        rows = [json.loads(line) for line in self.output.getvalue().splitlines() if line.startswith("{")]
        self.assertFalse(any(row.get("boundary") == "rollout_finished" for row in rows))

    def test_follow_observes_any_step_after_refresh_start(self):
        job = self.job()
        job["steps"].insert(2, {"name": "later public step", "status": "in_progress"})
        seen, _, _ = self.run_follow([job, self.job("completed", "failure")])
        self.assertEqual(seen, ["start", "after_us_central1"])

    def test_follow_completed_job_first_poll_keeps_boundary_order(self):
        seen, _, calls = self.run_follow([self.job("completed", "success", ("completed",) * 3)])
        self.assertEqual(seen, ["start", "after_us_central1", "after_europe_us_east", "after_us_west"])
        self.assertEqual(calls, 1)

    def test_follow_request_failure_warns_then_continues(self):
        seen, seconds, calls = self.run_follow([OSError("PRIVATE_RESPONSE"), self.job("completed", "success")])
        self.assertEqual(seen, ["start", "after_us_central1"])
        self.assertEqual(seconds, 30)
        self.assertEqual(calls, 2)
        self.assertIn("::warning::", self.output.getvalue())
        self.assertIn("Actions rollout job read", self.output.getvalue())

    def test_follow_skipped_regions_are_not_boundaries(self):
        # After a failed us-central1 the job skips the wave and US West steps;
        # GitHub reports them completed with the conclusion "skipped".
        job = self.job("completed", "failure", ("completed",) * 3)
        for step in job["steps"][1:]:
            step["conclusion"] = "skipped"
        seen, _, calls = self.run_follow([job])
        self.assertEqual(seen, ["start", "after_us_central1"])
        self.assertEqual(calls, 1)

    def test_follow_region_boundary_carries_its_step_conclusion(self):
        job = self.job("completed", "failure", ("completed",) * 3)
        job["steps"][1]["conclusion"] = "success"
        job["steps"][2]["conclusion"] = "failure"
        job["steps"][3]["conclusion"] = "skipped"
        seen, _, _ = self.run_follow([job])
        self.assertEqual(seen, ["start", "after_us_central1", "after_europe_us_east"])
        rows = [json.loads(line) for line in self.output.getvalue().splitlines() if line.startswith("{")]
        wave = [row for row in rows if row.get("custody") == "boundary" and row.get("boundary") == "after_europe_us_east"]
        self.assertEqual([row["step_conclusion"] for row in wave], ["failure"])

    def test_follow_early_finish_stops_without_unseen_waves_or_final_record(self):
        for conclusion in ("failure", "cancelled", "skipped"):
            with self.subTest(conclusion=conclusion):
                seen, _, calls = self.run_follow([dict(name="rollout", status="completed", conclusion=conclusion, steps=[])])
                self.assertEqual(seen, ["start"])
                self.assertEqual(calls, 1)
                self.assertNotIn("rollout_finished", self.output.getvalue())

    def test_follow_compiled_maximum_includes_snapshots_and_sleep(self):
        seen, seconds, calls = self.run_follow([self.job()] * 1000, snapshot_cost=30)
        self.assertEqual(seconds, release.FOLLOW_SECONDS)
        self.assertEqual(seen, ["start"])
        self.assertEqual(calls, (release.FOLLOW_SECONDS - 30) // 30)
        self.assertIn("rollout completion within report deadline", self.output.getvalue())

    def test_late_us_west_recovery_has_final_evidence_after_observer_stops(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text())["jobs"]
        rollout = jobs["rollout"]
        # Use the same enforced late-West path as the rollout budget guard:
        # shared hold budget, primary gate reads, successful wave tail, recovery.
        gate_reads = (60 + 60 + 15 + 5) + (15 + 5 + 30) + 60
        gates = {"Blocking per-instance streaming gate (us-central1)",
                 "Wait for us-central1 synthetic up",
                 "Canary gate — watch us-central1 only (post-stable)",
                 "Verify image discovery on attested origin"}
        primary_recovery = {"Refresh AWS credentials for primary recovery",
                            "Recover us-central1 after any failed rollout step"}
        west_end = 3 * 60 + int(rollout["env"]["TR_CP_HOLD_BUDGET_SECONDS"])
        for step in rollout["steps"]:
            name = step.get("name")
            if name in primary_recovery:
                continue
            if name in gates:
                west_end += int(step["env"]["TR_CP_HOLD_ATTEMPT_SECONDS"]) + gate_reads
            elif name == release.ROLLOUT_STEPS[1]:
                wave_start = west_end
                west_end += int(step["env"]["TR_SECONDARY_WORKER_TIMEOUT"]) + 4 * 60
                wave_end = west_end
            else:
                if name == release.ROLLOUT_STEPS[2]:
                    west_start = west_end
                west_end += step["timeout-minutes"] * 60
            if name == release.ROLLOUT_STEPS[2]:
                break
        cleanup = next(s for s in rollout["steps"] if s.get("name") == release.CLEANUP_STEP)
        finished = west_end + cleanup["timeout-minutes"] * 60
        self.assertEqual(west_end, 349.5 * 60)
        self.assertEqual(finished, 354.5 * 60)
        tick = [0.0]
        def response():
            def status(start, end):
                return "pending" if tick[0] < start else "in_progress" if tick[0] < end else "completed"
            states = ("pending" if tick[0] < wave_start else "completed",
                      status(wave_start, wave_end), status(west_start, west_end))
            job = self.job("in_progress" if tick[0] < finished else "completed", "failure", states)
            job["steps"][0]["status"] = "in_progress" if tick[0] < wave_start else "completed"
            return job
        seen, stopped, _ = self.run_follow([response] * 1000, snapshot_cost=release.REPORT_SECONDS, clock=tick)
        self.assertEqual(stopped, release.FOLLOW_SECONDS)
        self.assertLess(stopped, west_end)
        self.assertEqual(seen, ["start", "after_us_central1", "after_europe_us_east"])
        self.assertNotIn("Actions rollout job read", self.output.getvalue())
        final = jobs["custody-final-report"]
        self.assertEqual(set(final["needs"]), {"rollout", "admit-cloud"})
        step = next(s for s in final["steps"] if s.get("name") == "Report final rollout custody")
        self.assertEqual(step["env"], {"ROLLOUT_RESULT": "${{ needs.rollout.result }}"})
        # Run the final job's actual CLI arguments once rollout has completed.
        tick[0] = finished
        with tempfile.TemporaryDirectory() as directory:
            command = step["run"].split("2>/dev/null", 1)[0]
            command = command.replace('"$ROLLOUT_RESULT"', '"failure"')
            command = command.replace("${{ runner.temp }}/release-evidence", directory)
            argv = shlex.split(command.replace("\\\n", ""))
            with patch.object(release.time, "time", return_value=fixtures.NOW + tick[0]), patch.object(release, "discover", return_value=[VM]), patch.object(release, "load_list", return_value=listing()), patch.object(check, "fetch_sealing_key", return_value=check.FetchResponse(503)), patch.object(release, "snapshot", wraps=release.snapshot) as snapshot:
                self.assertEqual(release.main(argv[argv.index("tools/release_custody.py") + 1:]), 0)
            self.assertEqual(snapshot.call_count, 1)
            files = list(Path(directory).glob("*.json"))
            self.assertEqual(len(files), 1)
            record = json.loads(files[0].read_text())
        self.assertEqual(record["boundary"], "rollout_finished")
        self.assertEqual(record["outcomes"], {"conclusion": "failure"})
        self.assertEqual(record["observed_at"], fixtures.NOW + finished)
        self.assertEqual(record["instances"][0]["observation"]["instance"], VM.name)

    def test_follow_stops_when_completed_rollout_cannot_be_read(self):
        # The release finishes just after the last successful API response.
        # Every subsequent read fails, so completion is no longer observable.
        underlying = self.job()
        def completed_but_unreadable():
            underlying.update(status="completed", conclusion="success")
            return OSError("PRIVATE_RESPONSE")
        seen, seconds, calls = self.run_follow(
            [underlying] + [completed_but_unreadable] * 20)
        self.assertEqual(underlying["status"], "completed")
        self.assertEqual(seen, ["start"])
        self.assertEqual(calls, 1 + release.MAX_FAILED_READS)
        self.assertEqual(seconds, release.MAX_FAILED_READS * release.FOLLOW_POLL_SECONDS)
        self.assertIn("consecutive_failed_reads", self.output.getvalue())

    def test_follow_never_found_stops_within_read_budget(self):
        self.assertEqual(release.MAX_FAILED_READS, 3)
        seen, seconds, calls = self.run_follow([{}] * 20)
        self.assertEqual(calls, release.MAX_FAILED_READS)
        self.assertEqual(seconds, (release.MAX_FAILED_READS - 1) * release.FOLLOW_POLL_SECONDS)
        self.assertEqual(seen, ["start"])

    def test_follow_malformed_reads_use_the_failure_budget(self):
        job = self.job("completed", "success")
        job["steps"] = None
        seen, _, calls = self.run_follow([job] * 20)
        self.assertEqual(calls, release.MAX_FAILED_READS)
        self.assertNotIn("rollout_finished", seen)
        self.assertIn("Actions rollout job fields", self.output.getvalue())

    def test_follow_lost_completion_includes_pending_snapshots_in_bound(self):
        # Completion just after this in-progress read can leave three captures
        # queued before the next read. Count those as well as every read timeout.
        seen, seconds, calls = self.run_follow(
            [self.job(step_statuses=("completed",) * 3)] + [OSError("PRIVATE_RESPONSE")] * 20,
            snapshot_cost=release.REPORT_SECONDS, api_cost=release.API_SECONDS)
        before_completion = release.REPORT_SECONDS + release.API_SECONDS
        self.assertEqual(seconds - before_completion, 225)
        self.assertEqual(calls, 4)
        self.assertEqual(seen, ["start", "after_us_central1", "after_europe_us_east", "after_us_west"])

    def test_follow_good_read_resets_consecutive_budget(self):
        failures = [OSError("PRIVATE_RESPONSE")] * (release.MAX_FAILED_READS - 1)
        seen, _, calls = self.run_follow(failures + [self.job()] + failures + [self.job("completed", "success")])
        self.assertEqual(calls, 2 * release.MAX_FAILED_READS)
        self.assertEqual(seen, ["start", "after_us_central1"])

    def test_central_requires_execution_and_forward_progress(self):
        for central_status, central_conclusion in (("pending", None), ("completed", "skipped")):
            job = self.job("completed", "failure")
            job["steps"][0].update(status=central_status, conclusion=central_conclusion)
            job["steps"].append(dict(name=release.CLEANUP_STEP, status="completed", conclusion="success"))
            seen, _, _ = self.run_follow([job])
            self.assertEqual(seen, ["start"])
        marker_only = self.job(step_statuses=("in_progress", "pending", "pending"))
        seen, _, _ = self.run_follow([marker_only] + [{}] * release.MAX_FAILED_READS)
        self.assertEqual(seen, ["start"])
        job = self.job()
        job["steps"][0]["conclusion"] = "failure"
        job["steps"].append(dict(name=release.CLEANUP_STEP, status="in_progress"))
        seen, _, _ = self.run_follow([job] + [{}] * release.MAX_FAILED_READS)
        self.assertEqual(seen, ["start"])
        job["status"] = "completed"
        seen, _, _ = self.run_follow([job])
        self.assertEqual(seen, ["start", "after_us_central1"])
        rows = [json.loads(line) for line in self.output.getvalue().splitlines() if line.startswith("{")]
        central = [r for r in rows if r.get("boundary") == "after_us_central1"]
        self.assertEqual(central[-1]["step_conclusion"], "failure")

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
        self.assertEqual(tick[0], release.MAX_FAILED_READS * release.API_SECONDS
                         + (release.MAX_FAILED_READS - 1) * release.FOLLOW_POLL_SECONDS)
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
        names = [s.get("name") for s in steps]
        checks = [i for i, s in enumerate(steps) if "before reserving or draining GCP" in s.get("name", "")]
        self.assertEqual(len(checks), 2)
        for name in ("Install custody list verifier before rollout",
                     "Retry custody list verifier before rollout",
                     "Report custody and wait for both custody lists before rollout",
                     "Save public observation evidence"):
            self.assertEqual(names.count(name), 1)
            self.assertLess(max(checks), names.index(name))
            self.assertLess(names.index(name), reservation)
        self.assertEqual(names[-2], "Save public observation evidence")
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
        reports = [next(s for s in jobs[name]["steps"] if "tools/release_custody.py" in s.get("run", ""))
                   for name in ("custody-report", "custody-final-report")]
        for status in (1, 124, 127, 137):
            for blocking in ("false", "true"):
                prefix = f'timeout() {{ return {status}; }}\nINCOMING_DIGEST={B}\nCUSTODY_LIST_BLOCKING={blocking}\n'
                result = subprocess.run(["bash", "-e", "-c", prefix + wait["run"].replace("${{ runner.temp }}", "/tmp")], capture_output=True)
                self.assertEqual(result.returncode, int(blocking == "true"))
                self.assertIn(b"warning", result.stdout)
            for report in reports:
                result = subprocess.run(["bash", "-e", "-c", f'timeout() {{ return {status}; }}\n' + report["run"].replace("${{ runner.temp }}", "/tmp")], capture_output=True)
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
        for key, job in jobs.items():
            # Only the possession tail waits for the observer
            # (tools/test_release_possession.py pins it).
            if key == "possession-final":
                continue
            self.assertNotIn("custody-report", job.get("needs", []))
            self.assertNotIn("needs.custody-report", json.dumps(job))
        self.assertLessEqual(report["timeout-minutes"], 360)
        pauses = [s for s in report["steps"] if s.get("run", "").startswith("sleep ")]
        self.assertTrue(all("timeout-minutes" in s for s in report["steps"] if s not in pauses))
        budget = sum(s.get("timeout-minutes", 0) for s in report["steps"]) * 60
        budget += sum(int(s["run"].split()[1]) for s in pauses)
        self.assertLessEqual(budget, report["timeout-minutes"] * 60)
        step = next(s for s in report["steps"] if s.get("name") == "Follow rollout custody boundaries")
        self.assertLess(release.FOLLOW_SECONDS, step["timeout-minutes"] * 60)
        self.assertEqual(step["env"], {"GH_TOKEN": "${{ github.token }}",
                                     "RELEASE_REPOSITORY": "${{ github.repository }}",
                                     "RELEASE_RUN_ID": "${{ github.run_id }}"})
        self.assertIn('--repository "$RELEASE_REPOSITORY" --run-id "$RELEASE_RUN_ID" --token-stdin', step["run"])
        self.assertIn("printf '%s' \"$GH_TOKEN\" | timeout -s 9 20680s", step["run"])
        self.assertIn("||", step["run"])
        for job in ("admit-cloud", "custody-report", "custody-final-report"):
            installer = next(s for s in jobs[job]["steps"] if s.get("name", "").startswith("Install custody list verifier"))
            self.assertIs(installer["continue-on-error"], True)
            self.assertEqual(installer["timeout-minutes"], 1)
            # Admission's retry follows its switch; reporting retries fail their job.
            retry = [s for s in jobs[job]["steps"] if s.get("if") == "steps.cosign-install.outcome == 'failure'" and "uses" in s]
            self.assertEqual(len(retry), 1)
            if job == "admit-cloud":
                self.assertEqual(retry[0]["continue-on-error"], "${{ env.CUSTODY_LIST_BLOCKING != 'true' }}")
            else:
                self.assertNotIn("continue-on-error", retry[0])
            self.assertEqual(retry[0]["uses"], installer["uses"])
        wave = (ROOT / "tools/roll-secondary-wave.sh").read_text()
        self.assertIn('tools/roll-secondary-region.sh "${args[@]}"', wave)

    def test_final_report_dependencies_permissions_and_budget(self):
        jobs = self.workflow["jobs"]
        final = jobs["custody-final-report"]
        self.assertEqual(set(final["needs"]), {"rollout", "admit-cloud"})
        condition = "${{ always() && github.repository == 'Lore-Hex/quill-cloud-proxy' && needs.admit-cloud.result == 'success' }}"
        self.assertEqual(final["if"], condition)
        self.assertEqual(final["if"], jobs["finalize-cloud"]["if"])
        self.assertIs(final["continue-on-error"], True)
        for job in jobs.values():
            self.assertNotIn("custody-final-report", job.get("needs", []))
            self.assertNotIn("needs.custody-final-report", json.dumps(job))
        self.assertEqual(final["permissions"], {"contents": "read", "id-token": "write"})
        self.assertNotIn("secrets.", json.dumps(final))
        self.assertNotIn("CUSTODY_LIST_BLOCKING", json.dumps(final))
        self.assertNotIn("cloud-rollout.py", json.dumps(final))
        self.assertNotIn("env", final)
        self.assertIs(final["steps"][0]["with"]["persist-credentials"], False)
        self.assertEqual([s["env"] for s in final["steps"] if "env" in s], [
            {"ROLLOUT_RESULT": "${{ needs.rollout.result }}"}])
        pauses = [s for s in final["steps"] if s.get("run", "").startswith("sleep ")]
        self.assertEqual(len(pauses), 1)
        self.assertTrue(all("timeout-minutes" in s for s in final["steps"] if s not in pauses))
        budget = sum(s.get("timeout-minutes", 0) * 60 for s in final["steps"])
        budget += sum(int(s["run"].split()[1]) for s in pauses)
        self.assertLessEqual(budget + 30, final["timeout-minutes"] * 60)
        self.assertLessEqual(final["timeout-minutes"], 8)
        report = next(s for s in final["steps"] if s.get("name") == "Report final rollout custody")
        self.assertIn('--rollout-result "$ROLLOUT_RESULT"', report["run"])
        self.assertIn("tools/release_custody.py final-report", report["run"])
        outer = int(re.search(r"timeout -s 9 (\d+)s", report["run"])[1])
        self.assertLess(release.REPORT_SECONDS, outer)
        self.assertLess(outer, report["timeout-minutes"] * 60)
        self.assertEqual(final["steps"][-1]["with"]["name"], "release-evidence-final-${{ github.run_attempt }}")

    def test_observer_budget_matches_compiled_limit_and_uploads(self):
        report = self.workflow["jobs"]["custody-report"]
        follow = next(s for s in report["steps"] if "tools/release_custody.py follow" in s.get("run", ""))
        setup = report["steps"][:report["steps"].index(follow)]
        setup_seconds = sum(s.get("timeout-minutes", 0) * 60 for s in setup)
        setup_seconds += sum(int(s["run"].split()[1]) for s in setup if s.get("run", "").startswith("sleep "))
        self.assertEqual(release.OBSERVER_SETUP_SECONDS, setup_seconds)
        self.assertEqual(release.OBSERVER_JOB_SECONDS, report["timeout-minutes"] * 60)
        upload_seconds = report["steps"][-1]["timeout-minutes"] * 60
        self.assertEqual(release.OBSERVER_UPLOAD_SECONDS, upload_seconds)
        self.assertEqual(release.FOLLOW_SECONDS, report["timeout-minutes"] * 60 - setup_seconds
                         - release.OBSERVER_RUNTIME_SECONDS - upload_seconds - 60)
        outer = int(re.findall(r"timeout -s 9 (\d+)s", follow["run"])[-1])
        self.assertLessEqual(release.OBSERVER_RUNTIME_SECONDS + outer, follow["timeout-minutes"] * 60)
        self.assertLess(release.FOLLOW_SECONDS, outer)
        self.assertLess(outer, follow["timeout-minutes"] * 60)
        for name in ("admit-cloud", "custody-report", "custody-final-report"):
            job = self.workflow["jobs"][name]
            uploads = [s for s in job["steps"] if s.get("name") == "Save public observation evidence"]
            self.assertEqual(len(uploads), 1)
            upload = uploads[0]
            self.assertEqual(upload["if"], "always()")
            self.assertIs(upload["continue-on-error"], True)
            self.assertEqual(upload["with"]["path"], "${{ runner.temp }}/release-evidence/*.json")
            self.assertRegex(upload["uses"], r"^actions/upload-artifact@[0-9a-f]{40}$")
            observe = next(s for s in job["steps"] if "tools/release_custody.py" in s.get("run", ""))
            self.assertIn('--evidence-dir "${{ runner.temp }}/release-evidence"', observe["run"])

    def test_double_install_failure_obeys_both_switch_values(self):
        steps = self.workflow["jobs"]["admit-cloud"]["steps"]
        retries = [s for s in steps if "uses" in s and s.get("if") == "steps.cosign-install.outcome == 'failure'"]
        expression = retries[0]["continue-on-error"]
        self.assertEqual(expression, "${{ env.CUSTODY_LIST_BLOCKING != 'true' }}")
        self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        for value in ("false", "true"):
            # Actions applies this exact comparison to the failed retry.
            contained = value != "true"
            self.assertEqual(contained, value == "false")
            with patch.object(release, "snapshot", return_value=({A}, [])), patch.object(release, "load_list", side_effect=FileNotFoundError):
                ready = release.wait_for_list(B, .01)
            with patch.object(release, "wait_for_list", return_value=ready):
                self.assertEqual(release.main(["wait", "--incoming", B, "--blocking", value]), int(not contained))

    def test_follow_step_names_exist_in_order(self):
        names = [s.get("name") for s in self.workflow["jobs"]["rollout"]["steps"]]
        indices = [names.index(name) for name in release.ROLLOUT_STEPS]
        self.assertEqual(indices, sorted(indices))
        for name in (*release.ROLLOUT_STEPS, release.CENTRAL_STEP, release.CLEANUP_STEP):
            self.assertEqual(names.count(name), 1)
        self.assertLess(names.index(release.CENTRAL_STEP), indices[0])
        cleanup = next(s for s in self.workflow["jobs"]["rollout"]["steps"] if s.get("name") == release.CLEANUP_STEP)
        self.assertEqual(cleanup["if"], "always()")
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
