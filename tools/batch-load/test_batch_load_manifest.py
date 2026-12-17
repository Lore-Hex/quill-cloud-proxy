"""The manifest's strict schema, its cross-checks and the seeded schedule."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import loopback_fakes as fakes  # noqa: E402
from batchload import fixtures  # noqa: E402
from batchload.manifest import GATEWAY_BODY_LIMIT, Manifest, ManifestError  # noqa: E402

URLS = {"gateway": "https://gateway.example.test", "control": "https://control.example.test/internal/load",
        "storage": "https://storage.example.test"}


def document() -> dict:
    return fakes.manifest_document("/var/trload/unit", 1_800_000_000, {"provider": 8443, "admin": 8444}, URLS)


def load(value) -> Manifest:
    return Manifest(json.dumps(value).encode())


class SchemaTests(unittest.TestCase):
    def refused(self, value, fragment: str):
        with self.assertRaises(ManifestError) as caught:
            load(value)
        self.assertIn(fragment, str(caught.exception))

    def test_the_fixture_manifest_is_valid_and_hashed_as_bytes(self):
        raw = json.dumps(document()).encode()
        manifest = Manifest(raw)
        self.assertEqual(len(manifest.sha256), 64)
        self.assertEqual(manifest.sha256, Manifest(raw).sha256)
        self.assertNotEqual(manifest.sha256, Manifest(raw + b"\n").sha256)

    def test_unknown_fields_are_refused_at_every_depth(self):
        for path in ((), ("run",), ("limits",), ("stub", "provider_listen"), ("schedule", "profiles", "steady"),
                     ("phases", 0), ("jobs", "pool")):
            value = document()
            target = value
            for step in path:
                target = target[step]
            target["surplus"] = 1
            self.refused(value, "unknown field 'surplus'")

    def test_whether_the_run_qualifies_is_stated(self):
        value = document()
        del value["run"]["qualifying"]
        self.refused(value, "missing field 'qualifying'")

    def test_every_limit_is_required(self):
        for name in document()["limits"]:
            value = document()
            del value["limits"][name]
            self.refused(value, f"missing field {name!r}")
        for name in document()["stop"]["thresholds"]:
            value = document()
            del value["stop"]["thresholds"][name]
            self.refused(value, f"missing field {name!r}")

    def test_wrong_types_are_refused(self):
        cases = [
            (("limits", "max_accepted_items"), "64"),
            (("limits", "max_accepted_items"), True),
            (("limits", "max_accepted_items"), 64.0),
            (("limits", "max_accepted_items"), None),
            (("run", "seed"), -1),
            (("run", "qualifying"), 0),
            (("run", "qualifying"), "false"),
            (("run", "qualifying"), None),
            (("run", "name"), 7),
            (("run", "work_deadline"), 1_800_000_000),
            (("run", "work_deadline"), "2026-13-40T00:00:00Z"),
            (("target", "key_file"), "relative/key"),
            (("target", "key_file"), "/var/../key"),
            (("phases",), {}),
            (("stub", "allowed_clients"), ["10.0.0.1/8"]),
            (("stub", "models"), []),
            (("jobs", "pool", "min_privacy"), "confidential"),
            (("jobs", "pool_model"), "anything"),
            (("schedule", "profiles", "steady", "first_byte_ms"), [9, 1]),
            (("schedule", "profiles", "steady", "first_byte_ms"), [1]),
        ]
        for path, wrong in cases:
            value = document()
            target = value
            for step in path[:-1]:
                target = target[step]
            target[path[-1]] = wrong
            with self.subTest(path=path, value=wrong):
                with self.assertRaises(ManifestError):
                    load(value)

    def test_duplicate_keys_non_finite_numbers_and_other_schemas_are_refused(self):
        raw = json.dumps(document())
        with self.assertRaises(ManifestError):
            Manifest(raw.replace('"seed":', '"seed": 1, "seed":', 1).encode())
        with self.assertRaises(ManifestError):
            Manifest(raw.replace(f'"seed": {fakes.SEED}', '"seed": NaN', 1).encode())
        value = document()
        value["schema"] = "tr-batch-load/manifest/v2"
        self.refused(value, "schema")

    def test_no_url_names_a_plain_http_host_beyond_loopback_or_carries_credentials(self):
        for url in ("http://gateway.example.test", "http://10.0.0.1", "https://user:pw@gateway.example.test",
                    "https://gateway.example.test/path", "https://gateway.example.test?x=1", "ftp://host"):
            value = document()
            value["target"]["url"] = url
            with self.subTest(url=url):
                with self.assertRaises(ManifestError):
                    load(value)
        value = document()
        value["target"]["url"] = "http://127.0.0.1:8080"
        load(value)

    def test_a_listener_off_loopback_needs_tls(self):
        value = document()
        value["stub"]["provider_listen"]["host"] = "0.0.0.0"
        self.refused(value, "provider_listen.tls")
        value["stub"]["provider_listen"]["tls"] = {"cert_file": "/etc/stub/cert.pem", "key_file": "/etc/stub/key.pem"}
        load(value)

    def test_the_capacity_plateau_schedules_no_errors_and_other_phases_may(self):
        value = document()
        value["schedule"]["profiles"]["errors"] = fakes.profile(errors_bps={"429": 0, "500": 0, "502": 0,
                                                                            "503": 100, "504": 0})
        value["phases"].append({**value["phases"][0], "name": "errors", "capacity": False, "profile": "errors"})
        value["limits"]["max_accepted_items"] = 64
        manifest = load(value)
        self.assertEqual(manifest.phase_minutes(), [
            {"name": "plateau", "capacity": True, "first_minute": 0, "minutes": 2, "profile": "steady"},
            {"name": "errors", "capacity": False, "first_minute": 2, "minutes": 2, "profile": "errors"}])
        value["phases"][1]["capacity"] = True
        self.refused(value, "must schedule no errors or endings")
        value = document()
        value["schedule"]["profiles"]["steady"]["end_mid_body_bps"] = 1
        self.refused(value, "must schedule no errors or endings")
        value = document()
        value["phases"][0]["capacity"] = 1
        self.refused(value, "expected true or false")

    def test_mixes_must_sum_to_one_and_give_whole_creates_per_minute(self):
        value = document()
        value["phases"][0]["mix_bps"] = {"managed": 5000, "pool": 4999}
        self.refused(value, "sum to 10000")
        value = document()
        value["phases"][0]["items_per_minute"] = 9
        self.refused(value, "not a whole number")

    def test_deadlines_must_be_in_order(self):
        value = document()
        value["run"]["work_deadline"] = value["run"]["submit_deadline"]
        self.refused(value, "start_not_before < start_not_after")
        work = 1_800_000_000 + 6 * fakes.WEEK
        for expires in (1_800_000_000 + 5 * fakes.WEEK, work - 1):  # both after the submit deadline
            value = document()
            value["stub"]["expires_at"] = fakes.utc(expires)
            self.refused(value, "stub.expires_at")
        value["stub"]["expires_at"] = fakes.utc(work)
        load(value)

    def test_a_schedule_that_starts_last_must_end_by_the_submit_deadline(self):
        start = 1_800_000_000 + 2 * fakes.WEEK
        value = document()
        value["run"]["submit_deadline"] = fakes.utc(start + 120)  # the schedule's two minutes
        load(value)
        value["run"]["submit_deadline"] = fakes.utc(start + 119)
        self.refused(value, "before the end of a schedule that starts at start_not_after")

    def test_limits_must_cover_the_schedule_and_reserve_cleanup_within_the_ceiling(self):
        value = document()
        value["limits"]["max_accepted_items"] = 15
        self.refused(value, "smaller than the scheduled items")
        value = document()
        value["limits"]["cleanup_reserve_microdollars"] = 361
        self.refused(value, "cleanup reserve")
        value = document()
        value["limits"]["max_elapsed_seconds"] = 119
        self.refused(value, "shorter than the schedule")
        value = document()
        value["polling"]["max_inflight_polls"] = value["limits"]["max_inflight_calls"]
        self.refused(value, "max_inflight_calls")

    def test_create_bodies_must_fit_the_gateway(self):
        value = document()
        value["phases"][0].update(items_per_minute=100_000, job_items={"managed": 50_000, "pool": 50_000},
                                  text_bytes=200)
        value["limits"].update(max_accepted_items=1 << 30, max_cost_microdollars=1 << 49,
                               cost_per_item_microdollars=0)
        self.refused(value, f"exceeds the {GATEWAY_BODY_LIMIT}-byte limit")
        value = document()
        value["jobs"]["max_create_body_bytes"] = 1024
        value["phases"][0]["text_bytes"] = 600
        self.refused(value, "exceeds the 1024-byte limit")
        value = document()
        value["phases"][0]["text_bytes"] = 64
        self.refused(value, "shorter than the item marker")


class ScheduleTests(unittest.TestCase):
    def test_the_schedule_is_fixed_by_the_seed_and_paced_within_each_minute(self):
        first, again = load(document()), load(document())
        self.assertEqual(first.slots, again.slots)
        self.assertEqual([slot.job for slot in first.slots], [f"s{n}" for n in range(1, 9)])
        for minute in (0, 1):
            for kind in ("managed", "pool"):
                slots = [slot for slot in first.slots if slot.minute == minute and slot.kind == kind]
                self.assertEqual(len(slots), 2)  # 8 items a minute * 1/2 / 2 items a job
                self.assertTrue(all(minute * 60 <= slot.offset < (minute + 1) * 60 for slot in slots))
                self.assertAlmostEqual(slots[1].offset - slots[0].offset, 30.0)
        offsets = [slot.offset for slot in first.slots]
        self.assertEqual(offsets, sorted(offsets))
        changed = document()
        changed["run"]["seed"] = fakes.SEED + 1
        other = load(changed)
        self.assertEqual([(s.kind, s.minute, s.items) for s in other.slots].count(("managed", 0, 2)), 2)
        self.assertNotEqual([slot.offset for slot in other.slots], offsets)

    def test_phases_follow_each_other_and_a_zero_share_schedules_nothing(self):
        value = document()
        value["phases"].append({**value["phases"][0], "name": "pool-only", "minutes": 1,
                                "mix_bps": {"managed": 0, "pool": 10000}, "items_per_minute": 4})
        manifest = load(value)
        late = [slot for slot in manifest.slots if slot.phase == "pool-only"]
        self.assertEqual([slot.kind for slot in late], ["pool", "pool"])
        self.assertTrue(all(slot.minute == 2 and 120 <= slot.offset < 180 for slot in late))

    def test_bodies_carry_the_markers_and_the_pool_block_before_the_requests(self):
        manifest = load(document())
        body = manifest.body("plateau", "pool", "s2", 2)
        self.assertLess(body.index(b'"pool"'), body.index(b'"requests"'))
        decoded = json.loads(body)
        self.assertEqual(decoded["model"], "efficient")
        self.assertEqual([r["custom_id"] for r in decoded["requests"]], ["trload-s2-0", "trload-s2-1"])
        text = decoded["requests"][1]["body"]["messages"][0]["content"]
        self.assertEqual(len(text), 96)
        self.assertEqual(fixtures.parse_text(text), fixtures.Marker("rehearsal-unit", "plateau", "pool", "s2", 1))
        self.assertEqual(json.loads(manifest.body("plateau", "managed", "s1", 2))["model"], "trustedrouter/stand-in")

    def test_the_manifest_file_is_read_with_a_size_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "manifest.json")
            with open(path, "wb") as target:
                target.write(b" " * (1 << 20) + json.dumps(document()).encode())
            with self.assertRaises(ManifestError):
                Manifest.load(path)


class CommandLineTests(unittest.TestCase):
    """The command line takes its target and credentials from the manifest
    only."""

    def run_command(self, *arguments):
        return subprocess.run([sys.executable, os.path.join(HERE, "batch_load.py"), *arguments],
                              capture_output=True, text=True, timeout=fakes.GUARD)

    def test_check_prints_the_hash_and_totals_without_any_network(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "manifest.json")
            raw = json.dumps(document()).encode()
            with open(path, "wb") as target:
                target.write(raw)
            result = self.run_command("--manifest", path, "check")
            self.assertEqual(result.returncode, 0, result.stderr)
            printed = json.loads(result.stdout)
            self.assertEqual(printed["manifest_sha256"], Manifest(raw).sha256)
            self.assertEqual(printed["scheduled"], {"managed": {"jobs": 4, "items": 8},
                                                    "pool": {"jobs": 4, "items": 8}})
            value = document()
            value["limits"]["surplus"] = 1
            with open(path, "w") as target:
                json.dump(value, target)
            result = self.run_command("--manifest", path, "check")
            self.assertEqual(result.returncode, 2)
            self.assertIn("refused: manifest.limits: unknown field 'surplus'", result.stderr)
            with open(path, "wb") as target:
                target.write(raw)
            result = self.run_command("--manifest", path, "case", "--case", "stop", "--kind", "managed",
                                      "--arm", "hold-stop")
            self.assertEqual(result.returncode, 2)
            self.assertIn("--arm needs --pass-first, --max-hold and --max-held", result.stderr)

    def test_no_option_names_a_target_or_a_credential(self):
        commands = ["check", "stub", "submit", "drain", "resolve", "controller", "report", "cleanup", "case",
                    "fetch", "admin", "helper"]
        for arguments in [["--help"]] + [["--manifest", "m", command, "--help"] for command in commands]:
            result = self.run_command(*arguments)
            self.assertEqual(result.returncode, 0, arguments)
            options = {word for word in result.stdout.replace(",", " ").split() if word.startswith("--")}
            for option in options:
                for fragment in ("key", "token", "secret", "credential", "url", "target", "host", "password"):
                    self.assertNotIn(fragment, option, arguments)


if __name__ == "__main__":
    unittest.main()
