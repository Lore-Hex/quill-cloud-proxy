from __future__ import annotations

import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "recover-gcp-region.sh"


class RecoverGCPRegionTests(unittest.TestCase):
    def run_recovery(
        self,
        *,
        fail_verify: bool = False,
        fail_backup_sync: bool = False,
        final_drain_state: str = "active",
        final_drain_origin: str | None = None,
        environment: dict[str, str | None] | None = None,
        handovers: list[str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], str]:
        """`environment` is put over the test's own (None removes a name).
        `handovers`, if given, gets one line per pass and per copy: the
        QUILL_MEMBERSHIP_FILE it ran with, and whether its folder existed."""
        if final_drain_origin is None:
            final_drain_origin = (
                "operator" if final_drain_state == "drained" else "none"
            )
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            bin_dir = temp / "bin"
            bin_dir.mkdir()
            command_log = temp / "commands.log"

            commands = {
                "gcloud": r"""
                    #!/bin/bash
                    echo "gcloud $*" >> "${COMMAND_LOG}"
                    if [[ "$*" == *"instance-groups managed describe"* ]]; then
                      echo "new-template"
                    elif [[ "$*" == *"instance-templates describe"* ]]; then
                      printf '%s\n' '{"properties":{"metadata":{"items":[{"key":"tee-image-reference","value":"registry.example/enclave:old"}]}}}'
                    elif [[ "$*" == *"artifacts docker images describe"* ]]; then
                      echo "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    fi
                """,
                "uv": r"""
                    #!/bin/bash
                    echo "uv $*" >> "${COMMAND_LOG}"
                    if [[ "$*" == *" --apply"* ]]; then
                      echo "pass ${QUILL_MEMBERSHIP_FILE:-<unset>} $([ -d "$(dirname "${QUILL_MEMBERSHIP_FILE:-/nonexistent/x}")" ] && echo present)" >> "${COMMAND_LOG}.handovers"
                    fi
                """,
                "python3": r"""
                    #!/bin/bash
                    echo "python3 $*" >> "${COMMAND_LOG}"
                    if [[ "$*" == *"sync-route53-api-aliases.py"* ]]; then
                      echo "copy ${QUILL_MEMBERSHIP_FILE:-<unset>} $([ -d "$(dirname "${QUILL_MEMBERSHIP_FILE:-/nonexistent/x}")" ] && echo present)" >> "${COMMAND_LOG}.handovers"
                    fi
                    if [[ "${FAIL_BACKUP_SYNC:-0}" == "1" && "$*" == *"sync-route53-api-aliases.py"* ]]; then
                      echo "ExpiredToken: the security token included in the request is expired" >&2
                      exit 1
                    fi
                """,
                "bash": r"""
                    #!/bin/bash
                    echo "bash $*" >> "${COMMAND_LOG}"
                    if [[ "${FAIL_VERIFY:-0}" == "1" && "$*" == *"verify-region-before-dns.sh"* ]]; then
                      exit 1
                    fi
                """,
                # The wave's lock: each hold is a line of the log.
                "flock": r"""
                    #!/bin/bash
                    echo "flock $*" >> "${COMMAND_LOG}"
                """,
            }
            for name, body in commands.items():
                path = bin_dir / name
                path.write_text(textwrap.dedent(body).lstrip(), encoding="utf-8")
                path.chmod(0o755)

            env = os.environ.copy()
            env.update(
                {
                    "COMMAND_LOG": str(command_log),
                    "FAIL_VERIFY": "1" if fail_verify else "0",
                    "FAIL_BACKUP_SYNC": "1" if fail_backup_sync else "0",
                    "GITHUB_RUN_ID": "33807667585",
                    "PATH": f"{bin_dir}:/usr/bin:/bin",
                    # A workflow job's own, unless a test says otherwise.
                    "RUNNER_TEMP": str(temp),
                    "QUILL_MEMBERSHIP_FILE": "",
                    "TR_SECONDARY_WAVE_DIR": "",
                }
            )
            for name, value in (environment or {}).items():
                if value is None:
                    env.pop(name, None)
                else:
                    env[name] = value
            try:
                completed = subprocess.run(
                    [
                        "/bin/bash",
                        str(SCRIPT),
                        "europe-west4",
                        "quill-enclave-mig-eu",
                        "quill-enclave-mig-eu-",
                        "api.trustedrouter.com,api-europe-west4.quillrouter.com",
                        "old-template",
                        final_drain_state,
                        final_drain_origin,
                    ],
                    cwd=ROOT,
                    env=env,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
            except subprocess.TimeoutExpired as exc:
                commands_run = command_log.read_text(encoding="utf-8")
                self.fail(
                    f"recovery script timed out after commands:\n{commands_run}\n"
                    f"stdout={exc.stdout!r}\nstderr={exc.stderr!r}"
                )
            commands = (
                command_log.read_text(encoding="utf-8")
                if command_log.exists()
                else ""
            )
            record = Path(f"{command_log}.handovers")
            if handovers is not None and record.exists():
                handovers.extend(record.read_text(encoding="utf-8").splitlines())
            return completed, commands

    def test_verified_rollback_is_reenabled(self) -> None:
        completed, commands = self.run_recovery()

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("--set-drain-region europe-west4", commands)
        self.assertIn("wait-canonical-drained.sh europe-west4", commands)
        self.assertIn("--template=old-template", commands)
        self.assertIn(
            "verify-region-before-dns.sh europe-west4 quill-enclave-mig-eu- "
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            commands,
        )
        self.assertIn("--clear-drain-region europe-west4", commands)
        self.assertLess(
            commands.index("wait-canonical-drained.sh europe-west4"),
            commands.index("--template=old-template"),
        )
        self.assertLess(
            commands.index("verify-region-before-dns.sh"),
            commands.index("--clear-drain-region europe-west4"),
        )

    def test_expired_aws_session_does_not_fail_a_verified_recovery(self) -> None:
        # A wave's recovery can outlive the AWS session refreshed before it.
        completed, commands = self.run_recovery(fail_backup_sync=True)

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("--clear-drain-region europe-west4", commands)
        self.assertEqual(commands.count("sync-route53-api-aliases.py --apply"), 2)
        self.assertIn("backup names keep excluding europe-west4", completed.stderr)
        # The GCP drain state is restored before the last backup sync.
        self.assertLess(commands.index("--clear-drain-region europe-west4"),
                        commands.rindex("sync-route53-api-aliases.py --apply"))

    def test_every_pass_hands_its_copy_a_file_new_for_it(self) -> None:
        # Run by hand (no RUNNER_TEMP, no QUILL_MEMBERSHIP_FILE) or in a
        # workflow job: each pass that a copy follows hands over in a file
        # in a folder made for that pass, which the copy right after it
        # reads, and which is removed after the copy, whether the recovery
        # succeeded or not. A file an earlier pass left can then never stand
        # for a later pass that failed.
        for environment in ({"RUNNER_TEMP": None, "QUILL_MEMBERSHIP_FILE": None}, {}):
            for verify_fails in (False, True):
                with self.subTest(by_hand=bool(environment), verify_fails=verify_fails):
                    handovers: list[str] = []
                    completed, _ = self.run_recovery(
                        fail_verify=verify_fails, handovers=handovers, environment=environment)
                    self.assertEqual(completed.returncode != 0, verify_fails, completed.stderr)
                    copies = [index for index, line in enumerate(handovers) if line.startswith("copy ")]
                    self.assertTrue(copies, handovers)
                    paths = []
                    for index in copies:
                        path = handovers[index].split()[1]
                        self.assertEqual(handovers[index], f"copy {path} present")
                        self.assertEqual(handovers[index - 1], f"pass {path} present")
                        self.assertTrue(path.endswith("/handover.json"), path)
                        self.assertFalse(Path(path).parent.exists(), path)
                        paths.append(path)
                    self.assertEqual(len(set(paths)), len(paths), handovers)
                    # A pass no copy follows is handed no file, and hands
                    # nothing over.
                    for index, line in enumerate(handovers):
                        if line.startswith("pass ") and index + 1 not in copies:
                            self.assertTrue(line.startswith("pass <unset>"), handovers)

    def test_in_a_wave_a_pass_and_the_copy_after_it_hold_the_lock_together(self) -> None:
        # A peer's pass between this pass and its copy would change the
        # records the copy reads: each pass hands over in a file of its own,
        # and the copy takes only what both its pass published and the
        # record still holds, but the two still hold the lock together.
        with tempfile.TemporaryDirectory() as wave:
            for verify_fails in (False, True):
                with self.subTest(verify_fails=verify_fails):
                    completed, commands = self.run_recovery(
                        fail_verify=verify_fails, environment={"TR_SECONDARY_WAVE_DIR": wave})
                    self.assertEqual(completed.returncode != 0, verify_fails, completed.stderr)
                    lines = commands.splitlines()
                    copies = [i for i, line in enumerate(lines) if "sync-route53-api-aliases.py" in line]
                    self.assertTrue(copies, commands)
                    for index in copies:
                        # Back to the pass before it: no other hold in between.
                        start = max(i for i in range(index) if lines[i].startswith("uv ")
                                    and " --apply" in lines[i] and "--set-drain-region" not in lines[i])
                        self.assertFalse([line for line in lines[start:index] if line.startswith("flock")],
                                         lines[start:index + 1])
                        self.assertTrue(lines[start - 1].startswith("flock"), lines[start - 1:index + 1])

    def test_failed_verification_preserves_drain(self) -> None:
        completed, commands = self.run_recovery(fail_verify=True)

        self.assertNotEqual(completed.returncode, 0)
        self.assertNotIn("--clear-drain-region europe-west4", commands)
        self.assertGreaterEqual(commands.count("--set-drain-region europe-west4"), 2)
        self.assertIn(
            "recovery failed; preserving the canonical rollout drain", completed.stderr
        )

    def test_preexisting_drain_is_preserved_after_verified_recovery(self) -> None:
        completed, commands = self.run_recovery(final_drain_state="drained")

        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertNotIn("--clear-drain-region europe-west4", commands)
        self.assertEqual(commands.count("--set-drain-region europe-west4"), 2)
        self.assertGreater(
            commands.rindex("--set-drain-region europe-west4"),
            commands.index("verify-region-before-dns.sh"),
        )
        self.assertIn("drain state restored to drained", completed.stdout)

    def test_empty_drain_state_fails_before_any_mutation(self) -> None:
        completed, commands = self.run_recovery(final_drain_state="")

        self.assertEqual(completed.returncode, 2, completed.stderr)
        self.assertEqual(commands, "")
        self.assertIn("invalid pre-rollout drain state/origin", completed.stderr)

    def test_missing_previous_template_never_mutates_dns_or_mig(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            bin_dir = temp / "bin"
            bin_dir.mkdir()
            command_log = temp / "commands.log"
            for name in ("gcloud", "uv", "python3", "bash"):
                path = bin_dir / name
                path.write_text(
                    '#!/bin/bash\necho "$0 $*" >> "${COMMAND_LOG}"\n',
                    encoding="utf-8",
                )
                path.chmod(0o755)

            env = os.environ.copy()
            env.update(
                {
                    "COMMAND_LOG": str(command_log),
                    "GITHUB_RUN_ID": "33807667585",
                    "PATH": f"{bin_dir}:/usr/bin:/bin",
                }
            )
            completed = subprocess.run(
                [
                    "/bin/bash",
                    str(SCRIPT),
                    "europe-west4",
                    "quill-enclave-mig-eu",
                    "quill-enclave-mig-eu-",
                    "api.trustedrouter.com",
                    "",
                ],
                cwd=ROOT,
                env=env,
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )

            self.assertNotEqual(completed.returncode, 0)
            self.assertIn("refusing to mutate DNS or the MIG", completed.stderr)
            self.assertFalse(command_log.exists())


if __name__ == "__main__":
    unittest.main()
