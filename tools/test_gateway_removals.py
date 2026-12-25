#!/usr/bin/env python3
"""A gateway goes with a release, or by name after a proof that its keys stay.

Only the gateways hold the keys that open sealed batches. These tests hold
tools/removal_check.py to its rule and the workflow that removes gateways to
calling the tool that asks for it. A text scan holds the calls that remove or
replace gateways to the places that may have one (SourceTests says what it finds).
"""

from __future__ import annotations

import re
import subprocess
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

import yaml

import removal_check as tool

ROOT = Path(__file__).resolve().parents[1]
gate, release = tool.gate, tool.gate.release
ONE, TWO = "1" * 32, "2" * 32
NOW = 1_800_000_000


def member(name, zone, number, **changes):
    region = zone.rsplit("-", 1)[0]
    vm = release.Instance(name, f"192.0.2.{number}", str(number), zone)
    return gate.Member(vm, region, changes.pop("template", f"template-{region}"), **changes)


def fleet_of(members, empty):
    regions = {m.region for m in members}
    return gate.Fleet({m.key: m for m in members}, {r: f"template-{r}" for r in regions},
                      {r: True for r in regions}, {"us-central1": empty} if empty else {})


def answer(*epochs, draining=0, until=NOW + 1):
    return {"draining": draining, "epochs": list(epochs), "open_not_after": dict.fromkeys(epochs, until)}


class ProofTests(unittest.TestCase):
    """Two gateways that are to go, a1 and a2; two elsewhere in the region, one abroad."""

    def setUp(self):
        self.members = {
            "a1": member("a1", "us-central1-a", 1), "a2": member("a2", "us-central1-a", 2),
            "b": member("b", "us-central1-b", 3), "c": member("c", "us-central1-c", 4),
            "e": member("e", "us-east4-a", 5),
        }
        self.answers = {name: answer(ONE) for name in self.members}
        self.names, self.empty = ["a1", "a2"], []

    def prove(self, *looks, silent=False, inventory_takes=0):
        """What comes of these looks: when the last one began, or why nothing may be deleted.

        A look is what each gateway answers, None for one without a custody list, "unread"
        for one without an inventory, or an exception that breaks off the answers. A
        function changes the fleet before the look that follows. The clock starts at 1000.
        """
        self.asked, self.log, clock = [], [], [1000.0]
        rest = list(looks)

        def inventory(*, strict):
            while callable(rest[0] if rest else None):
                rest.pop(0)()
            self.assertIs(strict, False)  # a group that cannot be read costs its holders and no more
            clock[0] += inventory_takes
            if rest and rest[0] == "unread":
                raise RuntimeError(rest.pop(0))
            return fleet_of(self.members.values(), self.empty)

        class Reader:
            def collect(reader, members, nonce, seconds, *, custody, include_boot_id):
                self.asked.append((sorted(m.vm.name for m in members.values()), nonce, custody, include_boot_id))
                if not rest:
                    raise SystemExit("one look too many")
                look = rest.pop(0)
                if isinstance(look, Exception):
                    raise look
                if look is None:
                    return {}, None
                return {key: look.get(m.vm.name) for key, m in members.items()}, "list"

        def sleep(seconds):
            clock[0] += seconds

        with (mock.patch.object(gate, "inventory", inventory), mock.patch.object(gate, "ProofReader", Reader),
              mock.patch.object(tool.time, "sleep", sleep), mock.patch.object(tool.time, "time", lambda: NOW),
              mock.patch.object(tool.time, "monotonic", lambda: clock[0])):
            try:
                looked, about = tool.prove(self.names, silent=silent, log=self.log.append)
            except tool.NotProven as problem:
                return str(problem)
        self.assertEqual(about, {(m.vm.zone, m.vm.name, m.vm.instance_id) for m in self.members.values()
                                 if m.vm.name in self.names})
        return looked

    def without(self, *names, **changes):
        return {name: changes.get(name, value) for name, value in self.answers.items() if name not in names}

    @staticmethod
    def few(epoch, held):
        return f"epoch {epoch}: {held} of the gateways that stay hold its key, 2 are needed until 2027-01-15T08:00:01Z"

    @staticmethod
    def silence(name, looks=None):
        if looks is not None:
            return f"{name} gave no signed answer in {looks} looks in which 2 gateways that stay did, 5 are needed"
        return (f"{name} is to go and gives no signed answer, so which keys it holds cannot be told; "
                "only the input `silent` lets it go")

    def test_two_that_stay_are_enough(self):
        self.assertEqual(self.prove(self.answers), 1000)
        for name in "bce":  # which two does not matter
            with self.subTest(silent=name):
                self.assertEqual(self.prove(self.without(name)), 1000)
        self.assertEqual(self.prove(self.without(e=answer(ONE, TWO), b=answer(ONE, TWO), a1=answer(ONE, TWO))), 1000)
        # They can be others for each key: b and c hold the one, b and e the other.
        self.assertEqual(self.prove(self.without(a1=answer(ONE, TWO), b=answer(ONE, TWO), e=answer(TWO))), 1000)

    def test_a_key_that_any_gateway_has_proven_needs_two_that_stay(self):
        for names, held in (("a1",), 0), (("a1", "a2"), 0), (("a1", "b"), 1), (("b",), 1):
            with self.subTest(names=names):
                look = self.without(**dict.fromkeys(names, answer(ONE, TWO)))
                self.assertEqual(self.prove(*[look] * 5), self.few(TWO, held))
                self.assertEqual(self.log, [self.few(TWO, held)] * 5)

    def test_a_gateway_that_is_being_replaced_or_drained_is_no_holder(self):
        both = self.without(a1=answer(ONE, TWO), b=answer(ONE, TWO), c=answer(ONE, TWO))
        self.assertEqual(self.prove(both), 1000)
        settled = self.members["b"]
        for label, changes in {
            "the platform is deleting it": {"action": "DELETING"},
            "the platform is making it anew": {"action": "RECREATING"},
            "its group has left its template": {"template": "template-of-before"},
            "its group could not be read": {"template": "", "action": "UNKNOWN"},
            "the inventory shows a drain value on it": {"drain": "release:1"},
        }.items():
            with self.subTest(label):
                self.members["b"] = member("b", "us-central1-b", 3, **changes)
                self.assertEqual(self.prove(*[both] * 5), self.few(TWO, 1))
        self.members["b"] = settled
        self.assertEqual(self.prove(*[{**both, "b": answer(ONE, TWO, draining=1)}] * 5), self.few(TWO, 1))

    def test_a_key_that_was_proven_once_counts_in_the_later_looks(self):
        first = self.without(a1=answer(ONE, TWO))
        for who in ("a1", "e"):  # one that is to go, and one that stays, prove it and fall silent
            with self.subTest(who=who):
                self.assertEqual(self.prove(self.without(**{who: answer(ONE, TWO)}), *[self.without(who)] * 4),
                                 self.few(TWO, 0))
        # Until two that stay hold it, or its open window has ended, by the latest end that was given.
        self.assertEqual(self.prove(first, self.without("a1", b=answer(ONE, TWO), c=answer(ONE, TWO))), 1030)
        ended = self.without(a1=answer(ONE, TWO, until=NOW))
        self.assertEqual(self.prove(ended), 1000)
        self.assertEqual(self.prove(first, *[ended] * 4), self.few(TWO, 0))

    def test_where_no_live_key_was_proven_none_has_to_be_held(self):
        for left in answer(), answer(ONE, until=NOW):
            self.assertEqual(self.prove({"a1": left, "a2": left}), 1000)

    def test_a_silent_gateway_does_not_go(self):
        self.assertEqual(self.prove(*[self.without("a2")] * 5), self.silence("a2"))
        # It is asked in five looks, and one answer is enough.
        self.assertEqual(self.prove(*[self.without("a2")] * 4, self.answers), 1120)
        self.assertEqual(self.prove(self.without("b", "c"), self.without("a1", "a2")), 1030)

    def test_a_person_can_let_a_silent_gateway_go_after_five_looks(self):
        silent = self.without("a2")
        self.assertEqual(self.prove(*[silent] * 5, silent=True), 1120)
        self.assertEqual(self.log, [self.silence("a2", looks) for looks in range(1, 5)])
        # What the others prove still has to stay.
        alone = {**silent, "a1": answer(ONE, TWO)}
        self.assertEqual(self.prove(alone, *[silent] * 4, silent=True), self.few(TWO, 0))
        # One that answers needs no decision and no five looks.
        self.assertEqual(self.prove(self.answers, silent=True), 1000)
        # It is the number of looks that counts, and not how long they take.
        self.assertEqual(self.prove(*[silent] * 5, silent=True, inventory_takes=600), 1000 + 4 * 630)

    def test_silence_counts_only_while_two_that_stay_answer(self):
        silent = self.without("a2")
        self.assertEqual(self.prove(*[self.without("a2", "b")] * 5, silent=True), 1120)
        self.assertEqual(self.prove(*[silent] * 4, {}, silent=True),
                         f"{self.few(ONE, 0)}; {self.silence('a2', 4)}")
        self.assertEqual(self.prove(self.without("a2", "b", "c"), *[silent] * 4, silent=True), self.silence("a2", 4))
        self.assertEqual(self.prove(*[{}] * 5, silent=True), f"{self.silence('a1', 0)}; {self.silence('a2', 0)}")

    def test_a_look_without_an_inventory_or_a_list_does_not_count(self):
        silent = self.without("a2")
        self.assertEqual(self.prove(None, silent, "unread", silent, silent, None, silent, silent, silent=True), 1210)
        self.assertEqual(self.prove(None, "unread", None, *[silent, "unread"] * 3, silent, silent=True),
                         self.silence("a2", 4))
        self.assertEqual(self.prove(*[None, "unread"] * 5), "no look could be made")
        self.assertEqual(len(self.asked), 5)

    def test_answers_that_break_off_end_it_at_once(self):
        # A proof may have come in before the break, and a round has nothing to show for it.
        for broken in (gate.EpochConflict("two ends"), RuntimeError("no thread")):
            with self.subTest(broken=broken):
                self.assertEqual(self.prove(self.without("a2"), broken),
                                 f"the answers could not be collected: {type(broken).__name__}: {broken}")

    def test_only_what_is_named_goes(self):
        self.names = ["a1"]  # another gateway of the zone stays
        both = self.without(a1=answer(ONE, TWO), a2=answer(ONE, TWO), b=answer(ONE, TWO))
        self.assertEqual(self.prove(both), 1000)
        self.assertEqual(self.prove(*[{**both, "a2": answer(ONE)}] * 5), self.few(TWO, 1))

    def test_a_look_that_does_not_find_every_name_in_a_group_does_not_count(self):
        there = self.members["a2"]

        def lost():
            del self.members["a2"]

        def unlisted():  # the inventory has the VM, and no group that it could read lists it
            self.members["a2"] = member("a2", "us-central1-a", 2, template="", action="UNKNOWN")

        def back():
            self.members["a2"] = there

        silent = self.without("a2")
        for gone in (lost, unlisted):
            with self.subTest(gone.__name__):
                back()
                self.assertEqual(self.prove(gone, back, self.answers), 1000)
                self.assertEqual(self.prove(gone), "no look could be made")
                self.assertEqual((len(self.log), len(self.asked)), (10, 0))
                back()
                self.assertEqual(self.prove(*[silent] * 4, gone, silent=True), self.silence("a2", 4))

    def test_a_vm_that_is_made_anew_starts_anew(self):
        def anew():
            self.members["a2"] = member("a2", "us-central1-a", 9)

        # The answer of the one before is not its answer, and the silence of the one before not its silence.
        first = self.without("b", "c")
        self.assertEqual(self.prove(first, anew, *[self.without("a2")] * 4), self.silence("a2"))
        self.setUp()
        self.assertEqual(self.prove(*[self.without("a2")] * 3, anew, *[self.without("a2")] * 2, silent=True),
                         self.silence("a2", 2))

    def test_a_name_whose_vm_has_gone_needs_no_answer(self):
        def gone():
            self.empty = ["a2"]
            del self.members["a2"]

        def both_gone():
            self.empty, self.members = ["a1", "a2"], {name: m for name, m in self.members.items() if name in "bce"}

        self.assertEqual(self.prove(self.without("a2"), gone, self.answers), 1030)
        # What it proved before still counts while another VM is to go.
        self.setUp()
        proved = self.without(a2=answer(ONE, TWO))
        self.assertEqual(self.prove(proved, gone, *[self.answers] * 4), self.few(TWO, 0))
        # When none is left, no key goes with them.
        self.setUp()
        self.assertEqual(self.prove(proved, both_gone), 1030)
        self.assertEqual(len(self.asked), 1)

    def test_every_look_asks_every_gateway_a_new_question(self):
        self.prove(self.without("a2"), self.answers)
        self.assertEqual([(names, *kinds) for names, _, *kinds in self.asked], [(["a1", "a2", "b", "c", "e"], True, False)] * 2)
        self.assertNotEqual(self.asked[0][1], self.asked[1][1])
        self.assertRegex(self.asked[0][1], r"\A[0-9a-f]{64}\Z")


class WorkflowTests(unittest.TestCase):
    def test_the_calls_of_the_tool_and_what_they_are_given(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/relieve-mig-stockout.yml").read_text())
        inputs, job = workflow[True]["workflow_dispatch"]["inputs"], workflow["jobs"]["relieve"]
        self.assertEqual((inputs["silent"]["type"], inputs["silent"]["default"]), ("boolean", False))
        self.assertEqual(job["env"], {name.upper(): f"${{{{ inputs.{name} }}}}"
                                      for name in ("region", "zone", "target_size", "silent")})
        steps = job["steps"]
        mig, ready = {"MIG": "${{ steps.group.outputs.mig }}"}, "${{ steps.prepare.outputs.outcome == 'ready' }}"
        python = '"${RUNNER_TEMP}"/proof-verifier/bin/python3 tools/relieve-mig-stockout.py'
        zone, size = '"${MIG}" "${REGION}" "${ZONE}"', '--target-size "${TARGET_SIZE}"'
        self.assertEqual([(step["name"], step["if"], step["env"], " ".join(step["run"].replace("\\\n", " ").split()))
                          for step in steps if "relieve-mig-stockout.py" in step.get("run", "")], [
            ("Add the replacement and wait until it attests", "${{ inputs.mode == 'relieve' }}", mig,
             f'set -euo pipefail outcome="$(python3 tools/relieve-mig-stockout.py relieve {zone} {size} --prepare-only)" '
             'echo "outcome: ${outcome}" echo "outcome=${outcome}" >> "$GITHUB_OUTPUT"'),
            ("Delete the VM in the zone", ready, mig, f'{python} relieve {zone} {size} --silent "${{SILENT}}"'),
            ("Remove the named VM", "${{ inputs.mode == 'remove-vm' }}", {**mig, "VM": "${{ inputs.vm }}"},
             f'{python} remove-vm "${{MIG}}" "${{REGION}}" "${{VM}}" {size} --silent "${{SILENT}}"')])
        # What the proof runs on is there before the first change of the group.
        names = [step.get("name", "") for step in steps]
        prepared = names.index("Prepare the proof of the sealing keys")
        self.assertEqual(steps[prepared]["run"],
                         'python3 tools/release_possession.py prepare-runtime "${RUNNER_TEMP}/proof-verifier"')
        self.assertIn("/cosign-install@", steps[prepared - 1]["uses"])
        self.assertLess(prepared, names.index("Detach the autoscaler"))
        self.assertEqual([step for step in steps if "continue-on-error" in step], [])
        self.assertFalse(["if" for step in steps[prepared - 1:prepared + 1] if "if" in step])

    def test_both_modes_of_the_first_job_want_a_zone(self):
        """The form cannot require one, because the third mode has none. Nor can it require the VM of remove-vm."""
        workflow = yaml.safe_load((ROOT / ".github/workflows/relieve-mig-stockout.yml").read_text())
        first = workflow["jobs"]["relieve"]["steps"][0]  # some later steps run whatever happens
        self.assertEqual(first["env"], {"MODE": "${{ inputs.mode }}", "VM": "${{ inputs.vm }}"})
        for mode, vm, zone, status in (
            ("relieve", "", "us-east4-a", 0), ("remove-vm", "a", "us-east4-a", 0),
            ("relieve", "", "", 2), ("remove-vm", "a", "", 2), ("remove-vm", "", "us-east4-a", 2),
        ):
            with self.subTest(mode=mode, vm=vm, zone=zone):
                done = subprocess.run(["bash", "-c", first["run"]], capture_output=True,
                                      env={"MODE": mode, "VM": vm, "ZONE": zone})
                self.assertEqual(done.returncode, status, done.stderr)

    def test_the_standby_has_a_job_of_its_own(self):
        """tools/test_remove_standby.py holds the tool to what it does. This is what the job adds to it."""
        def words(step):
            return " ".join(step["run"].replace("\\\n", " ").removeprefix("set -euo pipefail").split())

        workflow, staging = (yaml.safe_load((ROOT / f".github/workflows/{name}.yml").read_text())
                             for name in ("relieve-mig-stockout", "stage-central-bc"))
        for queue in workflow, staging:  # the releases' own
            self.assertEqual(queue["concurrency"], {"group": "deploy-enclave-gcp", "cancel-in-progress": False, "queue": "max"})
        self.assertEqual({name: job["if"] for name, job in workflow["jobs"].items()}, {
            "relieve": "${{ inputs.mode != 'remove-standby' }}", "remove-standby": "${{ inputs.mode == 'remove-standby' }}"})
        steps = workflow["jobs"]["remove-standby"]["steps"]
        self.assertEqual([step for step in steps if "continue-on-error" in step], [])
        self.assertIn("/cosign-install@", steps[-5]["uses"])
        prepare, let_in, remove, let_out = steps[-4:]
        self.assertEqual(prepare["run"], 'python3 tools/release_possession.py prepare-runtime "${RUNNER_TEMP}/proof-verifier"')
        # The rule for the runner is that of the qualification, and it goes whatever has happened.
        gate_rule = [words(step) for step in staging["jobs"]["qualify"]["steps"] if "firewall-rules" in step.get("run", "")]
        self.assertEqual([words(let_in), words(let_out)], gate_rule)
        self.assertEqual((let_in["id"], let_out["if"]), ("firewall", "${{ always() && steps.firewall.outcome != 'skipped' }}"))
        self.assertEqual((remove["env"], words(remove)), (
            {"SILENT": "${{ inputs.silent }}"}, '"${RUNNER_TEMP}"/proof-verifier/bin/python3 tools/remove_standby.py '
            '--run-id "${GITHUB_RUN_ID}" --silent "${SILENT}"'))
        self.assertFalse([step for step in (steps[-5], prepare, let_in, remove) if "if" in step])


VERB = "rolling-action|(?:recreate|delete|abandon|update)-instances|set-instance-template|resize|delete"
SCRIPT = r"(?:deploy-gcp-mig|roll-secondary-region|roll-secondary-wave|recover-gcp-region)\.sh"
CALL = re.compile(
    # gcloud's group commands, on a shell line or as a list of arguments
    rf"(?<![a-z])managed\W+(?:{VERB})(?![\w-])"
    r"|\binstances\W+(?:delete|stop|reset|suspend)(?![\w-])"
    # the same, asked of the API
    r"|/(?:(?:recreate|delete|abandon)Instances|applyUpdatesToInstances|setInstanceTemplate)\b"
    # the scripts that roll a region or take it back, and the tool that deletes by name
    rf"|(?:\b(?:bash|sh|source)|BASH\}}\"?|\.)[ /]+(?:tools/)?{SCRIPT}(?![\w-])"
    rf"|^\s*(?:-?\s*run:\s*)?tools/{SCRIPT}(?=\s)"
    r"|relieve-mig-stockout\.py\W+(?:relieve|remove-vm)(?![\w-])|remove_standby\.py(?=\W+--)", re.MULTILINE)
COMMENT = re.compile(r"(?:^|[ \t])#.*", re.MULTILINE)


def calls(text):
    """The calls of a file that remove or replace gateways; what follows a # is a comment."""
    return Counter(re.split(r"[\s\"'(,/]+", match)[-1] for match in CALL.findall(COMMENT.sub("", text)))


class SourceTests(unittest.TestCase):
    """It finds the spellings that the second test lists, in the places that the first
    one reads. A call that is put together another way passes it, and so does one more
    that is moved within a file or whose arguments change."""

    maxDiff = None

    # A release replaces gateways between its own checks, and the relief tool deletes
    # them by name after the proof of the keys, for the tool of the standby too. Nothing
    # else does either.
    GUARDED = {
        ".github/workflows/deploy-enclave-gcp.yml": {
            "deploy-gcp-mig.sh": 1, "recover-gcp-region.sh": 1,
            "roll-secondary-wave.sh": 1, "roll-secondary-region.sh": 1},
        ".github/workflows/relieve-mig-stockout.yml": {"relieve": 2, "remove-vm": 1, "remove_standby.py": 1},
        "tools/deploy-gcp-mig.sh": {"set-instance-template": 1, "resize": 1},
        "tools/recover-gcp-region.sh": {"set-instance-template": 1},
        "tools/roll-secondary-region.sh": {"deploy-gcp-mig.sh": 1, "recover-gcp-region.sh": 1},
        "tools/roll-secondary-wave.sh": {"roll-secondary-region.sh": 1},
        "tools/relieve-mig-stockout.py": {"resize": 1, "delete-instances": 1},
        # Nothing calls this one (docs/design/sealed-batches-rollout.md).
        "tools/replacement_dispatch.py": {"setInstanceTemplate": 1},
    }

    def test_gateways_are_removed_or_replaced_in_the_guarded_places_only(self):
        found = {}
        for path in [ROOT / "Makefile", *(p for folder in ("tools", ".github", "docs/runbooks")
                                          for p in sorted((ROOT / folder).rglob("*")))]:
            name = path.relative_to(ROOT)
            if (not path.is_file() or path.name.startswith("test_")
                    or {"tests", "testdata", "__pycache__"} & set(name.parts)):
                continue
            if counted := calls(path.read_text(errors="replace")):
                found[name.as_posix()] = dict(counted)
        self.assertEqual(found, self.GUARDED,
                         "gateways hold the keys of sealed batches: see docs/runbooks/"
                         "enclave-deploy-debugging.md, section 11, before adding a call here")

    def test_the_spellings_that_the_scan_finds(self):
        for text, call in {
            "gcloud compute instance-groups managed rolling-action replace g": "rolling-action",
            "gc beta compute instance-groups managed \\\n  recreate-instances g --instances=a": "recreate-instances",
            'run(["compute", "instance-groups", "managed", "resize", name, "--size=1"])': "resize",
            'self.run([*self._managed("abandon-instances"), names])': "abandon-instances",
            "gcloud compute instance-groups managed delete g --region=r": "delete",
            "gcloud compute instance-groups managed update-instances g": "update-instances",
            "gcloud compute instance-groups managed set-instance-template g": "set-instance-template",
            "gcloud compute instances stop a --zone=z": "stop",
            'gc("compute", "instances", "delete", name)': "delete",
            'post(f"{group}/applyUpdatesToInstances")': "applyUpdatesToInstances",
            "  run: bash tools/deploy-gcp-mig.sh us-east4": "deploy-gcp-mig.sh",
            '"${BASH}" tools/roll-secondary-region.sh us-east4': "roll-secondary-region.sh",
            "./tools/recover-gcp-region.sh us-east4": "recover-gcp-region.sh",
            "echo\ntools/deploy-gcp-mig.sh us-east4": "deploy-gcp-mig.sh",
            "      - run: tools/deploy-gcp-mig.sh us-east4": "deploy-gcp-mig.sh",
            "python3 tools/relieve-mig-stockout.py remove-vm g r a --target-size 2": "remove-vm",
            "python3 tools/remove_standby.py \\\n  --run-id 1": "remove_standby.py",
        }.items():
            with self.subTest(text):
                self.assertEqual(calls(text), {call: 1})
        for text in (
            "# gcloud compute instance-groups managed rolling-action replace g",
            "true  # not gcloud compute instances delete a",
            "gcloud compute instance-groups unmanaged delete g",
            "gcloud compute instance-groups managed list-instances g",
            "gcloud compute instance-groups managed resize-requests list g",
            "gcloud compute instance-groups managed update g --update-policy-max-surge=3",
            "gcloud compute instances describe a",
            '      - "tools/deploy-gcp-mig.sh"',
            "tools/deploy-gcp-mig.sh: line 64: API_HOST",
            "`tools/deploy-gcp-mig.sh` clears autohealing",
            "tools/relieve-mig-stockout.py deletes by name",
            "tools/remove_standby.py says how",
        ):
            with self.subTest(text):
                self.assertEqual(calls(text), {})


if __name__ == "__main__":
    unittest.main()
