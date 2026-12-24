#!/usr/bin/env python3
"""A gateway goes with a release, or by name after a check that its keys stay.

Only the gateways hold the keys that open sealed batches. These tests hold
tools/removal_check.py to its rule, the workflow that removes gateways to
running it first, and every script, workflow and runbook to the places where a
gateway may be removed or replaced at all.
"""

from __future__ import annotations

import contextlib
import io
import re
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

import yaml

import removal_check as tool

ROOT = Path(__file__).resolve().parents[1]
gate, release = tool.gate, tool.gate.release
ONE, TWO = "1" * 32, "2" * 32


def member(name, zone, number, **changes):
    region = zone.rsplit("-", 1)[0]
    vm = release.Instance(name, f"192.0.2.{number}", str(number), zone)
    return gate.Member(vm, region, changes.pop("template", f"template-{region}"), **changes)


def fleet_of(*members):
    regions = {m.region for m in members}
    return gate.Fleet({m.key: m for m in members}, {r: f"template-{r}" for r in regions},
                      {r: True for r in regions})


def answer(*epochs, draining=0):
    return {"verification": "ok", "draining": draining, "epochs": list(epochs)}


class KeyCheckTests(unittest.TestCase):
    """Two gateways in the zone that is emptied, two elsewhere in the region, one abroad."""

    def setUp(self):
        self.members = {
            "a1": member("a1", "us-central1-a", 1), "a2": member("a2", "us-central1-a", 2),
            "b": member("b", "us-central1-b", 3), "c": member("c", "us-central1-c", 4),
            "e": member("e", "us-east4-a", 5),
        }
        self.answers = {name: answer(ONE) for name in self.members}

    def problems(self, going=("a1", "a2")):
        fleet = fleet_of(*self.members.values())
        keys = {name: m.key for name, m in self.members.items()}
        return tool.problems(fleet, {keys[name]: value for name, value in self.answers.items()},
                             {keys[name] for name in going})

    def test_two_that_stay_are_enough(self):
        self.assertEqual(self.problems(), [])
        # Which two does not matter, nor that the third gave no answer.
        for name in "bce":
            with self.subTest(silent=name):
                kept = self.answers.pop(name)
                self.assertEqual(self.problems(), [])
                self.answers[name] = kept
        # With one more that stays and is silent, two of the three are still enough.
        self.members["f"] = member("f", "us-east4-b", 6)
        self.answers.update(b=answer(ONE, TWO), c=answer(ONE, TWO))
        self.assertEqual(self.problems(), [])

    def test_a_key_that_fewer_than_two_that_stay_hold_is_named(self):
        self.answers.update(a1=answer(ONE, TWO), a2=answer(ONE, TWO), b=answer(ONE, TWO))
        self.assertEqual(self.problems(),
                         [f"epoch {TWO}: 1 of the gateways that stay hold its key, 2 are needed"])
        self.answers.update(b=answer(ONE))
        self.assertEqual(self.problems(),
                         [f"epoch {TWO}: 0 of the gateways that stay hold its key, 2 are needed"])

    def test_a_key_that_only_one_gateway_that_stays_holds_is_named_too(self):
        self.answers.update(b=answer(ONE, TWO))
        self.assertEqual(self.problems(),
                         [f"epoch {TWO}: 1 of the gateways that stay hold its key, 2 are needed"])

    def test_a_gateway_that_is_being_replaced_or_drained_is_no_holder(self):
        self.answers.update(a1=answer(ONE, TWO), b=answer(ONE, TWO), c=answer(ONE, TWO))
        self.assertEqual(self.problems(), [])
        settled = self.members["b"]
        for label, changes in {
            "the platform is deleting it": {"action": "DELETING"},
            "the platform is making it anew": {"action": "RECREATING"},
            "it runs a template its group has left": {"template": "template-of-before"},
            "the inventory shows a drain value on it": {"drain": "release:1"},
        }.items():
            with self.subTest(label):
                self.members["b"] = member("b", "us-central1-b", 3, **changes)
                self.assertEqual(len(self.problems()), 1)
        self.members["b"] = settled
        self.answers.update(b=answer(ONE, TWO, draining=1))
        self.assertEqual(len(self.problems()), 1)

    def test_when_one_that_is_to_go_is_silent_all_that_stay_have_to_hold_every_key(self):
        del self.answers["a2"]
        self.assertEqual(self.problems(), [])
        self.answers.update(a1=answer(ONE, TWO), b=answer(ONE, TWO), c=answer(ONE, TWO))
        self.assertEqual(self.problems(),
                         [f"epoch {TWO}: 2 of the gateways that stay hold its key, 3 are needed"])
        # One that stays and is silent, too, keeps whatever it holds.
        del self.answers["e"]
        self.assertEqual(self.problems(), [])
        # Two are needed however few answer.
        del self.answers["c"]
        self.assertEqual(self.problems(), [
            "1 of the gateways that stay gave a verified answer, 2 are needed",
            f"epoch {ONE}: 1 of the gateways that stay hold its key, 2 are needed",
            f"epoch {TWO}: 1 of the gateways that stay hold its key, 2 are needed"])

    def test_a_round_without_answers_proves_nothing(self):
        self.answers = {}
        for going in ((), ("a1", "a2")):
            with self.subTest(going=going):
                self.assertEqual(self.problems(going),
                                 ["0 of the gateways that stay gave a verified answer, 2 are needed"])

    def test_a_fleet_that_holds_no_key_loses_none(self):
        self.answers = {name: answer() for name in self.members}
        self.assertEqual(self.problems(), [])

    def test_when_another_machine_is_to_go_the_gateways_hold_every_key_twice(self):
        self.assertEqual(self.problems(going=()), [])
        self.answers.update(e=answer(ONE, TWO))
        self.assertEqual(len(self.problems(going=())), 1)

    def test_the_gateways_that_are_to_go_are_found_by_zone_or_by_name(self):
        fleet = fleet_of(*self.members.values())

        def names(zone, *chosen):
            return sorted(fleet.members[key].vm.name for key in tool.leaving(fleet, zone, set(chosen)))

        self.assertEqual(names("us-central1-a"), ["a1", "a2"])
        self.assertEqual(names(None, "b"), ["b"])
        self.assertEqual(names("us-central1-a", "b"), ["a1", "a2", "b"])
        self.assertEqual(names(None), [])
        for zone, chosen in (("us-central1-f", ()), (None, ("zz",)), ("us-central1-a", ("zz",)),
                             ("us-central1-f", ("b",))):
            with self.subTest(zone=zone, chosen=chosen), self.assertRaises(ValueError):
                names(zone, *chosen)

    def looks(self, *rounds, zone="us-central1-a"):
        """What each look says when only the gateways of its round give the answers named there."""
        fleet, known, said, self.asked = fleet_of(*self.members.values()), {}, [], []
        names = {m.key: name for name, m in self.members.items()}

        class Reader:
            def collect(reader, members, nonce, seconds, *, custody):
                self.asked.append((sorted(names[key] for key in members), nonce, custody))
                return {key: rounds[len(self.asked) - 1].get(names[key]) for key in members}, "list"

        with mock.patch.object(gate, "inventory", return_value=fleet) as inventory:
            for _ in rounds:
                said.append(tool.look(Reader(), zone, set(), known))
        # Without strict, a group that cannot be read costs its holders and no more.
        self.assertEqual(inventory.call_args_list, [mock.call(strict=False)] * len(rounds))
        return said

    def test_a_look_asks_every_gateway_a_new_question(self):
        self.assertEqual(self.looks(self.answers, self.answers), [([], [])] * 2)
        self.assertEqual([(names, custody) for names, _, custody in self.asked],
                         [(["a1", "a2", "b", "c", "e"], True)] * 2)
        self.assertNotEqual(self.asked[0][1], self.asked[1][1])
        self.assertRegex(self.asked[0][1], r"\A[0-9a-f]{64}\Z")

    def test_a_look_names_those_that_are_to_go_and_have_said_nothing(self):
        silent = {name: value for name, value in self.answers.items() if name != "a2"}
        # One that stays is not named: it keeps what it holds.
        self.assertEqual(self.looks({**silent, "e": None}), [([], ["a2"])])
        self.assertEqual(self.looks(silent, self.answers, silent), [([], ["a2"]), ([], []), ([], [])])

    def test_a_key_that_was_proven_once_counts_in_the_later_looks(self):
        silent = {name: value for name, value in self.answers.items() if name != "a2"}
        alone = [f"epoch {TWO}: 0 of the gateways that stay hold its key, 2 are needed"]
        self.assertEqual(self.looks({**silent, "a2": answer(ONE, TWO)}, silent, silent), [(alone, [])] * 3)
        # Its last answer is the one that counts.
        self.assertEqual(self.looks({**silent, "a2": answer(ONE, TWO)}, self.answers, silent),
                         [(alone, []), ([], []), ([], [])])

    def run_main(self, *outcomes, argv=("--zone", "us-central1-a")):
        out, err = io.StringIO(), io.StringIO()
        with (mock.patch.object(tool, "look", side_effect=outcomes) as look,
              mock.patch.object(tool.time, "sleep") as sleep,
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            status = tool.main(list(argv))
        return status, look, sleep.call_count, out.getvalue(), err.getvalue()

    GOOD, BAD, SILENT = ([], []), (["a problem"], []), ([], ["a2"])

    def test_it_looks_again_until_nothing_speaks_against_it(self):
        status, look, pauses, out, err = self.run_main(self.BAD, RuntimeError("no answer"), self.SILENT, self.GOOD)
        self.assertEqual((status, look.call_count, pauses), (0, 4, 3))
        self.assertEqual(out, "2 gateways that stay hold every sealing key that was proven\n")
        self.assertEqual(err, "a problem\nthe look broke off: RuntimeError: no answer\n"
                              "a2 is to go and has given no verified answer\n")
        # The looks share what the gateways that are to go have answered.
        self.assertEqual(len({id(call.args[3]) for call in look.call_args_list}), 1)

    def test_it_refuses_when_the_last_look_still_finds_something(self):
        for outcomes in ([self.BAD] * 5, [RuntimeError("no answer")] * 5, [self.SILENT] * 4 + [(["a problem"], ["a2"])]):
            with self.subTest(outcomes=outcomes):
                status, look, pauses, out, err = self.run_main(*outcomes)
                self.assertEqual((status, look.call_count, pauses, out), (1, 5, 4, ""))
                self.assertTrue(err.endswith("REFUSED: remove nothing\n"))

    def test_a_silent_gateway_may_go_only_after_five_whole_looks(self):
        status, look, pauses, out, err = self.run_main(*[self.SILENT] * 5)
        self.assertEqual((status, look.call_count, pauses), (0, 5, 4))
        self.assertEqual(out, "every gateway that stays and answers holds every sealing key that was proven\n")
        self.assertEqual(err, "a2 is to go and has given no verified answer\n" * 5)
        status, look, _, out, _ = self.run_main(RuntimeError("no answer"), *[self.SILENT] * 4)
        self.assertEqual((status, look.call_count, out), (1, 5, ""))

    def test_what_is_to_go_reaches_the_look(self):
        _, look, _, _, _ = self.run_main(self.GOOD, argv=("--zone", "us-central1-a"))
        self.assertEqual(look.call_args.args[1:], ("us-central1-a", set(), {}))
        _, look, _, _, _ = self.run_main(self.GOOD, argv=("a1", "b"))
        self.assertEqual(look.call_args.args[1:], (None, {"a1", "b"}, {}))


class WorkflowTests(unittest.TestCase):
    def test_the_check_stands_before_every_deletion(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/relieve-mig-stockout.yml").read_text())
        steps = workflow["jobs"]["relieve"]["steps"]
        names = [step.get("name", "") for step in steps]
        check = names.index("Check that the gateways that stay hold every sealing key")
        deletions = [i for i, step in enumerate(steps)
                     if "relieve-mig-stockout.py" in step.get("run", "") and "--prepare-only" not in step["run"]]
        self.assertEqual([names[i] for i in deletions], ["Delete the VM in the zone", "Remove the named VM"])
        # Straight after the check, and never when it failed or was passed over.
        self.assertEqual(deletions, [check + 1, check + 2])
        ready, named = "steps.prepare.outputs.outcome == 'ready'", "inputs.mode == 'remove-vm'"
        self.assertEqual(steps[check]["if"], f"${{{{ {ready} || {named} }}}}")
        self.assertEqual([steps[i]["if"] for i in deletions], [f"${{{{ {ready} }}}}", f"${{{{ {named} }}}}"])
        for step in steps[check:deletions[-1] + 1]:
            self.assertNotIn("continue-on-error", step)
        # What the check runs on is there before the first change of the group.
        prepared = names.index("Prepare the check of the sealing keys")
        self.assertIn("/cosign-install@", steps[prepared - 1]["uses"])
        self.assertLess(prepared, names.index("Detach the autoscaler"))
        for step in steps[prepared - 1:prepared + 1]:
            self.assertFalse({"if", "continue-on-error"} & set(step))
        runtime = '"${RUNNER_TEMP}/proof-verifier'
        self.assertEqual(steps[prepared]["run"], f'python3 tools/release_possession.py prepare-runtime {runtime}"')
        run = steps[check]["run"]
        self.assertTrue(run.startswith("set -euo pipefail\n"))
        self.assertIn('going=(--zone "${ZONE}")\nif [ "${MODE}" = "remove-vm" ]; then\n  going=("${VM}")\nfi\n', run)
        self.assertTrue(run.endswith(f'\n{runtime}/bin/python" tools/removal_check.py "${{going[@]}}"\n'), run)


VERB = "rolling-action|(?:recreate|delete|abandon|update)-instances|set-instance-template|resize|delete"
CALL = re.compile(
    # gcloud's group commands, on a shell line or as a list of arguments
    rf"managed\W+(?:{VERB})(?![\w-])"
    r"|\binstances\W+(?:delete|stop|reset|suspend)(?![\w-])"
    # the same, asked of the API
    r"|/(?:(?:recreate|delete|abandon)Instances|applyUpdatesToInstances|setInstanceTemplate)\b"
    # the scripts that roll a region or take it back
    r"|(?:\b(?:bash|sh|source)|BASH\}\"?|\.)[ /]+(?:tools/)?"
    r"(?:deploy-gcp-mig|roll-secondary-region|roll-secondary-wave|recover-gcp-region)\.sh\b")


def calls(text):
    """The calls of a file that remove or replace gateways, comments aside."""
    lines = [line for line in text.replace("\\\n", " ").splitlines() if not line.lstrip().startswith("#")]
    return Counter(re.split(r"[\s\"'(,/]+", match)[-1] for line in lines for match in CALL.findall(line))


class SourceTests(unittest.TestCase):
    maxDiff = None

    # A release replaces gateways between its own checks. The workflow above
    # removes them by name after the check of the keys, and so does a person,
    # for a machine that is no gateway of ours. Nothing else does either.
    GUARDED = {
        ".github/workflows/deploy-enclave-gcp.yml": {
            "deploy-gcp-mig.sh": 1, "recover-gcp-region.sh": 1,
            "roll-secondary-wave.sh": 1, "roll-secondary-region.sh": 1},
        "tools/deploy-gcp-mig.sh": {"set-instance-template": 1, "resize": 1},
        "tools/recover-gcp-region.sh": {"set-instance-template": 1},
        "tools/roll-secondary-region.sh": {"deploy-gcp-mig.sh": 1, "recover-gcp-region.sh": 1},
        "tools/roll-secondary-wave.sh": {"roll-secondary-region.sh": 1},
        "tools/relieve-mig-stockout.py": {"resize": 1, "delete-instances": 1},
        # Nothing calls this one (docs/design/sealed-batches-rollout.md).
        "tools/replacement_dispatch.py": {"setInstanceTemplate": 1},
        "docs/runbooks/enclave-deploy-debugging.md": {"delete": 2},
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

    def test_the_scan_sees_every_spelling(self):
        for text, call in {
            "gcloud compute instance-groups managed rolling-action replace g": "rolling-action",
            "gc beta compute instance-groups managed \\\n  recreate-instances g --instances=a": "recreate-instances",
            'run(["compute", "instance-groups", "managed", "resize", name, "--size=1"])': "resize",
            'self.run([*self._managed("abandon-instances"), names])': "abandon-instances",
            "gcloud compute instance-groups managed delete g --region=r": "delete",
            "gcloud compute instance-groups managed update-instances g": "update-instances",
            "gcloud compute instances stop a --zone=z": "stop",
            'gc("compute", "instances", "delete", name)': "delete",
            'post(f"{group}/applyUpdatesToInstances")': "applyUpdatesToInstances",
            "  run: bash tools/deploy-gcp-mig.sh us-east4": "deploy-gcp-mig.sh",
            '"${BASH}" tools/roll-secondary-region.sh us-east4': "roll-secondary-region.sh",
            "./tools/recover-gcp-region.sh us-east4": "recover-gcp-region.sh",
        }.items():
            with self.subTest(text):
                self.assertEqual(calls(text), {call: 1})
        for text in (
            "# gcloud compute instance-groups managed rolling-action replace g",
            "gcloud compute instance-groups managed list-instances g",
            "gcloud compute instance-groups managed update g --update-policy-max-surge=3",
            "gcloud compute instances describe a",
            '      - "tools/deploy-gcp-mig.sh"',
            "`tools/deploy-gcp-mig.sh` clears autohealing",
        ):
            with self.subTest(text):
                self.assertEqual(calls(text), {})


if __name__ == "__main__":
    unittest.main()
