#!/usr/bin/env python3
"""The standby goes only when nothing needs it, after its gateways had time to hand their work over."""

from __future__ import annotations

import contextlib
import io
import itertools
import json
import os
import subprocess
import unittest
from unittest import mock

import remove_standby as tool
import stage_central_bc

gate, PAUSE = tool.gate, tool.removal_check.PAUSE_SECONDS
ONE, TWO = "1" * 32, "2" * 32
NOW, RUN = 1_800_000_000, "51234"
A, B = (f"{tool.GROUP}-{end}" for end in ("aaaa", "bbbb"))
MARK = f"--metadata=tr-sealing-drain=release:{RUN}"
PROJECT = "https://www.googleapis.com/compute/v1/projects/quill-cloud-proxy"


def gateway(name, zone, number):
    region = zone.rsplit("-", 1)[0]
    return gate.Member(gate.release.Instance(name, f"192.0.2.{number}", str(number), zone), region, f"template-{region}")


def scaler(mode):
    return {"status": {"autoscaler": f"{PROJECT}/regions/us-central1/autoscalers/any"},
            "autoscaler": {"autoscalingPolicy": {"mode": mode}}}


class StandbyTests(unittest.TestCase):
    """Two machines of the standby, A and B, and four gateways of the inventory. A clock that only sleeping moves."""

    maxDiff = None

    def setUp(self):
        self.clock, self.events = 0, []
        self.inventory = [gateway("quill-enclave-mig-us-1", "us-central1-a", 1), gateway("quill-enclave-mig-us-2", "us-central1-f", 2),
                          gateway("quill-enclave-mig-eu-3", "europe-west4-a", 3), gateway("quill-enclave-mig-ue-4", "us-east4-a", 4)]
        self.machines = {name: {"id": str(number), "status": "RUNNING", "zone": f"us-central1-{zone}", "mark": None, "tags": [tool.TAG]}
                         for number, zone, name in ((8, "b", A), (9, "c", B))}
        self.size, self.described = 2, scaler("OFF")
        self.backends = [f"{PROJECT}/regions/us-central1/instanceGroups/quill-enclave-mig-us"]
        self.holds = {**{member.vm.name: {ONE} for member in self.inventory}, A: {ONE}, B: {ONE}}
        self.open_until = {ONE: NOW + 10**6, TWO: NOW + 10**6}
        self.draining = {A: 0, B: 0}  # what each has read of its mark
        self.silent, self.reads_nothing, self.unlisted, self.strangers = set(), set(), set(), []
        self.boots, self.answers_in = {A: "a boot", B: "another"}, {}  # and in which of the proofs, if not in all
        self.proofs = 0
        self.meanwhile, self.after_look = {}, {}  # what happens in a sleep of so many seconds, or after this look

    # what the tool reads and changes

    def group(self, arguments):
        """gcloud, as tools/relieve-mig-stockout.py calls it."""
        self.assertEqual(os.environ["CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR"], "false")
        self.assertEqual((arguments[:3], arguments[4:6]),
                         (["compute", "instance-groups", "managed"], [tool.GROUP, "--region=us-central1"]), arguments)
        verb = arguments[3]
        if verb == "describe":
            return json.dumps({"targetSize": self.size, **self.described})
        if verb == "list-instances":
            return json.dumps([
                {"instance": f"{PROJECT}/zones/{machine['zone']}/instances/{name}", "currentAction": "NONE",
                 **{key: value for key, value in (("id", machine["id"]), ("instanceStatus", machine["status"])) if value}}
                for name, machine in self.machines.items()])
        self.events.append((self.clock, verb, *arguments[6:]))
        if verb == "delete-instances":
            for name in arguments[6].removeprefix("--instances=").split(","):
                del self.machines[name]
                self.size -= 1
        return ""

    def cloud(self, arguments, timeout=None):
        """gcloud compute, as the release's own code calls it."""
        self.assertEqual(os.environ["CLOUDSDK_COMPUTE_ALLOW_PARTIAL_ERROR"], "false")
        if arguments == ["backend-services", "list"]:
            return [{"name": "gateway", "backends": [{"group": group} for group in self.backends]}, {"name": "none"}]
        if arguments[:2] == ["instances", "list"]:
            self.assertEqual(arguments[2:], [f"--filter=name~^{tool.GROUP}-", "--limit=256"])
            return [{"name": name, "zone": f"{PROJECT}/zones/{machine['zone']}", "id": machine["id"],
                     "networkInterfaces": [{"accessConfigs": [{"natIP": f"198.51.100.{machine['id']}"}]}],
                     "tags": {"items": machine["tags"]}, "metadata": {"items": [
                         {"key": "tee-image-reference", "value": "an-image"},
                         *([{"key": gate.DRAIN, "value": machine["mark"]}] if machine["mark"] is not None else [])]}}
                    for name, machine in self.machines.items() if machine["id"] and name not in self.unlisted] + self.strangers
        verb, name, zone, change = arguments[1:]
        self.assertEqual((arguments[0], zone), ("instances", f"--zone={self.machines[name]['zone']}"))
        self.events.append((self.clock, verb, name, change))
        self.machines[name]["mark"] = {
            "remove-metadata": None, "add-metadata": change.removeprefix(f"--metadata={gate.DRAIN}=")}[verb]
        return []

    def reader(self):
        """The release's ProofReader, of which each proof makes one."""
        self.proofs += 1
        return mock.Mock(collect=self.collect)

    def collect(self, members, nonce, seconds, *, custody, include_boot_id):
        """The signed answers of all gateways that are asked. One of the inventory may start anew at any time."""
        self.events.append((self.clock, "asked", len(members)))
        self.assertEqual((custody, include_boot_id), (True, True))
        self.assertEqual({member.vm.name: member.vm.ip for member in members.values() if member.vm.name in self.machines},
                         {name: f"198.51.100.{machine['id']}" for name, machine in self.machines.items() if machine["id"]})
        self.draining.update((name, int(machine["mark"] is not None))
                             for name, machine in self.machines.items() if name not in self.reads_nothing)
        answers = {}
        for key, member in members.items():
            name = member.vm.name
            answers[key] = None if name in self.silent or self.proofs not in self.answers_in.get(name, {self.proofs}) else {
                "draining": self.draining.get(name, 0), "epochs": sorted(self.holds[name]),
                "boot_id": self.boots.get(name, f"boot {len(self.events)}"),
                "open_not_after": {epoch: self.open_until[epoch] for epoch in self.holds[name]}}
        self.after_look.pop(sum(event[1] == "asked" for event in self.events), lambda: None)()
        return answers, "list"

    def sleep(self, seconds):
        self.clock += seconds
        self.meanwhile.pop(seconds, lambda: None)()

    def run_tool(self, *arguments, run=("--run-id", RUN)):
        """The exit status. What was logged is in self.log."""
        regions = {member.region for member in self.inventory}

        def inventory(*, strict):
            self.assertIs(strict, False)
            return gate.Fleet({member.key: member for member in self.inventory},
                              {region: f"template-{region}" for region in regions}, dict.fromkeys(regions, True))

        err = io.StringIO()
        with (mock.patch.object(tool.relief.Group.__init__, "__defaults__", (self.group,)), mock.patch.dict(os.environ),
              mock.patch.multiple(gate, cloud=self.cloud, inventory=inventory, ProofReader=self.reader),
              mock.patch("time.sleep", self.sleep), mock.patch("time.monotonic", lambda: self.clock),
              mock.patch("time.time", lambda: NOW + self.clock), contextlib.redirect_stderr(err)):
            status = tool.main([*run, *arguments])
        self.log = err.getvalue()
        return status

    def looks(self):
        return [event[0] for event in self.events if event[1] == "asked"]

    def changes(self):
        return [event for event in self.events if event[1] != "asked"]

    def assert_refused(self, words, *arguments):
        self.assertEqual(self.run_tool(*arguments), 2, self.log)
        self.assertIn("REFUSED, nothing was changed: ", self.log)
        self.assertNotIn("Run this again", self.log)
        self.assertIn(words, self.log)
        self.assertEqual(self.changes(), [])

    def assert_failed(self, words, *arguments, changes=("add-metadata",)):
        """It has begun to change something, and no machine has been deleted."""
        self.assertEqual(self.run_tool(*arguments), 1, self.log)
        self.assertIn(words, self.log)
        self.assertIn("Run this again", self.log)
        self.assertNotIn("nothing was changed", self.log)
        self.assertEqual({event[1] for event in self.changes()}, {*changes})
        self.assertEqual(len(self.machines), 2)

    # what it does

    def test_the_order(self):
        self.assertEqual(self.run_tool(), 0, self.log)
        self.assertEqual(self.events, [
            (0, "asked", 6), (0, "asked", 6), (0, "add-metadata", A, MARK), (0, "add-metadata", B, MARK), (0, "asked", 6),
            (900, "asked", 6), (900, "delete-instances", f"--instances={A},{B}"), (900, "wait-until", "--stable", "--timeout=900")])
        self.assertIn(f"{[A, B]} are gone, and the group is empty", self.log)

    def test_a_standby_without_a_machine_is_left_as_it_is(self):
        self.machines, self.size = {}, 0
        self.assertEqual(self.run_tool(), 0, self.log)
        self.assertEqual((self.events, "the standby has no VM" in self.log), ([], True))

    def test_a_slot_without_a_machine_goes_too(self):
        """Compute made none for it, so it holds no key and has nothing to hand over."""
        self.machines[B].update(id=None, status=None)
        self.assertEqual(self.run_tool(), 0, self.log)
        self.assertEqual(self.changes(), [(0, "add-metadata", A, MARK), (900, "delete-instances", f"--instances={A},{B}"),
                                          (900, "wait-until", "--stable", "--timeout=900")])
        for error, status in ("", 0), ("the deletion", 1), ("the list", 2):
            with self.subTest("none of the slots has a machine", error=error):
                self.setUp()
                for machine in self.machines.values():
                    machine.update(id=None, status=None)

                def group(arguments, error=error):
                    if error == "the deletion" and arguments[3] == "delete-instances" or error == "the list" and self.clock:
                        raise tool.relief.Failed("no answer")
                    return StandbyTests.group(self, arguments)

                self.group = group
                self.assertEqual(self.run_tool(), status, self.log)
                self.assertEqual([event[1] for event in self.events], [] if error else ["delete-instances", "wait-until"])

    def test_the_run_has_to_be_named(self):
        for run in (), ("--run-id", "the last"), ("--run", RUN):
            with self.subTest(run), self.assertRaises(SystemExit) as end:
                self.run_tool(run=run)
            self.assertEqual((end.exception.code, self.events), (2, []))

    def test_who_may_not_go(self):
        only_a_link = {"status": scaler("OFF")["status"]}
        for label, words, change in (
            ("customers reach it by the balancer", "behind the balancer",
             {"backends": [f"{PROJECT}/regions/us-central1/instanceGroups/{tool.GROUP}"]}),
            ("somebody resizes it", f"the size of the group reads 3 and it lists {[A, B]}", {"size": 3}),
            ("its autoscaler can add a machine", "does not read as off", {"described": scaler("ONLY_SCALE_OUT")}),
            ("its autoscaler has no mode", "does not read as off", {"described": {**only_a_link, "autoscaler": {}}}),
            ("its autoscaler is only named", "does not read as off", {"described": only_a_link}),
            ("a key would go with it", f"epoch {TWO}: 1 of the gateways that stay hold its key", {"holds": {
                **self.holds, A: {ONE, TWO}, B: {ONE, TWO}, "quill-enclave-mig-eu-3": {ONE, TWO}}}),
            ("a machine gives no answer", f"{B} is to go and gives no signed answer", {"silent": {B}}),
            ("the project's list leaves a machine out", f"{B} is in the group and not in the list", {"unlisted": {B}}),
            ("the group does not list a machine", "['tr-central-bc-standby-cccc'] are named like the group's VMs",
             {"strangers": [{"name": f"{tool.GROUP}-cccc", "zone": "a/us-central1-b", "id": "10"}]}),
        ):
            with self.subTest(label):
                self.setUp()
                for name, value in change.items():
                    setattr(self, name, value)
                self.assert_refused(words)
        for label, words, change in (
            ("DNS could name it", f"{B} has other network tags", {"tags": ["quill-enclave"]}),
            ("DNS could name it as well", f"{B} has other network tags", {"tags": [tool.TAG, "quill-enclave"]}),
            ("its machine is being made", f"{B} is in the group and not in the list", {"id": None}),
            ("another machine has its name", f"{B} is in the group and not in the list", {"status": None, "zone": "us-central1-a"}),
        ):
            with self.subTest(label):
                self.setUp()
                if label == "another machine has its name":
                    self.strangers = [{"name": B, "zone": "a/us-central1-c", "id": "9"}]
                    self.unlisted = {B}
                self.machines[B].update(change)
                self.assert_refused(words)
        with self.subTest("it is in the inventory"), mock.patch.dict(gate.REGIONS, {"us-central1": tool.GROUP}):
            self.setUp()
            self.assert_refused("is in the inventory")
        with self.subTest("the balancer cannot be read"):
            self.setUp()
            self.cloud = lambda arguments, timeout=None: (
                [] if arguments == ["backend-services", "list"] else StandbyTests.cloud(self, arguments, timeout))
            self.assert_refused("backend services could not be read")

    def test_a_machine_that_the_first_proof_was_not_about(self):
        for label, at_first, change in (
            ("one that a slot has got since", {"id": None, "status": None}, {"id": "10", "status": "RUNNING"}),
            ("one that was made anew", {}, {"id": "10"}),
            ("one that is gone", {}, {"id": None, "status": None}),
        ):
            with self.subTest(label):
                self.setUp()
                self.machines[A]["mark"] = "release:7"  # it would be taken away next
                self.machines[B].update(at_first)
                self.after_look[1] = lambda change=change: self.machines[B].update(change)
                self.assert_refused("Unfit: the group has other VMs now than in the first proof")
                # The same between two looks of the proof that none is draining, and of the one that all are. It says what is wanted.
                for wanted, assert_ended in (0, self.assert_refused), (1, self.assert_failed):
                    self.setUp()
                    self.machines[B].update(at_first)
                    self.draining, self.reads_nothing = {A: 1 - wanted, B: 0}, {A, B}
                    self.meanwhile[PAUSE] = lambda change=change, wanted=wanted: (
                        self.machines[B].update(change), self.draining.update({A: wanted, B: wanted}))
                    assert_ended("Unfit: the group has other VMs now than in the first proof")
                    self.assertEqual(self.clock, PAUSE)

    def test_a_group_without_an_autoscaler_can_go(self):
        self.described = {"status": {"isStable": True}}
        self.assertEqual(self.run_tool(), 0, self.log)

    def test_a_machine_of_the_standby_never_counts_as_one_that_stays(self):
        """One that the group did not list yet when the tool began. It holds the key, but it is to go as well."""
        lists = [1]

        def at_first_one(arguments):
            answer = StandbyTests.group(self, arguments)
            return json.dumps(json.loads(answer)[:lists.pop() if lists else 2]) if arguments[3] == "list-instances" else answer

        self.group, self.size = at_first_one, 1
        for name in A, B, "quill-enclave-mig-eu-3":
            self.holds[name] = {ONE, TWO}
        self.assert_refused(f"epoch {TWO}: 1 of the gateways that stay hold its key")

    def test_everything_is_asked_again_after_the_hand_over(self):
        def another_name():
            self.machines = {A: self.machines[A], B[:-1] + "c": self.machines[B]}

        for label, words, change in (
            ("a key", f"epoch {TWO}: 0 of the gateways that stay hold its key",
             lambda: self.holds.update({A: {ONE, TWO}, B: {ONE, TWO}})),
            ("the balancer", "behind the balancer",
             lambda: self.backends.append(f"{PROJECT}/regions/us-central1/instanceGroups/{tool.GROUP}")),
            ("the autoscaler", "does not read as off", lambda: self.described.update(scaler("ON"))),
            ("the tags", f"{A} has other network tags", lambda: self.machines[A].update(tags=["quill-enclave"])),
            ("the project's list", f"{A} is in the group and not in the list", lambda: self.unlisted.add(A)),
            ("an answer", f"{A} gave a signed answer earlier in this run and gives none now", lambda: self.silent.add(A)),
            ("a machine that was made anew", f"{B} has said that it is not draining", lambda: self.machines[B].update(id="10", mark=None)),
            ("a machine under another name", f"the group does not list {[B]}", another_name),
        ):
            with self.subTest(label):
                self.setUp()
                self.meanwhile[tool.HAND_OVER_SECONDS] = change
                self.assert_failed(words)

    def test_who_serves_is_asked_after_the_last_proof(self):
        for label, words, change in (
            ("the balancer", "behind the balancer",
             lambda: self.backends.append(f"{PROJECT}/regions/us-central1/instanceGroups/{tool.GROUP}")),
            ("the autoscaler", "does not read as off", lambda: self.described.update(scaler("ON"))),
            ("the tags", f"{A} has other network tags", lambda: self.machines[A].update(tags=["quill-enclave"])),
            ("the project's list", f"{B} is in the group and not in the list", lambda: self.unlisted.add(B)),
            ("the mark", f"{[A]} are not the VMs that this run has marked", lambda: self.machines[A].update(mark=None)),
        ):
            with self.subTest(label):
                self.setUp()
                self.after_look[4] = change
                self.assert_failed(f"FAILED: Unfit: {words}" if label == "the mark" else words)
                self.assertEqual(self.looks(), [0, 0, 0, 900])

    def test_a_key_that_an_earlier_look_has_seen_counts_until_its_window_ends(self):
        """Those that hold it give no answer any more when it matters."""
        holders = "quill-enclave-mig-eu-3", "quill-enclave-mig-ue-4"
        for seconds, status, looks in (10**6, 1, [900, 930, 960, 990, 1020]), (901, 0, [900, 930]), (900, 0, [900]):
            with self.subTest(seconds):
                self.setUp()
                self.open_until[TWO] = NOW + seconds
                self.holds.update(dict.fromkeys(holders, {ONE, TWO}))
                self.meanwhile[tool.HAND_OVER_SECONDS] = lambda: self.silent.update(holders)
                self.assertEqual(self.run_tool(), status, self.log)
                self.assertEqual(self.looks()[3:], looks)
                self.assertEqual(self.log.count(f"] epoch {TWO}: 0 of the gateways that stay hold its key"), len(looks) - (not status))

    def test_the_time_begins_when_all_have_read_the_mark(self):
        self.after_look[2] = lambda: self.reads_nothing.add(B)
        self.meanwhile[PAUSE] = self.reads_nothing.clear
        self.assertEqual(self.run_tool(), 0, self.log)
        self.assertEqual(self.looks(), [0, 0, 0, 30, 930])
        self.assertEqual(self.changes()[-2], (930, "delete-instances", f"--instances={A},{B}"))

    def test_a_gateway_that_does_not_read_the_mark_stays(self):
        self.reads_nothing = {B}
        self.assert_failed(f"NotProven: {B} has said that it is not draining")
        self.assertNotIn(f"{A} has said", self.log)
        self.assertLess(self.clock, tool.HAND_OVER_SECONDS)

    def test_a_gateway_that_has_stopped_to_drain_stays(self):
        """It had no fifteen minutes since then, whatever it says next. Its silence is another matter."""
        def begins_anew():
            self.reads_nothing, self.draining[B] = {B}, 0

        for arguments in (), ("--silent", "true"):
            for then in self.reads_nothing.clear, lambda: self.silent.add(B):
                with self.subTest(arguments):
                    self.setUp()
                    self.meanwhile[tool.HAND_OVER_SECONDS], self.meanwhile[PAUSE] = begins_anew, lambda then=then: (
                        then(), self.reads_nothing.clear())
                    self.assert_failed(f"NotProven: {B} has said that it is not draining", *arguments)

    def test_who_answers_does_so_in_all_proofs_or_in_none(self):
        """Otherwise nobody can tell whether it had its fifteen minutes. This is about `silent`: without it all have to answer."""
        for times in itertools.product((True, False), repeat=4):
            with self.subTest(times):
                self.setUp()
                self.answers_in[B] = {proof for proof, answers in enumerate(times, 1) if answers}
                stops = next((proof for proof, answers in enumerate(times, 1) if answers != times[0]), None)
                self.assertEqual(self.run_tool("--silent", "true"), {None: 0, 2: 2, 3: 1, 4: 1}[stops], self.log)
                self.assertEqual(self.proofs, stops or 4)
                if stops:
                    self.assertIn(f"NotProven: {B} gave a signed answer earlier in this run and gives none now" if times[0]
                                  else f"NotProven: {B} gave no signed answer earlier in this run, or has started anew", self.log)

    def test_a_gateway_that_has_started_anew_stops_the_run(self):
        """What it does now may have begun a moment ago, although it says that it is draining."""
        for look, status in (1, 2), (2, 1), (3, 1), (4, 0):
            with self.subTest(look):
                self.setUp()
                self.after_look[look] = lambda: self.boots.update({B: "a new one"})
                self.assertEqual(self.run_tool(), status, self.log)
                self.assertEqual(f"NotProven: {B} gave no signed answer earlier in this run, or has started anew" in self.log, bool(status))
        with self.subTest("the next run would not know of the key"):
            self.setUp()
            self.holds[B], self.answers_in[B] = {TWO}, {4}
            self.assert_failed(f"has started anew since; epoch {TWO}: 0 of the gateways that stay hold its key, "
                               "2 are needed until 2027-01-26T21:46:40Z", "--silent", "true")
            self.assertIn("not with --silent true while too few hold a key", self.log)
        with self.subTest("between two looks of one proof"):
            self.setUp()
            self.reads_nothing = {A}
            self.meanwhile[PAUSE] = lambda: self.boots.update({B: "a new one"})
            self.assert_failed("or has started anew")
            self.assertEqual(self.looks(), [0, 0, 0, 30])

    def test_an_earlier_mark_has_to_be_forgotten_first(self):
        """Batch workers count a mark from its first reading, and only for two hours."""
        def earlier_run(marks):
            self.setUp()
            self.draining = {A: 1, B: 1}
            for name in marks:
                self.machines[name]["mark"] = "release:7"

        earlier_run([A])
        self.reads_nothing = {A, B}
        self.meanwhile[PAUSE] = self.reads_nothing.clear  # what they have not noticed in the first look
        self.assertEqual(self.run_tool(), 0, self.log)
        self.assertEqual(self.events[1:8], [
            (0, "remove-metadata", A, "--keys=tr-sealing-drain"), (0, "asked", 6), (30, "asked", 6),
            (30, "add-metadata", A, MARK), (30, "add-metadata", B, MARK), (30, "asked", 6), (30 + 900, "asked", 6)])
        # One that never notices could take new work again, although it says that it is draining. An earlier
        # run can have ended after it took the marks away, so a gateway without one is asked as well.
        for marks, assert_ended in (([A, B], lambda words: self.assert_failed(words, changes=["remove-metadata"])),
                                    ([], self.assert_refused)):
            with self.subTest(marks=marks):
                earlier_run(marks)
                self.reads_nothing = {B}
                assert_ended(f"NotProven: {B} has said that it is draining")
                self.assertNotIn(f"{A} has said", self.log)

    def test_only_a_machine_that_this_run_has_marked_goes(self):
        """Also when a person lets go what gives no answer: that is no word on a machine which had no time."""
        other, lost = "the group has other VMs now than in the first proof", f"{[B]} are not the VMs that this run has marked"
        for label, words, at_first, change in (
            ("one that a slot has got since", other, {"id": None, "status": None}, {"id": "10", "status": "RUNNING"}),
            ("one that was made anew", other, {}, {"id": "10", "mark": None}),
            ("one that was made anew with the mark", other, {}, {"id": "10"}),
            ("one that has lost the mark", lost, {}, {"mark": None}),
            ("one that another run has marked", lost, {}, {"mark": "release:7"}),
        ):
            with self.subTest(label):
                self.setUp()
                self.machines[B].update(at_first)
                self.silent = {B}
                self.meanwhile[tool.HAND_OVER_SECONDS] = lambda change=change: self.machines[B].update(change)
                self.assert_failed(f"Unfit: {words}", "--silent", "true")
        with self.subTest("one that was made anew with the mark after the last proof"):
            self.setUp()
            self.after_look[4] = lambda: self.machines[B].update(id="10")
            self.assert_failed(f"Unfit: {lost}")

    def test_a_person_can_let_a_silent_gateway_go(self):
        self.silent = {B}
        self.assertEqual(self.run_tool("--silent", "true"), 0, self.log)
        # Each of the four times it is asked five times, thirty seconds apart.
        self.assertEqual(self.looks(), [start + 30 * look for start in (0, 120, 240, 360 + 900) for look in range(5)])
        self.assertEqual(self.changes()[-2], (1380, "delete-instances", f"--instances={A},{B}"))

    def test_a_failure_after_the_first_try_to_change_something_says_so(self):
        def fail(verb):
            def cloud(arguments, timeout=None):
                if arguments[1] == verb:
                    raise subprocess.CalledProcessError(1, "gcloud")
                return StandbyTests.cloud(self, arguments, timeout)
            return cloud

        for words, earlier, change in (
            ("CalledProcessError", None, {"cloud": fail("add-metadata")}),
            ("CalledProcessError", "release:7", {"cloud": fail("remove-metadata")}),
            (f"Unfit: the group still lists {[A, B]}", None, {"group": lambda arguments: (
                "" if arguments[3] == "delete-instances" else StandbyTests.group(self, arguments))}),
        ):
            with self.subTest(words, earlier=earlier), mock.patch.multiple(self, **change):
                self.setUp()
                self.machines[A]["mark"] = earlier
                self.assertEqual(self.run_tool(), 1)
                self.assertIn(f"FAILED: {words}", self.log)
                self.assertIn("Run this again", self.log)
                self.assertNotIn("nothing was changed", self.log)

    def test_a_list_that_cannot_be_read_is_refused(self):
        """Whichever it is, before the first mark: the group's own, or the project's, which three steps ask for."""
        def group(arguments):
            raise tool.relief.Failed("not found")

        with mock.patch.multiple(self, group=group):
            self.assert_refused("Failed: not found")
        for reads in range(3):
            with self.subTest(reads):
                self.setUp()
                left = [None] * reads

                def cloud(arguments, timeout=None, left=left):
                    if arguments[:2] == ["instances", "list"] and (not left or left.pop()):
                        raise subprocess.CalledProcessError(1, "gcloud")
                    return StandbyTests.cloud(self, arguments, timeout)

                with mock.patch.multiple(self, cloud=cloud):
                    self.assert_refused("no look could be made" if reads == 1 else "CalledProcessError")

    def test_the_standby_is_the_one_that_is_staged(self):
        self.assertEqual((tool.GROUP, tool.REGION, tool.TAG),
                         (stage_central_bc.NEW, stage_central_bc.REGION, stage_central_bc.TAG))


if __name__ == "__main__":
    unittest.main()
