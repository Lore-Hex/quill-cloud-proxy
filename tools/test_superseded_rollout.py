#!/usr/bin/env python3
"""Offline tests for gateway release trains (tools/superseded_rollout.py)."""
from __future__ import annotations

import importlib.util
import re
import sys
import subprocess
from unittest.mock import call, patch
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("superseded_rollout", ROOT / "tools/superseded_rollout.py")
train = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = train
SPEC.loader.exec_module(train)

WORKFLOW = ROOT / ".github/workflows/deploy-enclave-gcp.yml"
A, B, C = "a" * 40, "b" * 40, "c" * 40


def run(run_id, number, sha, status="pending", conclusion=None, event="push", branch="main"):
    return {"id": run_id, "run_number": number, "head_sha": sha, "status": status,
            "conclusion": conclusion, "event": event, "head_branch": branch}


ROLLED = {"train": "success", "build-and-release": "success", "rollout": "success"}
# Promoted us-central1, then a later region failed: the newer commit serves.
PARTIAL = {"train": "success", "build-and-release": "success",
           "rollout": {"conclusion": "failure", "steps": [
               {"name": "Canary gate — watch us-central1 only (post-stable)", "conclusion": "success"},
               {"name": train.PRIMARY_PROMOTION_STEP, "conclusion": "success"},
               {"name": "Roll Europe GCP MIG", "conclusion": "failure"}]}}
# Failed its us-central1 canary: recovered, nothing promoted.
CANARY_FAILED = {"train": "success", "build-and-release": "success",
                 "rollout": {"conclusion": "failure", "steps": [
                     {"name": train.PRIMARY_PROMOTION_STEP, "conclusion": "skipped"}]}}
# Built, then stopped where every new image waits for approval.
WAITS = {"conclusion": "failure", "steps": [{"name": train.ADMISSION_STEP, "conclusion": "failure"}]}
AT_ADMISSION = {"train": "success", "build-and-release": "success", "admit-cloud": WAITS, "rollout": "skipped"}
# Approved, then a later step of the same job failed.
APPROVED_THEN_FAILED = {"conclusion": "failure", "steps": [
    {"name": train.ADMISSION_STEP, "conclusion": "success"},
    {"name": "Reserve GCP across both repositories", "conclusion": "failure"}]}
SKIPPED = {"train": "success", "build-and-release": "skipped", "rollout": "skipped"}


class FakeGitHub:
    """Commit graph A -> B -> C on main unless told otherwise.

    `runs` may be a list of listings, returned in turn (the last repeats), to
    model the run list changing between passes. `jobs` maps run id to its job
    conclusions, or to a list of them, one per attempt; a value may be a dict
    with `conclusion` and `steps`. A completed run without an entry is a
    failed rollout. `yields` maps a run id to the run its train skipped for.
    """

    def __init__(self, runs, ci=None, order=(A, B, C), main=C, fail=None, jobs=None, yields=None):
        self.listings = runs if runs and isinstance(runs[0], list) else [runs]
        self.ci_states = ci or {}
        self.order, self.main, self.fail = list(order), main, fail
        self.job_map = jobs or {}
        self.yields = yields or {}
        self.job_runs = {}
        self.calls = []
        self.reruns = []

    def runs(self, workflow):
        self.calls.append(("runs", workflow))
        if self.fail == "runs":
            raise train.Unknown("listing failed")
        if self.fail == "keyerror":
            raise KeyError("workflow_runs")
        return self.listings.pop(0) if len(self.listings) > 1 else self.listings[0]

    def jobs(self, run_id):
        self.calls.append(("jobs", run_id))
        if self.fail == "typeerror":
            raise TypeError("'NoneType' object is not subscriptable")
        spec = self.job_map.get(run_id, {"rollout": "failure"})
        jobs = []
        for attempt, conclusions in enumerate(spec if isinstance(spec, list) else [spec], 1):
            for name, value in conclusions.items():
                job_id = run_id * 1000 + len(jobs)
                self.job_runs[job_id] = run_id
                if isinstance(value, dict):
                    jobs.append({"id": job_id, "name": name, "run_attempt": attempt,
                                 "conclusion": value["conclusion"], "steps": value.get("steps", [])})
                else:
                    jobs.append({"id": job_id, "name": name, "run_attempt": attempt, "conclusion": value, "steps": []})
        return jobs

    def job_log(self, job_id):
        run_id = self.job_runs[job_id]
        target = self.yields.get(run_id)
        return "superseded: ...\n" + (f"train-yielded-to-run={target}\n" if target else "")

    def compare(self, base, head):
        self.calls.append(("compare", base, head))
        if self.fail == "compare":
            raise train.Unknown("compare failed")
        head = self.main if head == "main" else head
        if base not in self.order or head not in self.order:
            return "diverged"
        i, j = self.order.index(base), self.order.index(head)
        return "identical" if i == j else ("ahead" if j > i else "behind")

    def ci(self, sha):
        self.calls.append(("ci", sha))
        states = self.ci_states.get(sha, ("completed", "success"))
        if isinstance(states, list):
            return states.pop(0) if len(states) > 1 else states[0]
        return states

    def rerun(self, run_id):
        self.reruns.append(run_id)


def decide(github, sha=A, event="push", run_id=10, clock=None, **kwargs):
    clock = clock if clock is not None else [0.0]

    def sleep(seconds):
        clock[0] += seconds

    return train.decide(github, "deploy-enclave-gcp.yml", run_id, sha, event,
                        sleep=sleep, monotonic=lambda: clock[0], **kwargs)


def rescue(github, sha=C, run_id=12, event="push", proceed="true", rollout="failure"):
    return train.rescue(github, "deploy-enclave-gcp.yml", run_id, sha, event, proceed, rollout)


class TrainTests(unittest.TestCase):
    def test_older_run_skips_for_newer_queued_green_descendant(self):
        github = FakeGitHub([run(12, 3, C), run(11, 2, B), run(10, 1, A, "in_progress")])
        decision = decide(github)
        self.assertFalse(decision.proceed)
        self.assertIn("queued run 12", decision.reason)  # newest successor is named

    def test_newest_run_proceeds_and_carries_the_train(self):
        github = FakeGitHub([run(12, 3, C, "in_progress"), run(11, 2, B, "completed", "success"),
                             run(10, 1, A, "completed", "success")], jobs={11: SKIPPED, 10: SKIPPED})
        self.assertTrue(decide(github, sha=C, run_id=12).proceed)

    def test_manual_dispatch_never_skips(self):
        github = FakeGitHub([run(12, 3, C), run(10, 1, A, "in_progress", event="workflow_dispatch")])
        decision = decide(github, event="workflow_dispatch")
        self.assertTrue(decision.proceed)
        self.assertEqual(github.calls, [])

    def test_queued_dispatch_is_not_a_successor(self):
        github = FakeGitHub([run(12, 3, C, event="workflow_dispatch"), run(10, 1, A, "in_progress")])
        self.assertTrue(decide(github).proceed)

    def test_red_successor_is_not_yielded_to(self):
        github = FakeGitHub([run(12, 3, C), run(10, 1, A, "in_progress")], ci={C: ("completed", "failure")})
        self.assertTrue(decide(github).proceed)

    def test_falls_back_to_an_older_green_successor_when_the_newest_is_red(self):
        github = FakeGitHub([run(12, 3, C), run(11, 2, B), run(10, 1, A, "in_progress")],
                            ci={C: ("completed", "failure")})
        decision = decide(github)
        self.assertFalse(decision.proceed)
        self.assertIn("queued run 11", decision.reason)

    def test_successor_ci_still_running_is_awaited_then_used(self):
        github = FakeGitHub([run(12, 3, C), run(10, 1, A, "in_progress")],
                            ci={C: [("in_progress", None), ("completed", "success")]})
        self.assertFalse(decide(github).proceed)

    def test_successor_ci_that_never_finishes_means_proceed(self):
        github = FakeGitHub([run(12, 3, C), run(10, 1, A, "in_progress")], ci={C: ("in_progress", None)})
        self.assertTrue(decide(github, ci_wait=120).proceed)

    def test_successor_without_any_ci_run_means_proceed(self):
        github = FakeGitHub([run(12, 3, C), run(10, 1, A, "in_progress")], ci={C: None})
        self.assertTrue(decide(github, ci_wait=60).proceed)

    def test_all_ci_waiting_shares_one_deadline(self):
        # Review probe S2: two successors with pending CI used to wait 30 min each.
        d = "d" * 40
        clock = [0.0]
        github = FakeGitHub([run(13, 4, d), run(12, 3, C), run(10, 1, A, "in_progress")],
                            ci={d: ("in_progress", None), C: ("in_progress", None)},
                            order=(A, B, C, d), main=d)
        decision = decide(github, clock=clock, ci_wait=1800)
        self.assertTrue(decision.proceed)
        self.assertLessEqual(clock[0], 1800)

    def test_run_list_is_reread_after_waiting_for_ci(self):
        # Review probe S3: a successor cancelled during the wait was still yielded to.
        github = FakeGitHub([[run(12, 3, C), run(10, 1, A, "in_progress")],
                             [run(12, 3, C, "completed", "cancelled"), run(10, 1, A, "in_progress")]],
                            ci={C: [("in_progress", None), ("completed", "success")]})
        self.assertTrue(decide(github).proceed)
        self.assertEqual(sum(1 for call in github.calls if call[0] == "runs"), 2)

    def test_non_descendant_newer_run_is_not_a_successor(self):
        # A newer run for an ancestor of this commit (still on main) would not
        # ship this commit, so it cannot carry the train.
        github = FakeGitHub([run(12, 3, B), run(10, 1, A, "in_progress")], order=(B, A, C))
        self.assertTrue(decide(github).proceed)
        diverged = FakeGitHub([run(12, 3, "d" * 40), run(10, 1, A, "in_progress")])
        self.assertTrue(decide(diverged).proceed)

    def test_successor_no_longer_on_main_is_not_used(self):
        github = FakeGitHub([run(12, 3, C), run(10, 1, A, "in_progress")], main=B)
        self.assertTrue(decide(github).proceed)

    def test_newer_rolled_out_descendant_prevents_a_rollback(self):
        github = FakeGitHub([run(12, 3, C, "completed", "success", event="workflow_dispatch"),
                             run(10, 1, A, "in_progress")], jobs={12: ROLLED})
        decision = decide(github)
        self.assertFalse(decision.proceed)
        self.assertIn("roll the gateway back", decision.reason)

    def test_rolled_out_but_failed_later_is_still_a_rollback_risk(self):
        github = FakeGitHub([run(12, 3, C, "completed", "failure"), run(10, 1, A, "in_progress")],
                            jobs={12: {**ROLLED, "finalize-trust-artifacts": "failure"}})
        self.assertFalse(decide(github).proceed)

    def test_train_skipped_newer_run_is_not_delivered(self):
        # Review probe S1: a skipped run concludes success but shipped nothing.
        github = FakeGitHub([run(12, 3, C, "completed", "failure"), run(11, 2, B, "completed", "success"),
                             run(10, 1, A, "in_progress")], jobs={11: SKIPPED, 12: {"rollout": "failure"}})
        decision = decide(github)
        self.assertTrue(decision.proceed, decision.reason)

    def test_failed_or_cancelled_newer_runs_are_not_successors(self):
        github = FakeGitHub([run(12, 3, C, "completed", "failure"), run(11, 2, B, "completed", "cancelled"),
                             run(10, 1, A, "in_progress")])
        self.assertTrue(decide(github).proceed)

    def test_older_runs_and_same_commit_reruns_are_ignored(self):
        github = FakeGitHub([run(10, 5, A, "in_progress"), run(9, 4, A), run(8, 3, B)], order=(B, A, C))
        self.assertTrue(decide(github).proceed)

    def test_other_branches_are_ignored(self):
        github = FakeGitHub([run(12, 3, C, branch="feature"), run(10, 1, A, "in_progress")])
        self.assertTrue(decide(github).proceed)

    def test_unreadable_or_unexpected_evidence_means_proceed(self):
        for fail in ("runs", "compare", "keyerror", "typeerror"):
            with self.subTest(fail=fail):
                github = FakeGitHub([run(12, 3, C, "completed", "success"), run(10, 1, A, "in_progress")],
                                    fail=fail)
                self.assertTrue(decide(github).proceed)

    def test_own_run_missing_from_listing_means_proceed(self):
        github = FakeGitHub([run(12, 3, C)])
        self.assertTrue(decide(github).proceed)


class GitHubClientTests(unittest.TestCase):
    def test_jobs_reads_every_attempt_across_pages(self):
        import json as _json
        import subprocess as _subprocess
        from unittest import mock
        pages = {1: {"total_count": 3, "jobs": [{"name": "rollout", "run_attempt": 1, "conclusion": "success"},
                                                {"name": "rollout", "run_attempt": 2, "conclusion": "cancelled"}]},
                 2: {"total_count": 3, "jobs": [{"name": "train", "run_attempt": 2, "conclusion": "success"}]}}
        paths = []

        def fake_run(args, **kwargs):
            path = args[-1]
            paths.append(path)
            page = int(path.rsplit("page=", 1)[1])
            return _subprocess.CompletedProcess(args, 0, _json.dumps(pages[page]), "")

        with mock.patch.object(train.subprocess, "run", side_effect=fake_run):
            jobs = train.GitHub("Lore-Hex/quill-cloud-proxy").jobs(8)
        self.assertEqual(len(jobs), 3)
        self.assertTrue(all("filter=all" in path for path in paths))
        self.assertTrue(train.rolled_out(type("G", (), {"jobs": lambda self, _id: jobs})(), 8))


class RescueTests(unittest.TestCase):
    """The run others skipped for re-runs the newest of them if it did not roll out."""

    def listing(self):
        runs = [run(12, 3, C, "in_progress"), run(11, 2, B, "completed", "success"),
                run(10, 1, A, "completed", "success"), run(9, 0, "e" * 40, "completed", "success")]
        return runs

    def github(self, jobs=None, yields=None, **kwargs):
        return FakeGitHub(self.listing(), order=("e" * 40, A, B, C),
                          jobs=jobs or {11: SKIPPED, 10: SKIPPED, 9: ROLLED, 12: CANARY_FAILED},
                          yields=yields or {11: 12, 10: 12}, **kwargs)

    def test_successor_failing_before_any_promotion_reruns_the_newest_run_that_yielded(self):
        # Build, trust publication and Batch grant failures leave rollout skipped; a failed us-central1 canary fails it.
        for result in ("skipped", "failure", ""):
            with self.subTest(rollout=result):
                github = self.github()
                self.assertIn("re-ran run 11", rescue(github, rollout=result))
                self.assertEqual(github.reruns, [11])

    def test_a_run_waiting_for_approval_rescues_nothing(self):
        # 2026-12-27: 7a847970 stopped at admission as every release does; the
        # rescue re-ran a3919f55, which blocked the approval of a newer run.
        github = self.github(jobs={11: SKIPPED, 10: SKIPPED, 9: ROLLED, 12: AT_ADMISSION})
        self.assertIn("waits for approval", rescue(github, rollout="skipped"))
        self.assertEqual(github.reruns, [])

    def test_rerunning_only_the_rescue_job_still_sees_the_wait_for_approval(self):
        github = self.github(jobs={11: SKIPPED, 10: SKIPPED, 9: ROLLED,
                                   12: [AT_ADMISSION, {"rescue-skipped": "in_progress"}]})
        self.assertIn("waits for approval", rescue(github, rollout="skipped"))
        self.assertEqual(github.reruns, [])

    def test_a_failure_after_approval_still_rescues(self):
        # Re-running the failed jobs gives only those a second attempt.
        for name, second in (("later admission step", {"admit-cloud": APPROVED_THEN_FAILED, "rollout": "skipped"}),
                             ("canary", {"admit-cloud": "success", "rollout": CANARY_FAILED["rollout"]})):
            with self.subTest(name):
                github = self.github(jobs={11: SKIPPED, 10: SKIPPED, 9: ROLLED, 12: [AT_ADMISSION, second]})
                self.assertIn("re-ran run 11", rescue(github, rollout="failure"))
                self.assertEqual(github.reruns, [11])

    def test_a_failure_before_admission_still_rescues(self):
        github = self.github(jobs={11: SKIPPED, 10: SKIPPED, 9: ROLLED,
                                   12: {"train": "success", "build-and-release": "failure",
                                        "admit-cloud": "skipped", "rollout": "skipped"}})
        self.assertIn("re-ran run 11", rescue(github, rollout="skipped"))

    def test_a_skipped_run_whose_rescue_job_was_rerun_still_counts_as_skipped(self):
        github = self.github(jobs={11: [SKIPPED, {"rescue-skipped": "success"}], 10: SKIPPED, 9: ROLLED,
                                   12: CANARY_FAILED})
        self.assertIn("re-ran run 11", rescue(github))
        self.assertEqual(github.reruns, [11])

    def test_rolled_out_run_rescues_nothing(self):
        github = self.github()
        rescue(github, rollout="success")
        self.assertEqual(github.reruns, [])

    def test_a_run_that_was_itself_skipped_rescues_nothing(self):
        github = self.github()
        rescue(github, proceed="false", rollout="skipped")
        self.assertEqual(github.reruns, [])

    def test_dispatch_rescues_nothing(self):
        github = self.github()
        rescue(github, event="workflow_dispatch")
        self.assertEqual(github.reruns, [])

    def test_stops_at_the_last_rollout(self):
        github = self.github(jobs={11: ROLLED, 10: SKIPPED, 9: ROLLED, 12: CANARY_FAILED})
        self.assertIn("rolled out", rescue(github))
        self.assertEqual(github.reruns, [])

    def test_failed_older_runs_are_passed_over_for_an_older_skipped_one(self):
        github = self.github(jobs={11: {"train": "success", "build-and-release": "failure"}, 10: SKIPPED, 9: ROLLED,
                                   12: CANARY_FAILED})
        github.listings[0][1]["conclusion"] = "failure"
        self.assertIn("re-ran run 10", rescue(github))
        self.assertEqual(github.reruns, [10])

    def test_older_run_already_queued_again_is_left_to_decide(self):
        github = self.github()
        github.listings[0][1]["status"] = "queued"
        self.assertIn("queued or running", rescue(github))
        self.assertEqual(github.reruns, [])

    def test_skipped_run_that_is_not_an_ancestor_is_ignored(self):
        # Run 11 is older but built a commit newer than this run's (still on
        # main): re-running it would not ship what skipped for this run.
        f = "f" * 40
        github = FakeGitHub([run(12, 3, C, "in_progress"), run(11, 2, f, "completed", "success"),
                             run(10, 1, A, "completed", "success")], order=(A, C, f), main=f,
                            jobs={11: SKIPPED, 10: SKIPPED}, yields={11: 12, 10: 12})
        self.assertIn("re-ran run 10", rescue(github))

    def test_a_cancelled_run_rescues_nothing_so_one_cancel_stops_the_chain(self):
        # Review P1: cancelling a rescued re-run used to re-run the next older
        # run, so an operator had to cancel once per skipped run.
        github = self.github()
        self.assertIn("cancelled", rescue(github, rollout="cancelled"))
        self.assertEqual(github.reruns, [])
        rescue_job = yaml.safe_load(WORKFLOW.read_text())["jobs"]["rescue-skipped"]
        self.assertIn("!cancelled()", rescue_job["if"])
        self.assertNotIn("always()", rescue_job["if"])

    def test_only_a_run_that_yielded_to_this_run_is_rerun(self):
        # Run 11 skipped for some other run; run 10 skipped for this one.
        github = self.github(yields={11: 99, 10: 12})
        self.assertIn("re-ran run 10", rescue(github))
        self.assertEqual(github.reruns, [10])
        nobody = self.github(yields={11: 99, 10: 98})
        self.assertIn("run 9 rolled out", rescue(nobody))
        self.assertEqual(nobody.reruns, [])

    def test_a_dispatch_rollout_ends_the_walk(self):
        github = self.github(jobs={11: ROLLED, 10: SKIPPED, 9: ROLLED, 12: CANARY_FAILED})
        github.listings[0][1]["event"] = "workflow_dispatch"
        self.assertIn("run 11 rolled out", rescue(github))
        self.assertEqual(github.reruns, [])

    def test_rollout_in_an_earlier_attempt_still_counts(self):
        # Review P2: B rolled out in attempt 1; an operator re-ran it and
        # attempt 2 was cancelled. The latest-attempt view called B "not rolled
        # out", so rescue re-ran A and A's decide deployed it over live B.
        github = FakeGitHub([run(8, 2, B, "completed", "cancelled"), run(7, 1, A, "completed", "success")],
                            jobs={8: [ROLLED, {"train": "success", "build-and-release": "cancelled",
                                               "rollout": "skipped"}], 7: SKIPPED},
                            yields={7: 8}, main=B)
        self.assertIn("promoted at least one region", rescue(github, sha=B, run_id=8, rollout="skipped"))
        self.assertEqual(github.reruns, [])
        self.assertFalse(decide(github, sha=A, run_id=7).proceed)

    def test_a_partial_rollout_counts_as_rolled_out(self):
        # us-central1 promoted on B before Europe failed: never rescue A over it.
        github = self.github(jobs={11: SKIPPED, 10: SKIPPED, 9: ROLLED, 12: PARTIAL})
        self.assertIn("promoted at least one region", rescue(github, rollout="failure"))
        self.assertEqual(github.reruns, [])
        older = FakeGitHub([run(12, 3, C, "completed", "failure"), run(10, 1, A, "in_progress")], jobs={12: PARTIAL})
        self.assertFalse(decide(older).proceed)

    def test_the_rerun_then_deploys_its_own_commit(self):
        # After the rescue, run 11 decides again: run 12 failed, so it proceeds.
        github = FakeGitHub([run(12, 3, C, "completed", "failure"), run(11, 2, B, "queued"),
                             run(10, 1, A, "completed", "success")], jobs={12: {"rollout": "failure"}, 10: SKIPPED})
        self.assertTrue(decide(github, sha=B, run_id=11).proceed)


class JobLogReadTests(unittest.TestCase):
    def test_log_read_retries_then_returns_the_original_log(self):
        responses = [subprocess.CompletedProcess([], 1, "", "HTTP 503: log archive unavailable"),
                     subprocess.CompletedProcess([], 0, "train-yielded-to-run=12\n", "")]
        with patch.object(train.subprocess, "run", side_effect=responses) as command, \
                patch.object(train.time, "sleep") as sleep:
            self.assertEqual(train.GitHub("example/repo").job_log(1), "train-yielded-to-run=12\n")
        self.assertEqual(command.call_count, 2)
        self.assertEqual(command.call_args_list[0], command.call_args_list[1])
        self.assertEqual(command.call_args.kwargs["timeout"], 60)
        sleep.assert_called_once_with(20)

    LOG = ["gh", "api", "repos/example/repo/actions/jobs/1/logs"]
    OPTION = "--allow-escape-sequences"
    REFUSED = subprocess.CompletedProcess([], 1, "", "the response contains terminal escape sequences; "
                                          "pass --allow-escape-sequences to output it anyway\n")
    COLOURED = subprocess.CompletedProcess([], 0, "\x1b[36;1mrun\x1b[0m\ntrain-yielded-to-run=12\n", "")
    BUSY = subprocess.CompletedProcess([], 1, "", "HTTP 503: log archive unavailable")

    def read(self, github, responses, job=1):
        """What job_log says, the commands that it ran and its pauses."""
        with patch.object(train.subprocess, "run", side_effect=responses) as command, \
                patch.object(train.time, "sleep") as sleep:
            try:
                said = github.job_log(job)
            except train.Unknown as exc:
                said = exc
        return said, [c.args[0] for c in command.call_args_list], [c.args[0] for c in sleep.call_args_list]

    def test_a_log_with_colours_is_read_at_once(self):
        said, commands, pauses = self.read(train.GitHub("example/repo"), [self.REFUSED, self.COLOURED])
        self.assertEqual((said, pauses), (self.COLOURED.stdout, []))
        self.assertEqual(commands, [self.LOG, [*self.LOG, self.OPTION]])

    def test_a_refusal_is_not_one_of_the_three_tries(self):
        said, commands, pauses = self.read(train.GitHub("example/repo"),
                                           [self.BUSY, self.BUSY, self.REFUSED, self.COLOURED])
        self.assertEqual((said, pauses), (self.COLOURED.stdout, [20, 40]))
        self.assertEqual(commands, [self.LOG] * 3 + [[*self.LOG, self.OPTION]])

    def test_the_next_log_is_asked_for_with_the_option(self):
        github = train.GitHub("example/repo")
        self.read(github, [self.REFUSED, self.COLOURED])
        said, commands, pauses = self.read(github, [self.COLOURED], job=2)
        self.assertEqual((said, pauses), (self.COLOURED.stdout, []))
        self.assertEqual(commands, [["gh", "api", "repos/example/repo/actions/jobs/2/logs", self.OPTION]])

    def test_a_log_that_stays_unreadable_is_reported_by_its_last_failure(self):
        for last, why in ((self.REFUSED, "gh exit 1: the response contains terminal escape sequences"),
                          (subprocess.CompletedProcess([], 4, "", "HTTP 403: no"), "gh exit 4: HTTP 403: no")):
            with self.subTest(why=why):
                said, commands, pauses = self.read(train.GitHub("example/repo"), [self.REFUSED] * 3 + [last])
                self.assertIsInstance(said, train.Unknown)
                self.assertIn(why, str(said))
                self.assertEqual((commands, pauses), ([self.LOG] + [[*self.LOG, self.OPTION]] * 3, [20, 40]))

    def test_a_gh_that_does_not_name_the_option_is_called_as_before(self):
        said, commands, pauses = self.read(train.GitHub("example/repo"), [self.BUSY] * 3)
        self.assertIsInstance(said, train.Unknown)
        self.assertEqual((commands, pauses), ([self.LOG] * 3, [20, 40]))

    def test_the_marker_is_found_in_a_log_with_colours(self):
        github = train.GitHub("example/repo")
        jobs = [{"id": 1, "name": "train", "conclusion": "success"},
                {"id": 2, "name": "build-and-release", "conclusion": "skipped"}]
        with patch.object(github, "jobs", return_value=jobs), patch.object(train.time, "sleep") as sleep, \
                patch.object(train.subprocess, "run", side_effect=[self.REFUSED, self.COLOURED]) as command:
            self.assertEqual(train.yielded_to(github, 11), 12)
        self.assertEqual([c.args[0] for c in command.call_args_list], [self.LOG, [*self.LOG, self.OPTION]])
        sleep.assert_not_called()

    def test_log_read_retries_process_errors(self):
        responses = [subprocess.TimeoutExpired("gh", 60), OSError("unavailable"),
                     subprocess.CompletedProcess([], 0, "complete log", "")]
        with patch.object(train.subprocess, "run", side_effect=responses) as command, \
                patch.object(train.time, "sleep") as sleep:
            self.assertEqual(train.GitHub("example/repo").job_log(1), "complete log")
        self.assertEqual(command.call_count, 3)
        self.assertEqual(sleep.call_args_list, [call(20), call(40)])

    def test_final_log_failure_keeps_a_bounded_reason(self):
        failed = subprocess.CompletedProcess([], 1, "", "HTTP 503: log archive unavailable. " * 50)
        with patch.object(train.subprocess, "run", return_value=failed) as command, \
                patch.object(train.time, "sleep") as sleep:
            with self.assertRaises(train.Unknown) as caught:
                train.GitHub("example/repo").job_log(1)
        self.assertEqual(command.call_count, 3)
        self.assertEqual(sleep.call_args_list, [call(20), call(40)])
        prefix = "log of job 1: gh exit 1: "
        message = str(caught.exception)
        self.assertTrue(message.startswith(prefix + "HTTP 503: log archive unavailable."))
        self.assertEqual(len(message.removeprefix(prefix)), 240)
        self.assertTrue(message.endswith("..."))

    def test_final_log_failure_removes_credentials(self):
        examples = [
            ("Authorization: Bearer short-value", "short-value"),
            ('{"Authorization": "Basic short-value"}', "short-value"),
            ("proxy-authorization: Basic short-value", "short-value"),
            # A header line without a colon, as some verbose clients print it.
            ("> Authorization Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Bearer short-value", "short-value"),
            ("token short-value", "short-value"),
            ('{"access_token": "short-value"}', "short-value"),
            ("?token=short-value&next=1", "short-value"),
            ("GH_TOKEN=short-value", "short-value"),
            ("credential: 'short value'", "short value"),
            ("gh" + "p_" + "a" * 36, "a" * 36),
            ("github_" + "pat_" + "b" * 60, "b" * 60),
            ("eyJ" + "a" * 8 + "." + "b" * 8 + "." + "c" * 8, "b" * 8),
            ("a" * 36 + "." + "b" * 36 + "." + "c" * 36, "a" * 36),
            # A redirected log download names a signed storage address.
            ("Get \"https://logs.example.net/job/1?sv=2026&se=x&sig=ab%2Bcd%2Fef%3D\": EOF", "ab%2Bcd"),
            ("Get https://logs.example.net/job/1?urlSignature=signedvalue123 failed", "signedvalue123"),
        ]
        for detail, secret in examples:
            with self.subTest(detail=detail[:12]):
                failed = subprocess.CompletedProcess([], 1, "", "HTTP 503\n" + detail + "\ntry later")
                with patch.object(train.subprocess, "run", return_value=failed), \
                        patch.object(train.time, "sleep"):
                    with self.assertRaises(train.Unknown) as caught:
                        train.GitHub("example/repo").job_log(1)
                message = str(caught.exception)
                self.assertIn("HTTP 503", message)
                self.assertIn("[redacted]", message)
                self.assertNotIn(secret, message)
                self.assertNotIn("authorization", message.lower())
                self.assertNotIn("\n", message)

    def test_log_read_success_has_no_pause(self):
        with patch.object(train.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "log", "")) as command, \
                patch.object(train.time, "sleep") as sleep:
            self.assertEqual(train.GitHub("example/repo").job_log(1), "log")
        command.assert_called_once()
        sleep.assert_not_called()


def glob_regex(pattern):
    """GitHub Actions path filter semantics for the patterns this repo uses."""
    out = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.compile(out + "$")


def bot_committed_paths():
    """Every path a workflow's own bot commits stage with `git add`."""
    paths = set()
    for path in sorted((ROOT / ".github/workflows").glob("*.yml")):
        text = path.read_text()
        if "[bot]" not in text:
            continue
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("git add"):
                for token in line.split()[2:]:
                    token = token.strip("'\"")
                    if token in {"--", "||", "true"} or token.startswith("-"):
                        continue
                    paths.add(token)
    return paths


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load(WORKFLOW.read_text())
        self.jobs = self.workflow["jobs"]
        # PyYAML reads the bare `on:` key as boolean True.
        self.on = self.workflow.get("on", self.workflow.get(True))

    def test_bot_commits_never_trigger_a_gateway_rollout(self):
        triggers = [glob_regex(p) for p in self.on["push"]["paths"]]
        staged = bot_committed_paths()
        self.assertTrue(staged)
        for path in staged:
            with self.subTest(path=path):
                self.assertTrue(path.startswith("trust-page/"), path)
                # A staged directory or glob covers files beneath it.
                for sample in (path, path.rstrip("/") + "/x.json", path.replace("**", "a/b").replace("*", "x")):
                    self.assertFalse(any(t.match(sample) for t in triggers), sample)
        self.assertFalse(any(p.startswith("trust-page") for p in self.on["push"]["paths"]))

    def test_glob_helper_matches_real_triggers(self):
        triggers = [glob_regex(p) for p in self.on["push"]["paths"]]
        for path in ("enclave-go/main.go", "enclave-go/a/b.go", "tools/deploy-gcp-mig.sh",
                     ".github/workflows/deploy-enclave-gcp.yml"):
            self.assertTrue(any(t.match(path) for t in triggers), path)

    def test_train_decides_before_any_trust_or_production_mutation(self):
        decide = self.jobs["train"]
        self.assertEqual(decide["needs"], "gate-on-ci")
        self.assertEqual(decide["outputs"]["proceed"], "${{ steps.train.outputs.proceed }}")
        script = decide["steps"][-1]["run"]
        for flag in ("tools/superseded_rollout.py", "--run-id", "--sha", "--event"):
            self.assertIn(flag, script)
        build = self.jobs["build-and-release"]
        self.assertIn("train", build["needs"])
        self.assertIn("qualify-image", build["needs"])
        qualifier = self.jobs["qualify-image"]
        self.assertEqual(qualifier["uses"], "./.github/workflows/qualify-release-oci.yml")
        self.assertEqual(qualifier["permissions"], {"contents": "read"})
        self.assertEqual(qualifier["with"], {"source": "${{ github.sha }}", "gcp_only": True})
        self.assertIn("gate-on-ci", qualifier["needs"])
        self.assertEqual(qualifier["if"], build["if"])
        resolve = next(s for s in build["steps"] if s.get("id") == "resolve-digest")
        self.assertEqual(resolve["env"]["EXPECTED"], "${{ needs.qualify-image.outputs.gcp }}")
        self.assertIn('"${DIGEST}" == "$EXPECTED"', resolve["run"])
        self.assertEqual(build["if"], "${{ needs.train.outputs.proceed == 'true' }}")
        # Everything that commits, grants, reserves or rolls depends on the build.
        for name in ("verify-transition-trust-page", "grant-batch-image-access", "admit-cloud", "rollout",
                     "finalize-trust-artifacts"):
            needs = self.jobs[name]["needs"]
            self.assertIn("build-and-release", [needs] if isinstance(needs, str) else needs, name)
            self.assertNotIn("always()", str(self.jobs[name].get("if", "")), name)
        # The lease release still runs only for a run that actually reserved.
        self.assertIn("needs.admit-cloud.result == 'success'", self.jobs["finalize-cloud"]["if"])

    def test_primary_promotion_step_name_matches_the_workflow(self):
        steps = [step.get("name") for step in self.jobs["rollout"]["steps"]]
        self.assertIn(train.PRIMARY_PROMOTION_STEP, steps)
        # It is the first promotion: no secondary rolls before it.
        first_secondary = next(i for i, name in enumerate(steps) if name and name.startswith("Roll ") and "us-central1" not in name)
        self.assertLess(steps.index(train.PRIMARY_PROMOTION_STEP), first_secondary)

    def test_only_the_image_builds_may_run_before_the_tests_have_passed(self):
        jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
        proceeds = "${{ needs.train.outputs.proceed == 'true' }}"
        # A run that yields must not hold the queue with a build of 20 minutes,
        # nor with the tests of a commit that a newer run tests and ships.
        self.assertEqual(jobs["test"]["needs"], "train")
        self.assertEqual(jobs["test"]["if"], proceeds)
        self.assertEqual(jobs["qualify-image"]["needs"], ["gate-on-ci", "train"])
        self.assertEqual(jobs["qualify-image"]["if"], proceeds)
        self.assertEqual(jobs["qualify-image"]["permissions"], {"contents": "read"})
        self.assertNotIn("secrets", jobs["qualify-image"])
        # The first job that pushes, tags, signs or deploys. Its `if` has no status
        # function, so GitHub runs it only when all of these have succeeded.
        release = jobs["build-and-release"]
        self.assertEqual(release["needs"], ["test", "gate-on-ci", "train", "qualify-image"])
        self.assertEqual(release["if"], proceeds)
        # Every other job comes after that one.
        early = {"gate-on-ci", "test", "train", "qualify-image", "build-and-release"}

        def before(name):
            needs = jobs[name].get("needs", [])
            needs = [needs] if isinstance(needs, str) else needs
            return set(needs).union(*(before(need) for need in needs)) if needs else set()

        for name in set(jobs) - early:
            with self.subTest(name):
                self.assertIn("build-and-release", before(name))

    def test_ci_runs_everything_that_the_deploy_tests(self):
        # A run that yields skips its tests. Its commit has green CI, so if it
        # is re-run later it must not fail tests that CI never ran. This is
        # each command of the deploy, and the one of ci.yml that covers it.
        in_ci = {
            "tools/tests/test-stage-d-gates.sh": "tools/tests/test-stage-d-gates.sh",
            "python3 tools/test_reconcile_enclave_dns.py PersistentDrainTests":
                "python3 tools/test_reconcile_enclave_dns.py",
            "tools/tests/test-enclave-rollout-drains.sh": "bash tools/tests/test-enclave-rollout-drains.sh",
            "python3 -m unittest tools.test_check_gcp_balancer_proxy_header":
                "python3 -m unittest tools.test_check_gcp_balancer_proxy_header",
            "python3 tools/test_gcp_gateway_balancer.py": "python3 tools/test_gcp_gateway_balancer.py",
            "python3 tools/test_reconcile_balancer.py": "python3 tools/test_reconcile_balancer.py",
            "tools/tests/test-gcp-mig-autoscaler.sh": "bash tools/tests/test-gcp-mig-autoscaler.sh",
            "python3 tools/test_sync_route53_balancer.py": "python3 tools/test_sync_route53_balancer.py",
            "uv run --no-project --with 'PyYAML==6.0.3' python3 tools/test_balancer_off_is_today.py":
                "python3 tools/test_balancer_off_is_today.py",
            "uv run --no-project --python 3.12 --with 'PyYAML==6.0.3' python3 -m unittest tools.test_release_custody":
                "python3 -m unittest tools.test_release_custody tools.test_release_possession",
        }
        ci = yaml.safe_load((WORKFLOW.parent / "ci.yml").read_text())["jobs"]
        # An action could run tests too: these three only set up.
        self.assertEqual([step["uses"].split("@")[0] for step in self.jobs["test"]["steps"] if "uses" in step],
                         ["actions/checkout", "actions/setup-go", "Lore-Hex/quill-cloud-proxy/.github/actions/setup-uv"])
        *others, gateway = [step for step in self.jobs["test"]["steps"] if "run" in step]
        self.assertEqual({step["working-directory"] for step in others}, {"."})
        self.assertEqual([line for step in others for line in step["run"].strip().splitlines()], list(in_ci))
        commands = {line.strip() for job in ci.values() for step in job.get("steps", [])
                    if step.get("working-directory", ".") == "."
                    for line in str(step.get("run", "")).splitlines()}
        self.assertEqual(set(in_ci.values()) - commands, set())
        # The gateway's own tests: the same command, set up in the same way.
        same = ci["enclave-go-as-deployed"]
        self.assertEqual(same["defaults"], self.jobs["test"]["defaults"])
        self.assertEqual(same["steps"], [*self.jobs["test"]["steps"][:2], gateway])

    def test_train_job_can_only_read(self):
        self.assertEqual(self.jobs["train"]["permissions"], {"actions": "read", "contents": "read"})
        self.assertIn("superseded_rollout.py decide", self.jobs["train"]["steps"][-1]["run"])

    def test_rescue_job_runs_after_any_outcome_of_a_push(self):
        rescue_job = self.jobs["rescue-skipped"]
        self.assertEqual(rescue_job["needs"], ["train", "rollout"])
        # The jobs API gives a job's `name:` when it has one, else its key.
        admission = self.jobs[train.ADMISSION_JOB]
        self.assertEqual(admission.get("name", train.ADMISSION_JOB), train.ADMISSION_JOB)
        self.assertIn(train.ADMISSION_STEP, [step.get("name") for step in admission["steps"]])
        self.assertIn("!cancelled()", rescue_job["if"])
        self.assertIn("github.event_name == 'push'", rescue_job["if"])
        self.assertEqual(rescue_job["permissions"], {"actions": "write", "contents": "read"})
        script = rescue_job["steps"][-1]["run"]
        for arg in ("superseded_rollout.py rescue", '--train-proceed "${{ needs.train.outputs.proceed }}"',
                    '--rollout-result "${{ needs.rollout.result }}"', "--run-id", "--sha", "--event"):
            self.assertIn(arg, script)

    def test_queue_retains_every_pending_release(self):
        concurrency = self.workflow["concurrency"]
        self.assertEqual(concurrency["queue"], "max")
        self.assertFalse(concurrency["cancel-in-progress"])

    def test_train_script_changes_are_deploy_inputs(self):
        self.assertIn("tools/superseded_rollout.py", self.on["push"]["paths"])


if __name__ == "__main__":
    unittest.main()
