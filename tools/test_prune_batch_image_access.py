#!/usr/bin/env python3
"""An image keeps its batch access while something needs it, and nothing else of the two access lists changes."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import prune_batch_image_access as tool

ROOT = Path(__file__).resolve().parents[1]
NOW, DAY = 1_800_000_000, 24 * 3600
BUCKET, KEY = tool.RESOURCES
# Each of the five images that stay has one reason to, and no other.
OLD, OLDER, LONG_ENOUGH = ("sha256:" + letter * 64 for letter in "123")
RUNNING, ACCEPTED, RECENT, NEWEST, UNKNOWN = ("sha256:" + letter * 64 for letter in "abcde")
GOES, STAYS = [OLD, OLDER, LONG_ENOUGH], [RUNNING, ACCEPTED, RECENT, NEWEST, UNKNOWN]
RELEASES = [(10 * DAY, OLDER), (9 * DAY, OLD), (8 * DAY, RUNNING), (7 * DAY, ACCEPTED), (6 * DAY, LONG_ENOUGH),
            (3 * DAY, RECENT), (3 * DAY - 1, NEWEST)]
TAG = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi:gcp-release-"
RUN = tool.run


def policy(resource, digests):
    """An access list as gcloud prints it, with entries that are none of the tool's business."""
    member = tool.IMAGE + OLD
    return {"etag": "read=", "version": 3, "bindings": [
        {"role": "roles/reader", "members": ["user:somebody@example.com", member]},
        {"role": resource.role, "members": ["serviceAccount:other@example.com", *(tool.IMAGE + d for d in digests),
                                            member[:-1], member.replace("trustedrouter-batch", "other-pool")]},
        {"role": resource.role, "members": [member], "condition": {"title": "for a while", "expression": "true"}},
    ]}


class PruneTests(unittest.TestCase):
    def setUp(self):
        self.lists = {resource.name: policy(resource, [*GOES, *STAYS]) for resource in tool.RESOURCES}
        self.log = [f"{NOW - ago} [bot] enclave release 0123abcd: digest {digest}" for ago, digest in RELEASES]
        self.log[3:3] = [f"{NOW - 7 * DAY} A change (#12)", f"{NOW - 7 * DAY} [bot] sign gcp trust artifacts for 0123abcd"]
        self.accepted = f"{ACCEPTED}\n"
        self.machines = {"us-central1-a/1": f"{TAG}0123abcd", "us-east4-a/2": f"{TAG}0123abcd"}
        self.tags = {f"{TAG}0123abcd": RUNNING}
        self.commands, self.written, self.after_write = [], [], lambda name: None
        self.stdout = io.StringIO()

    def run_command(self, *command, env=None):
        """git and gcloud, with the two access lists of this test."""
        self.commands.append(command)
        if command[0] == "git":
            return {"clone": "", "log": "\n".join(self.log), "show": self.accepted}[
                command[1] if command[1] != "-C" else command[3]]
        verb, name = command[3], command[4]
        if verb == "get-iam-policy":
            return json.dumps(self.lists[name])
        self.assertEqual(verb, "set-iam-policy")
        new = json.loads(Path(command[5]).read_text())
        self.written.append((name, copy.deepcopy(new)))
        self.assertEqual(new["etag"], self.lists[name]["etag"])
        self.lists[name] = {**new, "etag": "written="}
        self.after_write(name)
        return "{}"

    def listing(self):
        if self.machines is None:
            raise subprocess.CalledProcessError(1, "gcloud")
        return self.machines

    def prune(self, *arguments):
        """The exit status. What was printed is in self.out and self.err."""
        out, err, self.stdout = self.stdout, io.StringIO(), io.StringIO()
        with (mock.patch.object(tool, "run", self.run_command), mock.patch.object(tool.time, "time", lambda: NOW),
              mock.patch.object(tool.gate, "workload_machines", self.listing),
              mock.patch.object(tool.gate, "image_digest", self.tags.get),
              contextlib.redirect_stdout(out), contextlib.redirect_stderr(err)):
            status = tool.main(list(arguments))
        self.out, self.err = out.getvalue(), err.getvalue()
        return status

    def goes(self):
        return sorted(line.split()[0] for line in self.out.splitlines() if " would lose " in line)

    def assert_refused(self, words):
        before = copy.deepcopy(self.lists)
        self.assertEqual(self.prune("--apply"), 2, self.out)
        self.assertIn("REFUSED, nothing was changed", self.err)
        self.assertIn(words, self.err)
        self.assertEqual((self.written, self.lists), ([], before))

    def test_without_apply_it_only_says_which_images_would_go(self):
        before = copy.deepcopy(self.lists)
        self.assertEqual(self.prune(), 0, self.err)
        self.assertEqual(self.goes(), GOES)
        self.assertEqual(self.out.splitlines(), [
            "1 of 8 images keep their grants: a machine is told to run it",
            "1 of 8 images keep their grants: main's list of accepted images names it",
            "2 of 8 images keep their grants: no later release, or one of the last three days",
            "1 of 8 images keep their grants: no release on main names it",
            *(f"{digest} would lose 2 unconditional grants" for digest in GOES),
            *(f"{resource.name}: 3 of 8 unconditional grants of {resource.role} would go" for resource in tool.RESOURCES),
            "nothing was changed; --apply takes the grants away"])
        self.assertEqual((self.written, self.lists), ([], before))

    def test_apply_writes_each_list_once_less_the_images_that_go(self):
        self.assertEqual(self.prune("--apply"), 0, self.err)
        self.assertEqual(self.written, [(resource.name, policy(resource, STAYS)) for resource in tool.RESOURCES])
        self.assertEqual(self.goes(), GOES)
        # OLD has two entries more in each list, which no release made. They stay, and the words claim no more.
        self.assertEqual(self.out.splitlines()[-2:], [
            f"{resource.name}: 3 unconditional grants of {resource.role} are gone, and every other entry is there"
            for resource in tool.RESOURCES])
        # A second run finds nothing to do and writes nothing.
        self.written.clear()
        self.assertEqual(self.prune("--apply"), 0, self.err)
        self.assertEqual((self.goes(), self.written), ([], []))

    def test_the_commands(self):
        self.assertEqual(self.prune("--apply"), 0, self.err)
        end = ("--project=quill-cloud-proxy", "--format=json", "--quiet")
        files = [command[5] for command in self.commands if "set-iam-policy" in command]
        bucket = ("gcloud", "storage", "buckets"), "gs://quill-cloud-proxy-batch-artifacts"
        key = (("gcloud", "kms", "keys"), "projects/quill-cloud-proxy/locations/us-central1/keyRings/trusted-router/"
               "cryptoKeys/batch-envelope")
        folder = self.commands[2][-1]
        self.assertEqual(self.commands, [
            (*bucket[0], "get-iam-policy", bucket[1], *end), (*key[0], "get-iam-policy", key[1], *end),
            ("git", "clone", "--quiet", "--bare", "--branch=main", "--single-branch", "--no-tags", "--filter=tree:0",
             "https://github.com/Lore-Hex/quill-cloud-proxy", folder),
            ("git", "-C", folder, "log", "--first-parent", "--reverse", "--format=%ct %s", "refs/heads/main"),
            ("git", "-C", folder, "show", "refs/heads/main:trust-page/accepted-image-digests-gcp.txt"),
            (*bucket[0], "set-iam-policy", bucket[1], files[0], *end), (*bucket[0], "get-iam-policy", bucket[1], *end),
            (*key[0], "set-iam-policy", key[1], files[1], *end), (*key[0], "get-iam-policy", key[1], *end)])
        self.assertFalse(any(Path(file).exists() for file in (folder, *files)))

    def test_it_takes_what_a_release_gives(self):
        # The release's own script with a gcloud that only notes what it is told.
        with tempfile.TemporaryDirectory() as folder:
            notes, fake = Path(folder, "notes"), Path(folder, "gcloud")
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$NOTES"\n')
            fake.chmod(0o700)
            subprocess.run(["bash", ROOT / "tools/reconcile-gcp-batch-image-access.sh", "grant", OLD, BUCKET.name],
                           env={"PATH": folder + os.pathsep + os.environ["PATH"], "NOTES": str(notes)}, check=True,
                           stdout=subprocess.DEVNULL)
            told = notes.read_text().splitlines()
        self.assertEqual(told, [
            f"{' '.join(resource.command)} add-iam-policy-binding {resource.name} --project=quill-cloud-proxy "
            f"--member={tool.IMAGE}{OLD} --role={resource.role} --condition=None --quiet" for resource in tool.RESOURCES])

    def test_an_image_that_is_released_again_counts_from_its_last_release(self):
        self.log.append(f"{NOW} [bot] enclave release 4567cdef: digest {OLD}")
        self.assertEqual(self.prune(), 0, self.err)
        self.assertEqual(self.goes(), [OLDER, LONG_ENOUGH])

    def test_main_is_read_as_it_is_now_whatever_this_machine_takes_for_it(self):
        """With git itself. Two images have come back to the project's main since the copy that this machine knows."""
        def git(folder, *arguments, at=NOW):
            who = {f"GIT_{role}_{what}": "somebody@example.com" for role in ("AUTHOR", "COMMITTER") for what in ("NAME", "EMAIL")}
            subprocess.run(["git", *arguments], cwd=folder, check=True, stdout=subprocess.DEVNULL,
                           env={**os.environ, **who, "GIT_COMMITTER_DATE": f"@{at} +0000",
                                "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull})

        def with_git(*command, env=None):
            return (RUN if command[0] == "git" else self.fakes)(*command, env=env)

        with tempfile.TemporaryDirectory() as folder:
            project, old, checkout, setting = (Path(folder, name) for name in ("project", "old", "checkout", "setting"))
            accepted = project / tool.ACCEPTED
            accepted.parent.mkdir(parents=True)
            git(project, "init", "--quiet", "--initial-branch=main")
            for ago, digest in RELEASES:
                accepted.write_text(f"{ACCEPTED}\n")
                git(project, "add", ".")
                git(project, "commit", "--quiet", "--allow-empty", "-m",
                    f"[bot] enclave release 0123abcd: digest {digest}", at=NOW - ago)
            git(project, "branch", "another")
            git(project, "tag", "main")
            git(folder, "clone", "--quiet", "--bare", str(project), str(old))
            for repository in project, old:  # as GitHub does
                git(repository, "config", "uploadpack.allowFilter", "true")
            git(folder, "clone", "--quiet", str(old), str(checkout))
            git(project, "commit", "--quiet", "--allow-empty", "-m", f"[bot] enclave release 4567cdef: digest {OLD}")
            accepted.write_text(f"{ACCEPTED},{OLDER}\n")
            git(project, "commit", "--quiet", "--all", "-m", "A release that has not ended")
            git(project, "switch", "--quiet", "another")  # what a copy takes that names no branch
            rewrite = f"url.file://{old}.insteadOf", f"file://{project}"
            git(checkout, "config", *rewrite)
            git(folder, "config", "--file", str(setting), *rewrite)
            self.fakes, self.run_command = self.run_command, with_git
            for repository, goes, settings in (
                (old, GOES, {}),
                (project, [LONG_ENOUGH], {}),
                (project, [LONG_ENOUGH], {"GIT_DIR": str(old)}),
                (project, [LONG_ENOUGH], {"GIT_CONFIG_GLOBAL": str(setting)}),
                (project, [LONG_ENOUGH], {"GIT_CONFIG_SYSTEM": str(setting)}),
                (project, [LONG_ENOUGH], {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": rewrite[0],
                                          "GIT_CONFIG_VALUE_0": rewrite[1]}),
            ):
                with (self.subTest(repository=repository.name, settings=[*settings]),
                      mock.patch.multiple(tool, REPOSITORY=f"file://{repository}", ROOT=checkout),
                      mock.patch.dict(os.environ, settings)):
                    self.assertEqual(self.prune(), 0, self.err)
                    self.assertEqual(self.goes(), goes)
            git(project, "branch", "--move", "main", "trunk")  # which leaves the tag
            with mock.patch.object(tool, "REPOSITORY", f"file://{project}"):
                self.assert_refused("CalledProcessError")

    def test_only_the_whole_word_applies(self):
        for word in ("--a", "--ap", "--app", "--appl"):
            with self.subTest(word), self.assertRaises(SystemExit) as end:
                self.prune(word)
            self.assertEqual((end.exception.code, self.commands), (2, []))

    def test_a_machine_that_comes_while_the_plan_is_made_ends_the_run(self):
        def meanwhile(reference):
            self.machines["us-central1-b/5"] = f"registry.example/any@{OLD}"
            return RUNNING

        self.tags = mock.Mock(get=meanwhile)
        self.assert_refused(f"has been told to run ['registry.example/any@{OLD}']")

        # One that goes, or that is told what others are told already, does not.
        def nothing_new(reference):
            self.machines = {"us-central1-b/5": f"{TAG}0123abcd"}
            return RUNNING

        self.setUp()
        self.machines["us-east4-a/2"] = f"registry.example/any@{OLD}"
        self.tags = mock.Mock(get=nothing_new)
        self.assertEqual(self.prune(), 0, self.err)
        self.assertEqual(self.goes(), [OLDER, LONG_ENOUGH])

    def test_every_image_that_a_machine_is_told_to_run_stays(self):
        self.machines["europe-west4-a/3"] = f"{TAG}89abcdef"
        self.machines["europe-west4-a/4"] = f"registry.example/any@{OLDER}"
        self.tags[f"{TAG}89abcdef"] = OLD
        self.assertEqual(self.prune(), 0, self.err)
        self.assertEqual(self.goes(), [LONG_ENOUGH])

    def test_the_two_lists_are_taken_as_they_are(self):
        self.lists[KEY.name] = policy(KEY, [OLD, *STAYS])
        self.assertEqual(self.prune("--apply"), 0, self.err)
        self.assertEqual(self.written, [(resource.name, policy(resource, STAYS)) for resource in tool.RESOURCES])
        self.assertIn(f"{OLD} would lose 2 unconditional grants\n", self.out)
        self.assertIn(f"{OLDER} would lose 1 unconditional grants\n", self.out)
        self.lists[BUCKET.name] = policy(BUCKET, [OLD, *STAYS])
        self.written.clear()
        self.assertEqual(self.prune("--apply"), 0, self.err)
        self.assertEqual(self.written, [(BUCKET.name, policy(BUCKET, STAYS))])

    def test_what_cannot_be_told_refuses(self):
        only_old = {resource.name: policy(resource, [OLD]) for resource in tool.RESOURCES}
        for label, words, name, value in (
            ("no machine is found", "the listing cannot be right", "machines", {}),
            ("the registry does not know a tag", f"{TAG}0123abcd", "tags", {}),
            ("the listing fails", "CalledProcessError", "machines", None),
            ("the accepted list has another form", "is not a list of image digests", "accepted", "\n"),
            ("no image would be left", f"no image would keep its grant on {BUCKET.name}", "lists", only_old),
        ):
            with self.subTest(label):
                self.setUp()
                setattr(self, name, value)
                self.assert_refused(words)

    def test_a_list_of_another_form_refuses_before_the_other_is_written(self):
        good = policy(KEY, [*GOES, *STAYS])
        role, member = {"role": KEY.role}, tool.IMAGE + OLD
        for change in (
            {"etag": ""}, {"etag": None}, {"etag": 7}, {"bindings": None}, {"bindings": {}}, {"bindings": "a"},
            *({"bindings": [*good["bindings"], entry]} for entry in (
                None, member, role, {**role, "members": None}, {**role, "members": member}, {**role, "members": [None]},
                {"members": [member]}, *({"role": name, "members": [member]} for name in (None, "", 7)))),
        ):
            with self.subTest(json.dumps(change)[-120:]):
                self.setUp()
                self.lists[KEY.name] = {**good, **change}
                self.assert_refused(f"the access list of {KEY.name} has no etag, or an entry of another form")

    def test_a_write_that_is_refused_ends_it(self):
        def changed_meanwhile(*command, env=None):
            if "set-iam-policy" in command:
                raise subprocess.CalledProcessError(1, "gcloud")
            return PruneTests.run_command(self, *command)

        self.run_command = changed_meanwhile
        self.assertEqual(self.prune("--apply"), 1)
        self.assertIn(f"FAILED at {BUCKET.name}: CalledProcessError", self.err)
        self.assertEqual(self.written, [])
        self.assertEqual(sum(KEY.name in command for command in self.commands), 1)  # it was only read

    def test_the_list_is_read_again_after_the_write(self):
        def admin(name):
            return self.lists[name]["bindings"][1]["members"]

        def one_is_back(name):
            admin(name).append(tool.IMAGE + OLD)

        def one_too_many_has_gone(name):
            admin(name).remove(tool.IMAGE + RUNNING)

        def another_role_has_gone(name):
            del self.lists[name]["bindings"][0]

        def unreadable(name):
            del self.lists[name]["etag"]

        for change, words in ((one_is_back, "1 of the grants are in"), (one_too_many_has_gone, RUNNING),
                              (another_role_has_gone, "user:somebody@example.com"), (unreadable, "has no etag")):
            with self.subTest(change.__name__):
                self.setUp()
                self.after_write = change
                self.assertEqual(self.prune("--apply"), 1)
                self.assertIn(f"FAILED at {BUCKET.name}: ", self.err)
                self.assertIn(words, self.err)
                self.assertEqual([name for name, _ in self.written], [BUCKET.name])  # and the other list is left alone
        # An image has been given its grant in the meantime.
        self.setUp()
        self.after_write = lambda name: admin(name).append(tool.IMAGE + "sha256:" + "f" * 64)
        self.assertEqual(self.prune("--apply"), 0, self.err)

    def test_a_message_that_cannot_be_printed_does_not_hide_a_write(self):
        class Closed(io.StringIO):
            def write(self, text):
                if text.startswith(self.words):
                    raise BrokenPipeError
                return super().write(text)

        for written, (words, status, said) in enumerate((
            (f"{BUCKET.name}: 3 of 8", 2, "REFUSED, nothing was changed: BrokenPipeError"),
            (f"{BUCKET.name}: 3 unconditional", 1, f"FAILED at {BUCKET.name}: BrokenPipeError"),
            (f"{KEY.name}: 3 unconditional", 1, f"FAILED at {KEY.name}: BrokenPipeError"),
        )):
            with self.subTest(words):
                self.setUp()
                self.stdout = Closed()
                self.stdout.words = words
                self.assertEqual(self.prune("--apply"), status)
                self.assertTrue(self.err.startswith(said), self.err)
                self.assertEqual(len(self.written), written)


if __name__ == "__main__":
    unittest.main()
