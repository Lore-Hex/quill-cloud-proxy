#!/usr/bin/env python3
"""Regression tests for tools/deploy-azure-aci.sh.

Run directly (the repo convention for tool tests, see
tools/test_synthetic_gate_status.py):

    python3 tools/test_deploy_azure_aci.py

WHY THIS FILE EXISTS
--------------------
The deploy script's job is to make ONE failure impossible: creating a
confidential container group whose CCE policy hash is not what the SKR key's
release policy pins, which produces an enclave that boots, attests perfectly,
gets 403 from Key Vault and — under restartPolicy=Never — never comes back.

Every guard in that script is therefore load-bearing, and a guard nobody
executes is a comment. These tests execute them, against a stubbed `az` and
`docker` that model the responses that matter: what the key pins, whether the
group exists, what state a group is in when its containers have exited, and
what `acipolicygen` writes into the template.

Nothing here touches Azure. `az` and `docker` are Python stubs placed on PATH,
and every mutation they would perform is recorded to a log the tests assert on
— so "this run would have deleted production" is a testable claim.

Each test names the defect it pins. All eight were reproduced against the
script before the fix and fail again if the fix is reverted.
"""

from __future__ import annotations

import pathlib
import re
import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
FOREIGN_AUTHORITY = "https://trquillsea.sasia.attest.azure.net"
SCRIPT = REPO_ROOT / "tools" / "deploy-azure-aci.sh"
SEALER = REPO_ROOT / "tools" / "azure-seal-bundle.py"
AZURE_BUNDLE_MANIFEST = REPO_ROOT / "tools" / "azure-bundle.manifest"


def _read_bundle_version() -> str:
    versions = [
        line.removeprefix("# bundle-version: ").strip()
        for line in AZURE_BUNDLE_MANIFEST.read_text().splitlines()
        if line.startswith("# bundle-version: ")
    ]
    if len(versions) != 1:
        raise AssertionError(
            "tools/azure-bundle.manifest must contain exactly one "
            "'# bundle-version: <hex>' declaration"
        )
    return versions[0]


BUNDLE_VERSION = _read_bundle_version()

# ---------------------------------------------------------------------------
# the stubs
# ---------------------------------------------------------------------------
# State lives in $STUB_STATE as one file per fact, so a test can set up
# "the key pins X and the group runs Y" by writing two files. Every invocation
# is appended to az.log; everything that would CHANGE Azure is appended to
# mutations.log, which is what most assertions read.

AZ_STUB = r'''#!/usr/bin/env python3
import base64, json, os, sys

# A second region's MAA instance. Kept in sync with the module-level
# constant of the same name so tests can assert on it.
FOREIGN_AUTHORITY = "https://trquillsea.sasia.attest.azure.net"

state = os.environ["STUB_STATE"]


def read(name, default=""):
    try:
        with open(os.path.join(state, name)) as handle:
            return handle.read().strip()
    except FileNotFoundError:
        return default


def write(name, value):
    with open(os.path.join(state, name), "w") as handle:
        handle.write(value)


def log(fname, line):
    with open(os.path.join(state, fname), "a") as handle:
        handle.write(line + "\n")


def flag(name):
    return os.path.exists(os.path.join(state, name))


argv = sys.argv[1:]
joined = " ".join(argv)
log("az.log", "ARGV: " + joined)


def arg(name, default=None):
    return argv[argv.index(name) + 1] if name in argv else default


if argv[:2] == ["identity", "show"]:
    if arg("--query") == "clientId":
        print("11111111-2222-3333-4444-555555555555")
    elif arg("--query") == "principalId":
        print("66666666-7777-8888-9999-000000000000")
    else:
        print("/subscriptions/STUB/resourcegroups/%s/providers/Microsoft.ManagedIdentity"
              "/userAssignedIdentities/%s" % (arg("--resource-group"), arg("--name")))
    sys.exit(0)

if argv[:3] == ["storage", "account", "show"]:
    json.dump({
        "id": "/subscriptions/STUB/resourceGroups/TR-TEE-DUBAI/providers/Microsoft.Storage/storageAccounts/trquillacmecache",
        "allowSharedKeyAccess": False,
        "allowBlobPublicAccess": False,
        "enableHttpsTrafficOnly": True,
        "minimumTlsVersion": "TLS1_2",
    }, sys.stdout)
    print()
    sys.exit(0)

if argv[:1] == ["rest"] and arg("--method") == "get" and "roleAssignments" in (arg("--url") or ""):
    # preflight reads the ACME-cache role assignment through ARM rather than
    # `az role assignment list --assignee`, which goes through Graph and was
    # measured hanging past 120s with a valid token -- inside a deploy that is
    # an unkillable stall, not an error.
    #
    # `no-acme-role` models the identity genuinely lacking the grant; the old
    # Graph form could not distinguish that from its own failure.
    if flag("arm-broken"):
        # A query that could not be answered: non-zero with a reason, never an
        # empty list. Empty would be a claim about the world.
        print("ERROR: (GatewayTimeout) the gateway did not receive a response.",
              file=sys.stderr)
        sys.exit(1)
    if flag("no-acme-role"):
        json.dump({"value": []}, sys.stdout)
    else:
        json.dump({"value": [{"properties": {
            "roleDefinitionId": "/subscriptions/stub/providers/Microsoft.Authorization/"
                                "roleDefinitions/ba92f5b4-2d11-453d-a403-e96b0029c9fe",
            "principalId": "stub-principal",
        }}]}, sys.stdout)
    print()
    sys.exit(0)

if argv[:3] == ["role", "definition", "list"]:
    # ARM, not Graph. Returns the well-known built-in id for whatever was asked.
    print("/subscriptions/stub/providers/Microsoft.Authorization/"
          "roleDefinitions/ba92f5b4-2d11-453d-a403-e96b0029c9fe")
    sys.exit(0)

if argv[:1] == ["rest"] and arg("--method") == "get":
    metadata = {} if flag("missing-cache-marker") else {
        "trustedrouterAcmeSeedVersion": "v1",
        "trustedrouterAcmeSeedSourceCount": "2",
    }
    json.dump({
        "properties": {
            "publicAccess": "None",
            "metadata": metadata,
        }
    }, sys.stdout)
    print()
    sys.exit(0)

if argv[:3] == ["role", "assignment", "list"]:
    print("1")
    sys.exit(0)

if argv[:2] == ["acr", "build"]:
    log("mutations.log", "MUTATE-ACR-BUILD")
    # What the image was told about its own source, so a test can hold the
    # build-commit.txt the script writes next to it to the same value.
    write("acr-build-arg", arg("--build-arg") or "")
    sys.exit(0)

if argv[:2] == ["acr", "login"]:
    sys.exit(0)

if argv[:3] == ["acr", "repository", "show"]:
    print(read("image-digest", "sha256:" + "a" * 64))
    sys.exit(0)

if argv[:3] == ["keyvault", "key", "set-attributes"]:
    path = arg("--policy") or arg("--release-policy")
    with open(path) as handle:
        policy = json.load(handle)
    # Split by AUTHORITY. The stub used to flatten every clause into one set,
    # which modelled a world where regions share a pin list — they do not, and
    # the flattening hid the very bug these tests exist to catch.
    mine, theirs = [], []
    for clause in policy.get("anyOf", []):
        bucket = theirs if clause.get("authority") == FOREIGN_AUTHORITY else mine
        for claim in clause.get("allOf", []):
            if claim.get("claim") == "x-ms-sevsnpvm-hostdata":
                bucket.append(claim["equals"])
    write("bound-hostdata", "\n".join(mine))
    write("foreign-hostdata", "\n".join(theirs))
    log("mutations.log", "MUTATE-BIND-KEY :: pins=" + ",".join(mine))
    sys.exit(0)

if argv[:3] == ["keyvault", "key", "show"]:
    bound = read("bound-hostdata")
    foreign = read("foreign-hostdata")
    if not bound and not foreign:
        sys.exit(0)
    # The authority MUST match the one this deploy binds under. The real
    # multi-region carry-over preserves clauses belonging to OTHER authorities,
    # so a stub speaking as "stub.attest.azure.net" would be modelling a second
    # region that does not exist and its pins would accumulate forever.
    authority = "https://" + os.environ.get("MAA_ENDPOINT", "trquilluaen.uaen.attest.azure.net")
    clauses = [{"authority": authority,
                "allOf": [{"claim": "x-ms-sevsnpvm-hostdata", "equals": pin}]}
               for pin in bound.splitlines()]
    # A SECOND region, if the test asked for one. Its clauses must survive every
    # write and must never be read as if they belonged to this region.
    for pin in read("foreign-hostdata").splitlines():
        if pin:
            clauses.append({"authority": FOREIGN_AUTHORITY,
                            "allOf": [{"claim": "x-ms-sevsnpvm-hostdata", "equals": pin}]})
    document = {"version": "1.0.0", "anyOf": clauses}
    # Emitted as the CLI really emits it: a Python bytes repr, not base64.
    print(repr(json.dumps(document).encode()))
    sys.exit(0)

if argv[:2] == ["container", "show"]:
    if flag("show-fails"):
        print("ERROR: AADSTS700082: The refresh token has expired.", file=sys.stderr)
        sys.exit(1)
    exists = os.path.exists(os.path.join(state, "deployed-policy"))
    query = arg("--query")
    if query is None:
        if not exists:
            print("ERROR: (ResourceNotFound) The Resource "
                  "'Microsoft.ContainerInstance/containerGroups/%s' under resource group "
                  "'%s' was not found." % (arg("--name"), arg("--resource-group")),
                  file=sys.stderr)
            sys.exit(3)
        properties = {} if flag("show-omits-policy") else {"ccePolicy": read("deployed-policy")}
        json.dump({"name": arg("--name"),
                   "sku": "Confidential",
                   "confidentialComputeProperties": properties,
                   "instanceView": {"state": read("group-state", "Running")},
                   "ipAddress": {"ip": read("group-ip", "10.0.0.9"),
                                 "fqdn": read("group-fqdn", "stub.uaenorth.azurecontainer.io")}},
                  sys.stdout)
        print()
        sys.exit(0)
    if not exists:
        print("ERROR: (ResourceNotFound) The Resource "
              "'Microsoft.ContainerInstance/containerGroups/%s' under resource group "
              "'%s' was not found." % (arg("--name"), arg("--resource-group")),
              file=sys.stderr)
        sys.exit(3)
    if query == "confidentialComputeProperties.ccePolicy":
        print("" if flag("show-omits-policy") else read("deployed-policy"))
    elif query == "containers[?name=='quill-enclave'] | [0].instanceView.restartCount":
        failures = int(read("restart-query-failures", "0"))
        if failures > 0:
            write("restart-query-failures", str(failures - 1))
            print("ERROR: transient Azure control-plane failure", file=sys.stderr)
            sys.exit(1)
        print("" if flag("missing-gateway-restarts") else read("group-restarts", "0"))
    elif query == "length(containers[?name=='quill-enclave'])":
        print("0" if flag("missing-gateway-container") else "1")
    elif query == "instanceView.state":
        print(read("group-state", "Running"))
    elif query == "ipAddress.ip":
        print(read("group-ip", "10.0.0.9"))
    elif query == "ipAddress.fqdn":
        print(read("group-fqdn", "stub.uaenorth.azurecontainer.io"))
    else:
        print("")
    sys.exit(0)

if argv[:2] == ["container", "delete"]:
    log("mutations.log", "MUTATE-DELETE-GROUP")
    try:
        os.remove(os.path.join(state, "deployed-policy"))
    except FileNotFoundError:
        pass
    sys.exit(0)

if argv[:3] == ["deployment", "group", "create"]:
    if flag("create-fails"):
        log("mutations.log", "CREATE-GROUP-FAILED")
        print("ERROR: (RegistryErrorResponse) An error response is received from the "
              "docker registry.", file=sys.stderr)
        sys.exit(1)
    with open(arg("--template-file")) as handle:
        document = json.load(handle)
    policy = document["resources"][0]["properties"]["confidentialComputeProperties"]["ccePolicy"]
    log("mutations.log", "MUTATE-CREATE-GROUP :: ccePolicy=%r" % (policy,))
    write("deployed-policy", policy)
    write("deployment-name", arg("--name"))
    sys.exit(0)

if argv[:2] == ["container", "logs"]:
    print(read("container-logs", "quill-enclave: skr release: http 403 from key vault"))
    sys.exit(0)

print("stub az: unhandled %r" % (argv,), file=sys.stderr)
sys.exit(97)
'''

DOCKER_STUB = r'''#!/usr/bin/env python3
"""Stub `docker` standing in for `az confcom acipolicygen`.

Finds the host path bound at /work, rewrites template.json IN PLACE with a
base64 rego policy derived from the measured definition (so a changed container
group really does produce a changed hash), and prints a hash line the way
acipolicygen does.

STUB_POLICY_HASH_UPPER prints that hash uppercase; STUB_POLICY_HASH_OVERRIDE
prints a different hash entirely, which is the disagreement the cross-check
exists to catch.
"""
import base64, hashlib, json, os, sys

state = os.environ["STUB_STATE"]
argv = sys.argv[1:]
with open(os.path.join(state, "docker.log"), "a") as handle:
    handle.write("ARGV: " + " ".join(argv) + "\n")

mounts = {}
index = 0
while index < len(argv):
    if argv[index] == "-v":
        host, _, rest = argv[index + 1].partition(":")
        mounts[rest.split(":")[0]] = argv[index + 1]
        index += 2
    else:
        index += 1

# 9e16b0f pre-pulls the measured image into the host daemon, because confcom
# rides the mounted socket and its own pull is anonymous. A pull carries no
# -v, so without this the stub rejects it as "no /work mount". docker.log
# already records the invocation for assertions.
if argv and argv[0] == "pull":
    sys.exit(0)

work_spec = mounts.get("/work")
if not work_spec:
    print("stub docker: no /work mount", file=sys.stderr)
    sys.exit(1)
work = work_spec.split(":")[0]

template_path = os.path.join(work, "template.json")
with open(template_path) as handle:
    template = json.load(handle)

body = "package policy\n# " + json.dumps(template["resources"][0]["properties"], sort_keys=True)
template["resources"][0]["properties"]["confidentialComputeProperties"]["ccePolicy"] = (
    base64.b64encode(body.encode()).decode())
with open(template_path, "w") as handle:
    json.dump(template, handle, indent=2)
    handle.write("\n")

digest = os.environ.get("STUB_POLICY_HASH_OVERRIDE") or hashlib.sha256(body.encode()).hexdigest()
if os.environ.get("STUB_POLICY_HASH_UPPER"):
    digest = digest.upper()
print("Generating security policy for ARM template: %s" % template_path)
print("cce policy hash: %s" % digest)
'''


# ---------------------------------------------------------------------------
# the hermetic PATH
# ---------------------------------------------------------------------------
# Commands this harness MODELS. A stub stands in for each. The az and docker
# stubs record every invocation and the tests assert on what they recorded;
# the dig and host stubs only answer, because nothing asserts on resolver
# calls.
MODELLED_COMMANDS = ("az", "docker", "uv", "dig", "host")

# Commands no test may reach, because reaching one means reaching the real
# world. The harness puts a stub of every one of these on PATH ahead of the
# machine's own, so the name resolves to a refusal no matter where the real
# binary is installed (/opt/homebrew/bin here, /usr/bin on a CI runner, a snap
# on Ubuntu) -- the deny is by NAME, which is the only thing a script's
# `command -v` and a bare `gcloud ...` actually look up.
#
# `gcloud` and `curl` are the two the deploy script itself invokes today. The
# rest are the neighbouring cloud CLIs an operator's machine carries: a future
# line of shell that reaches for one of them must add a stub that models it
# here rather than discovering production through a unit test.
FORBIDDEN_COMMANDS = ("gcloud", "gsutil", "bq", "aws", "curl", "wget")

# Records the attempt AND fails, so a leak is a red test rather than a note in
# a log nobody reads. The recording is what the guard in tearDown asserts on:
# an exit code alone would be swallowed where the deploy script tolerates a
# failure, as its two `gcloud dns record-sets describe` calls do with
# `|| true`.
FORBIDDEN_STUB = r'''#!/usr/bin/env bash
name="$(basename "$0")"
printf '%s %s\n' "$name" "$*" >> "${STUB_STATE:?}/forbidden.log"
cat >&2 <<EOF
stub $name: this test tried to run $name, which is shadowed here.
  $name $*
Nothing in this suite may talk to the world. If this test needs $name, opt in
explicitly (allow_gcloud / allow_curl) so the response it gets is one the test
chose.
EOF
exit 1
'''


class DeployHarness(unittest.TestCase):
    """One stubbed Azure per test."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

        self.bin = root / "bin"
        self.bin.mkdir()
        for name, source in (("az", AZ_STUB), ("docker", DOCKER_STUB)):
            path = self.bin / name
            path.write_text(source)
            path.chmod(0o755)
        uv = self.bin / "uv"
        uv.write_text(
            "#!/usr/bin/env bash\n"
            'echo "$@" >> "$STUB_STATE/uv.log"\n'
            "exit 0\n"
        )
        uv.chmod(0o755)
        # Coordinator behavior has its own tests. This suite exercises Azure's
        # production script with an already-admitted outer reservation.
        python = self.bin / "python3"
        python.write_text(
            '#!/bin/bash\n'
            'case "$1" in */cloud-rollout.py) exit 0 ;; esac\n'
            f'exec "{sys.executable}" "$@"\n'
        )
        python.chmod(0o755)

        self.state = root / "state"
        self.state.mkdir()

        # The script finds the published measurements from the name it is run
        # by: one in a tree of this test's, so that no real rollout's record
        # decides a result here.
        self.run_as = root / "tools" / SCRIPT.name
        self.run_as.parent.mkdir()
        self.published = root / "trust-page/trust/accepted-hostdata-azure.txt"
        self.published.parent.mkdir(parents=True)
        self.published.write_text("0" * 64 + "\n")

        # Stub the RESOLVER too, or phase_verify's DNS-propagation wait queries
        # real DNS for the real API_HOST and waits for production to become the
        # stub's 10.0.0.9. It never does, so the wait burns
        # DNS_PROPAGATION_TIMEOUT (300s) and blows this harness's 300s
        # subprocess timeout.
        #
        # That made the suite's result depend on the machine: it passes on a box
        # where resolve_api_host finds neither dig nor host (the wait is skipped
        # when nothing resolves) and hangs on one where it does -- which is
        # every Linux CI runner. Reproduced on ubuntu 24.04: 1.8s on macOS,
        # 300s timeout in a container.
        #
        # These read the same group-ip the az stub serves, so DNS agrees with
        # the container group by construction and the wait exits on the first
        # poll. A test wanting a mismatch calls _resolver().
        for name in ("dig", "host"):
            path = self.bin / name
            path.write_text(
                "#!/usr/bin/env bash\n"
                f'ip="$(cat {self.state}/group-ip 2>/dev/null || echo 10.0.0.9)"\n'
                # `host -t A NAME` prints a sentence; `dig +short NAME A` prints
                # the bare address. resolve_api_host parses each accordingly.
                + ('printf \'%s has address %s\\n\' "$2" "$ip"\n' if name == "host"
                   else 'printf \'%s\\n\' "$ip"\n')
            )
            path.chmod(0o755)
        # EVERY remaining cloud CLI is shadowed by a refusal, so the hermetic
        # case is the DEFAULT one and reaching the world takes an explicit
        # opt-in. It used to be the other way round: the stub directory went
        # first on PATH but the machine's own directories stayed behind it, so
        # a test that never thought about gcloud got the real one: two did,
        # and two more dialled the real api-azure.trustedrouter.com.
        for name in FORBIDDEN_COMMANDS:
            path = self.bin / name
            path.write_text(FORBIDDEN_STUB)
            path.chmod(0o755)

        # Second, independent line: point each cloud CLI's config at somewhere
        # this test owns (CLOUDSDK_CONFIG and AZURE_CONFIG_DIR at throwaway
        # directories, the AWS credential files at /dev/null). The shadow is
        # what stops a real call; this only removes the stored-credential path
        # behind it, since the environment is passed through and an inherited
        # auth override would still authenticate. CLOUDSDK_CONFIG also gives
        # the guard below its corroborating signal: gcloud writes logs/ there
        # as it runs, so that directory appearing means the real binary ran.
        self.cloudsdk_config = root / "cloudsdk"
        self.cloudsdk_config.mkdir()
        self.azure_config = root / "azure-config"
        self.azure_config.mkdir()

        self.work = root / "work"
        self.work.mkdir()
        # phase_policy refuses to let docker create the operator's credential
        # directory, so give the fake HOME one.
        self.home = root / "home"
        (self.home / ".azure").mkdir(parents=True)

    def tearDown(self) -> None:
        self.assert_hermetic()

    # -- the hermetic guard -------------------------------------------------

    def assert_hermetic(self) -> None:
        """Fail the test that ran a shadowed cloud CLI, naming the call.

        Runs after every test that inherits DeployHarness. A test that MEANS
        to trip the shadow drains the record with drain_forbidden_attempts()
        first.
        """
        log = self._forbidden_log()
        attempts = [line for line in log.read_text().splitlines() if line.strip()] if log.exists() else []
        self.assertEqual(
            attempts,
            [],
            "this test ran a cloud CLI nothing stubbed for it. The shadow refused "
            "the call; before the shadow existed it would have reached the real "
            "binary:\n  "
            + "\n  ".join(attempts),
        )
        # gcloud writes CLOUDSDK_CONFIG/logs/<date>/<time>.log as it runs,
        # including when it fails on "no active account", so this directory
        # appearing means the REAL binary ran. The converse is weaker --
        # CLOUDSDK_CORE_DISABLE_FILE_LOGGING would suppress it -- which is why
        # the recorded-attempt check above, not this one, is the primary
        # evidence.
        logs = self.cloudsdk_config / "logs"
        self.assertFalse(
            logs.is_dir(),
            f"the REAL gcloud executed: it wrote {logs}. The PATH shadow did not hold.",
        )

    def _forbidden_log(self) -> Path:
        return self.state / "forbidden.log"

    def drain_forbidden_attempts(self) -> list[str]:
        """Read and CLEAR the record of shadowed calls.

        For the tests that deliberately trip the shadow: draining is what keeps
        assert_hermetic from failing them for the thing they are proving.
        """
        path = self._forbidden_log()
        attempts = [line for line in path.read_text().splitlines() if line.strip()] if path.exists() else []
        path.write_text("")
        return attempts

    # -- opting in to a command ---------------------------------------------

    def allow_gcloud(self, *, succeeds: bool = True, stdout: str = "") -> Path:
        """Replace the shadowed `gcloud` with one this test drives.

        Before the shadow, a test without this opt-in could reach whatever
        gcloud the machine had: unauthenticated in CI, so the call failed at
        the wrong step, and authenticated on a developer box, where the DNS
        block's create would have been a real write to the production zone.
        """
        stub = self.bin / "gcloud"
        stub.write_text(
            "#!/usr/bin/env bash\n"
            'echo "$@" >> "$STUB_STATE/gcloud.log"\n'
            + (f"printf '%s\\n' '{stdout}'\n" if stdout else "")
            + ("exit 0\n" if succeeds
               else "echo 'ERROR: You do not currently have an active account selected.' >&2\nexit 1\n")
        )
        stub.chmod(0o755)
        return stub

    def allow_curl(self, body: str = "exit 0\n") -> Path:
        """Replace the shadowed `curl` with one this test drives.

        Every invocation lands in curl.log; `body` decides the answer. Without
        this the readiness loop dialled the real api-azure.trustedrouter.com.
        """
        stub = self.bin / "curl"
        stub.write_text(
            "#!/usr/bin/env bash\n"
            'echo "$@" >> "$STUB_STATE/curl.log"\n'
            + body
        )
        stub.chmod(0o755)
        return stub

    # -- driving the script -------------------------------------------------

    def script_env(self, **env_overrides: str) -> dict[str, str]:
        env = dict(os.environ)
        # The developer workstation may be authenticated to several clouds.
        # Keep each test hermetic; individual tests can opt a forbidden value
        # back in through env_overrides and prove the guard rejects it.
        for forbidden in (
            "GOOGLE_APPLICATION_CREDENTIALS",
            "QUILL_ACME_CACHE_GCS_BUCKET",
            "QUILL_ACME_DNS_GCP_PROJECT",
            "QUILL_ACME_DNS_MANAGED_ZONE",
        ):
            env.pop(forbidden, None)
        env.update(
            PATH=f"{self.bin}{os.pathsep}{env['PATH']}",
            HOME=str(self.home),
            STUB_STATE=str(self.state),
            TR_DEPLOY_MUTEX_OPERATION="a" * 32,
            WORKDIR=str(self.work),
            # Per-test config stores: no stored login to pick up, and gcloud's
            # own logs/ under CLOUDSDK_CONFIG becomes a tell that it ran.
            CLOUDSDK_CONFIG=str(self.cloudsdk_config),
            AZURE_CONFIG_DIR=str(self.azure_config),
            AWS_SHARED_CREDENTIALS_FILE=os.devnull,
            AWS_CONFIG_FILE=os.devnull,
            # One provider secret, so render_env_json has something to emit and
            # the enclave-side "at least one provider" rule is satisfied.
            QUILL_OPENROUTER_SECRET="quill-openrouter-key",
            # f610fd9 made an unpinned bundle FATAL under --apply, and this
            # harness never pinned one — so every --apply test died at the
            # pin guard before reaching the behaviour it actually names.
            # env_overrides is applied after this, so a test can still pass
            # QUILL_AZURE_BUNDLE_VERSION="" to exercise the refusal itself.
            QUILL_AZURE_BUNDLE_VERSION=BUNDLE_VERSION,
            VERIFY_TIMEOUT_SECONDS="1",
            # DNS-specific tests exercise the direct per-region path. The
            # production default remains Traffic Manager for the shared name.
            TRAFFIC_MANAGER_FRONTED_HOSTS="",
        )
        env.update(env_overrides)
        return env

    def run_script(self, *args: str, **env_overrides: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "-c", 'source "$REAL_SCRIPT"', str(self.run_as), *args],
            capture_output=True,
            text=True,
            env={**self.script_env(**env_overrides), "REAL_SCRIPT": str(SCRIPT)},
            timeout=300,
        )

    # -- stubbed-Azure state ------------------------------------------------

    def state_file(self, name: str) -> Path:
        return self.state / name

    def read_state(self, name: str, default: str = "") -> str:
        path = self.state_file(name)
        return path.read_text().strip() if path.exists() else default

    def mutations(self) -> list[str]:
        path = self.state_file("mutations.log")
        return path.read_text().splitlines() if path.exists() else []

    def clear_mutations(self) -> None:
        self.state_file("mutations.log").write_text("")

    def bound_pins(self) -> list[str]:
        return [line for line in self.read_state("bound-hostdata").splitlines() if line]

    def template_cce_policy(self) -> str:
        document = json.loads((self.work / "template.json").read_text())
        return document["resources"][0]["properties"]["confidentialComputeProperties"]["ccePolicy"]

    def healthy_deploy(self, **env_overrides: str) -> str:
        """Bring the stubbed Azure to a healthy post-deploy state.

        Returns the hostdata the key ends up pinning.
        """
        result = self.run_script(
            "--apply", "build", "template", "policy", "bind", "deploy", **env_overrides
        )
        self.assertEqual(result.returncode, 0, f"setup deploy failed:\n{result.stderr}")
        self.clear_mutations()
        pins = self.bound_pins()
        self.assertEqual(len(pins), 1, f"expected exactly one pin after a clean deploy, got {pins}")
        return pins[0]


class TestDeployGuardAuthenticatesTheTemplate(DeployHarness):
    """The guard must check the ARTIFACT, not a note left beside it.

    $WORKDIR/cce-policy-hash.txt and $WORKDIR/template.json are separate files
    that drift apart. Re-running `template` rewrites the template with an EMPTY
    ccePolicy — by design, so a stale policy can never be copied forward — and
    leaves the hash file at the previous run's real value. A guard that reads
    the hash file then compares the old hash to the key's old pin, PASSES, and
    deletes a healthy production group to replace it with one carrying no policy
    at all: hostdata cannot match, Key Vault answers 403, and restartPolicy
    Never means it does not come back.
    """

    def test_stale_hash_file_cannot_wave_through_a_policyless_template(self) -> None:
        self.healthy_deploy()
        live_policy_before = self.read_state("deployed-policy")

        # `template` on its own. The header calls dry-run safe; it still
        # rewrites the shared workdir, which is exactly how the two files
        # desynchronize in the field.
        self.assertEqual(self.run_script("template").returncode, 0)
        self.assertEqual(self.template_cce_policy(), "", "template should have been reset")
        self.assertTrue(
            (self.work / "cce-policy-hash.txt").read_text().strip(),
            "the hash file should still hold the previous run's real hash",
        )
        self.clear_mutations()

        result = self.run_script("--apply", "deploy")

        self.assertNotEqual(result.returncode, 0, "deploy must refuse a policyless template")
        self.assertIn("ccePolicy", result.stderr)
        self.assertIn("EMPTY", result.stderr)
        self.assertEqual(self.mutations(), [], "no Azure mutation may happen")
        self.assertEqual(
            self.read_state("deployed-policy"),
            live_policy_before,
            "the running container group must be untouched",
        )

    def test_deploy_rejects_a_stale_template_bundle_pin(self) -> None:
        self.healthy_deploy()
        template_path = self.work / "template.json"
        template = json.loads(template_path.read_text())
        for resource in template["resources"]:
            for container in resource["properties"]["containers"]:
                if container["name"] != "quill-enclave":
                    continue
                for item in container["properties"]["environmentVariables"]:
                    if item["name"] == "QUILL_AZURE_BUNDLE_VERSION":
                        item["value"] = "0" * 32
        template_path.write_text(json.dumps(template))
        self.clear_mutations()

        result = self.run_script("--apply", "deploy")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("template bundle pin/manifest mismatch", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_phases_typed_out_of_order_cannot_deploy_an_unbound_workload(self) -> None:
        """`--apply deploy bind` runs deploy first; the key still pins the old
        measurement, and the guard has to notice from the template alone."""
        old_pin = self.healthy_deploy()
        result = self.run_script("--apply", "build", "template", "policy", ENCLAVE_CPU="4")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.clear_mutations()

        result = self.run_script("--apply", "deploy", "bind", ENCLAVE_CPU="4")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("REFUSING TO DEPLOY", result.stderr)
        self.assertIn(old_pin, result.stderr)
        self.assertEqual(self.mutations(), [])


class TestAzureCloudBoundaryPreflight(DeployHarness):
    def test_sidecar_tag_or_alternative_digest_is_not_an_operator_setting(self) -> None:
        for choice in ("mcr.microsoft.com/aci/skr:2.7", "mcr.microsoft.com/aci/skr@sha256:" + "a" * 64):
            with self.subTest(choice=choice):
                result = self.run_script("--apply", "build", SKR_IMAGE=choice)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("reviewed Microsoft sidecar digest", result.stderr)
                self.assertEqual(self.mutations(), [])

    def test_saved_sidecar_is_checked_before_policy_bind_or_deploy(self) -> None:
        self.healthy_deploy()
        path = self.work / "template.json"
        template = json.loads(path.read_text())
        containers = template["resources"][0]["properties"]["containers"]
        sidecar = next(c for c in containers if c["name"] == "skr-sidecar")
        self.assertEqual(sidecar["properties"]["image"],
                         "mcr.microsoft.com/aci/skr@sha256:b584057158c1f700edcdb0b3122628541da450acac48bd80512ee88c34f7649d")
        sidecar["properties"]["image"] = "mcr.microsoft.com/aci/skr:2.7"
        path.write_text(json.dumps(template))
        for phase in ("policy", "bind", "deploy"):
            with self.subTest(phase=phase):
                result = self.run_script("--apply", phase)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("reviewed Microsoft sidecar digest", result.stderr)
                self.assertEqual(self.mutations(), [])

    def test_bundle_pin_must_match_the_checked_in_manifest(self) -> None:
        result = self.run_script(
            "--apply",
            "template",
            QUILL_AZURE_BUNDLE_VERSION="0" * 32,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("bundle pin/manifest mismatch", result.stderr)
        self.assertIn(BUNDLE_VERSION, result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_dry_run_rejects_a_bundle_pin_manifest_mismatch(self) -> None:
        result = self.run_script(
            "template",
            QUILL_AZURE_BUNDLE_VERSION="0" * 32,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("bundle pin/manifest mismatch", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_build_rejects_a_bundle_pin_manifest_mismatch_before_mutation(self) -> None:
        result = self.run_script(
            "--apply",
            "build",
            QUILL_AZURE_BUNDLE_VERSION="0" * 32,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("bundle pin/manifest mismatch", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_runtime_enabled_secret_must_exist_in_the_bundle_manifest(self) -> None:
        result = self.run_script(
            "--apply",
            "template",
            QUILL_STEPFUN_SECRET="trustedrouter-unsealed-stepfun-key",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing bundle names: trustedrouter-unsealed-stepfun-key", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_print_env_can_describe_the_next_bundle_before_it_is_sealed(self) -> None:
        result = self.run_script(
            "print-env",
            QUILL_STEPFUN_SECRET="trustedrouter-unsealed-stepfun-key",
            QUILL_AZURE_BUNDLE_VERSION="0" * 32,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout)["QUILL_STEPFUN_SECRET"],
            "trustedrouter-unsealed-stepfun-key",
        )

    def test_tencent_uses_the_sealed_key_and_rejects_unsealed_overrides(self) -> None:
        result = self.run_script("print-env")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout).get("QUILL_TENCENT_SECRET"),
            "trustedrouter-tencent-tokenhub-api-key",
        )
        result = self.run_script(
            "--apply", "template",
            QUILL_TENCENT_SECRET="trustedrouter-unsealed-tencent-tokenhub-key",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing bundle names: trustedrouter-unsealed-tencent-tokenhub-key", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_apply_refuses_a_silent_manifest_override(self) -> None:
        manifest = self.state / "override.manifest"
        manifest.write_text(AZURE_BUNDLE_MANIFEST.read_text())
        result = self.run_script(
            "--apply",
            "template",
            AZURE_BUNDLE_MANIFEST=str(manifest),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Refusing an overridden Azure bundle manifest", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_gcp_runtime_configuration_is_rejected_before_mutation(self) -> None:
        for name, value in (
            ("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/google.json"),
            ("QUILL_ACME_CACHE_GCS_BUCKET", "legacy-gcs-cache"),
            ("QUILL_ACME_DNS_GCP_PROJECT", "legacy-project"),
            ("QUILL_ACME_DNS_MANAGED_ZONE", "legacy-zone"),
        ):
            with self.subTest(name=name):
                result = self.run_script("--apply", "preflight", **{name: value})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)
                self.assertEqual(self.mutations(), [])

    def test_unseeded_azure_cache_is_rejected_before_mutation(self) -> None:
        self.state_file("missing-cache-marker").touch()
        result = self.run_script("--apply", "preflight")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("migration marker", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_an_identity_without_the_cache_role_is_rejected(self) -> None:
        """The grant genuinely missing must still stop the deploy.

        This is what preflight is FOR: without it the enclave deploys, attests,
        and then cannot write the shared ACME cache.
        """
        self.state_file("no-acme-role").touch()
        result = self.run_script("--apply", "preflight")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lacks Storage Blob Data Contributor", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_a_role_query_that_fails_is_not_read_as_a_missing_grant(self) -> None:
        """The old check asked Graph and swallowed every error, so an outage
        read exactly like "the identity has no such role" -- aborting a deploy
        by accusing a correctly-configured identity. Worse, with a valid token
        the Graph call was measured HANGING past 120s, which inside a deploy is
        a stall with no TTY to prompt on rather than any kind of error.

        A query that cannot be answered must say so in its own words.
        """
        self.state_file("arm-broken").touch()
        result = self.run_script("--apply", "preflight")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not list role assignments", result.stderr)
        self.assertNotIn("lacks Storage Blob Data Contributor", result.stderr)
        self.assertEqual(self.mutations(), [])


class TestBindKeepsAWayBack(DeployHarness):
    """bind must widen the pin, not replace it.

    Replacing destroys the only record of what the RUNNING enclave is allowed to
    be, at the moment the deploy is most likely to fail: `deploy` has to delete
    the old group before creating the new one, so an ARM create that fails for
    an ordinary reason (ACR pull, capacity, quota) previously left no group and
    no way back — the old measurement being reconstructible only by reproducing
    the previous image bit for bit.
    """

    def test_a_failed_create_leaves_the_old_pin_accepted_and_rollback_possible(self) -> None:
        old_pin = self.healthy_deploy()
        self.state_file("create-fails").write_text("")

        result = self.run_script(
            "--apply", "build", "template", "policy", "bind", "deploy", ENCLAVE_CPU="4"
        )
        self.assertNotEqual(result.returncode, 0, "the ARM create was supposed to fail")

        pins = self.bound_pins()
        self.assertIn(
            old_pin,
            pins,
            "the outgoing measurement must still be accepted: anything that recycles the "
            "running enclave during the deploy window would otherwise be unrecoverable",
        )
        self.assertEqual(len(pins), 2, f"expected a {{old, new}} window, got {pins}")
        self.assertEqual(
            (self.work / "previous-hostdata.txt").read_text().strip(),
            old_pin,
            "bind must record the outgoing pin for rollback",
        )

        (self.state / "create-fails").unlink()
        rollback = self.run_script("--apply", "rollback")
        self.assertEqual(rollback.returncode, 0, rollback.stderr)
        self.assertEqual(self.bound_pins(), [old_pin], "rollback must restore the previous pin")

    def test_narrow_closes_the_window_and_repeated_binds_do_not_widen_it(self) -> None:
        old_pin = self.healthy_deploy()

        # Three binds without a narrow. The window must stay {old, current} —
        # a policy that accumulated every intermediate hash would leave the key
        # releasing to measurements nobody runs and nobody watches.
        for cpu in ("4", "6", "8"):
            result = self.run_script(
                "--apply", "build", "template", "policy", "bind", ENCLAVE_CPU=cpu
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            pins = self.bound_pins()
            self.assertEqual(len(pins), 2, f"window grew to {pins}")
            self.assertIn(old_pin, pins)

        result = self.run_script("--apply", "deploy", "narrow", ENCLAVE_CPU="8")
        self.assertEqual(result.returncode, 0, result.stderr)
        pins = self.bound_pins()
        self.assertEqual(len(pins), 1, f"narrow must close the window, got {pins}")
        self.assertNotIn(old_pin, pins)
        self.assertFalse((self.work / "previous-hostdata.txt").exists())


class TestGroupExistenceIsNotGuessed(DeployHarness):
    """"no such group" and "the CLI failed" are different facts.

    Collapsing both into an empty string makes an expired token look like a
    fresh region: the delete is skipped and the create becomes a PUT over a live
    confidential group, whose measured surface cannot change in place. bind has
    already re-pointed the key by then, so the result is the old group running
    on the old measurement while the key pins the new one — fine until the next
    cold start, then dead.
    """

    def test_a_failing_container_show_stops_the_deploy(self) -> None:
        self.healthy_deploy()
        result = self.run_script(
            "--apply", "build", "template", "policy", "bind", ENCLAVE_MEMORY_GB="8"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.clear_mutations()
        self.state_file("show-fails").write_text("")

        result = self.run_script("--apply", "deploy", ENCLAVE_MEMORY_GB="8")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not determine whether container group", result.stderr)
        self.assertEqual(
            self.mutations(),
            [],
            "an unreadable group must not be updated in place, nor blindly recreated",
        )

    def test_a_group_that_does_not_echo_its_policy_is_recreated_not_updated(self) -> None:
        self.healthy_deploy()
        self.state_file("show-omits-policy").write_text("")
        result = self.run_script(
            "--apply", "build", "template", "policy", "bind", ENCLAVE_MEMORY_GB="8"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.clear_mutations()

        result = self.run_script("--apply", "deploy", ENCLAVE_MEMORY_GB="8")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("MUTATE-DELETE-GROUP", self.mutations())
        self.assertTrue(any(line.startswith("MUTATE-CREATE-GROUP") for line in self.mutations()))

    def test_an_unchanged_definition_is_a_no_op(self) -> None:
        self.healthy_deploy()
        result = self.run_script("--apply", "template", "policy", "bind", "deploy")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("MUTATE-DELETE-GROUP", self.mutations())
        self.assertFalse(
            any(line.startswith("MUTATE-CREATE-GROUP") for line in self.mutations()),
            f"re-running an unchanged deploy must not recreate the group: {self.mutations()}",
        )


class TestVerifyReportsTheFailureItExistsFor(DeployHarness):
    """A 403 at boot must be diagnosed, not waited out.

    `Terminated` is a CONTAINER state; a container group whose containers have
    exited under restartPolicy=Never reports the GROUP state Succeeded. Handling
    only Failed|Terminated meant the Key Vault 403 — the exact failure this
    script exists to prevent — was the one path that spun the full
    VERIFY_TIMEOUT_SECONDS in silence and then died without dumping the log that
    says "http 403".
    """

    def test_a_group_that_exited_is_terminal_and_dumps_logs(self) -> None:
        for state in ("Succeeded", "Stopped", "Failed"):
            with self.subTest(state=state):
                self.healthy_deploy()
                self.state_file("group-state").write_text(state)
                self.state_file("container-logs").write_text(
                    "quill-enclave: FATAL skr release: http 403 from key vault"
                )

                result = self.run_script("--apply", "verify")

                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f"container group state is '{state}'", result.stderr)
                self.assertIn("http 403", result.stderr, "the diagnostic log must be dumped")

    def test_a_timeout_also_dumps_logs(self) -> None:
        self.healthy_deploy()
        # A state the script does not treat as terminal, so it times out.
        self.state_file("group-state").write_text("Pending")
        self.state_file("container-logs").write_text("quill-enclave: still pulling image")

        result = self.run_script("--apply", "verify")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not reach Running", result.stderr)
        self.assertIn("still pulling image", result.stderr, "a timeout must dump logs too")


class TestPolicyHashCrossCheck(DeployHarness):
    """The confcom cross-check must compare values, not spellings.

    The scrape was case-INSENSITIVE and the comparison case-SENSITIVE, so an
    acipolicygen build that prints uppercase hex refused to bind for ever, on
    every deploy, over the same 256-bit number written two ways.
    """

    def test_an_uppercase_hash_from_acipolicygen_is_accepted(self) -> None:
        result = self.run_script(
            "--apply", "build", "template", "policy", STUB_POLICY_HASH_UPPER="1"
        )
        self.assertEqual(
            result.returncode, 0, f"uppercase hex must not block the deploy:\n{result.stderr}"
        )
        hashed = (self.work / "cce-policy-hash.txt").read_text().strip()
        self.assertEqual(hashed, hashed.lower())
        self.assertEqual(len(hashed), 64)

    def test_a_genuinely_different_hash_still_stops_the_deploy(self) -> None:
        """The case tolerance above must not have hollowed out the check.

        acipolicygen reports a hash that is NOT sha256 of the policy it wrote.
        One of the two is what the hardware will put in x-ms-sevsnpvm-hostdata,
        and binding the other guarantees a 403 at boot, so neither may be used.
        """
        self.clear_mutations()
        result = self.run_script(
            "--apply", "build", "template", "policy", STUB_POLICY_HASH_OVERRIDE="b" * 64
        )

        self.assertNotEqual(result.returncode, 0, "a disagreeing hash must stop the deploy")
        self.assertIn("Refusing to bind either", result.stderr)
        self.assertFalse(
            any("MUTATE-BIND-KEY" in line for line in self.mutations()),
            "nothing may be bound while the two hashes disagree",
        )

    def test_an_uppercase_disagreement_is_still_a_disagreement(self) -> None:
        """Lowercasing must normalise spelling, not swallow different values."""
        result = self.run_script(
            "--apply",
            "build",
            "template",
            "policy",
            STUB_POLICY_HASH_OVERRIDE="b" * 64,
            STUB_POLICY_HASH_UPPER="1",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Refusing to bind either", result.stderr)


class TestWorkdirIsLocked(DeployHarness):
    """Two runs sharing $WORKDIR silently swap workloads.

    $WORKDIR is derived from $CONTAINER_GROUP alone, so A and B share
    template.json and cce-policy-hash.txt. Interleaved, A ends up deploying B's
    template while the key pins B's hash — and the guard passes, because BOTH of
    its operands came from the clobbered files. Nothing downstream can detect
    it: the live group really is B's and the key really does pin B.
    """

    def test_a_second_run_refuses_to_share_the_workdir(self) -> None:
        self.healthy_deploy()
        lock = Path(str(self.work) + ".lock")
        lock.mkdir()
        # A pid that is certainly alive: this test process.
        (lock / "pid").write_text(str(os.getpid()))
        self.clear_mutations()

        result = self.run_script("--apply", "build", "template", "policy", "bind", "deploy")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already holds", result.stderr)
        self.assertEqual(self.mutations(), [], "the blocked run must not touch Azure")

    def test_a_stale_lock_is_reclaimed_and_released(self) -> None:
        lock = Path(str(self.work) + ".lock")
        lock.mkdir()
        # A pid that cannot be running: 0 is never a real user process here, and
        # the script treats an unreadable/absent holder as stale.
        (lock / "pid").write_text("999999")

        result = self.run_script("--apply", "build")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("stale lock", result.stderr)
        self.assertFalse(lock.exists(), "the lock must be released when the run ends")


def install_moving_head(bin_dir: Path, first: str, later: str) -> None:
    """Make `git rev-parse HEAD` answer `first` once, then `later` forever.

    That is HEAD advancing while a long `az acr build` runs. The script has
    exactly one legitimate reason to ask git anything, so every other git
    invocation is passed to the real binary.
    """
    stub = bin_dir / "git"
    stub.write_text(
        "#!/usr/bin/env bash\n"
        'if [ "$1" = -C ] && [ "$3" = rev-parse ] && [ "$4" = HEAD ]; then\n'
        '  n=$(cat "$STUB_STATE/git-rev-parse-calls" 2>/dev/null || echo 0); n=$((n + 1))\n'
        '  echo "$n" > "$STUB_STATE/git-rev-parse-calls"\n'
        f'  if [ "$n" -eq 1 ]; then echo "{first}"; else echo "{later}"; fi\n'
        "  exit 0\n"
        "fi\n"
        'exec /usr/bin/git "$@"\n'
    )
    stub.chmod(0o755)


class TestBuildSurfacesDigestChurn(DeployHarness):
    """A moving image digest silently recreates production.

    IMAGE_TAG is minted from a fresh timestamp and `az acr build` runs
    unconditionally, so whether an unchanged source tree stays a no-op depends
    entirely on ACR producing a byte-identical manifest — and an OCI image
    config carries a `created` timestamp. If the digest moves, the template
    moves, the policy moves, and phase_deploy correctly deletes and recreates a
    healthy group for a source tree that did not change. That has to be visible,
    and avoidable.
    """

    def test_a_changed_digest_is_reported(self) -> None:
        self.run_script("--apply", "build")
        self.state_file("image-digest").write_text("sha256:" + "b" * 64)

        result = self.run_script("--apply", "build")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("image digest CHANGED", result.stderr)
        self.assertIn("REUSE_IMAGE=1", result.stderr)

    def test_reuse_image_skips_the_build(self) -> None:
        self.run_script("--apply", "build")
        self.clear_mutations()

        result = self.run_script("--apply", "build", REUSE_IMAGE="1")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mutations(), [], "REUSE_IMAGE must not rebuild")

    def test_build_commit_is_the_image_source_revision_and_survives_reuse(self) -> None:
        # build-commit.txt is what phase_template pins to its template and the
        # publish hint later names. It must be the very value the image was
        # given as SOURCE_REVISION — resolved ONCE, so a HEAD that advances
        # during the build cannot split the two — and REUSE_IMAGE must keep it
        # with the digest it belongs to.
        first, later = "a" * 40, "b" * 40
        install_moving_head(self.bin, first, later)
        result = self.run_script("--apply", "build")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read_state("acr-build-arg"), f"SOURCE_REVISION={first}")
        self.assertEqual((self.work / "build-commit.txt").read_text(), first)
        self.assertEqual(self.read_state("git-rev-parse-calls"), "1", "HEAD must be resolved exactly once per build")

        (self.work / "build-commit.txt").write_text("0" * 40)
        reused = self.run_script("--apply", "build", REUSE_IMAGE="1")
        self.assertEqual(reused.returncode, 0, reused.stderr)
        self.assertEqual((self.work / "build-commit.txt").read_text(), "0" * 40)


class TestPublishHintNamesTheVerifiedBuild(DeployHarness):
    """The MEASUREMENT NOT PUBLISHED hint must describe the template verify checked.

    image-digest.txt and build-commit.txt describe the LATEST build. A `build`
    run after the deploy, never templated or deployed, replaces them; a verify
    then still checks the deployed template, and a hint that read the latest
    files would tell the operator to publish a digest nothing is running.
    """

    def _enclave(self, template: dict) -> dict:
        for container in template["resources"][0]["properties"]["containers"]:
            if container["name"] == "quill-enclave":
                return container["properties"]
        raise AssertionError("no quill-enclave container in the template")

    def test_hint_names_the_templates_digest_bundle_and_pinned_commit(self) -> None:
        self.healthy_deploy()
        template = json.loads((self.work / "template.json").read_text())
        enclave = self._enclave(template)
        deployed_digest = enclave["image"].split("@", 1)[1]
        deployed_bundle = next(
            item["value"] for item in enclave["environmentVariables"] if item["name"] == "QUILL_AZURE_BUNDLE_VERSION"
        )
        pinned_commit = (self.work / "template-build-commit.txt").read_text()
        self.assertRegex(pinned_commit, r"^[0-9a-f]{40}$")
        self.assertEqual(deployed_bundle, BUNDLE_VERSION)

        # A later build that was never templated or deployed, from a HEAD that
        # has moved on: every "latest" file now disagrees with the template.
        later_commit = "c" * 40
        install_moving_head(self.bin, later_commit, later_commit)
        self.state_file("image-digest").write_text("sha256:" + "f" * 64)
        rebuilt = self.run_script("--apply", "build")
        self.assertEqual(rebuilt.returncode, 0, rebuilt.stderr)
        self.assertEqual((self.work / "image-digest.txt").read_text(), "sha256:" + "f" * 64)
        self.assertEqual((self.work / "build-commit.txt").read_text(), later_commit)
        self.assertEqual((self.work / "template-build-commit.txt").read_text(), pinned_commit)

        # And a shell whose bundle pin differs from the one the template measured.
        shell_bundle = "e" * 32
        self.assertNotEqual(shell_bundle, deployed_bundle)
        self.allow_gcloud()
        self.allow_curl()
        verifier = self.bin / "stub-verify-ok"
        verifier.write_text("#!/usr/bin/env bash\nexit 0\n")
        verifier.chmod(0o755)
        result = self.run_script(
            "--apply", "verify", VERIFY_ATTESTATION_CMD=str(verifier), QUILL_AZURE_BUNDLE_VERSION=shell_bundle
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MEASUREMENT NOT PUBLISHED", result.stderr)
        hints = [line for line in result.stderr.splitlines() if "--azure-region " in line]
        self.assertEqual(len(hints), 1, result.stderr)
        spec = hints[0].split("--azure-region ", 1)[1].strip()
        group, _, values = spec.partition("=")
        self.assertEqual(group, "quill-enclave-" + self.script_env().get("LOCATION", "uaenorth"))
        self.assertEqual(values, f"{deployed_bundle},{pinned_commit},{deployed_digest}")
        for leaked in ("f" * 64, later_commit, shell_bundle):
            self.assertNotIn(leaked, hints[0])
        self.assertIn("--plane azure", result.stderr)


class TestCredentialStoreIsNotWritable(DeployHarness):
    """The operator's Azure credential store is mounted into a container that
    also holds the host docker socket.

    On Linux ~/.azure/msal_token_cache.json is plaintext when no keyring backend
    is present. Read access is unavoidable (confcom pulls from a private ACR);
    write access buys nothing, and it is also how `az extension add` lands
    ROOT-OWNED files inside the operator's own config directory — after which
    their next host-side `az` fails with EACCES on its own config.
    """

    def test_the_azure_config_dir_is_mounted_read_only(self) -> None:
        result = self.run_script("--apply", "build", "template", "policy")
        self.assertEqual(result.returncode, 0, result.stderr)

        docker_log = (self.state / "docker.log").read_text()
        self.assertIn(f"{self.home}/.azure:", docker_log, "the credential store is still mounted")
        mounts = [
            token
            for token in docker_log.split()
            if token.startswith(f"{self.home}/.azure:")
        ]
        self.assertTrue(mounts, docker_log)
        for mount in mounts:
            self.assertTrue(
                mount.endswith(":ro"),
                f"{mount} must be read-only: this container also has the host docker socket",
            )
            self.assertNotIn(
                ":/root/.azure",
                mount,
                "binding it at AZURE_CONFIG_DIR is what makes `az extension add` write "
                "root-owned files into the operator's own config directory",
            )

    def test_the_container_gets_a_writable_config_dir_elsewhere(self) -> None:
        result = self.run_script("--apply", "build", "template", "policy")
        self.assertEqual(result.returncode, 0, result.stderr)
        docker_log = (self.state / "docker.log").read_text()
        self.assertIn(
            "AZURE_CONFIG_DIR=/azure-config",
            docker_log,
            "az writes commandIndex.json/versionCheck.json/logs on nearly every "
            "invocation and would fail against a read-only config dir",
        )


class TestAzureImageTmpMode(unittest.TestCase):
    """/tmp in the Azure image must actually carry the mode the file claims.

    `COPY <dir> <dest>` copies the CONTENTS of <dir>, so `COPY /out/tmp /tmp`
    creates /tmp implicitly with the default 0755 and silently drops the
    preceding `chmod 1777` — the built layer really contained
    `drwxr-xr-x 0/0 tmp/`, which `docker save | tar -tv` shows. `--chmod` does
    not help either: it applies to the entries being copied, not to a
    destination the copy invents. Copying the PARENT makes tmp/ an entry that is
    itself copied, so its mode survives.

    The load-bearing part was always that /tmp EXISTS (cmd/enclave/main.go
    writes /tmp/gcp-sa.json with no MkdirAll and exits 1 if it cannot), and that
    part worked. What did not work was the documented mode — and a comment
    asserting a permission the image does not have is what the next change gets
    built on.
    """

    DOCKERFILE = REPO_ROOT / "enclave-go" / "Dockerfile.enclave.azure.multi"

    def test_tmp_is_copied_as_an_entry_not_as_contents(self) -> None:
        text = self.DOCKERFILE.read_text()
        self.assertIn(
            "chmod 1777 /out/rootfs/tmp",
            text,
            "the staging directory is what lets the mode reach the image",
        )
        self.assertIn(
            "COPY --from=builder /out/rootfs/ /",
            text,
            "copying the PARENT makes tmp/ a copied entry, so its mode survives",
        )
        self.assertNotIn(
            "COPY --from=builder /out/tmp /tmp",
            text,
            "this form copies the CONTENTS of /out/tmp and drops the chmod: the layer "
            "ends up with drwxr-xr-x, not the 1777 the comment claims",
        )

    def test_the_runtime_stage_still_creates_tmp(self) -> None:
        """The actual boot requirement, independent of the mode."""
        text = self.DOCKERFILE.read_text()
        runtime = text.split("FROM scratch", 1)[1]
        self.assertIn(
            "/out/rootfs/",
            runtime,
            "without this the scratch image has no writable /tmp for runtime scratch files",
        )


class TestSecretNameListsDoNotDrift(unittest.TestCase):
    """The deploy script's QUILL_*_SECRET list must match the sealer's table.

    The sealer's mirror of secrets.go is pinned by a Go test. The SHELL's list
    had no such check: a provider added to secrets.go and the sealer but not
    here leaves CI green and ships a deploy with that provider silently
    unconfigured.
    """

    def test_render_env_json_names_every_binding(self) -> None:
        sealer_output = subprocess.run(
            [sys.executable, str(SEALER), "--print-bindings"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        bindings = json.loads(sealer_output)
        # The deploy configures the PRIMARY spelling of each binding; the legacy
        # aliases exist only so an old container-group env still boots.
        primary = sorted(binding["envs"][0] for binding in bindings)

        script = SCRIPT.read_text()
        # The list render_env_json iterates, i.e. what actually reaches the
        # container group's measured env.
        start = script.index("for name in (")
        end = script.index("):", start)
        rendered = sorted(
            token.strip().strip('",')
            for token in script[start:end].replace("for name in (", "").split(",")
            if token.strip().strip('",').startswith("QUILL_")
        )

        self.assertEqual(
            rendered,
            primary,
            "tools/deploy-azure-aci.sh and tools/azure-seal-bundle.py disagree about which "
            "secrets this deploy configures; a name in one and not the other ships a "
            "provider the enclave never sees",
        )

    def test_every_rendered_name_has_a_default(self) -> None:
        script = SCRIPT.read_text()
        start = script.index("for name in (")
        end = script.index("):", start)
        rendered = {
            token.strip().strip('",')
            for token in script[start:end].split(",")
            if token.strip().strip('",').startswith("QUILL_")
        }
        defaults = {
            line.split("=", 1)[0]
            for line in script.splitlines()
            if line.startswith("QUILL_") and "=" in line
        }
        self.assertEqual(
            rendered - defaults,
            set(),
            "a name rendered into the container env with no default above is always empty, "
            "so the provider is silently unconfigured",
        )


class TestUnpinnedBundleIsRefused(DeployHarness):
    """f610fd9 shipped this guard with no test at all.

    SKR gates WHO may open the bundle, never WHICH bundle — so a deploy that
    follows the mutable "current" version can be silently substituted or
    rolled back underneath a measurement that still verifies. The refusal is
    the only thing closing that hole, which makes an untested refusal a
    security control nobody knows is working.
    """

    def test_apply_without_a_pin_is_fatal_and_mutates_nothing(self) -> None:
        result = self.run_script(
            "--apply", "build", "template", "policy", "bind", "deploy",
            QUILL_AZURE_BUNDLE_VERSION="",
        )
        self.assertNotEqual(result.returncode, 0, "an unpinned --apply must not proceed")
        self.assertIn("FATAL", result.stderr)
        self.assertIn("QUILL_AZURE_BUNDLE_VERSION", result.stderr)
        # The point is not just the exit code: refusing AFTER mutating Azure
        # would leave exactly the half-applied state the guard exists to avoid.
        self.assertEqual(self.mutations(), [], "a refused deploy must touch nothing")

    def test_dry_run_without_a_pin_only_warns(self) -> None:
        """A dry run cannot substitute anything, so it must stay reviewable."""
        result = self.run_script(
            "build", "template", "policy", QUILL_AZURE_BUNDLE_VERSION="",
        )
        self.assertEqual(result.returncode, 0, result.stderr[-800:])

    def test_the_escape_hatch_works_and_is_explicit(self) -> None:
        result = self.run_script(
            "--apply", "build", "template",
            QUILL_AZURE_BUNDLE_VERSION="", ALLOW_UNPINNED_BUNDLE="1",
        )
        self.assertEqual(result.returncode, 0, result.stderr[-800:])

    def test_the_pin_reaches_the_MEASURED_env(self) -> None:
        """A pin the CCE policy does not measure is decoration: the container
        could be started with a different bundle version and still attest."""
        import json as _json
        result = self.run_script("print-env", QUILL_AZURE_BUNDLE_VERSION=BUNDLE_VERSION)
        self.assertEqual(result.returncode, 0, result.stderr[-800:])
        env = _json.loads(result.stdout)
        self.assertEqual(env.get("QUILL_AZURE_BUNDLE_VERSION"), BUNDLE_VERSION)


class TestPolicyPullIsDryRunSafe(DeployHarness):
    """9e16b0f's pre-pull ran bare, so it fired on a DRY RUN too.

    On a dry run the digest is the synthetic sha256:DRYRUN000... that no
    registry has, so every dry run died at "cannot pull". That contradicts the
    script's own require_tool contract - a dry run must produce a reviewable
    template on a laptop with neither az nor docker - and made the SAFE command
    the failing one.
    """

    def test_dry_run_does_not_pull(self) -> None:
        result = self.run_script("build", "template", "policy")
        self.assertEqual(result.returncode, 0, result.stderr[-800:])
        self.assertIn("DRY-RUN", result.stderr)
        self.assertNotIn("cannot pull", result.stderr)

    def test_apply_does_pull_before_confcom(self) -> None:
        """The pull must still happen for real, and BEFORE the policy gen -
        confcom's own pull rides the socket anonymously and 401s against ACR."""
        result = self.run_script("--apply", "build", "template", "policy")
        self.assertEqual(result.returncode, 0, result.stderr[-800:])
        log = (self.state / "docker.log").read_text() if (self.state / "docker.log").exists() else ""
        pull_at = log.find("pull")
        gen_at = log.find("acipolicygen")
        self.assertNotEqual(pull_at, -1, f"no docker pull recorded; log={log[:400]}")
        if gen_at != -1:
            self.assertLess(pull_at, gen_at, "the pull must precede confcom's policy generation")



class TestReleasePolicyIsMultiRegionSafe(unittest.TestCase):
    """One SKR key serves every Azure region; each region attests against its OWN
    MAA instance. Rendering the policy from one deploy's values alone drops the
    other region's clause, and that region's next COLD START takes a Key Vault
    403 and never returns — an outage in a region nobody touched, caused by
    deploying its neighbour.

    So a deploy owns the clauses naming its own authority and must carry every
    other authority's clause through untouched. That also makes the two deploys
    order-independent, which matters because nothing locks between them.
    """

    UAEN = "https://trquilluaen.uaen.attest.azure.net"
    SEA = "https://trquillsea.sasia.attest.azure.net"

    def _render(self, maa, hostdata, existing):
        """Run the script's embedded policy renderer against a given prior policy."""
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out.json")
            prior = os.path.join(tmp, "prior.json")
            with open(prior, "w") as fh:
                json.dump(existing, fh) if existing is not None else fh.write("")
            src = _extract_release_policy_python()
            subprocess.run(
                [sys.executable, "-c", src, out, maa, prior, *hostdata],
                check=True, capture_output=True, text=True,
            )
            with open(out) as fh:
                return json.load(fh)

    def _authorities(self, policy):
        return sorted({c["authority"] for c in policy["anyOf"]})

    def _hostdata_for(self, policy, authority):
        out = []
        for c in policy["anyOf"]:
            if c["authority"] != authority:
                continue
            for claim in c["allOf"]:
                if claim["claim"] == "x-ms-sevsnpvm-hostdata":
                    out.append(claim["equals"])
        return sorted(out)

    def test_first_region_writes_its_own_clause(self) -> None:
        pol = self._render(self.UAEN.removeprefix("https://"), ["aa" * 32], None)
        self.assertEqual(self._authorities(pol), [self.UAEN])
        self.assertEqual(self._hostdata_for(pol, self.UAEN), ["aa" * 32])

    def test_second_region_does_not_drop_the_first(self) -> None:
        first = self._render(self.UAEN.removeprefix("https://"), ["aa" * 32], None)
        both = self._render(self.SEA.removeprefix("https://"), ["bb" * 32], first)
        self.assertEqual(self._authorities(both), sorted([self.SEA, self.UAEN]))
        self.assertEqual(self._hostdata_for(both, self.UAEN), ["aa" * 32],
                         "deploying southeastasia must not disturb uaenorth's clause")
        self.assertEqual(self._hostdata_for(both, self.SEA), ["bb" * 32])

    def test_redeploying_a_region_replaces_only_its_own_clauses(self) -> None:
        first = self._render(self.UAEN.removeprefix("https://"), ["aa" * 32], None)
        both = self._render(self.SEA.removeprefix("https://"), ["bb" * 32], first)
        # uaenorth rolls to a new measurement, spanning old+new during the window
        rolled = self._render(self.UAEN.removeprefix("https://"), ["aa" * 32, "cc" * 32], both)
        self.assertEqual(self._hostdata_for(rolled, self.UAEN), sorted(["aa" * 32, "cc" * 32]))
        self.assertEqual(self._hostdata_for(rolled, self.SEA), ["bb" * 32],
                         "rolling uaenorth must leave southeastasia untouched")

    def test_deploy_order_does_not_matter(self) -> None:
        a = self._render(self.SEA.removeprefix("https://"), ["bb" * 32],
                         self._render(self.UAEN.removeprefix("https://"), ["aa" * 32], None))
        b = self._render(self.UAEN.removeprefix("https://"), ["aa" * 32],
                         self._render(self.SEA.removeprefix("https://"), ["bb" * 32], None))
        self.assertEqual(self._authorities(a), self._authorities(b))
        for auth in self._authorities(a):
            self.assertEqual(self._hostdata_for(a, auth), self._hostdata_for(b, auth))

    def test_an_unreadable_prior_policy_is_REFUSED(self) -> None:
        """Semantics deliberately inverted after this bit in production.

        This originally asserted that a corrupt prior policy should not block a
        deploy. That is wrong: if the key HAS a policy we cannot read, rendering
        from this deploy's values alone silently revokes every other region.
        "Unreadable" and "absent" are different facts and only absent is safe.
        The decoder therefore fails, and the shell refuses.
        """
        with tempfile.TemporaryDirectory() as tmp:
            raw = os.path.join(tmp, "raw")
            with open(raw, "w") as fh:
                fh.write("{ this is not json")
            r = subprocess.run(
                [sys.executable, str(Path(__file__).with_name("azure_decode_release_policy.py")), raw],
                capture_output=True, text=True,
            )
        self.assertNotEqual(r.returncode, 0,
                            "an unreadable policy must fail, never look like an absent one")
        self.assertEqual(r.stdout, "")

    def test_pinning_nothing_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run(
                [sys.executable, "-c", _extract_release_policy_python(),
                 os.path.join(tmp, "o.json"), "x.attest.azure.net", os.path.join(tmp, "none.json")],
                capture_output=True, text=True,
            )
        self.assertNotEqual(r.returncode, 0, "a policy pinning no hostdata must be refused")


def _extract_release_policy_python() -> str:
    """Pull the python heredoc out of write_release_policy so the test exercises
    the SHIPPING renderer rather than a copy that can drift from it."""
    src = pathlib.Path(__file__).with_name("deploy-azure-aci.sh").read_text()
    start = src.index("write_release_policy() {")
    body = src[start:src.index("\nPY\n", start)]
    return body[body.index("<<'PY'\n") + len("<<'PY'\n"):]


class TestReleasePolicyDecoder(unittest.TestCase):
    """`az keyvault key show --query releasePolicy.encodedPolicy -o tsv` returns a
    PYTHON BYTES REPR, not base64, despite the field name. `base64 -d` on it
    yields nothing — and an empty result was indistinguishable from "this key has
    no policy", so the multi-region carry-over would have concluded there was
    nothing to preserve and silently revoked every other region's access to the
    bootstrap key. Those regions keep serving until their next cold start, then
    never come back.

    "Could not read it" and "there is nothing there" are different facts and only
    the second is safe to act on, so the decoder reports failure rather than
    emitting empty.
    """

    DECODER = Path(__file__).with_name("azure_decode_release_policy.py")
    POLICY = {
        "version": "1.0.0",
        "anyOf": [{
            "authority": "https://trquilluaen.uaen.attest.azure.net",
            "allOf": [{"claim": "x-ms-sevsnpvm-hostdata", "equals": "aa" * 32}],
        }],
    }

    def _run(self, raw):
        with tempfile.TemporaryDirectory() as tmp:
            f = os.path.join(tmp, "raw")
            with open(f, "w") as fh:
                fh.write(raw)
            return subprocess.run([sys.executable, str(self.DECODER), f],
                                  capture_output=True, text=True)

    def test_decodes_the_python_bytes_repr_the_cli_actually_returns(self) -> None:
        raw = repr(json.dumps(self.POLICY).encode())
        r = self._run(raw)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), self.POLICY)

    def test_decodes_real_base64_too(self) -> None:
        raw = base64.b64encode(json.dumps(self.POLICY).encode()).decode()
        r = self._run(raw)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), self.POLICY)

    def test_decodes_plain_json(self) -> None:
        r = self._run(json.dumps(self.POLICY))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout), self.POLICY)

    def test_garbage_FAILS_rather_than_emitting_empty(self) -> None:
        """The whole point: an unreadable policy must not look like an absent one."""
        for raw in ("!!!not-a-policy!!!", "b'not json'", '{"version":"1.0.0"}'):
            with self.subTest(raw=raw):
                r = self._run(raw)
                self.assertNotEqual(r.returncode, 0,
                                    f"{raw!r} must fail, not silently yield nothing")
                self.assertEqual(r.stdout, "")

    def test_empty_input_fails(self) -> None:
        self.assertNotEqual(self._run("").returncode, 0)
        self.assertNotEqual(self._run("None").returncode, 0)


class TestBoundHostdataIsScopedToThisRegion(DeployHarness):
    """The release policy is SHARED across regions; reads of it must not be.

    One key, one `anyOf` clause per region. Reading hostdata across every
    clause was correct when there was one region and silently wrong at two: it
    makes `bind` compute its baseline from the other region's measurement, so
    bringing up region two widens region two's clause to also accept region
    one's workload — and `rollback` in region two then restores region one's
    hashes into region two's clause, a state no deploy of region two can reach
    or undo.
    """

    def test_bind_does_not_absorb_another_regions_measurement(self) -> None:
        foreign = "f" * 64
        self.state_file("foreign-hostdata").write_text(foreign)

        mine = self.healthy_deploy()

        self.assertNotIn(
            foreign,
            self.bound_pins(),
            "this region's clause absorbed another region's measurement",
        )
        self.assertIn(mine, self.bound_pins())

    def test_the_other_regions_clause_survives_the_write(self) -> None:
        """Scoping the READ must not turn into dropping the other clause.

        Losing it is worse than absorbing it: the other region keeps serving
        and fails its next COLD START, which is the quietest way to lose a
        region.
        """
        foreign = "f" * 64
        self.state_file("foreign-hostdata").write_text(foreign)
        self.healthy_deploy()

        written = json.loads((self.work / "release-policy.json").read_text())
        authorities = {clause["authority"] for clause in written["anyOf"]}
        self.assertIn(FOREIGN_AUTHORITY, authorities, "the other region's clause was dropped")


class TestAuditSeesWhatDashboardsCannot(DeployHarness):
    """`audit` asks the two questions about a region that is already up.

    Both describe a fleet that is serving, green, and wrong about what happens
    NEXT — which is why nothing else reports them.
    """

    def test_a_clean_region_audits_clean(self) -> None:
        self.healthy_deploy()
        result = self.run_script("audit")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("audit clean", result.stderr)

    def test_an_open_bind_window_is_a_failure(self) -> None:
        """A deploy that died at `verify` leaves {old, new} pinned forever.

        The retired measurement keeps the right to unseal every current
        provider credential. UAE North was in exactly this state when `audit`
        was written, from a deploy weeks earlier.
        """
        live = self.healthy_deploy()
        retired = "1" * 64
        self.state_file("bound-hostdata").write_text(f"{live}\n{retired}")

        result = self.run_script("audit")

        self.assertNotEqual(result.returncode, 0, "an open bind window audited clean")
        self.assertIn("bind window is still OPEN", result.stderr)
        self.assertIn(retired, result.stderr)

    def test_a_running_workload_that_lost_its_authorization_is_a_failure(self) -> None:
        """It is serving only because it holds its secrets in MEMORY.

        It dies at its next cold start — an ACI host maintenance event, at no
        time of anyone's choosing. Nothing between now and then reports it.
        """
        self.healthy_deploy()
        self.state_file("bound-hostdata").write_text("2" * 64)

        result = self.run_script("audit")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("NOT in this authority", result.stderr)
        self.assertIn("cold start", result.stderr)

    def test_audit_never_mutates(self) -> None:
        """It runs against production to answer a question, so it must be inert
        even when it finds problems."""
        live = self.healthy_deploy()
        self.state_file("bound-hostdata").write_text(f"{live}\n{'1' * 64}")
        self.clear_mutations()

        self.run_script("--apply", "audit")

        self.assertEqual(self.mutations(), [], "audit mutated Azure")

    def test_a_region_with_no_group_yet_is_not_a_failure(self) -> None:
        """Before a region's first deploy there is nothing to check, and
        `audit` must not become a thing operators learn to ignore."""
        # The key already exists, carrying the first region's clause.
        self.state_file("foreign-hostdata").write_text("f" * 64)
        result = self.run_script("audit")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_audit_ignores_the_other_regions_clauses(self) -> None:
        """Otherwise every region audits dirty as soon as a second exists."""
        self.state_file("foreign-hostdata").write_text("f" * 64)
        self.healthy_deploy()
        result = self.run_script("audit")
        self.assertEqual(result.returncode, 0, result.stderr)


class TestNarrowLive(DeployHarness):
    """Closing a window whose deploy workdir is long gone.

    `narrow` narrows to what THIS workspace built, which is unavailable in the
    situation that actually leaves windows open: a deploy that failed weeks
    ago, on another machine, into a temp directory. `audit` could then see the
    window and offer no way to close it, which is how it stays open.
    """

    def _verifier(self, *, succeeds: bool) -> str:
        path = self.bin / "stub-verify"
        path.write_text(
            "#!/usr/bin/env bash\n"
            f'echo "$@" >> "$STUB_STATE/verify.log"\n'
            f"exit {0 if succeeds else 1}\n"
        )
        path.chmod(0o755)
        return str(path)

    def test_narrows_to_the_live_workload(self) -> None:
        live = self.healthy_deploy()
        self.state_file("bound-hostdata").write_text(f"{live}\n{'1' * 64}")

        result = self.run_script(
            "--apply", "narrow-live", VERIFY_ATTESTATION_CMD=self._verifier(succeeds=True)
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.bound_pins(), [live])
        self.assertIn("--connect-ip 10.0.0.9", self.read_state("verify.log"))

    def test_refuses_to_narrow_when_live_group_has_no_ip(self) -> None:
        live = self.healthy_deploy()
        retired = "1" * 64
        self.state_file("bound-hostdata").write_text(f"{live}\n{retired}")
        self.state_file("group-ip").write_text("")
        self.clear_mutations()

        result = self.run_script(
            "--apply", "narrow-live", VERIFY_ATTESTATION_CMD=self._verifier(succeeds=True)
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("has no IP", result.stderr)
        self.assertEqual(sorted(self.bound_pins()), sorted([live, retired]))
        self.assertFalse(self.state_file("verify.log").exists())

    def test_refuses_when_the_live_enclave_does_not_attest(self) -> None:
        """Narrowing to an UNVERIFIED measurement is strictly worse than the
        open window it replaces: it revokes every other measurement while
        blessing one nobody has checked."""
        live = self.healthy_deploy()
        retired = "1" * 64
        self.state_file("bound-hostdata").write_text(f"{live}\n{retired}")
        self.clear_mutations()

        result = self.run_script(
            "--apply", "narrow-live", VERIFY_ATTESTATION_CMD=self._verifier(succeeds=False)
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did NOT attest", result.stderr)
        self.assertEqual(
            sorted(self.bound_pins()),
            sorted([live, retired]),
            "the pin was changed despite a failed attestation",
        )

    def test_verifies_against_this_regions_authority(self) -> None:
        """*.attest.azure.net is a namespace every Azure tenant can join, not
        an authority. A verifier called without the issuer pin proves nothing.
        """
        self.healthy_deploy()
        verifier = self._verifier(succeeds=True)
        self.run_script("--apply", "narrow-live", VERIFY_ATTESTATION_CMD=verifier)

        recorded = self.read_state("verify.log")
        self.assertIn("--expected-maa-issuer", recorded)
        self.assertIn("https://" + os.environ.get(
            "MAA_ENDPOINT", "trquilluaen.uaen.attest.azure.net"), recorded)

    def test_default_verifier_uses_the_committed_script_lock(self) -> None:
        self.assertTrue(
            (REPO_ROOT / "tools" / "verify-attestation.py.lock").is_file(),
            "--locked is only meaningful when the script lock is committed",
        )
        self.healthy_deploy()
        uv = self.bin / "uv"
        uv.write_text(
            "#!/usr/bin/env bash\n"
            'echo "$@" >> "$STUB_STATE/uv.log"\n'
            "exit 0\n"
        )
        uv.chmod(0o755)

        result = self.run_script(
            "--apply",
            "narrow-live",
            VERIFY_ATTESTATION_CMD="",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        invocation = self.read_state("uv.log")
        self.assertIn("run --locked --script", invocation)
        self.assertIn("tools/verify-attestation.py", invocation)
        self.assertIn("--expected-maa-issuer", invocation)

    def test_stale_attestation_lock_fails_before_all_mutations(self) -> None:
        uv = self.bin / "uv"
        uv.write_text(
            "#!/usr/bin/env bash\n"
            'echo "$@" >> "$STUB_STATE/uv.log"\n'
            "exit 1\n"
        )
        uv.chmod(0o755)

        result = self.run_script(
            "--apply",
            "all",
            VERIFY_ATTESTATION_CMD="",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lock is missing or stale", result.stderr)
        self.assertEqual(self.mutations(), [])
        self.assertIn("lock --check --script", self.read_state("uv.log"))

    def test_dry_run_does_not_narrow(self) -> None:
        live = self.healthy_deploy()
        retired = "1" * 64
        self.state_file("bound-hostdata").write_text(f"{live}\n{retired}")
        self.clear_mutations()

        result = self.run_script("narrow-live", VERIFY_ATTESTATION_CMD=self._verifier(succeeds=True))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_refuses_when_nothing_is_running(self) -> None:
        result = self.run_script(
            "--apply", "narrow-live", VERIFY_ATTESTATION_CMD=self._verifier(succeeds=True)
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("nothing live to narrow to", result.stderr)


class TestBundlePinGuardFiresWhereItApplies(DeployHarness):
    """A guard that fires where it does not apply gets routed around where it does.

    The only way past the unpinned-bundle refusal is ALLOW_UNPINNED_BUNDLE=1.
    While it fired on every --apply, an operator repairing a release policy at
    2am had to set that variable — and carried the habit into the one phase
    where it silently un-pins the secret set of a real deploy.
    """

    def test_deploy_still_refuses_an_unpinned_bundle(self) -> None:
        self.healthy_deploy()
        result = self.run_script("--apply", "deploy", QUILL_AZURE_BUNDLE_VERSION="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("QUILL_AZURE_BUNDLE_VERSION is unset", result.stderr)

    def test_build_still_refuses_an_unpinned_bundle(self) -> None:
        """The version is baked into the measured container at build time."""
        result = self.run_script("--apply", "build", QUILL_AZURE_BUNDLE_VERSION="")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("QUILL_AZURE_BUNDLE_VERSION is unset", result.stderr)

    def test_repair_phases_do_not_demand_a_bundle_version(self) -> None:
        """narrow, narrow-live and rollback never read the bundle and cannot
        pin anything, so there is nothing for the operator to supply."""
        live = self.healthy_deploy()
        self.state_file("bound-hostdata").write_text(f"{live}\n{'1' * 64}")
        verifier = self.bin / "stub-verify-ok"
        verifier.write_text("#!/usr/bin/env bash\nexit 0\n")
        verifier.chmod(0o755)

        result = self.run_script(
            "--apply", "narrow-live",
            QUILL_AZURE_BUNDLE_VERSION="",
            VERIFY_ATTESTATION_CMD=str(verifier),
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.bound_pins(), [live])

    def test_audit_does_not_demand_a_bundle_version(self) -> None:
        self.healthy_deploy()
        result = self.run_script("--apply", "audit", QUILL_AZURE_BUNDLE_VERSION="")
        self.assertEqual(result.returncode, 0, result.stderr)


class TestRestartPolicyIsTheAvailabilityBudget(DeployHarness):
    """`Never` made every one-off fault permanent.

    A panic, an OOM, a transient upstream stall — anything that exits the
    process once — left the group in `Succeeded` forever, serving nothing,
    until a human noticed. Four nines is 52 minutes a YEAR; one un-restarted
    crash spends the entire budget before anyone has read the page.
    """

    def test_the_group_restarts_on_failure_by_default(self) -> None:
        self.healthy_deploy()
        template = json.loads((self.work / "template.json").read_text())
        self.assertEqual(
            template["resources"][0]["properties"]["restartPolicy"],
            "OnFailure",
            "a fault that exits the process once would be a permanent outage",
        )

    def test_never_is_still_reachable_for_debugging(self) -> None:
        """A region being actively debugged wants one clear failure, not a loop."""
        self.healthy_deploy(RESTART_POLICY="Never")
        template = json.loads((self.work / "template.json").read_text())
        self.assertEqual(template["resources"][0]["properties"]["restartPolicy"], "Never")

    def test_restart_policy_is_measured(self) -> None:
        """It is part of the container definition, so it changes HOST_DATA.

        If it were not measured, an operator could flip a deployed group's
        restart behaviour without the key noticing — and the measurement would
        stop describing the workload.
        """
        def measure(policy: str) -> str:
            result = self.run_script("--apply", "build", "template", "policy", RESTART_POLICY=policy)
            self.assertEqual(result.returncode, 0, result.stderr)
            return (self.work / "cce-policy-hash.txt").read_text().strip()

        self.assertNotEqual(
            measure("Never"), measure("OnFailure"),
            "restartPolicy did not change the measurement",
        )


class TestACrashLoopFailsFast(DeployHarness):
    """Under OnFailure a failing workload never settles on `Succeeded`.

    So the state check that catches a Key Vault 403 cannot see it — the group
    reports `Running` while restarting forever, and the deploy spins its whole
    timeout before dying with a generic message. That is the cost the old
    `Never` was buying, and it has to be paid here instead of by making every
    real fault permanent.
    """

    def test_a_climbing_restart_count_ends_the_wait(self) -> None:
        self.healthy_deploy()
        self.state_file("group-restarts").write_text("5")
        self.state_file("container-logs").write_text(
            "quill-enclave: skr release: http 403 from key vault"
        )

        result = self.run_script("--apply", "verify", VERIFY_TIMEOUT_SECONDS="60")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("crash-looping", result.stderr)
        self.assertIn("not starting slowly", result.stderr)
        self.assertIn("403", result.stderr, "the deciding log line must be shown")
        self.assertIn(
            "containers[?name=='quill-enclave'] | [0].instanceView.restartCount",
            self.read_state("az.log"),
            "restart detection must inspect the gateway by name, not sidecar position",
        )

    def test_one_restart_during_a_cold_start_is_tolerated(self) -> None:
        """A single restart while coming up is normal; failing on it would make
        the deploy flaky, and a flaky gate gets bypassed."""
        self.healthy_deploy()
        self.state_file("group-restarts").write_text("1")
        # This test is about the restart counter, but the path it drives runs
        # to the end of phase_verify -- through the DNS reconcile and the
        # readiness probe. Both are opted in so the run stays in this harness.
        self.allow_gcloud()
        self.allow_curl()
        verifier = self.bin / "stub-verify-ok"
        verifier.write_text("#!/usr/bin/env bash\nexit 0\n")
        verifier.chmod(0o755)

        result = self.run_script(
            "--apply", "verify", VERIFY_ATTESTATION_CMD=str(verifier)
        )

        self.assertNotIn("crash-looping", result.stderr)

    def test_missing_gateway_restart_count_fails_closed(self) -> None:
        self.healthy_deploy()
        self.state_file("missing-gateway-container").touch()

        result = self.run_script(
            "--apply", "verify", MAX_RESTART_READ_FAILURES="1"
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("restart count could not be verified", result.stderr)

    def test_null_restart_count_for_present_container_reaches_live_probe(self) -> None:
        self.healthy_deploy()
        self.state_file("missing-gateway-restarts").touch()
        self.allow_gcloud()
        self.allow_curl()
        verifier = self.bin / "stub-verify-ok"
        verifier.write_text("#!/usr/bin/env bash\nexit 0\n")
        verifier.chmod(0o755)

        result = self.run_script(
            "--apply", "verify", VERIFY_ATTESTATION_CMD=str(verifier)
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("restartCount is not populated yet", result.stderr)
        self.assertIn("MEASUREMENT NOT PUBLISHED", result.stderr)
        self.assertNotIn("restart count could not be verified", result.stderr)

    def test_a_published_measurement_verifies(self) -> None:
        # The published file beside the script decides, and it alone.
        hostdata = self.healthy_deploy()
        self.allow_gcloud()
        self.allow_curl()
        verifier = self.bin / "stub-verify-ok"
        verifier.write_text("#!/usr/bin/env bash\nexit 0\n")
        verifier.chmod(0o755)
        refused = self.run_script("--apply", "verify", VERIFY_ATTESTATION_CMD=str(verifier))
        self.assertNotEqual(refused.returncode, 0)
        unpublished = refused.stderr.split("MEASUREMENT NOT PUBLISHED: this region attests hostdata\n", 1)[1]
        self.assertEqual(unpublished.split()[1], hostdata)  # after the line's time

        self.published.write_text("0" * 64 + "," + hostdata + "\n")
        result = self.run_script("--apply", "verify", VERIFY_ATTESTATION_CMD=str(verifier))

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("VERIFIED.", result.stderr)
        self.assertNotIn("MEASUREMENT NOT PUBLISHED", result.stderr)

    def test_transient_restart_query_failures_are_retried(self) -> None:
        self.healthy_deploy()
        self.state_file("restart-query-failures").write_text("2")
        self.allow_gcloud()
        self.allow_curl()
        verifier = self.bin / "stub-verify-ok"
        verifier.write_text("#!/usr/bin/env bash\nexit 0\n")
        verifier.chmod(0o755)

        result = self.run_script(
            "--apply",
            "verify",
            VERIFY_ATTESTATION_CMD=str(verifier),
            VERIFY_TIMEOUT_SECONDS="5",
            VERIFY_POLL_SECONDS="1",
        )

        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("MEASUREMENT NOT PUBLISHED", result.stderr)
        self.assertIn("Azure restart-count query failed (1/3)", result.stderr)
        self.assertIn("Azure restart-count query failed (2/3)", result.stderr)
        self.assertNotIn("restart count could not be verified", result.stderr)


class TestDnsIsAPreconditionNotAnAssumption(DeployHarness):
    """A DNS fault used to be reported as an enclave fault.

    Every gcloud call in the DNS block can fail — expired credentials being the
    common one — and the error scrolled past while the deploy carried on
    waiting for /attestation on a hostname resolving nowhere. Ten minutes later
    it died saying the enclave never served, and printed the enclave's log,
    which was healthy. This cost a real debugging cycle on the southeastasia
    bring-up.
    """

    def _gcloud(self, *, succeeds: bool = True) -> None:
        """The DNS writer, opted in. The harness shadows gcloud by default."""
        self.allow_gcloud(succeeds=succeeds)

    def _resolver(self, address: str) -> Path:
        # Overwrite BOTH, not just dig. resolve_api_host prefers dig and falls
        # back to host, so leaving host at the setUp default would make which
        # answer a test gets depend on which binaries the machine happens to
        # have -- the exact platform-dependence the default stubs remove.
        stub = self.bin / "dig"
        for name in ("dig", "host"):
            path = self.bin / name
            path.write_text(
                "#!/usr/bin/env bash\n"
                + (f"printf '%s has address {address}\\n' \"$2\"\n" if name == "host"
                   else f"echo '{address}'\n")
            )
            path.chmod(0o755)
        return stub

    def test_a_record_pointing_elsewhere_stops_the_wait(self) -> None:
        self.healthy_deploy()
        self._gcloud()
        self._resolver("203.0.113.7")  # not the group's 10.0.0.9

        result = self.run_script(
            "--apply", "verify", VERIFY_TIMEOUT_SECONDS="120", DNS_PROPAGATION_TIMEOUT="0"
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("still resolves to 203.0.113.7", result.stderr)
        self.assertIn("NOT an enclave fault", result.stderr)

    def test_a_failed_dns_write_says_the_deploy_is_half_finished(self) -> None:
        """Under `set -e` this was a bare gcloud error and an exit code.

        In the middle of `all`, AFTER the group was created and the policy
        bound, but BEFORE verify and narrow. The operator sees an auth error
        and has no way to know Azure was already changed.
        """
        self.healthy_deploy()
        self._gcloud(succeeds=False)

        result = self.run_script("--apply", "verify")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HALF-FINISHED", result.stderr)
        self.assertIn("--apply verify narrow", result.stderr)

    def test_propagation_is_waited_out_not_treated_as_a_fault(self) -> None:
        """A record this deploy just rewrote has not propagated yet.

        The TTL is 120s and the local resolver still holds the old answer, so
        judging on the FIRST look turns every redeploy that moves the IP into a
        false alarm — which is exactly what happened on the southeastasia roll.
        A check that cries wolf on the happy path is a check people skip.
        """
        self.healthy_deploy()
        self._gcloud()
        # Past the DNS gate the deploy polls /attestation. Unstubbed that dialled
        # the real api-azure.trustedrouter.com and spent two 10s network timeouts
        # before failing, which is what made this test take 49 seconds.
        self.allow_curl()
        # Old answer first, then the new one — a resolver mid-propagation.
        counter = self.state / "dig-calls"
        stub = self.bin / "dig"
        stub.write_text(
            "#!/usr/bin/env bash\n"
            f'n=$(cat "{counter}" 2>/dev/null || echo 0); echo $((n+1)) > "{counter}"\n'
            'if [ "$n" -lt 1 ]; then echo 203.0.113.7; else echo 10.0.0.9; fi\n'
        )
        stub.chmod(0o755)
        verifier = self.bin / "stub-verify-ok"
        verifier.write_text("#!/usr/bin/env bash\nexit 0\n")
        verifier.chmod(0o755)

        result = self.run_script(
            "--apply", "verify",
            VERIFY_ATTESTATION_CMD=str(verifier),
            DNS_PROPAGATION_TIMEOUT="60",
        )

        # The assertion is about the DNS gate, not the (stubbed) enclave: it
        # must WAIT through the stale answer and then accept the new one.
        self.assertIn("still resolves to 203.0.113.7, waiting for 10.0.0.9", result.stderr)
        self.assertIn("dns: api-azure.trustedrouter.com resolves to 10.0.0.9", result.stderr)
        self.assertNotIn("NOT an enclave fault", result.stderr)

    def test_a_correct_record_does_not_stop_the_wait(self) -> None:
        self.healthy_deploy()
        self._gcloud()
        self.allow_curl()
        self._resolver("10.0.0.9")
        verifier = self.bin / "stub-verify-ok"
        verifier.write_text("#!/usr/bin/env bash\nexit 0\n")
        verifier.chmod(0o755)

        result = self.run_script("--apply", "verify", VERIFY_ATTESTATION_CMD=str(verifier))

        self.assertNotIn("NOT an enclave fault", result.stderr)


class TestSharedHostnameForFailover(DeployHarness):
    """Two regions must be able to serve ONE hostname.

    That is what multi-region failover needs: an A record carrying both regional
    IPs, with every region able to answer for the shared name. Without it, two
    regions with two hostnames are two single points of failure rather than
    redundancy.
    """

    def _api_host(self, **env: str) -> str:
        result = self.run_script("print-env", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["QUILL_API_HOST"]

    def test_a_region_serves_its_own_name_and_the_shared_one(self) -> None:
        got = self._api_host(
            API_HOST="api-azure-syd.trustedrouter.com",
            EXTRA_API_HOSTS="api-azure.trustedrouter.com",
        )
        self.assertEqual(
            got, "api-azure-syd.trustedrouter.com,api-azure.trustedrouter.com"
        )

    def test_unset_extras_leave_the_env_untouched(self) -> None:
        """Every existing deployment passes no extras and must be byte-identical."""
        self.assertEqual(
            self._api_host(API_HOST="api-azure.trustedrouter.com", EXTRA_API_HOSTS=""),
            "api-azure.trustedrouter.com",
        )

    def test_sydney_cannot_lose_shared_hostname_when_extras_are_omitted(self) -> None:
        self.assertEqual(
            self._api_host(API_HOST="api-azure-syd.trustedrouter.com", EXTRA_API_HOSTS=""),
            "api-azure-syd.trustedrouter.com,api-azure.trustedrouter.com",
        )

    def test_sydney_preserves_additional_names_and_does_not_duplicate_shared(self) -> None:
        self.assertEqual(
            self._api_host(
                API_HOST="api-azure-syd.trustedrouter.com",
                EXTRA_API_HOSTS=" other.example.com , api-azure.trustedrouter.com ",
            ),
            "api-azure-syd.trustedrouter.com,other.example.com,api-azure.trustedrouter.com",
        )

    def test_deploy_rejects_stale_sydney_template_without_shared_hostname(self) -> None:
        self.healthy_deploy(API_HOST="api-azure-syd.trustedrouter.com")
        live_policy_before = self.read_state("deployed-policy")
        path = self.work / "template.json"
        template = json.loads(path.read_text())
        for container in template["resources"][0]["properties"]["containers"]:
            if container["name"] == "quill-enclave":
                for item in container["properties"]["environmentVariables"]:
                    if item["name"] == "QUILL_API_HOST":
                        item["value"] = "api-azure-syd.trustedrouter.com"
        path.write_text(json.dumps(template))
        self.clear_mutations()
        result = self.run_script("--apply", "deploy", API_HOST="api-azure-syd.trustedrouter.com")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Sydney is missing the shared Azure SNI", result.stderr)
        self.assertEqual(self.mutations(), [])
        self.assertEqual(self.read_state("deployed-policy"), live_policy_before)

    def test_blank_and_spaced_entries_are_dropped(self) -> None:
        """A trailing comma in an env var must not whitelist an empty SNI, which
        autocert would reject at handshake time rather than at deploy time."""
        self.assertEqual(
            self._api_host(
                API_HOST="a.trustedrouter.com",
                EXTRA_API_HOSTS=" b.trustedrouter.com , ,c.trustedrouter.com,",
            ),
            "a.trustedrouter.com,b.trustedrouter.com,c.trustedrouter.com",
        )

    def test_the_dns_record_still_uses_only_the_primary_name(self) -> None:
        """API_HOST drives the A record this deploy reconciles. If the shared
        name leaked into it, the deploy would try to create one record literally
        named 'a.example.com,b.example.com'."""
        self.healthy_deploy(
            API_HOST="api-azure-syd.trustedrouter.com",
            EXTRA_API_HOSTS="api-azure.trustedrouter.com",
        )
        template = json.loads((self.work / "template.json").read_text())
        env = {
            e["name"]: e.get("value")
            for c in template["resources"][0]["properties"]["containers"]
            if c["name"] == "quill-enclave"
            for e in c["properties"]["environmentVariables"]
        }
        self.assertIn("api-azure.trustedrouter.com", env["QUILL_API_HOST"])
        self.assertIn("api-azure-syd.trustedrouter.com", env["QUILL_API_HOST"])

    def test_verify_attests_new_group_not_traffic_manager_peer(self) -> None:
        """A healthy peer may own the shared hostname during replacement.

        Public DNS reachability and verification of the newly created group are
        separate assertions. Dialing the peer makes the deploy attest the wrong
        region and can either fail spuriously or narrow to an unverified group.
        """
        self.healthy_deploy()
        peer_ip = "203.0.113.7"
        group_ip = "10.0.0.9"
        for name in ("dig", "host"):
            resolver = self.bin / name
            resolver.write_text(
                "#!/usr/bin/env bash\n"
                + (f'printf \'%s has address {peer_ip}\\n\' "$2"\n' if name == "host"
                   else f"echo '{peer_ip}'\n")
            )
            resolver.chmod(0o755)

        # The name is already the CNAME production holds, so the script takes
        # the traffic-manager branch and reconciles nothing.
        self.allow_gcloud(stdout="trquill-azure-gw.trafficmanager.net.")
        self.allow_curl()

        verifier = self.bin / "stub-verify"
        verifier.write_text(
            "#!/usr/bin/env bash\n"
            'echo "$@" >> "$STUB_STATE/verify.log"\n'
            "exit 0\n"
        )
        verifier.chmod(0o755)

        result = self.run_script(
            "--apply",
            "verify",
            API_HOST="api-azure.trustedrouter.com",
            TRAFFIC_MANAGER_FRONTED_HOSTS="api-azure.trustedrouter.com",
            VERIFY_ATTESTATION_CMD=str(verifier),
            VERIFY_TIMEOUT_SECONDS="60",
        )

        # The policy's hash is not in this test's published file, so the final
        # publication gate rejects it after live verification. The origin
        # assertions below are the behavior under test.
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MEASUREMENT NOT PUBLISHED", result.stderr)
        self.assertIn(f"--resolve api-azure.trustedrouter.com:443:{group_ip}",
                      self.read_state("curl.log"))
        self.assertIn("https://api-azure.trustedrouter.com/attestation",
                      self.read_state("curl.log"))
        curl_calls = self.read_state("curl.log").splitlines()
        direct = next(i for i, call in enumerate(curl_calls) if "--resolve" in call)
        public = next(i for i, call in enumerate(curl_calls) if "--resolve" not in call)
        self.assertLess(direct, public)
        self.assertIn(f"--connect-ip {group_ip}", self.read_state("verify.log"))
        self.assertNotIn(f"--connect-ip {peer_ip}", self.read_state("verify.log"))

    def test_verify_rejects_unhealthy_public_path_after_origin_is_ready(self) -> None:
        self.healthy_deploy()
        # The origin answers; the shared public path does not.
        self.allow_curl('[[ "$*" != *"--resolve"* ]] && exit 22\nexit 0\n')
        # A TM-fronted API_HOST sends the script down the CNAME branch, which
        # queried production's zone through the real gcloud until this opt-in.
        self.allow_gcloud(stdout="trquill-azure-gw.trafficmanager.net.")
        verifier = self.bin / "stub-verify"
        verifier.write_text("#!/usr/bin/env bash\nexit 0\n")
        verifier.chmod(0o755)

        result = self.run_script(
            "--apply",
            "verify",
            API_HOST="api-azure.trustedrouter.com",
            TRAFFIC_MANAGER_FRONTED_HOSTS="api-azure.trustedrouter.com",
            VERIFY_ATTESTATION_CMD=str(verifier),
            PUBLIC_PATH_VERIFY_TIMEOUT_SECONDS="0",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("public attestation path is unavailable", result.stderr)
        curl_calls = self.read_state("curl.log").splitlines()
        direct = next(i for i, call in enumerate(curl_calls) if "--resolve" in call)
        public = next(i for i, call in enumerate(curl_calls) if "--resolve" not in call)
        self.assertLess(direct, public)

    def test_verify_refuses_running_group_without_ip(self) -> None:
        self.healthy_deploy()
        self.state_file("group-ip").write_text("")
        verifier = self.bin / "stub-verify"
        verifier.write_text(
            "#!/usr/bin/env bash\n"
            'echo "$@" >> "$STUB_STATE/verify.log"\n'
            "exit 0\n"
        )
        verifier.chmod(0o755)

        result = self.run_script(
            "--apply", "verify", VERIFY_ATTESTATION_CMD=str(verifier)
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Azure returned no IP", result.stderr)
        self.assertFalse(self.state_file("verify.log").exists())


class TestNimblewayBinding(DeployHarness):
    def test_requires_explicit_sealed_secret_selection(self) -> None:
        default = self.run_script("print-env")
        self.assertNotIn("QUILL_NIMBLEWAY_SECRET", json.loads(default.stdout))
        selected = self.run_script("print-env", QUILL_NIMBLEWAY_SECRET="nimbleway-fixture")
        self.assertEqual(json.loads(selected.stdout)["QUILL_NIMBLEWAY_SECRET"], "nimbleway-fixture")


class TestContextDevBinding(DeployHarness):
    def test_default_context_dev_binding(self) -> None:
        result = self.run_script("print-env")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            json.loads(result.stdout)["QUILL_CONTEXT_DEV_SECRET"],
            "trustedrouter-context-dev-api-key",
        )

    def test_explicit_empty_context_dev_binding_disables_provider(self) -> None:
        result = self.run_script("print-env", QUILL_CONTEXT_DEV_SECRET="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("QUILL_CONTEXT_DEV_SECRET", json.loads(result.stdout))


class TestControlPlaneBoundary(DeployHarness):
    """Azure's observer service must never receive money-path RPCs."""

    def _control_plane_base_url(self, **env: str) -> str:
        result = self.run_script("print-env", **env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)["TR_CONTROL_PLANE_BASE_URL"]

    def test_default_uses_the_canonical_billing_authority(self) -> None:
        self.assertEqual(
            self._control_plane_base_url(),
            "https://trustedrouter.com",
        )

    def test_unreviewed_standalone_authority_is_rejected(self) -> None:
        result = self.run_script(
            "print-env",
            TR_CONTROL_PLANE_BASE_URL="https://billing.azure.example",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not a reviewed billing authority", result.stderr)

    def test_observer_override_is_rejected_before_rendering(self) -> None:
        result = self.run_script(
            "print-env",
            TR_CONTROL_PLANE_BASE_URL="https://azure.trustedrouter.com",
        )

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("observer-only service", result.stderr)

    def test_bad_override_does_not_block_recovery_phases(self) -> None:
        for phase in ("audit", "logs", "rollback"):
            with self.subTest(phase=phase):
                result = self.run_script(
                    phase,
                    TR_CONTROL_PLANE_BASE_URL="https://azure.trustedrouter.com/v1",
                )
                self.assertNotIn("observer-only service", result.stderr)


class TestAzureFoundryRequiresSealedKey(DeployHarness):
    """bd5146a added the Azure Foundry provider to the enclave and gave GCP a
    probe (deploy-gcp-mig.sh: "Azure Foundry stays dark until its account key
    exists") but gave THIS script an unconditional default. So every Azure
    enclave built after it died at bootstrap with

        bootstrap/azure: azure key: no entry "trustedrouter-azure-api-key"
        in the bundle (bundle has 62 entries: ...)

    while uaenorth and southeastasia kept serving only because their images
    predated the change. The next redeploy of either would have hit it, and a
    confidential group is deleted before it is recreated.

    Azure cannot copy GCP's probe. GCP reads Secret Manager per secret, so
    existence is one API call; Azure reads ONE sealed bundle whose names are
    inside AES-GCM ciphertext, and trquillkv holds no per-provider secrets to
    ask about. The October 10 speech bundle contains this key, so the default
    can name it, but only the manifest/version gate proves that it is present.
    An explicit empty name must still keep the provider disabled.
    """

    def _azure_secret(self, **env) -> str:
        self.healthy_deploy(**env)
        template = json.loads((self.work / "template.json").read_text())
        rendered = {
            e["name"]: e.get("value")
            for c in template["resources"][0]["properties"]["containers"]
            if c["name"] == "quill-enclave"
            for e in c["properties"]["environmentVariables"]
        }
        # render_env_json omits a name that resolves to empty rather than
        # emitting QUILL_AZURE_SECRET="". Both spell "not configured" to
        # secrets.go, and omission is the stronger of the two: the measured env
        # never mentions a secret this deploy cannot supply.
        return rendered.get("QUILL_AZURE_SECRET", "")

    def test_default_provider_has_a_sealed_key(self) -> None:
        self.assertIn("trustedrouter-azure-api-key", AZURE_BUNDLE_MANIFEST.read_text().splitlines())
        self.assertEqual(self._azure_secret(), "trustedrouter-azure-api-key")

    def test_default_is_rejected_when_manifest_lacks_the_key(self) -> None:
        manifest = self.state / "bundle-without-foundry.manifest"
        manifest.write_text("\n".join(
            row for row in AZURE_BUNDLE_MANIFEST.read_text().splitlines()
            if row != "trustedrouter-azure-api-key"
        ) + "\n")
        result = self.run_script("--apply", "template", AZURE_BUNDLE_MANIFEST=str(manifest),
                                 ALLOW_AZURE_BUNDLE_MANIFEST_OVERRIDE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("trustedrouter-azure-api-key", result.stderr)
        self.assertEqual(self.mutations(), [])

    def test_an_operator_can_opt_in_once_the_bundle_has_the_key(self) -> None:
        """Opting in must actually reach the measured env, or Foundry would
        stay dark forever and nobody would notice. The runtime guard also
        requires the pinned bundle's manifest to prove that opt-in is real."""
        manifest = self.state / "bundle-with-foundry.manifest"
        manifest.write_text(
            AZURE_BUNDLE_MANIFEST.read_text()
            + "trustedrouter-azure-api-key\n"
        )
        self.assertEqual(
            self._azure_secret(
                QUILL_AZURE_SECRET="trustedrouter-azure-api-key",
                AZURE_BUNDLE_MANIFEST=str(manifest),
                ALLOW_AZURE_BUNDLE_MANIFEST_OVERRIDE="1",
            ),
            "trustedrouter-azure-api-key",
        )

    def test_an_explicit_empty_value_keeps_it_dark(self) -> None:
        """Matching deploy-gcp-mig.sh: passing empty is how a deploy disables a
        provider on purpose."""
        self.assertEqual(self._azure_secret(QUILL_AZURE_SECRET=""), "")

    def test_no_key_vault_probe_is_reintroduced(self) -> None:
        """A per-provider secret in trquillkv proves nothing about the sealed
        bundle. A probe against it would report the provider configured while
        the enclave still cannot find the key -- the original crash, wearing a
        green light. This pins the absence of that probe."""
        script = SCRIPT.read_text()
        self.assertNotIn("keyvault secret show", script)


class TestTheHarnessCannotReachARealCloudCLI(DeployHarness):
    """A unit test must not be able to change production DNS.

    It could. DeployHarness put its stub directory first on PATH and left the
    machine's own directories behind it, so a test that never thought about
    gcloud found the REAL one -- and phase_verify's DNS block is reached by a
    test that drives `verify` through a Running group without aborting first.
    Four did: two reached gcloud
    (one through `gcloud dns record-sets create api-azure.trustedrouter.com.
    --project quill-cloud-proxy --zone trustedrouter-com --type A --ttl 120
    --rrdatas 10.0.0.9`, a WRITE to the production zone) and two dialled the
    real api-azure.trustedrouter.com.

    That was harmless only because the machine it ran on had no active gcloud
    account: pointing CLOUDSDK_CONFIG at an empty directory left gcloud's own
    logs there recording all three calls, each failing with "You do not
    currently have an active account selected". On a developer box with a live
    login, or a CI job that authenticated in an earlier step, `create` would
    have been answered. Today it would probably be rejected because a CNAME
    already occupies that name -- but the `update` branch beside it needs only
    an A record to exist, and it would have gone through.

    So the safety cannot rest on which tests remembered to stub, nor on nobody
    being logged in. These tests pin the properties that make it structural.
    """

    # The commands the deploy script itself shells out to. Named here rather
    # than read from FORBIDDEN_COMMANDS on purpose: a test that iterates the
    # list under test cannot notice that list losing an entry.
    MUST_BE_SHADOWED = ("gcloud", "curl")

    def test_the_dns_block_cannot_execute_the_real_gcloud(self) -> None:
        """The path that issued the production write, nothing opted in."""
        self.healthy_deploy()

        result = self.run_script("--apply", "verify")

        # 1. The real binary did not run: the shadowed stub recorded the
        #    attempt instead, and no logs/ appeared under CLOUDSDK_CONFIG,
        #    which gcloud writes as it runs (unless file logging is
        #    disabled).
        self.assertFalse(
            (self.cloudsdk_config / "logs").is_dir(),
            "the REAL gcloud ran against the production zone from a unit test",
        )
        # 2. Positive control: the reason it did not run is that this harness
        #    shadowed it, not that the deploy happened to take another path.
        attempts = self.drain_forbidden_attempts()
        self.assertTrue(
            any(line.startswith("gcloud dns record-sets") for line in attempts),
            f"the deploy never reached the DNS block, so this proves nothing: {attempts}",
        )
        # 3. And the deploy stopped there rather than carrying on as if DNS
        #    had been reconciled.
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("HALF-FINISHED", result.stderr)

    def test_every_cloud_cli_resolves_inside_the_stub_directory(self) -> None:
        """`command -v` is what the script asks, so it is what this asserts.

        Shadowing by NAME is what makes the guarantee hold on a machine whose
        gcloud lives somewhere this file has never heard of.
        """
        for name in self.MUST_BE_SHADOWED:
            self.assertIn(
                name, FORBIDDEN_COMMANDS,
                f"the deploy script invokes {name}; dropping it from the deny list "
                "hands the next test the real one",
            )
        env = self.script_env()
        for name in self.MUST_BE_SHADOWED + FORBIDDEN_COMMANDS + MODELLED_COMMANDS:
            with self.subTest(command=name):
                resolved = subprocess.run(
                    ["bash", "-c", f"command -v {name}"],
                    capture_output=True, text=True, env=env,
                ).stdout.strip()
                self.assertEqual(
                    resolved,
                    str(self.bin / name),
                    f"{name} resolves outside the harness; a test could reach the real one",
                )

    def test_the_cloud_clis_are_given_empty_credential_stores(self) -> None:
        """Belt to the shadow's braces: the config stores point at this test.

        A CLI that slipped through finds an empty CLOUDSDK_CONFIG and
        AZURE_CONFIG_DIR and AWS credential files at /dev/null, so it cannot
        pick up a stored login. It is not a credential guarantee on its own:
        script_env passes the environment through, and an inherited
        CLOUDSDK_AUTH_ACCESS_TOKEN or CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE
        would still authenticate. The shadow is what makes the call impossible;
        this only removes the stored-credential path behind it.
        """
        env = self.script_env()
        root = Path(self._tmp.name)
        self.assertEqual(env["CLOUDSDK_CONFIG"], str(self.cloudsdk_config))
        self.assertEqual(env["AZURE_CONFIG_DIR"], str(self.azure_config))
        for name in ("CLOUDSDK_CONFIG", "AZURE_CONFIG_DIR"):
            self.assertTrue(
                Path(env[name]).is_relative_to(root),
                f"{name} must be a directory this test owns and discards",
            )
            self.assertEqual(list(Path(env[name]).iterdir()), [], f"{name} must start empty")
        self.assertEqual(env["AWS_SHARED_CREDENTIALS_FILE"], os.devnull)
        self.assertEqual(env["AWS_CONFIG_FILE"], os.devnull)
        self.assertNotIn("GOOGLE_APPLICATION_CREDENTIALS", env)

    def test_the_guard_reports_a_leak_rather_than_passing_quietly(self) -> None:
        """A guard nobody has watched fail is a comment.

        Both halves of assert_hermetic are checked against planted evidence,
        because it runs after every test that inherits DeployHarness -- the
        ones that execute the deploy script -- and a silent guard would hand
        back the confidence it exists to earn. They are checked separately:
        a recorded attempt fails before the log-directory check is reached.
        """
        self._forbidden_log().write_text("gcloud dns record-sets create api-azure...\n")
        with self.assertRaises(self.failureException) as caught:
            self.assert_hermetic()
        self.assertIn("gcloud dns record-sets create", str(caught.exception))
        self.assertEqual(
            self.drain_forbidden_attempts(), ["gcloud dns record-sets create api-azure..."]
        )
        self.assert_hermetic()

        (self.cloudsdk_config / "logs" / "2026.09.21").mkdir(parents=True)
        with self.assertRaises(self.failureException) as caught:
            self.assert_hermetic()
        self.assertIn("the REAL gcloud executed", str(caught.exception))
        (self.cloudsdk_config / "logs" / "2026.09.21").rmdir()
        (self.cloudsdk_config / "logs").rmdir()
        self.assert_hermetic()


if __name__ == "__main__":
    unittest.main(verbosity=2)
