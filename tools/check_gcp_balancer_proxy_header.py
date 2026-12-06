"""Read-only release preflight. Never acquire a lease or change a balancer.

The GCP gateway believes the PROXY protocol line on a connection from Google's
load balancer proxies (enclave-go/cmd/enclave/proxy_line_gcp.go). That is sound
only while the balancer writes the line itself, ahead of the caller's first
byte: with a proxy's header setting off, the first bytes are the caller's.

So this checks every target TCP proxy in the project, global and regional, and
not one by name. The project has no other target TCP proxy, the gateways are
the only TCP-proxied backends, and a proxy that writes no line toward any
backend is exactly what a line-reading gateway must never meet. A renamed
proxy, or a second one in front of the same backends, must not slip past. If
another TCP-proxied service is ever added, it gets an explicit, reviewed
exemption here.

Each proxy must satisfy one of these:

  * its proxyHeader is PROXY_V1;
  * its backend service has no backends, so it reaches nothing.

No proxy at all passes. Everything else refuses the rollout: a listing or a
backend service that cannot be read, output that is not the expected JSON, a
listing gcloud says is incomplete, a timeout, a missing gcloud.
"""

import json
import re
import subprocess
import sys
import time

PROJECT = "quill-cloud-proxy"
WRITES_THE_LINE = "PROXY_V1"
CALL_TIMEOUT_SECONDS = 15
# Both workflow steps that run this allow it one minute.
TOTAL_TIMEOUT_SECONDS = 40
NAME = r"[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?"
SERVICE_LINK = re.compile(
    r"https://www\.googleapis\.com/compute/[a-z0-9]+/projects/" + re.escape(PROJECT)
    + r"/(?:global|regions/(?P<region>" + NAME + r"))/backendServices/(?P<name>" + NAME + r")"
)
# gcloud can list several scopes and report some of them as failed on stderr
# while still printing the rest. A listing like that is not complete.
INCOMPLETE_LISTING = re.compile(r"did not succeed|unreachable|partial", re.IGNORECASE)
# Every dotted IPv4 address, whatever digits or dots it is glued to.
IPV4_RUN = re.compile(r"[0-9]+(?:\.[0-9]+){3,}")
REMEDY = (
    "The gateway load balancer is defined in quill-router infra/gateway_lb.tf: its target TCP proxy "
    'must have proxy_header = "PROXY_V1", applied, before a release that reads the line rolls.'
)


class Refused(Exception):
    """A proxy's state does not allow a rollout, or could not be read."""


def gcloud(deadline, *args):
    """Run one read-only gcloud command and return its parsed JSON output.

    Anything short of a clean, complete JSON answer is a refusal.
    """
    described = "gcloud compute " + " ".join(args)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise Refused(f"ran out of time before {described}")
    command = ["gcloud", "compute", *args, f"--project={PROJECT}", "--format=json"]
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False,
                                timeout=min(CALL_TIMEOUT_SECONDS, remaining))
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused(f"could not run {described}: {type(exc).__name__}") from exc
    # gcloud's own messages go to the job log, which may be public, with
    # every IPv4 address in them replaced: this check does not know the
    # balancer's address, and any of them could be it. The reconciler runs
    # this check too (gcp_gateway_balancer.require_proxies_write_the_line),
    # and its own redaction never sees what is written here.
    sys.stderr.write(IPV4_RUN.sub("<address>", result.stderr))
    if result.returncode != 0:
        raise Refused(f"{described} failed")
    if INCOMPLETE_LISTING.search(result.stderr):
        raise Refused(f"{described} reported an incomplete answer")
    try:
        return json.loads(result.stdout)
    except ValueError as exc:
        raise Refused(f"{described} did not return JSON") from exc


def scope_of(proxy):
    """Where a listed proxy lives: "global", or its region's name."""
    region = proxy.get("region")
    if region is None:
        return "global"
    match = re.fullmatch(r"(?:.*/)?(" + NAME + r")", region) if isinstance(region, str) else None
    if match is None:
        raise Refused(f"target TCP proxy {proxy['name']} has a region this check cannot read")
    return match.group(1)


def examine(deadline, proxy):
    """Return why this proxy allows a rollout, or raise Refused naming it."""
    name = proxy["name"]
    where = scope_of(proxy)
    label = f"target TCP proxy {name} ({where})"
    header = proxy.get("proxyHeader")
    if header == WRITES_THE_LINE:
        return f"{label} writes the PROXY line"
    refusal = f"{label} does not write the PROXY line (proxyHeader={header!r})"
    link = proxy.get("service")
    match = SERVICE_LINK.fullmatch(link) if isinstance(link, str) else None
    if match is None:
        raise Refused(f"{refusal} and names no backend service this check can read")
    service_name, region = match.group("name"), match.group("region")
    scope = f"--region={region}" if region else "--global"
    try:
        service = gcloud(deadline, "backend-services", "describe", service_name, scope)
    except Refused as exc:
        raise Refused(f"{refusal} and its backend service {service_name} could not be read ({exc})") from exc
    if not isinstance(service, dict) or service.get("name") != service_name:
        raise Refused(f"{refusal} and its backend service {service_name} could not be read")
    backends = service.get("backends", [])
    if not isinstance(backends, list):
        raise Refused(f"{refusal} and the backends of its backend service {service_name} could not be understood")
    if backends:
        raise Refused(f"{refusal} and its backend service {service_name} has {len(backends)} backend(s): "
                      "a gateway that reads the line would take a caller's own bytes for the balancer's")
    return f"{label} does not write the PROXY line, but its backend service {service_name} has no backends"


def check():
    """Return why a rollout is allowed, one reason per proxy, or raise Refused."""
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    proxies = gcloud(deadline, "target-tcp-proxies", "list")
    if not isinstance(proxies, list) or not all(
            isinstance(proxy, dict) and isinstance(proxy.get("name"), str) and proxy["name"] for proxy in proxies):
        raise Refused("unexpected listing of target TCP proxies")
    if not proxies:
        return ["the project has no target TCP proxy"]
    reasons, refusals = [], []
    for proxy in proxies:
        try:
            reasons.append(examine(deadline, proxy))
        except Refused as exc:
            refusals.append(str(exc))
    if refusals:
        raise Refused("; ".join(refusals))
    return reasons


if __name__ == "__main__":
    try:
        allowed = check()
    except Refused as exc:
        sys.exit(f"balancer PROXY header preflight refused the rollout: {exc}. {REMEDY}")
    print(f"balancer PROXY header preflight passed: {'; '.join(allowed)}. Nothing was changed.")
