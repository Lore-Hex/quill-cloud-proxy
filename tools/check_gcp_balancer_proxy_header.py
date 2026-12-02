"""Read-only release preflight. Never acquire a lease or change the balancer.

The GCP gateway believes the PROXY protocol line on a connection from Google's
load balancer proxies (enclave-go/cmd/enclave/proxy_line_gcp.go). That is sound
only while the balancer writes the line itself, ahead of the caller's first
byte: with the balancer's header setting off, the first bytes are the caller's.
So a release must not roll while a balancer that reaches the gateways does not
write the line.

This passes when one of these is true, and refuses every other answer:

  * the balancer's target TCP proxy does not exist;
  * its proxyHeader is PROXY_V1;
  * its backend service has no backends, so it reaches no gateway.

A read that fails, times out or returns something unexpected is a refusal.
"""

import json
import re
import subprocess
import sys

PROJECT = "quill-cloud-proxy"
PROXY = "tr-gateway-tcp-proxy"
WRITES_THE_LINE = "PROXY_V1"
TIMEOUT_SECONDS = 15
SERVICE_LINK = re.compile(
    r"https://www\.googleapis\.com/compute/[a-z0-9]+/projects/" + re.escape(PROJECT)
    + r"/global/backendServices/([a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)"
)
REMEDY = (
    "The balancer is defined in quill-router infra/gateway_lb.tf: its target TCP proxy must have "
    'proxy_header = "PROXY_V1", applied, before a release that reads the line rolls.'
)


class Refused(Exception):
    """The balancer's state does not allow a rollout, or could not be read."""


def gcloud(*args):
    """Run one read-only gcloud command. Return (succeeded, parsed JSON output)."""
    command = ["gcloud", "compute", *args, "--global", f"--project={PROJECT}", "--format=json"]
    try:
        # gcloud's own error text goes to the job log untouched.
        result = subprocess.run(command, stdout=subprocess.PIPE, text=True, timeout=TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused(f"could not run gcloud compute {' '.join(args)}: {type(exc).__name__}") from exc
    if result.returncode != 0:
        return False, None
    try:
        return True, json.loads(result.stdout)
    except ValueError as exc:
        raise Refused(f"gcloud compute {' '.join(args)} did not return JSON") from exc


def read_proxy():
    """Return the target TCP proxy, or None only when it certainly does not exist."""
    succeeded, proxy = gcloud("target-tcp-proxies", "describe", PROXY)
    if succeeded:
        if not isinstance(proxy, dict) or proxy.get("name") != PROXY:
            raise Refused(f"unexpected description of target TCP proxy {PROXY}")
        return proxy
    # The describe failed. Only a complete listing that lacks the name says the
    # proxy is absent; a failed, denied or odd listing does not.
    succeeded, proxies = gcloud("target-tcp-proxies", "list")
    if not succeeded:
        raise Refused(f"could not read target TCP proxy {PROXY}, nor list the project's target TCP proxies")
    if not isinstance(proxies, list) or not all(isinstance(item, dict) and isinstance(item.get("name"), str) for item in proxies):
        raise Refused("unexpected listing of target TCP proxies")
    if any(item["name"] == PROXY for item in proxies):
        raise Refused(f"target TCP proxy {PROXY} exists but could not be read")
    return None


def check():
    """Return why a rollout is allowed, or raise Refused."""
    proxy = read_proxy()
    if proxy is None:
        return f"no target TCP proxy {PROXY}: no balancer reaches the gateways"
    header = proxy.get("proxyHeader")
    if header == WRITES_THE_LINE:
        return f"{PROXY} writes the PROXY line (proxyHeader={WRITES_THE_LINE})"
    link = proxy.get("service")
    match = SERVICE_LINK.fullmatch(link) if isinstance(link, str) else None
    if match is None:
        raise Refused(f"{PROXY} does not write the PROXY line (proxyHeader={header!r}) and names no "
                      "backend service this check can read")
    name = match.group(1)
    succeeded, service = gcloud("backend-services", "describe", name)
    if not succeeded or not isinstance(service, dict) or service.get("name") != name:
        raise Refused(f"{PROXY} does not write the PROXY line (proxyHeader={header!r}) and its backend "
                      f"service {name} could not be read")
    backends = service.get("backends", [])
    if not isinstance(backends, list):
        raise Refused(f"{PROXY} does not write the PROXY line (proxyHeader={header!r}) and the backends "
                      f"of its backend service {name} could not be understood")
    if backends:
        raise Refused(f"{PROXY} does not write the PROXY line (proxyHeader={header!r}) and its backend "
                      f"service {name} has {len(backends)} backend(s): a gateway that reads the line "
                      "would take a caller's own bytes for the balancer's")
    return f"{PROXY} does not write the PROXY line, but its backend service {name} has no backends"


if __name__ == "__main__":
    try:
        reason = check()
    except Refused as exc:
        sys.exit(f"balancer PROXY header preflight refused the rollout: {exc}. {REMEDY}")
    print(f"balancer PROXY header preflight passed: {reason}; nothing was changed")
