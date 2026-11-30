"""Pre-drain gate for a release whose measured image forbids stdout redirection."""
import http.client
import json
import subprocess
import sys
from contextlib import closing

PROJECT = "quill-cloud-proxy"
BUCKET = "quill-cloud-proxy-settle-outbox"
NOTIFICATIONS = f"/storage/v1/b/{BUCKET}/notificationConfigs"
TOPIC = "settle-outbox-attention"
LEGACY = "Settle outbox: dead or quarantined objects"
CURRENT = "Settle outbox: storage attention event"


def require_monitor(policies, notifications):
    def live(name):
        matches = [p for p in policies if p.get("displayName") == name and p.get("enabled") is True]
        if len(matches) != 1 or not matches[0].get("notificationChannels"):
            raise ValueError("missing or ambiguous enabled paging policy: " + name)
        return matches[0]

    previous, candidate = live(LEGACY), live(CURRENT)
    if not set(previous["notificationChannels"]) <= set(candidate["notificationChannels"]):
        raise ValueError("new outbox monitor omits existing pager")
    metric = ('resource.type="pubsub_topic" AND resource.labels.topic_id="settle-outbox-attention" '
              'AND metric.type="pubsub.googleapis.com/topic/send_request_count" '
              'AND metric.labels.response_class="success"')
    limits = [c.get("conditionThreshold", {}) for c in candidate.get("conditions", [])]
    if not any(c.get("filter") == metric and c.get("comparison") == "COMPARISON_GT"
               and c.get("thresholdValue", 0) == 0 and c.get("duration") == "0s" for c in limits):
        raise ValueError("outbox paging threshold does not watch the expected topic")
    wanted = {f"trustedrouter-settle-outbox/v1/{p}/" for p in ("dead", "quarantine", "attention")}
    topic = f"projects/{PROJECT}/topics/{TOPIC}"
    seen = set()
    for n in notifications:
        ident = n.get("id", "")
        if not ident.isascii() or not ident.isdecimal() or n.get("selfLink") not in {
            f"https://{host}{NOTIFICATIONS}/{ident}" for host in ("www.googleapis.com", "storage.googleapis.com")
        }:
            raise ValueError("notification from unexpected bucket")
        if (n.get("topic", "").removeprefix("//pubsub.googleapis.com/") == topic
                and n.get("payload_format") == "NONE" and n.get("event_types") == ["OBJECT_FINALIZE"]):
            seen.add(n.get("object_name_prefix"))
    if seen != wanted:
        raise ValueError("expected three content-free storage finalization notifications")


def read(*args):
    return json.loads(subprocess.check_output(
        ["gcloud", "--project=" + PROJECT, *args, "--format=json"], timeout=45))


def read_notifications():
    # The gcloud notification command always sets userProject, even for buckets
    # without Requester Pays. This metadata GET needs only storage.buckets.get.
    token = subprocess.check_output(["gcloud", "auth", "print-access-token"], text=True, timeout=30).strip()
    with closing(http.client.HTTPSConnection("storage.googleapis.com", timeout=20)) as conn:
        conn.request("GET", NOTIFICATIONS, headers={"Authorization": "Bearer " + token})
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError(f"outbox notification list: HTTP {response.status}")
        data = json.load(response)
    if data.get("kind") != "storage#notifications" or not isinstance(data.get("items"), list):
        raise ValueError("invalid outbox notification list")
    return data["items"]


if __name__ == "__main__":
    try:
        require_monitor(read("monitoring", "policies", "list", "--filter=displayName:Settle"),
                        read_notifications())
    except ValueError as exc:
        sys.exit(str(exc))
    print("outbox storage paging configured; no serving traffic changed")
