"""Compile a regional deployment request against the measured production image profile."""
import argparse
import re
import shlex
import sys
from pathlib import Path


REGIONS = ("us-central1", "us-east4", "us-west1", "europe-west4")
IMAGE = Path(__file__).resolve().parents[1] / "enclave-go/Dockerfile.enclave.gcp.multi"
DISABLED_INPUTS = {
    "QUILL_BAIDU_SECRET": "", "QUILL_DARKBLOOM_SECRET": "",
    "QUILL_HUGGING_FACE_SECRET": "", "QUILL_RIVERFLOW_SECRET": "",
    "QUILL_INFERENCE_NET_SECRET": "",
    "QUILL_VULTR_SECRET": "", "QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET": "",
    "SPEND_LEASE_LOCAL_ADMISSION": "off",
}


def pinned_inputs() -> dict[str, str]:
    final = IMAGE.read_text().split("FROM scratch\n")[1]
    pins = {}
    for line in final.splitlines():
        if line.startswith("ENV "):
            (assignment,) = shlex.split(line[4:])
            name, value = assignment.split("=", 1)
            if name in pins:
                raise ValueError("duplicate measured ENV: " + name)
            pins[name] = value
    for key in ("QUILL_ENCLAVE_TLS", "QUILL_TLS_MODE", "TR_CONTROL_PLANE_BASE_URL",
                "QUILL_GCP_MEASURED_SERVING_PROFILE"):
        del pins[key]  # image-only settings; never requested by a template
    # The regional deployer omits these settings. Reject drift on either side:
    # fixed disabled image values here; any template assignment in compile_metadata.
    for key, disabled in DISABLED_INPUTS.items():
        if pins.pop(key, None) != disabled:
            raise ValueError("expected disabled image input: " + key)
    return pins


def compile_metadata(raw: str, region: str, image_digest: str) -> str:
    if region not in REGIONS or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest):
        raise ValueError("expected serving region and qualified image digest")
    if not raw.startswith("^|^"):
        raise ValueError("invalid metadata delimiter")
    items = {}
    for entry in raw[3:].split("|"):
        k, sep, v = entry.partition("=")
        if not sep or k in items:
            raise ValueError("malformed or duplicate template metadata")
        items[k] = v
    ref = items.pop("tee-image-reference", "")
    if not re.fullmatch(r"us-central1-docker\.pkg\.dev/quill-cloud-proxy/quill/enclave-multi:[\w.-]+", ref):
        raise ValueError("invalid GCP release image reference")
    if items.pop("tee-restart-policy", "") != "Always" or items.pop("tee-container-log-redirect", "") != "false":
        raise ValueError("invalid GCP serving log or restart policy")
    hosts = (f"api.quillrouter.com,api-{region}.quillrouter.com,api.trustedrouter.com,"
             "api.allyrouter.com,api.uptimerouter.com,api.nytokenexchange.com")
    wanted = {**pinned_inputs(), "QUILL_GCP_REGION": region, "QUILL_API_HOST": hosts,
              "QUILL_ACME_EMAIL": f"acme-{region}@trustedrouter.com", "QUILL_USAGE_HEARTBEAT": "on"}
    expected = {"tee-env-" + k: v for k, v in wanted.items()}
    if items != expected:
        # Never emit a caller-supplied value (or key) to release logs.
        changed = sorted(k for k in expected if items.get(k) != expected[k])
        raise ValueError(f"deployment differs from measured profile: {changed}; "
                         f"unexpected keys: {len(items.keys() - expected.keys())}")
    # Preserve the exact image reference in the signed transition record. The
    # release verifier checks the attested digest independently of this tag.
    return (f"^|^tee-image-reference={ref}|tee-restart-policy=Always"
            f"|tee-env-QUILL_GCP_REGION={region}|tee-env-QUILL_USAGE_HEARTBEAT=on")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("region", choices=REGIONS)
    parser.add_argument("digest")
    args = parser.parse_args()
    try:
        print(compile_metadata(sys.stdin.read().rstrip("\n"), args.region, args.digest))
    except ValueError as exc:
        sys.exit(str(exc))
