import unittest

from gcp_serving_metadata import DISABLED_INPUTS, REGIONS, compile_metadata, pinned_inputs


DIGEST = "sha256:" + "a" * 64
REF = "us-central1-docker.pkg.dev/quill-cloud-proxy/quill/enclave-multi:release-1"


def request(region):
    values = {**pinned_inputs(), "QUILL_GCP_REGION": region,
              "QUILL_API_HOST": f"api.quillrouter.com,api-{region}.quillrouter.com,api.trustedrouter.com,api.allyrouter.com,api.uptimerouter.com,api.nytokenexchange.com",
              "QUILL_ACME_EMAIL": f"acme-{region}@trustedrouter.com", "QUILL_USAGE_HEARTBEAT": "on"}
    return {"tee-image-reference": REF, "tee-restart-policy": "Always", "tee-container-log-redirect": "false",
            **{"tee-env-" + k: v for k, v in values.items()}}


def wire(entries):
    return "^|^" + "|".join(f"{k}={v}" for k, v in entries.items())


class MeasuredMetadataTests(unittest.TestCase):
    def test_three_qualified_provider_bindings_without_inference_net(self):
        for region in REGIONS:
            with self.subTest(region=region):
                entries = request(region)
                key = "tee-env-QUILL_INFERENCE_NET_SECRET"
                entries.pop(key, None)
                for provider in ("particle", "primalabs", "liquid"):
                    self.assertEqual(entries[f"tee-env-QUILL_{provider.upper()}_SECRET"],
                                     f"trustedrouter-{provider}-api-key")
                compile_metadata(wire(entries), region, DIGEST)
                entries[key] = "trustedrouter-inference-net-api-key"
                with self.assertRaises(ValueError):
                    compile_metadata(wire(entries), region, DIGEST)

    def test_disabled_bindings_are_never_accepted_from_metadata(self):
        region = REGIONS[0]
        for key, disabled in DISABLED_INPUTS.items():
            for value in (disabled, "on", "some-other-secret"):
                with self.subTest(key=key, value=value):
                    with self.assertRaises(ValueError):
                        compile_metadata(wire({**request(region), "tee-env-" + key: value}), region, DIGEST)

    def test_template_has_exactly_two_envs_and_preserves_release_reference(self):
        for region in REGIONS:
            self.assertEqual(compile_metadata(wire(request(region)), region, DIGEST),
                             f"^|^tee-image-reference={REF}|tee-restart-policy=Always"
                             f"|tee-env-QUILL_GCP_REGION={region}|tee-env-QUILL_USAGE_HEARTBEAT=on")

    def test_every_pin_is_required_and_cannot_be_overridden(self):
        region = REGIONS[0]
        for k in request(region):
            original = request(region)
            for v in (None, "unexpected"):
                with self.subTest(k=k, v=v):
                    modified = original.copy()
                    if v is None:
                        del modified[k]
                    else:
                        modified[k] = v
                    with self.assertRaises(ValueError):
                        compile_metadata(wire(modified), region, DIGEST)

    def test_no_new_keys_duplicates_or_cross_region_requests(self):
        raw = wire(request(REGIONS[0]))
        for suffix in ("|tee-env-TR_CONTROL_PLANE_BASE_URL=another", "|tee-env-QUILL_GCP_ACME_TASK=", "|tee-restart-policy=Always"):
            with self.assertRaises(ValueError):
                compile_metadata(raw + suffix, REGIONS[0], DIGEST)
        for region, digest in ((REGIONS[1], DIGEST), ("other", DIGEST), (REGIONS[0], "latest")):
            with self.assertRaises(ValueError):
                compile_metadata(raw, region, digest)
