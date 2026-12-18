#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("write-trust-artifacts.py")
SPEC = importlib.util.spec_from_file_location("write_trust_artifacts", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
trust = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(trust)

OLD = "sha256:" + "1" * 64
NEW = "sha256:" + "2" * 64
OLD_REF = "example/image:old"
NEW_REF = "example/image:new"


class TrustArtifactTests(unittest.TestCase):
    def test_disclosed_gcp_policy_matches_measured_image(self) -> None:
        root = SCRIPT.parent.parent
        image = (root / "enclave-go/Dockerfile.enclave.gcp.multi").read_text()
        labels = dict(re.findall(r'^LABEL "tee\.launch_policy\.([^"]+)"="([^"]+)"$', image, re.M))
        for page in (trust.trust_html(trust.release_payload("abc123", NEW_REF, NEW)),
                     (root / "trust-page/index.html").read_text()):
            policy = page.split('id="gcp-launch-policy">', 1)[1].split("</p>", 2)
            self.assertIn("tee.launch_policy.log_redirect=" + labels["log_redirect"], policy[0])
            self.assertEqual(set(re.findall(r"<code>(\w+)</code>", policy[1])),
                             set(labels["allow_env_override"].split(",")))
            self.assertIn(
                f'href="{trust.ATTESTED_GATEWAY_REPO}/blob/main/LICENSE">Apache License 2.0</a>',
                page,
            )
            self.assertRegex(
                page, r'/blob/[0-9a-f]+/LICENSE">license for the attested revision</a>'
            )
            self.assertNotIn("open-source workload", page)

    def test_agent_prompt_is_first_and_script_free_on_both_static_pages(self) -> None:
        release = trust.release_payload("abc123", NEW_REF, NEW)
        pages = {
            "generated": trust.trust_html(release),
            "published": (SCRIPT.parent.parent / "trust-page/index.html").read_text(),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                self.assertIn('aria-labelledby="agent-verify-title"', page)
                self.assertLess(
                    page.index('aria-labelledby="agent-verify-title"'),
                    page.index('<section class="hero">'),
                )
                self.assertIn("Use https://trust.trustedrouter.com to verify https://trustedrouter.com with", page)
                self.assertIn("fresh, TLS-bound attestation", page)
                self.assertIn("published source and build provenance", page)
                self.assertIn("model-provider privacy claims", page)
                self.assertIn("anything you cannot verify", page)
                self.assertNotIn("<script", page.lower())

    def test_static_pages_carry_the_trustedrouter_lockup(self) -> None:
        # A visitor arriving from trustedrouter.com has to be able to tell this
        # host is the same company: same mark, same name, same parent brand.
        root = SCRIPT.parent.parent
        pages = {
            "generated": trust.trust_html(trust.release_payload("abc123", NEW_REF, NEW)),
            "published": (root / "trust-page/index.html").read_text(),
            "strict-pq": (root / "trust-page/strict-pq.html").read_text(),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                self.assertIn(trust.BRAND_LOCKUP, page)
                # The page loads nothing: no script, font, stylesheet or image.
                for fetch in ("<script", "@font-face", "@import", "url(", "<img", "<link rel=\"stylesheet\"", "src="):
                    self.assertNotIn(fetch, page.lower())

    def test_neither_static_page_links_the_private_quill_repo(self) -> None:
        # Lore-Hex/quill is private, so a link to it is a 404 for every visitor.
        release = trust.release_payload("abc123", NEW_REF, NEW)
        pages = {
            "generated": trust.trust_html(release),
            "published": (SCRIPT.parent.parent / "trust-page/index.html").read_text(),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                self.assertIn('href="https://github.com/Lore-Hex/quill-router"', page)
                self.assertNotIn('href="https://github.com/Lore-Hex/quill"', page)

    def test_both_static_pages_tell_verifiers_which_cosign_to_use(self) -> None:
        release = trust.release_payload("abc123", NEW_REF, NEW)
        pages = {
            "generated": trust.trust_html(release),
            "published": (SCRIPT.parent.parent / "trust-page/index.html").read_text(),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                self.assertIn("<strong>Use cosign 2.6.5 or later on 2.x, or 3.1.3 or later on 3.x.</strong>", page)
                self.assertIn("security/advisories/GHSA-fx35-mq7g-6g98", page)

    def test_both_static_pages_say_an_api_name_may_resolve_to_the_tcp_proxy(self) -> None:
        # The gateway load balancer (quill-router docs/design/
        # gateway-load-balancer.md): the page must be true in every setting of
        # the DNS reconciler, `off` included, so it says "may".
        release = trust.release_payload("abc123", NEW_REF, NEW)
        pages = {
            "generated": trust.trust_html(release),
            "published": (SCRIPT.parent.parent / "trust-page/index.html").read_text(),
        }
        for name, page in pages.items():
            with self.subTest(page=name):
                panel = page.split("<h2>DNS Requirement</h2>", 1)[1].split("</div>", 1)[0]
                self.assertIn("An API name may resolve to Google Cloud&rsquo;s TCP proxy load balancer.", panel)
                self.assertIn("relays the TCP connection to a gateway instance, which a client verifies by "
                              "attestation on each connection and the DNS reconciler checks on every pass.", panel)
                self.assertIn("It holds no TLS key: TLS still terminates inside the measured workload", panel)
                # It relays to whatever instance it picks; attestation, not the
                # balancer, is what makes that instance one to trust.
                self.assertNotIn("attested gateway", panel)
                self.assertIn("binds the certificate and the TLS exporter of the connection you are on", panel)
                self.assertIn("It prepends a PROXY protocol line, which the gateway accepts only from "
                              "Google&rsquo;s proxy ranges", panel)
                self.assertIn("for its sign-in limiter", panel)
                # The rule it qualifies still stands.
                self.assertIn("TLS termination by a CDN would break the hosted-code trust claim", panel)
                self.assertNotIn("TCP-passthrough", panel)
                self.assertNotIn("will resolve", panel)
                self.assertNotIn("&mdash;", panel)
                self.assertNotIn("\u2014", panel)
                self.assertIsNone(re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", panel))

    def test_current_release_accepts_only_target_digest(self) -> None:
        release = trust.release_payload("abc123", NEW_REF, NEW)

        self.assertEqual(release["image_digest"], NEW)
        self.assertEqual(release["accepted_image_digests"], [NEW])
        self.assertEqual(release["accepted_image_references"], [NEW_REF])
        self.assertEqual(release["release_state"], "current")

    def test_rolling_release_preserves_old_and_new_digests(self) -> None:
        release = trust.release_payload(
            "abc123",
            NEW_REF,
            NEW,
            [f"{OLD},{NEW}", OLD],
            [f"{OLD_REF},{NEW_REF}", OLD_REF],
        )

        self.assertEqual(release["image_digest"], NEW)
        self.assertEqual(release["accepted_image_digests"], [OLD, NEW])
        self.assertEqual(release["accepted_image_references"], [OLD_REF, NEW_REF])
        self.assertEqual(release["release_state"], "rolling")

    def test_rejects_malformed_digest(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid OCI image digest"):
            trust.release_payload("abc123", NEW_REF, "sha256:not-a-digest")

    def test_data_policy_carries_the_client_telemetry_claim(self) -> None:
        """The SDK telemetry disclosure is a machine claim next to the prompt ones.

        Verifiers read data_policy to know what the platform promises about
        data; the client-observed reliability channel is content-free by
        construction (closed enums, bounded patterns, extra="forbid" on the
        server), so the release record says so and points at the contract.
        """
        release = trust.release_payload("abc123", NEW_REF, NEW, [], [])
        policy = release["data_policy"]
        self.assertIs(policy["prompt_output_storage"], False)
        self.assertIs(policy["control_plane_prompt_access"], False)
        self.assertIs(policy["client_telemetry_content_free"], True)
        self.assertEqual(
            policy["client_telemetry_disclosure"],
            "https://trustedrouter.com/docs/telemetry",
        )

    def test_artifacts_publish_machine_readable_accepted_set(self) -> None:
        release = trust.release_payload(
            "abc123",
            NEW_REF,
            NEW,
            [OLD],
            [OLD_REF],
        )
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            trust.write_artifacts(out, release)

            self.assertEqual(
                (out / "image-digest-gcp.txt").read_text(encoding="utf-8"),
                f"{NEW}\n",
            )
            self.assertEqual(
                (out / "accepted-image-digests-gcp.txt").read_text(
                    encoding="utf-8"
                ),
                f"{OLD},{NEW}\n",
            )
            stored = json.loads((out / "gcp-release.json").read_text(encoding="utf-8"))
            self.assertEqual(stored["accepted_image_digests"], [OLD, NEW])
            self.assertEqual(
                stored["accepted_image_references"], [OLD_REF, NEW_REF]
            )
            self.assertEqual(
                (out / "image-reference-gcp.txt").read_text(encoding="utf-8"),
                f"{NEW_REF}\n",
            )
            self.assertEqual(
                (out / "accepted-image-references-gcp.txt").read_text(
                    encoding="utf-8"
                ),
                f"{OLD_REF},{NEW_REF}\n",
            )
            self.assertEqual(stored["release_state"], "rolling")
            page = (out / "index.html").read_text(encoding="utf-8")
            self.assertEqual(
                page.count(
                    '<link rel="canonical" href="https://trustedrouter.com/trust">'
                ),
                1,
            )
            self.assertNotIn(
                '<link rel="canonical" href="https://trust.trustedrouter.com/">',
                page,
            )
            self.assertIn("Accepted measured digests", page)
            self.assertIn("Accepted image references", page)
            for html in (page, (SCRIPT.parent.parent / "trust-page/index.html").read_text()):
                self.assertIn("both the outgoing and incoming gateway measurements may be approved", html)
                self.assertIn("The signed release record lists all accepted measurements.", html)
                self.assertIn("If attestation fails, the request is rejected. There is no fallback to an unverified gateway.", html)
            self.assertIn(
                '<a href="https://trustedrouter.com/api/reference">API docs</a>',
                page,
            )
            self.assertNotIn(f'<a href="{release["api_base_url"]}">API</a>', page)
            self.assertIn("User-provided models are no longer served.", page)
            self.assertIn("trustedrouter/user-*</code> are rejected", page)
            self.assertNotIn("leave the attested boundary", page)


if __name__ == "__main__":
    unittest.main()
