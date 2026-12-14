from __future__ import annotations

import os
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _log_redirect_block(deploy: str) -> str:
    match = re.search(
        r'^TEE_CONTAINER_LOG_REDIRECT="\$\{TEE_CONTAINER_LOG_REDIRECT:-[^}]*\}"\n'
        r"case .*?^esac\n",
        deploy,
        re.MULTILINE | re.DOTALL,
    )
    assert match is not None
    return match.group(0)


def _run_log_redirect_block(block: str, value: str | None) -> subprocess.CompletedProcess[str]:
    env = {key: item for key, item in os.environ.items() if key != "TEE_CONTAINER_LOG_REDIRECT"}
    if value is not None:
        env["TEE_CONTAINER_LOG_REDIRECT"] = value
    return subprocess.run(
        ["bash", "-c", block + 'printf "%s" "$TEE_CONTAINER_LOG_REDIRECT"'],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class GcpLaunchPolicyTests(unittest.TestCase):


    def test_gcp_multi_launch_policy_allows_deployed_env_overrides(self) -> None:
        dockerfile = REPO_ROOT / "enclave-go" / "Dockerfile.enclave.gcp.multi"
        deploy_script = REPO_ROOT / "tools" / "deploy-gcp-mig.sh"

        label_match = re.search(
            r'LABEL "tee\.launch_policy\.allow_env_override"="([^"]+)"',
            dockerfile.read_text(),
        )
        assert label_match is not None
        allowed_envs = set(label_match.group(1).split(","))

        assert allowed_envs == {
            "QUILL_API_HOST",
            "QUILL_GCP_REGION",
            "QUILL_GCP_ACME_TASK",
            "QUILL_USAGE_HEARTBEAT",
        }
        image = dockerfile.read_text()
        for selector in (
            "OPENROUTER",
            "NEUROMETRIC",
            "ENGY",
            "ALIBABA",
            "AZURE",
            "LTX",
            "RUNWAY",
            "KLING",
        ):
            assert f"ENV QUILL_{selector}_SECRET=" in image
        assert 'ENV QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET=""' in image.splitlines()
        assert "ENV SPEND_LEASE_LOCAL_ADMISSION=off" in image.splitlines()
        for retired in (
            "QUILL_OPENAI_VIDEO_SECRET",
            "TR_NATIVE_BATCH_PROVIDERS",
        ):
            assert retired not in image
        assert "ENV QUILL_TLS_MODE=acme" in image.splitlines()
        assert '--metadata="${serving_metadata}"' in deploy_script.read_text()

    def test_only_gcp_multi_binds_the_gcp_only_provider_secrets(self) -> None:
        images = REPO_ROOT / "enclave-go"
        primary = images / "Dockerfile.enclave.gcp.multi"
        deploy = (REPO_ROOT / "tools" / "deploy-gcp-mig.sh").read_text().splitlines()
        for name, resource in (
            ("QUILL_JUICE_SECRET", "trustedrouter-juice-api-key"),
            ("QUILL_PERCEPTRON_INC_SECRET", "trustedrouter-perceptron-inc-api-key"),
            ("QUILL_PARTICLE_SECRET", "trustedrouter-particle-api-key"),
            ("QUILL_PRIMALABS_SECRET", "trustedrouter-primalabs-api-key"),
            ("QUILL_LIQUID_SECRET", "trustedrouter-liquid-api-key"),
            ("QUILL_DOUBLEWORD_SECRET", "trustedrouter-doubleword-api-key"),
            ("QUILL_NIMBLEWAY_SECRET", "trustedrouter-nimbleway-api-key"),
        ):
            with self.subTest(resource=resource):
                self.assertEqual(re.findall(rf"^ENV {name}=(.*)$", primary.read_text(), re.MULTILINE), [resource])
                for other in images.glob("Dockerfile.enclave*"):
                    if other != primary and other.is_file():
                        self.assertNotIn(resource, other.read_text(), other.name)
                self.assertIn(f"configure_optional_provider_secret {name} {resource}", deploy)

    def test_dormant_inference_net_cannot_be_activated_by_inventory_or_metadata(self) -> None:
        from tools.gcp_serving_metadata import DISABLED_INPUTS, pinned_inputs

        name = "QUILL_INFERENCE_NET_SECRET"
        resource = "trustedrouter-inference-net-api-key"
        self.assertEqual(DISABLED_INPUTS[name], "")
        self.assertNotIn(name, pinned_inputs())
        self.assertNotIn(name, (REPO_ROOT / "tools" / "deploy-gcp-mig.sh").read_text())
        for image in (REPO_ROOT / "enclave-go").glob("Dockerfile.enclave*"):
            if image.is_file():
                self.assertNotIn(resource, image.read_text(), image.name)

    def test_settle_outbox_store_and_sweeper_are_on(self) -> None:
        """The GCP fleet parks undeliverable settles (store) and replays them (sweeper).

        The sweeper is the last E4 step; its gates are in
        docs/runbooks/settle-outbox.md. The bucket name has one source, the
        default in the deploy script, matching infra/gcp/settle-outbox/main.tf.
        """
        deploy = (REPO_ROOT / "tools" / "deploy-gcp-mig.sh").read_text()
        terraform = (REPO_ROOT / "infra" / "gcp" / "settle-outbox" / "main.tf").read_text()
        production = (REPO_ROOT / "enclave-go" / "Dockerfile.enclave.gcp.multi").read_text()
        assert (
            "ENV QUILL_SETTLE_OUTBOX_BUCKET=quill-cloud-proxy-settle-outbox" in production.splitlines()
        )
        assert "ENV QUILL_SETTLE_OUTBOX_SWEEP=on" in production.splitlines()
        for dockerfile in ("Dockerfile.enclave.gcp.anthropic",):
            label_match = re.search(
                r'LABEL "tee\.launch_policy\.allow_env_override"="([^"]+)"',
                (REPO_ROOT / "enclave-go" / dockerfile).read_text(),
            )
            assert label_match is not None
            allowed_envs = set(label_match.group(1).split(","))
            assert "QUILL_SETTLE_OUTBOX_BUCKET" in allowed_envs
            assert "QUILL_SETTLE_OUTBOX_SWEEP" in allowed_envs

        assert (
            'QUILL_SETTLE_OUTBOX_BUCKET="${QUILL_SETTLE_OUTBOX_BUCKET-quill-cloud-proxy-settle-outbox}"'
            in deploy
        )
        assert 'default = "quill-cloud-proxy-settle-outbox"' in terraform
        assert 'SETTLE_OUTBOX_TEE_ENV=""' in deploy
        assert 'if [ -n "${QUILL_SETTLE_OUTBOX_BUCKET}" ]; then' in deploy
        assert (
            'SETTLE_OUTBOX_TEE_ENV="|tee-env-QUILL_SETTLE_OUTBOX_BUCKET=${QUILL_SETTLE_OUTBOX_BUCKET}"'
            in deploy
        )
        assert 'QUILL_SETTLE_OUTBOX_SWEEP="${QUILL_SETTLE_OUTBOX_SWEEP-on}"' in deploy
        assert 'SETTLE_OUTBOX_SWEEP_TEE_ENV=""' in deploy
        assert 'if [ -n "${QUILL_SETTLE_OUTBOX_SWEEP}" ]; then' in deploy
        assert (
            'SETTLE_OUTBOX_SWEEP_TEE_ENV="|tee-env-QUILL_SETTLE_OUTBOX_SWEEP=${QUILL_SETTLE_OUTBOX_SWEEP}"'
            in deploy
        )
        assert (
            "${TLS_RESUMPTION_TEE_ENV}${SETTLE_OUTBOX_TEE_ENV}"
            "${SETTLE_OUTBOX_SWEEP_TEE_ENV}|tee-image-reference=" in deploy
        )
        assert deploy.count("tee-env-QUILL_SETTLE_OUTBOX_SWEEP=") == 1



    def test_batch_resource_provisioning_is_attestation_and_retention_scoped(self) -> None:
        provision = (REPO_ROOT / "tools" / "provision-gcp-batch-resources.sh").read_text()
        reconcile = (REPO_ROOT / "tools" / "reconcile-gcp-batch-image-access.sh").read_text()

        assert "assertion.swname == 'CONFIDENTIAL_SPACE'" in provision
        assert "assertion.dbgstat == 'disabled-since-boot'" in provision
        assert "'STABLE' in assertion.submods.confidential_space.support_attributes" in provision
        assert "assertion.submods.gce.project_number == '${PROJECT_NUMBER}'" in provision
        assert "'${WORKLOAD_SA}' in assertion.google_service_accounts" in provision
        assert "--uniform-bucket-level-access" in provision
        assert "--public-access-prevention" in provision
        assert "--clear-soft-delete" in provision
        assert '"age":30' in provision
        assert "--rotation-period=90d" in provision
        assert '--next-rotation-time="${next_rotation_time}"' in provision
        assert "roles/storage.objectAdmin" in reconcile
        assert "roles/cloudkms.cryptoKeyEncrypterDecrypter" in reconcile
        assert "/attribute.image_digest/" in reconcile
        assert 'CURRENT_MEMBER="${MEMBER_PREFIX}${IMAGE_DIGEST}"' in reconcile
        assert 'BATCH_RELEASE_SA="${BATCH_RELEASE_SA:-tr-batch-release@' in provision
        assert "serviceAccount:${BATCH_RELEASE_SA}" in provision
        assert provision.count("retry_eventual_iam gcloud") == 3
        assert "serviceAccount:${DEPLOY_SA}" not in provision
        assert "subject/repo:${GITHUB_REPOSITORY}:environment:batch-release" in provision



    def test_batch_bucket_is_the_compiled_destination(self) -> None:
        bucket = "quill-cloud-proxy-batch-artifacts"
        uri = "gs://" + bucket
        compiled = (REPO_ROOT / "enclave-go/cmd/enclave/batch_config_gcp.go").read_text()
        self.assertEqual(re.findall(r'\bBucket:\s*"([^"]+)"', compiled), [bucket])
        workflow = (REPO_ROOT / ".github/workflows/deploy-enclave-gcp.yml").read_text()
        command = 'bash tools/reconcile-gcp-batch-image-access.sh grant "${IMAGE_DIGEST}" '
        self.assertEqual([line.strip() for line in workflow.splitlines()
                          if "reconcile-gcp-batch-image-access.sh" in line], ["run: " + command + uri])
        for script, modes in (("reconcile-gcp-batch-image-access.sh", ["grant", "prune"]),
                              ("provision-gcp-batch-resources.sh", [""])):
            source = (REPO_ROOT / "tools" / script).read_text()
            # Evaluate only the pure argument guard. No cloud commands.
            guard = re.search(r'^readonly BATCH_BUCKET="[^"]+"\nif .*?^fi$', source,
                              re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(guard)
            self.assertLess(guard.end(), source.index("gcloud "))
            self.assertEqual(re.findall(r'\bBATCH_BUCKET=.*', source), ['BATCH_BUCKET="' + bucket + '"'])
            for mode in modes:
                args = ([mode] if mode else []) + ["sha256:" + "a" * 64]
                for extra, rc in (([uri], 0), ([], 2), (["gs://other"], 2), ([uri + "/"], 2),
                                  ([uri, uri], 2), ([uri + "/objects/"], 2)):
                    with self.subTest(script=script, mode=mode, extra=extra):
                        result = subprocess.run(
                            ["/bin/bash", "-c", guard[0] + '\nprintf "%s" "$BATCH_BUCKET"', "guard", *args, *extra],
                            env={"PATH": "/nonexistent", "BATCH_BUCKET": "other"},
                            text=True, capture_output=True, check=False,
                        )
                        self.assertEqual(result.returncode, rc)
                        self.assertEqual(result.stdout, bucket if rc == 0 else "")

    def test_batch_grant_and_prune_are_bucket_scoped(self) -> None:
        root = REPO_ROOT / "tools"
        provision = (root / "provision-gcp-batch-resources.sh").read_text()
        reconcile = (root / "reconcile-gcp-batch-image-access.sh").read_text()
        self.assertIn('reconcile-gcp-batch-image-access.sh" grant "${IMAGE_DIGEST}" "gs://${BATCH_BUCKET}"',
                      provision)
        self.assertEqual(re.findall(r"gcloud storage buckets [^ ]+ ([^ ]+)", provision),
                         ['"gs://${BATCH_BUCKET}"'] * 4)
        self.assertEqual(re.findall(r"gcloud storage buckets (\S+) (\S+)", reconcile), [
            ("add-iam-policy-binding", '"gs://${BATCH_BUCKET}"'),
            ("get-iam-policy", '"${resource}"'),
            ("remove-iam-policy-binding", '"${resource}"'),
        ])
        rule = re.search(r"^batch_resource\(\) \{\n.*?^\}", reconcile, re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(rule)
        for name, expected in (("gs://batch", 0), ("projects/p/keys/box", 0), ("gs://other", 1),
                               ("gs://batch/", 1), ("projects/p/keys/other", 1)):
            with self.subTest(name=name):
                result = subprocess.run(
                    ["/bin/bash", "-c", rule[0] + '\nbatch_resource "$1"', "guard", name],
                    env={"PATH": "/nonexistent", "BATCH_BUCKET": "batch", "KMS_RESOURCE": "projects/p/keys/box"},
                    capture_output=True, check=False,
                )
                self.assertEqual(result.returncode, expected)
                self.assertEqual(result.stdout, b"")
        for function in ("policy_members", "remove_member"):
            body = reconcile.split(function + "() {", 1)[1].split("\n}", 1)[0]
            self.assertIn('local resource="$1"', body)
            self.assertIn('batch_resource "${resource}" || return 2\n'
                          '  if [[ "${resource}" == "gs://${BATCH_BUCKET}" ]]; then\n'
                          '    gcloud storage buckets ', body)
            self.assertIn(function + ' "gs://${BATCH_BUCKET}" roles/storage.objectAdmin', reconcile)
            self.assertIn(function + ' "${KMS_RESOURCE}" roles/cloudkms.cryptoKeyEncrypterDecrypter', reconcile)

    def test_gcp_rollout_grants_before_rollout_and_never_prunes_in_same_release(self) -> None:
        workflow = (REPO_ROOT / ".github" / "workflows" / "deploy-enclave-gcp.yml").read_text()
        grant = 'reconcile-gcp-batch-image-access.sh grant "${IMAGE_DIGEST}"'
        first_rollout = "name: Roll the GCP MIG (us-central1)"
        prune = 'reconcile-gcp-batch-image-access.sh prune "${IMAGE_DIGEST}"'

        assert workflow.index(grant) < workflow.index(first_rollout)
        assert prune not in workflow
        assert workflow.count("tr-batch-release@quill-cloud-proxy.iam.gserviceaccount.com") == 1
        assert "native_batch_enabled" not in workflow
        assert "environment: batch-release" in workflow
        assert "Require explicit Batch storage activation" in workflow
        assert 'if [ "${TR_BATCH_STORAGE_ENABLED}" != "true" ]; then' in workflow
        assert "batch-image-access-not-required:" not in workflow
        assert (
            "needs: [build-and-release, grant-batch-image-access, verify-transition-trust-page]"
        ) in workflow
        assert "needs.grant-batch-image-access.result == 'success'" in workflow
        assert "needs.verify-transition-trust-page.result == 'success'" in workflow
        assert "TR_NATIVE_BATCH_PROVIDERS" not in workflow



    def test_gcp_bootstrap_grants_workload_access_to_openrouter_secret(self) -> None:
        bootstrap_script = REPO_ROOT / "tools" / "deploy-gcp-bootstrap.sh"
        source = bootstrap_script.read_text()

        assert 'OPENROUTER_SECRET="${OPENROUTER_SECRET:-quill-openrouter-key}"' in source
        assert '"$OPENROUTER_SECRET" \\' in source



    def test_gcp_bootstrap_grants_workload_access_to_neurometric_secret(self) -> None:
        bootstrap_script = REPO_ROOT / "tools" / "deploy-gcp-bootstrap.sh"
        source = bootstrap_script.read_text()

        assert (
            'NEUROMETRIC_SECRET="${NEUROMETRIC_SECRET:-trustedrouter-neurometric-api-key}"'
        ) in source
        assert '"$NEUROMETRIC_SECRET" \\' in source



    def test_azure_foundry_secret_is_granted_and_activated_only_when_present(self) -> None:
        bootstrap = (REPO_ROOT / "tools" / "deploy-gcp-bootstrap.sh").read_text()
        deploy = (REPO_ROOT / "tools" / "deploy-gcp-mig.sh").read_text()

        assert 'AZURE_SECRET="${AZURE_SECRET:-trustedrouter-azure-api-key}"' in bootstrap
        assert '"$AZURE_SECRET" \\' in bootstrap
        assert 'if [ "${QUILL_AZURE_SECRET+x}" != "x" ]; then' in deploy
        assert "secret_inventory_has trustedrouter-azure-api-key" in deploy
        assert 'AZURE_TEE_ENV="|tee-env-QUILL_AZURE_SECRET=${QUILL_AZURE_SECRET}"' in deploy



    def test_gcp_bootstrap_grants_workload_access_to_engy_secret(self) -> None:
        bootstrap_script = REPO_ROOT / "tools" / "deploy-gcp-bootstrap.sh"
        source = bootstrap_script.read_text()

        assert 'ENGY_SECRET="${ENGY_SECRET:-trustedrouter-engy-api-key}"' in source
        assert '"$ENGY_SECRET" \\' in source

        deploy = (REPO_ROOT / "tools" / "deploy-gcp-mig.sh").read_text()
        assert 'if [ "${QUILL_ENGY_SECRET+x}" != "x" ]; then' in deploy
        assert "secret_inventory_has trustedrouter-engy-api-key" in deploy
        assert 'ENGY_TEE_ENV="|tee-env-QUILL_ENGY_SECRET=${QUILL_ENGY_SECRET}"' in deploy



    def test_spend_lease_issuer_config_is_explicit_not_a_retired_default(self) -> None:
        bootstrap = (REPO_ROOT / "tools" / "deploy-gcp-bootstrap.sh").read_text()
        deploy = (REPO_ROOT / "tools" / "deploy-gcp-mig.sh").read_text()
        assert ('SPEND_LEASE_ISSUER_CONFIG_SECRET="${SPEND_LEASE_ISSUER_CONFIG_SECRET:-}"') in bootstrap
        assert '"$SPEND_LEASE_ISSUER_CONFIG_SECRET" \\' in bootstrap
        assert (
            'QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET="${QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET:-}"'
        ) in deploy
        assert (
            'SPEND_LEASE_ISSUER_CONFIG_TEE_ENV="'
            "|tee-env-QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET="
            '${QUILL_SPEND_LEASE_ISSUER_CONFIG_SECRET}"'
        ) in deploy
        assert "${SPEND_LEASE_ISSUER_CONFIG_TEE_ENV}" in deploy



    def test_provider_wave_secrets_are_injected_only_after_existence_check(self) -> None:
        bootstrap = (REPO_ROOT / "tools" / "deploy-gcp-bootstrap.sh").read_text()
        deploy = (REPO_ROOT / "tools" / "deploy-gcp-mig.sh").read_text()
        expected = {
            "QUILL_STEPFUN_SECRET": "trustedrouter-stepfun-api-key",
            "QUILL_RELACE_SECRET": "trustedrouter-relace-api-key",
            "QUILL_DECART_SECRET": "trustedrouter-decart-api-key",
            "QUILL_RECRAFT_SECRET": "trustedrouter-recraft-api-key",
            "QUILL_BFL_SECRET": "trustedrouter-bfl-api-key",
            "QUILL_NEXTBIT_SECRET": "trustedrouter-nextbit-api-key",
            "QUILL_NEXTBIT_EU_SECRET": "trustedrouter-nextbit-eu-api-key",
            "QUILL_CORALBRICKS_SECRET": "trustedrouter-coralbricks-api-key",
            "QUILL_AION_LABS_SECRET": "trustedrouter-aion-labs-api-key",
            "QUILL_SAMBANOVA_SECRET": "trustedrouter-sambanova-api-key",
            "QUILL_META_SECRET": "trustedrouter-meta-api-key",
            "QUILL_INCEPTION_SECRET": "trustedrouter-inception-api-key",
            "QUILL_AKASHML_SECRET": "trustedrouter-akashml-api-key",
            "QUILL_ARCEE_SECRET": "trustedrouter-arcee-api-key",
            "QUILL_UPSTAGE_SECRET": "trustedrouter-upstage-api-key",
            "QUILL_REKA_SECRET": "trustedrouter-reka-api-key",
            "QUILL_SAIL_RESEARCH_SECRET": "trustedrouter-sail-research-api-key",
            "QUILL_MANCER_SECRET": "trustedrouter-mancer-api-key",
            "QUILL_TENCENT_SECRET": "trustedrouter-tencent-tokenhub-api-key",
        }
        assert "configure_optional_provider_secret()" in deploy
        assert "${PROVIDER_WAVE_TEE_ENV}" in deploy
        for env_name, secret_name in expected.items():
            assert f"configure_optional_provider_secret {env_name} {secret_name}" in deploy
            assert f'{env_name}="${{{env_name}:-{secret_name}}}"' not in deploy
            bootstrap_name = env_name.removeprefix("QUILL_")
            assert f'{bootstrap_name}="${{{bootstrap_name}:-{secret_name}}}"' in bootstrap
            assert f'"${bootstrap_name}" \\' in bootstrap



    def test_gcp_bootstrap_grants_workload_access_to_direct_video_secrets(self) -> None:
        bootstrap_script = REPO_ROOT / "tools" / "deploy-gcp-bootstrap.sh"
        source = bootstrap_script.read_text()

        expected = {
            "LTX_SECRET": "trustedrouter-ltx-api-key",
            "RUNWAY_SECRET": "trustedrouter-runway-api-key",
            "KLING_SECRET": "trustedrouter-kling-api-key",
        }
        for env_name, secret_name in expected.items():
            assert f'{env_name}="${{{env_name}:-{secret_name}}}"' in source
            assert f'"${env_name}" \\' in source



    def test_openai_video_secret_is_separate_and_optional(self) -> None:
        bootstrap_script = REPO_ROOT / "tools" / "deploy-gcp-bootstrap.sh"
        source = bootstrap_script.read_text()

        assert 'OPENAI_VIDEO_SECRET="${OPENAI_VIDEO_SECRET:-}"' in source
        assert '"$OPENAI_VIDEO_SECRET" \\' in source



    def test_aws_meta_route_mirrors_key_and_vsock_tunnel(self) -> None:
        sync_script = (REPO_ROOT / "tools" / "sync-secrets-to-aws.sh").read_text()
        deploy_script = (REPO_ROOT / "tools" / "deploy-aws-nitro.sh").read_text()
        tunnel_source = (
            REPO_ROOT / "enclave-go" / "internal" / "llm" / "http_client_aws.go"
        ).read_text()

        assert "quill-openrouter-key" in sync_script
        assert "write_vsock_unit 8041 openrouter.ai" in deploy_script
        assert 'Host: "openrouter.ai", CID: 3, Port: 8041' in tunnel_source



    def test_aws_azure_route_mirrors_key_and_both_protocol_tunnels(self) -> None:
        sync_script = (REPO_ROOT / "tools" / "sync-secrets-to-aws.sh").read_text()
        deploy_script = (REPO_ROOT / "tools" / "deploy-aws-nitro.sh").read_text()
        tunnel_source = (
            REPO_ROOT / "enclave-go" / "internal" / "llm" / "http_client_aws.go"
        ).read_text()

        assert "trustedrouter-azure-api-key" in sync_script
        expected = {
            8053: "trustedrouter-foundry-eastus2.openai.azure.com",
            8054: "trustedrouter-foundry-eastus2.services.ai.azure.com",
        }
        for port, host in expected.items():
            assert f"write_vsock_unit {port} {host}" in deploy_script
            assert f'Host: "{host}", CID: 3, Port: {port}' in tunnel_source



    def test_billing_402_backoff_override_is_optional_for_rollback_safety(self) -> None:
        """The image defaults the backoff; the deploy script injects the override only when set.

        Confidential Space refuses to launch an image whose launch policy does not allow a
        supplied tee-env, so an unconditional override would break redeploying an older image.
        """
        deploy = (REPO_ROOT / "tools" / "deploy-gcp-mig.sh").read_text()
        assert 'BILLING_402_BACKOFF_TEE_ENV=""' in deploy
        assert 'if [ -n "${QUILL_BILLING_402_BACKOFF_MS:-}" ]; then' in deploy
        assert "${BILLING_402_BACKOFF_TEE_ENV}|tee-env-QUILL_KEEPALIVE=" in deploy
        assert "|tee-env-QUILL_BILLING_402_BACKOFF_MS=${QUILL_BILLING_402_BACKOFF_MS}|" not in deploy



    def test_serving_workload_logs_cannot_be_redirected(self) -> None:
        deploy = (REPO_ROOT / "tools" / "deploy-gcp-mig.sh").read_text()
        block = _log_redirect_block(deploy)
        for value in (None, "", "false"):
            result = _run_log_redirect_block(block, value)
            assert (result.returncode, result.stdout) == (0, "false")
        for value in (
            "cloud_logging",
            "true",
            "serial",
            "TRUE",
            "everywhere",
            "cloud_logging|tee-env-X=1",
        ):
            rejected = _run_log_redirect_block(block, value)
            assert rejected.returncode == 1
            assert "unsupported TEE_CONTAINER_LOG_REDIRECT" in rejected.stderr
        image = (REPO_ROOT / "enclave-go" / "Dockerfile.enclave.gcp.multi").read_text()
        assert 'LABEL "tee.launch_policy.log_redirect"="never"' in image.splitlines()
        assert deploy.count("tee-container-log-redirect=") == 1


if __name__ == "__main__":
    unittest.main()
