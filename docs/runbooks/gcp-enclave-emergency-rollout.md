# GCP Enclave Emergency Rollout

Use this when a fix of the gateway, or the way back to the code of before, has
to serve as fast as it safely can.

**An emergency release is a release.** It goes through the workflow
`deploy-enclave-gcp.yml` like any other, and no region is rolled by hand. Only
the gateways hold the keys that open sealed batches, and they hand them on only
to an image that the signed custody list names. A region that is rolled by hand
to an image the list does not name comes up without the keys, and once the last
region is rolled that way, every unfinished sealed batch is lost. The release
checks who holds the keys before it replaces anything, before the last region
and at the end ([enclave-deploy-debugging.md](./enclave-deploy-debugging.md),
section 11).

Run [enclave-deploy-monitoring-checklist.md](./enclave-deploy-monitoring-checklist.md) alongside this procedure. In an emergency, the checklist is not optional: every slow step needs external `/health`, `/attestation`, digest, and debug-state checks before traffic is moved or trusted.

## Rules

- Do not deploy an image that has no `trust-page/gcp-release.json` digest.
- Do not fall back to a non-enclave prompt path.
- Do not force push trust artifacts.
- Do not run `tools/deploy-gcp-mig.sh`, and do not give a group a template,
  replace or recreate its instances by hand.
- Do not wait passively on a stuck rollout. If the MIG is not stable after 2 minutes, run direct instance smoke checks from the monitoring checklist.
- The serving path is reconciler-DNS: no API name resolves to a load balancer (one exists, unpublished; see README and [gateway-balancer.md](./gateway-balancer.md)), and you do not hand-edit DNS: the `enclave-dns-reconciler` job publishes a region's instances automatically, but only once they pass `/attestation`. Don't try to force an IP into DNS that hasn't passed the verifier.

## Contain it first

If one region serves badly and the others serve well, take that region out of
the answers with an operator drain
([gateway-balancer.md](./gateway-balancer.md), "Drains"). That replaces nothing
and takes minutes. Put the region back once the release has fixed it.

## Fastest safe path

1. Get the fix onto `main`. To go back, revert the commit that broke it: a
   rollback is a release of the code to go back to.

2. The push starts the release. It first waits for `ci.yml` on that commit. A
   release that is started by hand does not wait for it:

   ```bash
   gh workflow run deploy-enclave-gcp.yml --repo Lore-Hex/quill-cloud-proxy --ref main
   ```

   Releases run one at a time. See what is running and what waits:

   ```bash
   gh run list --workflow deploy-enclave-gcp.yml --repo Lore-Hex/quill-cloud-proxy --limit 5
   ```

   A release starts only when every gateway gives a signed answer. If one is
   silent for good, take it out first, without waiting for the release to refuse
   ([enclave-deploy-debugging.md](./enclave-deploy-debugging.md), section 11,
   "Removing or replacing a gateway machine").

3. Follow the run. If a step of a region's roll fails, the run itself puts that
   region back to the template it had.

   | What has happened | After the start of the run, about |
   | --- | --- |
   | The image is built twice, compared and published | 40 minutes |
   | us-central1 serves it and has passed its canary | 1 hour 20 minutes |
   | europe-west4 and us-east4 serve it | 2 hours 10 minutes |
   | us-west1 serves it, and the run ends | 2 hours 45 minutes |

4. Once us-central1 has passed its canary, its regional endpoint serves the fix
   before the other regions do. Verify the attestation before any prompt smoke:

   ```bash
   git pull --ff-only origin main
   DIGEST="$(cat trust-page/image-digest-gcp.txt)"

   uv run --script tools/verify-attestation.py \
     --api-host api-us-central1.quillrouter.com \
     --expect-digest "${DIGEST}" \
     --samples 4
   ```

5. Smoke the regional prompt path, not the global endpoint:

   ```bash
   SMOKE_KEY="$(gcloud secrets versions access latest \
     --secret=trustedrouter-synthetic-monitor-api-key \
     --project=quill-cloud-proxy)"

   curl -sS --max-time 45 \
     -H "authorization: Bearer ${SMOKE_KEY}" \
     -H "content-type: application/json" \
     -d '{"model":"trustedrouter/monitor","messages":[{"role":"user","content":"reply exactly PONG"}],"max_tokens":8}' \
     https://api-us-central1.quillrouter.com/v1/chat/completions
   ```

6. Use the regional endpoint for urgent verification or traffic steering while
   the run rolls the other regions and publishes trust.
