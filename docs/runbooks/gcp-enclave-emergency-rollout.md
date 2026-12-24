# GCP Enclave Emergency Rollout

Use this when a trust-critical enclave fix must be tested or served faster than the normal staged global rollout.

The normal GitHub workflow is intentionally conservative: CI gate, build, trust artifact commit, us-central1 rollout and canary, europe-west4 and us-east4 rollout, us-west1 rollout, then trust page publish. That is safe, but it takes about 2 hours 45 minutes. The emergency path takes the same workflow and does not wait for its end: us-central1 has the fix after about 1 hour 20 minutes, is proven with a regional smoke and can be used, and the global rollout finishes afterward.

No region is rolled by hand, in an emergency either. Only the gateways hold the keys that open sealed batches, and a roll by hand replaces them without checking that others hold those keys too ([enclave-deploy-debugging.md](./enclave-deploy-debugging.md), section 11).

Run [enclave-deploy-monitoring-checklist.md](./enclave-deploy-monitoring-checklist.md) alongside this procedure. In an emergency, the checklist is not optional: every slow step needs external `/health`, `/attestation`, digest, and debug-state checks before traffic is moved or trusted.

## Do Not Bypass

- Do not deploy an image that has no `trust-page/gcp-release.json` digest.
- Do not fall back to a non-enclave prompt path.
- Do not force push trust artifacts.
- Do not run `tools/deploy-gcp-mig.sh` yourself, and do not give a MIG a template or replace its instances with `gcloud`.
- Do not wait passively on a stuck rollout. If the MIG is not stable after 2 minutes, run direct instance smoke checks from the monitoring checklist.
- The serving path is reconciler-DNS: no API name resolves to a load balancer (one exists, unpublished; see README and [gateway-balancer.md](./gateway-balancer.md)), and you do not hand-edit DNS: the `enclave-dns-reconciler` job publishes a region's instances automatically, but only once they pass `/attestation`. Don't try to force an IP into DNS that hasn't passed the verifier.

## Fastest Safe Path

1. Commit and push the enclave fix. The push starts the release, and the release rolls nothing unless every gateway gives a signed answer. If you know of one that gives none, take it out first ([enclave-deploy-debugging.md](./enclave-deploy-debugging.md), section 11): the workflow that does it waits behind a release that has started.

   ```bash
   make enclave-go-test
   git add enclave-go/cmd/enclave/fusion.go enclave-go/cmd/enclave/main_test.go
   git commit -m "Pass panel evidence to fusion finalizer"
   git push origin main
   ```

2. Watch only until `build-and-release` completes. This is the point where the immutable digest has been built and committed.

   ```bash
   gh run list --repo Lore-Hex/quill-cloud-proxy --limit 5
   gh run watch <deploy-gcp-run-id> --repo Lore-Hex/quill-cloud-proxy --interval 20
   ```

3. Pull the trust artifact commit.

   ```bash
   git pull --ff-only origin main
   cat trust-page/image-reference-gcp.txt
   cat trust-page/image-digest-gcp.txt
   ```

4. Once the workflow's step `Restore us-central1 canonical drain state` has passed, use the regional endpoint immediately:

   ```bash
   curl -sS https://api-us-central1.quillrouter.com/health
   ```

   Then run the product smoke against `https://api-us-central1.quillrouter.com/v1`, not the global endpoint.

5. Verify attestation before any prompt smoke.

   ```bash
   DIGEST="$(cat trust-page/image-digest-gcp.txt)"

   uv run --script tools/verify-attestation.py \
     --api-host api-us-central1.quillrouter.com \
     --expect-digest "${DIGEST}" \
     --samples 4
   ```

6. Smoke the regional prompt path.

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

7. If one of these checks fails, cancel the run (`gh run cancel <deploy-gcp-run-id>`) so that it does not take the fault to more regions. A region that it was rolling can be left half rolled. The shared reservation stays held pending verified recovery, and the next release needs it.

8. Use the regional endpoint for urgent verification or traffic steering while the standard workflow completes the other regions and publishes trust.

## Rollback

A rollback is a release of the code to go back to: revert the commit on `main` and follow the path above. An image that cannot handle what is already stored must not run again. The design says how far back that allows ([sealed-batches-first-launch.md](../design/sealed-batches-first-launch.md), "How far back").

Until that release has rolled it, keep a region that serves badly out of the canonical answer with an operator drain, if the others can serve without it ([gateway-balancer.md](./gateway-balancer.md), "Drains"). A release reads whether a region is drained before it rolls it, and puts that state back afterward, so it can clear a drain that you set while it runs: look again when it has ended. Clear yours once the region serves well.
