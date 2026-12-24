# NEAR GLM worker review, December 24, 2026 (UTC)

The managed `z-ai/glm-5.3-flash` route has failed verification since December
23. Four things changed at NEAR; the dedicated host's own compose hash
(`d7871cce...`), boot measurements and TCB status were unchanged, and fresh
NVIDIA evidence still verified.

1. The pinned action history stopped matching by itself. compose-manager's
   report drops entries older than seven days unless they anchor what is
   deployed ([`prune_actions`](https://github.com/nearai/compose-manager/blob/77abaec8bd6822462714855e1a39c33bf0ff542d/src/main.rs)
   at the commit that the running image's provenance names), so the 12-19 pin
   aged out.
2. NEAR now runs one inference proxy, and so one attested ephemeral key, per
   prefill/decode pair. The dedicated host offers two workers; our check
   required exactly one.
3. NEAR's history has an up of pair B with a new compose file and engine image.
4. NEAR deployed a new Cloud API gateway compose.

## Dedicated worker history

115 actions, digest
`bbe6047e68e18b5d8559db2fd0d16d92583edec8c84c4306d6d303bd94340040`, equal to the
quote-bound `actions_hash`, last read at 19:35Z on 12-24. The first 108 are
those of the December 23 report less four entries of 12-16 that aged out, and
the other seven are newer (`TestReviewsOverlap`, both reports in `testdata`).
The compose entries record requested operations without their final outcomes.
Since 12-18:

- 12-23 05:41Z to 07:01Z: the move to one proxy and registrar per pair
  ([commit b79a9595](https://github.com/nearai/cvm-compose-files/blob/b79a959588d118d9e8b7408b06543f12d8ab5ae5/prod/glm-5.3-flash-vllm-pd2x2.yaml),
  file `46d1111c...`).
- 12-23 18:23Z to 19:43Z: staging for both pairs, then down of pair B's
  registrar and up of pair B (engines, router, proxy, registrar) from `v0.0.756`
  ([commit 5a6e910a](https://github.com/nearai/cvm-compose-files/blob/5a6e910af719473f4d2b3170defe9dd81fa1c6f7/prod/glm-5.3-flash-vllm-pd2x2.yaml),
  file `0baa3380...`). Staging starts nothing.

The last recorded `compose_up` of each pair, and its file:

| | Engines | File | Proxy | File |
| --- | --- | --- | --- | --- |
| Pair A | 12-16 19:43Z | `49391737...` ([commit 955b371a](https://github.com/nearai/cvm-compose-files/blob/955b371a192d46352909002d64f8c75ea3be28c5/prod/glm-5.3-flash-vllm-pd2x2.yaml)) | 12-23 06:00Z | `46d1111c...` |
| Pair B | 12-23 18:32Z | `0baa3380...` | 12-23 18:32Z | `0baa3380...` |

The one of pair A's engines is in the December 23 report and has since aged out
of NEAR's. The definitions of pair A's engines, router and sidecar, with
YAML references resolved, are equal in `49391737...`, `41e6a743...` (reviewed on
12-19) and `46d1111c...`. NEAR's signed catalog `prod-2026-12-23.1` lists all
four files.

### Retention, and when this review ends

The pin is the reviewed report plus the states it is expected to age into,
oldest entry first: two entries on 12-25 from 19:37Z, the rest on 12-30 from
05:41Z. `history_test.go` derives every accepted digest from the fixture with a
model of `prune_actions`. Each accepted state holds reviewed actions only. Other
deployed records in the manager can give other states. A report outside the
listed digests is refused; one inside does not establish which records the
manager holds.

A report does not prove that nothing else happened. The manager does not record
every operation that fails, and `prune_actions` drops entries after seven days
unless it keeps them for what is deployed. So more than seven days after our
last read, a reviewed state could hide an entry made since. The policy therefore
admits no worker from 2026-12-31 19:00Z (`reviewedUntil`), 35 minutes before
that, and **the route stops then unless it has been reviewed again**. A request
whose worker was admitted just before may still be sent. While a new entry is in
the report, the report is refused.

The manager's clock is the CVM's, which the host supplies. With a false clock an
entry can be dropped early, also that of a deployment which then succeeds. So
this policy does not prove that a host and an operator who work together hid
nothing. Neither did the single pin before it.

The policy accepts this history only with the reviewed CVM's measured instance
ID. The signed-catalog verifier also requires the manager's measured instance ID
to match.

## Compose files

`46d1111c...` against the `41e6a743...` file reviewed on 12-19:

- The only image change is `nearaidev/vllm-proxy-rs`, now
  `da494a7dc83f9e686d1f0d5b3d4fdf493d58e4a9bc8d7a442c74d3635c273a90`.
- `proxy-glm53` becomes `-a` and `-b`, each on one engine network with one
  backend. The two settings that spread conversations over backends are gone,
  and `REPLICA_STATE_HOST_ID`, when set, names the pair too. The environment is
  otherwise the same. No new external host.
- The registrar waits for a test completion to answer before registering, and
  attempts to unregister on stop and after three consecutive failed health
  checks while registered. It talks only to the host's published ports and the
  existing registration URL.

`41e6a743...` differs from `49391737...`, the file of the last recorded up of
pair A's engines, only in the proxy image and its `VLLM_PROXY_DISABLED_ROUTES`
setting.

`0baa3380...` against `46d1111c...`: the engine image, one environment setting
(`VLLM_LATTICE_E8_MLA_CUDA=1`), `--attention-backend CUSTOM` and
`--kv-cache-dtype lattice_e8_mla3` (NEAR's compressed key-value cache), and
matching log and metrics labels. Nothing else. The cache format may affect
answer quality; it does not affect who can read a request.

## Images

- Proxy `da494a7d...`: provenance verified for
  `nearai/inference-proxy` `build.yml@main`, commit
  `90369069c17ed643dabe7091c280746721551343`. The only change since the 12-19
  image is [PR #426](https://github.com/nearai/inference-proxy/pull/426)
  (optional post-quantum keys for v4). `src/cache_salt.rs` is unchanged, so
  the 12-19 cache-isolation finding carries over.
- Engine `2652c0481ca941da27dc9dea3557a6e671474dd627e78b0a26594b71b84242a2`:
  provenance verified for `nearai/cvm-compose-files`
  `publish-vllm-v0.34.0-glm53-e8-r1.yaml@main`, commit
  `787a0ae00efaf84db4b1b157428ce21e960cbc55`. Its recipe lists the same 54 files
  with the same SHA-256 as the previous image's, plus the `lattice-e8-mla`
  plugin and its test. The source review found no network or file I/O in the
  plugin and only configuration logging.

These are provider builds, not local rebuilds.

## Gateway

Compose `a01a501d51f8f4873c6498fe1bf895d545af7146d4dbff3c4d8ef10b4920b790`.
Against the reviewed `38f2b5bb...` text it adds two settings,
`CLOUD_API_PQ_ENABLED` (default false) and `CLOUD_API_PQ_ORGANIZATIONS`. The
images are the same.

## Two workers

`verifyCatalog` accepts one or two workers instead of exactly one. How a worker
is chosen, in the pinned SDK:

1. The SDK verifies each report NEAR returns: quote, TCB status, NVIDIA
   evidence, ephemeral key, and our deployment policy (model, dedicated compose
   hash, instance ID, reviewed history). A worker that fails any of these is
   dropped. This is how the shared hosts are refused.
2. `verifyCatalog` checks those that are left again, all of them, and then
   NEAR's signed catalog. If one fails here, or there are none or more than
   two, the request is refused.
3. The SDK encrypts to one of them, and the receipt must be signed by the same
   key.

The SDK encrypts only to a key from a report that passed all checks. If one
pair's report fails individual verification, the other pair can still serve the
request.

Each pair has its own ephemeral key, bound into its quote. NEAR's default key
mode returns one key for all five workers, dedicated and shared, and so cannot
say which of them answered. We require `ephemeral` in the request options and
again in `verifyCatalog`.

## Unchanged

The shared `13c4fa81...` and `696db829...` hosts answer for the same model and
are still refused. Encryption, the one-attestation receipt requirement and the
NVIDIA clock allowance are unchanged.

## Checks

Credential-free SDK verifications of the live service on December 24 passed:
the gateway, both dedicated workers, NVIDIA evidence and the signed catalog. The
last one, at 19:35Z with this policy, accepted the two dedicated workers and
refused the three shared ones. After release, make one managed
request and check its receipt.
