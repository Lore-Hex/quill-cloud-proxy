# NEAR GLM worker review, December 24, 2026 (UTC)

The managed `z-ai/glm-5.3-flash` route has failed verification since
December 23. Four things changed at NEAR; the dedicated host's own compose
hash (`d7871cce...`), boot measurements, TCB status and NVIDIA evidence did not.

1. The pinned action history stopped matching by itself. compose-manager's
   report drops entries older than seven days unless they anchor what is
   deployed ([`prune_actions`](https://github.com/nearai/compose-manager/blob/main/src/main.rs),
   README "Retention"), so the 12-19 pin aged out.
2. NEAR now runs one inference proxy, and so one attested ephemeral key, per
   prefill/decode pair. The dedicated host offers two workers; our check
   required exactly one.
3. NEAR restarted pair B on a new compose file and engine image.
4. NEAR deployed a new Cloud API gateway compose.

## Dedicated worker history

115 actions, digest
`bbe6047e68e18b5d8559db2fd0d16d92583edec8c84c4306d6d303bd94340040`, equal to
the quote-bound `actions_hash`, the same in five reports. The first 108 are
those of the December 23 report less four entries of 12-16 that aged out.
Since 12-18:

- 12-23 05:41Z to 07:01Z: the move to one proxy and registrar per pair
  ([commit b79a9595](https://github.com/nearai/cvm-compose-files/blob/b79a959588d118d9e8b7408b06543f12d8ab5ae5/prod/glm-5.3-flash-vllm-pd2x2.yaml),
  file `46d1111c...`).
- 12-23 18:23Z to 19:43Z: staging for both pairs, then down of pair B's
  registrar and up of pair B (engines, router, proxy, registrar) from `v0.0.756`
  ([commit 5a6e910a](https://github.com/nearai/cvm-compose-files/blob/5a6e910af719473f4d2b3170defe9dd81fa1c6f7/prod/glm-5.3-flash-vllm-pd2x2.yaml),
  file `0baa3380...`). Pair A still runs `46d1111c...`. Staging starts nothing.

Both files are listed in NEAR's signed catalog `prod-2026-12-23.1`.

### Retention

The pin is the reviewed history plus each state it ages into, oldest entry
first: two entries on 12-25 from 19:37Z, the rest on 12-30 from 05:41Z.
`history_test.go` derives every accepted digest from the reviewed fixture with
a model of `prune_actions`. Each accepted state is a subset of reviewed
actions; no new action is accepted. The CVM's clock is host-supplied, so a
host can bring these states forward, but not hide an anchor or add an action.
Any new NEAR deployment on this host needs a new review.

## Compose files

`46d1111c...` against the `41e6a743...` file reviewed on 12-19:

- The only image change is `nearaidev/vllm-proxy-rs`, now
  `da494a7dc83f9e686d1f0d5b3d4fdf493d58e4a9bc8d7a442c74d3635c273a90`.
- `proxy-glm53` becomes `-a` and `-b`, each on one engine network with one
  backend. The environment is otherwise the same. No new external host.
- The registrar waits for a real completion before registering and
  unregisters on stop and on three failures. It talks only to the host's
  published ports and the existing registration URL.

`0baa3380...` against `46d1111c...`: the engine image, one environment
setting (`VLLM_LATTICE_E8_MLA_CUDA=1`), `--attention-backend CUSTOM` and
`--kv-cache-dtype lattice_e8_mla3` (NEAR's compressed key-value cache), and
matching log labels. Nothing else. The cache format may affect answer quality;
it does not affect who can read a request.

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
  `787a0ae00efaf84db4b1b157428ce21e960cbc55`. Its recipe lists the same 54
  files with the same SHA-256 as the previous image's, plus the
  `lattice-e8-mla` plugin and its test. The plugin has no network or file
  access and logs only its configuration.

These are provider builds, not local rebuilds.

## Gateway

Compose `a01a501d51f8f4873c6498fe1bf895d545af7146d4dbff3c4d8ef10b4920b790`.
Against the reviewed `38f2b5bb...` text it adds two settings,
`CLOUD_API_PQ_ENABLED` (default false) and `CLOUD_API_PQ_ORGANIZATIONS`. The
images are the same.

## Two workers

`verifyCatalog` accepts one or two workers instead of exactly one, and every
worker offered must pass every check: model, ephemeral key, TCB status, boot
measurements, dedicated compose hash and reviewed history, and then NEAR's
signed catalog. One bad worker refuses the request. A third is refused.

## Unchanged

The shared `13c4fa81...` and `696db829...` hosts answer for the same model and
are still refused. Encryption, the receipt (exactly one dedicated attestation
per response) and clock handling are unchanged.

## Checks

A credential-free SDK verification of the live service on December 24 passed:
the gateway, both dedicated workers, NVIDIA evidence and the signed catalog,
with the three shared attestations refused. After release, make one managed
request and check its receipt.
