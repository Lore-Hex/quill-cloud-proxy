# NEAR Cloud API gateway review, December 25, 2026 (UTC)

The managed `z-ai/glm-5.3-flash` route failed verification again from 03:14Z on
December 25. NEAR's attested Cloud API gateway reported a new compose hash. This
review covers that gateway only. The
[December 24 review](near-ai-policy-review-2026-12-24.md) still covers the
dedicated worker, and its end date (`reviewedUntil`, 2026-12-31 19:00Z) is
unchanged.

## Gateway

Compose `38d1e260b4dde4952181d87634cda510ea5fffe0e682a1aa5f005373f9f59692`
replaces `a01a501d51f8f4873c6498fe1bf895d545af7146d4dbff3c4d8ef10b4920b790`.

The only difference is that the setting `CLOUD_API_PQ_ORGANIZATIONS` is gone: its
line in the `cloud-api` environment
(`CLOUD_API_PQ_ORGANIZATIONS=${CLOUD_API_PQ_ORGANIZATIONS:-}`) and its name in
`allowed_envs`. Putting both back into the new `app_compose` text gives exactly
the SHA-256 `a01a501d...`. So the images, including
`nearaidev/cloud-api@sha256:1742389d...` reviewed on December 19, are the same.

In that image's source
([`PqAccess`](https://github.com/nearai/cloud-api/blob/9b16f5ffc8/crates/config/src/types.rs)),
the setting lists the organizations that may make post-quantum requests. An empty
list permits none. Without the setting, all may, if `CLOUD_API_PQ_ENABLED` is
true. The compose file's default for that is false; the value NEAR uses is not in
the measured text. Our requests use v4 with an Ed25519 key, and this change does
not touch how they are encrypted or verified.

## Dedicated worker

Unchanged in the reports read at 03:39Z to 03:43Z: compose hash `d7871cce...`, the
reviewed instance ID, and the 115 actions of the December 24 fixture.

## Checks

A credential-free SDK verification of the live service at 03:43Z with this policy
passed: the new gateway, both dedicated workers, NVIDIA evidence and the signed
catalog. The three shared workers were refused. After release, make one managed
request and check its receipt.

## Later on December 25: a repeated stage

After the release above, the route still refused every request. The gateway hash
was right. The dedicated worker's history had a 116th entry, made at 04:25:45Z:
a `compose_stage` of pair B from `v0.0.756`, file `0baa3380...`. It equals the last
reviewed entry (12-23 19:43Z) in everything but its time.

A stage starts nothing. In the reviewed compose-manager
([`compose_up`](https://github.com/nearai/compose-manager/blob/77abaec8bd6822462714855e1a39c33bf0ff542d/src/main.rs)
with `materialize_only`) it writes the compose file to the work directory, runs
`docker compose pull --ignore-buildable` and `build` for the chosen services, and
stops before `up`. An up fetches the file again.

A stage of an unreviewed file could still run that file's build steps. The three
versions of `prod/glm-5.3-flash-vllm-pd2x2.yaml` that NEAR has staged here have
been reviewed (`41e6a743...` on 12-19, `46d1111c...` and `0baa3380...` on 12-24).
None has a `build`, `include` or `extends` section, and each names all of its
images by digest, without a variable. So a stage of one of them starts nothing,
changes no deployed state, and pulls only those images, whatever its services or
its environment. It does replace the working copy of the file, which a later
`compose_down` or `compose_logs` reads; a down is an entry of its own and refused.

The policy now leaves such stages out of the history before comparing it. It
matches the action, the path and the full SHA-256 of the file. Four of the ten
stages reviewed on 12-24 were repeats, so pinning each one would close the route
again and again. Every other new entry is refused as before: an up, a down, a
restart, a stage of any other file. The end date is unchanged, and so is its
reason: any such entry made after our last full read of the history shows in the
report for seven days. What the December 24 review says about the manager's clock
and about operations it does not record still applies.

A credential-free SDK verification of the live service at 08:56Z with this policy
accepted both dedicated workers, each with the 116 actions, and the signed
catalog, and refused the three shared workers. The policy before it refused all
five. After release, make one managed request and check its receipt.
