# NEAR GLM worker review, January 2, 2027 (UTC)

This renews the review of the dedicated worker behind the managed
`z-ai/glm-5.3-flash` route, which would have ended on 2027-01-04 10:15Z. The
live service still passes the policy of the last review. Images, compose files,
encryption and the shared hosts are as in the
[December 24](near-ai-policy-review-2026-12-24.md) and
[December 25](near-ai-policy-review-2026-12-25.md) reviews, and the gateway as in
the [December 30](near-ai-policy-review-2026-12-30.md) review.

## Dedicated worker history

99 actions, digest
`f7f2168523766b4d0ced8fbeb0e472283958ddc8f8b020b6a381ad507b59a5d4`, equal to the
reported `actions_hash`, read three times from 16:13Z. They are the 117 of the
[December 28](near-ai-policy-review-2026-12-28.md) report, less the 19 entries of
12-23 and 12-25 that aged out, plus one (`TestReviewsOverlap`, both reports in
`testdata`):

| Time (UTC) | Action | Services | File |
| --- | --- | --- | --- |
| 01-01 04:24:12 | stage | `dcgm-glm53`, `node-exporter-glm53`, `otelcol-contrib` | `0baa3380...` |

It names `v0.0.756`, commit `5a6e910a`. The public
[file at that commit](https://github.com/nearai/cvm-compose-files/blob/5a6e910af719473f4d2b3170defe9dd81fa1c6f7/prod/glm-5.3-flash-vllm-pd2x2.yaml)
was downloaded again and has the recorded SHA-256. It was reviewed on December 24,
and it pins the image of each of these three services by digest. The policy already
lets a repeated stage of this file through: the file has no build section, so a
stage of it pulls those images and starts nothing, as the
[December 25 review](near-ai-policy-review-2026-12-25.md) explains.

The last recorded ups of pair B are among the entries that aged out, so this report
alone no longer shows them. The two reports are less than seven days apart, so an
entry recorded between them should be in the second one, if the manager's clock is
right. It records no up or down of pair B in that time.

The entries record requested operations, not their outcomes.

Unchanged: the worker's compose hash (`d7871cce...`), instance ID, boot measurements
and TCB status, and the gateway's compose hash (`e3c3fa00...`).

## Retention, and when this review ends

The policy pins this report plus the states it is expected to age into, derived by
`history_test.go` as before. Leaving reviewed stages out, they hold 98, 97 and 96
actions, all three already listed by the last review. The states before them are
removed from the list. Of the two possibilities that review modelled for the pair
file, only the up of 12-28 remains: the up of 12-23 has aged out.

`reviewedUntil` moves from 2027-01-04 10:15Z to **2027-01-09 15:30Z**, 44 minutes
before an entry made since 16:14Z could age out. **The route stops then unless it
has been reviewed again.** The limits of this evidence that the December 24 review
states still apply.

## Checks

A credential-free SDK verification of the live service at 16:14Z, with the policy
before this change, accepted the gateway, both dedicated workers and the signed
catalog, and refused the three shared workers. At 16:15Z the same verification
with this policy gave the same result. After release, make one managed request and
check its receipt.
