# NEAR GLM worker review, December 28, 2026 (UTC)

The managed `z-ai/glm-5.3-flash` route has failed verification since December 28,
05:42Z. The dedicated worker's attested history has new entries. This review
covers that history and moves the end date. Images, compose files, encryption and
the shared hosts are as in the [December 24](near-ai-policy-review-2026-12-24.md)
and [December 25](near-ai-policy-review-2026-12-25.md) reviews.

## Dedicated worker history

117 actions, digest
`a0fa388fa5fa9cf458a755878fdd1cb221f3b2be914da7fd7633b004485a6503`, equal to the
quote-bound `actions_hash`, read at 10:59Z and again at 11:01Z. They are the 115
of the December 24 report, less two entries of 12-18 that aged out as expected,
plus four (`TestReviewsOverlap`, both reports in `testdata`):

| Time (UTC) | Action | Services | File |
| --- | --- | --- | --- |
| 12-25 04:25:45 | stage, reviewed on 12-25 | pair B | `0baa3380...` |
| 12-28 05:42:35 | down | pair A's registrar | none recorded |
| 12-28 05:48:11 | up | pair A: sidecar, both engines, router, proxy | `46d1111c...` |
| 12-28 05:57:50 | up | pair A's registrar | `46d1111c...` |

The three of 12-28 name `v0.0.749`, commit `b79a9595`. File `46d1111c...` at that
commit was reviewed on December 24, with every image it pins. Before
this, the last recorded up of pair A's proxy and registrar, on 12-23, named the
same file, and that of its engines `49391737...`. The December 24 review found the
engines' definitions equal in both files.

The entries record requested operations, not their outcomes.

Unchanged in the same reports: the worker's compose hash (`d7871cce...`),
instance ID, boot measurements and TCB status, and the gateway's compose hash
(`38d1e260...`).

## Retention, and when this review ends

The policy pins this report plus the states it is expected to age into. As before,
`history_test.go` derives them with a model of the manager's `prune_actions`. The
manager keeps the last up that matches its record of what is deployed. That record
is not in the report. The test models two possibilities, that it names the last up
of 12-28 or the last up of 12-23, and derives the states of both. Another record
could give other states, which are refused. Each accepted state holds reviewed
entries only.

`reviewedUntil` moves from 2026-12-31 19:00Z to **2027-01-04 10:15Z**, 44 minutes
before an entry made since 10:59Z could age out. **The route stops then unless it
has been reviewed again.** The limits of this evidence that the December 24 review
states still apply.

## Checks

A credential-free SDK verification of the live service at 11:01Z with this policy
accepted both dedicated workers and the signed catalog, and refused the three
shared workers. After release, make one managed request and check its receipt.
