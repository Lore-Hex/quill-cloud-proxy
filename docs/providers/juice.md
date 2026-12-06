# Juice design generation

The upstream model is `juice-1`. `juice-latest` is a moving alias, not a
second model. The [native API](https://tryjuice.ai/platform/docs/generations)
creates a design job. Once completed, a retrieve with `include=artifacts`
returns JSON containing `artifacts.html`, an `artifacts.assets` list of hosted
images, and any generation warnings. Juice also offers the same HTML at
`GET /v1/generations/{id}/html`. Neither response is a ZIP. The asset list
is not a substitute for the billable `usage.images_generated` counter.
Juice does not provide a chat, token-streaming, or standalone image endpoint.

The TrustedRouter retail price is **$29 per million input tokens, $18 per
million output tokens, and $0.48 per generated image**. These are operator-set
customer rates, not published upstream rates. Do not apply another markup.
Reserve at most **$12.50** per single-design job. The retail limit is 100,000
input and output tokens **combined** and 20 generated images. Count input
tokens first; bill output tokens only up to the remaining token allowance.
For a completed job, the charge in microdollars is
`29 * billable_input + 18 * billable_output + 480000 * billable_images`.
Keep actual usage on the receipt; TrustedRouter absorbs overage. No count
may be missing or negative. Charge once and release any unused reservation.

## Release requirements

The client alone does not expose a route. Before enabling it:

- Reserve Credits before submission and use a durable, workspace-scoped
  operation identifier for idempotency, polling and single settlement.
  A client disconnect is not evidence that the provider stopped its job.
  Juice's documented [limits](https://tryjuice.ai/platform/docs/errors-and-limits)
  cap image count, but its create request does not accept a token budget.
  The $12.50 cap is a TrustedRouter customer-billing policy, not an
  upstream cost guarantee.
- Require a completed, matching job and complete usage. Handle uncertain
  create outcomes by calling `Recover` with the stored opaque operation
  reference. It reads at most two metadata rows filtered by that operation's
  client tag and accepts only one matching job. Zero matches are not proof
  that no job exists. Never submit a second job or release its reservation
  based on an inconclusive read.
- Keep HTML untrusted (download or sandbox on a separate origin). Do not
  auto-share designs or expose upstream job IDs as authorization.
- Use the ordinary privacy tier only. Juice [retains jobs and hosted
  images until deletion](https://tryjuice.ai/platform/docs/errors-and-limits).
  Do not promise ZDR or Confidential, or silently delete images that a
  delivered design references.
- Verify a production-funded account, actual served release, isolated job
  access and a pinned, no-fallback production receipt matching all three
  billing dimensions before announcing the route.
