# Juice design generation

The upstream model is `juice-1`. `juice-latest` is a moving alias, not a
second model. The [native API](https://tryjuice.ai/platform/docs/generations)
creates a design job and returns HTML and hosted images on completion. It
does not provide a chat, token-streaming, or standalone image endpoint.

The TrustedRouter retail price is **$29 per million input tokens, $18 per
million output tokens, and $0.48 per generated image**. These are operator-set
customer rates, not published upstream rates. Do not apply another markup.
For a completed job, the charge in microdollars is
`29 * prompt_tokens + 18 * completion_tokens + 480000 * images_generated`.
No count may be missing or negative. Charge only once per settled job.

## Release requirements

The client alone does not expose a route. Before enabling it:

- Reserve Credits before submission and use a durable, workspace-scoped
  operation identifier for idempotency, polling and single settlement.
  A client disconnect is not evidence that the provider stopped its job.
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
