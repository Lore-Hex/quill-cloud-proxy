# Nimble hosted search (GCP)

Select `{"type":"web_search","engine":"nimble"}` for direct Nimble Search Lite
or `{"type":"web_search","engine":"webrouter"}` for
[WebRouter Search](https://docs.nimbleway.com/nimble-sdk/web-router/search)
on Chat Completions or Responses. Chat also accepts the engine in `openrouter:web_search.parameters`
or the `web` plugin. The legacy `nimbleway` selector still works and retains
its usage label. Omitting the engine or specifying `auto` still selects Exa.
TrustedRouter never switches engines or retries. Missing configuration fails closed.
WebRouter itself can select and retry downstream search providers.

The GCP multi-provider image selects `trustedrouter-nimbleway-api-key` via
`QUILL_NIMBLEWAY_SECRET` (operator source: `NIMBLEWAY_API_KEY`). Grant access
only at that secret to the existing gateway workload. No key in request bodies,
workflow inputs, VM metadata or logs. Other clouds are not activated here.
Azure leaves the selector empty until a sealed bundle carries the key.
The AWS offline builder requires the key or an explicit omission. Never
provision it through the parent. The measured AWS client uses CID 3 port
8144 for TLS to the exact Nimble API host.

[Search Lite](https://docs.nimbleway.com/nimble-sdk/web-tools/search) gets
the generated query, optional domain filters (50 per list), result count and
optional country. Both engines use Lite depth with no full-page extraction.
Direct search uses `/v2/search`; WebRouter uses only `/v2/web-router/search`
on `https://api.nimbleway.com`, never the general route or job endpoints.
Neither follows redirects. Keep all third-party search keys unlinked in this
Nimble account. Never forward provider keys with a search. WebRouter accepts
only receipts with `own_key: false` and `provider: nimble_selection`. This
checks a completed search, not the account configuration before dispatch.
If the receipt changes, stop using WebRouter and check the account with Nimble.

The WebRouter agreement covers zero data retention across the managed chain,
including retries. ZDR requests must explicitly select `webrouter`; no other
engine is eligible. Both model calls retain the ZDR filter. Verified, Trusted,
EU and Green routes remain blocked. This does not grant direct Nimble Search
Lite or other standalone engines ZDR eligibility.

Managed WebRouter is free. No search reservation, fee or markup applies.
Model calls are billed as usual. Verify `web_search_engine: webrouter`,
`web_search_pricing_basis: free`, `web_search_cost_microdollars: 0` and one
`nimble_selection` entry in `web_search_providers` per search.
Direct Search Lite still uses its [published price](https://www.nimbleway.com/pricing)
of $1.10 per 1,000 calls: reserve 1,161 microdollars per allowed call
(1,100 plus 5.5%, rounded up) and settle validated calls only.

Before advertising availability, verify the measured deployment, exercise
bounded forced searches on both API surfaces, and check citations, engine,
call count, settlement, ZDR success and rejection on a restricted route.
