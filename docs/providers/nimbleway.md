# Nimbleway hosted search (GCP)

Select `{"type":"web_search","engine":"nimbleway"}` on Chat Completions or
Responses. Chat also accepts the engine in `openrouter:web_search.parameters`
or the `web` plugin. Omitting it or specifying `auto` still selects Exa.
No cross-engine fallback or search retry. Missing configuration fails closed.

The GCP multi-provider image selects `trustedrouter-nimbleway-api-key` via
`QUILL_NIMBLEWAY_SECRET` (operator source: `NIMBLEWAY_API_KEY`). Grant access
only at that secret to the existing gateway workload. No key in request bodies,
workflow inputs, VM metadata or logs. Other clouds are not activated here.
Azure leaves the selector empty until a sealed bundle carries the key.
The AWS offline builder requires the key or an explicit omission. Never
provision it through the parent. The measured AWS client uses CID 3 port
8144 for TLS to the exact Nimbleway API host.

[Search Lite](https://docs.nimbleway.com/nimble-sdk/web-tools/search) gets
the generated query, optional domain filters (50 per list), result count and
optional country. No full-page extraction. Hosted-search privacy exclusions
apply; neither ZDR nor Confidential is promised. Use only the compiled
`https://api.nimbleway.com/v2/search` endpoint without redirects.

[Published price](https://www.nimbleway.com/pricing): $1.10 per 1,000 Lite
calls. Reserve 1,161 microdollars per allowed call (1,100 plus 5.5%, rounded
up per call). Settle validated calls only, separately from model charges.
The list-price basis is not measured invoice data. Requalify this tariff
before changing search depth, content options or rate.

Before advertising availability, verify the measured deployment, exercise
bounded forced searches on both API surfaces, and check citations, engine,
call count, settlement and rejection on a restricted route.
