# Nimbleway hosted search (GCP)

Select `{"type":"web_search","engine":"nimbleway"}` for direct Search Lite
or `{"type":"web_search","engine":"webrouter"}` for
[WebRouter Search](https://docs.nimbleway.com/nimble-sdk/web-router/search)
on Chat Completions or Responses. Chat also accepts the engine in `openrouter:web_search.parameters`
or the `web` plugin. Omitting it or specifying `auto` still selects Exa.
TrustedRouter never switches engines or retries. Missing configuration fails closed.
WebRouter itself can select and retry downstream search providers.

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
optional country. Both engines use Lite depth with no full-page extraction.
Direct search uses `/v2/search`; WebRouter uses only `/v2/web-router/search`
on `https://api.nimbleway.com`, never the general route or job endpoints.
Neither follows redirects. In the managed Nimble account, link only dedicated
Parallel, Exa and Context.dev search keys. Never forward provider keys with
the search request. Nimble tries linked keys first and may use its own
providers. Verify `web_search_providers` in request order: a named provider
requires `own_key: true`, while `nimble_selection` means `own_key: false`.
This is evidence after the call, not a way to restrict which provider sees
the query. Do not treat a managed response as proof of a linked-key search.

WebRouter has account-level zero data retention at Nimble. This does not
establish each downstream provider's policy. Hosted-search privacy exclusions
still apply; no ZDR route or confidential compute eligibility is implied.

[Published price](https://www.nimbleway.com/pricing): $1.10 per 1,000 Lite
calls. Reserve 1,161 microdollars per allowed call (1,100 plus 5.5%, rounded
up per call). Settle validated calls only, separately from model charges.
The routed Lite tariff uses the same basis, not measured invoice data.
Usage reports `web_search_engine: webrouter` and `lite_tariff_plus_markup`.
Requalify this tariff
before changing search depth, content options or rate.

Before advertising availability, verify the measured deployment, exercise
bounded forced searches on both API surfaces, and check citations, engine,
call count, settlement and rejection on a restricted route.
