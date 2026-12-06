"""Answers that say nothing, for the strict-reader tests of every tool here.

Each tool reads gcloud's and the aws CLI's answers by one rule (for Cloud
DNS record sets, cloud_dns_records.listed_record): an empty answer is a read
that failed, the top level must be of the expected type, every entry must be
of the expected shape, a record's values must be a list of strings, and a
record listed twice is not one record. Only a well-formed empty listing is
an absent record. These are the answers each reader is fed through its real
command runner (test_reconcile_enclave_dns.py, test_gcp_gateway_balancer.py
and test_sync_route53_api_aliases.py, StrictReaderTests); each must make it
raise its tool's error for what cannot be read, and never say what the
answer held. SENTINEL stands for an address an answer can carry (the
balancer's, say): it is in every answer that can carry one, and must never
be in what a reader raises or prints.
"""

from __future__ import annotations

import json

SENTINEL = "203.0.113.77"

# Answers that are not JSON of any shape. An empty one is retried, as one
# that is not JSON is.
NOTHING = (
    ("an empty answer", ""),
    ("an answer of whitespace", "  \n"),
    ("an answer that is not JSON", f"not json {SENTINEL}"),
)

# Answers where a JSON object (a describe) is expected.
NOT_AN_OBJECT = NOTHING + (
    ("null", "null"),
    ("a list where an object is expected", "[]"),
    ("[{}] where an object is expected", "[{}]"),
    ("[1] where an object is expected", "[1]"),
    ("a number", "5"),
    ("a string", json.dumps(SENTINEL)),
)


def _dumps(value: object) -> str:
    return json.dumps(value)


def cloud_dns_listings(name: str, record_type: str, good: str) -> tuple[tuple[str, str], ...]:
    """Answers to `gcloud dns record-sets list --name NAME --type TYPE
    --format=json` that say nothing about NAME. `good` is a value a
    well-formed record of TYPE holds."""

    def row(**fields: object) -> dict[str, object]:
        return {"name": name, "type": record_type, **fields}

    shapes: list[tuple[str, str]] = [
        *NOTHING,
        ("null", "null"),
        ("an object where a list is expected", "{}"),
        ("a record set where a list is expected", _dumps(row(rrdatas=[SENTINEL]))),
        ("a number", "5"),
        ("a string", _dumps(SENTINEL)),
        ("[null]", "[null]"),
        ("[1]", "[1]"),
        ("[{}]", "[{}]"),
        ("a list of strings", _dumps([SENTINEL])),
        ("a row missing its type", _dumps([{"name": name, "rrdatas": [SENTINEL]}])),
        ("a row missing its name", _dumps([{"type": record_type, "rrdatas": [SENTINEL]}])),
        ("a row whose name is not text", _dumps([{"name": 5, "type": record_type, "rrdatas": [SENTINEL]}])),
        ("a row whose type is not text", _dumps([{"name": name, "type": None, "rrdatas": [SENTINEL]}])),
        ("rrdatas missing", _dumps([row()])),
        ('rrdatas ""', _dumps([row(rrdatas="")])),
        ("rrdatas null", _dumps([row(rrdatas=None)])),
        ("rrdatas 5", _dumps([row(rrdatas=5)])),
        ("rrdatas [1]", _dumps([row(rrdatas=[1])])),
        ("rrdatas []", _dumps([row(rrdatas=[])])),
        ('rrdatas [""]', _dumps([row(rrdatas=[""])])),
        ("rrdatas a string", _dumps([row(rrdatas=SENTINEL)])),
        ("rrdatas with a number among them", _dumps([row(rrdatas=[SENTINEL, 1])])),
        ("the record listed twice", _dumps([row(rrdatas=[SENTINEL]), row(rrdatas=[SENTINEL])])),
        ("the record listed twice, the same", _dumps([row(rrdatas=[good]), row(rrdatas=[good])])),
        ("a good record beside an entry that is not one", _dumps([row(rrdatas=[good]), 1])),
        ("a good record beside a row missing its type",
         _dumps([row(rrdatas=[good]), {"name": name, "rrdatas": [SENTINEL]}])),
    ]
    if record_type == "A":
        def geo(*items: object) -> str:
            return _dumps([row(routingPolicy={"geo": {"items": list(items)}})])

        shapes += [
            ("a routing policy that is not an object", _dumps([row(routingPolicy=SENTINEL)])),
            ("a routing policy that is a list", _dumps([row(routingPolicy=["geo"])])),
            ("a routing policy it cannot read", _dumps([row(routingPolicy={"wrr": {"items": [SENTINEL]}})])),
            ("a GEO policy that is not an object", _dumps([row(routingPolicy={"geo": SENTINEL})])),
            ("GEO items that are not a list", _dumps([row(routingPolicy={"geo": {"items": SENTINEL}})])),
            ("GEO items null", _dumps([row(routingPolicy={"geo": {"items": None}})])),
            ("GEO items a number", _dumps([row(routingPolicy={"geo": {"items": 5}})])),
            ("a GEO item that is not an object", geo(SENTINEL)),
            ("a GEO item without a location", geo({"rrdatas": [SENTINEL]})),
            ("a GEO item whose rrdatas are not a list", geo({"location": "us-east4", "rrdatas": SENTINEL})),
            ("a GEO item whose rrdatas hold a number", geo({"location": "us-east4", "rrdatas": [SENTINEL, 1]})),
            ("a GEO item with neither targets nor rrdatas", geo({"location": "us-east4"})),
            ("GEO targets that are not an object", geo({"location": "us-east4", "healthCheckedTargets": SENTINEL})),
            ("GEO targets that are a list", geo({"location": "us-east4",
                                                 "healthCheckedTargets": ["externalEndpoints"]})),
            ("GEO targets of a kind it cannot read", geo({"location": "us-east4", "healthCheckedTargets": {
                "externalEndpoints": [SENTINEL], "internalLoadBalancers": [SENTINEL]}})),
            ("GEO endpoints that are not a list", geo({"location": "us-east4", "healthCheckedTargets": {
                "externalEndpoints": SENTINEL}})),
        ]
    return tuple(shapes)


def cloud_dns_geo(name: str, good: str) -> str:
    """A well-formed GEO A record of NAME holding `good`, by rrdatas and by
    a health-checked endpoint."""
    return _dumps([{"name": name, "type": "A", "routingPolicy": {"geo": {"items": [
        {"location": "us-east4", "rrdatas": [good]},
        {"location": "europe-west4", "healthCheckedTargets": {"externalEndpoints": [good]}}]}}}])


def drain_payloads(name: str) -> tuple[tuple[str, str], ...]:
    """Well-formed listings of the drain record NAME whose values are not a
    drain record: an error that does not say what it held, never "off"."""

    def listing(*values: str) -> str:
        return _dumps([{"name": name, "type": "TXT", "rrdatas": list(values)}])

    return (
        ("a value that is not a drain record", listing(f'"{SENTINEL}"')),
        ("a setting that is not one", listing(f'"v3;balancer={SENTINEL}"')),
        ("two values", listing('"v2"', f'"v2;{SENTINEL}"')),
    )


def cloud_dns_absent(name: str, record_type: str, good: str) -> tuple[tuple[str, str], ...]:
    """Well-formed listings that name no NAME of TYPE: the only absent record."""
    return (
        ("an empty listing", "[]\n"),
        ("a listing of another name only", _dumps([{"name": "other." + name, "type": record_type,
                                                     "rrdatas": [good]}])),
    )


def route53_listings(name: str, record_type: str, good: str) -> tuple[tuple[str, str], ...]:
    """Answers to `aws route53 list-resource-record-sets --start-record-name
    NAME --start-record-type TYPE --max-items 1` that say nothing about NAME."""

    def row(**fields: object) -> dict[str, object]:
        return {"Name": name, "Type": record_type, "TTL": 60, **fields}

    def listing(*rows: object) -> str:
        return _dumps({"ResourceRecordSets": list(rows)})

    return (
        *NOTHING,
        ("null", "null"),
        ("a list where an object is expected", "[]"),
        ("[1] where an object is expected", "[1]"),
        ("a number", "5"),
        ("a string", _dumps(SENTINEL)),
        ("an object without ResourceRecordSets", "{}"),
        ("ResourceRecordSets null", _dumps({"ResourceRecordSets": None})),
        ("ResourceRecordSets 5", _dumps({"ResourceRecordSets": 5})),
        ("ResourceRecordSets a string", _dumps({"ResourceRecordSets": SENTINEL})),
        ("ResourceRecordSets an object", _dumps({"ResourceRecordSets": row(ResourceRecords=[{"Value": SENTINEL}])})),
        ("ResourceRecordSets [null]", listing(None)),
        ("ResourceRecordSets [1]", listing(1)),
        ("ResourceRecordSets [{}]", listing({})),
        ("a row missing its Type", listing({"Name": name, "ResourceRecords": [{"Value": SENTINEL}]})),
        ("a row missing its Name", listing({"Type": record_type, "ResourceRecords": [{"Value": SENTINEL}]})),
        ("a row whose Name is not text", listing({"Name": 5, "Type": record_type,
                                                   "ResourceRecords": [{"Value": SENTINEL}]})),
        ("two rows where one was asked for", listing(row(ResourceRecords=[{"Value": SENTINEL}]),
                                                      row(ResourceRecords=[{"Value": SENTINEL}]))),
        ("ResourceRecords missing", listing(row())),
        ("an alias record", listing(row(AliasTarget={"DNSName": SENTINEL}))),
        ('ResourceRecords ""', listing(row(ResourceRecords=""))),
        ("ResourceRecords null", listing(row(ResourceRecords=None))),
        ("ResourceRecords 5", listing(row(ResourceRecords=5))),
        ("ResourceRecords a string", listing(row(ResourceRecords=SENTINEL))),
        ("ResourceRecords []", listing(row(ResourceRecords=[]))),
        ("ResourceRecords [1]", listing(row(ResourceRecords=[1]))),
        ("ResourceRecords [{}]", listing(row(ResourceRecords=[{}]))),
        ('ResourceRecords [{"Value": 5}]', listing(row(ResourceRecords=[{"Value": 5}]))),
        ('ResourceRecords [{"Value": ""}]', listing(row(ResourceRecords=[{"Value": ""}]))),
        ("a good value beside one that is not text",
         listing(row(ResourceRecords=[{"Value": good}, {"Value": [SENTINEL]}]))),
    )


def route53_absent(name: str, record_type: str, good: str) -> tuple[tuple[str, str], ...]:
    """Well-formed listings that hold no NAME of TYPE: the only absent record.
    The listing starts at NAME and TYPE, so it can hold the next record set
    of the zone, of any kind."""
    return (
        ("an empty listing", _dumps({"ResourceRecordSets": []})),
        ("the next record set of the zone", _dumps({"ResourceRecordSets": [
            {"Name": "zz." + name, "Type": record_type, "TTL": 60, "ResourceRecords": [{"Value": good}]}]})),
        ("the next record set, an alias", _dumps({"ResourceRecordSets": [
            {"Name": name, "Type": "AAAA", "AliasTarget": {"DNSName": "elsewhere.example."}}]})),
    )


def leaks(text: str) -> bool:
    """Does `text` say what an answer held?"""
    return SENTINEL in text
