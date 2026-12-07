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

Every reader also reads the values it acts on by cloud_dns_records' value
rule. value_shapes makes, from a reader's well-formed answer, every answer
one value away from it that says nothing: each string blank, each list
empty, each keyed collection with a key listed twice (both orders), each
state or action one the reader does not know. Each must fail closed as
the reader fails closed (its error, or a refusal), and never read as
absent, empty, healthy or off. SWEPT names, for every reader the mutation
sweep knows (check_balancer_mutations.READERS), the test that feeds it
these; that sweep refuses a reader missing from it.
"""

from __future__ import annotations

import copy
import itertools
import json
from collections.abc import Iterator, Mapping

SENTINEL = "203.0.113.77"
# A second well-formed address, for an answer that holds two.
OTHER = "198.51.100.9"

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


# A state or an action no reader knows.
UNKNOWN = "NOT_A_KNOWN_VALUE"


def _nodes(value: object, steps: tuple = (), path: str = "") -> Iterator[tuple[tuple, str, object]]:
    """(steps from the top, the path every entry of a list shares, value)
    of every value in an answer, the answer itself first."""
    yield steps, path, value
    if isinstance(value, dict):
        for key, inner in value.items():
            yield from _nodes(inner, (*steps, key), f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            yield from _nodes(inner, (*steps, index), f"{path}[]")


def _where(steps: tuple) -> str:
    shown = ""
    for step in steps:
        shown += f"[{step}]" if isinstance(step, int) else (f".{step}" if shown else str(step))
    return shown or "the answer"


def _replaced(good: object, steps: tuple, new: object) -> object:
    if not steps:
        return copy.deepcopy(new)
    changed = copy.deepcopy(good)
    target = changed
    for step in steps[:-1]:
        target = target[step]  # type: ignore[index]
    target[steps[-1]] = copy.deepcopy(new)  # type: ignore[index]
    return changed


def value_shapes(good: object, *, keys: Mapping[str, tuple[str, ...]] | None = None,
                 enums: Mapping[str, frozenset[str]] | None = None,
                 may_be_empty: frozenset[str] = frozenset(),
                 unread: frozenset[str] = frozenset()) -> tuple[tuple[str, object], ...]:
    """Every answer one value away from `good` that says nothing, by
    cloud_dns_records' value rule. `good` is a well-formed answer (parsed
    JSON) that the reader reads; each answer made from it is a new object:

      * every string as "" and as whitespace;
      * every list as [] (not those at a path in `may_be_empty`, where an
        empty list is itself a well-formed answer: gcloud's listing of
        nothing);
      * every list with one key listed twice, in both orders: for a list
        of objects, one entry given another's key fields (`keys`, by the
        list's path); for a list of one object, a copy of it whose states
        (`enums`) say otherwise; for a list of strings, one listed twice;
      * every state or action (`enums`, by path) as UNKNOWN.

    A path is "" for the answer itself, "a.b" for a key's value, and "[]"
    for every entry of a list. What is at a path in `unread`, a field the
    reader does not read, is left as it is. A list of objects whose path
    `keys` does not name raises, so that no list is left out unnoticed; one
    whose entries nothing keys is named with no fields, ().
    """
    keys, enums = dict(keys or {}), dict(enums or {})
    shapes: list[tuple[str, object]] = []
    for steps, path, value in _nodes(good):
        if any(path == skipped or path.startswith((f"{skipped}.", f"{skipped}[]")) for skipped in unread):
            continue
        where = _where(steps)
        if isinstance(value, str):
            shapes += [(f"{where} empty", _replaced(good, steps, "")),
                       (f"{where} blank", _replaced(good, steps, " \t"))]
            if path in enums:
                shapes.append((f"{where} a value it does not know", _replaced(good, steps, UNKNOWN)))
        if not isinstance(value, list):
            continue
        if path not in may_be_empty:
            shapes.append((f"{where} empty", _replaced(good, steps, [])))
        if value and all(isinstance(entry, str) for entry in value):
            shapes.append((f"{where} with an entry twice", _replaced(good, steps, [*value, value[0]])))
        if not (value and all(isinstance(entry, dict) for entry in value)):
            continue
        if path not in keys:
            raise ValueError(f"value_shapes: no key for the list at {path or 'the top'!r}")
        if not keys[path]:
            # A list whose entries nothing keys (an interface's addresses):
            # an entry twice is not a key listed twice.
            continue
        if len(value) == 1:
            # One entry: a copy of it, its states (if it has any) saying
            # otherwise, after it and before it.
            twin = copy.deepcopy(value[0])
            prefix = f"{path}[]."
            for field, known in enums.items():
                name = field[len(prefix):]
                if field.startswith(prefix) and "." not in name and name in twin:
                    twin[name] = sorted(set(known) - {twin[name]})[0]
            shapes += [(f"{where} with its entry twice, the copy after it", _replaced(good, steps, [value[0], twin])),
                       (f"{where} with its entry twice, the copy before it", _replaced(good, steps, [twin, value[0]]))]
            continue
        # Entries: one given another's key, where it stands, and the two
        # swapped.
        for first, second in itertools.permutations(range(len(value)), 2):
            entries = copy.deepcopy(value)
            for field in keys[path]:
                entries[second][field] = copy.deepcopy(value[first][field])
            swapped = list(entries)
            swapped[first], swapped[second] = swapped[second], swapped[first]
            shapes += [(f"{where}[{second}] given the key of {where}[{first}]", _replaced(good, steps, entries)),
                       (f"{where}[{second}] given the key of {where}[{first}], the two swapped",
                        _replaced(good, steps, swapped))]
    return tuple(shapes)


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
            ("GEO items missing", _dumps([row(routingPolicy={"geo": {}})])),
            ("a GEO item that is not an object", geo(SENTINEL)),
            ("a GEO item without a location", geo({"rrdatas": [SENTINEL]})),
            ("a GEO item whose rrdatas are not a list", geo({"location": "us-east4", "rrdatas": SENTINEL})),
            ("a GEO item whose rrdatas hold a number", geo({"location": "us-east4", "rrdatas": [SENTINEL, 1]})),
            # An object of addresses is not a list of them, though its keys
            # would read as one.
            ("a GEO item whose rrdatas are an object", geo({"location": "us-east4", "rrdatas": {good: True}})),
            ("a GEO item with neither targets nor rrdatas", geo({"location": "us-east4"})),
            ("GEO targets that are not an object", geo({"location": "us-east4", "healthCheckedTargets": SENTINEL})),
            ("GEO targets that are a list", geo({"location": "us-east4",
                                                 "healthCheckedTargets": ["externalEndpoints"]})),
            ("GEO targets of a kind it cannot read", geo({"location": "us-east4", "healthCheckedTargets": {
                "externalEndpoints": [SENTINEL], "internalLoadBalancers": [SENTINEL]}})),
            ("GEO endpoints that are not a list", geo({"location": "us-east4", "healthCheckedTargets": {
                "externalEndpoints": SENTINEL}})),
            ("GEO endpoints that are an object", geo({"location": "us-east4", "healthCheckedTargets": {
                "externalEndpoints": {good: True}}})),
            ("GEO targets without endpoints", geo({"location": "us-east4", "healthCheckedTargets": {}})),
            # The reviewers' repro (round 7): a GEO policy of no item.
            ("a GEO policy of no item", geo()),
            # The reviewers' repros (round 8): an item's address field that
            # says nothing, beside the other form that holds an address.
            # gcloud prints no field that is null or empty, so each is an
            # answer it did not give, never an item without that form.
            ("GEO targets null beside rrdatas", geo({"location": "us-east4", "rrdatas": [good],
                                                     "healthCheckedTargets": None})),
            ("GEO endpoints empty beside rrdatas", geo({"location": "us-east4", "rrdatas": [good],
                                                        "healthCheckedTargets": {"externalEndpoints": []}})),
            ("GEO endpoints null beside rrdatas", geo({"location": "us-east4", "rrdatas": [good],
                                                       "healthCheckedTargets": {"externalEndpoints": None}})),
            ("GEO targets without endpoints beside rrdatas", geo({"location": "us-east4", "rrdatas": [good],
                                                                  "healthCheckedTargets": {"kind": "k"}})),
            ("GEO rrdatas empty beside endpoints", geo({"location": "us-east4", "rrdatas": [],
                                                        "healthCheckedTargets": {"externalEndpoints": [good]}})),
            ("GEO rrdatas null beside endpoints", geo({"location": "us-east4", "rrdatas": None,
                                                       "healthCheckedTargets": {"externalEndpoints": [good]}})),
            ("an address in both forms of one GEO item", geo({"location": "us-east4", "rrdatas": [good],
                                                              "healthCheckedTargets": {"externalEndpoints": [good]}})),
            # An address with whitespace around it (review, round 8):
            # the balancer's address is compared with each as it is listed.
            ("an address with whitespace around it", _dumps([row(rrdatas=[f" {good}"])])),
            ("a GEO address with whitespace around it", geo({"location": "us-east4", "rrdatas": [f"{good}\n"]})),
            ("a GEO endpoint with whitespace around it", geo({"location": "us-east4", "healthCheckedTargets": {
                "externalEndpoints": [f"\t{good}"]}})),
            # A record with a routing policy and rrdatas of its own: the
            # policy's addresses are read and its own would be read nowhere.
            ("a GEO record with rrdatas of its own",
             _dumps([row(rrdatas=[SENTINEL], routingPolicy={"geo": {"items": [
                 {"location": "us-east4", "rrdatas": [good]}]}})])),
        ]
    # The value rule: every listing one value away from a well-formed one.
    record_keys = {"": ("name", "type")}
    shapes += [(f"the value rule: {label}", _dumps(answer)) for label, answer in value_shapes(
        [row(rrdatas=[good])], keys=record_keys, may_be_empty=frozenset({""}))]
    if record_type == "A":
        geo_keys = {**record_keys, "[].routingPolicy.geo.items": ("location",)}
        shapes += [(f"the value rule, GEO: {label}", _dumps(answer)) for label, answer in value_shapes(
            json.loads(cloud_dns_geo(name, good)), keys=geo_keys, may_be_empty=frozenset({""}))]
        # One item of both forms (round 8): each form one value away, the
        # other still holding an address.
        shapes += [(f"the value rule, GEO item of both forms: {label}", _dumps(answer))
                   for label, answer in value_shapes(
                       [row(routingPolicy={"geo": {"items": [{
                           "location": "us-east4", "rrdatas": [good],
                           "healthCheckedTargets": {"externalEndpoints": [OTHER]}}]}})],
                       keys=geo_keys, may_be_empty=frozenset({""}))]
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
        # The reviewers' repros (round 7): entries that are not drains.
        ("an entry that is not region=origin", listing(f'"v2;{SENTINEL}"')),
        ("a version 1 region that is not one", listing(f'"v1;{SENTINEL}"')),
        ("a region that is not one", listing(f'"v2;{SENTINEL}=operator"')),
        ("an origin that is not one", listing(f'"v2;us-east4={SENTINEL}"')),
        ("an origin that is not one, under only", listing(f'"v3;balancer=only;us-east4={SENTINEL}"')),
        # The value rule, inside the payload: the setting and an origin are
        # states, a region is a name, and the drains are keyed by region.
        ("a setting that is empty", listing('"v3;balancer="')),
        ("a setting that is blank", listing('"v3;balancer= "')),
        ("a setting it does not know", listing(f'"v3;balancer={UNKNOWN}"')),
        ("a region that is empty", listing('"v2;=operator"')),
        ("a region that is blank", listing('"v2; =operator"')),
        ("an origin that is empty", listing('"v2;us-east4="')),
        ("an origin that is blank", listing('"v2;us-east4= "')),
        ("an origin it does not know", listing(f'"v2;us-east4={UNKNOWN}"')),
        ("a region drained twice, the operator first", listing('"v2;us-east4=operator;us-east4=rollout:7"')),
        ("a region drained twice, the rollout first", listing('"v2;us-east4=rollout:7;us-east4=operator"')),
        ("a version 1 region drained twice", listing('"v1;us-east4;us-east4"')),
        ("a region drained twice, under mixed", listing('"v3;balancer=mixed;us-east4=operator;us-east4=operator"')),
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
        # The value rule: every listing one value away from a well-formed one.
        *((f"the value rule: {label}", _dumps(answer)) for label, answer in value_shapes(
            {"ResourceRecordSets": [row(ResourceRecords=[{"Value": good}])]},
            keys={"ResourceRecordSets": ("Name", "Type"), "ResourceRecordSets[].ResourceRecords": ("Value",)},
            may_be_empty=frozenset({"ResourceRecordSets"}))),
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


# Every reader the mutation sweep knows (check_balancer_mutations.READERS
# and EMBEDDED_READERS, "file:function"), and the test in its gate that
# feeds it every answer one value away from a good one: ("shapes", test), a
# test in which the reader refuses (raises, or answers as REFUSALS says) an
# answer value_shapes or a listing made with it (cloud_dns_listings,
# route53_listings, drain_payloads) made, in that answer's subtest; or
# ("text", test) for a reader whose answer is only text it hands on (a
# command's output, a token), a test in which it refuses an empty answer
# and a blank one from its runner. Each must also have it read a good one.
# check_balancer_mutations runs each test with its readers watched, and
# refuses to run while a reader is missing here, named here and gone, or
# not run so (check_every_reader_is_swept).
_DNS = "tools/test_reconcile_enclave_dns.py:StrictReaderTests"
_BALANCER = "tools/test_gcp_gateway_balancer.py:StrictReaderTests"
_ALIASES = "tools/test_sync_route53_api_aliases.py:StrictReaderTests"
_RULE_TEST = ("shapes", f"{_DNS}.test_the_shared_rule_and_the_drain_gates_cli_refuse_what_says_nothing")
_RECORD_SET_TEST = ("shapes", f"{_DNS}.test_a_record_set_is_read_by_one_rule_and_an_answer_that_says_nothing_is_never_absent")
_DRAIN_TEST = ("shapes", f"{_DNS}.test_a_drain_record_that_says_nothing_is_not_the_setting_off_without_drains")
_TEMPLATE_TEST = ("shapes", f"{_DNS}.test_a_template_or_an_image_that_says_nothing_is_a_refusal")
_CNAME_TEST = ("shapes", f"{_DNS}.test_a_cname_that_says_nothing_is_neither_replaced_nor_overwritten")
_MARKER_TEST = ("shapes", f"{_DNS}.test_a_membership_marker_that_says_nothing_is_one_no_reader_trusts")
_INSTANCES_TEST = ("shapes", f"{_DNS}.test_an_instance_listing_that_says_nothing_is_not_an_empty_fleet")
_STAYING_TEST = ("shapes", f"{_DNS}.test_an_instance_listing_that_says_nothing_finds_no_instance_gone")
_GUARD_TEST = ("shapes", f"{_BALANCER}.test_the_roll_guard_refuses_whatever_says_nothing")
_SETTING_TEST = ("shapes", f"{_BALANCER}.test_a_setting_that_says_nothing_is_not_off")
_CANONICAL_TEST = ("shapes", f"{_BALANCER}.test_a_canonical_record_that_says_nothing_is_not_one_without_the_balancer")
_TAGS_TEST = ("shapes", f"{_BALANCER}.test_a_tag_listing_that_says_nothing_names_no_capable_image")
_MEMBERSHIP_TEST = ("shapes", "tools/test_gcp_gateway_balancer.py:MembershipTests."
                    "test_a_file_one_value_away_from_a_good_one_is_refused")
_BACKUP_TEST = ("shapes", f"{_ALIASES}.test_a_backup_name_that_says_nothing_is_never_absent")
_SOURCE_TEST = ("shapes", f"{_ALIASES}.test_a_source_that_says_nothing_is_not_copied")
_COMMAND_TEST = ("text", f"{_ALIASES}.test_an_empty_answer_is_a_command_that_failed_and_a_read_tries_it_again")
SWEPT: dict[str, tuple[str, str]] = {
    **{f"tools/cloud_dns_records.py:{name}": _RULE_TEST for name in (
        "identity", "members", "unique", "_values", "record_ips", "listed_record", "listed_record_ips")},
    "tools/cloud_dns_records.py:one_of": ("shapes", f"{_DNS}.test_the_value_rule_refuses_every_value_that_says_nothing"),
    **{f"tools/reconcile-enclave-dns.py:{name}": test for name, test in (
        ("gcloud_json", ("text", f"{_DNS}.test_an_empty_answer_is_a_read_that_failed_and_is_tried_again")),
        ("_access_configs", _INSTANCES_TEST),
        ("_running_instances", _INSTANCES_TEST),
        ("discover_instances", _INSTANCES_TEST),
        ("instances_staying", _STAYING_TEST),
        ("current_dns_record", _RECORD_SET_TEST),
        ("current_dns_ips", _RECORD_SET_TEST),
        ("current_dns_txt", _RECORD_SET_TEST),
        ("parse_drain_record", _DRAIN_TEST),
        ("persistent_drains", _DRAIN_TEST),
        ("_template_names", _TEMPLATE_TEST),
        ("_template_image_digest", _TEMPLATE_TEST),
        ("rollback_template_refusals", _TEMPLATE_TEST),
        ("records_holding_the_balancer", ("shapes", f"{_DNS}.test_with_the_setting_off_a_canonical_record_"
                                                    "that_says_nothing_keeps_drains_following_the_balancer")),
        ("verify_geo_zones", ("shapes", f"{_DNS}.test_a_managed_zone_that_says_nothing_refuses_geo")),
        ("replace_cname_with_ips", _CNAME_TEST),
        ("provision_challenge_delegations", _CNAME_TEST),
        ("provision_confidential_challenge_delegation", _CNAME_TEST),
        ("submit_dns_change", ("shapes", f"{_DNS}.test_a_change_answer_that_says_nothing_is_no_change")),
        ("membership_marker", _MARKER_TEST),
        ("membership_marker_age", _MARKER_TEST),
    )},
    **{f"tools/gcp_gateway_balancer.py:{name}": test for name, test in (
        ("gcloud_json", ("text", f"{_BALANCER}.test_an_empty_answer_is_a_read_that_failed_and_is_tried_again")),
        ("state_drains", _SETTING_TEST),
        ("current_mode", _SETTING_TEST),
        ("listed", _CANONICAL_TEST),
        ("records_holding", _CANONICAL_TEST),
        ("address", _GUARD_TEST),
        ("_ipv4", _GUARD_TEST),
        ("backend_service", _GUARD_TEST),
        ("backends", _GUARD_TEST),
        ("preroll", _GUARD_TEST),
        ("health", ("shapes", f"{_BALANCER}.test_a_health_listing_that_says_nothing_is_not_an_empty_one")),
        ("health_check_requires_readiness",
         ("shapes", f"{_BALANCER}.test_a_health_check_that_says_nothing_cannot_be_the_readiness_answer")),
        ("group_members", ("shapes", f"{_BALANCER}.test_a_group_listing_that_says_nothing_is_not_an_empty_group")),
        ("require_proxies_write_the_line",
         ("shapes", f"{_BALANCER}.test_a_target_proxy_that_says_nothing_does_not_write_the_line")),
        ("_access_token", ("text", _TAGS_TEST[1])),
        ("_capability_tag_digests", _TAGS_TEST),
        ("set_capacity", ("shapes", f"{_BALANCER}.test_a_capacity_that_reads_back_as_nothing_is_not_set")),
        ("_strings", _MEMBERSHIP_TEST),
        ("read_membership", _MEMBERSHIP_TEST),
    )},
    **{f"tools/sync-route53-api-aliases.py:{name}": test for name, test in (
        ("run_json", _COMMAND_TEST),
        ("_read_json_with_retries", _COMMAND_TEST),
        ("listed_source", _SOURCE_TEST),
        ("source_copy", _SOURCE_TEST),
        ("current_drains", ("shapes", f"{_ALIASES}.test_a_drain_record_that_says_nothing_is_not_no_drains")),
        ("_balancer_address",
         ("shapes", f"{_ALIASES}.test_an_address_resource_that_says_nothing_checks_nothing_and_says_so")),
        ("current_alias_record", _BACKUP_TEST),
        ("_record_values", _BACKUP_TEST),
        ("alias_ips", _BACKUP_TEST),
        ("apply_alias", ("shapes", f"{_ALIASES}.test_a_change_answer_that_says_nothing_names_no_change")),
        ("provision_confidential_challenge_delegations",
         ("shapes", f"{_ALIASES}.test_a_certificate_delegation_that_says_nothing_is_not_overwritten")),
    )},
    "tools/deploy-gcp-mig.sh:mig_facts": (
        "shapes", "tools/test_balancer_off_is_today.py:NamedPortAndBalancerGuard."
                  "test_a_group_listing_that_says_nothing_refuses_before_any_change"),
}

# The readers that refuse by their answer, not by raising, and the answer
# that is their refusal (check_balancer_mutations, _REFUSED_BY): every other
# swept reader refuses by raising.
REFUSALS: dict[str, str] = {
    "tools/reconcile-enclave-dns.py:membership_marker": "None",
    "tools/reconcile-enclave-dns.py:membership_marker_age": "None",
    "tools/reconcile-enclave-dns.py:_template_image_digest": "None",
    "tools/reconcile-enclave-dns.py:rollback_template_refusals": "refusals",
    "tools/gcp_gateway_balancer.py:_strings": "False",
    "tools/gcp_gateway_balancer.py:health_check_requires_readiness": "False",
    "tools/gcp_gateway_balancer.py:preroll": "a nonzero status",
}


def leaks(text: str) -> bool:
    """Does `text` say what an answer held?"""
    return SENTINEL in text
