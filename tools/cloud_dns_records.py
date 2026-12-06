"""Read complete Cloud DNS A membership, not a resolver's selected GEO answer.

The CLI consumes `gcloud dns record-sets list --format=json` on stdin. Missing,
empty or unsupported records fail closed so a rollout cannot mistake them for
a completed drain. No cloud calls are made here.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterable
from typing import TypeVar

_Key = TypeVar("_Key")


# The value rule ------------------------------------------------------------
#
# Every reader of a gcloud or aws answer in this directory (and of the file
# a reconcile pass hands the Route 53 copy) reads the values it acts on by
# these four checks, so that a value that says nothing is never taken for an
# absent, empty, healthy or `off` one:
#
#   * identity: a name, an address, a type or a location is text that is
#     not empty and not only whitespace;
#   * members: a list that says what belongs (a record's values, a GEO
#     policy's items, a group's interfaces) is a list, and not an empty one.
#     Where the API leaves out what is not there, a field that is absent is
#     the empty case, never one that is listed empty;
#   * unique: a collection keyed by a name (record sets, GEO locations,
#     instances, regions) lists no name twice, whatever the two entries say;
#   * one_of: a state or an action is one the reader knows.
#
# Each raises ValueError, whose message never carries the value (it can be
# the balancer's address); the caller says which answer it was, and raises
# its own error for what it cannot read. tools/malformed_answers.py
# (value_shapes) makes, from every reader's well-formed answer, every answer
# one such change away from it, and tools/check_balancer_mutations.py takes
# each of these checks out of each reader in turn.


def identity(value: object) -> str:
    """A name, an address, a type or a location: text that is not blank."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("a name or value is empty, blank or not text")
    return value


def members(value: object) -> list:
    """A list that says what belongs: a list, and not an empty one."""
    if not isinstance(value, list) or not value:
        raise ValueError("a list of what belongs is empty or not a list")
    return value


def unique(keys: Iterable[_Key]) -> list[_Key]:
    """The keys of a collection keyed by a name; one listed twice raises."""
    seen: list[_Key] = []
    for key in keys:
        if key in seen:
            raise ValueError("an entry is listed twice")
        seen.append(key)
    return seen


def one_of(value: object, known: Iterable[str]) -> str:
    """A state or an action: one of `known`."""
    if not isinstance(value, str) or value not in set(known):
        raise ValueError("a state or action it does not know")
    return value


def _values(value: object) -> list[str]:
    """A record's or a GEO item's addresses: a list that is not empty, of
    text that is not blank, none listed twice."""
    return unique(identity(item) for item in members(value))


def record_ips(record: dict) -> list[str]:
    """Flatten static or GEO rrdatas; reject shapes we cannot safely interpret.

    A static record's rrdatas, and each GEO item's addresses, are a list
    that is not empty, of addresses that are not blank, none listed twice
    (_values). A GEO policy lists at least one item, each in a location of
    its own: a policy that holds no address is not a record that holds none.
    An address is listed as it is, with no whitespace around it: every
    reader compares the balancer's address with these as they are.

    gcloud prints no field that is null or an empty list (apitools' JSON
    encoder leaves out None and []), so every address field it lists holds
    addresses. Each one listed is read by itself before an item's two forms
    (health-checked endpoints and rrdatas) are taken together: a field that
    says nothing is never read as an item that holds only the other's
    addresses. A record with a routing policy lists no rrdatas of its own:
    its addresses would be read nowhere.
    """
    if "routingPolicy" not in record:
        return _bare(_values(record.get("rrdatas")))
    policy = record["routingPolicy"]
    if not isinstance(policy, dict) or set(policy) - {"geo", "healthCheck", "kind"}:
        raise ValueError("unsupported DNS routing policy")
    if "rrdatas" in record:
        raise ValueError("a record with a routing policy lists rrdatas of its own")
    geo = policy.get("geo")
    if not isinstance(geo, dict) or not isinstance(geo.get("items"), list):
        raise ValueError("invalid GEO items")
    addresses: list[str] = []
    locations: list[str] = []
    for item in members(geo["items"]):
        if not isinstance(item, dict):
            raise ValueError("invalid GEO item")
        locations.append(identity(item.get("location")))
        if "healthCheckedTargets" not in item and "rrdatas" not in item:
            raise ValueError("missing GEO targets")
        values: list[str] = []
        if "healthCheckedTargets" in item:
            targets = item["healthCheckedTargets"]
            if (not isinstance(targets, dict)
                    or set(targets) - {"externalEndpoints", "kind"}
                    or "externalEndpoints" not in targets):
                raise ValueError("invalid GEO external endpoints")
            values += _values(targets["externalEndpoints"])
        if "rrdatas" in item:
            values += _values(item["rrdatas"])
        addresses.extend(unique(values))
    unique(locations)
    return _bare(addresses)


def _bare(addresses: list[str]) -> list[str]:
    if any(address != address.strip() for address in addresses):
        raise ValueError("an address has whitespace around it")
    return addresses


def listed_record(rows: object, name: str, record_type: str) -> dict | None:
    """The record set `name` of `record_type` in a Cloud DNS listing; None if it lists none.

    `rows` is what `gcloud dns record-sets list --format=json` printed,
    parsed. Every tool here reads a record set through this one rule:

      * only a list is a listing, and each of its entries must be a record
        set: an object whose name and type are text that is not blank
        (identity), so that a record set whose name says nothing is never
        taken for another record;
      * the record set asked for must carry its values: rrdatas a non-empty
        list of addresses or strings that are not blank, none listed twice
        (_values); an A record's are read by record_ips, from its rrdatas
        or its routing policy, which holds at least one address;
      * two record sets of that name and type are not one record.

    None only for a well-formed listing that names none: gcloud lists an
    absent record as []. Anything else raises ValueError, whose message
    never carries the answer (it can hold the balancer's address); the
    caller names the record.
    """
    if not isinstance(rows, list):
        raise ValueError("the answer is not a list of record sets")
    found = []
    for row in rows:
        try:
            if not isinstance(row, dict):
                raise ValueError("not an object")
            identity(row.get("name"))
            identity(row.get("type"))
        except ValueError:
            raise ValueError("the answer holds an entry that is not a record set") from None
        if row["name"] == name and row["type"] == record_type:
            found.append(row)
    if len(found) > 1:
        raise ValueError(f"the answer lists it {len(found)} times")
    if not found:
        return None
    record = dict(found[0])
    if record_type == "A" and "routingPolicy" in record:
        # Raises for a policy that holds no address.
        record_ips(record)
    else:
        try:
            _values(record.get("rrdatas"))
        except ValueError:
            raise ValueError("it has no list of values") from None
        if record_type == "A":
            # Raises for an address with whitespace around it.
            record_ips(record)
    return record


def listed_record_ips(rows: object, name: str) -> list[str]:
    try:
        record = listed_record(rows, name, "A")
    except ValueError as exc:
        raise ValueError(f"the A record {name} could not be read: {exc}") from None
    if record is None:
        raise ValueError(f"expected exactly one A record for {name}")
    ips = sorted(set(record_ips(record)))
    if not ips:
        raise ValueError(f"empty A record for {name}; refusing to infer a drain")
    return ips


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name", help="absolute record name, including trailing dot")
    args = parser.parse_args()
    print("\n".join(listed_record_ips(json.load(sys.stdin), args.name)))


if __name__ == "__main__":
    main()
