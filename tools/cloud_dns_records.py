"""Read complete Cloud DNS A membership, not a resolver's selected GEO answer.

The CLI consumes `gcloud dns record-sets list --format=json` on stdin. Missing,
empty or unsupported records fail closed so a rollout cannot mistake them for
a completed drain. No cloud calls are made here.
"""
from __future__ import annotations

import argparse
import json
import sys


def record_ips(record: dict) -> list[str]:
    """Flatten static or GEO rrdatas; reject shapes we cannot safely interpret."""
    if "routingPolicy" not in record:
        values = record.get("rrdatas")
    else:
        policy = record["routingPolicy"]
        if not isinstance(policy, dict) or set(policy) - {"geo", "healthCheck", "kind"}:
            raise ValueError("unsupported DNS routing policy")
        geo = policy.get("geo")
        if not isinstance(geo, dict) or not isinstance(geo.get("items"), list):
            raise ValueError("invalid GEO items")
        values = []
        for item in geo["items"]:
            if not isinstance(item, dict) or not item.get("location"):
                raise ValueError("invalid GEO item")
            targets = item.get("healthCheckedTargets")
            if targets is not None:
                if (not isinstance(targets, dict)
                        or set(targets) - {"externalEndpoints", "kind"}
                        or not isinstance(targets.get("externalEndpoints"), list)):
                    raise ValueError("invalid GEO external endpoints")
                values.extend(targets["externalEndpoints"])
            if "rrdatas" in item:
                if not isinstance(item["rrdatas"], list):
                    raise ValueError("invalid GEO item rrdatas")
                values.extend(item["rrdatas"])
            elif targets is None:
                raise ValueError("missing GEO targets")

    if not isinstance(values, list) or any(not isinstance(ip, str) or not ip for ip in values):
        raise ValueError("invalid A record rrdatas")
    return list(values)


def listed_record(rows: object, name: str, record_type: str) -> dict | None:
    """The record set `name` of `record_type` in a Cloud DNS listing; None if it lists none.

    `rows` is what `gcloud dns record-sets list --format=json` printed,
    parsed. Every tool here reads a record set through this one rule:

      * only a list is a listing, and each of its entries must be a record
        set: an object whose name and type are strings;
      * the record set asked for must carry its values: rrdatas a non-empty
        list of non-empty strings, or, for an A record, a routing policy
        that record_ips reads;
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
        if not (isinstance(row, dict) and isinstance(row.get("name"), str)
                and isinstance(row.get("type"), str)):
            raise ValueError("the answer holds an entry that is not a record set")
        if row["name"] == name and row["type"] == record_type:
            found.append(row)
    if len(found) > 1:
        raise ValueError(f"the answer lists it {len(found)} times")
    if not found:
        return None
    record = dict(found[0])
    if record_type == "A" and "routingPolicy" in record:
        record_ips(record)
    else:
        values = record.get("rrdatas")
        if not (isinstance(values, list) and values
                and all(isinstance(value, str) and value for value in values)):
            raise ValueError("it has no list of values")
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
