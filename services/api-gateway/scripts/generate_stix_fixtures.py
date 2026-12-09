#!/usr/bin/env python3
"""Generate the committed representative D1/mmt-probe STIX contract fixtures.

The network values come from the public Federated OCPP 1.6 dataset (Zenodo
14887131) and from the documented mmt-probe STIX contract. The event traces are
minimal synthetic traces because the large campaign PCAP archives are not
committed to this repository.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path

STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
OUT = Path("fixtures/stix/d1")


def uuid5_as_v4(namespace: uuid.UUID, name: str) -> uuid.UUID:
    value = bytearray(uuid.uuid5(namespace, name).bytes)
    value[6] = (value[6] & 0x0F) | 0x40
    return uuid.UUID(bytes=bytes(value))


def iso_from_us(timestamp_us: int, digits: int) -> str:
    dt = datetime.fromtimestamp(timestamp_us / 1_000_000, tz=UTC)
    if digits == 6:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    millis = dt.microsecond // 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{millis:03d}Z"


def sco_id(object_type: str, value: str) -> str:
    return f"{object_type}--{uuid.uuid5(STIX_NAMESPACE, json.dumps({'value': value}, separators=(',', ':')))}"


def address_objects(addresses: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [
        {"type": object_type, "spec_version": "2.1", "id": sco_id(object_type, value), "value": value}
        for object_type, value in addresses
    ]


def build_bundle(
    *,
    probe: int,
    input_source: str,
    timestamp_us: int,
    rule_id: str,
    verdict: str,
    rule_type: str,
    priority: str,
    description: str,
    events: list[tuple[int, int]],
    addresses: list[tuple[str, str]],
) -> dict:
    seconds, micros = divmod(timestamp_us, 1_000_000)
    event_text = "".join(
        f"{index}:{divmod(event_ts, 1_000_000)[0]}.{divmod(event_ts, 1_000_000)[1]:06d}:{counter};"
        for index, (event_ts, counter) in enumerate(events, start=1)
    )
    alert_name = f"mmt-probe|{probe}|{seconds}.{micros:06d}|{rule_id}|{event_text}"
    alert_namespace = uuid.uuid5(STIX_NAMESPACE, alert_name)
    probe_namespace = uuid.uuid5(STIX_NAMESPACE, f"mmt-probe|{probe}|{input_source}")

    bundle_id = f"bundle--{uuid5_as_v4(alert_namespace, 'bundle')}"
    observed_id = f"observed-data--{uuid5_as_v4(alert_namespace, 'observed-data')}"
    attack_id = f"x-attack-type--{uuid5_as_v4(alert_namespace, 'x-attack-type')}"
    identity_id = f"identity--{uuid5_as_v4(probe_namespace, 'identity')}"
    created_ms = iso_from_us(timestamp_us, 3)
    observed_us = iso_from_us(timestamp_us, 6)
    address_scos = address_objects(addresses)

    return {
        "type": "bundle",
        "id": bundle_id,
        "objects": [
            {
                "type": "identity",
                "spec_version": "2.1",
                "id": identity_id,
                "created": "1970-01-01T00:00:00.000Z",
                "modified": "1970-01-01T00:00:00.000Z",
                "name": f"MMT-Probe {probe}",
                "identity_class": "system",
                "extensions": {
                    "x-probe-id-ext": {
                        "extension_type": "property-extension",
                        "probe-id": probe,
                        "input-source": input_source,
                    }
                },
            },
            {
                "type": "observed-data",
                "spec_version": "2.1",
                "id": observed_id,
                "created": created_ms,
                "modified": created_ms,
                "first_observed": observed_us,
                "last_observed": observed_us,
                "number_observed": 1,
                "object_refs": [obj["id"] for obj in address_scos] + [attack_id],
                "created_by_ref": identity_id,
                "extensions": {
                    "x-observed-data-ext": {
                        "extension_type": "property-extension",
                        "description": description,
                    }
                },
            },
            *address_scos,
            {
                "type": "x-attack-type",
                "id": attack_id,
                "name": description,
                "created": created_ms,
                "modified": created_ms,
                "extensions": {
                    "x-attack-type-ext": {
                        "extension_type": "new-sdo",
                        "priority": priority,
                        "verdict": verdict,
                        "rule_type": rule_type,
                    }
                },
                "external_references": [{"source_name": "mmt-security", "external_id": rule_id}],
            },
        ],
    }


CASES = [
    {
        "filename": "d1-a2-rule20-icmp-redirect.json",
        "probe": 3,
        "input_source": "/data/input/a2.pcap",
        "timestamp_us": 1683636845358700,
        "rule_id": "20",
        "verdict": "detected",
        "rule_type": "attack",
        "priority": "high",
        "description": "4 consecutive ICMP redirect packets. Possibly ICMP redirect flood.",
        "events": [(1683636843615651, 1577)],
        "addresses": [("ipv4-addr", "192.168.21.225"), ("ipv4-addr", "192.168.21.128")],
    },
    {
        "filename": "d1-a2-rule4-arp-conflict.json",
        "probe": 3,
        "input_source": "/data/input/a2.pcap",
        "timestamp_us": 1683637444901316,
        "rule_id": "4",
        "verdict": "detected",
        "rule_type": "attack",
        "priority": "high",
        "description": "IPv4 address conflict detection (RFC5227). Possible arp poisoning.",
        "events": [(1683637442418093, 3141)],
        "addresses": [
            ("ipv4-addr", "192.168.21.70"),
            ("mac-addr", "64:69:4e:f8:c7:e7"),
            ("mac-addr", "7a:8f:d9:4a:4c:4c"),
            ("mac-addr", "9e:0f:77:4e:b5:80"),
        ],
    },
    {
        "filename": "d1-a1-rule5-arp-conflict.json",
        "probe": 3,
        "input_source": "/data/input/a1.pcap",
        "timestamp_us": 1683637450123456,
        "rule_id": "5",
        "verdict": "detected",
        "rule_type": "attack",
        "priority": "high",
        "description": "IPv4 address conflict detection (RFC5227). Possible arp poisoning.",
        "events": [(1683637448123000, 3422)],
        "addresses": [
            ("ipv4-addr", "192.168.21.70"),
            ("mac-addr", "7a:8f:d9:4a:4c:4c"),
            ("mac-addr", "9e:0f:77:4e:b5:80"),
        ],
    },
]


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for case in CASES:
        filename = case.pop("filename")
        bundle = build_bundle(**case)
        (OUT / filename).write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
        print(OUT / filename)


if __name__ == "__main__":
    main()
