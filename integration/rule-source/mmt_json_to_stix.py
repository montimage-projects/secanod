"""Convert mmt-probe JSON security reports to the documented STIX alert shape."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

STIX_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
PRIORITY_BY_RULE_TYPE = {"attack": "high", "evasion": "medium", "security": "medium", "test": "low"}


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
    key = json.dumps({"value": value}, separators=(",", ":"))
    return f"{object_type}--{uuid.uuid5(STIX_NAMESPACE, key)}"


def address_object(value: str) -> dict[str, str]:
    object_type = "ipv6-addr" if ":" in value else "ipv4-addr"
    return {"type": object_type, "spec_version": "2.1", "id": sco_id(object_type, value), "value": value}


def _event_sort_key(name: str) -> tuple[int, str]:
    try:
        return int(name.rsplit("_", 1)[1]), name
    except (IndexError, ValueError):
        return 0, name


def _trace_and_attributes(details: Any) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    trace: list[dict[str, Any]] = []
    merged: dict[str, Any] = {}
    if not isinstance(details, dict):
        return trace, merged
    for event_name in sorted(details, key=_event_sort_key):
        event = details[event_name]
        if not isinstance(event, dict):
            continue
        raw_attributes = event.get("attributes") if isinstance(event.get("attributes"), list) else []
        attributes = [item for item in raw_attributes if isinstance(item, list) and len(item) >= 2]
        for key, value in attributes:
            merged.setdefault(str(key), value)
        try:
            timestamp = float(event.get("timestamp", 0))
        except (TypeError, ValueError):
            timestamp = 0.0
        trace.append(
            {
                "timestamp": timestamp,
                "description": str(event.get("description") or event_name),
                "attributes": attributes,
                "counter": event.get("counter"),
            }
        )
    return trace, merged


def security_report_to_stix(row: list[Any]) -> dict[str, Any]:
    """Map one mmt-probe report-id-10 row to the contract used by the components."""

    if len(row) < 9 or row[0] != 10:
        raise ValueError("not an mmt-probe security report row")
    probe = int(row[1])
    input_source = str(row[2])
    timestamp = float(row[3])
    timestamp_us = int(round(timestamp * 1_000_000))
    rule_id = str(row[4])
    verdict = str(row[5])
    rule_type = str(row[6]).lower()
    description = str(row[7])
    priority = PRIORITY_BY_RULE_TYPE.get(rule_type, "medium")
    trace, attributes = _trace_and_attributes(row[8])

    endpoint_values: list[str] = []
    for key in ("ip.src", "ip.dst", "arp.ar_sip", "arp.ar_tip"):
        value = attributes.get(key)
        if isinstance(value, str) and value and value not in endpoint_values:
            endpoint_values.append(value)
    address_scos = [address_object(value) for value in endpoint_values]

    event_text = "".join(
        f"{index}:{int(float(event['timestamp']))}.{int((float(event['timestamp']) % 1) * 1_000_000):06d}:{event.get('counter') or 0};"
        for index, event in enumerate(trace, start=1)
    )
    alert_name = f"mmt-probe|{probe}|{timestamp_us / 1_000_000:.6f}|{rule_id}|{event_text}"
    alert_namespace = uuid.uuid5(STIX_NAMESPACE, alert_name)
    probe_namespace = uuid.uuid5(STIX_NAMESPACE, f"mmt-probe|{probe}|{input_source}")
    bundle_id = f"bundle--{uuid5_as_v4(alert_namespace, 'bundle')}"
    observed_id = f"observed-data--{uuid5_as_v4(alert_namespace, 'observed-data')}"
    attack_id = f"x-attack-type--{uuid5_as_v4(alert_namespace, 'x-attack-type')}"
    identity_id = f"identity--{uuid5_as_v4(probe_namespace, 'identity')}"
    created_ms = iso_from_us(timestamp_us, 3)
    observed_us = iso_from_us(timestamp_us, 6)
    observed_extension: dict[str, Any] = {
        "extension_type": "property-extension",
        "description": description,
    }
    if trace:
        observed_extension["event_trace"] = trace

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
                "extensions": {"x-observed-data-ext": observed_extension},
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


def security_reports(directory: str | Path) -> list[list[Any]]:
    """Read mmt-probe JSON-lines report files and return report-id-10 rows."""

    rows: list[list[Any]] = []
    root = Path(directory)
    for path in sorted(item for item in root.glob("*") if item.is_file()):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        for line in lines:
            text = line.strip()
            if not text.startswith("["):
                continue
            try:
                row = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(row, list) and len(row) >= 9 and row[0] == 10:
                rows.append(row)
    return rows
