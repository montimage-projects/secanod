"""Normalise native MMT report lines.

Supported inputs are the JSON-lines form produced by mmt-probe with
``output.format = JSON`` and the default comma-separated form produced with
``output.format = CSV``: session reports (id 100), event reports (id 1000)
and security alerts (id 10). Enveloped reports are also accepted when the raw
report is carried in ``payload.report``.
"""

from __future__ import annotations

import csv
import json
import re
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from secanod_llm_engine.models import NormalizedEvent
from secanod_llm_engine.timeutil import utc_from_epoch

EVENT_ATTRIBUTE_NAMES = {
    "ip-event": ["arp.ar_hln", "ip.src", "meta.proto_hierarchy"],
}

# Application-protocol ids documented for the MMT plugins used in this
# repository. 993 is the OCPP 1.6-J plugin `ocpp_example`, registered under the
# upper-cased label OCPP_EXAMPLE; see rules/templates/ocpp_heartbeat_flood.xml
# and rules/ocpp-plugin-catalogue.json.
MMT_APPLICATION_PROTOCOL_NAMES = {
    993: "OCPP_EXAMPLE",
}


def _application_protocol_name(protocol_id: Any) -> str | None:
    """Canonical protocol name for a trusted numeric MMT application-protocol id."""
    if isinstance(protocol_id, int) and not isinstance(protocol_id, bool):
        return MMT_APPLICATION_PROTOCOL_NAMES.get(protocol_id)
    return None


def _hierarchy_leaf_protocol_name(hierarchy: Any) -> str | None:
    """Canonical protocol name for the leaf of an MMT proto-hierarchy string.

    MMT writes the hierarchy as dot-separated protocol ids from the stack root
    to the most specific protocol, so the leaf is the application protocol.
    """
    if not isinstance(hierarchy, str):
        return None
    leaf = hierarchy.rsplit(".", 1)[-1]
    if not leaf.isdigit():
        return None
    return _application_protocol_name(int(leaf))


def _event_id(report_type: str, source: str, timestamp: float, index: int, body: str) -> str:
    return str(
        uuid.uuid5(uuid.NAMESPACE_URL, f"mmt:{report_type}:{source}:{timestamp}:{index}:{body}")
    )


def _raw_lines(path: str | Path) -> Iterable[tuple[int, str]]:
    with Path(path).open(encoding="utf-8") as handle:
        for index, line in enumerate(handle):
            line = line.strip()
            if line:
                yield index, line


def _unwrap(value: Any) -> Any:
    if isinstance(value, dict) and "payload" in value:
        payload = value.get("payload")
        if isinstance(payload, dict) and "report" in payload:
            return payload["report"]
        return payload
    return value


_NUMERIC_CSV_SCALAR = re.compile(r"[+-]?(?:\d+\.\d+|\d+)(?:[eE][+-]?\d+)?")


def _parse_csv_field(text: str, position: int) -> tuple[str, int]:
    """Parse one CSV field starting at ``position``, leaving the comma unread."""
    if position >= len(text):
        return "", position
    if text[position] != '"':
        end = text.find(",", position)
        if end == -1:
            return text[position:], len(text)
        return text[position:end], end

    position += 1
    value: list[str] = []
    while position < len(text):
        char = text[position]
        if char != '"':
            value.append(char)
            position += 1
            continue
        if position + 1 < len(text) and text[position + 1] == '"':
            value.append('"')
            position += 2
            continue
        position += 1
        return "".join(value), position
    raise ValueError("unterminated quoted CSV field")


def _split_csv_prefix(text: str, comma_count: int) -> list[str]:
    """Split at the first ``comma_count`` commas, keeping the remainder intact."""
    fields: list[str] = []
    position = 0
    for _ in range(comma_count):
        value, position = _parse_csv_field(text, position)
        fields.append(value)
        if position >= len(text) or text[position] != ",":
            raise ValueError("too few CSV fields")
        position += 1
    fields.append(text[position:])
    return fields


def _coerce_csv_scalar(value: str) -> Any:
    value = value.strip()
    if not _NUMERIC_CSV_SCALAR.fullmatch(value):
        return value
    number = float(value)
    return int(number) if number.is_integer() and "." not in value else number


def decode_mmt_report_line(line: str) -> Any:
    """Decode one native MMT report line in either JSON or CSV output format."""
    try:
        return json.loads(line)
    except json.JSONDecodeError as json_error:
        prefix = line.split(",", 1)[0].strip()
        if prefix not in {"1", "10", "100", "1000"}:
            raise ValueError("not an MMT report array or CSV report line") from json_error
        try:
            if prefix == "10":
                # A security alert's ninth field is a JSON object whose commas
                # are not CSV separators. Split only the eight preceding commas.
                fields = _split_csv_prefix(line, 8)
            else:
                fields = next(csv.reader([line], strict=True))
        except (csv.Error, ValueError) as exc:
            raise ValueError("malformed MMT CSV report line") from exc
        if len(fields) < 4:
            raise ValueError("MMT CSV report line is too short") from json_error
        hierarchy_positions = {"100": {6, 7}, "1000": {8}}.get(prefix, set())
        raw = [
            field.strip() if position in hierarchy_positions else _coerce_csv_scalar(field)
            for position, field in enumerate(fields)
        ]
        if prefix == "10":
            try:
                raw[8] = json.loads(str(raw[8]))
            except (TypeError, json.JSONDecodeError) as exc:
                raise ValueError("MMT security CSV details are not valid JSON") from exc
        return raw


def parse_mmt_jsonl(path: str | Path, uc: str = "UC5") -> list[NormalizedEvent]:
    events: list[NormalizedEvent] = []
    dropped = 0
    for index, line in _raw_lines(path):
        try:
            raw = _unwrap(decode_mmt_report_line(line))
            if isinstance(raw, str):
                raw = decode_mmt_report_line(raw)
            if not isinstance(raw, list) or len(raw) < 4:
                raise ValueError("not an MMT report array")
            event = parse_mmt_report(raw, uc=uc, index=index, raw_line=line)
            if event is not None:
                events.append(event)
        except (TypeError, ValueError, OverflowError, json.JSONDecodeError):
            dropped += 1
    if dropped:
        raise ValueError(f"{dropped} MMT report lines could not be parsed")
    return events


def parse_mmt_report(
    raw: list[Any], uc: str = "UC5", index: int = 0, raw_line: str | None = None
) -> NormalizedEvent | None:
    report_type = int(raw[0])
    source = str(raw[2])
    timestamp = float(raw[3])
    body = raw_line or json.dumps(raw, separators=(",", ":"), sort_keys=True)
    event_id = _event_id(str(report_type), source, timestamp, index, body)

    if report_type == 1:
        return None

    if report_type == 10 and len(raw) >= 9:
        details = raw[8] if isinstance(raw[8], dict) else {}
        attributes: dict[str, Any] = {}
        for event_details in details.values():
            if not isinstance(event_details, dict):
                continue
            for item in event_details.get("attributes", []):
                if isinstance(item, list) and len(item) == 2:
                    attributes[str(item[0])] = item[1]
        entity = str(attributes.get("ip.src") or attributes.get("ip.dst") or "unknown")
        return NormalizedEvent(
            event_id=event_id,
            uc=uc,
            timestamp=utc_from_epoch(timestamp),
            entity_ip=entity,
            signal_type="rule_alert",
            source_type="mmt_security",
            attributes={
                **attributes,
                "rule_id": int(raw[4]),
                "verdict": str(raw[5]),
                "alert_type": str(raw[6]),
                "description": str(raw[7]),
            },
        )

    if report_type == 100 and len(raw) >= 26:
        session_attributes: dict[str, Any] = {
            "report_timestamp": timestamp,
            "src_ip": str(raw[19]),
            "dst_ip": str(raw[20]),
            "server_port": float(raw[24]),
            "client_port": float(raw[25]),
            "packet_count": float(raw[11]),
            "byte_count": float(raw[9]),
            "protocol_hierarchy": str(raw[6]),
        }
        # raw[5] is the session's application-protocol id: in every fixture it
        # matches the leaf of the proto hierarchy (993 in 99.178.354.993).
        protocol = _application_protocol_name(raw[5])
        if protocol is not None:
            session_attributes["protocol"] = protocol
        report_time = utc_from_epoch(timestamp)
        flow_start = float(raw[18] or 0.0)
        flow_start_time = utc_from_epoch(flow_start) if flow_start else None
        coverage_start = (
            flow_start_time if flow_start_time is not None and flow_start <= timestamp else None
        )
        return NormalizedEvent(
            event_id=event_id,
            uc=uc,
            timestamp=report_time,
            entity_ip=str(raw[19]),
            signal_type="network_flow",
            source_type="mmt_session",
            attributes=session_attributes,
            coverage_start=coverage_start,
            coverage_end=report_time,
        )

    if report_type == 1000 and len(raw) >= 6:
        name = str(raw[4])
        names = EVENT_ATTRIBUTE_NAMES.get(name, [])
        attributes = {
            attr: raw[6 + offset] for offset, attr in enumerate(names) if len(raw) > 6 + offset
        }
        attributes["trigger"] = str(raw[5])
        protocol = _hierarchy_leaf_protocol_name(attributes.get("meta.proto_hierarchy"))
        if protocol is not None:
            attributes["protocol"] = protocol
        entity = str(attributes.get("ip.src") or raw[5])
        return NormalizedEvent(
            event_id=event_id,
            uc=uc,
            timestamp=utc_from_epoch(timestamp),
            entity_ip=entity,
            signal_type="network_flow",
            source_type="mmt_event",
            attributes=attributes,
        )
    raise ValueError(f"unsupported MMT report id {report_type}")
