from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import Alert, AlertKind, Indicator, TraceEvent
from .validation import validate_contract


def parse_timestamp(value: str | float | int | None) -> float | None:
    if value is None or isinstance(value, int | float):
        return None if value is None else float(value)
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    return datetime.fromisoformat(text).timestamp()


def _attributes(items: Iterable[Any]) -> dict[str, Any]:
    attributes: dict[str, Any] = {}
    for item in items:
        if isinstance(item, list | tuple) and len(item) >= 2:
            attributes[str(item[0])] = item[1]
    return attributes


def _trace(items: Iterable[dict[str, Any]]) -> tuple[TraceEvent, ...]:
    trace: list[TraceEvent] = []
    for item in items:
        trace.append(
            TraceEvent(
                timestamp=parse_timestamp(item.get("timestamp")),
                description=str(item.get("description", "rule trace event")),
                attributes=_attributes(item.get("attributes", [])),
            )
        )
    return tuple(trace)


def _object_by_type(bundle: dict[str, Any], object_type: str) -> dict[str, Any] | None:
    return next((obj for obj in bundle.get("objects", []) if obj.get("type") == object_type), None)


def _objects_by_type(bundle: dict[str, Any], prefix: str) -> list[dict[str, Any]]:
    return [obj for obj in bundle.get("objects", []) if obj.get("type") == prefix]


def _first_attr(trace: tuple[TraceEvent, ...], *names: str) -> str | None:
    wanted = set(names)
    for event in trace:
        for key, value in event.attributes.items():
            if key in wanted and value not in (None, ""):
                return str(value)
    return None


def parse_stix_rule_alert(bundle: dict[str, Any], default_uc: str) -> Alert:
    validate_contract(bundle, "stix-rule-alert.schema.json")
    attack = _object_by_type(bundle, "x-attack-type")
    observed = _object_by_type(bundle, "observed-data")
    if attack is None or observed is None:
        raise ValueError("STIX rule alert misses x-attack-type or observed-data")

    attack_ext = attack.get("extensions", {}).get("x-attack-type-ext", {})
    observed_ext = observed.get("extensions", {}).get("x-observed-data-ext", {})
    references = attack.get("external_references", [])
    rule_id = str(references[0].get("external_id")) if references else None
    trace = _trace(observed_ext.get("event_trace", []))

    ip_objects = _objects_by_type(bundle, "ipv4-addr") + _objects_by_type(bundle, "ipv6-addr")
    ip_values = [str(obj.get("value")) for obj in ip_objects if obj.get("value")]
    source_ip = _first_attr(trace, "ip.src", "arp.ar_sip") or (ip_values[0] if ip_values else None)
    destination_ip = _first_attr(trace, "ip.dst", "arp.ar_tip") or (
        ip_values[1] if len(ip_values) > 1 else None
    )

    return Alert(
        alert_id=str(bundle["id"]),
        kind=AlertKind.RULE_ALERT,
        timestamp=parse_timestamp(observed.get("first_observed")),
        uc=default_uc,
        priority=str(attack_ext.get("priority", "medium")),
        source_ip=source_ip,
        destination_ip=destination_ip,
        rule_id=rule_id,
        rule_description=str(observed_ext.get("description") or attack.get("name") or ""),
        verdict=attack_ext.get("verdict"),
        rule_type=attack_ext.get("rule_type"),
        trace=trace,
        raw=bundle,
    )


def parse_detection(message: dict[str, Any]) -> Alert:
    validate_contract(message, "detection-o5-o7.schema.json")
    payload = message["payload"]
    entity = payload.get("entity", {})
    indicators = tuple(
        Indicator(
            signal=str(item.get("signal")),
            score=item.get("score"),
            details={key: value for key, value in item.items() if key not in {"signal", "score"}},
        )
        for item in payload.get("indicators", [])
    )
    return Alert(
        alert_id=str(payload["detectionId"]),
        kind=AlertKind.DETECTION,
        timestamp=parse_timestamp(message.get("timestamp") or payload.get("window", {}).get("end")),
        uc=str(payload["uc"]),
        priority=str(payload["priority"]),
        source_ip=entity.get("ip"),
        asset_id=entity.get("assetId"),
        label=str(payload["label"]),
        mitre=tuple(str(item) for item in payload.get("mitre", [])),
        confidence=payload.get("confidence"),
        indicators=indicators,
        related_alert_ids=tuple(str(item) for item in payload.get("relatedRuleAlerts", [])),
        model=dict(payload.get("model", {})),
        event_source=str(message.get("eventSource")),
        raw=message,
    )


def parse_message(message: dict[str, Any], default_uc: str = "UC5") -> Alert:
    if message.get("type") == "bundle":
        return parse_stix_rule_alert(message, default_uc)
    if message.get("eventType") in {"AnomalyClassified", "AptCampaignDetected", "IncidentPredicted"}:
        return parse_detection(message)
    raise ValueError(
        "unsupported input message: expected a STIX rule-alert bundle or an O5-O7 detection envelope"
    )


def load_message_file(path: str | Path, default_uc: str = "UC5") -> list[Alert]:
    file_path = Path(path)
    data = json.loads(file_path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return [parse_message(item, default_uc) for item in data]
    if isinstance(data, dict) and isinstance(data.get("messages"), list):
        return [parse_message(item, default_uc) for item in data["messages"]]
    if isinstance(data, dict):
        return [parse_message(data, default_uc)]
    raise ValueError(f"unsupported JSON input in {file_path}")


def load_inputs(paths: Iterable[str | Path], default_uc: str = "UC5") -> list[Alert]:
    alerts: list[Alert] = []
    for raw_path in paths:
        path = Path(raw_path)
        files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
        for file_path in files:
            if file_path.name in {"README.json", "ground-truth.json"}:
                continue
            alerts.extend(load_message_file(file_path, default_uc))
    return alerts
