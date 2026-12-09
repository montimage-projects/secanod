"""Detection envelope parsing and in-memory correlation state."""

from __future__ import annotations

import json
from collections import OrderedDict
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from secanod_api_gateway.config import PRIORITY_ORDER
from secanod_api_gateway.stix import (
    StixContractError,
    address_values,
    attack_object,
    contains_lone_surrogate,
    observed_data_object,
    rule_id_of,
)

DETECTION_EVENT_TYPES = {"AnomalyClassified", "AptCampaignDetected", "IncidentPredicted"}
DETECTION_CACHE_MAX_SIZE = 1024


class DetectionContractError(ValueError):
    """Raised when a message is not a valid LLM Engine detection envelope."""


@dataclass(frozen=True)
class Detection:
    event_id: str
    event_type: str
    detection_id: str
    uc: str
    entity_ips: tuple[str, ...]
    window_start: datetime
    window_end: datetime
    label: str
    confidence: float
    priority: str | None
    related_rule_alerts: frozenset[str]
    timestamp: datetime


def parse_instant(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise DetectionContractError(f"{field} must be a non-empty timestamp string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise DetectionContractError(f"{field} is not a valid RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise DetectionContractError(f"{field} must include a timezone")
    try:
        return parsed.astimezone(UTC)
    except OverflowError as exc:
        # Valid RFC 3339 instants like 0001-01-01T00:00:00+01:00 can fall outside the
        # representable datetime range once shifted to UTC; that is a contract violation,
        # not a reason to crash the consumer.
        raise DetectionContractError(f"{field} is out of the representable UTC range") from exc


def _required_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DetectionContractError(f"{field} must be a non-empty string")
    return value


def _entity_ips(payload: dict[str, Any]) -> tuple[str, ...]:
    values: list[str] = []
    entity = payload.get("entity")
    if entity is not None:
        if not isinstance(entity, dict) or not isinstance(entity.get("ip"), str) or not entity["ip"].strip():
            raise DetectionContractError("payload.entity.ip must be a non-empty string")
        values.append(entity["ip"])
    entities = payload.get("entities")
    if entities is not None:
        if not isinstance(entities, list) or not entities:
            raise DetectionContractError("payload.entities must be a non-empty list")
        for index, item in enumerate(entities):
            if not isinstance(item, dict) or not isinstance(item.get("ip"), str) or not item["ip"].strip():
                raise DetectionContractError(f"payload.entities[{index}].ip must be a non-empty string")
            values.append(item["ip"])
    if not values:
        raise DetectionContractError("detection payload has no entity ip")
    return tuple(dict.fromkeys(values))


def parse_detection(raw: bytes | str) -> Detection:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError, RecursionError) as exc:
        raise DetectionContractError(f"detection is not JSON: {exc}") from exc
    if contains_lone_surrogate(value):
        raise DetectionContractError("detection contains lone Unicode surrogates")
    if not isinstance(value, dict):
        raise DetectionContractError("detection envelope must be a JSON object")

    event_id = _required_text(value.get("eventId"), "eventId")
    event_type = _required_text(value.get("eventType"), "eventType")
    if event_type not in DETECTION_EVENT_TYPES:
        raise DetectionContractError("eventType is not an O5/O6/O7 detection type")
    _required_text(value.get("eventSource"), "eventSource")
    timestamp = parse_instant(value.get("timestamp"), "timestamp")
    if value.get("specVersion") != "1.0":
        raise DetectionContractError('specVersion must be "1.0"')
    payload = value.get("payload")
    if not isinstance(payload, dict):
        raise DetectionContractError("payload must be an object")

    if "detectionId" in payload:
        detection_id = payload["detectionId"]
    elif "campaignId" in payload:
        detection_id = payload["campaignId"]
    else:
        detection_id = payload.get("predictionId")
    detection_id = _required_text(detection_id, "payload detection id")
    uc = _required_text(payload.get("uc"), "payload.uc")
    label = payload["label"] if "label" in payload else payload.get("predictedLabel")
    label = _required_text(label, "payload label")

    confidence = payload.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, int | float) or not 0 <= confidence <= 1:
        raise DetectionContractError("payload.confidence must be a number between 0 and 1")

    priority = payload.get("priority") if "priority" in payload else None
    if "priority" in payload and (not isinstance(priority, str) or priority not in PRIORITY_ORDER):
        raise DetectionContractError("payload.priority is not a secAnoD priority")

    window = payload.get("window")
    if not isinstance(window, dict):
        raise DetectionContractError("payload.window must be an object")
    window_start = parse_instant(window.get("start"), "payload.window.start")
    window_end = parse_instant(window.get("end"), "payload.window.end")
    if window_start > window_end:
        raise DetectionContractError("payload.window.start must not be after payload.window.end")

    related = payload.get("relatedRuleAlerts", [])
    if not isinstance(related, list) or any(not isinstance(item, str) for item in related):
        raise DetectionContractError("payload.relatedRuleAlerts must be a list of strings")

    return Detection(
        event_id=event_id,
        event_type=event_type,
        detection_id=detection_id,
        uc=uc,
        entity_ips=_entity_ips(payload),
        window_start=window_start,
        window_end=window_end,
        label=label,
        confidence=float(confidence),
        priority=priority,
        related_rule_alerts=frozenset(related),
        timestamp=timestamp,
    )


class DetectionCache:
    """Small replay-safe cache of detections available to the rule-alert relay."""

    def __init__(self, uc: str, max_size: int = DETECTION_CACHE_MAX_SIZE):
        self.uc = uc
        self.max_size = max_size
        self._by_event_id: OrderedDict[str, Detection] = OrderedDict()

    def __len__(self) -> int:
        return len(self._by_event_id)

    def add(self, detection: Detection) -> bool:
        if detection.uc != self.uc or detection.event_id in self._by_event_id:
            return False
        self._by_event_id[detection.event_id] = detection
        while len(self._by_event_id) > self.max_size:
            self._by_event_id.popitem(last=False)
        return True

    def matches(self, bundle: dict[str, Any]) -> list[Detection]:
        observed = observed_data_object(bundle) or {}
        start_value = observed.get("first_observed") or observed.get("created")
        end_value = observed.get("last_observed") or start_value
        try:
            alert_start = parse_instant(start_value, "alert start")
            alert_end = parse_instant(end_value, "alert end")
        except DetectionContractError:
            return []
        if alert_end < alert_start:
            return []
        addresses = set(address_values(bundle))
        bundle_id = bundle.get("id")
        try:
            rule_id = rule_id_of(attack_object(bundle) or {})
        except StixContractError:
            rule_id = None
        matches = []
        for detection in self._by_event_id.values():
            if not any(ip in addresses for ip in detection.entity_ips):
                continue
            # The LLM Engine builds half-open windows [start, end): an alert exactly at the
            # end boundary belongs to the next window and must not match.
            if alert_start >= detection.window_end or alert_end < detection.window_start:
                continue
            related = detection.related_rule_alerts
            if related and bundle_id not in related and rule_id not in related:
                continue
            matches.append(detection)
        return sorted(matches, key=lambda detection: (detection.event_id, detection.detection_id))
