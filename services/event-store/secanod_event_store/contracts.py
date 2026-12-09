"""Parsing and lightweight validation of the secAnoD message contracts."""

import json
from datetime import UTC, datetime
from typing import Any

from .models import AlertRecord, ContractError, DetectionRecord, FeedbackRecord, validate_data_class

ENVELOPE_KEYS = {"eventId", "eventType", "eventSource", "timestamp", "specVersion", "payload"}
DETECTION_EVENT_TYPES = {"AnomalyClassified", "AptCampaignDetected", "IncidentPredicted"}
FEEDBACK_EVENT_TYPE = "AlertFeedbackSubmitted"
FEEDBACK_TYPES = {"false_positive", "false_negative"}


def parse_datetime(value: Any, field: str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ContractError(f"{field} is not an ISO timestamp") from exc
    else:
        raise ContractError(f"{field} is missing or not an ISO timestamp")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def format_datetime(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _require_envelope(message: dict[str, Any]) -> None:
    missing = sorted(ENVELOPE_KEYS - set(message))
    if missing:
        raise ContractError(f"envelope missing keys: {', '.join(missing)}")
    if not isinstance(message["payload"], dict):
        raise ContractError("envelope payload must be an object")


def split_envelope_and_bundle(message: Any) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Return (envelope, STIX bundle), accepting the contract form and bare replay bundles."""
    if isinstance(message, list) and len(message) == 1:
        message = message[0]
    if not isinstance(message, dict):
        raise ContractError("message must be a JSON object")

    if message.get("type") == "bundle":
        return None, message

    _require_envelope(message)
    payload = message["payload"]
    bundle = payload if payload.get("type") == "bundle" else payload.get("bundle")
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ContractError("rule-alert payload must be a STIX bundle")
    return message, bundle


def _objects_of_type(bundle: dict[str, Any], object_type: str) -> list[dict[str, Any]]:
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        return []
    return [obj for obj in objects if isinstance(obj, dict) and obj.get("type") == object_type]


def _first(bundle: dict[str, Any], object_type: str) -> dict[str, Any] | None:
    objects = _objects_of_type(bundle, object_type)
    return objects[0] if objects else None


def _attack_fields(bundle: dict[str, Any]) -> tuple[str, str]:
    attack = _first(bundle, "x-attack-type")
    if attack is None:
        raise ContractError("STIX bundle has no x-attack-type object")
    extensions = attack.get("extensions", {})
    if not isinstance(extensions, dict):
        raise ContractError("x-attack-type extensions must be an object")
    attack_type_ext = extensions.get("x-attack-type-ext", {})
    if not isinstance(attack_type_ext, dict):
        raise ContractError("x-attack-type-ext must be an object")
    priority = attack_type_ext.get("priority")
    external_references = attack.get("external_references", [])
    if not isinstance(external_references, list):
        raise ContractError("x-attack-type external_references must be a list")
    rule_id = None
    for ref in external_references:
        if isinstance(ref, dict) and ref.get("source_name") == "mmt-security":
            rule_id = ref.get("external_id")
            break
    if rule_id is None and external_references:
        first = external_references[0]
        if isinstance(first, dict):
            rule_id = first.get("external_id")
    if not isinstance(rule_id, str) or not rule_id:
        raise ContractError("x-attack-type has no mmt-security rule id")
    if not isinstance(priority, str) or not priority:
        raise ContractError("x-attack-type-ext has no priority")
    return rule_id, priority


def _endpoints(bundle: dict[str, Any]) -> tuple[str | None, str | None]:
    addresses = [
        obj.get("value")
        for obj in _objects_of_type(bundle, "ipv4-addr") + _objects_of_type(bundle, "ipv6-addr")
        if isinstance(obj.get("value"), str)
    ]
    src = addresses[0] if addresses else None
    dst = addresses[1] if len(addresses) > 1 else None

    session = _first(bundle, "x-mmt-session")
    if session:
        src = session.get("client") or src
        dst = session.get("server") or dst
    return src, dst


def deterministic_bundle_timestamp(bundle: dict[str, Any]) -> Any:
    """Return the alert timestamp carried by immutable bundle content, if present."""
    observed = _first(bundle, "observed-data") or {}
    attack = _first(bundle, "x-attack-type") or {}
    return observed.get("first_observed") or observed.get("created") or attack.get("created")


def parse_alert_message(
    raw: bytes | str | dict[str, Any] | list[Any], default_uc: str, default_data_class: str
) -> AlertRecord:
    """Parse one `secanod.int.rule-alerts` message into storage columns."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ContractError("message is not valid UTF-8") from exc
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ContractError("message is not valid JSON") from exc

    envelope, bundle = split_envelope_and_bundle(raw)
    stix_id = bundle.get("id")
    if not isinstance(stix_id, str) or not stix_id.startswith("bundle--"):
        raise ContractError("STIX bundle has no bundle-- id")

    rule_id, priority = _attack_fields(bundle)
    src, dst = _endpoints(bundle)
    # Prefer immutable bundle content for alert time. The published envelope
    # contract still permits bundles without such a timestamp, though; storage
    # treats that narrow class specially because transport metadata can change
    # when the same STIX id is republished.
    bundle_timestamp = deterministic_bundle_timestamp(bundle)
    timestamp_value = bundle_timestamp if bundle_timestamp is not None else (envelope or {}).get("timestamp")
    timestamp = parse_datetime(timestamp_value, "alert timestamp")

    payload = envelope["payload"] if envelope else bundle
    uc = payload.get("uc") or bundle.get("x_secanod_uc") or default_uc
    if "dataClass" in payload:
        data_class_value = payload["dataClass"]
    elif "x_secanod_data_class" in bundle:
        data_class_value = bundle["x_secanod_data_class"]
    else:
        data_class_value = default_data_class
    data_class = validate_data_class(data_class_value, "alert dataClass")

    return AlertRecord(
        stixId=stix_id,
        timestamp=timestamp,
        ruleId=str(rule_id),
        priority=priority,
        src=src,
        dst=dst,
        uc=str(uc),
        dataClass=str(data_class),
        bundle=bundle,
    )


def _required_text(payload: dict[str, Any], key: str, context: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ContractError(f"{context} requires a non-empty {key}")
    return value


def _optional_text(payload: dict[str, Any], key: str) -> str | None:
    value = payload.get(key)
    if value is not None and not isinstance(value, str):
        raise ContractError(f"feedback {key} must be a string")
    return value


def parse_feedback_message(raw: bytes | str | dict[str, Any], default_data_class: str) -> FeedbackRecord:
    """Parse the documented `AlertFeedbackSubmitted` envelope for the feedback write API."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ContractError("feedback message is not valid UTF-8") from exc
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ContractError("feedback message is not valid JSON") from exc
    if not isinstance(raw, dict):
        raise ContractError("feedback message must be a JSON object")
    _require_envelope(raw)
    if raw["eventType"] != FEEDBACK_EVENT_TYPE:
        raise ContractError(f"feedback eventType must be {FEEDBACK_EVENT_TYPE}")

    payload = raw["payload"]
    missing = {"feedbackId", "uc", "type"} - set(payload)
    if missing:
        raise ContractError(f"feedback payload missing keys: {', '.join(sorted(missing))}")
    feedback_type = payload["type"]
    if feedback_type not in FEEDBACK_TYPES:
        raise ContractError("feedback type must be false_positive or false_negative")

    feedback_id = _required_text(payload, "feedbackId", "feedback payload")
    uc = _required_text(payload, "uc", "feedback payload")
    alert_id = None
    if feedback_type == "false_positive":
        alert_id = _required_text(payload, "alertId", "false-positive feedback")
        _required_text(payload, "reason", "false-positive feedback")
    else:
        window = payload.get("window")
        if not isinstance(window, dict):
            raise ContractError("false-negative feedback requires a window object")
        start = parse_datetime(window.get("start"), "feedback window start")
        end = parse_datetime(window.get("end"), "feedback window end")
        if end < start:
            raise ContractError("feedback window end must not precede its start")
        if not payload.get("entity"):
            raise ContractError("false-negative feedback requires an entity")
        expected = payload.get("expected")
        if not isinstance(expected, dict) or not (expected.get("ruleId") or expected.get("mitre")):
            raise ContractError("false-negative feedback requires expected ruleId or mitre")
        _required_text(payload, "evidenceRef", "false-negative feedback")

    expected_value = payload.get("expected")
    if expected_value is not None and not isinstance(expected_value, dict):
        raise ContractError("feedback expected must be an object")
    expected = expected_value if isinstance(expected_value, dict) else {}
    rule_id = None
    if feedback_type == "false_negative":
        rule_id = expected.get("ruleId")
        if rule_id is not None and (not isinstance(rule_id, str) or not rule_id.strip()):
            raise ContractError("feedback expected ruleId must be a non-empty string")
    if "mitre" in expected and not isinstance(expected["mitre"], str):
        raise ContractError("feedback expected mitre must be a string")
    timestamp = parse_datetime(raw.get("timestamp"), "feedback timestamp")
    data_class_value = payload["dataClass"] if "dataClass" in payload else default_data_class
    data_class = validate_data_class(data_class_value, "feedback dataClass")
    reason = _optional_text(payload, "reason")
    evidence_ref = _optional_text(payload, "evidenceRef")

    return FeedbackRecord(
        feedbackId=feedback_id,
        timestamp=timestamp,
        type=feedback_type,
        alertId=alert_id,
        ruleId=rule_id,
        uc=uc,
        dataClass=str(data_class),
        reason=reason,
        evidenceRef=evidence_ref,
        payload=dict(payload),
    )


def parse_detection_message(raw: bytes | str | dict[str, Any], default_data_class: str) -> DetectionRecord:
    """Parse one O5/O6/O7 envelope from `secanod.int.detections`."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ContractError("message is not valid UTF-8") from exc
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ContractError("message is not valid JSON") from exc
    if not isinstance(raw, dict):
        raise ContractError("detection message must be a JSON object")
    _require_envelope(raw)
    if raw["eventType"] not in DETECTION_EVENT_TYPES:
        raise ContractError(f"unsupported detection eventType {raw['eventType']!r}")

    payload = raw["payload"]
    missing = {"detectionId", "uc", "entity", "window", "label", "confidence", "priority"} - set(payload)
    if missing:
        raise ContractError(f"detection payload missing keys: {', '.join(sorted(missing))}")

    try:
        confidence = float(payload["confidence"])
    except OverflowError as exc:
        raise ContractError("detection confidence is outside [0, 1]") from exc
    except (TypeError, ValueError) as exc:
        raise ContractError("detection confidence is not numeric") from exc
    if not 0 <= confidence <= 1:
        raise ContractError("detection confidence is outside [0, 1]")

    entity_value = payload["entity"]
    if isinstance(entity_value, dict):
        entity = (
            entity_value.get("ip")
            or entity_value.get("assetId")
            or json.dumps(entity_value, sort_keys=True, separators=(",", ":"))
        )
    else:
        entity = str(entity_value)

    window = payload.get("window") if isinstance(payload.get("window"), dict) else {}
    timestamp = parse_datetime(window.get("end") or raw["timestamp"], "detection window end")
    data_class_value = payload["dataClass"] if "dataClass" in payload else default_data_class
    data_class = validate_data_class(data_class_value, "detection dataClass")

    return DetectionRecord(
        eventId=str(raw["eventId"]),
        detectionId=str(payload["detectionId"]),
        timestamp=timestamp,
        label=str(payload["label"]),
        confidence=confidence,
        entity=str(entity),
        uc=str(payload["uc"]),
        dataClass=str(data_class),
        payload=payload,
    )
