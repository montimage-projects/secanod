"""Helpers for the mmt-probe STIX 2.1 alert contract."""

from __future__ import annotations

import copy
import json
import re
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from secanod_api_gateway.config import PRIORITY_ORDER, GatewayConfig

if TYPE_CHECKING:
    from secanod_api_gateway.detections import Detection, DetectionCache


class StixContractError(ValueError):
    """Raised when a message is not an mmt-probe STIX alert bundle."""


LONE_SURROGATE_RE = re.compile("[\ud800-\udfff]")


def contains_lone_surrogate(value: Any) -> bool:
    """True when any string in a parsed JSON tree carries a lone UTF-16 surrogate.

    Python's JSON parser accepts ``\\uXXXX`` escapes for unpaired surrogates, but such
    strings cannot be encoded back to UTF-8, so they must be rejected at the input
    boundary instead of crashing merge serialization with UnicodeEncodeError. Keys are
    scanned too: they serialize exactly like string values.
    """

    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if LONE_SURROGATE_RE.search(item):
                return True
        elif isinstance(item, dict):
            stack.extend(item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
    return False


def canonical_json_bytes(bundle: dict[str, Any]) -> bytes:
    try:
        return json.dumps(bundle, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    except (UnicodeEncodeError, ValueError) as exc:
        # A serialization failure here is a contract problem with the one message, not a
        # transport error: surface it as StixContractError so the relay drops the message
        # instead of escaping the per-message path and reconnect-looping.
        raise StixContractError(f"bundle cannot be serialized to UTF-8 JSON: {exc}") from exc


MAX_BUNDLE_NESTING_DEPTH = 100


def json_nesting_depth(value: Any) -> int:
    """Container nesting depth of a parsed JSON tree, measured iteratively.

    json.loads still parses nesting around depth 500 where copy.deepcopy already raises
    RecursionError with the default recursion limit, so depth must be measured (and
    rejected) without recursion before the merge path ever copies the bundle.
    """

    deepest = 0
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            if depth > deepest:
                deepest = depth
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            if depth > deepest:
                deepest = depth
            stack.extend((child, depth + 1) for child in item)
    return deepest


def _deepcopy_bundle(bundle: dict[str, Any]) -> dict[str, Any]:
    if json_nesting_depth(bundle) > MAX_BUNDLE_NESTING_DEPTH:
        raise StixContractError("bundle is nested too deeply to copy")
    try:
        return copy.deepcopy(bundle)
    except RecursionError as exc:
        # A failed copy is a contract error for the one message, never a RecursionError
        # escaping into the relay.
        raise StixContractError("bundle is nested too deeply to copy") from exc


def load_bundle(raw: bytes | str) -> dict[str, Any]:
    try:
        value = json.loads(raw)
    except (TypeError, ValueError, RecursionError) as exc:
        raise StixContractError(f"message is not JSON: {exc}") from exc
    if contains_lone_surrogate(value):
        raise StixContractError("message contains lone Unicode surrogates")
    if not isinstance(value, dict) or value.get("type") != "bundle" or not isinstance(value.get("id"), str):
        raise StixContractError("message is not a STIX bundle with an id")
    objects = value.get("objects")
    if not isinstance(objects, list):
        raise StixContractError("STIX bundle has no objects list")
    attack = attack_object(value)
    if attack is None:
        raise StixContractError("STIX bundle has no x-attack-type object")
    rule_id_of(attack)
    return value


def objects_of(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    return [obj for obj in bundle.get("objects", []) if isinstance(obj, dict)]


def attack_object(bundle: dict[str, Any]) -> dict[str, Any] | None:
    return next((obj for obj in objects_of(bundle) if obj.get("type") == "x-attack-type"), None)


def identity_object(bundle: dict[str, Any]) -> dict[str, Any] | None:
    return next((obj for obj in objects_of(bundle) if obj.get("type") == "identity"), None)


def observed_data_object(bundle: dict[str, Any]) -> dict[str, Any] | None:
    return next((obj for obj in objects_of(bundle) if obj.get("type") == "observed-data"), None)


def rule_id_of(attack: dict[str, Any]) -> str:
    refs = attack.get("external_references")
    if refs is None:
        refs = []
    elif not isinstance(refs, list):
        raise StixContractError("x-attack-type external_references is not a list")
    for ref in refs:
        if (
            isinstance(ref, dict)
            and ref.get("source_name") == "mmt-security"
            and ref.get("external_id") is not None
        ):
            return str(ref["external_id"])
    raise StixContractError("x-attack-type has no mmt-security external_id")


def attack_extension(bundle: dict[str, Any]) -> dict[str, Any]:
    attack = attack_object(bundle)
    if attack is None:
        raise StixContractError("STIX bundle has no x-attack-type object")
    extensions = attack.get("extensions", {})
    if not isinstance(extensions, dict):
        raise StixContractError("x-attack-type extensions is not an object")
    ext = extensions.get("x-attack-type-ext") or {}
    return ext if isinstance(ext, dict) else {}


def priority_of(bundle: dict[str, Any]) -> str:
    priority = attack_extension(bundle).get("priority")
    return priority.lower() if isinstance(priority, str) else ""


def alert_timestamp(bundle: dict[str, Any]) -> str:
    observed = observed_data_object(bundle) or {}
    value = observed.get("first_observed") or observed.get("created") or ""
    return value if isinstance(value, str) else ""


def address_values(bundle: dict[str, Any]) -> list[str]:
    observed = observed_data_object(bundle) or {}
    refs = observed.get("object_refs")
    if refs is None:
        refs = []
    # STIX requires object_refs to be a list of identifiers and object ids to be strings;
    # anything else is a malformed shape that must surface as a contract error, not a TypeError.
    if not isinstance(refs, list) or any(not isinstance(ref, str) for ref in refs):
        raise StixContractError("observed-data object_refs is not a list of strings")
    by_id = {}
    for obj in objects_of(bundle):
        obj_id = obj.get("id")
        if not isinstance(obj_id, str):
            raise StixContractError("bundle object id is not a string")
        by_id[obj_id] = obj
    values = []
    for ref in refs:
        obj = by_id.get(ref) or {}
        if obj.get("type") in ("ipv4-addr", "ipv6-addr") and isinstance(obj.get("value"), str):
            values.append(obj["value"])
    return values


def probe_id(bundle: dict[str, Any]) -> int | str:
    identity = identity_object(bundle) or {}
    ext = (identity.get("extensions") or {}).get("x-probe-id-ext") or {}
    if isinstance(ext, dict):
        return ext.get("probe-id", "")
    return ""


def _format_stix_instant(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _ceil_to_stix_millisecond(value: datetime) -> datetime:
    """Return the first STIX-representable millisecond instant not before ``value``."""
    if value.microsecond % 1000 == 0:
        return value
    floor = value.replace(microsecond=(value.microsecond // 1000) * 1000)
    return floor + timedelta(milliseconds=1)


def _parse_stix_instant(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    try:
        return parsed.astimezone(UTC)
    except OverflowError:
        # Instants near the datetime limits can shift out of range when normalized to UTC;
        # treat them as unparseable so a poisoned created/modified cannot crash the relay.
        return None


def merge_detections_into_bundle(bundle: dict[str, Any], detections: list[Detection]) -> dict[str, Any]:
    """Return a STIX bundle whose attack object carries the matching detection context."""

    ordered = sorted(detections, key=lambda detection: (detection.event_id, detection.detection_id))
    changed = _deepcopy_bundle(bundle)
    attack = attack_object(changed)
    if attack is None:
        raise StixContractError("STIX bundle has no x-attack-type object")
    extensions = attack.setdefault("extensions", {})
    ext = extensions.setdefault("x-attack-type-ext", {})
    if not isinstance(ext, dict):
        raise StixContractError("x-attack-type-ext is not an object")

    entries = []
    for detection in ordered:
        entry: dict[str, Any] = {
            "detection_id": detection.detection_id,
            "event_id": detection.event_id,
            "event_type": detection.event_type,
            "label": detection.label,
            "confidence": detection.confidence,
        }
        if detection.priority is not None:
            entry["priority"] = detection.priority
        entries.append(entry)
    ext["detections"] = entries
    # Merging changes the object, so its stable id must be paired with a strictly newer
    # modified instant. Compare at full datetime precision first: a detection only a few
    # microseconds after the existing version is still newer. STIX timestamps are precise
    # to the millisecond, so emit the first representable millisecond not before that exact
    # instant instead of truncating back onto the old version.
    instants = [detection.timestamp for detection in ordered]
    for field in ("created", "modified"):
        existing = _parse_stix_instant(attack.get(field))
        if existing is not None:
            instants.append(existing)
            if field == "modified":
                try:
                    instants.append(existing + timedelta(microseconds=1))
                except OverflowError as exc:
                    raise StixContractError("x-attack-type modified cannot be advanced") from exc
    try:
        merged_modified = _ceil_to_stix_millisecond(max(instants))
    except OverflowError as exc:
        raise StixContractError("x-attack-type modified cannot be advanced") from exc
    attack["modified"] = _format_stix_instant(merged_modified)
    return changed


def apply_gateway_rules(
    raw: bytes, config: GatewayConfig, detection_cache: DetectionCache | None = None
) -> bytes | None:
    """Apply POC filters and priority overrides to one input message.

    The unmodified fast path returns the input bytes exactly. ``None`` means dropped.
    """

    bundle = load_bundle(raw)
    attack = attack_object(bundle)
    if attack is None:
        return None
    try:
        rule_id = rule_id_of(attack)
    except StixContractError:
        return None

    filters = config.filters
    if filters.include_rules and rule_id not in filters.include_rules:
        return None
    if rule_id in filters.exclude_rules:
        return None
    priority = priority_of(bundle)
    if priority not in PRIORITY_ORDER:
        return None
    if PRIORITY_ORDER[priority] < PRIORITY_ORDER[filters.min_priority]:
        return None

    detection_matches = []
    if config.detections_enabled and detection_cache is not None:
        detection_matches = detection_cache.matches(bundle)

    override = config.priority_overrides.get(rule_id)
    priority_changed = override is not None and override != priority
    if not priority_changed and not detection_matches:
        return raw

    changed = _deepcopy_bundle(bundle)
    changed_attack = attack_object(changed)
    if changed_attack is None:
        return None
    extensions = changed_attack.setdefault("extensions", {})
    ext = extensions.setdefault("x-attack-type-ext", {})
    if not isinstance(ext, dict):
        return None
    if priority_changed:
        ext["priority"] = override
    if detection_matches:
        changed = merge_detections_into_bundle(changed, detection_matches)
    return canonical_json_bytes(changed)
