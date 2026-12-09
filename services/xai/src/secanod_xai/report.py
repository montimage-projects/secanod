from __future__ import annotations

import copy
import hashlib
import json
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

from .config import XAIConfig
from .models import Alert, EvidenceBundle, RootCause
from .validation import validate_contract


def report_id_for_alert(alert_id: str) -> str:
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1 -- non-security deterministic id; usedforsecurity=False
    return f"report--{hashlib.sha1(alert_id.encode('utf-8'), usedforsecurity=False).hexdigest()}"


def event_id_for_report(report_id: str) -> str:
    # nosemgrep: python.lang.security.insecure-hash-algorithms.insecure-hash-algorithm-sha1 -- non-security deterministic id; usedforsecurity=False
    return f"evt-{hashlib.sha1(report_id.encode('utf-8'), usedforsecurity=False).hexdigest()}"


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def build_report(
    alert: Alert,
    evidence: EvidenceBundle,
    root_cause: RootCause,
    elements: dict[str, object],
    mode: str,
    config: XAIConfig,
    model: dict[str, Any],
    fallback_reason: str | None = None,
) -> dict[str, Any]:
    report_id = report_id_for_alert(alert.alert_id)
    payload: dict[str, Any] = {
        "reportId": report_id,
        "alertRef": alert.alert_id,
        "uc": alert.uc,
        "mode": mode,
        "elements": elements,
        "rootCause": root_cause.as_dict(),
        "evidence": [item.as_dict() for item in evidence.items],
        "model": {"name": str(model.get("name", "unknown")), "version": str(model.get("version", "unknown"))},
    }
    if fallback_reason:
        payload["fallbackReason"] = fallback_reason
    envelope = {
        "eventId": event_id_for_report(report_id),
        "eventType": "XaiReportGenerated",
        "eventSource": config.event_source,
        "timestamp": utc_now(),
        "specVersion": "1.0",
        "payload": payload,
    }
    validate_contract(envelope, "xai-report-o3.schema.json")
    return envelope


class ReportSizeError(ValueError):
    pass


def report_size_bytes(report: dict[str, Any]) -> int:
    return len(json.dumps(report, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


def _fits_and_validates(report: dict[str, Any], max_bytes: int) -> bool:
    if report_size_bytes(report) > max_bytes:
        return False
    validate_contract(report, "xai-report-o3.schema.json")
    return True


def _shorten_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[: max(1, limit)]
    return text[: limit - 3] + "..."


def _evidence_dicts(payload: dict[str, Any]) -> list[dict[str, Any]]:
    evidence = payload.get("evidence")
    if not isinstance(evidence, list):
        return []
    return [item for item in evidence if isinstance(item, dict)]


def _summary_attributes(evidence: Any) -> list[dict[str, Any] | None]:
    if not isinstance(evidence, list):
        return []
    attributes: list[dict[str, Any] | None] = []
    for item in evidence:
        if isinstance(item, dict) and item.get("type") == "related-alerts-summary":
            value = item.get("attributes")
            attributes.append(copy.deepcopy(value) if isinstance(value, dict) else None)
    return attributes


def _restore_correlation_context(
    payload: dict[str, Any],
    related_alerts_present: bool,
    related_alerts: Any,
    summary_attributes: list[dict[str, Any] | None],
) -> None:
    elements = payload.get("elements")
    if related_alerts_present and isinstance(elements, dict):
        elements["relatedAlerts"] = copy.deepcopy(related_alerts)

    summary_index = 0
    for item in _evidence_dicts(payload):
        if item.get("type") != "related-alerts-summary":
            continue
        if summary_index < len(summary_attributes):
            attributes = summary_attributes[summary_index]
            if attributes is None:
                item.pop("attributes", None)
            else:
                item["attributes"] = copy.deepcopy(attributes)
        summary_index += 1


def _referenced_evidence_ids(payload: dict[str, Any]) -> set[str]:
    referenced: set[str] = set()
    elements = payload.get("elements")
    if isinstance(elements, dict):
        signals = elements.get("signals")
        if isinstance(signals, list):
            for signal in signals:
                if isinstance(signal, dict) and isinstance(signal.get("evidenceId"), str):
                    referenced.add(signal["evidenceId"])
    root_cause = payload.get("rootCause")
    if isinstance(root_cause, dict) and isinstance(root_cause.get("event"), str):
        referenced.add(root_cause["event"])
    return referenced


def _prune_evidence(payload: dict[str, Any], keep_initial: bool = True) -> None:
    """Keep alert, reference-backed and correlation-summary evidence without dangling references."""
    items = _evidence_dicts(payload)
    if not items:
        return
    available_ids = {item.get("id") for item in items if isinstance(item.get("id"), str)}

    elements = payload.get("elements")
    if isinstance(elements, dict):
        signals = elements.get("signals")
        if isinstance(signals, list):
            elements["signals"] = [
                signal
                for signal in signals
                if isinstance(signal, dict)
                and isinstance(signal.get("evidenceId"), str)
                and signal["evidenceId"] in available_ids
            ]

    root_cause = payload.get("rootCause")
    if isinstance(root_cause, dict) and isinstance(root_cause.get("event"), str):
        if root_cause["event"] not in available_ids:
            root_cause["event"] = None

    referenced = _referenced_evidence_ids(payload)
    kept: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        is_summary = item.get("type") == "related-alerts-summary"
        if item.get("id") not in referenced and not is_summary and not (keep_initial and index == 0):
            continue
        if not is_summary:
            item.pop("attributes", None)
        kept.append(item)
    if not kept:
        fallback = items[0]
        fallback.pop("attributes", None)
        kept.append(fallback)
    payload["evidence"] = kept


def _drop_unreferenced_initial_evidence(payload: dict[str, Any]) -> None:
    items = _evidence_dicts(payload)
    if len(items) <= 1:
        return
    first = items[0]
    if first.get("type") == "related-alerts-summary" or first.get("id") in _referenced_evidence_ids(payload):
        return
    payload["evidence"] = items[1:]


def _truncate_narrative(payload: dict[str, Any], limit: int) -> None:
    elements = payload.get("elements")
    if isinstance(elements, dict):
        for key in ("what", "whyItMatters"):
            value = elements.get(key)
            if isinstance(value, str):
                elements[key] = _shorten_text(value, limit)
        signals = elements.get("signals")
        if isinstance(signals, list):
            for signal in signals:
                if isinstance(signal, dict) and isinstance(signal.get("summary"), str):
                    signal["summary"] = _shorten_text(signal["summary"], limit)
        next_step = elements.get("nextStep")
        if isinstance(next_step, dict):
            for key in ("text", "reasonIfNone"):
                value = next_step.get(key)
                if isinstance(value, str):
                    next_step[key] = _shorten_text(value, limit)

    root_cause = payload.get("rootCause")
    if isinstance(root_cause, dict) and isinstance(root_cause.get("summary"), str):
        root_cause["summary"] = _shorten_text(root_cause["summary"], limit)

    for item in _evidence_dicts(payload):
        if isinstance(item.get("summary"), str):
            item["summary"] = _shorten_text(item["summary"], limit)

    for key in ("fallbackReason", "degradationReason"):
        value = payload.get(key)
        if isinstance(value, str):
            payload[key] = _shorten_text(value, limit)


def degrade_report(report: dict[str, Any], max_bytes: int) -> dict[str, Any]:
    """Return a smaller schema-valid copy of ``report`` for a size-limited bus.

    Correlation totals, their machine-readable attributes and the bounded related
    alert IDs are priority content: degradation never trades them away to fit the
    byte budget. If even the minimal schema-valid report cannot carry them within
    ``max_bytes``, the caller gets a loud ``ReportSizeError`` instead.
    """
    if max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    reduced = copy.deepcopy(report)
    payload = reduced["payload"]
    payload["degraded"] = True
    payload["degradationReason"] = (
        "report exceeded the configured byte budget; evidence and correlation detail reduced"
    )

    elements = payload.get("elements")
    related_alerts_present = isinstance(elements, dict) and "relatedAlerts" in elements
    related_alerts = copy.deepcopy(elements.get("relatedAlerts")) if related_alerts_present else None
    summary_attributes = _summary_attributes(payload.get("evidence"))

    def fits() -> bool:
        _restore_correlation_context(payload, related_alerts_present, related_alerts, summary_attributes)
        return _fits_and_validates(reduced, max_bytes)

    if isinstance(elements, dict):
        signals = elements.get("signals")
        if isinstance(signals, list) and len(signals) > 1:
            available_ids = {
                item.get("id") for item in _evidence_dicts(payload) if isinstance(item.get("id"), str)
            }
            backed_signals = [
                signal
                for signal in signals
                if isinstance(signal, dict)
                and isinstance(signal.get("evidenceId"), str)
                and signal["evidenceId"] in available_ids
            ]
            elements["signals"] = backed_signals[:1]

    _prune_evidence(payload)
    if fits():
        return reduced

    for text_limit in (500, 200, 80):
        _truncate_narrative(payload, text_limit)
        if fits():
            return reduced

    if isinstance(elements, dict):
        for key in ("signals", "nextStep", "whyItMatters", "what"):
            if len(elements) > 3 and key in elements:
                elements.pop(key)
                _prune_evidence(payload)
                if fits():
                    return reduced

    _drop_unreferenced_initial_evidence(payload)
    if fits():
        return reduced

    for text_limit in (40, 10, 1):
        _truncate_narrative(payload, text_limit)
        if fits():
            return reduced

    raise ReportSizeError(f"degraded report is still larger than {max_bytes} bytes")


def _html_template() -> str:
    return resources.files("secanod_xai.templates").joinpath("report.html.j2").read_text(encoding="utf-8")


def render_html(report: dict[str, Any]) -> str:
    env = Environment(
        autoescape=select_autoescape(enabled_extensions=("html", "j2"), default_for_string=True)
    )
    template = env.from_string(_html_template())
    return template.render(report=report, payload=report["payload"])


def write_report_files(report: dict[str, Any], output_dir: str | Path) -> tuple[Path, Path]:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    report_id = report["payload"]["reportId"]
    json_path = out / f"{report_id}.json"
    html_path = out / f"{report_id}.html"
    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    return json_path, html_path
