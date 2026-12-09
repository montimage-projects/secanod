"""POC detection pipeline: normalised events -> windows -> T1 -> gate -> T2 -> O5."""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from secanod_llm_engine.config import DEFAULT_STREAMING_ALLOWED_LATENESS_WINDOWS, EngineConfig
from secanod_llm_engine.detection.correlation import correlated
from secanod_llm_engine.detection.llm import LLMError, ReasoningClient
from secanod_llm_engine.features import finite_float
from secanod_llm_engine.labels import canonicalize_label
from secanod_llm_engine.models import EventWindow, NormalizedEvent, T1Indicator
from secanod_llm_engine.scope import ScopePolicy
from secanod_llm_engine.timeutil import format_z
from secanod_llm_engine.windowing import windows_for_events

LOGGER = logging.getLogger(__name__)

DETECTOR_VERSION = "anomaly-correlation-v1"


class WindowDetector(Protocol):
    def inspect_window(self, window: EventWindow) -> list[T1Indicator]: ...


@dataclass
class PipelineResult:
    detections: list[dict[str, Any]] = field(default_factory=list)
    detection_count: int = 0
    window_count: int = 0
    t1_positive_windows: int = 0
    gated_windows: int = 0
    llm_latencies_ms: list[float] = field(default_factory=list)
    windows: list[EventWindow] = field(default_factory=list)
    t1_union_window_keys: set[str] = field(default_factory=set)
    gated_window_keys: set[str] = field(default_factory=set)
    evaluated_fingerprints: set[str] = field(default_factory=set)
    emitted_window_keys: set[str] = field(default_factory=set)
    failed_windows: list[dict[str, str]] = field(default_factory=list)
    """Windows skipped because the T2 reasoning call failed (#35).

    Entries record ``{"window": <window key>, "error": <message>}``. The run
    result is marked incomplete by CLI callers so a partial offline evaluation
    is explicit instead of silently dropping the already-assessed windows.
    """

    out_of_taxonomy_labels: list[dict[str, str]] = field(default_factory=list)
    """Raw labels that mapped to no documented or configured threat class (#34).

    Entries record ``{"window": ..., "label": <raw label>}`` so free-text or
    out-of-taxonomy output is flagged for review instead of being silently
    dropped by scope filtering.
    """

    @property
    def complete(self) -> bool:
        return not self.failed_windows


def serialize_window(window: EventWindow, indicators: list[dict[str, Any]]) -> dict[str, Any]:
    """Serialise a window as the JSON-summary form chosen for the POC.

    Ground-truth labels and raw payloads are deliberately excluded.
    """
    feature_summary: dict[str, float] = {}
    signal_counts: dict[str, int] = {}
    for event in window.events:
        signal_counts[event.signal_type] = signal_counts.get(event.signal_type, 0) + 1
        for key, value in event.attributes.items():
            converted = finite_float(value)
            if converted is None:
                continue
            total = feature_summary.get(key, 0.0) + converted
            if finite_float(total) is not None:
                feature_summary[key] = total
    return {
        "uc": window.uc,
        "entity": {"ip": window.entity_ip},
        "window": {"start": format_z(window.start), "end": format_z(window.end)},
        "signal_counts": signal_counts,
        "feature_summary": feature_summary,
        "indicators": indicators,
    }


def window_fingerprint(window: EventWindow) -> str:
    canonical = json.dumps(
        {
            "window": window.key,
            "events": sorted(event.event_id for event in window.events),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


def _detection_id(window: EventWindow) -> str:
    canonical = json.dumps(
        {
            "detector": DETECTOR_VERSION,
            "uc": window.uc,
            "entity": window.entity_ip,
            "start": format_z(window.start),
            "end": format_z(window.end),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return "det-" + hashlib.sha256(canonical.encode()).hexdigest()


def build_detection(
    window: EventWindow,
    indicators: list[dict[str, Any]],
    assessment: Any,
    model_name: str,
    model_version: str,
    config: EngineConfig,
    label: str | None = None,
) -> dict[str, Any]:
    """Build one O5 detection.

    ``label`` overrides ``assessment.label`` with the canonical taxonomy form
    mapped from it (#34), so semantically equivalent wording cannot leak into
    detections or break downstream scope projections.
    """
    detection_id = _detection_id(window)
    rule_alerts = sorted(
        str(event.attributes.get("rule_id"))
        for event in window.events
        if event.signal_type == "rule_alert"
    )
    return {
        "eventId": str(uuid.uuid5(uuid.NAMESPACE_URL, f"secanod:{detection_id}")),
        "eventType": "AnomalyClassified",
        "eventSource": config.event_source,
        "timestamp": format_z(window.end),
        "specVersion": "1.0",
        "payload": {
            "detectionId": detection_id,
            "uc": window.uc,
            "entity": {"ip": window.entity_ip, "assetId": None},
            "window": {"start": format_z(window.start), "end": format_z(window.end)},
            "label": assessment.label if label is None else label,
            "mitre": assessment.mitre,
            "confidence": assessment.confidence,
            "priority": "high",
            "indicators": [
                {"signal": item["signal"], "score": item["score"]} for item in indicators
            ],
            "relatedRuleAlerts": rule_alerts,
            "model": {"name": model_name, "version": model_version, "profile": "central"},
        },
    }


def process_windows(
    windows: list[EventWindow],
    config: EngineConfig,
    detector: WindowDetector,
    reasoning: ReasoningClient,
    skip_fingerprints: set[str] | None = None,
    on_detection: Callable[[dict[str, Any]], None] | None = None,
    fail_fast: bool = False,
) -> PipelineResult:
    """Inspect windows and emit O5 detections for the gated ones.

    A single failing T2 reasoning call is isolated per window (#35): the
    error is recorded on ``result.failed_windows`` and processing continues,
    so prior successful assessments are never discarded. ``fail_fast=True``
    restores the abort-on-first-error behaviour for callers that want it.
    """
    scope = ScopePolicy(config)
    result = PipelineResult(windows=windows, window_count=len(windows))
    seen: set[str] = set()
    skipped = skip_fingerprints or set()
    for window in windows:
        fingerprint = window_fingerprint(window)
        if fingerprint in skipped:
            continue
        result.evaluated_fingerprints.add(fingerprint)
        raw_indicators = detector.inspect_window(window)
        selected = correlated(raw_indicators, config.min_independent_indicators)
        if raw_indicators:
            result.t1_positive_windows += 1
            result.t1_union_window_keys.add(window.key)
        if not selected:
            continue
        result.gated_windows += 1
        result.gated_window_keys.add(window.key)
        indicator_dicts = [item.model_dump() for item in selected]
        serialized = serialize_window(window, indicator_dicts)
        try:
            assessment, latency_ms = reasoning.assess(serialized)
        except LLMError as exc:
            # Transient T2 failure (#35, G12-11): record it and keep going
            # unless the caller explicitly asked to fail fast.
            if fail_fast:
                raise
            LOGGER.warning(
                "window %s: T2 reasoning failed (%s); skipping window",
                window.key,
                exc,
            )
            result.failed_windows.append({"window": window.key, "error": str(exc)})
            continue
        result.llm_latencies_ms.append(latency_ms)
        # Canonicalize the label onto the effective taxonomy (#34) before scope
        # filtering: paraphrases map onto their canonical threat class and are
        # never silently dropped; benign assessments never correlate.
        mapping = canonicalize_label(assessment.label, scope.threat_classes)
        if not mapping.in_taxonomy and not mapping.recognized:
            # Explicit out-of-taxonomy results: flagged in the run result
            # instead of being silently dropped by scope filtering. Labels
            # that are themselves part of the prompt vocabulary (benign
            # wording, or an explicit ``unknown``) are valid answers, not
            # taxonomy misses.
            LOGGER.warning(
                "window %s: label %r is outside the effective taxonomy; mapped to %r",
                window.key,
                assessment.label,
                mapping.canonical,
            )
            result.out_of_taxonomy_labels.append({"window": window.key, "label": assessment.label})
        if mapping.benign:
            continue
        if not scope.assessment_in_scope(
            assessment.model_copy(update={"label": mapping.canonical})
        ):
            continue
        detection = build_detection(
            window,
            indicator_dicts,
            assessment,
            reasoning.name,
            reasoning.version,
            config,
            label=mapping.canonical,
        )
        detection_id = detection["payload"]["detectionId"]
        if detection_id not in seen:
            seen.add(detection_id)
            result.detections.append(detection)
            result.detection_count += 1
            result.emitted_window_keys.add(window.key)
            if on_detection is not None:
                on_detection(detection)
    return result


def run_pipeline(
    events: list[NormalizedEvent],
    config: EngineConfig,
    detector: WindowDetector,
    reasoning: ReasoningClient,
    fail_fast: bool = False,
) -> PipelineResult:
    scope = ScopePolicy(config)
    scoped_events = [event for event in events if scope.event_in_scope(event)]
    windows = windows_for_events(scoped_events, config.window_seconds, config.window_step_seconds)
    return process_windows(windows, config, detector, reasoning, fail_fast=fail_fast)


def _latest_window_end(timestamp: datetime, window_seconds: int, step_seconds: int) -> datetime:
    step = timedelta(seconds=step_seconds)
    elapsed = timestamp.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    latest_start = datetime(1970, 1, 1, tzinfo=UTC) + int(elapsed / step) * step
    return latest_start + timedelta(seconds=window_seconds)


def _merge_pipeline_result(
    total: PipelineResult, part: PipelineResult, *, retain_details: bool
) -> None:
    total.detection_count += part.detection_count
    total.window_count += part.window_count
    total.t1_positive_windows += part.t1_positive_windows
    total.gated_windows += part.gated_windows
    total.failed_windows.extend(part.failed_windows)
    total.out_of_taxonomy_labels.extend(part.out_of_taxonomy_labels)
    if not retain_details:
        return
    total.detections.extend(part.detections)
    total.llm_latencies_ms.extend(part.llm_latencies_ms)
    total.windows.extend(part.windows)
    total.t1_union_window_keys.update(part.t1_union_window_keys)
    total.gated_window_keys.update(part.gated_window_keys)
    total.evaluated_fingerprints.update(part.evaluated_fingerprints)
    total.emitted_window_keys.update(part.emitted_window_keys)


def run_pipeline_incremental(
    event_chunks: Iterable[list[NormalizedEvent]],
    config: EngineConfig,
    detector: WindowDetector,
    reasoning: ReasoningClient,
    on_detection: Callable[[dict[str, Any]], None] | None = None,
    fail_fast: bool = False,
) -> PipelineResult:
    """Evaluate a finite offline event stream in bounded windows.

    Chunks are evaluated as they arrive. A bounded event-time lateness horizon
    allows rows within a chunk or neighbouring chunks to arrive out of order
    without making memory dependent on the input size. Events later than that
    horizon are treated as late input: they are still evaluated in any windows
    that remain open, but they do not reopen windows already emitted or
    create windows that have already closed.
    Detections are reported through ``on_detection`` as each window is
    evaluated. When a callback is present the large detection payloads are not
    retained in the returned result; ``detection_count`` remains available for
    summaries.
    """
    scope = ScopePolicy(config)
    retained: list[NormalizedEvent] = []
    watermark: datetime | None = None
    # Completed watermark of the previous pass. Every window ending at or
    # before it was eligible then, so one seen now was rebuilt from late rows.
    closed_end: datetime | None = None
    lateness = timedelta(seconds=config.window_seconds * DEFAULT_STREAMING_ALLOWED_LATENESS_WINDOWS)
    result = PipelineResult()

    def completed_watermark() -> datetime | None:
        if watermark is None:
            return None
        return watermark - lateness

    def evaluate_ready(*, final: bool = False) -> None:
        nonlocal retained, closed_end
        windows = windows_for_events(retained, config.window_seconds, config.window_step_seconds)
        completed = completed_watermark()
        if closed_end is not None:
            windows = [window for window in windows if window.end > closed_end]
        if not final:
            if completed is None:
                windows = []
            else:
                windows = [window for window in windows if window.end <= completed]
        if windows:
            part = process_windows(
                windows,
                config,
                detector,
                reasoning,
                on_detection=on_detection,
                fail_fast=fail_fast,
            )
            _merge_pipeline_result(result, part, retain_details=on_detection is None)
        if completed is not None:
            closed_end = completed
            retained = [
                event
                for event in retained
                if _latest_window_end(
                    event.timestamp, config.window_seconds, config.window_step_seconds
                )
                > completed
            ]

    for chunk in event_chunks:
        if not chunk:
            continue
        newest = max(event.timestamp for event in chunk)
        watermark = newest if watermark is None else max(watermark, newest)
        retained.extend(event for event in chunk if scope.event_in_scope(event))
        evaluate_ready()
    evaluate_ready(final=True)
    return result
