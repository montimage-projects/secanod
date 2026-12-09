"""Streaming Kafka consumption and publication for the documented internal topics."""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from jsonschema import ValidationError

from secanod_llm_engine.baselines import EventStoreBaselineClient, EventStoreBaselineDetector
from secanod_llm_engine.config import DEFAULT_STREAMING_ALLOWED_LATENESS_WINDOWS, EngineConfig
from secanod_llm_engine.contracts import validate_message
from secanod_llm_engine.detection.llm import ReasoningClient
from secanod_llm_engine.ingest.mmt import decode_mmt_report_line, parse_mmt_report
from secanod_llm_engine.models import EventWindow, NormalizedEvent, T1Indicator
from secanod_llm_engine.pipeline import WindowDetector, process_windows, window_fingerprint
from secanod_llm_engine.publishing import Publisher
from secanod_llm_engine.scope import ScopePolicy
from secanod_llm_engine.timeutil import utc_from_epoch
from secanod_llm_engine.windowing import EPOCH, windows_for_events

LOGGER = logging.getLogger(__name__)

FEEDBACK_TOPIC = "secanod.int.feedback"
FEEDBACK_EVENT_TYPE = "AlertFeedbackSubmitted"
FEEDBACK_EVENT_SOURCE = "secanod.gateway"
FEEDBACK_SPEC_VERSION = "1.0"
FEEDBACK_DATA_CLASSES = {"public", "internal", "sensitive"}


class ConsumerMessage(Protocol):
    def error(self) -> Any: ...

    def value(self) -> bytes | None: ...

    def topic(self) -> str: ...

    def partition(self) -> int: ...

    def offset(self) -> int: ...


class MessageConsumer(Protocol):
    def poll(self, timeout: float) -> ConsumerMessage | None: ...

    def commit(self, message: ConsumerMessage, asynchronous: bool = False) -> Any: ...

    def close(self) -> None: ...


class KafkaEnvelopeConsumer:
    """Kafka consumer for envelope topics; requires the ``kafka`` extra."""

    def __init__(self, bootstrap_servers: str, topics: list[str], group_id: str):
        try:
            from confluent_kafka import Consumer
        except ImportError as exc:
            raise RuntimeError("install secanod-llm-engine[kafka] for Kafka input") from exc
        self.consumer = Consumer(
            {
                "bootstrap.servers": bootstrap_servers,
                "group.id": group_id,
                "auto.offset.reset": "earliest",
                "enable.auto.commit": False,
            }
        )
        self.consumer.subscribe(topics)

    def poll(self, timeout: float) -> ConsumerMessage | None:
        return self.consumer.poll(timeout)

    def commit(self, message: ConsumerMessage, asynchronous: bool = False) -> Any:
        return self.consumer.commit(message=message, asynchronous=asynchronous)

    def close(self) -> None:
        self.consumer.close()


class MMTEvidenceDetector:
    """Streaming evidence detector for MMT report types.

    A configured MMT event report is itself a network-event indicator because
    MMT emits it only when its configured trigger fires. The corresponding
    session report is independent corroborating evidence for the same entity
    and window. mmt-security alerts retain the existing rule-alert semantics.
    """

    name = "mmt-evidence"
    version = "v1"

    def inspect_window(self, window: EventWindow) -> list[T1Indicator]:
        indicators: list[T1Indicator] = []
        for source_type in sorted({event.source_type for event in window.events}):
            candidates = [event for event in window.events if event.source_type == source_type]
            if source_type == "mmt_security":
                indicators.extend(
                    T1Indicator(
                        signal="rule_alert",
                        score=1.0,
                        source_event_id=event.event_id,
                        detector="mmt-security",
                    )
                    for event in candidates
                )
            elif source_type == "mmt_event":
                event = max(candidates, key=lambda item: (item.timestamp, item.event_id))
                indicators.append(
                    T1Indicator(
                        signal="network_event",
                        score=1.0,
                        source_event_id=event.event_id,
                        detector="mmt-event-report",
                    )
                )
            elif source_type == "mmt_session":
                if not any(
                    item.source_type in {"mmt_event", "mmt_security"} for item in window.events
                ):
                    continue
                event = max(
                    candidates,
                    key=lambda item: (
                        float(item.attributes.get("packet_count", 0.0)),
                        item.timestamp,
                        item.event_id,
                    ),
                )
                indicators.append(
                    T1Indicator(
                        signal="network_flow",
                        score=1.0,
                        source_event_id=event.event_id,
                        detector="mmt-session-report",
                    )
                )
        return indicators


class CompositeWindowDetector:
    """Combine independent window detectors without changing their evidence semantics."""

    def __init__(self, detectors: list[WindowDetector]):
        self.detectors = detectors

    def inspect_window(self, window: EventWindow) -> list[T1Indicator]:
        indicators: list[T1Indicator] = []
        for detector in self.detectors:
            indicators.extend(detector.inspect_window(window))
        return indicators

    def close(self) -> None:
        for detector in self.detectors:
            close = getattr(detector, "close", None)
            if callable(close):
                close()


def build_streaming_detector(config: EngineConfig) -> WindowDetector:
    """Build the streaming detector composition declared by configuration."""
    detectors: list[WindowDetector] = [MMTEvidenceDetector()]
    if config.event_store_url is not None:
        client = EventStoreBaselineClient(
            config.event_store_url,
            timeout_seconds=config.event_store_timeout_seconds,
        )
        detectors.append(EventStoreBaselineDetector(client, config))
    if len(detectors) == 1:
        return detectors[0]
    return CompositeWindowDetector(detectors)


def parse_envelope_report(data: bytes, uc: str) -> tuple[str, list[NormalizedEvent], datetime]:
    """Parse an envelope and return its id, normalized events and report timestamp."""
    try:
        envelope = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("input message is not a JSON object") from exc
    if not isinstance(envelope, dict):
        raise ValueError("input message is not a JSON object")
    validate_message(envelope, "envelope.schema.json")
    payload = envelope["payload"]
    raw = payload.get("report")
    if isinstance(raw, str):
        raw = decode_mmt_report_line(raw)
    if not isinstance(raw, list) or len(raw) < 4:
        raise ValueError("payload.report is not an MMT report array")
    try:
        report_timestamp = utc_from_epoch(float(raw[3]))
        event = parse_mmt_report(raw, uc=uc, index=0, raw_line=json.dumps(raw, sort_keys=True))
    except OSError as exc:
        raise ValueError("payload.report timestamp is outside the supported range") from exc
    return str(envelope["eventId"]), [event] if event is not None else [], report_timestamp


def events_from_envelope(data: bytes, uc: str) -> tuple[str, list[NormalizedEvent]]:
    event_id, events, _report_timestamp = parse_envelope_report(data, uc)
    return event_id, events


# Strict RFC3339 date-time: full date, "T" separator, full time and either
# "Z" or a numeric offset with a colon. Date-only values, naive datetimes,
# space separators and colonless offsets are not valid RFC3339 date-times and
# are rejected instead of being silently assumed to be UTC.
RFC3339_DATETIME = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)


def _iso_datetime(value: Any) -> datetime | None:
    """Parse a strict RFC3339 date-time string, or return ``None``."""
    if not isinstance(value, str) or not RFC3339_DATETIME.match(value):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _parse_error_description(exc: BaseException) -> str:
    """Bounded, type-safe parse error description without payload field values.

    jsonschema validation errors embed the offending instance in their string
    form, so only the error class, validator and schema/instance paths are
    reported. The other parse errors raised here use constant messages, but
    they are still truncated so the warning stays bounded.
    """
    if isinstance(exc, ValidationError):
        instance_path = ".".join(str(part) for part in exc.absolute_path) or "<root>"
        schema_path = ".".join(str(part) for part in exc.absolute_schema_path) or "<root>"
        return (
            f"ValidationError validator={exc.validator!r} "
            f"instance_path={instance_path} schema_path={schema_path}"
        )
    text = str(exc)
    if len(text) > 160:
        text = text[:157] + "..."
    return f"{type(exc).__name__}: {text}"


def _nonempty_text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def parse_feedback_envelope(data: bytes) -> tuple[str, dict[str, Any], datetime]:
    """Parse an AlertFeedbackSubmitted envelope as published by secanod-api-gateway."""
    try:
        envelope = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("feedback message is not a JSON object") from exc
    if not isinstance(envelope, dict):
        raise ValueError("feedback message is not a JSON object")
    validate_message(envelope, "envelope.schema.json")
    if envelope["eventType"] != FEEDBACK_EVENT_TYPE:
        raise ValueError(f"feedback eventType must be {FEEDBACK_EVENT_TYPE}")
    if envelope["eventSource"] != FEEDBACK_EVENT_SOURCE:
        raise ValueError(f"feedback eventSource must be {FEEDBACK_EVENT_SOURCE}")
    timestamp = _iso_datetime(envelope["timestamp"])
    if timestamp is None:
        raise ValueError("feedback timestamp is not a strict RFC3339 timestamp")

    payload = envelope["payload"]
    if not isinstance(payload, dict):
        raise ValueError("feedback payload must be an object")
    missing = {"feedbackId", "uc", "type"} - set(payload)
    if missing:
        raise ValueError(f"feedback payload missing keys: {', '.join(sorted(missing))}")
    for key in ("feedbackId", "uc"):
        if not _nonempty_text(payload.get(key)):
            raise ValueError(f"feedback {key} must be a non-empty string")

    feedback_type = payload["type"]
    if feedback_type not in {"false_positive", "false_negative"}:
        raise ValueError("feedback type must be false_positive or false_negative")
    if feedback_type == "false_positive":
        for key in ("alertId", "reason"):
            if not _nonempty_text(payload.get(key)):
                raise ValueError(f"false-positive feedback requires a non-empty {key}")
    else:
        if "window" not in payload:
            raise ValueError("false-negative feedback requires a window object")
        if not payload.get("entity"):
            raise ValueError("false-negative feedback requires an entity")
        if "expected" not in payload:
            raise ValueError("false-negative feedback requires expected ruleId or mitre")
        if not _nonempty_text(payload.get("evidenceRef")):
            raise ValueError("false-negative feedback requires a non-empty evidenceRef")

    # Optional nested objects are validated whenever present, regardless of
    # the feedback type: the contract shape of window, entity and expected
    # does not depend on whether the feedback is a false positive or a false
    # negative.
    if "window" in payload:
        window = payload["window"]
        if not isinstance(window, dict):
            raise ValueError("feedback window must be an object")
        start = _iso_datetime(window.get("start"))
        end = _iso_datetime(window.get("end"))
        if start is None:
            raise ValueError("feedback window start is missing or not a strict RFC3339 timestamp")
        if end is None:
            raise ValueError("feedback window end is missing or not a strict RFC3339 timestamp")
        if end < start:
            raise ValueError("feedback window end must not precede its start")

    entity_value = payload.get("entity")
    if entity_value is not None:
        if not isinstance(entity_value, dict):
            raise ValueError("feedback entity must be an object")
        for key in ("ip", "assetId"):
            if entity_value.get(key) is not None and not _nonempty_text(entity_value[key]):
                raise ValueError(f"feedback entity {key} must be a non-empty string")
        if not any(_nonempty_text(entity_value.get(key)) for key in ("ip", "assetId")):
            raise ValueError("feedback entity requires a non-empty ip or assetId")
    if "expected" in payload:
        expected_value = payload["expected"]
        if not isinstance(expected_value, dict):
            raise ValueError("feedback expected must be an object")
        rule_id = expected_value.get("ruleId")
        if rule_id is not None and not _nonempty_text(rule_id):
            raise ValueError("feedback expected ruleId must be a non-empty string")
        mitre = expected_value.get("mitre")
        if mitre is not None and not _nonempty_text(mitre):
            raise ValueError("feedback expected mitre must be a non-empty string")
        if not (_nonempty_text(rule_id) or _nonempty_text(mitre)):
            raise ValueError("feedback expected requires a non-empty ruleId or mitre")
    data_class = payload.get("dataClass")
    if data_class is not None and data_class not in FEEDBACK_DATA_CLASSES:
        raise ValueError("feedback dataClass must be public, internal or sensitive")
    for key in ("alertId", "reason", "evidenceRef", "operator"):
        if payload.get(key) is not None and not isinstance(payload[key], str):
            raise ValueError(f"feedback {key} must be a string")
    return str(envelope["eventId"]), payload, timestamp


def _detection_window_end(detection: dict[str, Any]) -> datetime:
    value = str(detection["payload"]["window"]["end"])
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _latest_window_end(timestamp: datetime, window_seconds: int, step_seconds: int) -> datetime:
    """End of the newest step-aligned window containing ``timestamp``."""
    step = timedelta(seconds=step_seconds)
    elapsed = timestamp.astimezone(UTC) - EPOCH
    latest_start = EPOCH + int(elapsed / step) * step
    return latest_start + timedelta(seconds=window_seconds)


def _message_position(message: ConsumerMessage) -> tuple[tuple[str, int], int] | None:
    topic_method = getattr(message, "topic", None)
    partition_method = getattr(message, "partition", None)
    offset_method = getattr(message, "offset", None)
    if not (callable(topic_method) and callable(partition_method) and callable(offset_method)):
        return None
    topic = topic_method()
    partition = partition_method()
    offset = offset_method()
    if not (
        isinstance(topic, str)
        and type(partition) is int
        and type(offset) is int
        and partition >= 0
        and offset >= 0
    ):
        return None
    return (topic, partition), offset


@dataclass(frozen=True)
class _PendingMessage:
    message: ConsumerMessage
    evidence_until: datetime | None
    event_ids: frozenset[str]
    partition_key: tuple[str, int] | None
    offset: int | None


class StreamingEngine:
    """Consume envelopes, evaluate event-time windows and publish O5 detections.

    Evaluated evidence is retained for a deterministic number of window lengths
    behind the event-time watermark. Unevaluated evidence is exempt from that
    pruning horizon so a late report always reaches one window evaluation.
    Idempotency state is in-memory and uses the same retention horizon: input
    ids expire behind a report-time watermark, while window fingerprints and
    detection ids expire when their window end falls behind the event-time
    watermark. Feedback ids are deduplicated behind a separate feedback-time
    watermark so operator wall-clock feedback never prunes MMT input state.
    Expired redeliveries may be reprocessed, which at-least-once delivery
    permits. Evidence-bearing input offsets remain uncommitted until
    their containing windows leave the same horizon, so a restart redelivers
    the evidence needed to rebuild those windows.
    """

    def __init__(
        self,
        consumer: MessageConsumer,
        publisher: Publisher,
        config: EngineConfig,
        detector: WindowDetector,
        reasoning: ReasoningClient,
        output_topic: str,
        feedback_topic: str = FEEDBACK_TOPIC,
        idle_flush_seconds: float = 1.0,
        max_batch_seconds: float = 5.0,
        allowed_lateness_windows: int = DEFAULT_STREAMING_ALLOWED_LATENESS_WINDOWS,
    ):
        if allowed_lateness_windows <= 0:
            raise ValueError("allowed_lateness_windows must be positive")
        self.consumer = consumer
        self.publisher = publisher
        self.config = config
        self.scope = ScopePolicy(config)
        self.detector = detector
        self.reasoning = reasoning
        self.output_topic = output_topic
        self.feedback_topic = feedback_topic
        self.idle_flush_seconds = idle_flush_seconds
        self.max_batch_seconds = max_batch_seconds
        self.allowed_lateness_windows = allowed_lateness_windows
        self.events: list[NormalizedEvent] = []
        # Values are the stream-time references used by the explicit retention
        # eviction policy, not wall-clock insertion times.
        self.seen_input_ids: dict[str, datetime] = {}
        self.seen_feedback_ids: dict[str, datetime] = {}
        self.published_detection_ids: dict[str, datetime] = {}
        self.evaluated_fingerprints: dict[str, datetime] = {}
        self.event_time_watermark: datetime | None = None
        self.input_time_watermark: datetime | None = None
        self.feedback_time_watermark: datetime | None = None
        self.unevaluated_event_ids: set[str] = set()
        self.dirty = False
        self.started_at: float | None = None
        self.last_message_at: float | None = None
        self.malformed_messages = 0
        self.duplicate_messages = 0
        self.feedback_messages = 0
        self.feedback_malformed_messages = 0
        self.feedback_duplicate_messages = 0
        self.pending_messages: list[_PendingMessage] = []

    def _track_pending(
        self,
        message: ConsumerMessage,
        evidence_until: datetime | None = None,
        event_ids: frozenset[str] = frozenset(),
    ) -> None:
        now = time.monotonic()
        if self.started_at is None:
            self.started_at = now
        self.last_message_at = now
        self.dirty = True
        position = _message_position(message)
        partition_key, offset = position if position is not None else (None, None)
        self.pending_messages.append(
            _PendingMessage(
                message=message,
                evidence_until=evidence_until,
                event_ids=event_ids,
                partition_key=partition_key,
                offset=offset,
            )
        )

    def _feedback_log_record(self, event_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        expected = payload.get("expected") if isinstance(payload.get("expected"), dict) else {}
        entity = payload.get("entity") if isinstance(payload.get("entity"), dict) else {}
        record: dict[str, Any] = {
            "event": "operator_feedback_received",
            "eventId": event_id,
            "feedbackId": payload["feedbackId"],
            "type": payload["type"],
            "uc": payload["uc"],
            "feedbackMessages": self.feedback_messages,
            "feedbackMalformedMessages": self.feedback_malformed_messages,
            "feedbackDuplicateMessages": self.feedback_duplicate_messages,
        }
        for key in ("alertId", "evidenceRef", "dataClass"):
            if payload.get(key) is not None:
                record[key] = payload[key]
        if expected.get("ruleId") is not None:
            record["ruleId"] = expected["ruleId"]
        if expected.get("mitre") is not None:
            record["mitre"] = expected["mitre"]
        if entity.get("ip") is not None:
            record["entityIp"] = entity["ip"]
        if entity.get("assetId") is not None:
            record["entityAssetId"] = entity["assetId"]
        return record

    def _handle_feedback_message(self, message: ConsumerMessage, data: bytes) -> bool:
        try:
            event_id, payload, feedback_timestamp = parse_feedback_envelope(data)
        except (
            ValueError,
            TypeError,
            OverflowError,
            RecursionError,
            json.JSONDecodeError,
            ValidationError,
        ) as exc:
            self.feedback_malformed_messages += 1
            LOGGER.warning(
                "dropping malformed feedback envelope: %s", _parse_error_description(exc)
            )
            self._track_pending(message)
            return False
        if event_id in self.seen_feedback_ids:
            self.feedback_duplicate_messages += 1
            self._track_pending(message)
            return False
        self.seen_feedback_ids[event_id] = feedback_timestamp
        if (
            self.feedback_time_watermark is None
            or feedback_timestamp > self.feedback_time_watermark
        ):
            self.feedback_time_watermark = feedback_timestamp
        self.feedback_messages += 1
        LOGGER.info("%s", json.dumps(self._feedback_log_record(event_id, payload), sort_keys=True))
        self._track_pending(message)
        return True

    def handle_message(self, message: ConsumerMessage) -> bool:
        error = message.error()
        if error is not None:
            fatal = getattr(error, "fatal", None)
            if callable(fatal) and fatal():
                raise RuntimeError(f"fatal Kafka consumer error: {error}")
            LOGGER.warning("transient Kafka consumer error: %s", error)
            return False
        data = message.value()
        if data is None:
            return False
        topic_method = getattr(message, "topic", None)
        if callable(topic_method) and topic_method() == self.feedback_topic:
            return self._handle_feedback_message(message, data)
        try:
            event_id, events, report_timestamp = parse_envelope_report(data, self.config.uc)
        except (
            ValueError,
            TypeError,
            OverflowError,
            RecursionError,
            json.JSONDecodeError,
            ValidationError,
        ) as exc:
            self.malformed_messages += 1
            LOGGER.warning("dropping malformed input envelope: %s", _parse_error_description(exc))
            self._track_pending(message)
            return False
        if event_id in self.seen_input_ids:
            self.duplicate_messages += 1
            self._track_pending(message)
            return False
        self.seen_input_ids[event_id] = report_timestamp
        if self.input_time_watermark is None or report_timestamp > self.input_time_watermark:
            self.input_time_watermark = report_timestamp
        # Event-time progress is a property of the input stream, not only of
        # the detection scope. Out-of-scope reports must still be able to move
        # the retention horizon forward so earlier evidence can be committed.
        if events:
            newest = max(event.timestamp for event in events)
            if self.event_time_watermark is None or newest > self.event_time_watermark:
                self.event_time_watermark = newest
        events = [event for event in events if self.scope.event_in_scope(event)]
        evidence_until = max(
            (
                _latest_window_end(
                    event.timestamp, self.config.window_seconds, self.config.window_step_seconds
                )
                for event in events
            ),
            default=None,
        )
        evidence_event_ids = frozenset(event.event_id for event in events)
        self.events.extend(events)
        if events:
            self.unevaluated_event_ids.update(evidence_event_ids)
        self._track_pending(message, evidence_until, evidence_event_ids)
        return bool(events)

    def poll_once(self, timeout: float = 1.0) -> bool:
        message = self.consumer.poll(timeout)
        handled = self.handle_message(message) if message is not None else False
        if self.flush_due():
            self.flush()
        return handled

    def flush_due(self) -> bool:
        if not self.dirty or self.started_at is None or self.last_message_at is None:
            return False
        now = time.monotonic()
        return (
            now - self.last_message_at >= self.idle_flush_seconds
            or now - self.started_at >= self.max_batch_seconds
        )

    def _retention_cutoff(self, watermark: datetime) -> datetime:
        retention = timedelta(seconds=self.config.window_seconds * self.allowed_lateness_windows)
        try:
            return watermark - retention
        except OverflowError:
            return datetime.min.replace(tzinfo=UTC)

    def _prune(self) -> None:
        if self.event_time_watermark is not None:
            cutoff = self._retention_cutoff(self.event_time_watermark)
            self.events = [
                event
                for event in self.events
                if _latest_window_end(
                    event.timestamp, self.config.window_seconds, self.config.window_step_seconds
                )
                >= cutoff
                or event.event_id in self.unevaluated_event_ids
            ]
            self.evaluated_fingerprints = {
                fingerprint: window_end
                for fingerprint, window_end in self.evaluated_fingerprints.items()
                if window_end >= cutoff
            }
            self.published_detection_ids = {
                detection_id: window_end
                for detection_id, window_end in self.published_detection_ids.items()
                if window_end >= cutoff
            }
        if self.input_time_watermark is not None:
            cutoff = self._retention_cutoff(self.input_time_watermark)
            self.seen_input_ids = {
                event_id: report_timestamp
                for event_id, report_timestamp in self.seen_input_ids.items()
                if report_timestamp >= cutoff
            }
        if self.feedback_time_watermark is not None:
            cutoff = self._retention_cutoff(self.feedback_time_watermark)
            self.seen_feedback_ids = {
                event_id: feedback_timestamp
                for event_id, feedback_timestamp in self.seen_feedback_ids.items()
                if feedback_timestamp >= cutoff
            }

    def _evidence_still_needed(self, pending: _PendingMessage) -> bool:
        if any(event_id in self.unevaluated_event_ids for event_id in pending.event_ids):
            return True
        if pending.evidence_until is None:
            return False
        if self.event_time_watermark is None:
            return True
        cutoff = self._retention_cutoff(self.event_time_watermark)
        return pending.evidence_until >= cutoff

    def _commit_pending(self) -> None:
        """Commit safe prefixes, at most one synchronous commit per partition.

        Kafka commits every earlier offset in a partition. A malformed or
        duplicate message after evidence-bearing input therefore cannot be
        committed until that evidence is also safe to forget; otherwise the
        apparently harmless later commit would implicitly suppress redelivery
        of the evidence after a restart.
        """
        by_partition: dict[tuple[str, int], list[_PendingMessage]] = {}
        unkeyed: list[_PendingMessage] = []
        for pending in self.pending_messages:
            if pending.partition_key is None or pending.offset is None:
                unkeyed.append(pending)
            else:
                by_partition.setdefault(pending.partition_key, []).append(pending)

        if any(self._evidence_still_needed(pending) for pending in unkeyed):
            LOGGER.debug("deferring all commits while evidence without offset metadata is needed")
            return

        committed: list[_PendingMessage] = []
        for records in by_partition.values():
            unsafe_offsets = [
                pending.offset
                for pending in records
                if pending.offset is not None and self._evidence_still_needed(pending)
            ]
            barrier = min(unsafe_offsets) if unsafe_offsets else None
            candidates = [
                pending
                for pending in records
                if pending.offset is not None
                and not self._evidence_still_needed(pending)
                and (barrier is None or pending.offset < barrier)
            ]
            if not candidates:
                continue
            newest = max(
                candidates,
                key=lambda pending: pending.offset if pending.offset is not None else -1,
            )
            self.consumer.commit(newest.message, asynchronous=False)
            committed.extend(
                pending
                for pending in records
                if pending.offset is not None
                and newest.offset is not None
                and pending.offset <= newest.offset
            )

        # Without a topic/partition/offset there is no way to know which input
        # prefix a commit would cover. Leave those messages uncommitted rather
        # than risking an unsafe implicit commit; protocol-conforming Kafka
        # messages always carry this metadata.
        if unkeyed:
            LOGGER.debug("leaving %d messages uncommitted without offset metadata", len(unkeyed))

        if committed:
            committed_ids = {id(pending) for pending in committed}
            self.pending_messages = [
                pending for pending in self.pending_messages if id(pending) not in committed_ids
            ]

    def flush(self) -> int:
        if not self.dirty:
            return 0
        self._prune()
        windows = windows_for_events(
            self.events, self.config.window_seconds, self.config.window_step_seconds
        )
        result = process_windows(
            windows,
            self.config,
            self.detector,
            self.reasoning,
            skip_fingerprints=set(self.evaluated_fingerprints),
            # Streaming has no partial-result status channel. Fail before any
            # fingerprint, evidence-retention or offset state advances so the
            # batch remains retryable instead of permanently losing a window.
            fail_fast=True,
        )
        # Every retained event belongs to at least one generated window. Keep
        # the evidence unevaluated until publication succeeds so a publisher
        # failure is retried instead of being hidden by the fingerprint cache.
        evaluated_event_ids = {event.event_id for window in windows for event in window.events}
        published = 0
        published_ids: list[tuple[str, datetime]] = []
        for detection in result.detections:
            detection_id = detection["payload"]["detectionId"]
            if detection_id in self.published_detection_ids:
                continue
            validate_message(detection, "o5-anomaly-classified.schema.json")
            self.publisher.publish(self.output_topic, detection)
            published_ids.append((detection_id, _detection_window_end(detection)))
            published += 1
        flush = getattr(self.publisher, "flush", None)
        if callable(flush):
            flush()
        self.unevaluated_event_ids.difference_update(evaluated_event_ids)
        for window in windows:
            fingerprint = window_fingerprint(window)
            if fingerprint in result.evaluated_fingerprints:
                self.evaluated_fingerprints[fingerprint] = window.end
        self.published_detection_ids.update(published_ids)
        self._commit_pending()
        self.dirty = False
        self.started_at = None
        self.last_message_at = None
        return published

    def run(self, poll_timeout: float = 1.0) -> None:
        try:
            while True:
                self.poll_once(poll_timeout)
        except KeyboardInterrupt:
            self.flush()
        finally:
            self.consumer.close()
            close_detector = getattr(self.detector, "close", None)
            if callable(close_detector):
                close_detector()
